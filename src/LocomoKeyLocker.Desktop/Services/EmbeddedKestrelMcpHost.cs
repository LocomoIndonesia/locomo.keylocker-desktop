using System.IO;
using System.Text;
using LocomoKeyLocker.Core.Crypto;
using LocomoKeyLocker.Core.Mcp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LocomoKeyLocker.Desktop.Services;

/// <summary>
/// In-process Kestrel Streamable HTTP MCP server bound strictly to 127.0.0.1:8255.
/// Enforces Host header validation, 1 MiB body size cap, and Bearer token authentication.
/// </summary>
public sealed class EmbeddedKestrelMcpHost : IAsyncDisposable
{
    public const int DefaultPort = 8255;
    public const long MaxRequestBodyBytes = 1024 * 1024; // 1 MiB cap
    private static readonly HashSet<string> AllowedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "127.0.0.1", "localhost"
    };

    private readonly McpJsonRpcRouter _router;
    private readonly int _port;
    private readonly Func<string, string?> _tokenLookup;
    private WebApplication? _app;

    public EmbeddedKestrelMcpHost(
        McpJsonRpcRouter router,
        Func<string, string?> tokenLookup,
        int port = DefaultPort)
    {
        _router = router;
        _tokenLookup = tokenLookup;
        _port = port;
    }

    public async Task StartAsync(CancellationToken ct = default)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrel(opts =>
        {
            opts.Limits.MaxRequestBodySize = MaxRequestBodyBytes;
            opts.ListenLocalhost(_port);
        });

        var app = builder.Build();

        app.Use(async (ctx, next) =>
        {
            string host = (ctx.Request.Host.Host ?? string.Empty).Trim();
            if (!AllowedHosts.Contains(host))
            {
                ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
                await ctx.Response.WriteAsync("{\"error\":\"Invalid Host header\"}", ct);
                return;
            }
            ctx.Response.Headers["Cache-Control"] = "no-store, max-age=0";
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            await next();
        });

        app.MapGet("/health", () => Results.Ok(new
        {
            status = "ok",
            service = "locomo-keylocker-desktop",
            port = _port
        }));

        app.MapPost("/mcp", async (HttpContext ctx) =>
        {
            if (ctx.Request.ContentLength is > MaxRequestBodyBytes)
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

            string? auth = ctx.Request.Headers.Authorization.FirstOrDefault();
            if (string.IsNullOrWhiteSpace(auth) || !auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return Results.Unauthorized();

            string token = auth["Bearer ".Length..].Trim();
            string? boundAgent = _tokenLookup(token);
            if (string.IsNullOrEmpty(boundAgent))
                return Results.Unauthorized();

            using var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8);
            string body = await reader.ReadToEndAsync(ctx.RequestAborted);
            if (body.Length > MaxRequestBodyBytes)
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

            string? ua = ctx.Request.Headers.UserAgent.FirstOrDefault();
            string? explicitAgent = ctx.Request.Headers["X-Agent-Name"].FirstOrDefault();

            string response = await _router.HandleJsonRpcAsync(
                body,
                boundAgentLabel: boundAgent,
                userAgent: ua,
                explicitAgentHeader: explicitAgent,
                ct: ctx.RequestAborted);

            if (string.IsNullOrEmpty(response))
                return Results.StatusCode(StatusCodes.Status202Accepted);

            return Results.Content(response, "application/json", Encoding.UTF8);
        });

        _app = app;
        await app.StartAsync(ct).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            try { await _app.StopAsync(CancellationToken.None).ConfigureAwait(false); } catch { }
            await _app.DisposeAsync().ConfigureAwait(false);
        }
    }

    public static bool ConstantTimeTokenEquals(string provided, string expected)
        => EnvelopeCrypto.ConstantTimeEquals(Encoding.UTF8.GetBytes(provided), Encoding.UTF8.GetBytes(expected));
}
