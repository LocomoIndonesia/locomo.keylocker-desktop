using System.Net.Http.Headers;
using System.Text;
using LocomoKeyLocker.Core.Security;

namespace LocomoKeyLocker.Core.Proxy;

public sealed record ProxyRequest(
    string Handle,
    string Url,
    string Method = "GET",
    string SecretField = "api_key",
    string AuthScheme = "bearer",
    string AuthHeaderName = "Authorization",
    Dictionary<string, string>? Headers = null,
    string? Body = null,
    int TimeoutSeconds = 30);

public sealed record ProxyResponse(
    bool Ok,
    int StatusCode,
    string Code,
    string? Body,
    string? MatchedBaseUrl = null,
    long LatencyMs = 0);

public sealed record ProxyAuditEvent(
    DateTimeOffset TimestampUtc,
    string Handle,
    string? MatchedBaseUrl,
    string Method,
    int StatusCode,
    string ResultCode,
    long LatencyMs);

/// <summary>
/// Secret-Injecting HTTP API Proxy Middleware:
/// - Mandatory fail-closed Base-URL Pinning
/// - Pre-connect Anti-SSRF DNS guard
/// - AllowAutoRedirect = false (zero header leak on 302)
/// - Response size cap (default 1 MiB) & DLP Scrubber v2
/// - Zero-secret audit callback
/// </summary>
public sealed class SecretHttpProxy : IDisposable
{
    public const int DefaultMaxResponseBytes = 1024 * 1024; // 1 MiB
    private static readonly HashSet<string> AllowedMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET", "POST", "PUT", "PATCH", "DELETE"
    };

    private readonly HttpClient _httpClient;
    private readonly bool _ownsClient;
    private readonly int _maxResponseBytes;
    private readonly bool _skipDnsCheckForUnitTests;
    private readonly Action<ProxyAuditEvent>? _onAudit;

    public SecretHttpProxy(
        HttpMessageHandler? handler = null,
        int maxResponseBytes = DefaultMaxResponseBytes,
        bool skipDnsCheckForUnitTests = false,
        Action<ProxyAuditEvent>? onAudit = null)
    {
        _maxResponseBytes = maxResponseBytes;
        _skipDnsCheckForUnitTests = skipDnsCheckForUnitTests;
        _onAudit = onAudit;

        if (handler is null)
        {
            var sockets = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false
            };
            _httpClient = new HttpClient(sockets);
            _ownsClient = true;
        }
        else
        {
            _httpClient = new HttpClient(handler);
            _ownsClient = false;
        }
    }

    public async Task<ProxyResponse> SendAsync(
        ProxyRequest request,
        IReadOnlyCollection<string> allowedBaseUrls,
        IReadOnlyDictionary<string, string> secretValues,
        bool allowLoopback = false,
        CancellationToken ct = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        string method = (request.Method ?? "GET").ToUpperInvariant();
        if (!AllowedMethods.Contains(method))
        {
            return RecordAudit(request.Handle, null, method, 405, "METHOD_NOT_ALLOWED", null, sw.ElapsedMilliseconds);
        }

        var pin = BaseUrlPinValidator.Validate(request.Url, allowedBaseUrls, allowInsecureLocalHttp: allowLoopback);
        if (!pin.Allowed)
        {
            return RecordAudit(request.Handle, null, method, 403, pin.Code, pin.Reason, sw.ElapsedMilliseconds);
        }

        var targetUri = new Uri(request.Url, UriKind.Absolute);
        if (!_skipDnsCheckForUnitTests)
        {
            var ssrf = await SsrfGuard.ValidateHostAsync(targetUri, allowLoopback, ct).ConfigureAwait(false);
            if (!ssrf.Allowed)
                return RecordAudit(request.Handle, pin.MatchedBaseUrl, method, 403, "SSRF_BLOCKED", ssrf.Reason, sw.ElapsedMilliseconds);
        }

        if (!secretValues.TryGetValue(request.SecretField, out var secretVal) || string.IsNullOrEmpty(secretVal))
        {
            return RecordAudit(request.Handle, pin.MatchedBaseUrl, method, 400, "SECRET_FIELD_MISSING",
                $"Secret field '{request.SecretField}' not found.", sw.ElapsedMilliseconds);
        }

        using var httpReq = new HttpRequestMessage(new HttpMethod(method), targetUri);
        ApplyAuthHeader(httpReq, request.AuthScheme, request.AuthHeaderName, secretVal);

        if (request.Headers is not null)
        {
            foreach (var (k, v) in request.Headers)
            {
                if (string.Equals(k, "Host", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(k, "Authorization", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(k, request.AuthHeaderName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                if (k.Contains('\r') || k.Contains('\n') || v.Contains('\r') || v.Contains('\n'))
                    continue;
                httpReq.Headers.TryAddWithoutValidation(k, v);
            }
        }

        if (request.Body is not null && method is "POST" or "PUT" or "PATCH")
        {
            httpReq.Content = new StringContent(request.Body, Encoding.UTF8, "application/json");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(request.TimeoutSeconds, 2, 120)));

        try
        {
            using var resp = await _httpClient.SendAsync(httpReq, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
            int code = (int)resp.StatusCode;

            // Explicitly refuse redirects so injected auth headers never leak cross-origin
            if (code is >= 300 and < 400)
            {
                return RecordAudit(request.Handle, pin.MatchedBaseUrl, method, 502, "REDIRECT_BLOCKED",
                    "Upstream redirect blocked to prevent credential leakage.", sw.ElapsedMilliseconds);
            }

            string rawBody = await ReadCappedBodyAsync(resp.Content, _maxResponseBytes, timeoutCts.Token).ConfigureAwait(false);
            string scrubbed = DlpScrubber.ScrubNamed(rawBody, secretValues);
            return RecordAudit(request.Handle, pin.MatchedBaseUrl, method, code, resp.IsSuccessStatusCode ? "OK" : "UPSTREAM_ERROR",
                scrubbed, sw.ElapsedMilliseconds, ok: resp.IsSuccessStatusCode);
        }
        catch (OperationCanceledException)
        {
            return RecordAudit(request.Handle, pin.MatchedBaseUrl, method, 504, "UPSTREAM_TIMEOUT",
                "Upstream API request timed out.", sw.ElapsedMilliseconds);
        }
        catch (HttpRequestException ex)
        {
            string safeErr = DlpScrubber.ScrubNamed(ex.Message, secretValues);
            return RecordAudit(request.Handle, pin.MatchedBaseUrl, method, 502, "UPSTREAM_UNREACHABLE",
                safeErr, sw.ElapsedMilliseconds);
        }
    }

    private static void ApplyAuthHeader(HttpRequestMessage req, string scheme, string headerName, string secretValue)
    {
        switch (scheme.ToLowerInvariant())
        {
            case "bearer":
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secretValue);
                break;
            case "basic":
                string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(secretValue));
                req.Headers.Authorization = new AuthenticationHeaderValue("Basic", b64);
                break;
            default:
                req.Headers.TryAddWithoutValidation(headerName, secretValue);
                break;
        }
    }

    private static async Task<string> ReadCappedBodyAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        byte[] buffer = new byte[Math.Min(8192, maxBytes)];
        using var ms = new MemoryStream();
        int total = 0;
        while (total < maxBytes)
        {
            int toRead = Math.Min(buffer.Length, maxBytes - total);
            int read = await stream.ReadAsync(buffer.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (read == 0)
                break;
            ms.Write(buffer, 0, read);
            total += read;
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private ProxyResponse RecordAudit(
        string handle,
        string? matchedBaseUrl,
        string method,
        int statusCode,
        string code,
        string? body,
        long latencyMs,
        bool ok = false)
    {
        _onAudit?.Invoke(new ProxyAuditEvent(DateTimeOffset.UtcNow, handle, matchedBaseUrl, method, statusCode, code, latencyMs));
        return new ProxyResponse(ok, statusCode, code, body, matchedBaseUrl, latencyMs);
    }

    public void Dispose()
    {
        if (_ownsClient)
            _httpClient.Dispose();
    }
}
