using System.Text.Json;

namespace LocomoKeyLocker.Core.Proxy;

public sealed record UpstreamMcpRequest(
    string Handle,
    string EndpointUrl,
    string ToolName,
    Dictionary<string, object?>? Arguments = null,
    string SecretField = "api_key",
    string AuthScheme = "header",
    string AuthHeaderName = "X-API-Key");

/// <summary>
/// MCP Client proxy delegating requests to pinned upstream MCP servers (e.g., https://locomo.id/mcp)
/// with mandatory Base-URL pinning, optional tool allowlist, DLP response scrubbing, and offline-first behavior.
/// </summary>
public sealed class UpstreamMcpProxy
{
    private readonly SecretHttpProxy _httpProxy;

    public UpstreamMcpProxy(SecretHttpProxy httpProxy)
    {
        _httpProxy = httpProxy;
    }

    public async Task<ProxyResponse> CallToolAsync(
        UpstreamMcpRequest request,
        IReadOnlyCollection<string> allowedBaseUrls,
        IReadOnlyDictionary<string, string> secretValues,
        IReadOnlyCollection<string>? allowedTools = null,
        bool allowLoopback = false,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.ToolName))
            return new ProxyResponse(false, 400, "INVALID_TOOL_NAME", "Upstream tool name is required.");

        if (allowedTools is { Count: > 0 } && !allowedTools.Contains(request.ToolName, StringComparer.Ordinal))
        {
            return new ProxyResponse(false, 403, "TOOL_NOT_ALLOWED",
                $"Upstream tool '{request.ToolName}' is blocked by allowlist.");
        }

        var rpcBody = new
        {
            jsonrpc = "2.0",
            id = Guid.NewGuid().ToString("N"),
            method = "tools/call",
            @params = new
            {
                name = request.ToolName,
                arguments = request.Arguments ?? []
            }
        };

        var httpReq = new ProxyRequest(
            Handle: request.Handle,
            Url: request.EndpointUrl,
            Method: "POST",
            SecretField: request.SecretField,
            AuthScheme: request.AuthScheme,
            AuthHeaderName: request.AuthHeaderName,
            Headers: new Dictionary<string, string> { ["Accept"] = "application/json, text/event-stream" },
            Body: JsonSerializer.Serialize(rpcBody));

        return await _httpProxy.SendAsync(httpReq, allowedBaseUrls, secretValues, allowLoopback, ct).ConfigureAwait(false);
    }
}
