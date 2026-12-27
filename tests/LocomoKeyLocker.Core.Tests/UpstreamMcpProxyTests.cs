using System.Net;
using System.Text;
using LocomoKeyLocker.Core.Proxy;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class UpstreamMcpProxyTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(fn(request));
    }

    [Fact]
    public async Task EnforcesToolAllowlist_PinnedUrl_AndInjectsHeader()
    {
        string? seenKey = null;
        var handler = new StubHandler(req =>
        {
            seenKey = req.Headers.GetValues("X-API-Key").FirstOrDefault();
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true}}", Encoding.UTF8, "application/json")
            };
        });

        using var httpProxy = new SecretHttpProxy(handler, skipDnsCheckForUnitTests: true);
        var mcpProxy = new UpstreamMcpProxy(httpProxy);
        var secrets = new Dictionary<string, string> { ["api_key"] = "locomo-dummy-key-99" };

        var denied = await mcpProxy.CallToolAsync(
            new UpstreamMcpRequest("lkl://locomo/mcp", "https://locomo.id/mcp", "DeleteEverythingTool"),
            allowedBaseUrls: ["https://locomo.id/mcp"],
            secretValues: secrets,
            allowedTools: ["SearchRegistryTool"]);
        Assert.False(denied.Ok);
        Assert.Equal("TOOL_NOT_ALLOWED", denied.Code);

        var ok = await mcpProxy.CallToolAsync(
            new UpstreamMcpRequest("lkl://locomo/mcp", "https://locomo.id/mcp", "SearchRegistryTool"),
            allowedBaseUrls: ["https://locomo.id/mcp"],
            secretValues: secrets,
            allowedTools: ["SearchRegistryTool"]);
        Assert.True(ok.Ok);
        Assert.Equal("locomo-dummy-key-99", seenKey);
    }
}
