using System.Net;
using System.Text;
using LocomoKeyLocker.Core.Proxy;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class SecretHttpProxyTests
{
    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(fn(request));
    }

    [Fact]
    public async Task InjectsAuthHeader_ScrubsResponse_AndLogsZeroSecretAudit()
    {
        const string fakeKey = "sk-test-secret-value-1234567890";
        string? seenAuth = null;
        ProxyAuditEvent? audit = null;

        var handler = new StubHandler(req =>
        {
            seenAuth = req.Headers.Authorization?.ToString();
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"echo={fakeKey}", Encoding.UTF8, "text/plain")
            };
        });

        using var proxy = new SecretHttpProxy(handler, skipDnsCheckForUnitTests: true, onAudit: e => audit = e);
        var resp = await proxy.SendAsync(
            new ProxyRequest("lkl://demo/openai", "https://api.openai.com/v1/models", "GET"),
            allowedBaseUrls: ["https://api.openai.com/v1"],
            secretValues: new Dictionary<string, string> { ["api_key"] = fakeKey });

        Assert.True(resp.Ok);
        Assert.Equal($"Bearer {fakeKey}", seenAuth);
        Assert.DoesNotContain(fakeKey, resp.Body);
        Assert.Contains("[REDACTED:API_KEY]", resp.Body);
        Assert.NotNull(audit);
        Assert.Equal("lkl://demo/openai", audit!.Handle);
    }

    [Fact]
    public async Task BlocksUnpinnedUrl_AndBlocksRedirects()
    {
        var redirectHandler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.Found));
        using var proxy = new SecretHttpProxy(redirectHandler, skipDnsCheckForUnitTests: true);

        var blocked = await proxy.SendAsync(
            new ProxyRequest("lkl://demo/openai", "https://evil.example/steal", "GET"),
            allowedBaseUrls: ["https://api.openai.com/v1"],
            secretValues: new Dictionary<string, string> { ["api_key"] = "dummy-secret-val" });
        Assert.False(blocked.Ok);
        Assert.Equal(403, blocked.StatusCode);

        var redirect = await proxy.SendAsync(
            new ProxyRequest("lkl://demo/openai", "https://api.openai.com/v1/redirect", "GET"),
            allowedBaseUrls: ["https://api.openai.com/v1"],
            secretValues: new Dictionary<string, string> { ["api_key"] = "dummy-secret-val" });
        Assert.False(redirect.Ok);
        Assert.Equal("REDIRECT_BLOCKED", redirect.Code);
    }
}
