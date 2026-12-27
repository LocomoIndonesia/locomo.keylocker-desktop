using LocomoKeyLocker.Core.Proxy;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class BaseUrlPinValidatorTests
{
    [Fact]
    public void EmptyPinList_FailsClosed()
    {
        var r = BaseUrlPinValidator.Validate("https://api.openai.com/v1/models", []);
        Assert.False(r.Allowed);
        Assert.Equal("URL_PIN_REQUIRED", r.Code);
    }

    [Fact]
    public void ExactOriginAndPathPrefix_AllowsValidAndBlocksBypasses()
    {
        string[] pins = ["https://api.openai.com/v1"];

        Assert.True(BaseUrlPinValidator.Validate("https://api.openai.com/v1/chat/completions", pins).Allowed);
        Assert.True(BaseUrlPinValidator.Validate("https://api.openai.com/v1", pins).Allowed);

        // Domain spoofing / prefix collision / wrong path / http downgrade / userinfo / traversal
        Assert.False(BaseUrlPinValidator.Validate("https://api.openai.com.evil.com/v1/models", pins).Allowed);
        Assert.False(BaseUrlPinValidator.Validate("https://api.openai.com/v10/models", pins).Allowed);
        Assert.False(BaseUrlPinValidator.Validate("https://api.openai.com/admin", pins).Allowed);
        Assert.False(BaseUrlPinValidator.Validate("http://api.openai.com/v1/models", pins).Allowed);
        Assert.False(BaseUrlPinValidator.Validate("https://api.openai.com@evil.com/v1/models", pins).Allowed);
        Assert.False(BaseUrlPinValidator.Validate("https://api.openai.com/v1/../admin", pins).Allowed);
        Assert.False(BaseUrlPinValidator.Validate("https://api.openai.com/v1/%2e%2e/admin", pins).Allowed);
    }

    [Fact]
    public void WildcardPins_AreDisabled()
    {
        var r = BaseUrlPinValidator.Validate("https://sub.example.com/v1", ["https://*.example.com/v1"]);
        Assert.False(r.Allowed);
    }

    [Fact]
    public void SsrfGuard_BlocksPrivateAndLoopbackByDefault()
    {
        Assert.False(SsrfGuard.ValidateIp(System.Net.IPAddress.Parse("127.0.0.1")).Allowed);
        Assert.False(SsrfGuard.ValidateIp(System.Net.IPAddress.Parse("10.0.0.5")).Allowed);
        Assert.False(SsrfGuard.ValidateIp(System.Net.IPAddress.Parse("169.254.169.254")).Allowed);
        Assert.False(SsrfGuard.ValidateIp(System.Net.IPAddress.Parse("192.168.1.1")).Allowed);
        Assert.True(SsrfGuard.ValidateIp(System.Net.IPAddress.Parse("127.0.0.1"), allowLoopback: true).Allowed);
        Assert.True(SsrfGuard.ValidateIp(System.Net.IPAddress.Parse("8.8.8.8")).Allowed);
    }
}
