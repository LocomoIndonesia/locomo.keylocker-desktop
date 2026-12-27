using System.Text;
using System.Text.Json;
using LocomoKeyLocker.Core.Security;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class DlpScrubberTests
{
    [Fact]
    public void Scrub_RedactsRawAndEncodedVariants()
    {
        const string secret = "SuperSecret!Val/2026";
        byte[] raw = Encoding.UTF8.GetBytes(secret);
        string b64 = Convert.ToBase64String(raw);
        string url = Uri.EscapeDataString(secret);
        string hex = Convert.ToHexString(raw).ToLowerInvariant();
        string rev = new(secret.Reverse().ToArray());
        string jsonEsc = JsonEncodedText.Encode(secret).ToString();

        string log = $"raw={secret} b64={b64} url={url} hex={hex} rev={rev} json={jsonEsc}";
        string scrubbed = DlpScrubber.Scrub(log, [secret]);

        Assert.DoesNotContain(secret, scrubbed);
        Assert.DoesNotContain(b64, scrubbed);
        Assert.DoesNotContain(url, scrubbed);
        Assert.DoesNotContain(hex, scrubbed);
        Assert.DoesNotContain(rev, scrubbed);
        Assert.DoesNotContain(jsonEsc, scrubbed);
        Assert.Contains(DlpScrubber.DefaultRedactedToken, scrubbed);
    }

    [Fact]
    public void ScrubNamed_UsesKeyLabelAndCatchesGenericPatterns()
    {
        var map = new Dictionary<string, string> { ["FTP_PASS"] = "DummyFtpPass#99" };
        string sample = "err=DummyFtpPass#99 hdr='Authorization: Bearer some-token-value' uri=postgresql://u:p@host:5432/db";
        string result = DlpScrubber.ScrubNamed(sample, map);

        Assert.DoesNotContain("DummyFtpPass#99", result);
        Assert.Contains("[REDACTED:FTP_PASS]", result);
        Assert.DoesNotContain("some-token-value", result);
        Assert.DoesNotContain("postgresql://u:p@", result);
    }
}
