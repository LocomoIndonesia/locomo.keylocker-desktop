using System.Text;
using LocomoKeyLocker.Core.Crypto;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class EnvelopeCryptoTests
{
    private const string StrongPass = "Correct-Horse-Battery-2026!";

    [Fact]
    public void ValidatePassphraseStrength_RejectsWeakInputs()
    {
        Assert.Throws<WeakPassphraseError>(() => EnvelopeCrypto.ValidatePassphraseStrength("short"));
        Assert.Throws<WeakPassphraseError>(() => EnvelopeCrypto.ValidatePassphraseStrength("aaaaaaaaaaaa"));
        Assert.Throws<WeakPassphraseError>(() => EnvelopeCrypto.ValidatePassphraseStrength(new string('A', 257)));
        EnvelopeCrypto.ValidatePassphraseStrength(StrongPass);
    }

    [Fact]
    public void EnvelopeRoundTrip_AndTamperDetection()
    {
        byte[] sectionKey = EnvelopeCrypto.GenerateKey();
        var data = new Dictionary<string, string> { ["API_KEY"] = "test-only-dummy-value" };

        var enc = EnvelopeCrypto.EncryptJsonPayload(sectionKey, "item-42", data, keyVersion: 1);
        var dec = EnvelopeCrypto.DecryptJsonPayload<Dictionary<string, string>>(sectionKey, "item-42", enc);
        Assert.Equal("test-only-dummy-value", dec["API_KEY"]);

        // Wrong itemId (AAD mismatch) must fail
        Assert.Throws<DecryptionError>(() =>
            EnvelopeCrypto.DecryptJsonPayload<Dictionary<string, string>>(sectionKey, "item-99", enc));

        // 1-bit flip in ciphertext must fail
        byte[] tamperedCt = (byte[])enc.Ciphertext.Clone();
        tamperedCt[0] ^= 0x01;
        var tamperedPayload = enc with { Ciphertext = tamperedCt };
        Assert.Throws<DecryptionError>(() =>
            EnvelopeCrypto.DecryptJsonPayload<Dictionary<string, string>>(sectionKey, "item-42", tamperedPayload));
    }

    [Fact]
    public void RotateVrkWrapping_ChangesWrappedBytesWithoutLosingVrk()
    {
        byte[] vrk = EnvelopeCrypto.GenerateKey();
        var fastParams = new Argon2Params(TimeCost: 1, MemoryCost: 8192, Parallelism: 1);

        var w1 = EnvelopeCrypto.RotateVrkWrapping(vrk, StrongPass, newKeyVersion: 1, fastParams);
        var w2 = EnvelopeCrypto.RotateVrkWrapping(vrk, "Another-Strong-Pass-2026!", newKeyVersion: 2, fastParams);

        Assert.NotEqual(w1.WrappedVrkBytes, w2.WrappedVrkBytes);

        byte[] mk2 = EnvelopeCrypto.DeriveMasterKey("Another-Strong-Pass-2026!", w2.KdfSalt, w2.KdfParams);
        byte[] unwrapped = EnvelopeCrypto.UnwrapKey(mk2, w2.WrappedVrkBytes, w2.VrkNonce, EnvelopeCrypto.BuildAad("vault_meta", "1", 2, "vrk"));
        Assert.Equal(vrk, unwrapped);
    }

    [Fact]
    public void ChunkedStream_RoundTripAndTruncationDetection()
    {
        byte[] fileDek = EnvelopeCrypto.GenerateKey();
        byte[] input = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("ChunkLine-0123456789\n", 500)));

        using var src = new MemoryStream(input);
        using var encrypted = new MemoryStream();
        ChunkedStreamCrypto.EncryptStream(fileDek, "f-1", src, encrypted, chunkSize: 1024);

        encrypted.Position = 0;
        using var decrypted = new MemoryStream();
        long written = ChunkedStreamCrypto.DecryptStream(fileDek, "f-1", encrypted, decrypted);
        Assert.Equal(input.Length, written);
        Assert.Equal(input, decrypted.ToArray());

        // Truncated stream must fail
        byte[] truncatedBytes = encrypted.ToArray()[..^10];
        using var truncatedStream = new MemoryStream(truncatedBytes);
        using var out2 = new MemoryStream();
        Assert.Throws<DecryptionError>(() => ChunkedStreamCrypto.DecryptStream(fileDek, "f-1", truncatedStream, out2));
    }
}
