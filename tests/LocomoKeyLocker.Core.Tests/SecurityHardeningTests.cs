using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using LocomoKeyLocker.Core.Crypto;
using LocomoKeyLocker.Core.Security;
using LocomoKeyLocker.Core.UiSchemas;
using LocomoKeyLocker.Core.Vault;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class SecurityHardeningTests
{
    [Fact]
    public void ChunkedStream_RejectsOversizedCiphertextLengthAndInvalidChunkSize()
    {
        byte[] key = EnvelopeCrypto.GenerateKey();
        using var badInput = new MemoryStream();
        badInput.Write(new byte[CryptoConstants.NonceLength]); // base nonce
        byte[] hdr = new byte[5];
        BinaryPrimitives.WriteUInt32BigEndian(hdr.AsSpan(0, 4), ChunkedStreamCrypto.MaxChunkCiphertextLength + 1);
        hdr[4] = 1;
        badInput.Write(hdr);
        badInput.Position = 0;

        using var dst = new MemoryStream();
        Assert.Throws<DecryptionError>(() => ChunkedStreamCrypto.DecryptStream(key, "f-dos", badInput, dst));

        using var src = new MemoryStream("abc"u8.ToArray());
        using var encOut = new MemoryStream();
        Assert.Throws<CryptoError>(() => ChunkedStreamCrypto.EncryptStream(key, "f-bad", src, encOut, chunkSize: 0));
    }

    [Fact]
    public void VaultSession_RejectsOutOfBoundsArgon2ParamsAndCorruptBase64()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lkl-kdf-{Guid.NewGuid():N}");
        string vaultPath = Path.Combine(tempDir, "bad.lklvault");
        try
        {
            Directory.CreateDirectory(tempDir);
            var doc = new VaultDocument
            {
                Meta = new VaultMetaRecord
                {
                    TimeCost = 999,
                    MemoryCost = 65536,
                    Parallelism = 4,
                    KdfSaltB64 = "not-valid-base64!!!",
                    WrappedVrkB64 = "",
                    VrkNonceB64 = ""
                }
            };
            File.WriteAllText(vaultPath, JsonSerializer.Serialize(doc));
            var session = VaultSession.OpenLocked(vaultPath);
            Assert.Throws<DecryptionError>(() => session.Unlock("Any-Strong-Passphrase-2026!"));

            doc.Meta.TimeCost = 3;
            File.WriteAllText(vaultPath, JsonSerializer.Serialize(doc));
            Assert.Throws<DecryptionError>(() => session.Unlock("Any-Strong-Passphrase-2026!"));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void DlpScrubber_ScrubNamedHandlesMultilineAndExpandedPatterns()
    {
        var map = new Dictionary<string, string>
        {
            ["SSH_KEY"] = "-----BEGIN OPENSSH PRIVATE KEY-----\nSecretLineAlpha123456\n-----END OPENSSH PRIVATE KEY-----"
        };
        string text = "leaked=SecretLineAlpha123456 aws=AKIAIOSFODNN7EXAMPLE slack=xoxb-1234567890-abcdef json={\"authorization\": \"Bearer tok-123\"}";
        string scrubbed = DlpScrubber.ScrubNamed(text, map);

        Assert.DoesNotContain("SecretLineAlpha123456", scrubbed);
        Assert.Contains("[REDACTED:SSH_KEY]", scrubbed);
        Assert.DoesNotContain("AKIAIOSFODNN7EXAMPLE", scrubbed);
        Assert.DoesNotContain("xoxb-1234567890-abcdef", scrubbed);
        Assert.DoesNotContain("tok-123", scrubbed);
    }

    [Fact]
    public void SchemaLoader_BlocksPathTraversalAndInvalidBase64Signature()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lkl-trav-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            var manifest = new UiManifest
            {
                ManifestVersion = "1.0",
                SchemaPackVersion = "1",
                SignedBy = "test",
                Files = [new UiManifestEntry { Id = "evil", Path = "../outside.json", Sha256 = "00" }]
            };
            File.WriteAllText(Path.Combine(tempDir, "manifest.json"), JsonSerializer.Serialize(manifest));
            var loader = new SchemaLoader(tempDir);
            Assert.Throws<SchemaIntegrityException>(() => loader.LoadSchema("evil"));

            using var kp = DeviceKeyManager.GenerateKeyPair();
            manifest.SignatureB64 = "%%%NOTBASE64%%%";
            File.WriteAllText(Path.Combine(tempDir, "manifest.json"), JsonSerializer.Serialize(manifest));
            var signedLoader = new SchemaLoader(tempDir, kp.Ed25519PublicKey);
            Assert.Throws<SchemaIntegrityException>(() => signedLoader.LoadAndVerifyManifest());
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }
}
