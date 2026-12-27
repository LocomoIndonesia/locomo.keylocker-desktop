using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LocomoKeyLocker.Core.Crypto;
using LocomoKeyLocker.Core.UiSchemas;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class SchemaLoaderTests
{
    [Fact]
    public void ValidManifest_AndTamperDetection_WorkFailClosed()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lkl-schema-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(Path.Combine(tempDir, "vault"));
            string schemaJson = """
            {
              "schema_version": "1.0",
              "schema_id": "vault.test",
              "title": "Test View",
              "fields": [],
              "actions": []
            }
            """;
            string schemaPath = Path.Combine(tempDir, "vault", "test.json");
            File.WriteAllText(schemaPath, schemaJson, Encoding.UTF8);
            string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(schemaPath))).ToLowerInvariant();

            using var keyPair = DeviceKeyManager.GenerateKeyPair();
            var manifest = new UiManifest
            {
                ManifestVersion = "1.0",
                SchemaPackVersion = "2026.12.27",
                SignedBy = "locomo-test",
                Files = [new UiManifestEntry { Id = "vault.test", Path = "vault/test.json", Sha256 = sha }]
            };
            byte[] canonical = SchemaLoader.BuildCanonicalManifestBytes(manifest);
            manifest.SignatureB64 = Convert.ToBase64String(DeviceKeyManager.SignEd25519(keyPair.Ed25519PrivateKey, canonical));
            File.WriteAllText(Path.Combine(tempDir, "manifest.json"), JsonSerializer.Serialize(manifest));

            var loader = new SchemaLoader(tempDir, keyPair.Ed25519PublicKey);
            var doc = loader.LoadSchema("vault.test");
            Assert.Equal("Test View", doc.Title);

            // Unlisted schema rejected
            Assert.Throws<SchemaIntegrityException>(() => loader.LoadSchema("vault.unknown"));

            // Wrong public key rejects signature
            using var otherKey = DeviceKeyManager.GenerateKeyPair();
            var badSigLoader = new SchemaLoader(tempDir, otherKey.Ed25519PublicKey);
            Assert.Throws<SchemaIntegrityException>(() => badSigLoader.LoadAndVerifyManifest());

            // 1-byte tamper in schema JSON rejected
            File.WriteAllText(schemaPath, schemaJson + " ", Encoding.UTF8);
            Assert.Throws<SchemaIntegrityException>(() => loader.LoadSchema("vault.test"));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }
}
