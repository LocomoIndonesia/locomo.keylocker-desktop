using LocomoKeyLocker.Core.Crypto;
using LocomoKeyLocker.Core.Vault;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class JsonVaultStoreTests
{
    private static readonly Argon2Params FastKdf = new(TimeCost: 1, MemoryCost: 8192, Parallelism: 1);

    [Fact]
    public void FullLifecycle_ListRefsZeroDecrypt_Rekey_Rotate_AndBackups()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lkl-test-{Guid.NewGuid():N}");
        string vaultPath = Path.Combine(tempDir, "test.lklvault");
        try
        {
            using var session = VaultSession.CreateNew(vaultPath, "Strong-Initial-Pass-2026!", FastKdf);
            var sec = session.AddSection("Project ABC", "api");
            session.UpsertItem(
                sec.SectionId,
                "lkl://abc/openai",
                "OpenAI Prod",
                "api",
                new Dictionary<string, string> { ["api_key"] = "dummy-value-abc-123" },
                allowedBaseUrls: ["https://api.openai.com/v1"]);

            string ctBefore = session.GetEncryptedCiphertextB64("lkl://abc/openai");

            // Lock vault -> ListRefs must still work without decrypting!
            session.Lock();
            Assert.False(session.IsUnlocked);
            var refs = session.ListRefs();
            Assert.Single(refs);
            Assert.Equal("lkl://abc/openai", refs[0].Handle);
            Assert.Contains("https://api.openai.com/v1", refs[0].AllowedBaseUrls);
            Assert.Throws<InvalidOperationException>(() => session.GetItemSecrets("lkl://abc/openai"));

            // Unlock & RekeyItemDek
            session.Unlock("Strong-Initial-Pass-2026!");
            session.RekeyItemDek("lkl://abc/openai");
            string ctAfter = session.GetEncryptedCiphertextB64("lkl://abc/openai");
            Assert.NotEqual(ctBefore, ctAfter);
            Assert.Equal("dummy-value-abc-123", session.GetItemSecrets("lkl://abc/openai")["api_key"]);

            // Rotate Master Passphrase (VRK re-wrap)
            session.RotatePassphrase("Strong-Rotated-Pass-2026!", FastKdf);
            session.Lock();
            Assert.Throws<DecryptionError>(() => session.Unlock("Strong-Initial-Pass-2026!"));
            session.Unlock("Strong-Rotated-Pass-2026!");
            Assert.Equal("dummy-value-abc-123", session.GetItemSecrets("lkl://abc/openai")["api_key"]);

            // Rolling backups must exist
            Assert.True(File.Exists($"{vaultPath}.bak.1"));
            Assert.True(File.Exists($"{vaultPath}.bak.2"));
            Assert.True(File.Exists($"{vaultPath}.bak.3"));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }
}
