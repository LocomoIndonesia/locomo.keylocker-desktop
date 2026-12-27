using System.Text.Json;
using LocomoKeyLocker.Core.Auth;
using LocomoKeyLocker.Core.Crypto;
using LocomoKeyLocker.Core.Desktop;
using LocomoKeyLocker.Core.Hitl;
using LocomoKeyLocker.Core.UiSchemas;
using LocomoKeyLocker.Core.Vault;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class DesktopBridgeE2ETests
{
    private static readonly Argon2Params FastKdf = new(TimeCost: 1, MemoryCost: 8192, Parallelism: 1);

    [Fact]
    public async Task EndToEnd_Register_TosGuard_SaveItemUrlPin_HitlApprove_AndPanicLock()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lkl-e2e-{Guid.NewGuid():N}");
        string vaultPath = Path.Combine(tempDir, "vault.lklvault");
        string schemasDir = Path.Combine(tempDir, "ui-schemas");
        try
        {
            Directory.CreateDirectory(Path.Combine(schemasDir, "vault"));
            Directory.CreateDirectory(Path.Combine(schemasDir, "auth"));
            WriteSchema(schemasDir, "vault/dashboard.json", "vault.dashboard", "Dashboard");
            WriteSchema(schemasDir, "auth/login.json", "auth.login", "Login");
            WriteManifest(schemasDir);

            var loader = new SchemaLoader(schemasDir);
            VaultSession? session = null;
            string? savedToken = null;
            string? activeApprovalId = null;
            bool clipboardCleared = false;
            var approvalMgr = new ApprovalManager(r => activeApprovalId = r.ApprovalId);

            var handler = new BridgeActionHandler(
                loader,
                new LocalStubActivationClient(),
                approvalMgr,
                () => session,
                s => session = s,
                vaultPath,
                @"C:\Apps\lkl-mcp.exe",
                saveActivationToken: (_, t) => savedToken = t,
                onClearClipboard: () => clipboardCleared = true,
                getActiveApprovalId: () => activeApprovalId,
                kdfParamsOverride: FastKdf);

            // 1. Register without ToS must fail
            var noTos = await handler.HandleMessageAsync(JsonSerializer.Serialize(new
            {
                ActionId = "register_activate",
                Payload = new { accept_tos = false, full_name = "Test", email = "a@b.id", locomo_password = "pw", local_master_passphrase = "Strong-Local-Pass-2026!" }
            }));
            Assert.False(noTos.Ok);
            Assert.Equal("tos_required", noTos.Event);

            // 2. Register with ToS succeeds & saves DPAPI callback token + creates vault
            var regOk = await handler.HandleMessageAsync(JsonSerializer.Serialize(new
            {
                ActionId = "register_activate",
                Payload = new { accept_tos = true, full_name = "Test User", email = "dev@locomo.id", locomo_password = "locomo-pw-dummy", local_master_passphrase = "Strong-Local-Pass-2026!" }
            }));
            Assert.True(regOk.Ok);
            Assert.NotNull(savedToken);
            Assert.True(session?.IsUnlocked);
            Assert.NotNull(regOk.Context);
            Assert.Contains("Aktif", regOk.Context!["proxy_status"]?.ToString());
            Assert.Contains("Terbuka", regOk.Context!["stats_summary"]?.ToString());

            // 2b. Second register_activate must NOT overwrite existing vault
            var overwrite = await handler.HandleMessageAsync(JsonSerializer.Serialize(new
            {
                ActionId = "register_activate",
                Payload = new { accept_tos = true, full_name = "Other", email = "other@locomo.id", locomo_password = "pw", local_master_passphrase = "Another-Strong-Pass-2026!" }
            }));
            Assert.False(overwrite.Ok);
            Assert.Equal("vault_already_exists", overwrite.Event);

            // 3. API item without allowed_base_urls must fail-closed; invalid/http/wildcard URL rejected
            var noPin = await handler.HandleMessageAsync(JsonSerializer.Serialize(new
            {
                ActionId = "save_item",
                Payload = new { category = "api", name = "OpenAI", handle = "lkl://app/openai", allowed_base_urls = "", secret_value = "dummy-key-123" }
            }));
            Assert.False(noPin.Ok);
            Assert.Equal("url_pin_required", noPin.Event);

            var badPin = await handler.HandleMessageAsync(JsonSerializer.Serialize(new
            {
                ActionId = "save_item",
                Payload = new { category = "api", name = "OpenAI", handle = "lkl://app/openai", allowed_base_urls = "http://api.openai.com/v1", secret_value = "dummy-key-123" }
            }));
            Assert.False(badPin.Ok);
            Assert.Equal("invalid_url_pin", badPin.Event);

            // 4. API item with pinned URL succeeds
            var saveOk = await handler.HandleMessageAsync(JsonSerializer.Serialize(new
            {
                ActionId = "save_item",
                Payload = new { category = "api", name = "OpenAI", handle = "lkl://app/openai", allowed_base_urls = "https://api.openai.com/v1", secret_value = "dummy-key-123" }
            }));
            Assert.True(saveOk.Ok);
            Assert.Single(session!.ListRefs());

            // 4b. SMTP item saves its real category-specific fields (host, port, username, password, tls_mode)
            var smtpOk = await handler.HandleMessageAsync(JsonSerializer.Serialize(new
            {
                ActionId = "save_item",
                Payload = new { category = "smtp", name = "Mail Prod", handle = "lkl://app/smtp", host = "smtp.example.com", port = "587", tls_mode = "starttls", username = "mailer@example.com", password = "dummy-smtp-pass" }
            }));
            Assert.True(smtpOk.Ok);
            var smtpSecrets = session.GetItemSecrets("lkl://app/smtp");
            Assert.Equal("smtp.example.com", smtpSecrets["host"]);
            Assert.Equal("587", smtpSecrets["port"]);
            Assert.Equal("starttls", smtpSecrets["tls_mode"]);

            // 4c. rekey_item missing handle & weak rotate_passphrase return structured errors (no throw)
            var badRekey = await handler.HandleMessageAsync(JsonSerializer.Serialize(new { ActionId = "rekey_item", Payload = new { handle = "lkl://missing" } }));
            Assert.False(badRekey.Ok);
            Assert.Equal("handle_not_found", badRekey.Event);

            var weakRotate = await handler.HandleMessageAsync(JsonSerializer.Serialize(new { ActionId = "rotate_passphrase", Payload = new { new_passphrase = "short" } }));
            Assert.False(weakRotate.Ok);
            Assert.Equal("weak_passphrase", weakRotate.Event);

            // 5. Real HITL approve_once requires explicit approval_id & resolves ApprovalManager
            var waitTask = approvalMgr.RequestApprovalAsync("DEPLOY", "antigravity", "lkl://app/openai", "call API");
            var missingIdResp = await handler.HandleMessageAsync(JsonSerializer.Serialize(new { ActionId = "approve_once" }));
            Assert.False(missingIdResp.Ok);
            Assert.Equal("approval_id_required", missingIdResp.Event);

            var approveResp = await handler.HandleMessageAsync(JsonSerializer.Serialize(new { ActionId = "approve_once", Payload = new { approval_id = activeApprovalId } }));
            Assert.True(approveResp.Ok);
            Assert.True(approveResp.CloseOverlay);
            Assert.Equal(ApprovalDecision.ApprovedOnce, (await waitTask).Decision);

            // 6. Panic lock locks vault, clears clipboard, revokes pending HITL
            var pending2 = approvalMgr.RequestApprovalAsync("SSH", "cursor", "lkl://app/vps", "restart");
            var panicResp = await handler.HandleMessageAsync(JsonSerializer.Serialize(new { ActionId = "panic_lock" }));
            Assert.True(panicResp.Ok);
            Assert.False(session.IsUnlocked);
            Assert.True(clipboardCleared);
            Assert.Equal(ApprovalDecision.Revoked, (await pending2).Decision);

            // 7. Existing locomo.id user login_activate unlocks existing vault
            var loginResp = await handler.HandleMessageAsync(JsonSerializer.Serialize(new
            {
                ActionId = "login_activate",
                Payload = new { email = "dev@locomo.id", locomo_password = "locomo-pw-dummy", local_master_passphrase = "Strong-Local-Pass-2026!" }
            }));
            Assert.True(loginResp.Ok);
            Assert.True(session.IsUnlocked);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    private static void WriteSchema(string root, string relPath, string id, string title)
    {
        string json = $"{{\"schema_version\":\"1.0\",\"schema_id\":\"{id}\",\"title\":\"{title}\",\"fields\":[],\"actions\":[]}}";
        File.WriteAllText(Path.Combine(root, relPath), json);
    }

    private static void WriteManifest(string root)
    {
        var entries = new List<UiManifestEntry>();
        foreach (var file in Directory.GetFiles(root, "*.json", SearchOption.AllDirectories))
        {
            string rel = Path.GetRelativePath(root, file).Replace('\\', '/');
            var doc = JsonSerializer.Deserialize<UiSchemaDocument>(File.ReadAllText(file))!;
            string sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(file))).ToLowerInvariant();
            entries.Add(new UiManifestEntry { Id = doc.SchemaId, Path = rel, Sha256 = sha });
        }
        var manifest = new UiManifest { ManifestVersion = "1.0", SchemaPackVersion = "test", SignedBy = "test", Files = entries };
        File.WriteAllText(Path.Combine(root, "manifest.json"), JsonSerializer.Serialize(manifest));
    }
}
