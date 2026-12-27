using System.Text.Json;
using LocomoKeyLocker.Core.Auth;
using LocomoKeyLocker.Core.Crypto;
using LocomoKeyLocker.Core.Hitl;
using LocomoKeyLocker.Core.Mcp;
using LocomoKeyLocker.Core.UiSchemas;
using LocomoKeyLocker.Core.Vault;

namespace LocomoKeyLocker.Core.Desktop;

public sealed record BridgeRequest(
    string ActionId,
    string? SchemaId = null,
    Dictionary<string, object?>? Payload = null);

public sealed record BridgeResponse(
    bool Ok,
    string Event,
    string Message,
    UiSchemaDocument? Schema = null,
    bool CloseOverlay = false,
    Dictionary<string, object?>? Context = null);

/// <summary>
/// Core UI-to-Engine bridge handler (strict action whitelist, zero secret leakage in responses/logs).
/// </summary>
public sealed class BridgeActionHandler
{
    private static readonly HashSet<string> AllowedActions = new(StringComparer.Ordinal)
    {
        "navigate",
        "register_activate",
        "login_activate",
        "unlock_vault",
        "unlock_overlay",
        "unlock_windows_hello",
        "lock_vault",
        "panic_lock",
        "save_item",
        "save_and_close",
        "save_and_continue",
        "rekey_item",
        "rotate_passphrase",
        "approve_once",
        "deny",
        "ignore_config",
        "save_config",
        "save_and_upload",
        "register_mcp",
        "revoke_mcp",
        "close_overlay"
    };

    private readonly SchemaLoader _schemaLoader;
    private readonly ILocomoIdActivationClient _activationClient;
    private readonly ApprovalManager _approvalManager;
    private readonly Func<VaultSession?> _getSession;
    private readonly Action<VaultSession> _setSession;
    private readonly string _vaultPath;
    private readonly string _shimExePath;
    private readonly Action<string, string>? _saveActivationToken;
    private readonly Func<Task<bool>>? _verifyWindowsHello;
    private readonly Action? _onClearClipboard;
    private readonly Argon2Params? _kdfParamsOverride;

    public BridgeActionHandler(
        SchemaLoader schemaLoader,
        ILocomoIdActivationClient activationClient,
        ApprovalManager approvalManager,
        Func<VaultSession?> getSession,
        Action<VaultSession> setSession,
        string vaultPath,
        string shimExePath,
        Action<string, string>? saveActivationToken = null,
        Func<Task<bool>>? verifyWindowsHello = null,
        Action? onClearClipboard = null,
        Func<string?>? getActiveApprovalId = null,
        Argon2Params? kdfParamsOverride = null)
    {
        _schemaLoader = schemaLoader;
        _activationClient = activationClient;
        _approvalManager = approvalManager;
        _getSession = getSession;
        _setSession = setSession;
        _vaultPath = vaultPath;
        _shimExePath = shimExePath;
        _saveActivationToken = saveActivationToken;
        _verifyWindowsHello = verifyWindowsHello;
        _onClearClipboard = onClearClipboard;
        _kdfParamsOverride = kdfParamsOverride;
    }

    public async Task<BridgeResponse> HandleMessageAsync(string rawJson, CancellationToken ct = default)
    {
        BridgeRequest? req;
        try
        {
            req = JsonSerializer.Deserialize<BridgeRequest>(rawJson);
        }
        catch (JsonException)
        {
            return new BridgeResponse(false, "invalid_json", "Message payload is not valid JSON.");
        }

        if (req is null || string.IsNullOrWhiteSpace(req.ActionId) || !AllowedActions.Contains(req.ActionId))
        {
            return new BridgeResponse(false, "action_blocked", $"Action '{req?.ActionId}' is not permitted.");
        }

        var payload = req.Payload;
        switch (req.ActionId)
        {
            case "close_overlay":
                return new BridgeResponse(true, "close_overlay", "Closed.", CloseOverlay: true);

            case "navigate":
            {
                string? targetId = GetString(payload, "schema_id");
                if (string.IsNullOrWhiteSpace(targetId))
                    return new BridgeResponse(false, "missing_schema", "Target schema_id is required.");
                return LoadSchemaResponse(targetId);
            }

            case "register_activate":
            {
                if (!GetBool(payload, "accept_tos"))
                    return new BridgeResponse(false, "tos_required", "Anda wajib menyetujui Ketentuan Penggunaan (ToS) terlebih dahulu.");

                string fullName = GetString(payload, "full_name") ?? "";
                string email = GetString(payload, "email") ?? "";
                string locomoPass = GetString(payload, "locomo_password") ?? "";
                string localMasterPass = GetString(payload, "local_master_passphrase") ?? "";

                try
                {
                    EnvelopeCrypto.ValidatePassphraseStrength(localMasterPass);
                }
                catch (WeakPassphraseError ex)
                {
                    return new BridgeResponse(false, "weak_passphrase", ex.Message);
                }

                var act = await _activationClient.RegisterAndActivateAsync(fullName, email, locomoPass, ct).ConfigureAwait(false);
                if (!act.Ok || string.IsNullOrEmpty(act.ActivationToken))
                    return new BridgeResponse(false, "activation_failed", act.Message);

                if (File.Exists(_vaultPath))
                    return new BridgeResponse(false, "vault_already_exists", "Brankas lokal sudah ada. Gunakan Unlock atau pindahkan file lama terlebih dahulu.");

                _saveActivationToken?.Invoke("locomo.id.activation", act.ActivationToken);
                var session = VaultSession.CreateNew(_vaultPath, localMasterPass, _kdfParamsOverride);
                _setSession(session);
                return LoadSchemaResponse("vault.dashboard", "Aktivasi berhasil & brankas lokal dibuat.");
            }

            case "login_activate":
            {
                string email = GetString(payload, "email") ?? "";
                string locomoPass = GetString(payload, "locomo_password") ?? "";
                string localMasterPass = GetString(payload, "local_master_passphrase") ?? "";

                var act = await _activationClient.LoginAndActivateAsync(email, locomoPass, ct).ConfigureAwait(false);
                if (!act.Ok || string.IsNullOrEmpty(act.ActivationToken))
                    return new BridgeResponse(false, "login_failed", act.Message);

                _saveActivationToken?.Invoke("locomo.id.activation", act.ActivationToken);

                var existingSession = _getSession();
                if (existingSession is not null)
                {
                    if (!string.IsNullOrEmpty(localMasterPass))
                    {
                        try
                        {
                            existingSession.Unlock(localMasterPass);
                            return LoadSchemaResponse("vault.dashboard", $"Selamat datang kembali, {act.AccountEmail}. Brankas terbuka.");
                        }
                        catch (CryptoError)
                        {
                            return new BridgeResponse(false, "unlock_failed", "Login locomo.id sukses, tetapi Master Passphrase lokal salah.");
                        }
                    }
                    return LoadSchemaResponse("auth.login", $"Login locomo.id sukses ({act.AccountEmail}). Silakan buka brankas lokal.");
                }

                try
                {
                    EnvelopeCrypto.ValidatePassphraseStrength(localMasterPass);
                }
                catch (WeakPassphraseError ex)
                {
                    return new BridgeResponse(false, "weak_passphrase", ex.Message);
                }

                var newSession = VaultSession.CreateNew(_vaultPath, localMasterPass, _kdfParamsOverride);
                _setSession(newSession);
                return LoadSchemaResponse("vault.dashboard", $"Login locomo.id berhasil ({act.AccountEmail}) & brankas lokal dibuat.");
            }

            case "unlock_vault":
            {
                var session = _getSession();
                if (session is null)
                    return LoadSchemaResponse("auth.first_run", "Brankas belum dibuat.");

                string pass = GetString(payload, "master_passphrase") ?? "";
                try
                {
                    session.Unlock(pass);
                    return LoadSchemaResponse("vault.dashboard", "Brankas terbuka.");
                }
                catch (CryptoError)
                {
                    return new BridgeResponse(false, "unlock_failed", "Master Passphrase salah atau file brankas rusak.");
                }
            }

            case "unlock_overlay":
            {
                var session = _getSession();
                if (session is null)
                    return new BridgeResponse(false, "overlay_unlock_failed", "Brankas lokal belum dibuat.");
                string pass = GetString(payload, "master_passphrase") ?? "";
                if (string.IsNullOrWhiteSpace(pass))
                    return new BridgeResponse(false, "overlay_unlock_failed", "Masukkan Master Passphrase terlebih dahulu.");
                try
                {
                    session.Unlock(pass);
                    return new BridgeResponse(true, "overlay_unlocked", "Brankas terbuka.");
                }
                catch (CryptoError)
                {
                    return new BridgeResponse(false, "overlay_unlock_failed", "Master Passphrase salah.");
                }
            }

            case "unlock_windows_hello":
            {
                if (_verifyWindowsHello is null)
                    return new BridgeResponse(false, "hello_unavailable", "Windows Hello belum dikonfigurasi.");
                bool ok = await _verifyWindowsHello().ConfigureAwait(false);
                return ok
                    ? new BridgeResponse(true, "hello_verified_passphrase_required", "Windows Hello terverifikasi. Masukkan Master Passphrase untuk membuka kunci brankas.")
                    : new BridgeResponse(false, "hello_failed", "Verifikasi Windows Hello dibatalkan atau gagal.");
            }

            case "lock_vault":
                _getSession()?.Lock();
                _onClearClipboard?.Invoke();
                return LoadSchemaResponse("auth.login", "Brankas terkunci.");

            case "panic_lock":
                _getSession()?.Lock();
                _onClearClipboard?.Invoke();
                int revoked = _approvalManager.RevokeAll();
                return LoadSchemaResponse("auth.login", $"Panic Lock aktif ({revoked} permintaan HITL dicabut).");

            case "save_item":
            {
                var session = _getSession();
                if (session is null || !session.IsUnlocked)
                    return new BridgeResponse(false, "vault_locked", "Brankas masih terkunci.");

                string category = GetString(payload, "category") ?? "custom";
                string name = GetString(payload, "name") ?? "";
                string handle = GetString(payload, "handle") ?? "";
                string rawUrls = GetString(payload, "allowed_base_urls") ?? "";

                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(handle))
                    return new BridgeResponse(false, "validation_error", "Nama item dan handle simbolik wajib diisi.");

                var urls = rawUrls
                    .Split([',', ';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .ToList();

                if ((category == "api" || category == "mcp") && urls.Count == 0)
                    return new BridgeResponse(false, "url_pin_required", "Kredensial API/MCP wajib memiliki minimal 1 Main URL / Base-URL Pin.");

                foreach (var rawUrl in urls)
                {
                    if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var u) ||
                        u.Scheme != Uri.UriSchemeHttps ||
                        !string.IsNullOrEmpty(u.UserInfo) ||
                        u.Host.Contains('*'))
                    {
                        return new BridgeResponse(false, "invalid_url_pin", $"Main URL tidak valid (wajib HTTPS, tanpa userinfo/wildcard): '{rawUrl}'.");
                    }
                }

                var metaKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "category", "name", "handle", "allowed_base_urls", "schema_id", "approval_id", "config_params_json"
                };

                var secretValues = new Dictionary<string, string>(StringComparer.Ordinal);
                if (payload is not null)
                {
                    foreach (var kv in payload)
                    {
                        if (metaKeys.Contains(kv.Key))
                            continue;
                        string? val = GetString(payload, kv.Key);
                        if (!string.IsNullOrWhiteSpace(val))
                            secretValues[kv.Key] = val;
                    }

                    string? extractedJson = GetString(payload, "config_params_json");
                    if (!string.IsNullOrWhiteSpace(extractedJson))
                    {
                        try
                        {
                            var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(extractedJson);
                            if (parsed is not null)
                            {
                                foreach (var (pk, pv) in parsed)
                                {
                                    if (!string.IsNullOrWhiteSpace(pk))
                                        secretValues[pk] = pv ?? string.Empty;
                                }
                            }
                        }
                        catch (JsonException) { }
                    }
                }

                if (secretValues.Count == 0)
                    return new BridgeResponse(false, "validation_error", "Isi minimal satu field kredensial/konfigurasi sebelum menyimpan.");

                var sec = session.ListSections().FirstOrDefault(s => string.Equals(s.Category, category, StringComparison.OrdinalIgnoreCase));
                string sectionId = string.IsNullOrEmpty(sec.SectionId)
                    ? session.AddSection(category.ToUpperInvariant(), category).SectionId
                    : sec.SectionId;

                session.UpsertItem(
                    sectionId,
                    handle.Trim(),
                    name.Trim(),
                    category,
                    secretValues,
                    urls);

                return LoadSchemaResponse("vault.dashboard", $"Item '{handle}' ({category}) tersimpan terenkripsi.");
            }

            case "rekey_item":
            {
                var session = _getSession();
                if (session is null || !session.IsUnlocked)
                    return new BridgeResponse(false, "vault_locked", "Brankas masih terkunci.");
                string handle = GetString(payload, "handle") ?? "";
                try
                {
                    session.RekeyItemDek(handle);
                    return new BridgeResponse(true, "rekey_done", $"DEK untuk '{handle}' telah di-rotate.");
                }
                catch (KeyNotFoundException)
                {
                    return new BridgeResponse(false, "handle_not_found", $"Handle tidak ditemukan: '{handle}'.");
                }
                catch (CryptoError ex)
                {
                    return new BridgeResponse(false, "rekey_failed", ex.Message);
                }
            }

            case "rotate_passphrase":
            {
                var session = _getSession();
                if (session is null || !session.IsUnlocked)
                    return new BridgeResponse(false, "vault_locked", "Brankas masih terkunci.");
                string newPass = GetString(payload, "new_passphrase") ?? "";
                try
                {
                    session.RotatePassphrase(newPass, _kdfParamsOverride);
                    return new BridgeResponse(true, "passphrase_rotated", "Master Passphrase berhasil diperbarui (VRK re-wrap).");
                }
                catch (WeakPassphraseError ex)
                {
                    return new BridgeResponse(false, "weak_passphrase", ex.Message);
                }
                catch (CryptoError ex)
                {
                    return new BridgeResponse(false, "rotate_failed", ex.Message);
                }
            }

            case "save_and_close":
            case "save_and_continue":
            {
                var session = _getSession();
                if (session is null)
                    return new BridgeResponse(false, "vault_missing", "Brankas lokal belum dibuat. Buka Locomo KeyLocker dari Tray terlebih dahulu.");

                if (!session.IsUnlocked)
                {
                    string? inlinePass = GetString(payload, "master_passphrase");
                    if (string.IsNullOrWhiteSpace(inlinePass))
                        return new BridgeResponse(false, "vault_locked", "Brankas masih terkunci. Isi Master Passphrase di bawah atau buka lewat Tray.");
                    try
                    {
                        session.Unlock(inlinePass);
                    }
                    catch (CryptoError)
                    {
                        return new BridgeResponse(false, "unlock_failed", "Master Passphrase salah.");
                    }
                }

                string category = GetString(payload, "category") ?? "custom";
                string name = GetString(payload, "name") ?? GetString(payload, "handle") ?? "Item Baru";
                string handle = GetString(payload, "handle") ?? "";
                if (string.IsNullOrWhiteSpace(handle))
                    return new BridgeResponse(false, "validation_error", "Handle simbolik wajib diisi.");

                var metaKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "category", "name", "handle", "allowed_base_urls", "schema_id", "approval_id", "config_params_json", "master_passphrase"
                };
                var secretValues = new Dictionary<string, string>(StringComparer.Ordinal);
                if (payload is not null)
                {
                    foreach (var kv in payload)
                    {
                        if (metaKeys.Contains(kv.Key)) continue;
                        string? val = GetString(payload, kv.Key);
                        if (!string.IsNullOrWhiteSpace(val)) secretValues[kv.Key] = val;
                    }
                    string? extractedJson = GetString(payload, "config_params_json");
                    if (!string.IsNullOrWhiteSpace(extractedJson))
                    {
                        try
                        {
                            var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(extractedJson);
                            if (parsed is not null)
                                foreach (var (pk, pv) in parsed)
                                    if (!string.IsNullOrWhiteSpace(pk)) secretValues[pk] = pv ?? string.Empty;
                        }
                        catch (JsonException) { }
                    }
                }

                var sec = session.ListSections().FirstOrDefault(s => string.Equals(s.Category, category, StringComparison.OrdinalIgnoreCase));
                string sectionId = string.IsNullOrEmpty(sec.SectionId)
                    ? session.AddSection(category.ToUpperInvariant(), category).SectionId
                    : sec.SectionId;
                session.UpsertItem(sectionId, handle.Trim(), name.Trim(), category, secretValues);

                string? approvalId = GetString(payload, "approval_id");
                if (req.ActionId == "save_and_continue" && !string.IsNullOrWhiteSpace(approvalId))
                {
                    _approvalManager.Decide(approvalId, ApprovalDecision.ApprovedOnce, secretValues);
                }
                else if (req.ActionId == "save_and_close" && !string.IsNullOrWhiteSpace(approvalId))
                {
                    _approvalManager.Decide(approvalId, ApprovalDecision.Denied);
                }

                return new BridgeResponse(
                    Ok: true,
                    Event: req.ActionId,
                    Message: req.ActionId == "save_and_continue"
                        ? $"'{handle}' tersimpan & melanjutkan tugas AI."
                        : $"'{handle}' tersimpan.",
                    CloseOverlay: true);
            }

            case "approve_once":
            case "deny":
            case "ignore_config":
            {
                string? approvalId = GetString(payload, "approval_id");
                if (string.IsNullOrWhiteSpace(approvalId))
                    return new BridgeResponse(false, "approval_id_required", "Permintaan HITL wajib menyertakan approval_id eksplisit.");
                var decision = req.ActionId == "approve_once" ? ApprovalDecision.ApprovedOnce : ApprovalDecision.Denied;
                bool resolved = _approvalManager.Decide(approvalId, decision);
                return new BridgeResponse(
                    Ok: resolved,
                    Event: req.ActionId,
                    Message: resolved ? $"Keputusan {decision} dikirim." : "Permintaan HITL sudah kedaluwarsa atau tidak ditemukan.",
                    CloseOverlay: true);
            }

            case "register_mcp":
            {
                string agentId = GetString(payload, "agent_id") ?? "cursor";
                var targets = McpConfigRegistrar.DetectAgents();
                var match = targets.FirstOrDefault(t => string.Equals(t.AgentId, agentId, StringComparison.OrdinalIgnoreCase));
                if (match is null)
                    return new BridgeResponse(false, "agent_not_found", $"Target agent '{agentId}' tidak dikenal.");

                McpConfigRegistrar.RegisterStdioServer(match.ConfigPath, _shimExePath);
                return new BridgeResponse(true, "mcp_registered", $"MCP terdaftar untuk {match.DisplayName}. Reload agent sekali.");
            }

            case "revoke_mcp":
            {
                string agentId = GetString(payload, "agent_id") ?? "cursor";
                var targets = McpConfigRegistrar.DetectAgents();
                var match = targets.FirstOrDefault(t => string.Equals(t.AgentId, agentId, StringComparison.OrdinalIgnoreCase));
                if (match is null)
                    return new BridgeResponse(false, "agent_not_found", $"Target agent '{agentId}' tidak dikenal.");

                bool removed = McpConfigRegistrar.UnregisterServer(match.ConfigPath);
                return new BridgeResponse(true, "mcp_revoked", removed ? $"MCP dicabut dari {match.DisplayName}." : "Entri MCP tidak ditemukan.");
            }

            default:
                return new BridgeResponse(true, req.ActionId, $"Action '{req.ActionId}' accepted.");
        }
    }

    private BridgeResponse LoadSchemaResponse(string schemaId, string message = "OK")
    {
        try
        {
            var schema = _schemaLoader.LoadSchema(schemaId);
            var context = BuildContextForSchema(schemaId);
            return new BridgeResponse(true, "schema_loaded", message, schema, CloseOverlay: false, Context: context);
        }
        catch (SchemaIntegrityException ex)
        {
            return new BridgeResponse(false, "schema_integrity_error", ex.Message);
        }
    }

    public Dictionary<string, object?> BuildContextForSchema(string schemaId)
    {
        var session = _getSession();
        if (schemaId == "vault.dashboard")
        {
            int sectionCount = session?.ListSections().Count ?? 0;
            var refs = session?.ListRefs() ?? [];
            int pinnedCount = refs.Count(r => r.AllowedBaseUrls.Count > 0);
            int pendingHitl = _approvalManager.PendingCount;
            string vaultState = session is null
                ? "Belum Dibuat"
                : (session.IsUnlocked ? "Terbuka (AES-256-GCM)" : "Terkunci");

            string summary = refs.Count == 0
                ? $"Status: {vaultState} | Section: {sectionCount} | Rahasia: 0 | HITL Pending: {pendingHitl}\nBelum ada rahasia tersimpan. Klik '+ Tambah Rahasia' untuk mulai."
                : $"Status: {vaultState} | Section: {sectionCount} | Rahasia: {refs.Count} (URL-Pinned: {pinnedCount}) | HITL Pending: {pendingHitl}\n" +
                  string.Join("\n", refs.Take(8).Select(r => $"• {r.Handle} ({r.Kind})"));

            return new Dictionary<string, object?>
            {
                ["proxy_status"] = "API & MCP Proxy Aktif — Named Pipe + 127.0.0.1:8255 (Zero-Exposure)",
                ["stats_summary"] = summary
            };
        }

        if (schemaId == "settings.mcp_connect")
        {
            var agents = McpConfigRegistrar.DetectAgents();
            string detected = string.Join("\n", agents.Select(a =>
                $"{(a.Detected ? "✓" : "○")} {a.DisplayName} — {a.ConfigPath}"));
            return new Dictionary<string, object?>
            {
                ["detected_summary"] = string.IsNullOrEmpty(detected) ? "Tidak ada agent terdeteksi." : detected
            };
        }

        if (schemaId == "settings.security")
        {
            var manifest = _schemaLoader.LoadAndVerifyManifest();
            return new Dictionary<string, object?>
            {
                ["activation_status"] = "Teraktivasi (DPAPI lokal — siap offline)",
                ["schema_pack_version"] = manifest.SchemaPackVersion
            };
        }

        if (schemaId == "auth.first_run")
        {
            return new Dictionary<string, object?>
            {
                ["ecosystem_summary"] = "locomo.id (aktivasi & registry) + locomo.agent (opsional) + keylocker-desktop (brankas 100% lokal)"
            };
        }

        if (schemaId == "auth.login")
        {
            return new Dictionary<string, object?>
            {
                ["status_note"] = session is null
                    ? "Belum ada brankas lokal."
                    : (session.IsUnlocked ? "Brankas terbuka." : "Teraktivasi — masukkan Master Passphrase atau Windows Hello.")
            };
        }

        return [];
    }

    private static string? GetString(Dictionary<string, object?>? dict, string key)
    {
        if (dict is null || !dict.TryGetValue(key, out var val) || val is null)
            return null;
        return val is JsonElement el
            ? (el.ValueKind == JsonValueKind.String ? el.GetString() : el.ToString())
            : val.ToString();
    }

    private static bool GetBool(Dictionary<string, object?>? dict, string key)
    {
        if (dict is null || !dict.TryGetValue(key, out var val) || val is null)
            return false;
        if (val is bool b) return b;
        if (val is JsonElement el)
        {
            if (el.ValueKind == JsonValueKind.True) return true;
            if (el.ValueKind == JsonValueKind.False) return false;
            return string.Equals(el.GetString(), "true", StringComparison.OrdinalIgnoreCase);
        }
        return string.Equals(val.ToString(), "true", StringComparison.OrdinalIgnoreCase);
    }
}
