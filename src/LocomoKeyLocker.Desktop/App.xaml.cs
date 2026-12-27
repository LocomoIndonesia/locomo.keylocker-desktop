using System.IO;
using System.Threading;
using System.Windows;
using LocomoKeyLocker.Core.Auth;
using LocomoKeyLocker.Core.Desktop;
using LocomoKeyLocker.Core.Hitl;
using LocomoKeyLocker.Core.Mcp;
using LocomoKeyLocker.Core.Proxy;
using LocomoKeyLocker.Core.UiSchemas;
using LocomoKeyLocker.Core.Vault;
using LocomoKeyLocker.Desktop.Services;
using LocomoKeyLocker.Desktop.UI;
using LocomoKeyLocker.Windows;

namespace LocomoKeyLocker.Desktop;

public partial class App : Application
{
    private const string SingleInstanceMutexName = @"Local\LocomoKeyLockerDesktop.SingleInstance";
    private Mutex? _instanceMutex;
    private bool _ownsMutex;
    private TrayIconManager? _trayManager;
    private MainHostWindow? _mainWindow;
    private FloatingHostWindow? _floatingWindow;
    private SchemaLoader? _schemaLoader;
    private BridgeActionHandler? _bridgeHandler;
    private DesktopBridgeRouter? _bridgeRouter;
    private VaultSession? _vaultSession;
    private SecretHttpProxy? _httpProxy;
    private ApprovalManager? _approvalManager;
    private NamedPipeMcpServer? _pipeServer;
    private EmbeddedKestrelMcpHost? _kestrelHost;
    private string? _lastKestrelError;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _instanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out bool createdNew);
        _ownsMutex = createdNew;
        if (!createdNew)
        {
            Shutdown(0);
            return;
        }

        string schemasDir = Path.Combine(AppContext.BaseDirectory, "ui-schemas");
        _schemaLoader = new SchemaLoader(schemasDir);
        _schemaLoader.LoadAndVerifyManifest();

        string vaultPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Locomo",
            "KeyLockerDesktop",
            "vault.lklvault");
        string shimExePath = Path.Combine(AppContext.BaseDirectory, "lkl-mcp.exe");

        if (File.Exists(vaultPath))
        {
            _vaultSession = VaultSession.OpenLocked(vaultPath);
        }

        var tokenStore = new DpapiTokenStore();

        _approvalManager = new ApprovalManager(req =>
        {
            Dispatcher.InvokeAsync(() =>
            {
                _trayManager?.UpdateStatus("Approval Pending", _vaultSession?.IsUnlocked ?? false, _approvalManager?.PendingCount ?? 1);
                string schemaId = string.Equals(req.ActionType, "REGISTER_ITEM", StringComparison.OrdinalIgnoreCase)
                    ? "hitl.register_item"
                    : "hitl.on_demand";
                bool isLocked = !(_vaultSession?.IsUnlocked ?? false);
                ShowFloatingSchema(schemaId, new Dictionary<string, object?>
                {
                    ["approval_id"] = req.ApprovalId,
                    ["actor_agent"] = req.ActorAgent,
                    ["target_handle"] = req.TargetHandle,
                    ["handle"] = req.TargetHandle,
                    ["command_preview"] = req.CommandPreview,
                    ["script_sha256"] = req.ScriptSha256 ?? "-",
                    ["vault_locked"] = isLocked,
                    ["vault_status"] = isLocked
                        ? "Terkunci — isi Master Passphrase di bawah untuk simpan"
                        : "Terbuka (AES-256-GCM)"
                });
            });
        });

        _httpProxy = new SecretHttpProxy();
        var upstreamMcpProxy = new UpstreamMcpProxy(_httpProxy);
        var mcpRouter = new McpJsonRpcRouter(() => _vaultSession, _httpProxy, upstreamMcpProxy, _approvalManager);

        _pipeServer = new NamedPipeMcpServer(mcpRouter);
        _pipeServer.Start();

        _kestrelHost = new EmbeddedKestrelMcpHost(mcpRouter, tokenLookup: _ => null, EmbeddedKestrelMcpHost.DefaultPort);
        _ = Task.Run(async () =>
        {
            try { await _kestrelHost.StartAsync(); }
            catch (Exception ex) { _lastKestrelError = ex.GetType().Name; }
        });

        var bridgeHandler = new BridgeActionHandler(
            schemaLoader: _schemaLoader,
            activationClient: new LocalStubActivationClient(),
            approvalManager: _approvalManager,
            getSession: () => _vaultSession,
            setSession: s => _vaultSession = s,
            vaultPath: vaultPath,
            shimExePath: shimExePath,
            saveActivationToken: (name, tok) => tokenStore.SaveToken(name, tok),
            verifyWindowsHello: () => WindowsHelloService.RequestVerificationAsync("Konfirmasi identitas untuk membuka Locomo KeyLocker"),
            onClearClipboard: () => ClipboardGuard.ClearIfOwned());

        _bridgeHandler = bridgeHandler;
        _bridgeRouter = new DesktopBridgeRouter(bridgeHandler);
        _mainWindow = new MainHostWindow(_schemaLoader, _bridgeRouter);
        _floatingWindow = new FloatingHostWindow(_schemaLoader, _bridgeRouter);

        _trayManager = new TrayIconManager(
            onOpenDashboard: () => ShowMainSchema(_vaultSession is null ? "auth.first_run" : (_vaultSession.IsUnlocked ? "vault.dashboard" : "auth.login")),
            onOpenQuickSearch: () => ShowFloatingSchema("vault.quick_search"),
            onShowHitlDemo: () => ShowFloatingSchema("hitl.on_demand", new Dictionary<string, object?>
            {
                ["actor_agent"] = "antigravity",
                ["target_handle"] = "lkl://demo/prod-web",
                ["command_preview"] = "upload .env (template .env.example)",
                ["script_sha256"] = "e3b0c44298fc1c14",
                ["vault_locked"] = !(_vaultSession?.IsUnlocked ?? false)
            }),
            onPanicLock: HandlePanicLock,
            onExit: () =>
            {
                _trayManager?.Dispose();
                _mainWindow?.ForceClose();
                _floatingWindow?.ForceClose();
                Shutdown(0);
            });

        bool startInTray = e.Args.Any(a => string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase));
        if (!startInTray)
        {
            if (_vaultSession is null)
            {
                ShowMainSchema("auth.first_run", new Dictionary<string, object?>
                {
                    ["ecosystem_summary"] = "locomo.id (aktivasi & registry) + locomo.agent (opsional) + keylocker-desktop (brankas 100% lokal)"
                });
            }
            else
            {
                ShowMainSchema("auth.login", new Dictionary<string, object?>
                {
                    ["status_note"] = "Teraktivasi — masukkan Master Passphrase atau Windows Hello."
                });
            }
        }
    }

    private Dictionary<string, object?> MergeWithLiveContext(string schemaId, Dictionary<string, object?>? overrides)
    {
        var merged = _bridgeHandler?.BuildContextForSchema(schemaId) ?? new Dictionary<string, object?>();
        if (overrides is not null)
        {
            foreach (var kv in overrides)
                merged[kv.Key] = kv.Value;
        }
        return merged;
    }

    private void ShowMainSchema(string schemaId, Dictionary<string, object?>? context = null)
    {
        if (_mainWindow is null)
            return;
        _mainWindow.Show();
        _mainWindow.Activate();
        _ = _mainWindow.RenderSchemaAsync(schemaId, MergeWithLiveContext(schemaId, context));
    }

    private void ShowFloatingSchema(string schemaId, Dictionary<string, object?>? context = null)
    {
        if (_floatingWindow is null)
            return;
        _floatingWindow.Show();
        _floatingWindow.Activate();
        _ = _floatingWindow.RenderSchemaAsync(schemaId, MergeWithLiveContext(schemaId, context));
    }

    private void HandlePanicLock()
    {
        _vaultSession?.Lock();
        ClipboardGuard.ClearIfOwned();
        int revoked = _approvalManager?.RevokeAll() ?? 0;
        _trayManager?.UpdateStatus($"Locked (Panic Lock, {revoked} revoked)", isUnlocked: false, pendingHitl: 0);
        ShowMainSchema("auth.login", new Dictionary<string, object?>
        {
            ["status_note"] = $"Vault locked by Panic Lock ({revoked} pending request revoked)."
        });
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _pipeServer?.Dispose();
        if (_kestrelHost is not null)
        {
            try { _kestrelHost.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(2)); } catch { }
        }
        _httpProxy?.Dispose();
        _vaultSession?.Dispose();
        _trayManager?.Dispose();

        if (_ownsMutex && _instanceMutex is not null)
        {
            try { _instanceMutex.ReleaseMutex(); } catch (ApplicationException) { }
        }
        _instanceMutex?.Dispose();
        base.OnExit(e);
    }
}
