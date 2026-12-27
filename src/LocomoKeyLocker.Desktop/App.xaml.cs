using System.IO;
using System.Threading;
using System.Windows;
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
    private DesktopBridgeRouter? _bridgeRouter;
    private VaultSession? _vaultSession;
    private SecretHttpProxy? _httpProxy;
    private ApprovalManager? _approvalManager;
    private NamedPipeMcpServer? _pipeServer;
    private EmbeddedKestrelMcpHost? _kestrelHost;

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
        if (File.Exists(vaultPath))
        {
            _vaultSession = VaultSession.OpenLocked(vaultPath);
        }

        _approvalManager = new ApprovalManager(req =>
        {
            Dispatcher.InvokeAsync(() =>
            {
                _trayManager?.UpdateStatus("Approval Pending", _vaultSession?.IsUnlocked ?? false, _approvalManager?.PendingCount ?? 1);
                ShowFloatingSchema("hitl.on_demand", new Dictionary<string, object?>
                {
                    ["actor_agent"] = req.ActorAgent,
                    ["target_handle"] = req.TargetHandle,
                    ["command_preview"] = req.CommandPreview,
                    ["script_sha256"] = req.ScriptSha256 ?? "-",
                    ["vault_locked"] = !(_vaultSession?.IsUnlocked ?? false)
                });
            });
        });

        _httpProxy = new SecretHttpProxy();
        var upstreamMcpProxy = new UpstreamMcpProxy(_httpProxy);
        var mcpRouter = new McpJsonRpcRouter(_vaultSession, _httpProxy, upstreamMcpProxy, _approvalManager);

        _pipeServer = new NamedPipeMcpServer(mcpRouter);
        _pipeServer.Start();

        _kestrelHost = new EmbeddedKestrelMcpHost(mcpRouter, tokenLookup: _ => null, EmbeddedKestrelMcpHost.DefaultPort);
        _ = Task.Run(async () =>
        {
            try { await _kestrelHost.StartAsync(); } catch { /* port busy or unavailable */ }
        });

        _bridgeRouter = new DesktopBridgeRouter(_schemaLoader);
        _mainWindow = new MainHostWindow(_schemaLoader, _bridgeRouter);
        _floatingWindow = new FloatingHostWindow(_schemaLoader, _bridgeRouter);

        _trayManager = new TrayIconManager(
            onOpenDashboard: () => ShowMainSchema("vault.dashboard"),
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
            ShowMainSchema("vault.dashboard");
        }
    }

    private void ShowMainSchema(string schemaId, Dictionary<string, object?>? context = null)
    {
        if (_mainWindow is null)
            return;
        _mainWindow.Show();
        _mainWindow.Activate();
        _ = _mainWindow.RenderSchemaAsync(schemaId, context);
    }

    private void ShowFloatingSchema(string schemaId, Dictionary<string, object?>? context = null)
    {
        if (_floatingWindow is null)
            return;
        _floatingWindow.Show();
        _floatingWindow.Activate();
        _ = _floatingWindow.RenderSchemaAsync(schemaId, context);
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
