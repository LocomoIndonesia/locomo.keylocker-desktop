using System.IO;
using System.Threading;
using System.Windows;
using LocomoKeyLocker.Core.UiSchemas;
using LocomoKeyLocker.Desktop.Services;
using LocomoKeyLocker.Desktop.UI;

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
                ["vault_locked"] = false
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
        _trayManager?.UpdateStatus("Locked (Panic Lock)", isUnlocked: false, pendingHitl: 0);
        ShowMainSchema("auth.login", new Dictionary<string, object?> { ["status_note"] = "Vault locked by Panic Lock." });
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _trayManager?.Dispose();
        if (_ownsMutex && _instanceMutex is not null)
        {
            try
            {
                _instanceMutex.ReleaseMutex();
            }
            catch (ApplicationException) { }
        }
        _instanceMutex?.Dispose();
        base.OnExit(e);
    }
}
