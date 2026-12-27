using System.ComponentModel;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Windows;
using System.Windows.Interop;
using LocomoKeyLocker.Core.UiSchemas;
using LocomoKeyLocker.Desktop.Services;
using LocomoKeyLocker.Windows;
using Microsoft.Web.WebView2.Core;

namespace LocomoKeyLocker.Desktop.UI;

public partial class MainHostWindow : Window
{
    private const string VirtualHost = "keylocker.local";
    private const string VirtualOriginPrefix = "https://keylocker.local/";
    private readonly SchemaLoader _schemaLoader;
    private readonly DesktopBridgeRouter _bridgeRouter;
    private readonly SemaphoreSlim _initLock = new(1, 1);
    private TaskCompletionSource<bool>? _navTcs;
    private bool _allowClose;
    private bool _wvReady;

    public MainHostWindow(SchemaLoader schemaLoader, DesktopBridgeRouter bridgeRouter)
    {
        InitializeComponent();
        _schemaLoader = schemaLoader;
        _bridgeRouter = bridgeRouter;
        Loaded += OnLoadedAsync;
        SourceInitialized += (_, _) =>
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            CaptureProtection.EnableExcludeFromCapture(hwnd);
        };
    }

    public void ForceClose()
    {
        _allowClose = true;
        Close();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnClosing(e);
    }

    private async void OnLoadedAsync(object sender, RoutedEventArgs e)
    {
        await EnsureWebViewReadyAsync();
    }

    private async Task EnsureWebViewReadyAsync()
    {
        if (_wvReady)
            return;

        await _initLock.WaitAsync();
        try
        {
            if (_wvReady)
                return;

            await Browser.EnsureCoreWebView2Async();
            string webUiDir = Path.Combine(AppContext.BaseDirectory, "WebUi");
            Browser.CoreWebView2.SetVirtualHostNameToFolderMapping(
                VirtualHost, webUiDir, CoreWebView2HostResourceAccessKind.DenyCors);
            Browser.CoreWebView2.Settings.AreDevToolsEnabled = false;
            Browser.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;

            Browser.CoreWebView2.NavigationStarting += (_, args) =>
            {
                if (!args.Uri.StartsWith(VirtualOriginPrefix, StringComparison.OrdinalIgnoreCase))
                    args.Cancel = true;
            };
            Browser.CoreWebView2.NewWindowRequested += (_, args) => args.Handled = true;
            Browser.CoreWebView2.WebMessageReceived += OnWebMessageReceived;

            _navTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            Browser.CoreWebView2.NavigationCompleted += (_, args) =>
            {
                _navTcs?.TrySetResult(args.IsSuccess);
            };
            Browser.Source = new Uri($"{VirtualOriginPrefix}index.html");
            await _navTcs.Task.WaitAsync(TimeSpan.FromSeconds(15));
            _wvReady = true;
        }
        finally
        {
            _initLock.Release();
        }
    }

    public async Task RenderSchemaAsync(string schemaId, Dictionary<string, object?>? context = null)
    {
        await EnsureWebViewReadyAsync();
        var schema = _schemaLoader.LoadSchema(schemaId);
        var envelope = new
        {
            type = "render_schema",
            schema,
            context = context ?? [],
            click_guard_ms = schema.Window.ClickGuardMs
        };
        Browser.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(envelope));
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (!e.Source.StartsWith(VirtualOriginPrefix, StringComparison.OrdinalIgnoreCase))
            return;

        try
        {
            var resp = await _bridgeRouter.HandleMessageAsync(e.WebMessageAsJson);
            Browser.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new
            {
                type = "bridge_response",
                ok = resp.Ok,
                evt = resp.Event,
                message = resp.Message,
                schema = resp.Schema,
                context = resp.Context ?? []
            }));
        }
        catch (Exception ex)
        {
            Browser.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new
            {
                type = "bridge_response",
                ok = false,
                evt = "internal_error",
                message = $"Terjadi kesalahan internal ({ex.GetType().Name})."
            }));
        }
    }
}
