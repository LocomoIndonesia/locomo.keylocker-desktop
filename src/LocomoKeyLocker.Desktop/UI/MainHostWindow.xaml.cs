using System.ComponentModel;
using System.IO;
using System.Text.Json;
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
    private readonly SchemaLoader _schemaLoader;
    private readonly DesktopBridgeRouter _bridgeRouter;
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
        await Browser.EnsureCoreWebView2Async();
        string webUiDir = Path.Combine(AppContext.BaseDirectory, "WebUi");
        Browser.CoreWebView2.SetVirtualHostNameToFolderMapping(
            VirtualHost, webUiDir, CoreWebView2HostResourceAccessKind.DenyCors);
        Browser.CoreWebView2.Settings.AreDevToolsEnabled = false;
        Browser.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
        Browser.CoreWebView2.WebMessageReceived += OnWebMessageReceived;
        Browser.Source = new Uri($"https://{VirtualHost}/index.html");
        _wvReady = true;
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

    private void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        var resp = _bridgeRouter.HandleMessage(e.WebMessageAsJson);
        Browser.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new
        {
            type = "bridge_response",
            ok = resp.Ok,
            evt = resp.Event,
            message = resp.Message,
            schema = resp.Schema
        }));
    }
}
