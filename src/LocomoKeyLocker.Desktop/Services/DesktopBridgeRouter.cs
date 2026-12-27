using LocomoKeyLocker.Core.Desktop;

namespace LocomoKeyLocker.Desktop.Services;

/// <summary>
/// Thin WPF adapter delegating WebView2 PostWebMessageAsJson payloads to Core BridgeActionHandler.
/// </summary>
public sealed class DesktopBridgeRouter
{
    private readonly BridgeActionHandler _handler;

    public DesktopBridgeRouter(BridgeActionHandler handler)
    {
        _handler = handler;
    }

    public Task<BridgeResponse> HandleMessageAsync(string rawJson, CancellationToken ct = default)
        => _handler.HandleMessageAsync(rawJson, ct);
}
