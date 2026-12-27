using System.Diagnostics;
using System.IO.Pipes;
using System.Text;

namespace LklMcpShim;

/// <summary>
/// Lightweight stdio -> Named Pipe MCP bridge (lkl-mcp.exe).
/// Uses PipeOptions.CurrentUserOnly, bounded 1 MiB response read, and timeout.
/// Auto-launches LocomoKeyLocker.Desktop.exe --tray from its own install directory if not running.
/// </summary>
internal static class Program
{
    private const string PipeName = "locomo-keylocker";
    private const int MaxResponseChars = 1024 * 1024;

    private static async Task<int> Main()
    {
        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        Console.InputEncoding = utf8NoBom;
        Console.OutputEncoding = utf8NoBom;

        string? line;
        while ((line = await Console.In.ReadLineAsync().ConfigureAwait(false)) is not null)
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            bool isNotification = IsJsonRpcNotification(line);
            string response = await ForwardToPipeWithAutoLaunchAsync(line, isNotification).ConfigureAwait(false);
            if (!isNotification && !string.IsNullOrEmpty(response))
            {
                await Console.Out.WriteLineAsync(response).ConfigureAwait(false);
                await Console.Out.FlushAsync().ConfigureAwait(false);
            }
        }

        return 0;
    }

    private static bool IsJsonRpcNotification(string rawJson)
    {
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            if (root.ValueKind != System.Text.Json.JsonValueKind.Object)
                return false;
            return root.TryGetProperty("method", out _) && !root.TryGetProperty("id", out _);
        }
        catch
        {
            return false;
        }
    }

    private static async Task<string> ForwardToPipeWithAutoLaunchAsync(string jsonRpcLine, bool isNotification)
    {
        try
        {
            return await SendOnceAsync(jsonRpcLine, timeoutMs: 1200, isNotification).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException)
        {
            TryAutoLaunchDesktop();
        }

        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                return await SendOnceAsync(jsonRpcLine, timeoutMs: 1000, isNotification).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is TimeoutException or IOException)
            {
                await Task.Delay(250).ConfigureAwait(false);
            }
        }

        return isNotification
            ? string.Empty
            : "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"locomo.keylocker-desktop pipe unavailable\"}}";
    }

    private static async Task<string> SendOnceAsync(string jsonRpcLine, int timeoutMs, bool isNotification)
    {
        using var client = new NamedPipeClientStream(
            ".",
            PipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await client.ConnectAsync(timeoutMs).ConfigureAwait(false);

        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        using var writer = new StreamWriter(client, utf8NoBom, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(client, utf8NoBom, leaveOpen: true);

        await writer.WriteLineAsync(jsonRpcLine).ConfigureAwait(false);

        using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        var sb = new StringBuilder();
        char[] ch = new char[1];
        while (true)
        {
            int read = await reader.ReadAsync(ch.AsMemory(0, 1), readCts.Token).ConfigureAwait(false);
            if (read == 0)
                break;
            if (ch[0] == '\n')
                break;
            sb.Append(ch[0]);
            if (sb.Length > MaxResponseChars)
                return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"pipe response exceeded 1 MiB cap\"}}";
        }

        string resp = sb.ToString().TrimEnd('\r');
        if (isNotification)
            return string.Empty;
        return string.IsNullOrEmpty(resp)
            ? "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"empty pipe response\"}}"
            : resp;
    }

    private static void TryAutoLaunchDesktop()
    {
        string exePath = Path.Combine(AppContext.BaseDirectory, "LocomoKeyLocker.Desktop.exe");
        if (!File.Exists(exePath))
            return;

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = "--tray",
                UseShellExecute = true,
                WorkingDirectory = AppContext.BaseDirectory
            });
        }
        catch { }
    }
}
