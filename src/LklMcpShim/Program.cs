using System.Diagnostics;
using System.IO.Pipes;
using System.Text;

namespace LklMcpShim;

/// <summary>
/// Lightweight stdio -> Named Pipe MCP bridge (lkl-mcp.exe).
/// Zero TCP ports, zero plaintext tokens in IDE configs.
/// Auto-launches LocomoKeyLocker.Desktop.exe --tray from its own install directory if not running.
/// </summary>
internal static class Program
{
    private const string PipeName = "locomo-keylocker";

    private static async Task<int> Main()
    {
        Console.InputEncoding = Encoding.UTF8;
        Console.OutputEncoding = Encoding.UTF8;

        string? line;
        while ((line = await Console.In.ReadLineAsync().ConfigureAwait(false)) is not null)
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            string response = await ForwardToPipeWithAutoLaunchAsync(line).ConfigureAwait(false);
            await Console.Out.WriteLineAsync(response).ConfigureAwait(false);
            await Console.Out.FlushAsync().ConfigureAwait(false);
        }

        return 0;
    }

    private static async Task<string> ForwardToPipeWithAutoLaunchAsync(string jsonRpcLine)
    {
        try
        {
            return await SendOnceAsync(jsonRpcLine, timeoutMs: 1200).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            TryAutoLaunchDesktop();
        }
        catch (IOException)
        {
            TryAutoLaunchDesktop();
        }

        // Wait up to 5s for desktop Named Pipe to come online
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                return await SendOnceAsync(jsonRpcLine, timeoutMs: 1000).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is TimeoutException or IOException)
            {
                await Task.Delay(250).ConfigureAwait(false);
            }
        }

        return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"locomo.keylocker-desktop pipe unavailable\"}}";
    }

    private static async Task<string> SendOnceAsync(string jsonRpcLine, int timeoutMs)
    {
        using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(timeoutMs).ConfigureAwait(false);

        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        using var writer = new StreamWriter(client, utf8NoBom, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(client, utf8NoBom, leaveOpen: true);

        await writer.WriteLineAsync(jsonRpcLine).ConfigureAwait(false);
        return await reader.ReadLineAsync().ConfigureAwait(false)
            ?? "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"empty pipe response\"}}";
    }

    private static void TryAutoLaunchDesktop()
    {
        // Hardcoded same-directory executable path (cannot be directed to arbitrary binaries by AI)
        string exePath = Path.Combine(AppContext.BaseDirectory, "LocomoKeyLocker.Desktop.exe");
        if (!File.Exists(exePath))
            return;

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = "--tray",
                UseShellExecute = false,
                WorkingDirectory = AppContext.BaseDirectory
            });
        }
        catch { /* surface unavailable error after retry window */ }
    }
}
