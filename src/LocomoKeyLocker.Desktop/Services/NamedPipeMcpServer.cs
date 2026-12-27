using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using LocomoKeyLocker.Core.Mcp;

namespace LocomoKeyLocker.Desktop.Services;

/// <summary>
/// Named Pipe MCP server (\\.\pipe\locomo-keylocker) restricted to the current Windows user ACL.
/// Enforces a 1 MiB frame cap and zero open TCP ports; pairs with lkl-mcp.exe stdio shim.
/// </summary>
public sealed class NamedPipeMcpServer : IDisposable
{
    public const string PipeName = "locomo-keylocker";
    public const int MaxMessageChars = 1024 * 1024; // 1 MiB cap against DoS
    private readonly McpJsonRpcRouter _router;
    private readonly CancellationTokenSource _cts = new();
    private Task? _loopTask;

    public NamedPipeMcpServer(McpJsonRpcRouter router)
    {
        _router = router;
    }

    public void Start()
    {
        _loopTask = Task.Run(() => ListenLoopAsync(_cts.Token));
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                var pipeSecurity = new PipeSecurity();
                var currentUser = WindowsIdentity.GetCurrent().User;
                if (currentUser is not null)
                {
                    pipeSecurity.AddAccessRule(new PipeAccessRule(
                        currentUser,
                        PipeAccessRights.ReadWrite | PipeAccessRights.CreateNewInstance,
                        AccessControlType.Allow));
                }

                server = NamedPipeServerStreamAcl.Create(
                    PipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 65536,
                    outBufferSize: 65536,
                    pipeSecurity);

                await server.WaitForConnectionAsync(ct).ConfigureAwait(false);
                var connected = server;
                server = null;
                _ = Task.Run(() => HandleClientAsync(connected, ct), ct);
            }
            catch (OperationCanceledException)
            {
                server?.Dispose();
                break;
            }
            catch
            {
                server?.Dispose();
                await Task.Delay(250, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using (pipe)
        {
            var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
            using var reader = new StreamReader(pipe, utf8NoBom, leaveOpen: true);
            using var writer = new StreamWriter(pipe, utf8NoBom, leaveOpen: true) { AutoFlush = true };

            string? line = await ReadBoundedLineAsync(reader, MaxMessageChars, ct).ConfigureAwait(false);
            if (line is null)
                return;

            if (line.Length > MaxMessageChars)
            {
                await writer.WriteLineAsync("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Request exceeds 1 MiB limit\"}}").ConfigureAwait(false);
                return;
            }

            if (string.IsNullOrWhiteSpace(line))
                return;

            string response = await _router.HandleJsonRpcAsync(
                line,
                boundAgentLabel: "stdio-current-user",
                ct: ct).ConfigureAwait(false);
            if (!string.IsNullOrEmpty(response))
                await writer.WriteLineAsync(response).ConfigureAwait(false);
        }
    }

    private static async Task<string?> ReadBoundedLineAsync(StreamReader reader, int maxChars, CancellationToken ct)
    {
        var sb = new StringBuilder();
        char[] ch = new char[1];
        while (true)
        {
            int read = await reader.ReadAsync(ch.AsMemory(0, 1), ct).ConfigureAwait(false);
            if (read == 0)
                return sb.Length == 0 ? null : sb.ToString();
            if (ch[0] == '\n')
                return sb.ToString().TrimEnd('\r');
            sb.Append(ch[0]);
            if (sb.Length > maxChars)
                return sb.ToString();
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _loopTask?.Wait(TimeSpan.FromSeconds(2)); } catch { }
        _cts.Dispose();
    }
}
