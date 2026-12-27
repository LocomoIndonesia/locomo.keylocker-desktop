using System.Text.Json;
using LocomoKeyLocker.Core.Hitl;
using LocomoKeyLocker.Core.Mcp;
using LocomoKeyLocker.Core.Proxy;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class McpRouterAndRegistrarTests
{
    [Fact]
    public async Task Router_DetectsUiCapability_ForUxRoutingOnly()
    {
        using var http = new SecretHttpProxy(skipDnsCheckForUnitTests: true);
        var router = new McpJsonRpcRouter(() => null, http, new UpstreamMcpProxy(http), new ApprovalManager());

        string initResp = await router.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"antigravity"},"capabilities":{"extensions":{"io.modelcontextprotocol/ui":{}}}}}""",
            boundAgentLabel: "verified-token-agent");
        Assert.Contains("locomo-keylocker-desktop", initResp);

        string listResp = await router.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""",
            boundAgentLabel: "verified-token-agent");
        Assert.Contains("ui://keylocker/on-demand.html", listResp);

        string refsResp = await router.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keylocker_list_refs","arguments":{}}}""",
            boundAgentLabel: "verified-token-agent");
        Assert.Contains("vault_loaded", refsResp);
    }

    [Fact]
    public void Registrar_CreatesBackup_AndPreservesExistingServers()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"lkl-mcp-{Guid.NewGuid():N}");
        string cfg = Path.Combine(tempDir, "mcp.json");
        try
        {
            Directory.CreateDirectory(tempDir);
            File.WriteAllText(cfg, """{"mcpServers":{"other":{"command":"other.exe","args":[]}}}""");

            McpConfigRegistrar.RegisterStdioServer(cfg, @"C:\Apps\lkl-mcp.exe");
            Assert.True(File.Exists($"{cfg}.bak"));

            using var doc = JsonDocument.Parse(File.ReadAllText(cfg));
            var servers = doc.RootElement.GetProperty("mcpServers");
            Assert.True(servers.TryGetProperty("other", out _));
            Assert.True(servers.TryGetProperty(McpConfigRegistrar.ServerKey, out var mine));
            Assert.Equal(@"C:\Apps\lkl-mcp.exe", mine.GetProperty("command").GetString());

            Assert.True(McpConfigRegistrar.UnregisterServer(cfg));
            using var afterDoc = JsonDocument.Parse(File.ReadAllText(cfg));
            Assert.True(afterDoc.RootElement.GetProperty("mcpServers").TryGetProperty("other", out _));
            Assert.False(afterDoc.RootElement.GetProperty("mcpServers").TryGetProperty(McpConfigRegistrar.ServerKey, out _));

            // Corrupt JSON must throw InvalidDataException cleanly
            File.WriteAllText(cfg, "{corrupt json");
            Assert.Throws<InvalidDataException>(() => McpConfigRegistrar.RegisterStdioServer(cfg, @"C:\Apps\lkl-mcp.exe"));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task Router_UsesDynamicVaultGetter_AndIsolatesUxProfilesPerAgent()
    {
        using var http = new SecretHttpProxy(skipDnsCheckForUnitTests: true);
        LocomoKeyLocker.Core.Vault.VaultSession? liveSession = null;
        var router = new McpJsonRpcRouter(() => liveSession, http, new UpstreamMcpProxy(http), new ApprovalManager());

        // Init antigravity (UI-capable) vs cursor (standard)
        await router.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"antigravity"}}}""",
            boundAgentLabel: "tok-ag");
        await router.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"clientInfo":{"name":"cursor"}}}""",
            boundAgentLabel: "tok-cur");

        string agTools = await router.HandleJsonRpcAsync("""{"jsonrpc":"2.0","id":3,"method":"tools/list"}""", "tok-ag");
        string curTools = await router.HandleJsonRpcAsync("""{"jsonrpc":"2.0","id":4,"method":"tools/list"}""", "tok-cur");
        Assert.Contains("ui://keylocker/on-demand.html", agTools);
        Assert.DoesNotContain("ui://keylocker/on-demand.html", curTools);

        // Before vault created -> vault_loaded: false
        string before = await router.HandleJsonRpcAsync(
            """{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"keylocker_list_refs","arguments":{}}}""",
            "tok-ag");
        using (var docBefore = JsonDocument.Parse(before))
        {
            string innerText = docBefore.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;
            using var inner = JsonDocument.Parse(innerText);
            Assert.False(inner.RootElement.GetProperty("vault_loaded").GetBoolean());
        }

        // Create vault after router construction -> dynamic getter sees it immediately!
        string tempDir = Path.Combine(Path.GetTempPath(), $"lkl-dyn-{Guid.NewGuid():N}");
        try
        {
            liveSession = LocomoKeyLocker.Core.Vault.VaultSession.CreateNew(
                Path.Combine(tempDir, "v.lklvault"),
                "Dynamic-Test-Pass-2026!",
                new LocomoKeyLocker.Core.Crypto.Argon2Params(1, 8192, 1));
            string after = await router.HandleJsonRpcAsync(
                """{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"keylocker_list_refs","arguments":{}}}""",
                "tok-ag");
            using var docAfter = JsonDocument.Parse(after);
            string innerText = docAfter.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;
            using var inner = JsonDocument.Parse(innerText);
            Assert.True(inner.RootElement.GetProperty("vault_loaded").GetBoolean());
        }
        finally
        {
            liveSession?.Dispose();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }
}
