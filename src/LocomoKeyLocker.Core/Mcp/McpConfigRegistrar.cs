using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LocomoKeyLocker.Core.Mcp;

public sealed record AgentConfigTarget(string AgentId, string DisplayName, string ConfigPath, bool Detected);

/// <summary>
/// 1-Click [ Register MCP ] helper: auto-detects installed AI coding agents,
/// creates a .bak backup before editing, and safely merges only the "locomo-keylocker" entry
/// pointing to lkl-mcp.exe (zero plaintext tokens in IDE configs!).
/// </summary>
public static class McpConfigRegistrar
{
    public const string ServerKey = "locomo-keylocker";

    public static IReadOnlyList<AgentConfigTarget> DetectAgents(string? userProfileDir = null)
    {
        string home = userProfileDir ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var candidates = new (string Id, string Name, string MarkerDir, string ConfigRel)[]
        {
            ("cursor", "Cursor", Path.Combine(home, ".cursor"), Path.Combine(".cursor", "mcp.json")),
            ("antigravity", "Antigravity / Gemini", Path.Combine(home, ".gemini"), Path.Combine(".gemini", "antigravity", "mcp_config.json")),
            ("claude", "Claude Code", Path.Combine(home, ".claude"), Path.Combine(".claude", "mcp.json")),
            ("opencode", "OpenCode", Path.Combine(home, ".config", "opencode"), Path.Combine(".config", "opencode", "mcp.json"))
        };

        return candidates
            .Select(c => new AgentConfigTarget(c.Id, c.Name, Path.Combine(home, c.ConfigRel), Directory.Exists(c.MarkerDir)))
            .ToList();
    }

    public static void RegisterStdioServer(string configPath, string shimExecutablePath)
    {
        string? dir = Path.GetDirectoryName(configPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        JsonObject root = [];
        if (File.Exists(configPath))
        {
            string bakPath = $"{configPath}.bak";
            File.Copy(configPath, bakPath, overwrite: true);

            string existing = File.ReadAllText(configPath, Encoding.UTF8);
            if (!string.IsNullOrWhiteSpace(existing))
            {
                root = JsonNode.Parse(existing)?.AsObject() ?? [];
            }
        }

        if (root["mcpServers"] is not JsonObject servers)
        {
            servers = [];
            root["mcpServers"] = servers;
        }

        servers[ServerKey] = new JsonObject
        {
            ["command"] = shimExecutablePath,
            ["args"] = new JsonArray()
        };

        string tmp = $"{configPath}.tmp.{Guid.NewGuid():N}";
        string output = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n";
        File.WriteAllText(tmp, output, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        if (File.Exists(configPath))
            File.Replace(tmp, configPath, destinationBackupFileName: null, ignoreMetadataErrors: true);
        else
            File.Move(tmp, configPath);
    }

    public static bool UnregisterServer(string configPath)
    {
        if (!File.Exists(configPath))
            return false;

        string existing = File.ReadAllText(configPath, Encoding.UTF8);
        var root = JsonNode.Parse(existing)?.AsObject();
        if (root?["mcpServers"] is not JsonObject servers || !servers.ContainsKey(ServerKey))
            return false;

        File.Copy(configPath, $"{configPath}.bak", overwrite: true);
        servers.Remove(ServerKey);

        string tmp = $"{configPath}.tmp.{Guid.NewGuid():N}";
        File.WriteAllText(tmp, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n",
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Replace(tmp, configPath, destinationBackupFileName: null, ignoreMetadataErrors: true);
        return true;
    }
}
