using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LocomoKeyLocker.Core.Mcp;

public sealed record AgentConfigTarget(string AgentId, string DisplayName, string ConfigPath, bool Detected);

/// <summary>
/// 1-Click [ Register MCP ] helper: auto-detects installed AI coding agents,
/// preserves original .bak backup before editing, handles corrupt JSON cleanly,
/// and safely merges only the "locomo-keylocker" entry pointing to lkl-mcp.exe.
/// </summary>
public static class McpConfigRegistrar
{
    public const string ServerKey = "locomo-keylocker";

    public static IReadOnlyList<AgentConfigTarget> DetectAgents(string? userProfileDir = null)
    {
        string home = userProfileDir ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var candidates = new (string Id, string Name, string MarkerDir, string ConfigRel)[]
        {
            ("antigravity", "Antigravity / Gemini", Path.Combine(home, ".gemini", "antigravity"), Path.Combine(".gemini", "antigravity", "mcp_config.json")),
            ("antigravity-ide", "Antigravity IDE", Path.Combine(home, ".gemini", "antigravity-ide"), Path.Combine(".gemini", "antigravity-ide", "mcp_config.json")),
            ("cursor", "Cursor", Path.Combine(home, ".cursor"), Path.Combine(".cursor", "mcp.json")),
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
            string existing = File.ReadAllText(configPath, Encoding.UTF8);
            if (!string.IsNullOrWhiteSpace(existing))
            {
                try
                {
                    root = JsonNode.Parse(existing)?.AsObject()
                        ?? throw new InvalidDataException($"MCP config '{configPath}' is not a valid JSON object.");
                }
                catch (Exception ex) when (ex is JsonException or InvalidOperationException)
                {
                    throw new InvalidDataException($"MCP config '{configPath}' contains invalid JSON or unsupported syntax: {ex.Message}", ex);
                }
            }

            string bakPath = $"{configPath}.bak";
            if (!File.Exists(bakPath))
                File.Copy(configPath, bakPath, overwrite: false);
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

        WriteAtomicUtf8(configPath, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
    }

    public static bool UnregisterServer(string configPath)
    {
        if (!File.Exists(configPath))
            return false;

        string existing = File.ReadAllText(configPath, Encoding.UTF8);
        JsonObject? root;
        try
        {
            root = JsonNode.Parse(existing)?.AsObject();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            throw new InvalidDataException($"MCP config '{configPath}' contains invalid JSON: {ex.Message}", ex);
        }

        if (root?["mcpServers"] is not JsonObject servers || !servers.ContainsKey(ServerKey))
            return false;

        string bakPath = $"{configPath}.bak";
        if (!File.Exists(bakPath))
            File.Copy(configPath, bakPath, overwrite: false);

        servers.Remove(ServerKey);
        WriteAtomicUtf8(configPath, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
        return true;
    }

    private static void WriteAtomicUtf8(string path, string content)
    {
        string tmp = $"{path}.tmp.{Guid.NewGuid():N}";
        try
        {
            File.WriteAllText(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (File.Exists(path))
                File.Replace(tmp, path, destinationBackupFileName: null, ignoreMetadataErrors: true);
            else
                File.Move(tmp, path);
        }
        catch
        {
            try
            {
                if (File.Exists(tmp))
                    File.Delete(tmp);
            }
            catch { }
            throw;
        }
    }
}
