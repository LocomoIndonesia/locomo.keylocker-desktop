using System.Text.Json;

namespace LocomoKeyLocker.Core.Mcp;

/// <summary>
/// Resolves self-reported MCP agent identity & UI capability for UX ROUTING ONLY.
/// SECURITY INVARIANT: Never use this output for authentication, authorization,
/// Base-URL Pinning bypass, or HITL skipping. Use bound_agent_label from verified token instead.
/// </summary>
public sealed record AgentUxProfile(string ReportedAgentName, bool SupportsMcpAppsUi);

public static class AgentIdentityResolver
{
    public const string McpAppsUiExtension = "io.modelcontextprotocol/ui";

    public static AgentUxProfile ResolveForUxRouting(JsonElement? initializeParams, string? userAgent = null, string? explicitHeader = null)
    {
        string reportedName = "unknown-agent";
        bool supportsUi = false;

        if (initializeParams is { ValueKind: JsonValueKind.Object } p)
        {
            if (p.TryGetProperty("capabilities", out var caps) && caps.ValueKind == JsonValueKind.Object)
            {
                if (caps.TryGetProperty("extensions", out var exts) && exts.ValueKind == JsonValueKind.Object &&
                    exts.TryGetProperty(McpAppsUiExtension, out _))
                {
                    supportsUi = true;
                }
                else if (caps.TryGetProperty(McpAppsUiExtension, out _))
                {
                    supportsUi = true;
                }
            }

            if (p.TryGetProperty("clientInfo", out var ci) && ci.ValueKind == JsonValueKind.Object &&
                ci.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String)
            {
                string? raw = nameEl.GetString()?.Trim();
                if (!string.IsNullOrEmpty(raw))
                    reportedName = raw[..Math.Min(64, raw.Length)];
            }
        }

        if (reportedName == "unknown-agent" && !string.IsNullOrWhiteSpace(explicitHeader))
        {
            string h = explicitHeader.Trim();
            reportedName = h[..Math.Min(64, h.Length)];
        }
        else if (reportedName == "unknown-agent" && !string.IsNullOrWhiteSpace(userAgent))
        {
            string ua = userAgent.ToLowerInvariant();
            foreach (var known in new[] { "antigravity", "cursor", "codex", "claude", "opencode", "openclaw", "aider" })
            {
                if (ua.Contains(known, StringComparison.Ordinal))
                {
                    reportedName = known;
                    break;
                }
            }
        }

        if (!supportsUi && reportedName.Contains("antigravity", StringComparison.OrdinalIgnoreCase))
        {
            supportsUi = true;
        }

        return new AgentUxProfile(reportedName, supportsUi);
    }
}
