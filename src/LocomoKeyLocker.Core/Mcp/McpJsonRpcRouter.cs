using System.Collections.Concurrent;
using System.Text.Json;
using LocomoKeyLocker.Core.Hitl;
using LocomoKeyLocker.Core.Proxy;
using LocomoKeyLocker.Core.Vault;

namespace LocomoKeyLocker.Core.Mcp;

/// <summary>
/// Standalone MCP JSON-RPC 2.0 router shared between NamedPipeMcpServer & EmbeddedKestrelMcpHost.
/// Uses Func&lt;VaultSession?&gt; so post-startup vault creation is immediately visible,
/// and isolates UX capability profiles per bound agent label.
/// </summary>
public sealed class McpJsonRpcRouter
{
    public const string ProtocolVersion = "2024-11-05";

    private readonly Func<VaultSession?> _getVaultSession;
    private readonly SecretHttpProxy _httpProxy;
    private readonly UpstreamMcpProxy _upstreamMcpProxy;
    private readonly ApprovalManager _approvalManager;
    private readonly ConcurrentDictionary<string, AgentUxProfile> _uxProfiles = new(StringComparer.Ordinal);

    public McpJsonRpcRouter(
        Func<VaultSession?> getVaultSession,
        SecretHttpProxy httpProxy,
        UpstreamMcpProxy upstreamMcpProxy,
        ApprovalManager approvalManager)
    {
        _getVaultSession = getVaultSession;
        _httpProxy = httpProxy;
        _upstreamMcpProxy = upstreamMcpProxy;
        _approvalManager = approvalManager;
    }

    public McpJsonRpcRouter(
        VaultSession? vaultSession,
        SecretHttpProxy httpProxy,
        UpstreamMcpProxy upstreamMcpProxy,
        ApprovalManager approvalManager)
        : this(() => vaultSession, httpProxy, upstreamMcpProxy, approvalManager)
    {
    }

    public async Task<string> HandleJsonRpcAsync(
        string rawJson,
        string boundAgentLabel,
        string? userAgent = null,
        string? explicitAgentHeader = null,
        CancellationToken ct = default)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(rawJson);
        }
        catch (JsonException)
        {
            return JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0",
                id = (object?)null,
                error = new { code = -32700, message = "Parse error" }
            });
        }

        using (doc)
        {
            var root = doc.RootElement;
            object? reqId = root.TryGetProperty("id", out var idEl) ? idEl.Clone() : null;
            string method = root.TryGetProperty("method", out var mEl) ? mEl.GetString() ?? "" : "";
            JsonElement? paramsEl = root.TryGetProperty("params", out var pEl) ? pEl : null;

            if (method == "initialize")
            {
                _uxProfiles[boundAgentLabel] = AgentIdentityResolver.ResolveForUxRouting(paramsEl, userAgent, explicitAgentHeader);
                return JsonSerializer.Serialize(new
                {
                    jsonrpc = "2.0",
                    id = reqId,
                    result = new
                    {
                        protocolVersion = ProtocolVersion,
                        capabilities = new { tools = new { } },
                        serverInfo = new { name = "locomo-keylocker-desktop", version = "1.0.0" }
                    }
                });
            }

            if (method == "notifications/initialized")
            {
                return JsonSerializer.Serialize(new { ok = true });
            }

            var uxProfile = _uxProfiles.TryGetValue(boundAgentLabel, out var prof)
                ? prof
                : new AgentUxProfile("unknown-agent", false);

            if (method == "tools/list")
            {
                return JsonSerializer.Serialize(new
                {
                    jsonrpc = "2.0",
                    id = reqId,
                    result = new { tools = BuildToolList(uxProfile.SupportsMcpAppsUi) }
                });
            }

            if (method == "tools/call")
            {
                if (paramsEl is null || paramsEl.Value.ValueKind != JsonValueKind.Object)
                {
                    return JsonSerializer.Serialize(new
                    {
                        jsonrpc = "2.0",
                        id = reqId,
                        error = new { code = -32602, message = "Invalid params" }
                    });
                }

                string toolName = paramsEl.Value.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? "" : "";
                JsonElement args = paramsEl.Value.TryGetProperty("arguments", out var aEl) ? aEl : default;

                var (isError, payload) = await DispatchToolAsync(toolName, args, boundAgentLabel, uxProfile, ct).ConfigureAwait(false);
                return JsonSerializer.Serialize(new
                {
                    jsonrpc = "2.0",
                    id = reqId,
                    result = new
                    {
                        content = new[] { new { type = "text", text = JsonSerializer.Serialize(payload) } },
                        isError
                    }
                });
            }

            return JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0",
                id = reqId,
                error = new { code = -32601, message = $"Method not found: {method}" }
            });
        }
    }

    private object[] BuildToolList(bool includeUiMeta)
    {
        object? uiMeta = includeUiMeta
            ? new { ui = new { resourceUri = "ui://keylocker/on-demand.html" } }
            : null;

        return
        [
            new
            {
                name = "keylocker_list_refs",
                description = "List authorized symbolic secret handles & pinned base URLs (0 bytes plaintext).",
                inputSchema = new { type = "object", properties = new { section_id = new { type = "string" } } }
            },
            new
            {
                name = "keylocker_http_proxy",
                description = "Call a REST API via mandatory Base-URL Pinning with in-RAM auth injection & DLP scrubbing.",
                _meta = uiMeta,
                inputSchema = new
                {
                    type = "object",
                    properties = new
                    {
                        secret_handle = new { type = "string" },
                        url = new { type = "string" },
                        method = new { type = "string", @default = "GET" },
                        secret_field = new { type = "string", @default = "api_key" },
                        auth_scheme = new { type = "string", @default = "bearer" },
                        auth_header_name = new { type = "string", @default = "Authorization" },
                        body = new { type = "string" }
                    },
                    required = new[] { "secret_handle", "url" }
                }
            },
            new
            {
                name = "keylocker_mcp_proxy",
                description = "Call a tool on a pinned upstream MCP server (e.g. https://locomo.id/mcp) without storing keys in IDE config.",
                _meta = uiMeta,
                inputSchema = new
                {
                    type = "object",
                    properties = new
                    {
                        secret_handle = new { type = "string" },
                        endpoint_url = new { type = "string" },
                        tool_name = new { type = "string" },
                        arguments = new { type = "object" },
                        secret_field = new { type = "string", @default = "api_key" },
                        auth_scheme = new { type = "string", @default = "header" },
                        auth_header_name = new { type = "string", @default = "X-API-Key" }
                    },
                    required = new[] { "secret_handle", "endpoint_url", "tool_name" }
                }
            },
            new
            {
                name = "keylocker_register_item",
                description = "Request user to register a new secret/config item via the desktop On-the-Fly floating form (no plaintext values sent from AI).",
                _meta = uiMeta,
                inputSchema = new
                {
                    type = "object",
                    properties = new
                    {
                        category = new { type = "string", @default = "ftp" },
                        suggested_name = new { type = "string" },
                        suggested_handle = new { type = "string" },
                        required_keys = new { type = "array", items = new { type = "string" } }
                    },
                    required = new[] { "category", "suggested_name" }
                }
            },
            new
            {
                name = "keylocker_request_approval",
                description = "Trigger floating Always-On-Top HITL approval card on desktop.",
                _meta = uiMeta,
                inputSchema = new
                {
                    type = "object",
                    properties = new
                    {
                        action_type = new { type = "string" },
                        target_handle = new { type = "string" },
                        command_preview = new { type = "string" },
                        script_sha256 = new { type = "string" }
                    },
                    required = new[] { "action_type", "target_handle", "command_preview" }
                }
            }
        ];
    }

    private async Task<(bool IsError, object Payload)> DispatchToolAsync(
        string toolName,
        JsonElement args,
        string boundAgentLabel,
        AgentUxProfile uxProfile,
        CancellationToken ct)
    {
        var vaultSession = _getVaultSession();

        if (toolName == "keylocker_list_refs")
        {
            if (vaultSession is null)
                return (false, new { count = 0, refs = Array.Empty<object>(), vault_loaded = false });
            string? secId = GetString(args, "section_id");
            var refs = vaultSession.ListRefs(secId);
            return (false, new { count = refs.Count, refs, vault_loaded = true });
        }

        if (toolName == "keylocker_register_item")
        {
            string category = GetString(args, "category") ?? "custom";
            string suggestedName = GetString(args, "suggested_name") ?? "New Secret";
            string slug = string.Concat(suggestedName.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) ? c : '-')).Trim('-');
            while (slug.Contains("--", StringComparison.Ordinal)) slug = slug.Replace("--", "-", StringComparison.Ordinal);
            string suggestedHandle = GetString(args, "suggested_handle") ?? $"lkl://{category}/{slug}";

            var keys = new List<string>();
            if (args.ValueKind == JsonValueKind.Object && args.TryGetProperty("required_keys", out var rk) && rk.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in rk.EnumerateArray())
                {
                    if (el.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(el.GetString()))
                        keys.Add(el.GetString()!);
                }
            }

            string preview = keys.Count > 0 ? $"keys: {string.Join(", ", keys)}" : $"category: {category}";
            var decision = await _approvalManager.RequestApprovalAsync(
                "REGISTER_ITEM", boundAgentLabel, suggestedHandle, preview, riskLevel: "GUARDED", ct: ct).ConfigureAwait(false);

            return (false, new
            {
                approval_id = decision.ApprovalId,
                decision = decision.Decision.ToString(),
                handle = suggestedHandle,
                category,
                saved_keys = decision.UserInputs?.Keys.ToList() ?? []
            });
        }

        if (toolName == "keylocker_request_approval")
        {
            string actionType = GetString(args, "action_type") ?? "HITL_ACTION";
            string targetHandle = GetString(args, "target_handle") ?? "";
            string preview = GetString(args, "command_preview") ?? "";
            string? sha = GetString(args, "script_sha256");

            var decision = await _approvalManager.RequestApprovalAsync(
                actionType, boundAgentLabel, targetHandle, preview, sha, ct: ct).ConfigureAwait(false);
            return (false, new
            {
                approval_id = decision.ApprovalId,
                decision = decision.Decision.ToString(),
                ux_mode = uxProfile.SupportsMcpAppsUi ? "mcp_app_or_desktop" : "desktop_overlay"
            });
        }

        if (toolName == "keylocker_http_proxy")
        {
            if (vaultSession is null || !vaultSession.IsUnlocked)
                return (true, new { code = "VAULT_LOCKED", error = "Vault is locked or not initialized." });

            string handle = GetString(args, "secret_handle") ?? "";
            string url = GetString(args, "url") ?? "";
            var entry = vaultSession.ListRefs().FirstOrDefault(r => string.Equals(r.Handle, handle, StringComparison.Ordinal));
            if (entry is null)
                return (true, new { code = "HANDLE_NOT_FOUND", error = $"Secret handle not found: {handle}" });

            var secrets = vaultSession.GetItemSecrets(handle);
            var req = new ProxyRequest(
                Handle: handle,
                Url: url,
                Method: GetString(args, "method") ?? "GET",
                SecretField: GetString(args, "secret_field") ?? "api_key",
                AuthScheme: GetString(args, "auth_scheme") ?? "bearer",
                AuthHeaderName: GetString(args, "auth_header_name") ?? "Authorization",
                Body: GetString(args, "body"));

            var resp = await _httpProxy.SendAsync(req, entry.AllowedBaseUrls, secrets, ct: ct).ConfigureAwait(false);
            return (!resp.Ok, resp);
        }

        if (toolName == "keylocker_mcp_proxy")
        {
            if (vaultSession is null || !vaultSession.IsUnlocked)
                return (true, new { code = "VAULT_LOCKED", error = "Vault is locked or not initialized." });

            string handle = GetString(args, "secret_handle") ?? "";
            string endpoint = GetString(args, "endpoint_url") ?? "";
            string upstreamTool = GetString(args, "tool_name") ?? "";
            var entry = vaultSession.ListRefs().FirstOrDefault(r => string.Equals(r.Handle, handle, StringComparison.Ordinal));
            if (entry is null)
                return (true, new { code = "HANDLE_NOT_FOUND", error = $"Secret handle not found: {handle}" });

            Dictionary<string, object?>? forwardedArgs = null;
            if (args.ValueKind == JsonValueKind.Object &&
                args.TryGetProperty("arguments", out var upstreamArgsEl) &&
                upstreamArgsEl.ValueKind == JsonValueKind.Object)
            {
                forwardedArgs = JsonSerializer.Deserialize<Dictionary<string, object?>>(upstreamArgsEl.GetRawText());
            }

            var secrets = vaultSession.GetItemSecrets(handle);
            var mcpReq = new UpstreamMcpRequest(
                Handle: handle,
                EndpointUrl: endpoint,
                ToolName: upstreamTool,
                Arguments: forwardedArgs,
                SecretField: GetString(args, "secret_field") ?? "api_key",
                AuthScheme: GetString(args, "auth_scheme") ?? "header",
                AuthHeaderName: GetString(args, "auth_header_name") ?? "X-API-Key");

            var resp = await _upstreamMcpProxy.CallToolAsync(mcpReq, entry.AllowedBaseUrls, secrets, ct: ct).ConfigureAwait(false);
            return (!resp.Ok, resp);
        }

        return (true, new { code = "UNKNOWN_TOOL", error = $"Unknown tool: {toolName}" });
    }

    private static string? GetString(JsonElement obj, string propName)
    {
        if (obj.ValueKind != JsonValueKind.Object)
            return null;
        return obj.TryGetProperty(propName, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;
    }
}
