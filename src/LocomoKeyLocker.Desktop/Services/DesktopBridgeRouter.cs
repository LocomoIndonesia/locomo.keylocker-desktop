using System.Text.Json;
using LocomoKeyLocker.Core.UiSchemas;

namespace LocomoKeyLocker.Desktop.Services;

/// <summary>
/// Strict whitelist message router for WebView2 PostWebMessageAsJson bridge.
/// No AddHostObjectToScript exposure.
/// </summary>
public sealed class DesktopBridgeRouter
{
    private static readonly HashSet<string> AllowedActions = new(StringComparer.Ordinal)
    {
        "navigate",
        "unlock_vault",
        "unlock_windows_hello",
        "lock_vault",
        "panic_lock",
        "save_item",
        "approve_once",
        "deny",
        "save_config",
        "save_and_upload",
        "ignore_config",
        "register_activate",
        "close_overlay"
    };

    private readonly SchemaLoader _schemaLoader;

    public DesktopBridgeRouter(SchemaLoader schemaLoader)
    {
        _schemaLoader = schemaLoader;
    }

    public BridgeResponse HandleMessage(string rawJson)
    {
        BridgeRequest? req;
        try
        {
            req = JsonSerializer.Deserialize<BridgeRequest>(rawJson);
        }
        catch (JsonException)
        {
            return new BridgeResponse(false, "invalid_json", "Message payload is not valid JSON.");
        }

        if (req is null || string.IsNullOrWhiteSpace(req.ActionId) || !AllowedActions.Contains(req.ActionId))
        {
            return new BridgeResponse(false, "action_blocked", $"Action '{req?.ActionId}' is not permitted.");
        }

        if (req.ActionId == "navigate" && req.Payload is not null &&
            req.Payload.TryGetValue("schema_id", out var sidObj) && sidObj is JsonElement sidEl)
        {
            string? targetSchemaId = sidEl.GetString();
            if (!string.IsNullOrWhiteSpace(targetSchemaId))
            {
                try
                {
                    var schema = _schemaLoader.LoadSchema(targetSchemaId);
                    return new BridgeResponse(true, "schema_loaded", "OK", schema);
                }
                catch (SchemaIntegrityException ex)
                {
                    return new BridgeResponse(false, "schema_integrity_error", ex.Message);
                }
            }
        }

        return new BridgeResponse(true, req.ActionId, $"Action '{req.ActionId}' accepted by desktop shell.");
    }
}

public sealed record BridgeRequest(
    string ActionId,
    string? SchemaId = null,
    Dictionary<string, object?>? Payload = null);

public sealed record BridgeResponse(
    bool Ok,
    string Event,
    string Message,
    UiSchemaDocument? Schema = null);
