using System.Text.Json.Serialization;

namespace LocomoKeyLocker.Core.UiSchemas;

public sealed class SchemaIntegrityException : Exception
{
    public SchemaIntegrityException(string message) : base(message) { }
}

public sealed class UiManifest
{
    [JsonPropertyName("manifest_version")]
    public string ManifestVersion { get; set; } = "1.0";

    [JsonPropertyName("schema_pack_version")]
    public string SchemaPackVersion { get; set; } = "";

    [JsonPropertyName("signed_by")]
    public string SignedBy { get; set; } = "";

    [JsonPropertyName("signature_b64")]
    public string? SignatureB64 { get; set; }

    [JsonPropertyName("files")]
    public List<UiManifestEntry> Files { get; set; } = [];
}

public sealed class UiManifestEntry
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("path")]
    public string Path { get; set; } = "";

    [JsonPropertyName("sha256")]
    public string Sha256 { get; set; } = "";
}

public sealed class UiSchemaDocument
{
    [JsonPropertyName("schema_version")]
    public string SchemaVersion { get; set; } = "1.0";

    [JsonPropertyName("schema_id")]
    public string SchemaId { get; set; } = "";

    [JsonPropertyName("title")]
    public string Title { get; set; } = "";

    [JsonPropertyName("subtitle")]
    public string? Subtitle { get; set; }

    [JsonPropertyName("risk_level")]
    public string? RiskLevel { get; set; }

    [JsonPropertyName("window")]
    public UiWindowSpec Window { get; set; } = new();

    [JsonPropertyName("fields")]
    public List<UiFieldSpec> Fields { get; set; } = [];

    [JsonPropertyName("actions")]
    public List<UiActionSpec> Actions { get; set; } = [];
}

public sealed class UiWindowSpec
{
    [JsonPropertyName("topmost")]
    public bool Topmost { get; set; }

    [JsonPropertyName("exclude_from_capture")]
    public bool ExcludeFromCapture { get; set; } = true;

    [JsonPropertyName("click_guard_ms")]
    public int ClickGuardMs { get; set; }
}

public sealed class UiVisibleWhen
{
    [JsonPropertyName("field")]
    public string Field { get; set; } = "";

    [JsonPropertyName("equals")]
    public List<string> EqualsValues { get; set; } = [];
}

public sealed class UiFieldSpec
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("type")]
    public string Type { get; set; } = "text";

    [JsonPropertyName("label")]
    public string Label { get; set; } = "";

    [JsonPropertyName("bind")]
    public string? Bind { get; set; }

    [JsonPropertyName("placeholder")]
    public string? Placeholder { get; set; }

    [JsonPropertyName("required")]
    public bool Required { get; set; }

    [JsonPropertyName("half")]
    public bool Half { get; set; }

    [JsonPropertyName("show_if")]
    public string? ShowIf { get; set; }

    [JsonPropertyName("visible_when")]
    public UiVisibleWhen? VisibleWhen { get; set; }

    [JsonPropertyName("options")]
    public List<string>? Options { get; set; }
}

public sealed class UiActionSpec
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = "";

    [JsonPropertyName("label")]
    public string Label { get; set; } = "";

    [JsonPropertyName("style")]
    public string Style { get; set; } = "secondary";

    [JsonPropertyName("require_grace")]
    public bool RequireGrace { get; set; }

    [JsonPropertyName("target_schema")]
    public string? TargetSchema { get; set; }
}
