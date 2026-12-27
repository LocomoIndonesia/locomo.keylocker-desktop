using System.Text.Json.Serialization;

namespace LocomoKeyLocker.Core.Vault;

public sealed class VaultDocument
{
    [JsonPropertyName("schema_version")]
    public string SchemaVersion { get; set; } = "2.0";

    [JsonPropertyName("meta")]
    public VaultMetaRecord Meta { get; set; } = new();

    [JsonPropertyName("sections")]
    public List<SectionRecord> Sections { get; set; } = [];

    [JsonPropertyName("item_index")]
    public List<ItemIndexEntry> ItemIndex { get; set; } = [];

    [JsonPropertyName("encrypted_items")]
    public Dictionary<string, EncryptedBlobDto> EncryptedItems { get; set; } = [];
}

public sealed class VaultMetaRecord
{
    [JsonPropertyName("kdf_algo")]
    public string KdfAlgo { get; set; } = "argon2id";

    [JsonPropertyName("time_cost")]
    public int TimeCost { get; set; } = 3;

    [JsonPropertyName("memory_cost")]
    public int MemoryCost { get; set; } = 65536;

    [JsonPropertyName("parallelism")]
    public int Parallelism { get; set; } = 4;

    [JsonPropertyName("kdf_salt_b64")]
    public string KdfSaltB64 { get; set; } = "";

    [JsonPropertyName("wrapped_vrk_b64")]
    public string WrappedVrkB64 { get; set; } = "";

    [JsonPropertyName("vrk_nonce_b64")]
    public string VrkNonceB64 { get; set; } = "";

    [JsonPropertyName("key_version")]
    public int KeyVersion { get; set; } = 1;

    [JsonPropertyName("updated_at_utc")]
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class SectionRecord
{
    [JsonPropertyName("section_id")]
    public string SectionId { get; set; } = "";

    [JsonPropertyName("name")]
    public string Name { get; set; } = "";

    [JsonPropertyName("category")]
    public string Category { get; set; } = "custom";

    [JsonPropertyName("wrapped_key_b64")]
    public string WrappedKeyB64 { get; set; } = "";

    [JsonPropertyName("key_nonce_b64")]
    public string KeyNonceB64 { get; set; } = "";

    [JsonPropertyName("key_version")]
    public int KeyVersion { get; set; } = 1;

    [JsonPropertyName("created_at_utc")]
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Non-sensitive metadata index readable by AI agents (list_refs) WITHOUT decrypting any secret ciphertext.
/// </summary>
public sealed class ItemIndexEntry
{
    [JsonPropertyName("item_id")]
    public string ItemId { get; set; } = "";

    [JsonPropertyName("section_id")]
    public string SectionId { get; set; } = "";

    [JsonPropertyName("handle")]
    public string Handle { get; set; } = "";

    [JsonPropertyName("name")]
    public string Name { get; set; } = "";

    [JsonPropertyName("kind")]
    public string Kind { get; set; } = "api_key";

    [JsonPropertyName("key_names")]
    public List<string> KeyNames { get; set; } = [];

    [JsonPropertyName("allowed_base_urls")]
    public List<string> AllowedBaseUrls { get; set; } = [];

    [JsonPropertyName("updated_at_utc")]
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class EncryptedBlobDto
{
    [JsonPropertyName("wrapped_dek_b64")]
    public string WrappedDekB64 { get; set; } = "";

    [JsonPropertyName("dek_nonce_b64")]
    public string DekNonceB64 { get; set; } = "";

    [JsonPropertyName("ciphertext_b64")]
    public string CiphertextB64 { get; set; } = "";

    [JsonPropertyName("data_nonce_b64")]
    public string DataNonceB64 { get; set; } = "";

    [JsonPropertyName("key_version")]
    public int KeyVersion { get; set; } = 1;
}
