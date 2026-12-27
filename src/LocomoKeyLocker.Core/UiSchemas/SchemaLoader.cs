using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LocomoKeyLocker.Core.Crypto;

namespace LocomoKeyLocker.Core.UiSchemas;

/// <summary>
/// Fail-closed loader for JSON-driven UI schemas (ui-schemas/*.json).
/// Verifies SHA-256 of every loaded schema against manifest.json, blocks path traversal,
/// and verifies Ed25519 signature when a trusted public key is supplied.
/// </summary>
public sealed class SchemaLoader
{
    private readonly string _rootDir;
    private readonly byte[]? _trustedEd25519PublicKey;
    private UiManifest? _manifest;
    private Dictionary<string, UiManifestEntry>? _entriesById;

    public SchemaLoader(string schemasRootDir, byte[]? trustedEd25519PublicKey = null)
    {
        if (string.IsNullOrWhiteSpace(schemasRootDir))
            throw new ArgumentException("Schemas root directory is required.", nameof(schemasRootDir));
        _rootDir = Path.GetFullPath(schemasRootDir);
        _trustedEd25519PublicKey = trustedEd25519PublicKey;
    }

    public UiManifest LoadAndVerifyManifest()
    {
        string manifestPath = Path.Combine(_rootDir, "manifest.json");
        if (!File.Exists(manifestPath))
            throw new SchemaIntegrityException($"Missing manifest.json at '{manifestPath}'.");

        string raw = File.ReadAllText(manifestPath, Encoding.UTF8);
        var manifest = JsonSerializer.Deserialize<UiManifest>(raw)
            ?? throw new SchemaIntegrityException("Invalid or empty manifest.json.");

        if (_trustedEd25519PublicKey is not null)
        {
            if (string.IsNullOrWhiteSpace(manifest.SignatureB64))
                throw new SchemaIntegrityException("Manifest is missing required Ed25519 signature.");

            byte[] canonicalBytes = BuildCanonicalManifestBytes(manifest);
            byte[] sigBytes;
            try
            {
                sigBytes = Convert.FromBase64String(manifest.SignatureB64);
            }
            catch (FormatException)
            {
                throw new SchemaIntegrityException("Manifest signature is not valid Base64.");
            }

            if (!DeviceKeyManager.VerifyEd25519(_trustedEd25519PublicKey, canonicalBytes, sigBytes))
                throw new SchemaIntegrityException("Manifest Ed25519 signature verification failed.");
        }

        _manifest = manifest;
        _entriesById = manifest.Files.ToDictionary(f => f.Id, f => f, StringComparer.Ordinal);
        return manifest;
    }

    public UiSchemaDocument LoadSchema(string schemaId)
    {
        if (_manifest is null || _entriesById is null)
            LoadAndVerifyManifest();

        if (!_entriesById!.TryGetValue(schemaId, out var entry))
            throw new SchemaIntegrityException($"Schema '{schemaId}' is not registered in manifest.json.");

        string fullPath = ResolveSafePath(entry.Path);
        if (!File.Exists(fullPath))
            throw new SchemaIntegrityException($"Schema file not found: '{entry.Path}'.");

        byte[] content = File.ReadAllBytes(fullPath);
        string actualSha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
        string expectedSha = (entry.Sha256 ?? string.Empty).Trim().ToLowerInvariant();

        if (actualSha.Length != expectedSha.Length ||
            !EnvelopeCrypto.ConstantTimeEquals(Encoding.ASCII.GetBytes(actualSha), Encoding.ASCII.GetBytes(expectedSha)))
        {
            throw new SchemaIntegrityException($"SHA-256 mismatch for schema '{schemaId}'. Expected '{expectedSha}', got '{actualSha}'.");
        }

        ReadOnlySpan<byte> jsonSpan = content;
        if (jsonSpan.Length >= 3 && jsonSpan[0] == 0xEF && jsonSpan[1] == 0xBB && jsonSpan[2] == 0xBF)
            jsonSpan = jsonSpan[3..];

        var doc = JsonSerializer.Deserialize<UiSchemaDocument>(jsonSpan)
            ?? throw new SchemaIntegrityException($"Schema '{schemaId}' could not be parsed.");

        if (!string.Equals(doc.SchemaId, schemaId, StringComparison.Ordinal))
            throw new SchemaIntegrityException($"Schema ID mismatch: manifest '{schemaId}' vs file '{doc.SchemaId}'.");

        return doc;
    }

    public static byte[] BuildCanonicalManifestBytes(UiManifest manifest)
    {
        var lines = new List<string>
        {
            $"v={manifest.ManifestVersion}",
            $"pack={manifest.SchemaPackVersion}",
            $"by={manifest.SignedBy}"
        };
        foreach (var f in manifest.Files.OrderBy(x => x.Id, StringComparer.Ordinal))
        {
            lines.Add($"{f.Id}|{f.Path.Replace('\\', '/')}|{f.Sha256.Trim().ToLowerInvariant()}");
        }
        return Encoding.UTF8.GetBytes(string.Join('\n', lines));
    }

    private string ResolveSafePath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath) || Path.IsPathRooted(relativePath))
            throw new SchemaIntegrityException($"Invalid schema path: '{relativePath}'.");

        string normalized = relativePath.Replace('/', Path.DirectorySeparatorChar).Replace('\\', Path.DirectorySeparatorChar);
        string full = Path.GetFullPath(Path.Combine(_rootDir, normalized));
        string rootWithSep = _rootDir.EndsWith(Path.DirectorySeparatorChar) ? _rootDir : _rootDir + Path.DirectorySeparatorChar;

        if (!full.StartsWith(rootWithSep, StringComparison.OrdinalIgnoreCase))
            throw new SchemaIntegrityException($"Path traversal blocked for schema path: '{relativePath}'.");

        return full;
    }
}
