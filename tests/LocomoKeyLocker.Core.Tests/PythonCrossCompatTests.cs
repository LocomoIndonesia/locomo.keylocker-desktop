using System.Text.Json;
using LocomoKeyLocker.Core.Crypto;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class PythonCrossCompatTests
{
    private sealed record VectorFile(
        string passphrase,
        int time_cost,
        int memory_cost,
        int parallelism,
        string salt_b64,
        string wrapped_vrk_b64,
        string vrk_nonce_b64,
        string wrapped_sec_b64,
        string sec_nonce_b64,
        string item_wrapped_dek_b64,
        string item_dek_nonce_b64,
        string item_ciphertext_b64,
        string item_data_nonce_b64,
        Dictionary<string, string> expected_json,
        string file_dek_b64,
        string file_encrypted_b64,
        string file_expected_b64);

    [Fact]
    public void DecryptsEnvelopeAndChunkedStreamGeneratedByPythonCrypto()
    {
        string vectorPath = Path.Combine(AppContext.BaseDirectory, "Vectors", "python_crypto_vector.json");
        Assert.True(File.Exists(vectorPath), $"Missing vector file: {vectorPath}");

        var v = JsonSerializer.Deserialize<VectorFile>(File.ReadAllText(vectorPath))!;
        var kdfParams = new Argon2Params(v.time_cost, v.memory_cost, v.parallelism, CryptoConstants.KeyLength);

        byte[] mk = EnvelopeCrypto.DeriveMasterKey(v.passphrase, Convert.FromBase64String(v.salt_b64), kdfParams);
        byte[] vrk = EnvelopeCrypto.UnwrapKey(
            mk,
            Convert.FromBase64String(v.wrapped_vrk_b64),
            Convert.FromBase64String(v.vrk_nonce_b64),
            EnvelopeCrypto.BuildAad("vault_meta", "1", 1, "vrk"));

        byte[] secKey = EnvelopeCrypto.UnwrapKey(
            vrk,
            Convert.FromBase64String(v.wrapped_sec_b64),
            Convert.FromBase64String(v.sec_nonce_b64),
            EnvelopeCrypto.BuildAad("vault_sections", "sec-1", 1, "section_key"));

        var payload = new EncryptedPayload(
            Convert.FromBase64String(v.item_wrapped_dek_b64),
            Convert.FromBase64String(v.item_dek_nonce_b64),
            Convert.FromBase64String(v.item_ciphertext_b64),
            Convert.FromBase64String(v.item_data_nonce_b64),
            KeyVersion: 1);

        var actual = EnvelopeCrypto.DecryptJsonPayload<Dictionary<string, string>>(secKey, "item-1", payload);
        Assert.Equal(v.expected_json["api_key"], actual["api_key"]);
        Assert.Equal(v.expected_json["note"], actual["note"]);

        // Chunked file stream cross-compat
        using var encStream = new MemoryStream(Convert.FromBase64String(v.file_encrypted_b64));
        using var decStream = new MemoryStream();
        ChunkedStreamCrypto.DecryptStream(Convert.FromBase64String(v.file_dek_b64), "file-1", encStream, decStream);
        Assert.Equal(Convert.FromBase64String(v.file_expected_b64), decStream.ToArray());
    }
}
