using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Konscious.Security.Cryptography;

namespace LocomoKeyLocker.Core.Crypto;

/// <summary>
/// Byte-for-byte compatible 3-tier envelope encryption matching locomo.keylocker Python core/crypto.py:
/// Master Passphrase -> Argon2id -> Master Key -> VRK -> Section Key -> Item/File DEK -> AES-256-GCM.
/// Wire format appends the 16-byte GCM authentication tag to the end of ciphertext (ct || tag).
/// </summary>
public static class EnvelopeCrypto
{
    public static void ZeroMemory(byte[]? buffer)
    {
        if (buffer is { Length: > 0 })
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    public static void ValidatePassphraseStrength(string passphrase)
    {
        if (passphrase is null)
            throw new WeakPassphraseError("Passphrase must be a string.");
        if (passphrase.Length < CryptoConstants.MinPassphraseLength)
            throw new WeakPassphraseError($"Master passphrase must be at least {CryptoConstants.MinPassphraseLength} characters long.");
        if (passphrase.Length > CryptoConstants.MaxPassphraseLength)
            throw new WeakPassphraseError($"Master passphrase must be at most {CryptoConstants.MaxPassphraseLength} characters long.");
        if (passphrase.Distinct().Count() < CryptoConstants.MinUniqueChars)
            throw new WeakPassphraseError("Master passphrase has insufficient character diversity.");
    }

    public static byte[] GenerateKey() => RandomNumberGenerator.GetBytes(CryptoConstants.KeyLength);

    public static byte[] GenerateSalt() => RandomNumberGenerator.GetBytes(CryptoConstants.SaltLength);

    public static byte[] DeriveMasterKey(string passphrase, byte[] salt, Argon2Params? parameters = null)
    {
        var p = parameters ?? new Argon2Params();
        if (salt.Length < CryptoConstants.SaltLength)
            throw new CryptoError("KDF salt must be at least 16 bytes.");

        byte[] pwdBytes = Encoding.UTF8.GetBytes(passphrase);
        try
        {
            using var argon2 = new Argon2id(pwdBytes)
            {
                Salt = salt,
                Iterations = p.TimeCost,
                MemorySize = p.MemoryCost,
                DegreeOfParallelism = p.Parallelism
            };
            return argon2.GetBytes(p.HashLength);
        }
        finally
        {
            ZeroMemory(pwdBytes);
        }
    }

    public static byte[] BuildAad(string table, string recordId, int keyVersion = 1, string purpose = "data")
        => Encoding.UTF8.GetBytes($"locomo.keylocker:v1:{table}:{recordId}:kv{keyVersion}:{purpose}");

    public static (byte[] CiphertextWithTag, byte[] Nonce) AeadEncrypt(byte[] key, byte[] plaintext, byte[] aad)
    {
        if (key.Length != CryptoConstants.KeyLength)
            throw new CryptoError("AES-256-GCM requires a 32-byte key.");

        byte[] nonce = RandomNumberGenerator.GetBytes(CryptoConstants.NonceLength);
        byte[] output = new byte[plaintext.Length + CryptoConstants.TagLength];
        Span<byte> ctSpan = output.AsSpan(0, plaintext.Length);
        Span<byte> tagSpan = output.AsSpan(plaintext.Length, CryptoConstants.TagLength);

        using var aes = new AesGcm(key, CryptoConstants.TagLength);
        aes.Encrypt(nonce, plaintext, ctSpan, tagSpan, aad);
        return (output, nonce);
    }

    public static byte[] AeadDecrypt(byte[] key, byte[] ciphertextWithTag, byte[] nonce, byte[] aad)
    {
        if (key.Length != CryptoConstants.KeyLength)
            throw new CryptoError("AES-256-GCM requires a 32-byte key.");
        if (nonce.Length != CryptoConstants.NonceLength)
            throw new DecryptionError("Invalid nonce length.");
        if (ciphertextWithTag.Length < CryptoConstants.TagLength)
            throw new DecryptionError("Ciphertext too short.");

        int ctLen = ciphertextWithTag.Length - CryptoConstants.TagLength;
        ReadOnlySpan<byte> ctSpan = ciphertextWithTag.AsSpan(0, ctLen);
        ReadOnlySpan<byte> tagSpan = ciphertextWithTag.AsSpan(ctLen, CryptoConstants.TagLength);
        byte[] plaintext = new byte[ctLen];

        try
        {
            using var aes = new AesGcm(key, CryptoConstants.TagLength);
            aes.Decrypt(nonce, ctSpan, tagSpan, plaintext, aad);
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            ZeroMemory(plaintext);
            throw new DecryptionError("Authentication failed: invalid key, ciphertext, or AAD.", ex);
        }
    }

    public static (byte[] WrappedKey, byte[] Nonce) WrapKey(byte[] kek, byte[] targetKey, byte[] aad)
        => AeadEncrypt(kek, targetKey, aad);

    public static byte[] UnwrapKey(byte[] kek, byte[] wrappedKey, byte[] nonce, byte[] aad)
    {
        byte[] raw = AeadDecrypt(kek, wrappedKey, nonce, aad);
        if (raw.Length != CryptoConstants.KeyLength)
        {
            ZeroMemory(raw);
            throw new DecryptionError("Unwrapped key has invalid length.");
        }
        return raw;
    }

    public static EncryptedPayload EncryptBytesPayload(
        byte[] sectionKey,
        string itemId,
        byte[] rawPayload,
        int keyVersion = 1,
        string table = "vault_items")
    {
        byte[] dek = GenerateKey();
        try
        {
            byte[] dekAad = BuildAad(table, itemId, keyVersion, "dek");
            byte[] dataAad = BuildAad(table, itemId, keyVersion, "payload");
            var (wrappedDek, dekNonce) = WrapKey(sectionKey, dek, dekAad);
            var (ciphertext, dataNonce) = AeadEncrypt(dek, rawPayload, dataAad);
            return new EncryptedPayload(wrappedDek, dekNonce, ciphertext, dataNonce, keyVersion);
        }
        finally
        {
            ZeroMemory(dek);
        }
    }

    public static byte[] DecryptBytesPayload(
        byte[] sectionKey,
        string itemId,
        EncryptedPayload payload,
        string table = "vault_items")
    {
        byte[] dekAad = BuildAad(table, itemId, payload.KeyVersion, "dek");
        byte[] dataAad = BuildAad(table, itemId, payload.KeyVersion, "payload");
        byte[] dek = UnwrapKey(sectionKey, payload.WrappedDek, payload.DekNonce, dekAad);
        try
        {
            return AeadDecrypt(dek, payload.Ciphertext, payload.DataNonce, dataAad);
        }
        finally
        {
            ZeroMemory(dek);
        }
    }

    public static EncryptedPayload EncryptJsonPayload<T>(
        byte[] sectionKey,
        string itemId,
        T value,
        int keyVersion = 1,
        string table = "vault_items")
    {
        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(value);
        try
        {
            return EncryptBytesPayload(sectionKey, itemId, jsonBytes, keyVersion, table);
        }
        finally
        {
            ZeroMemory(jsonBytes);
        }
    }

    public static T DecryptJsonPayload<T>(
        byte[] sectionKey,
        string itemId,
        EncryptedPayload payload,
        string table = "vault_items")
    {
        byte[] raw = DecryptBytesPayload(sectionKey, itemId, payload, table);
        try
        {
            return JsonSerializer.Deserialize<T>(raw)
                ?? throw new DecryptionError("Decrypted JSON payload was null.");
        }
        finally
        {
            ZeroMemory(raw);
        }
    }

    public static WrappedVrk RotateVrkWrapping(
        byte[] vrk,
        string newPassphrase,
        int newKeyVersion,
        Argon2Params? parameters = null)
    {
        ValidatePassphraseStrength(newPassphrase);
        var p = parameters ?? new Argon2Params();
        byte[] newSalt = GenerateSalt();
        byte[] newMk = DeriveMasterKey(newPassphrase, newSalt, p);
        try
        {
            byte[] aad = BuildAad("vault_meta", "1", newKeyVersion, "vrk");
            var (wrappedVrk, vrkNonce) = WrapKey(newMk, vrk, aad);
            return new WrappedVrk("argon2id", p, newSalt, wrappedVrk, vrkNonce, newKeyVersion);
        }
        finally
        {
            ZeroMemory(newMk);
        }
    }

    public static bool ConstantTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
        => CryptographicOperations.FixedTimeEquals(a, b);
}

public sealed record EncryptedPayload(
    byte[] WrappedDek,
    byte[] DekNonce,
    byte[] Ciphertext,
    byte[] DataNonce,
    int KeyVersion = 1);

public sealed record WrappedVrk(
    string KdfAlgo,
    Argon2Params KdfParams,
    byte[] KdfSalt,
    byte[] WrappedVrkBytes,
    byte[] VrkNonce,
    int KeyVersion);
