namespace LocomoKeyLocker.Core.Crypto;

public static class CryptoConstants
{
    public const int KeyLength = 32;        // 256-bit AES-GCM
    public const int NonceLength = 12;      // 96-bit GCM nonce
    public const int TagLength = 16;        // 128-bit GCM auth tag
    public const int SaltLength = 16;       // 128-bit Argon2id salt
    public const int DefaultChunkSize = 65536; // 64 KiB
    public const int MinPassphraseLength = 12;
    public const int MaxPassphraseLength = 256;
    public const int MinUniqueChars = 4;

    public const int DefaultArgon2MemoryKiB = 65536; // 64 MiB
    public const int DefaultArgon2TimeCost = 3;
    public const int DefaultArgon2Parallelism = 4;
}

public sealed record Argon2Params(
    int TimeCost = CryptoConstants.DefaultArgon2TimeCost,
    int MemoryCost = CryptoConstants.DefaultArgon2MemoryKiB,
    int Parallelism = CryptoConstants.DefaultArgon2Parallelism,
    int HashLength = CryptoConstants.KeyLength);
