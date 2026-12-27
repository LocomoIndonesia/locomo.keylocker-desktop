namespace LocomoKeyLocker.Core.Crypto;

public class CryptoError : Exception
{
    public CryptoError(string message) : base(message) { }
    public CryptoError(string message, Exception innerException) : base(message, innerException) { }
}

public class WeakPassphraseError : CryptoError
{
    public WeakPassphraseError(string message) : base(message) { }
}

public class DecryptionError : CryptoError
{
    public DecryptionError(string message) : base(message) { }
    public DecryptionError(string message, Exception innerException) : base(message, innerException) { }
}
