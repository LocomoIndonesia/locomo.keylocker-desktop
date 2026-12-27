using System.Text;
using LocomoKeyLocker.Core.Crypto;
using Xunit;

namespace LocomoKeyLocker.Core.Tests;

public class DeviceKeyManagerTests
{
    [Fact]
    public void Ed25519SignVerify_AndX25519KeyAgreement_Succeed()
    {
        using var alice = DeviceKeyManager.GenerateKeyPair();
        using var bob = DeviceKeyManager.GenerateKeyPair();

        byte[] message = Encoding.UTF8.GetBytes("locomo-manifest-v1");
        byte[] sig = DeviceKeyManager.SignEd25519(alice.Ed25519PrivateKey, message);
        Assert.True(DeviceKeyManager.VerifyEd25519(alice.Ed25519PublicKey, message, sig));

        byte[] badMessage = Encoding.UTF8.GetBytes("locomo-manifest-v2");
        Assert.False(DeviceKeyManager.VerifyEd25519(alice.Ed25519PublicKey, badMessage, sig));

        byte[] sAlice = DeviceKeyManager.DeriveSharedSecretX25519(alice.X25519PrivateKey, bob.X25519PublicKey);
        byte[] sBob = DeviceKeyManager.DeriveSharedSecretX25519(bob.X25519PrivateKey, alice.X25519PublicKey);
        Assert.Equal(sAlice, sBob);
    }
}
