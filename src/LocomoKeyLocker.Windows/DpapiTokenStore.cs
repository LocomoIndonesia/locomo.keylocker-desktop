using System.Security.Cryptography;
using System.Text;
using LocomoKeyLocker.Core.Crypto;

namespace LocomoKeyLocker.Windows;

/// <summary>
/// Stores non-vault opaque tokens (e.g. locomo.id one-time activation token, desktop pairing token)
/// encrypted via Windows DPAPI scoped strictly to CurrentUser.
/// Collision-free filenames via SHA-256 suffix.
/// </summary>
public sealed class DpapiTokenStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("locomo.keylocker-desktop:dpapi:v1");
    private readonly string _baseDir;

    public DpapiTokenStore(string? baseDir = null)
    {
        _baseDir = baseDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Locomo",
            "KeyLockerDesktop",
            "tokens");
    }

    public void SaveToken(string name, string tokenValue)
    {
        Directory.CreateDirectory(_baseDir);
        string path = ResolvePath(name);
        byte[] plain = Encoding.UTF8.GetBytes(tokenValue);
        string tmp = $"{path}.tmp.{Guid.NewGuid():N}";
        try
        {
            byte[] protectedBytes = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(tmp, protectedBytes);
            if (File.Exists(path))
                File.Replace(tmp, path, null, true);
            else
                File.Move(tmp, path);
        }
        catch
        {
            try
            {
                if (File.Exists(tmp))
                    File.Delete(tmp);
            }
            catch { }
            throw;
        }
        finally
        {
            EnvelopeCrypto.ZeroMemory(plain);
        }
    }

    public string? ReadToken(string name)
    {
        string path = ResolvePath(name);
        if (!File.Exists(path))
            return null;

        byte[] protectedBytes = File.ReadAllBytes(path);
        byte[] plain = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
        try
        {
            return Encoding.UTF8.GetString(plain);
        }
        finally
        {
            EnvelopeCrypto.ZeroMemory(plain);
        }
    }

    public void DeleteToken(string name)
    {
        string path = ResolvePath(name);
        if (File.Exists(path))
            File.Delete(path);
    }

    private string ResolvePath(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Invalid token name.", nameof(name));
        string safe = string.Concat(name.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '_'));
        string hashSuffix = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name))).ToLowerInvariant()[..12];
        return Path.Combine(_baseDir, $"{safe}_{hashSuffix}.dpapi");
    }
}
