using System.Text.Json;

namespace LocomoKeyLocker.Core.Vault;

/// <summary>
/// Atomic, thread-safe Encrypted JSON Vault store (.lklvault) with 3 rolling encrypted backups.
/// Zero external database dependency.
/// </summary>
public sealed class JsonVaultStore
{
    private const int MaxRollingBackups = 3;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly string _vaultPath;
    private readonly SemaphoreSlim _ioLock = new(1, 1);

    public string VaultPath => _vaultPath;

    public JsonVaultStore(string vaultPath)
    {
        if (string.IsNullOrWhiteSpace(vaultPath))
            throw new ArgumentException("Vault path is required.", nameof(vaultPath));
        _vaultPath = Path.GetFullPath(vaultPath);
    }

    public bool Exists() => File.Exists(_vaultPath);

    public async Task<VaultDocument> LoadAsync(CancellationToken ct = default)
    {
        await _ioLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!File.Exists(_vaultPath))
                throw new FileNotFoundException("Vault file not found.", _vaultPath);

            await using var fs = new FileStream(_vaultPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            return await JsonSerializer.DeserializeAsync<VaultDocument>(fs, JsonOptions, ct).ConfigureAwait(false)
                ?? throw new InvalidDataException("Vault document is empty or invalid.");
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public async Task SaveAtomicAsync(VaultDocument document, CancellationToken ct = default)
    {
        await _ioLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            SaveAtomicUnlocked(document);
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public void SaveAtomic(VaultDocument document)
    {
        _ioLock.Wait();
        try
        {
            SaveAtomicUnlocked(document);
        }
        finally
        {
            _ioLock.Release();
        }
    }

    public VaultDocument Load()
    {
        _ioLock.Wait();
        try
        {
            if (!File.Exists(_vaultPath))
                throw new FileNotFoundException("Vault file not found.", _vaultPath);
            using var fs = new FileStream(_vaultPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            return JsonSerializer.Deserialize<VaultDocument>(fs, JsonOptions)
                ?? throw new InvalidDataException("Vault document is empty or invalid.");
        }
        finally
        {
            _ioLock.Release();
        }
    }

    private void SaveAtomicUnlocked(VaultDocument document)
    {
        string dir = Path.GetDirectoryName(_vaultPath)
            ?? throw new InvalidOperationException("Cannot determine vault directory.");
        Directory.CreateDirectory(dir);
        ApplyOwnerOnlyAcl(dir);

        string tmpPath = $"{_vaultPath}.tmp.{Guid.NewGuid():N}";
        document.Meta.UpdatedAtUtc = DateTimeOffset.UtcNow;

        try
        {
            byte[] serialized = JsonSerializer.SerializeToUtf8Bytes(document, JsonOptions);
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fs.Write(serialized, 0, serialized.Length);
                fs.Flush(flushToDisk: true);
            }

            if (File.Exists(_vaultPath))
            {
                RotateBackups();
                File.Replace(tmpPath, _vaultPath, destinationBackupFileName: null, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(tmpPath, _vaultPath);
            }
            ApplyOwnerOnlyAcl(_vaultPath);
        }
        catch
        {
            try
            {
                if (File.Exists(tmpPath))
                    File.Delete(tmpPath);
            }
            catch { /* best-effort cleanup */ }
            throw;
        }
    }

    private void RotateBackups()
    {
        for (int i = MaxRollingBackups; i >= 2; i--)
        {
            string older = $"{_vaultPath}.bak.{i}";
            string newer = $"{_vaultPath}.bak.{i - 1}";
            if (File.Exists(newer))
            {
                AtomicCopyFile(newer, older);
            }
        }
        AtomicCopyFile(_vaultPath, $"{_vaultPath}.bak.1");
    }

    private static void AtomicCopyFile(string source, string destination)
    {
        string tmp = $"{destination}.tmp.{Guid.NewGuid():N}";
        try
        {
            File.Copy(source, tmp, overwrite: true);
            if (File.Exists(destination))
                File.Replace(tmp, destination, destinationBackupFileName: null, ignoreMetadataErrors: true);
            else
                File.Move(tmp, destination);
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
    }

    private static void ApplyOwnerOnlyAcl(string path)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;
        try
        {
            var mode = Directory.Exists(path)
                ? UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                : UnixFileMode.UserRead | UnixFileMode.UserWrite;
            File.SetUnixFileMode(path, mode);
        }
        catch { /* best-effort on filesystems without POSIX perms */ }
    }
}
