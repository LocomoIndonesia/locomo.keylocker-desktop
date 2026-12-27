using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using LocomoKeyLocker.Core.Crypto;

namespace LocomoKeyLocker.Windows;

/// <summary>
/// Safe clipboard helper for Windows: excludes copied secrets from Windows Clipboard History / Cloud Sync
/// and clears after TTL ONLY if the clipboard content still matches the SHA-256 hash we copied.
/// </summary>
public static class ClipboardGuard
{
    private const uint CF_UNICODETEXT = 13;
    private const uint GMEM_MOVEABLE = 0x0002;
    private static readonly object SyncLock = new();
    private static CancellationTokenSource? _clearCts;
    private static byte[]? _lastHash;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetClipboardData(uint uFormat);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint RegisterClipboardFormat(string lpszFormat);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalFree(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalUnlock(IntPtr hMem);

    public static bool CopySensitiveText(string value, int autoClearSeconds = 20)
    {
        if (string.IsNullOrEmpty(value))
            return false;

        bool wroteText = false;
        if (!OpenClipboard(IntPtr.Zero))
            return false;

        try
        {
            EmptyClipboard();
            wroteText = SetUnicodeText(value);
            if (!wroteText)
                return false;

            SetFlagFormat("ExcludeClipboardContentFromMonitorProcessing", 0);
            SetFlagFormat("CanIncludeInClipboardHistory", 0);
            SetFlagFormat("CanUploadToCloudClipboard", 0);
        }
        finally
        {
            CloseClipboard();
        }

        byte[] newHash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        CancellationToken token;
        lock (SyncLock)
        {
            _lastHash = newHash;
            _clearCts?.Cancel();
            _clearCts?.Dispose();
            _clearCts = new CancellationTokenSource();
            token = _clearCts.Token;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(5, autoClearSeconds)), token).ConfigureAwait(false);
                if (!token.IsCancellationRequested)
                    ClearIfOwned();
            }
            catch (TaskCanceledException) { }
        }, token);

        return true;
    }

    public static void ClearIfOwned()
    {
        byte[]? expectedHash;
        lock (SyncLock)
        {
            expectedHash = _lastHash;
        }
        if (expectedHash is null)
            return;

        if (!OpenClipboard(IntPtr.Zero))
            return;

        bool matched = false;
        try
        {
            IntPtr hData = GetClipboardData(CF_UNICODETEXT);
            if (hData != IntPtr.Zero)
            {
                IntPtr ptr = GlobalLock(hData);
                if (ptr != IntPtr.Zero)
                {
                    try
                    {
                        string? currentText = Marshal.PtrToStringUni(ptr);
                        if (currentText is not null)
                        {
                            byte[] currentBytes = Encoding.UTF8.GetBytes(currentText);
                            try
                            {
                                byte[] currentHash = SHA256.HashData(currentBytes);
                                matched = CryptographicOperations.FixedTimeEquals(currentHash, expectedHash);
                            }
                            finally
                            {
                                EnvelopeCrypto.ZeroMemory(currentBytes);
                            }
                        }
                    }
                    finally
                    {
                        GlobalUnlock(hData);
                    }
                }
            }

            if (matched)
                EmptyClipboard();
        }
        finally
        {
            CloseClipboard();
            lock (SyncLock)
            {
                if (expectedHash == _lastHash)
                    _lastHash = null;
            }
        }
    }

    private static void SetFlagFormat(string formatName, uint flagValue)
    {
        uint fmt = RegisterClipboardFormat(formatName);
        if (fmt != 0)
            SetDwordFlag(fmt, flagValue);
    }

    private static bool SetUnicodeText(string text)
    {
        byte[] bytes = Encoding.Unicode.GetBytes(text + "\0");
        IntPtr hGlobal = GlobalAlloc(GMEM_MOVEABLE, (UIntPtr)bytes.Length);
        if (hGlobal == IntPtr.Zero)
        {
            EnvelopeCrypto.ZeroMemory(bytes);
            return false;
        }

        IntPtr ptr = GlobalLock(hGlobal);
        if (ptr == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
            EnvelopeCrypto.ZeroMemory(bytes);
            return false;
        }

        try
        {
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
        }
        finally
        {
            GlobalUnlock(hGlobal);
            EnvelopeCrypto.ZeroMemory(bytes);
        }

        if (SetClipboardData(CF_UNICODETEXT, hGlobal) == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
            return false;
        }
        return true;
    }

    private static void SetDwordFlag(uint format, uint flagValue)
    {
        IntPtr hGlobal = GlobalAlloc(GMEM_MOVEABLE, (UIntPtr)4);
        if (hGlobal == IntPtr.Zero)
            return;
        IntPtr ptr = GlobalLock(hGlobal);
        if (ptr == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
            return;
        }
        try
        {
            Marshal.WriteInt32(ptr, (int)flagValue);
        }
        finally
        {
            GlobalUnlock(hGlobal);
        }
        if (SetClipboardData(format, hGlobal) == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
        }
    }
}
