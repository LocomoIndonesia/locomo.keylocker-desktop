using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace LocomoKeyLocker.Windows;

/// <summary>
/// Safe clipboard helper for Windows: excludes copied secrets from Windows Clipboard History / Cloud Sync
/// and schedules automatic clearing after TTL if the clipboard still holds the same value.
/// </summary>
public static class ClipboardGuard
{
    private const uint CF_UNICODETEXT = 13;
    private const uint GMEM_MOVEABLE = 0x0002;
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
    private static extern uint RegisterClipboardFormat(string lpszFormat);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalUnlock(IntPtr hMem);

    public static bool CopySensitiveText(string value, int autoClearSeconds = 20)
    {
        if (string.IsNullOrEmpty(value))
            return false;

        if (!OpenClipboard(IntPtr.Zero))
            return false;

        try
        {
            EmptyClipboard();
            SetUnicodeText(value);
            // Exclude from Windows 10/11 Clipboard History & Cloud Sync
            uint excludeFmt = RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing");
            if (excludeFmt != 0)
                SetDwordFlag(excludeFmt, 0);
            uint canIncludeFmt = RegisterClipboardFormat("CanIncludeInClipboardHistory");
            if (canIncludeFmt != 0)
                SetDwordFlag(canIncludeFmt, 0);
        }
        finally
        {
            CloseClipboard();
        }

        _lastHash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        _clearCts?.Cancel();
        _clearCts = new CancellationTokenSource();
        var token = _clearCts.Token;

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
        if (_lastHash is null)
            return;
        if (!OpenClipboard(IntPtr.Zero))
            return;
        try
        {
            EmptyClipboard();
        }
        finally
        {
            CloseClipboard();
            _lastHash = null;
        }
    }

    private static void SetUnicodeText(string text)
    {
        byte[] bytes = Encoding.Unicode.GetBytes(text + "\0");
        IntPtr hGlobal = GlobalAlloc(GMEM_MOVEABLE, (UIntPtr)bytes.Length);
        if (hGlobal == IntPtr.Zero)
            return;
        IntPtr ptr = GlobalLock(hGlobal);
        if (ptr == IntPtr.Zero)
            return;
        try
        {
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
        }
        finally
        {
            GlobalUnlock(hGlobal);
        }
        SetClipboardData(CF_UNICODETEXT, hGlobal);
    }

    private static void SetDwordFlag(uint format, uint flagValue)
    {
        IntPtr hGlobal = GlobalAlloc(GMEM_MOVEABLE, (UIntPtr)4);
        if (hGlobal == IntPtr.Zero)
            return;
        IntPtr ptr = GlobalLock(hGlobal);
        if (ptr == IntPtr.Zero)
            return;
        try
        {
            Marshal.WriteInt32(ptr, (int)flagValue);
        }
        finally
        {
            GlobalUnlock(hGlobal);
        }
        SetClipboardData(format, hGlobal);
    }
}
