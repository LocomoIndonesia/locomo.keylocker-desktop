using System.Runtime.InteropServices;

namespace LocomoKeyLocker.Windows;

/// <summary>
/// Applies Win32 SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) so sensitive windows
/// (unlock, secret editor, HITL overlay) are excluded from screenshots & screen sharing.
/// </summary>
public static class CaptureProtection
{
    private const uint WDA_NONE = 0x00000000;
    private const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    public static bool EnableExcludeFromCapture(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero)
            return false;
        return SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
    }

    public static bool DisableProtection(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero)
            return false;
        return SetWindowDisplayAffinity(hwnd, WDA_NONE);
    }
}
