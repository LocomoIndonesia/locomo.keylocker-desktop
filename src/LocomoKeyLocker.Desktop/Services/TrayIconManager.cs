using System.Drawing;
using System.Windows;
using System.Windows.Controls;
using Hardcodet.Wpf.TaskbarNotification;

namespace LocomoKeyLocker.Desktop.Services;

public sealed class TrayIconManager : IDisposable
{
    private readonly TaskbarIcon _icon;
    private readonly Icon? _appIcon;

    public TrayIconManager(
        Action onOpenDashboard,
        Action onOpenQuickSearch,
        Action onShowHitlDemo,
        Action onPanicLock,
        Action onExit)
    {
        var menu = new ContextMenu();

        var openItem = new MenuItem { Header = "Open KeyLocker Dashboard" };
        openItem.Click += (_, _) => onOpenDashboard();
        menu.Items.Add(openItem);

        var quickItem = new MenuItem { Header = "Quick Search (Ctrl+K)" };
        quickItem.Click += (_, _) => onOpenQuickSearch();
        menu.Items.Add(quickItem);

        var hitlItem = new MenuItem { Header = "Preview Floating HITL" };
        hitlItem.Click += (_, _) => onShowHitlDemo();
        menu.Items.Add(hitlItem);

        menu.Items.Add(new Separator());

        var panicItem = new MenuItem { Header = "Panic Lock (Revoke All)" };
        panicItem.Click += (_, _) => onPanicLock();
        menu.Items.Add(panicItem);

        var exitItem = new MenuItem { Header = "Exit" };
        exitItem.Click += (_, _) => onExit();
        menu.Items.Add(exitItem);

        _appIcon = TryLoadAppIcon();
        _icon = new TaskbarIcon
        {
            Icon = _appIcon,
            ToolTipText = "Locomo KeyLocker Desktop — Locked",
            ContextMenu = menu
        };
        _icon.TrayMouseDoubleClick += (_, _) => onOpenDashboard();
    }

    private static Icon? TryLoadAppIcon()
    {
        try
        {
            var info = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/app.ico"));
            return info?.Stream is not null ? new Icon(info.Stream) : null;
        }
        catch
        {
            return null;
        }
    }

    public void UpdateStatus(string stateLabel, bool isUnlocked, int pendingHitl)
    {
        string badge = pendingHitl > 0 ? $" | {pendingHitl} Pending HITL" : "";
        _icon.ToolTipText = $"Locomo KeyLocker — {stateLabel}{(isUnlocked ? " (Unlocked)" : " (Locked)")}{badge}";
    }

    public void Dispose()
    {
        _icon.Dispose();
        _appIcon?.Dispose();
    }
}
