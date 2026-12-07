using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.UI;

/// <summary>
/// Управляет иконкой в системном трее (3 состояния) и контекстным меню.
/// </summary>
internal sealed class TrayIconManager : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly Dictionary<TrayStatus, Icon> _icons;
    private readonly ToolStripMenuItem _statusMenuItem;
    private readonly ToolStripMenuItem _toggleProtectionItem;
    private readonly Font _boldMenuFont;
    private TrayStatus? _currentTrayStatus;
    private string _lastNotifyText = string.Empty;
    private string _lastStatusText = string.Empty;
    private string _lastToggleText = string.Empty;
    private bool _disposed;

    public TrayIconManager()
    {
        _icons = new Dictionary<TrayStatus, Icon>
        {
            [TrayStatus.Green] = TrayIconRenderer.CreateStatusIcon(TrayStatus.Green),
            [TrayStatus.Red] = TrayIconRenderer.CreateStatusIcon(TrayStatus.Red),
            [TrayStatus.Gray] = TrayIconRenderer.CreateStatusIcon(TrayStatus.Gray)
        };

        _statusMenuItem = new ToolStripMenuItem("Состояние: инициализация...") { Enabled = false };
        _toggleProtectionItem = new ToolStripMenuItem("Включить/отключить защиту");
        _toggleProtectionItem.Click += (_, _) => ToggleProtectionRequested?.Invoke(this, EventArgs.Empty);

        var openItem = new ToolStripMenuItem("Открыть окно");
        _boldMenuFont = new Font(openItem.Font, FontStyle.Bold);
        openItem.Font = _boldMenuFont;
        openItem.Click += (_, _) => ShowMainWindowRequested?.Invoke(this, EventArgs.Empty);

        var resetItem = new ToolStripMenuItem("Аварийный сброс правил");
        resetItem.Click += (_, _) => EmergencyResetRequested?.Invoke(this, EventArgs.Empty);

        var exitItem = new ToolStripMenuItem("Выход");
        exitItem.Click += (_, _) => ExitRequested?.Invoke(this, EventArgs.Empty);

        var menu = new ContextMenuStrip();
        menu.Items.Add(_statusMenuItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(openItem);
        menu.Items.Add(_toggleProtectionItem);
        menu.Items.Add(resetItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exitItem);

        _notifyIcon = new NotifyIcon
        {
            Icon = _icons[TrayStatus.Gray],
            Text = "NetInterfaceLock",
            ContextMenuStrip = menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => ShowMainWindowRequested?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? ShowMainWindowRequested;
    public event EventHandler? ToggleProtectionRequested;
    public event EventHandler? EmergencyResetRequested;
    public event EventHandler? ExitRequested;

    public void UpdateStatus(ProtectionStatusSnapshot snapshot, bool protectionEnabled)
    {
        if (_disposed)
        {
            return;
        }

        if (_currentTrayStatus != snapshot.TrayStatus)
        {
            _notifyIcon.Icon = _icons[snapshot.TrayStatus];
            _currentTrayStatus = snapshot.TrayStatus;
        }

        var notifyText = TruncateNotifyText($"NetInterfaceLock: {snapshot.StatusSummary}");
        if (!string.Equals(_lastNotifyText, notifyText, StringComparison.Ordinal))
        {
            _notifyIcon.Text = notifyText;
            _lastNotifyText = notifyText;
        }

        if (!string.Equals(_lastStatusText, snapshot.StatusSummary, StringComparison.Ordinal))
        {
            _statusMenuItem.Text = snapshot.StatusSummary;
            _lastStatusText = snapshot.StatusSummary;
        }

        var toggleText = protectionEnabled ? "Отключить защиту" : "Включить защиту";
        if (!string.Equals(_lastToggleText, toggleText, StringComparison.Ordinal))
        {
            _toggleProtectionItem.Text = toggleText;
            _lastToggleText = toggleText;
        }

        if (!string.IsNullOrWhiteSpace(snapshot.RebindNotice))
        {
            _notifyIcon.ShowBalloonTip(3500, "NetInterfaceLock", snapshot.RebindNotice, ToolTipIcon.Info);
        }
    }

    private static string TruncateNotifyText(string text)
    {
        const int maxLen = 63; // Лимит NotifyIcon.Text в WinForms
        return text.Length <= maxLen ? text : text[..(maxLen - 3)] + "...";
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.ContextMenuStrip?.Dispose();
        _notifyIcon.Dispose();
        _boldMenuFont.Dispose();

        foreach (var icon in _icons.Values)
        {
            icon.Dispose();
        }
        _icons.Clear();
    }
}
