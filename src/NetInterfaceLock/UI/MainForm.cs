using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using NetInterfaceLock.Core;
using NetInterfaceLock.Core.Models;
using NetInterfaceLock.Interop;

namespace NetInterfaceLock.UI;

/// <summary>
/// Главное компактное окно управления NetInterfaceLock со сворачиванием в трей.
/// </summary>
internal sealed class MainForm : Form
{
    private const int TvmSetExtendedStyle = 0x112C;
    private const int TvsExDoubleBuffer = 0x0004;
    private const int TvmSetItemW = 0x113F;
    private const uint TvifState = 0x0008;
    private const uint TvisStateImageMask = 0xF000;

    private readonly ProtectionCoordinator _coordinator;
    private readonly ProcessTreeScanner _processScanner;
    private readonly ProcessTerminator _processTerminator;
    private readonly SelfTestService _selfTestService;
    private readonly TrayIconManager _trayManager;
    private readonly EventWaitHandle _activateSignal;
    private readonly int _uiThreadId;
    private readonly SynchronizationContext? _uiSyncContext;
    private readonly System.Windows.Forms.Timer _liveProcessTimer;
    private readonly System.Windows.Forms.Timer _packageRefreshTimer;

    private readonly Panel _statusBanner;
    private readonly Label _statusTitleLabel;
    private readonly Label _statusDetailLabel;
    private readonly CheckBox _protectionEnabledCheck;
    private readonly CheckBox _protectDefaultBrowserCheck;
    private readonly Label _defaultBrowserInfoLabel;
    private readonly CheckBox _blockExternalIpv6Check;

    private readonly RadioButton _selectedAdapterRadio;
    private readonly RadioButton _loopbackOnlyRadio;
    private readonly CheckBox _autoRebindCheck;
    private readonly DataGridView _adaptersGrid;

    private readonly TreeView _appsTree;
    private readonly ContextMenuStrip _appsContextMenu;
    private readonly ToolStripMenuItem _ctxRemoveExeItem;
    private readonly ToolStripMenuItem _ctxKillGroupItem;
    private readonly ToolStripMenuItem _ctxRemoveGroupItem;
    private readonly Button _killGroupButton;
    private readonly Button _removeExeButton;
    private readonly Button _removeGroupButton;

    private readonly CheckBox _autostartCheck;
    private readonly Button _selfTestButton;
    private readonly Button _emergencyResetButton;
    private readonly Font _boldGridFont;
    private readonly Font _statusTitleFont;

    private bool _isSuppressingUiEvents;
    private bool _allowRealExit;
    private bool _startMinimized;
    private int _backgroundSyncRunning;
    private string? _lastAppsTreeSignature;

    public MainForm(
        ProtectionCoordinator coordinator,
        ProcessTreeScanner processScanner,
        ProcessTerminator processTerminator,
        SelfTestService selfTestService,
        EventWaitHandle activateSignal,
        bool startMinimized)
    {
        _coordinator = coordinator;
        _processScanner = processScanner;
        _processTerminator = processTerminator;
        _selfTestService = selfTestService;
        _activateSignal = activateSignal;
        _startMinimized = startMinimized;
        _uiThreadId = Environment.CurrentManagedThreadId;
        _uiSyncContext = SynchronizationContext.Current;

        Text = "NetInterfaceLock — Привязка приложений к сетевому интерфейсу";
        Size = new Size(980, 740);
        MinimumSize = new Size(840, 620);
        StartPosition = FormStartPosition.CenterScreen;
        DoubleBuffered = true;
        Icon = LoadApplicationIcon();

        _trayManager = new TrayIconManager();
        _trayManager.ShowMainWindowRequested += (_, _) => RestoreFromTray();
        _trayManager.ToggleProtectionRequested += (_, _) =>
            _coordinator.SetProtectionEnabled(!_coordinator.Config.ProtectionEnabled);
        _trayManager.EmergencyResetRequested += (_, _) => ConfirmAndRunEmergencyReset();
        _trayManager.ExitRequested += (_, _) => ConfirmAndExit();

        // Верхняя панель статуса
        _statusBanner = new Panel
        {
            Dock = DockStyle.Top,
            Height = 70,
            Padding = new Padding(12, 8, 12, 8),
            BackColor = Color.FromArgb(240, 244, 248)
        };
        _statusTitleFont = new Font(Font.FontFamily, 10.5f, FontStyle.Bold);
        _statusTitleLabel = new Label
        {
            AutoSize = false,
            Dock = DockStyle.Top,
            Height = 24,
            Font = _statusTitleFont,
            Text = "Инициализация..."
        };
        _statusDetailLabel = new Label
        {
            AutoSize = false,
            Dock = DockStyle.Fill,
            ForeColor = Color.FromArgb(65, 72, 82),
            Text = string.Empty
        };
        _protectionEnabledCheck = new CheckBox
        {
            Text = "Защита включена",
            AutoSize = true,
            Dock = DockStyle.Right,
            Font = new Font(Font.FontFamily, 9.5f, FontStyle.Bold),
            Padding = new Padding(8, 0, 4, 0)
        };
        _protectionEnabledCheck.CheckedChanged += (_, _) =>
        {
            if (!_isSuppressingUiEvents)
            {
                _coordinator.SetProtectionEnabled(_protectionEnabledCheck.Checked);
            }
        };

        var statusTextPanel = new Panel { Dock = DockStyle.Fill };
        statusTextPanel.Controls.Add(_statusDetailLabel);
        statusTextPanel.Controls.Add(_statusTitleLabel);
        _statusBanner.Controls.Add(statusTextPanel);
        _statusBanner.Controls.Add(_protectionEnabledCheck);

        // Панель глобальных опций (браузер по умолчанию и IPv6)
        var optionsPanel = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12, 4, 12, 6)
        };
        var optionsCheckBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true
        };
        _protectDefaultBrowserCheck = new CheckBox
        {
            Text = "Автоматически защищать браузер по умолчанию",
            AutoSize = true,
            Margin = new Padding(0, 4, 24, 0)
        };
        _protectDefaultBrowserCheck.CheckedChanged += (_, _) =>
        {
            if (!_isSuppressingUiEvents)
            {
                _coordinator.SetProtectDefaultBrowser(_protectDefaultBrowserCheck.Checked);
            }
        };

        _blockExternalIpv6Check = new CheckBox
        {
            Text = "Блокировать внешний IPv6 для защищаемых приложений",
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 0)
        };
        _blockExternalIpv6Check.CheckedChanged += (_, _) =>
        {
            if (!_isSuppressingUiEvents)
            {
                _coordinator.SetBlockExternalIpv6(_blockExternalIpv6Check.Checked);
            }
        };
        optionsCheckBar.Controls.AddRange([_protectDefaultBrowserCheck, _blockExternalIpv6Check]);

        _defaultBrowserInfoLabel = new Label
        {
            Dock = DockStyle.Top,
            Height = 22,
            AutoEllipsis = true,
            Padding = new Padding(18, 4, 0, 0),
            ForeColor = Color.FromArgb(70, 78, 90),
            Text = "Браузер по умолчанию: отключено"
        };

        optionsPanel.Controls.Add(_defaultBrowserInfoLabel);
        optionsPanel.Controls.Add(optionsCheckBar);

        // Основной SplitContainer: сверху Сетевые интерфейсы, снизу Защищаемые приложения
        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Horizontal,
            Padding = new Padding(10, 4, 10, 4)
        };
        Load += (_, _) =>
        {
            var available = split.Orientation == Orientation.Horizontal ? split.Height : split.Width;
            if (available > 340)
            {
                split.Panel1MinSize = 150;
                split.Panel2MinSize = 180;
                split.SplitterDistance = Math.Clamp(240, split.Panel1MinSize, available - split.Panel2MinSize);
            }
        };

        // --- Блок 1: Сетевые интерфейсы ---
        var interfacesGroup = new GroupBox
        {
            Text = "Сетевые интерфейсы (разрешённый выходной канал)",
            Dock = DockStyle.Fill,
            Padding = new Padding(8)
        };

        var ifaceTopBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true
        };
        _selectedAdapterRadio = new RadioButton { Text = "Конкретный адаптер", AutoSize = true, Margin = new Padding(4, 6, 12, 4) };
        _loopbackOnlyRadio = new RadioButton { Text = "Только Loopback (127.0.0.1 / ::1)", AutoSize = true, Margin = new Padding(4, 6, 18, 4) };
        _autoRebindCheck = new CheckBox { Text = "Автоперепривязка при смене LUID/GUID", AutoSize = true, Margin = new Padding(4, 6, 14, 4) };
        var refreshIfacesBtn = new Button { Text = "Обновить", Width = 92, Height = 25, Margin = new Padding(4, 2, 4, 2) };

        _selectedAdapterRadio.CheckedChanged += (_, _) =>
        {
            if (!_isSuppressingUiEvents && _selectedAdapterRadio.Checked)
            {
                _coordinator.SetTrafficMode(TrafficMode.SelectedAdapter);
            }
        };
        _loopbackOnlyRadio.CheckedChanged += (_, _) =>
        {
            if (!_isSuppressingUiEvents && _loopbackOnlyRadio.Checked)
            {
                _coordinator.SetTrafficMode(TrafficMode.LoopbackOnly);
            }
        };
        _autoRebindCheck.CheckedChanged += (_, _) =>
        {
            if (!_isSuppressingUiEvents)
            {
                _coordinator.SetAutoRebind(_autoRebindCheck.Checked);
            }
        };
        refreshIfacesBtn.Click += (_, _) => _coordinator.RefreshAndSync(rescanPackagesAndBrowser: false);

        ifaceTopBar.Controls.AddRange([_selectedAdapterRadio, _loopbackOnlyRadio, _autoRebindCheck, refreshIfacesBtn]);

        _adaptersGrid = new BufferedDataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = SystemColors.Window
        };
        _boldGridFont = new Font(_adaptersGrid.Font, FontStyle.Bold);
        _adaptersGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Selected", HeaderText = "Выбран", FillWeight = 8 });
        _adaptersGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Name", HeaderText = "Имя", FillWeight = 18 });
        _adaptersGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Description", HeaderText = "Описание", FillWeight = 26 });
        _adaptersGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Status", HeaderText = "Статус", FillWeight = 9 });
        _adaptersGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Ipv6", HeaderText = "IPv6", FillWeight = 8 });
        _adaptersGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Luid", HeaderText = "LUID", FillWeight = 13 });
        _adaptersGrid.Columns.Add(new DataGridViewTextBoxColumn { Name = "Guid", HeaderText = "GUID", FillWeight = 18 });
        _adaptersGrid.CellClick += OnAdapterCellClick;

        interfacesGroup.Controls.Add(_adaptersGrid);
        interfacesGroup.Controls.Add(ifaceTopBar);
        split.Panel1.Controls.Add(interfacesGroup);

        // --- Блок 2: Защищаемые приложения ---
        var appsGroup = new GroupBox
        {
            Text = "Защищаемые приложения",
            Dock = DockStyle.Fill,
            Padding = new Padding(8)
        };

        var appsToolbar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true
        };

        var addFromProcBtn = new Button { Text = "Из процессов...", Width = 130, Height = 27 };
        var addExeBtn = new Button { Text = "Добавить .exe...", Width = 125, Height = 27 };
        var addFolderBtn = new Button { Text = "Добавить папку...", Width = 135, Height = 27 };
        _killGroupButton = new Button { Text = "Завершить процессы", Width = 155, Height = 27, Enabled = false };
        _removeExeButton = new Button { Text = "Удалить .exe", Width = 115, Height = 27, Enabled = false };
        _removeGroupButton = new Button { Text = "Удалить группу", Width = 125, Height = 27, Enabled = false };

        addFromProcBtn.Click += OnAddFromProcessesClicked;
        addExeBtn.Click += OnAddExeClicked;
        addFolderBtn.Click += OnAddFolderClicked;
        _killGroupButton.Click += OnKillProcessesClicked;
        _removeExeButton.Click += OnRemoveExeClicked;
        _removeGroupButton.Click += OnRemoveGroupClicked;

        appsToolbar.Controls.AddRange([addFromProcBtn, addExeBtn, addFolderBtn, _killGroupButton, _removeExeButton, _removeGroupButton]);

        _ctxRemoveExeItem = new ToolStripMenuItem("Удалить .exe из группы");
        _ctxRemoveExeItem.Click += OnRemoveExeClicked;
        _ctxKillGroupItem = new ToolStripMenuItem("Завершить процессы группы");
        _ctxKillGroupItem.Click += OnKillProcessesClicked;
        _ctxRemoveGroupItem = new ToolStripMenuItem("Удалить группу");
        _ctxRemoveGroupItem.Click += OnRemoveGroupClicked;

        _appsContextMenu = new ContextMenuStrip();
        _appsContextMenu.Items.AddRange([_ctxRemoveExeItem, new ToolStripSeparator(), _ctxKillGroupItem, _ctxRemoveGroupItem]);
        _appsContextMenu.Opening += (_, e) =>
        {
            var hasGroup = GetSelectedGroup() is not null;
            var hasExe = GetSelectedExecutable() is not null;
            if (!hasGroup && !hasExe)
            {
                e.Cancel = true;
                return;
            }

            _ctxRemoveExeItem.Enabled = hasExe;
            _ctxKillGroupItem.Enabled = hasGroup;
            _ctxRemoveGroupItem.Enabled = hasGroup;
        };

        _appsTree = new TreeView
        {
            Dock = DockStyle.Fill,
            CheckBoxes = true,
            HideSelection = false,
            ContextMenuStrip = _appsContextMenu
        };
        _appsTree.NodeMouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Right && e.Node is not null)
            {
                _appsTree.SelectedNode = e.Node;
                UpdateAppActionButtons();
            }
        };
        _appsTree.KeyDown += OnAppsTreeKeyDown;
        _appsTree.HandleCreated += (_, _) =>
        {
            _ = SendMessage(_appsTree.Handle, TvmSetExtendedStyle, (IntPtr)TvsExDoubleBuffer, (IntPtr)TvsExDoubleBuffer);
            HideAllChildCheckBoxes();
        };
        _appsTree.AfterExpand += (_, e) =>
        {
            if (e.Node is not null)
            {
                foreach (TreeNode child in e.Node.Nodes)
                {
                    HideTreeNodeCheckBox(child);
                }
            }
        };
        _appsTree.BeforeCheck += OnAppsTreeBeforeCheck;
        _appsTree.AfterCheck += OnAppsTreeAfterCheck;
        _appsTree.AfterSelect += (_, _) => UpdateAppActionButtons();

        appsGroup.Controls.Add(_appsTree);
        appsGroup.Controls.Add(appsToolbar);
        split.Panel2.Controls.Add(appsGroup);

        // --- Нижняя панель ---
        var bottomPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 52,
            Padding = new Padding(12, 10, 12, 10)
        };
        _autostartCheck = new CheckBox
        {
            Text = "Автозапуск с Windows (без окна UAC)",
            AutoSize = true,
            Dock = DockStyle.Left,
            Padding = new Padding(0, 5, 0, 0)
        };
        _autostartCheck.CheckedChanged += OnAutostartCheckedChanged;

        var bottomButtons = new FlowLayoutPanel
        {
            Dock = DockStyle.Right,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false
        };

        _emergencyResetButton = new Button
        {
            Text = "Аварийный сброс",
            Width = 150,
            Height = 30,
            BackColor = Color.FromArgb(200, 40, 50),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Margin = new Padding(8, 0, 0, 0)
        };
        _emergencyResetButton.Click += (_, _) => ConfirmAndRunEmergencyReset();

        _selfTestButton = new Button
        {
            Text = "Самопроверка",
            Width = 135,
            Height = 30,
            Margin = new Padding(0)
        };
        _selfTestButton.Click += OnSelfTestClicked;

        bottomButtons.Controls.Add(_emergencyResetButton);
        bottomButtons.Controls.Add(_selfTestButton);
        bottomPanel.Controls.Add(bottomButtons);
        bottomPanel.Controls.Add(_autostartCheck);

        Controls.Add(split);
        Controls.Add(optionsPanel);
        Controls.Add(_statusBanner);
        Controls.Add(bottomPanel);

        _coordinator.StateChanged += OnCoordinatorStateChanged;

        _liveProcessTimer = new System.Windows.Forms.Timer { Interval = 2500 };
        _liveProcessTimer.Tick += (_, _) => RefreshLiveProcessIndicators();
        _liveProcessTimer.Start();

        _packageRefreshTimer = new System.Windows.Forms.Timer { Interval = 30000 };
        _packageRefreshTimer.Tick += async (_, _) => await TriggerBackgroundRescanAsync();
        _packageRefreshTimer.Start();

        StartActivationListener();
        SyncAutostartCheckbox();
        ApplySnapshotToUi(_coordinator.CurrentStatus);

        if (!string.IsNullOrWhiteSpace(_coordinator.StartupLoadWarning))
        {
            Shown += (_, _) => MessageBox.Show(this, _coordinator.StartupLoadWarning, "NetInterfaceLock", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    protected override void SetVisibleCore(bool value)
    {
        if (_startMinimized)
        {
            value = false;
            _startMinimized = false;
            ShowInTaskbar = false;
        }

        base.SetVisibleCore(value);
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowRealExit && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            ShowInTaskbar = false;
            return;
        }

        base.OnFormClosing(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _coordinator.StateChanged -= OnCoordinatorStateChanged;
            _liveProcessTimer.Stop();
            _liveProcessTimer.Dispose();
            _packageRefreshTimer.Stop();
            _packageRefreshTimer.Dispose();
            _trayManager.Dispose();
            _appsContextMenu.Dispose();
            _boldGridFont.Dispose();
            _statusTitleFont.Dispose();
            Icon?.Dispose();
        }

        base.Dispose(disposing);
    }

    private void RestoreFromTray()
    {
        ShowInTaskbar = true;
        Show();
        if (WindowState == FormWindowState.Minimized)
        {
            WindowState = FormWindowState.Normal;
        }

        Activate();
        BringToFront();
        RefreshLiveProcessIndicators();
    }

    private void StartActivationListener()
    {
        _ = Task.Run(() =>
        {
            while (!IsDisposed)
            {
                try
                {
                    if (_activateSignal.WaitOne(1000))
                    {
                        if (!IsDisposed)
                        {
                            if (IsHandleCreated)
                            {
                                BeginInvoke(RestoreFromTray);
                            }
                            else
                            {
                                _uiSyncContext?.Post(_ =>
                                {
                                    if (!IsDisposed)
                                    {
                                        RestoreFromTray();
                                    }
                                }, null);
                            }
                        }
                    }
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
            }
        });
    }

    private void OnCoordinatorStateChanged(object? sender, ProtectionStatusSnapshot snapshot)
    {
        if (IsDisposed)
        {
            return;
        }

        if (Environment.CurrentManagedThreadId != _uiThreadId || InvokeRequired)
        {
            if (IsHandleCreated)
            {
                BeginInvoke(() =>
                {
                    if (!IsDisposed)
                    {
                        ApplySnapshotToUi(snapshot);
                    }
                });
            }
            else
            {
                _uiSyncContext?.Post(_ =>
                {
                    if (!IsDisposed)
                    {
                        ApplySnapshotToUi(snapshot);
                    }
                }, null);
            }

            return;
        }

        ApplySnapshotToUi(snapshot);
    }

    private void ApplySnapshotToUi(ProtectionStatusSnapshot snapshot)
    {
        _isSuppressingUiEvents = true;
        try
        {
            var cfg = _coordinator.Config;

            SetCheckBoxChecked(_protectionEnabledCheck, cfg.ProtectionEnabled);
            SetCheckBoxChecked(_protectDefaultBrowserCheck, cfg.ProtectDefaultBrowser);
            SetCheckBoxChecked(_blockExternalIpv6Check, cfg.BlockExternalIpv6);
            SetRadioChecked(_selectedAdapterRadio, cfg.TrafficMode == TrafficMode.SelectedAdapter);
            SetRadioChecked(_loopbackOnlyRadio, cfg.TrafficMode == TrafficMode.LoopbackOnly);
            SetCheckBoxChecked(_autoRebindCheck, cfg.AutoRebindAdapter);

            SetLabelText(_statusTitleLabel, snapshot.StatusSummary);
            var detailText = snapshot.Warnings.Count > 0
                ? string.Join(" | ", snapshot.Warnings)
                : (snapshot.RebindNotice ?? "Готово. Правила фильтрации сохраняются на уровне ОС (WFP persistent).");
            SetLabelText(_statusDetailLabel, detailText);

            var nextBannerColor = snapshot.TrayStatus switch
            {
                TrayStatus.Green => Color.FromArgb(228, 245, 233),
                TrayStatus.Red => Color.FromArgb(252, 232, 234),
                _ => Color.FromArgb(238, 240, 244)
            };
            if (_statusBanner.BackColor != nextBannerColor)
            {
                _statusBanner.BackColor = nextBannerColor;
            }

            string browserText;
            if (!cfg.ProtectDefaultBrowser)
            {
                browserText = "Браузер по умолчанию: автоматическая защита выключена.";
            }
            else if (snapshot.DefaultBrowser is not null)
            {
                var pkg = string.IsNullOrWhiteSpace(snapshot.DefaultBrowser.PackageFamilyName)
                    ? string.Empty
                    : $" [MSIX: {snapshot.DefaultBrowser.PackageFamilyName}]";
                browserText =
                    $"Браузер по умолчанию: {snapshot.DefaultBrowser.Name} — {snapshot.DefaultBrowser.ExecutablePath} (файлов: {snapshot.DefaultBrowser.ExecutablePaths.Count}){pkg}";
            }
            else
            {
                browserText = "Браузер по умолчанию: не удалось определить.";
            }
            SetLabelText(_defaultBrowserInfoLabel, browserText);

            PopulateAdaptersGrid();
            PopulateAppsTree();
            _trayManager.UpdateStatus(snapshot, cfg.ProtectionEnabled);
        }
        finally
        {
            _isSuppressingUiEvents = false;
        }
    }

    private void PopulateAdaptersGrid()
    {
        var selectedLuid = _coordinator.Config.SelectedAdapter?.Luid ?? 0;
        var adapters = _coordinator.CurrentAdapters.Where(a => !a.IsLoopback).ToList();

        if (TryUpdateAdaptersGridInPlace(adapters, selectedLuid))
        {
            return;
        }

        _adaptersGrid.SuspendLayout();
        try
        {
            _adaptersGrid.Rows.Clear();
            foreach (var adapter in adapters)
            {
                var isSelected = adapter.Luid == selectedLuid;
                var rowIndex = _adaptersGrid.Rows.Add(
                    isSelected ? "●" : string.Empty,
                    adapter.Name,
                    adapter.Description,
                    adapter.OperationalStatusText,
                    adapter.IsIpv6Enabled ? "Вкл" : "Выкл",
                    adapter.Luid.ToString(),
                    adapter.InterfaceGuid.ToString("B"));

                var row = _adaptersGrid.Rows[rowIndex];
                row.Tag = adapter;
                if (isSelected)
                {
                    row.DefaultCellStyle.Font = _boldGridFont;
                    row.Selected = true;
                }
            }
        }
        finally
        {
            _adaptersGrid.ResumeLayout();
        }
    }

    private bool TryUpdateAdaptersGridInPlace(IReadOnlyList<NetworkInterfaceInfo> adapters, ulong selectedLuid)
    {
        if (_adaptersGrid.Rows.Count != adapters.Count)
        {
            return false;
        }

        for (var i = 0; i < adapters.Count; i++)
        {
            if (_adaptersGrid.Rows[i].Tag is not NetworkInterfaceInfo existing || existing.Luid != adapters[i].Luid)
            {
                return false;
            }
        }

        for (var i = 0; i < adapters.Count; i++)
        {
            var adapter = adapters[i];
            var row = _adaptersGrid.Rows[i];
            var isSelected = adapter.Luid == selectedLuid;

            row.Tag = adapter;
            UpdateCellIfChanged(row.Cells[0], isSelected ? "●" : string.Empty);
            UpdateCellIfChanged(row.Cells[1], adapter.Name);
            UpdateCellIfChanged(row.Cells[2], adapter.Description);
            UpdateCellIfChanged(row.Cells[3], adapter.OperationalStatusText);
            UpdateCellIfChanged(row.Cells[4], adapter.IsIpv6Enabled ? "Вкл" : "Выкл");
            UpdateCellIfChanged(row.Cells[6], adapter.InterfaceGuid.ToString("B"));

            var targetFont = isSelected ? _boldGridFont : null;
            if (!Equals(row.DefaultCellStyle.Font, targetFont))
            {
                row.DefaultCellStyle.Font = targetFont;
            }

            if (row.Selected != isSelected)
            {
                row.Selected = isSelected;
            }
        }

        return true;
    }

    private static void UpdateCellIfChanged(DataGridViewCell cell, string value)
    {
        if (!string.Equals(cell.Value as string, value, StringComparison.Ordinal))
        {
            cell.Value = value;
        }
    }

    private void PopulateAppsTree()
    {
        var signature = BuildAppsTreeSignature(_coordinator.Config.AppGroups);
        if (string.Equals(signature, _lastAppsTreeSignature, StringComparison.Ordinal) &&
            _appsTree.Nodes.Count == _coordinator.Config.AppGroups.Count)
        {
            for (var i = 0; i < _coordinator.Config.AppGroups.Count; i++)
            {
                var group = _coordinator.Config.AppGroups[i];
                var node = _appsTree.Nodes[i];
                node.Tag = group;
                if (node.Checked != group.Enabled)
                {
                    node.Checked = group.Enabled;
                }
            }

            RefreshLiveProcessIndicators(forceEvenWhenHidden: true);
            UpdateAppActionButtons();
            return;
        }

        _lastAppsTreeSignature = signature;

        var expandedIds = _appsTree.Nodes
            .Cast<TreeNode>()
            .Where(n => n.IsExpanded && n.Tag is ProtectedAppGroup)
            .Select(n => ((ProtectedAppGroup)n.Tag!).Id)
            .ToHashSet();

        var selectedId = GetSelectedGroup()?.Id;
        var runningSnapshot = _processScanner.GetRunningProcesses();

        _appsTree.BeginUpdate();
        try
        {
            _appsTree.Nodes.Clear();
            foreach (var group in _coordinator.Config.AppGroups)
            {
                var runningCount = ProcessTreeScanner.CountRunningProcessesForGroup(group, runningSnapshot);
                var statusText = runningCount > 0 ? $"Запущено: {runningCount} процессов" : "Не запущено";
                var msixTag = string.IsNullOrWhiteSpace(group.PackageFamilyName) ? string.Empty : " [MSIX]";

                var groupNode = new TreeNode($"{group.Name}{msixTag} — {statusText}")
                {
                    Checked = group.Enabled,
                    Tag = group
                };

                if (!string.IsNullOrWhiteSpace(group.PackageFamilyName))
                {
                    groupNode.Nodes.Add(new TreeNode($"Пакет MSIX: {group.PackageFamilyName}"));
                }

                if (!string.IsNullOrWhiteSpace(group.AppContainerSid))
                {
                    groupNode.Nodes.Add(new TreeNode($"AppContainer SID: {group.AppContainerSid}"));
                }

                if (!string.IsNullOrWhiteSpace(group.InstallDirectory))
                {
                    groupNode.Nodes.Add(new TreeNode($"Каталог: {group.InstallDirectory}"));
                }

                foreach (var exe in group.ExecutablePaths)
                {
                    groupNode.Nodes.Add(new TreeNode(exe)
                    {
                        Tag = new ExecutableNodeTag(group.Id, exe)
                    });
                }

                _appsTree.Nodes.Add(groupNode);
                foreach (TreeNode child in groupNode.Nodes)
                {
                    HideTreeNodeCheckBox(child);
                }

                if (expandedIds.Contains(group.Id))
                {
                    groupNode.Expand();
                }

                if (selectedId == group.Id)
                {
                    _appsTree.SelectedNode = groupNode;
                }
            }
        }
        finally
        {
            _appsTree.EndUpdate();
        }

        UpdateAppActionButtons();
    }

    private void RefreshLiveProcessIndicators(bool forceEvenWhenHidden = false)
    {
        if ((!Visible && !forceEvenWhenHidden) || _appsTree.Nodes.Count == 0)
        {
            return;
        }

        var snapshot = _processScanner.GetRunningProcesses();
        var pendingUpdates = new List<(TreeNode Node, string ExpectedText)>();

        foreach (TreeNode node in _appsTree.Nodes)
        {
            if (node.Tag is not ProtectedAppGroup group)
            {
                continue;
            }

            var runningCount = ProcessTreeScanner.CountRunningProcessesForGroup(group, snapshot);
            var statusText = runningCount > 0 ? $"Запущено: {runningCount} процессов" : "Не запущено";
            var msixTag = string.IsNullOrWhiteSpace(group.PackageFamilyName) ? string.Empty : " [MSIX]";
            var expected = $"{group.Name}{msixTag} — {statusText}";
            if (!string.Equals(node.Text, expected, StringComparison.Ordinal))
            {
                pendingUpdates.Add((node, expected));
            }
        }

        if (pendingUpdates.Count == 0)
        {
            return;
        }

        _appsTree.BeginUpdate();
        try
        {
            foreach (var (node, expectedText) in pendingUpdates)
            {
                node.Text = expectedText;
            }
        }
        finally
        {
            _appsTree.EndUpdate();
        }
    }

    private static string BuildAppsTreeSignature(IReadOnlyList<ProtectedAppGroup> groups)
    {
        var sb = new StringBuilder();
        foreach (var group in groups)
        {
            sb.Append(group.Id).Append('|')
              .Append(group.Name).Append('|')
              .Append(group.PackageFamilyName).Append('|')
              .Append(group.AppContainerSid).Append('|')
              .Append(group.InstallDirectory).Append('|');
            foreach (var exe in group.ExecutablePaths)
            {
                sb.Append(exe).Append(';');
            }

            sb.Append('\n');
        }

        return sb.ToString();
    }

    private async Task TriggerBackgroundRescanAsync()
    {
        if (Interlocked.Exchange(ref _backgroundSyncRunning, 1) == 1)
        {
            return;
        }

        try
        {
            await Task.Run(() => _coordinator.RefreshAndSync(rescanPackagesAndBrowser: true));
        }
        finally
        {
            Interlocked.Exchange(ref _backgroundSyncRunning, 0);
        }
    }

    private void OnAdapterCellClick(object? sender, DataGridViewCellEventArgs e)
    {
        if (e.RowIndex < 0 || e.RowIndex >= _adaptersGrid.Rows.Count)
        {
            return;
        }

        if (_adaptersGrid.Rows[e.RowIndex].Tag is NetworkInterfaceInfo adapter)
        {
            _coordinator.SelectAdapter(adapter);
        }
    }

    private void OnAppsTreeBeforeCheck(object? sender, TreeViewCancelEventArgs e)
    {
        if (!_isSuppressingUiEvents && e.Node?.Parent is not null)
        {
            e.Cancel = true;
        }
    }

    private void OnAppsTreeAfterCheck(object? sender, TreeViewEventArgs e)
    {
        if (_isSuppressingUiEvents || e.Node?.Tag is not ProtectedAppGroup group)
        {
            return;
        }

        _coordinator.SetGroupEnabled(group.Id, e.Node.Checked);
    }

    private ProtectedAppGroup? GetSelectedGroup()
    {
        var node = _appsTree.SelectedNode;
        while (node is not null)
        {
            if (node.Tag is ProtectedAppGroup group)
            {
                return group;
            }

            node = node.Parent;
        }

        return null;
    }

    private ExecutableNodeTag? GetSelectedExecutable() =>
        _appsTree.SelectedNode?.Tag as ExecutableNodeTag;

    private void UpdateAppActionButtons()
    {
        var hasGroup = GetSelectedGroup() is not null;
        var hasExe = GetSelectedExecutable() is not null;
        _killGroupButton.Enabled = hasGroup;
        _removeExeButton.Enabled = hasExe;
        _removeGroupButton.Enabled = hasGroup;
    }

    private void OnAppsTreeKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.KeyCode != Keys.Delete)
        {
            return;
        }

        if (GetSelectedExecutable() is { } exeTag)
        {
            _coordinator.RemoveExecutableFromGroup(exeTag.GroupId, exeTag.ExecutablePath);
            e.Handled = true;
            return;
        }

        if (_appsTree.SelectedNode?.Tag is ProtectedAppGroup group)
        {
            _coordinator.RemoveGroup(group.Id);
            e.Handled = true;
        }
    }

    private void OnAddFromProcessesClicked(object? sender, EventArgs e)
    {
        using var picker = new ProcessPickerForm(_processScanner);
        if (picker.ShowDialog(this) == DialogResult.OK && picker.SelectedGroup is not null)
        {
            _coordinator.AddGroup(picker.SelectedGroup);
        }
    }

    private void OnAddExeClicked(object? sender, EventArgs e)
    {
        using var dialog = new OpenFileDialog
        {
            Title = "Выберите исполняемый файл (.exe)",
            Filter = "Исполняемые файлы (*.exe)|*.exe",
            CheckFileExists = true,
            Multiselect = false
        };

        if (dialog.ShowDialog(this) != DialogResult.OK || string.IsNullOrWhiteSpace(dialog.FileName))
        {
            return;
        }

        var fullPath = Path.GetFullPath(dialog.FileName);
        if (SystemBinaryGuard.IsForbiddenSystemBinary(fullPath))
        {
            MessageBox.Show(
                this,
                $"Системный или общий бинарник исключён для безопасности ОС:\n{fullPath}",
                "Системный файл запрещён",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        _coordinator.AddGroup(ProtectedAppGroup.CreateSingleExecutable(fullPath));
    }

    private void OnAddFolderClicked(object? sender, EventArgs e)
    {
        using var dialog = new FolderBrowserDialog
        {
            Description = "Выберите папку установки приложения для добавления всех несистемных .exe"
        };

        if (dialog.ShowDialog(this) != DialogResult.OK || string.IsNullOrWhiteSpace(dialog.SelectedPath))
        {
            return;
        }

        var folder = Path.GetFullPath(dialog.SelectedPath);
        if (!SystemBinaryGuard.IsSafeInstallDirectoryForScan(folder))
        {
            MessageBox.Show(
                this,
                "Выбрана системная или общая корневая папка (Windows / Program Files / Users / Downloads). Выберите конкретную подпапку приложения.",
                "Папка отклонена",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        var exes = SystemBinaryGuard.ScanNonSystemExecutables(folder);
        if (exes.Count == 0)
        {
            MessageBox.Show(this, "В выбранной папке не найдено несистемных .exe файлов.", "NetInterfaceLock", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _coordinator.AddGroup(new ProtectedAppGroup
        {
            Id = Guid.NewGuid(),
            Name = new DirectoryInfo(folder).Name,
            Enabled = true,
            InstallDirectory = folder,
            ExecutablePaths = exes.ToList()
        });
    }

    private async void OnKillProcessesClicked(object? sender, EventArgs e)
    {
        var group = GetSelectedGroup();
        if (group is null)
        {
            return;
        }

        _killGroupButton.Enabled = false;
        try
        {
            var result = await _processTerminator.TerminateGroupAsync(group, TimeSpan.FromSeconds(3));
            RefreshLiveProcessIndicators();

            var msg = $"Завершено корректно: {result.GracefulClosedCount}, принудительно: {result.ForceKilledCount}.";
            if (result.Errors.Count > 0)
            {
                msg += $"\nОшибки:\n{string.Join("\n", result.Errors)}";
            }

            MessageBox.Show(this, msg, $"Процессы: {group.Name}", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        finally
        {
            UpdateAppActionButtons();
        }
    }

    private void OnRemoveExeClicked(object? sender, EventArgs e)
    {
        if (GetSelectedExecutable() is { } exeTag)
        {
            _coordinator.RemoveExecutableFromGroup(exeTag.GroupId, exeTag.ExecutablePath);
        }
    }

    private void OnRemoveGroupClicked(object? sender, EventArgs e)
    {
        var group = GetSelectedGroup();
        if (group is not null)
        {
            _coordinator.RemoveGroup(group.Id);
        }
    }

    private void SyncAutostartCheckbox()
    {
        _isSuppressingUiEvents = true;
        try
        {
            _autostartCheck.Checked = TaskSchedulerCom.IsAutostartEnabled();
        }
        catch
        {
            _autostartCheck.Enabled = false;
        }
        finally
        {
            _isSuppressingUiEvents = false;
        }
    }

    private void OnAutostartCheckedChanged(object? sender, EventArgs e)
    {
        if (_isSuppressingUiEvents)
        {
            return;
        }

        try
        {
            var exePath = Environment.ProcessPath ?? Application.ExecutablePath;
            TaskSchedulerCom.SetAutostart(_autostartCheck.Checked, exePath);
        }
        catch (Exception ex)
        {
            _isSuppressingUiEvents = true;
            _autostartCheck.Checked = !_autostartCheck.Checked;
            _isSuppressingUiEvents = false;
            MessageBox.Show(this, $"Не удалось обновить задачу планировщика: {ex.Message}", "Автозапуск", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private async void OnSelfTestClicked(object? sender, EventArgs e)
    {
        _selfTestButton.Enabled = false;
        _selfTestButton.Text = "Проверка...";
        try
        {
            var report = await _selfTestService.RunAsync();
            var details = string.Join("\n\n", report.Steps.Select(s =>
                $"[{(s.Passed ? "PASS" : "FAIL")}] {s.StepName}\n{s.Details}"));

            MessageBox.Show(
                this,
                $"{report.Summary}\n\n{details}",
                "Самопроверка WFP",
                MessageBoxButtons.OK,
                report.OverallPassed ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        finally
        {
            _selfTestButton.Text = "Самопроверка";
            _selfTestButton.Enabled = true;
        }
    }

    private void ConfirmAndRunEmergencyReset()
    {
        var answer = MessageBox.Show(
            this,
            "Выполнить аварийный сброс? Все фильтры WFP, sublayer и провайдеры NetInterfaceLock будут немедленно удалены из ОС.",
            "Аварийный сброс",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);

        if (answer != DialogResult.Yes)
        {
            return;
        }

        try
        {
            _coordinator.EmergencyReset();
            MessageBox.Show(this, "Все правила NetInterfaceLock успешно удалены из WFP.", "Аварийный сброс", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Ошибка при сбросе WFP: {ex.Message}", "Аварийный сброс", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ConfirmAndExit()
    {
        if (_coordinator.Config.ProtectionEnabled)
        {
            var answer = MessageBox.Show(
                this,
                "Закрыть NetInterfaceLock?\n\nАктивные правила WFP сохраняются на уровне ОС (persistent) и продолжат блокировать утечки трафика, пока защита не будет отключена или не выполнен аварийный сброс.",
                "Выход из NetInterfaceLock",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (answer != DialogResult.Yes)
            {
                return;
            }
        }

        _allowRealExit = true;
        Close();
    }

    private void HideAllChildCheckBoxes()
    {
        foreach (TreeNode groupNode in _appsTree.Nodes)
        {
            foreach (TreeNode child in groupNode.Nodes)
            {
                HideTreeNodeCheckBox(child);
            }
        }
    }

    private static void HideTreeNodeCheckBox(TreeNode node)
    {
        if (node.TreeView is null || !node.TreeView.IsHandleCreated)
        {
            return;
        }

        var item = new TvItemW
        {
            mask = TvifState,
            hItem = node.Handle,
            stateMask = TvisStateImageMask,
            state = 0
        };
        _ = SendMessage(node.TreeView.Handle, TvmSetItemW, IntPtr.Zero, ref item);
    }

    private static Icon LoadApplicationIcon()
    {
        using var stream = Assembly.GetExecutingAssembly()
            .GetManifestResourceStream("NetInterfaceLock.Resources.NetInterfaceLock.ico");
        if (stream is not null)
        {
            return new Icon(stream);
        }

        return TrayIconRenderer.CreateStatusIcon(TrayStatus.Green);
    }

    private static void SetCheckBoxChecked(CheckBox checkBox, bool isChecked)
    {
        if (checkBox.Checked != isChecked)
        {
            checkBox.Checked = isChecked;
        }
    }

    private static void SetRadioChecked(RadioButton radio, bool isChecked)
    {
        if (radio.Checked != isChecked)
        {
            radio.Checked = isChecked;
        }
    }

    private static void SetLabelText(Label label, string text)
    {
        if (!string.Equals(label.Text, text, StringComparison.Ordinal))
        {
            label.Text = text;
        }
    }

    private sealed class BufferedDataGridView : DataGridView
    {
        public BufferedDataGridView()
        {
            DoubleBuffered = true;
        }
    }

    private sealed record ExecutableNodeTag(Guid GroupId, string ExecutablePath);

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TvItemW
    {
        public uint mask;
        public IntPtr hItem;
        public uint state;
        public uint stateMask;
        public IntPtr pszText;
        public int cchTextMax;
        public int iImage;
        public int iSelectedImage;
        public int cChildren;
        public IntPtr lParam;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, ref TvItemW lParam);
}
