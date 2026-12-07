using NetInterfaceLock.Core;
using NetInterfaceLock.Core.Models;

namespace NetInterfaceLock.UI;

/// <summary>
/// Диалог выбора запущенного процесса с автоматическим разбором дерева процессов, каталога и MSIX.
/// </summary>
internal sealed class ProcessPickerForm : Form
{
    private readonly ProcessTreeScanner _scanner;
    private readonly TextBox _searchBox;
    private readonly ListView _processListView;
    private readonly TextBox _previewBox;
    private readonly Button _addButton;
    private IReadOnlyList<RunningProcessItem> _allProcesses = [];
    private ProcessGroupCandidate? _selectedCandidate;

    public ProcessPickerForm(ProcessTreeScanner scanner)
    {
        _scanner = scanner;

        Text = "Выбор запущенного приложения";
        Size = new Size(820, 560);
        MinimumSize = new Size(680, 440);
        StartPosition = FormStartPosition.CenterParent;
        ShowIcon = false;

        var topPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 44,
            ColumnCount = 3,
            RowCount = 1,
            Padding = new Padding(10, 8, 10, 6)
        };
        topPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        topPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        topPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var searchLabel = new Label
        {
            Text = "Фильтр:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 8, 0)
        };
        _searchBox = new TextBox { Dock = DockStyle.Fill, Margin = new Padding(0, 2, 8, 0) };
        _searchBox.TextChanged += (_, _) => PopulateProcessList();

        var refreshBtn = new Button { Text = "Обновить", Width = 100, Height = 26, Margin = new Padding(0) };
        refreshBtn.Click += (_, _) => LoadProcesses();

        topPanel.Controls.Add(searchLabel, 0, 0);
        topPanel.Controls.Add(_searchBox, 1, 0);
        topPanel.Controls.Add(refreshBtn, 2, 0);

        _processListView = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            MultiSelect = false,
            GridLines = true
        };
        _processListView.Columns.Add("Процесс", 170);
        _processListView.Columns.Add("PID", 65);
        _processListView.Columns.Add("MSIX / Пакет", 180);
        _processListView.Columns.Add("Путь к .exe", 360);
        _processListView.SelectedIndexChanged += (_, _) => UpdatePreview();

        var previewPanel = new Panel { Dock = DockStyle.Bottom, Height = 190, Padding = new Padding(10, 6, 10, 10) };
        var previewLabel = new Label { Text = "Найденное дерево процессов, каталог установки и MSIX-параметры:", Dock = DockStyle.Top, Height = 22 };

        _previewBox = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = SystemColors.Window
        };

        var buttonsPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            Height = 40,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(0, 6, 0, 0)
        };

        var cancelBtn = new Button { Text = "Отмена", Width = 100, Height = 28, DialogResult = DialogResult.Cancel };
        _addButton = new Button { Text = "Добавить группу", Width = 140, Height = 28, Enabled = false };
        _addButton.Click += OnAddClicked;

        buttonsPanel.Controls.Add(cancelBtn);
        buttonsPanel.Controls.Add(_addButton);

        previewPanel.Controls.Add(_previewBox);
        previewPanel.Controls.Add(previewLabel);
        previewPanel.Controls.Add(buttonsPanel);

        Controls.Add(_processListView);
        Controls.Add(previewPanel);
        Controls.Add(topPanel);

        AcceptButton = _addButton;
        CancelButton = cancelBtn;

        LoadProcesses();
    }

    public ProtectedAppGroup? SelectedGroup { get; private set; }

    private void LoadProcesses()
    {
        _allProcesses = _scanner.GetRunningProcesses();
        PopulateProcessList();
    }

    private void PopulateProcessList()
    {
        var filter = _searchBox.Text.Trim();
        _processListView.BeginUpdate();
        try
        {
            _processListView.Items.Clear();
            foreach (var proc in _allProcesses)
            {
                if (!string.IsNullOrEmpty(filter) &&
                    !proc.ProcessName.Contains(filter, StringComparison.OrdinalIgnoreCase) &&
                    !proc.ExecutablePath.Contains(filter, StringComparison.OrdinalIgnoreCase) &&
                    !(proc.PackageFamilyName?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false))
                {
                    continue;
                }

                var item = new ListViewItem(proc.ProcessName) { Tag = proc };
                item.SubItems.Add(proc.Pid.ToString());
                item.SubItems.Add(proc.PackageFamilyName ?? "Win32");
                item.SubItems.Add(proc.ExecutablePath);
                _processListView.Items.Add(item);
            }
        }
        finally
        {
            _processListView.EndUpdate();
        }

        _selectedCandidate = null;
        _previewBox.Clear();
        _addButton.Enabled = false;
    }

    private void UpdatePreview()
    {
        if (_processListView.SelectedItems.Count == 0 ||
            _processListView.SelectedItems[0].Tag is not RunningProcessItem item)
        {
            _selectedCandidate = null;
            _previewBox.Clear();
            _addButton.Enabled = false;
            return;
        }

        try
        {
            _selectedCandidate = _scanner.InspectProcess(item.Pid);
            var lines = new List<string>
            {
                $"Группа: {_selectedCandidate.SuggestedName}",
                $"MSIX PackageFamilyName: {_selectedCandidate.PackageFamilyName ?? "нет"}",
                $"AppContainer SID: {_selectedCandidate.AppContainerSid ?? "нет (Win32 / Full-Trust)"}",
                $"Каталог: {_selectedCandidate.InstallDirectory ?? "не сканируется (общий каталог)"}",
                $"Будет добавлено .exe ({_selectedCandidate.ExecutablePaths.Count}):"
            };
            lines.AddRange(_selectedCandidate.ExecutablePaths.Select(p => $"  + {p}"));

            if (_selectedCandidate.ExcludedSystemPaths.Count > 0)
            {
                lines.Add($"Исключено системных/общих ({_selectedCandidate.ExcludedSystemPaths.Count}):");
                lines.AddRange(_selectedCandidate.ExcludedSystemPaths.Select(p => $"  - {p}"));
            }

            _previewBox.Lines = lines.ToArray();
            _addButton.Enabled = _selectedCandidate.ExecutablePaths.Count > 0 ||
                                 !string.IsNullOrWhiteSpace(_selectedCandidate.AppContainerSid);
        }
        catch (Exception ex)
        {
            _selectedCandidate = null;
            _previewBox.Text = $"Не удалось проанализировать процесс: {ex.Message}";
            _addButton.Enabled = false;
        }
    }

    private void OnAddClicked(object? sender, EventArgs e)
    {
        if (_selectedCandidate is null)
        {
            return;
        }

        SelectedGroup = new ProtectedAppGroup
        {
            Id = Guid.NewGuid(),
            Name = _selectedCandidate.SuggestedName,
            Enabled = true,
            PackageFamilyName = _selectedCandidate.PackageFamilyName,
            AppContainerSid = _selectedCandidate.AppContainerSid,
            InstallDirectory = _selectedCandidate.InstallDirectory,
            ExecutablePaths = _selectedCandidate.ExecutablePaths.ToList()
        };

        DialogResult = DialogResult.OK;
        Close();
    }
}
