using System.Globalization;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Desktop.Windows;

internal sealed class MainWindow : Window
{
    private readonly record struct VmColumnDef(string Key, string Label, string Width, SortColumn Sort);

    private static readonly VmColumnDef[] AllColumns =
    [
        new("Name", "Name", "2.3*", SortColumn.Name),
        new("State", "State", "1.1*", SortColumn.State),
        new("CpuUsage", "CPU", "0.75*", SortColumn.CpuUsage),
        new("AssignedMemory", "Memory", "1.05*", SortColumn.AssignedMemory),
        new("Uptime", "Uptime", "1.2*", SortColumn.Uptime),
        new("Status", "Status", "1.5*", SortColumn.Status),
        new("ConfigurationVersion", "Version", "0.8*", SortColumn.Version),
        new("Generation", "Gen", "0.6*", SortColumn.Generation),
        new("ReplicationHealth", "Replication", "1.1*", SortColumn.ReplicationHealth),
        new("GuestOs", "Guest OS", "1.5*", SortColumn.GuestOs),
        new("IpAddresses", "IP Addresses", "1.4*", SortColumn.IpAddresses),
    ];

    private readonly HvManagerController _controller;
    private readonly Border _errorBanner;
    private readonly TextBlock _errorText;
    private readonly StackPanel _serverListPanel;
    private readonly Border _colHeaderHost;
    private readonly StackPanel _vmRowsPanel;
    private readonly StackPanel _checkpointsPanel;
    private readonly StackPanel _summaryTextPanel;
    private readonly Image _thumbnailImage;
    private readonly TextBlock _thumbnailPlaceholder;
    private readonly StackPanel _memoryTabPanel;
    private readonly StackPanel _networkTabPanel;
    private readonly StackPanel _replicationTabPanel;
    private readonly StackPanel _actionsPanel;
    private readonly TextBlock _statusText;
    private readonly TextBlock _busyText;
    private readonly TextBlock _hostMetaText;
    private readonly TextBlock _themeText;
    private readonly DispatcherTimer _autoRefreshTimer;

    private string? _lastClickedVmId;
    private DateTime _lastClickTimeUtc = DateTime.MinValue;

    public MainWindow(HvManagerController controller)
    {
        _controller = controller;
        Title = "Hyper-V Manager";
        Width = 1440;
        Height = 860;
        Icons.ApplyAppIcon(this);

        // Error banner
        _errorText = new TextBlock
        {
            Foreground = UiKit.Danger,
            VerticalAlignment = VerticalAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
        };
        var dismissBtn = new Button { Content = "Dismiss" };
        dismissBtn.Classes.Add("toolbar");
        dismissBtn.Click += (_, _) => _controller.DismissError();
        DockPanel.SetDock(dismissBtn, Dock.Right);
        var errDock = new DockPanel();
        errDock.Children.Add(dismissBtn);
        errDock.Children.Add(_errorText);
        _errorBanner = new Border
        {
            Child = errDock,
            Margin = new Thickness(8, 6, 8, 0),
            IsVisible = false,
        };
        _errorBanner.Classes.Add("error-banner");

        // Containers updated reactively on StateChanged
        _serverListPanel = new StackPanel { Spacing = 2, Margin = new Thickness(6) };
        _colHeaderHost = new Border
        {
            BorderBrush = new SolidColorBrush(Color.Parse("#22808080")),
            BorderThickness = new Thickness(0, 0, 0, 1),
        };
        _vmRowsPanel = new StackPanel { Spacing = 1, Margin = new Thickness(4, 2) };
        _checkpointsPanel = new StackPanel { Spacing = 2, Margin = new Thickness(6) };
        _summaryTextPanel = new StackPanel { Spacing = 3 };
        _thumbnailImage = new Image { Stretch = Stretch.Uniform, IsVisible = false };
        _thumbnailPlaceholder = new TextBlock
        {
            Text = "No preview available",
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _thumbnailPlaceholder.Classes.Add("muted");
        _memoryTabPanel = new StackPanel { Spacing = 4, Margin = new Thickness(12) };
        _networkTabPanel = new StackPanel { Spacing = 6, Margin = new Thickness(12) };
        _replicationTabPanel = new StackPanel { Spacing = 4, Margin = new Thickness(12) };
        _actionsPanel = new StackPanel { Spacing = 2, Margin = new Thickness(6) };

        _statusText = new TextBlock { Text = "Ready", VerticalAlignment = VerticalAlignment.Center };
        _busyText = new TextBlock
        {
            Foreground = UiKit.Accent,
            FontWeight = FontWeight.Medium,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0),
        };
        _hostMetaText = new TextBlock { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0) };
        _hostMetaText.Classes.Add("muted");
        _themeText = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        _themeText.Classes.Add("muted");

        var menuBar = BuildMenuBar();
        DockPanel.SetDock(menuBar, Dock.Top);

        var toolbar = BuildToolbar();
        DockPanel.SetDock(toolbar, Dock.Top);

        DockPanel.SetDock(_errorBanner, Dock.Top);

        var statusBar = BuildStatusBar();
        DockPanel.SetDock(statusBar, Dock.Bottom);

        var mainGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("235,*,245"),
            RowDefinitions = new RowDefinitions("*"),
        };
        var leftPane = BuildLeftPane();
        var centerPane = BuildCenterPane();
        var rightPane = BuildRightPane();
        Grid.SetColumn(leftPane, 0);
        Grid.SetColumn(centerPane, 1);
        Grid.SetColumn(rightPane, 2);
        mainGrid.Children.Add(leftPane);
        mainGrid.Children.Add(centerPane);
        mainGrid.Children.Add(rightPane);

        var root = new DockPanel();
        root.Children.Add(menuBar);
        root.Children.Add(toolbar);
        root.Children.Add(_errorBanner);
        root.Children.Add(statusBar);
        root.Children.Add(mainGrid);
        Content = root;

        _controller.StateChanged += RenderAll;
        RenderAll();

        var secs = Math.Max(15U, _controller.Preferences.RefreshIntervalSecs);
        _autoRefreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(secs) };
        _autoRefreshTimer.Tick += (_, _) =>
        {
            if (_controller.AutoRefreshEnabled && _controller.BusyMessage is null)
            {
                _ = _controller.RefreshSelectedServerAsync();
            }
        };
        _autoRefreshTimer.Start();
        Closed += (_, _) =>
        {
            _autoRefreshTimer.Stop();
            _controller.StateChanged -= RenderAll;
        };
    }

    private Menu BuildMenuBar()
    {
        var fileMenu = new MenuItem { Header = "_File" };
        fileMenu.Items.Add(UiKit.MakeMenuItem("_Connect to Server...", () => CommonDialogs.OpenConnectServer(this, _controller), "Ctrl+Shift+C"));
        fileMenu.Items.Add(new Separator());
        fileMenu.Items.Add(UiKit.MakeMenuItem("E_xit", Close, "Ctrl+Q"));

        var actionMenu = new MenuItem { Header = "_Action" };
        actionMenu.Items.Add(UiKit.MakeMenuItem("_Quick Create...", OpenQuickCreate));
        actionMenu.Items.Add(UiKit.MakeMenuItem("_New Virtual Machine...", OpenNewVmWizard, "Ctrl+N"));
        actionMenu.Items.Add(UiKit.MakeMenuItem("New Virtual _Hard Disk...", () => WithServer(s => StorageWizards.OpenNewVhd(this, _controller, s.Key))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("New _Floppy Disk...", () => WithServer(s => StorageWizards.OpenNewFloppy(this, _controller, s.Key))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("_Import Virtual Machine...", () => WithServer(s => VmWizards.OpenImportVm(this, _controller, s.Key))));
        actionMenu.Items.Add(new Separator());
        actionMenu.Items.Add(UiKit.MakeMenuItem("Hyper-V _Settings...", () => WithServer(s => _ = HostSettingsWindow.OpenAsync(this, _controller, s.Key))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Virtual S_witch Manager...", () => WithServer(s => _ = SwitchManagerWindow.OpenAsync(this, _controller, s.Key))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Virtual S_AN Manager...", () => WithServer(s => _ = SanManagerWindow.OpenAsync(this, _controller, s.Key))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("_Edit Disk...", () => WithServer(s => StorageWizards.OpenEditVhd(this, _controller, s.Key))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Ins_pect Disk...", () => WithServer(s => StorageWizards.OpenInspectVhd(this, _controller, s.Key))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Active _Jobs / Tasks...", () => WithServer(s => _ = JobsAndEventsWindows.OpenJobsAsync(this, _controller, s.Key))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Hyper-V Event _Logs...", () => WithServer(s => _ = JobsAndEventsWindows.OpenEventsAsync(this, _controller, s.Key))));
        actionMenu.Items.Add(new Separator());
        actionMenu.Items.Add(UiKit.MakeMenuItem("_Connect Console...", LaunchSelectedConsole));
        actionMenu.Items.Add(UiKit.MakeMenuItem("VM S_ettings...", () => WithVm((s, vm) => _ = VmSettingsWindow.OpenAsync(this, _controller, s.Key, vm.Id))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("_Move Virtual Machine...", () => WithVm((s, vm) => VmWizards.OpenMoveVm(this, _controller, s.Key, vm.Id, vm.Name))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Enable _Replication...", () => WithVm((s, vm) => VmWizards.OpenEnableReplication(this, _controller, s.Key, vm.Id, vm.Name))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("View Replication _Health...", () => WithVm((s, vm) => _ = VmWizards.OpenReplicationHealthAsync(this, _controller, s.Key, vm.Id))));
        actionMenu.Items.Add(new Separator());
        actionMenu.Items.Add(UiKit.MakeMenuItem("_Start", () => WithVm((s, vm) => _ = _controller.VmPowerAsync(s.Key, vm.Id, vm.Name, VirtualMachineAction.Start))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Shut _Down", () => WithVm((s, vm) => _ = _controller.VmShutDownAsync(s.Key, vm.Id, vm.Name))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Restart _Guest", () => WithVm((s, vm) => _ = _controller.VmRestartGuestAsync(s.Key, vm.Id, vm.Name))));
        actionMenu.Items.Add(UiKit.MakeMenuItem("Turn _Off", () => ConfirmAndPower(VirtualMachineAction.TurnOff, "Turn Off Virtual Machine", "Are you sure you want to turn off this virtual machine? Unsaved data may be lost.")));
        actionMenu.Items.Add(new Separator());
        actionMenu.Items.Add(UiKit.MakeMenuItem("_Checkpoint", () => WithVm((s, vm) => _ = _controller.RunOnClientAsync(s.Key, $"Creating checkpoint for '{vm.Name}'...", c => c.CreateCheckpointAsync(vm.Id, null), $"Created checkpoint for '{vm.Name}'."))));
        actionMenu.Items.Add(new Separator());
        actionMenu.Items.Add(UiKit.MakeMenuItem("_Refresh", () => _ = _controller.RefreshSelectedServerAsync(), "Ctrl+R"));

        var viewMenu = new MenuItem { Header = "_View" };
        viewMenu.Items.Add(UiKit.MakeMenuItem("_Add/Remove Columns...", () => CommonDialogs.OpenColumns(this, _controller)));
        viewMenu.Items.Add(UiKit.MakeMenuItem("Toggle _Auto-Refresh", () =>
        {
            _controller.AutoRefreshEnabled = !_controller.AutoRefreshEnabled;
            _controller.SetStatus(_controller.AutoRefreshEnabled ? "Auto-refresh enabled." : "Auto-refresh paused.");
        }));
        viewMenu.Items.Add(new Separator());
        viewMenu.Items.Add(UiKit.MakeMenuItem("Theme: Follow _System (OS Default)", () => _controller.SetTheme(ThemePreference.System)));
        viewMenu.Items.Add(UiKit.MakeMenuItem("Theme: _Light", () => _controller.SetTheme(ThemePreference.Light)));
        viewMenu.Items.Add(UiKit.MakeMenuItem("Theme: _Dark", () => _controller.SetTheme(ThemePreference.Dark), "Ctrl+D"));

        var helpMenu = new MenuItem { Header = "_Help" };
        helpMenu.Items.Add(UiKit.MakeMenuItem("_About Hyper-V Manager...", () => CommonDialogs.OpenAbout(this)));

        var menu = new Menu();
        menu.Items.Add(fileMenu);
        menu.Items.Add(actionMenu);
        menu.Items.Add(viewMenu);
        menu.Items.Add(helpMenu);
        return menu;
    }

    private Border BuildToolbar()
    {
        var strip = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Server, "Connect to Server...", UiKit.Accent, () => CommonDialogs.OpenConnectServer(this, _controller)));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Plus, "Quick Create", UiKit.Accent, OpenQuickCreate));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Plus, "New VM", UiKit.Accent, OpenNewVmWizard));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Refresh, "Refresh", null, () => _ = _controller.RefreshSelectedServerAsync()));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.ConnectConsole, "Connect", UiKit.Accent, LaunchSelectedConsole));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Settings, "VM Settings", null, () => WithVm((s, vm) => _ = VmSettingsWindow.OpenAsync(this, _controller, s.Key, vm.Id))));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Play, "Start", UiKit.Success, () => WithVm((s, vm) => _ = _controller.VmPowerAsync(s.Key, vm.Id, vm.Name, VirtualMachineAction.Start))));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Power, "Shut Down", null, () => WithVm((s, vm) => _ = _controller.VmShutDownAsync(s.Key, vm.Id, vm.Name))));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Stop, "Turn Off", UiKit.Danger, () => ConfirmAndPower(VirtualMachineAction.TurnOff, "Turn Off Virtual Machine", "Are you sure you want to turn off this virtual machine? Unsaved data may be lost.")));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Save, "Save", null, () => WithVm((s, vm) => _ = _controller.VmPowerAsync(s.Key, vm.Id, vm.Name, VirtualMachineAction.Save))));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Pause, "Pause", UiKit.Warning, () => WithVm((s, vm) => _ = _controller.VmPowerAsync(s.Key, vm.Id, vm.Name, VirtualMachineAction.Pause))));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Checkpoint, "Checkpoint", null, () => WithVm((s, vm) => _ = _controller.RunOnClientAsync(s.Key, $"Creating checkpoint for '{vm.Name}'...", c => c.CreateCheckpointAsync(vm.Id, null), $"Created checkpoint for '{vm.Name}'."))));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Switch, "Switches", null, () => WithServer(s => _ = SwitchManagerWindow.OpenAsync(this, _controller, s.Key))));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Theme, "Theme", null, () => _controller.CycleTheme()));

        var border = new Border { Child = strip };
        border.Classes.Add("toolbar-strip");
        return border;
    }

    private Border BuildStatusBar()
    {
        var dock = new DockPanel();
        DockPanel.SetDock(_themeText, Dock.Right);
        DockPanel.SetDock(_hostMetaText, Dock.Right);
        DockPanel.SetDock(_busyText, Dock.Right);
        dock.Children.Add(_themeText);
        dock.Children.Add(_hostMetaText);
        dock.Children.Add(_busyText);
        dock.Children.Add(_statusText);

        var border = new Border { Child = dock };
        border.Classes.Add("status-bar");
        return border;
    }

    private Border BuildLeftPane()
    {
        var dock = new DockPanel();
        var header = UiKit.MakePaneHeader("Hyper-V Manager");
        DockPanel.SetDock(header, Dock.Top);
        dock.Children.Add(header);
        dock.Children.Add(new ScrollViewer { Content = _serverListPanel });

        var border = new Border { Child = dock };
        border.Classes.Add("pane");
        return border;
    }

    private Grid BuildCenterPane()
    {
        var grid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*"),
            RowDefinitions = new RowDefinitions("2*,1*,225"),
        };

        var vmPane = BuildVmListPane();
        var cpPane = BuildCheckpointsPane();
        var detailPane = BuildDetailsPane();
        Grid.SetRow(vmPane, 0);
        Grid.SetRow(cpPane, 1);
        Grid.SetRow(detailPane, 2);
        grid.Children.Add(vmPane);
        grid.Children.Add(cpPane);
        grid.Children.Add(detailPane);
        return grid;
    }

    private Border BuildVmListPane()
    {
        var dock = new DockPanel();

        var search = new TextBox
        {
            Watermark = "Filter virtual machines...",
            Width = 210,
        };
        search.TextChanged += (_, _) => _controller.SetFilterText(search.Text ?? "");

        var colsBtn = new Button { Content = "Columns..." };
        colsBtn.Classes.Add("toolbar");
        colsBtn.Click += (_, _) => CommonDialogs.OpenColumns(this, _controller);

        var rightHdr = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        rightHdr.Children.Add(search);
        rightHdr.Children.Add(colsBtn);
        DockPanel.SetDock(rightHdr, Dock.Right);

        var title = new TextBlock { Text = "Virtual Machines", VerticalAlignment = VerticalAlignment.Center };
        title.Classes.Add("pane-title");
        var hdrDock = new DockPanel();
        hdrDock.Children.Add(rightHdr);
        hdrDock.Children.Add(title);
        var hdrBorder = new Border { Child = hdrDock };
        hdrBorder.Classes.Add("pane-header");
        DockPanel.SetDock(hdrBorder, Dock.Top);

        DockPanel.SetDock(_colHeaderHost, Dock.Top);

        dock.Children.Add(hdrBorder);
        dock.Children.Add(_colHeaderHost);
        dock.Children.Add(new ScrollViewer { Content = _vmRowsPanel });

        var border = new Border { Child = dock };
        border.Classes.Add("pane");
        return border;
    }

    private Border BuildCheckpointsPane()
    {
        var dock = new DockPanel();
        var header = UiKit.MakePaneHeader("Checkpoints");
        DockPanel.SetDock(header, Dock.Top);
        dock.Children.Add(header);
        dock.Children.Add(new ScrollViewer { Content = _checkpointsPanel });

        var border = new Border { Child = dock };
        border.Classes.Add("pane");
        return border;
    }

    private Border BuildDetailsPane()
    {
        var thumbHost = new Border
        {
            Background = new SolidColorBrush(Color.Parse("#FF141418")),
            CornerRadius = new CornerRadius(4),
            Width = 224,
            Height = 160,
            Margin = new Thickness(10, 8),
            VerticalAlignment = VerticalAlignment.Top,
            Child = new Grid { Children = { _thumbnailPlaceholder, _thumbnailImage } },
        };

        var summaryGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("245,*"),
            Margin = new Thickness(6),
        };
        Grid.SetColumn(thumbHost, 0);
        var summaryScroll = new ScrollViewer { Content = _summaryTextPanel, Margin = new Thickness(6, 4) };
        Grid.SetColumn(summaryScroll, 1);
        summaryGrid.Children.Add(thumbHost);
        summaryGrid.Children.Add(summaryScroll);

        var tabs = new TabControl
        {
            Items =
            {
                new TabItem { Header = "Summary", Content = summaryGrid },
                new TabItem { Header = "Memory", Content = new ScrollViewer { Content = _memoryTabPanel } },
                new TabItem { Header = "Networking", Content = new ScrollViewer { Content = _networkTabPanel } },
                new TabItem { Header = "Replication", Content = new ScrollViewer { Content = _replicationTabPanel } },
            },
        };

        var border = new Border { Child = tabs };
        border.Classes.Add("pane");
        return border;
    }

    private Border BuildRightPane()
    {
        var dock = new DockPanel();
        var header = UiKit.MakePaneHeader("Actions");
        DockPanel.SetDock(header, Dock.Top);
        dock.Children.Add(header);
        dock.Children.Add(new ScrollViewer { Content = _actionsPanel });

        var border = new Border { Child = dock };
        border.Classes.Add("pane");
        return border;
    }

    private void RenderAll()
    {
        _errorBanner.IsVisible = !string.IsNullOrEmpty(_controller.ErrorBanner);
        _errorText.Text = _controller.ErrorBanner ?? "";
        _statusText.Text = _controller.StatusText;
        _busyText.Text = _controller.BusyMessage ?? "";
        _hostMetaText.Text = _controller.ActiveServer?.HostInfo is { } info
            ? $"{info.TransportLabel} • {info.LogicalProcessors} vCPUs • {info.TotalMemoryMb / 1024} GB RAM • {info.OsCaption}"
            : "";
        _themeText.Text = $"Theme: {_controller.Preferences.Theme.Label()}";

        RenderServerTree();
        RenderVmTable();
        RenderCheckpoints();
        RenderDetailsTabs();
        RenderActionsPane();
    }

    private void RenderServerTree()
    {
        _serverListPanel.Children.Clear();
        if (_controller.Servers.Count == 0)
        {
            _serverListPanel.Children.Add(UiKit.MakeMuted(
                "No servers configured.\nClick \"Connect to Server...\" to add a Hyper-V host."));
            return;
        }

        foreach (var entry in _controller.Servers)
        {
            var isSel = _controller.SelectedServerKey == entry.Key;
            var tint = entry.Status switch
            {
                ServerConnectionStatus.Connected => UiKit.Success,
                ServerConnectionStatus.Connecting => UiKit.Warning,
                ServerConnectionStatus.Error => UiKit.Danger,
                _ => UiKit.Muted,
            };

            var top = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Spacing = 6,
                Children =
                {
                    Icons.Create(Icons.Server, 14, tint),
                    new TextBlock
                    {
                        Text = entry.Config.Label,
                        FontWeight = isSel ? FontWeight.DemiBold : FontWeight.Normal,
                    },
                },
            };

            var subText = entry.Status switch
            {
                ServerConnectionStatus.Connected =>
                    $"{entry.TransportLabel} • {entry.Vms.Count} VMs ({entry.Vms.Count(v => v.State.IsRunning())} running)",
                ServerConnectionStatus.Connecting => "Connecting...",
                ServerConnectionStatus.Error => "Connection error",
                _ => "Disconnected",
            };
            var sub = UiKit.MakeMuted(subText);
            sub.Margin = new Thickness(20, 0, 0, 0);

            var btn = new Button
            {
                Content = new StackPanel { Spacing = 2, Children = { top, sub } },
            };
            btn.Classes.Add(isSel ? "nav-item-selected" : "nav-item");
            AutomationProperties.SetName(btn, entry.Config.Label);
            var key = entry.Key;
            btn.Click += (_, _) => _controller.SelectServer(key);
            btn.ContextMenu = BuildServerContextMenu(entry);
            _serverListPanel.Children.Add(btn);
        }
    }

    private List<VmColumnDef> ActiveColumnDefs()
    {
        var visible = _controller.Preferences.VisibleColumns;
        var cols = AllColumns.Where(c => c.Key == "Name" || visible.Contains(c.Key)).ToList();
        return cols.Count == 0 ? [AllColumns[0]] : cols;
    }

    private void RenderVmTable()
    {
        var cols = ActiveColumnDefs();
        var colDefs = string.Join(",", cols.Select(c => c.Width));

        // Column headers
        var hdrGrid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions(colDefs),
            Margin = new Thickness(10, 4),
        };
        for (var i = 0; i < cols.Count; i++)
        {
            var col = cols[i];
            var arrow = _controller.SortColumn == col.Sort ? (_controller.SortAscending ? " ▲" : " ▼") : "";
            var lbl = new TextBlock { Text = col.Label + arrow };
            lbl.Classes.Add("col-header");
            var btn = new Button
            {
                Content = lbl,
                Padding = new Thickness(4, 2),
                HorizontalAlignment = HorizontalAlignment.Left,
            };
            btn.Classes.Add("toolbar");
            var sort = col.Sort;
            btn.Click += (_, _) => _controller.ToggleSort(sort);
            Grid.SetColumn(btn, i);
            hdrGrid.Children.Add(btn);
        }

        _colHeaderHost.Child = hdrGrid;

        // VM rows
        _vmRowsPanel.Children.Clear();
        var vms = _controller.GetVisibleVms();
        if (vms.Count == 0)
        {
            var empty = UiKit.MakeMuted("No virtual machines to display.");
            empty.Margin = new Thickness(14);
            _vmRowsPanel.Children.Add(empty);
            return;
        }

        foreach (var vm in vms)
        {
            var isSel = _controller.SelectedVmId == vm.Id;
            var grid = new Grid { ColumnDefinitions = new ColumnDefinitions(colDefs) };

            for (var i = 0; i < cols.Count; i++)
            {
                Control cell = cols[i].Key switch
                {
                    "Name" => new StackPanel
                    {
                        Orientation = Orientation.Horizontal,
                        Spacing = 6,
                        VerticalAlignment = VerticalAlignment.Center,
                        Children =
                        {
                            Icons.Create(Icons.Vm, 14, vm.State.IsRunning() ? UiKit.Success : UiKit.Muted),
                            new TextBlock
                            {
                                Text = vm.Name,
                                FontWeight = isSel ? FontWeight.DemiBold : FontWeight.Normal,
                                VerticalAlignment = VerticalAlignment.Center,
                            },
                        },
                    },
                    "State" => UiKit.MakeStatePill(vm.State),
                    "CpuUsage" => CellText(vm.State.IsRunning() ? $"{vm.CpuUsage}%" : ""),
                    "AssignedMemory" => CellText(Formatting.FormatMemoryMb(vm.AssignedMemoryMb)),
                    "Uptime" => CellText(Formatting.FormatUptime(vm.Uptime)),
                    "Status" => CellText(vm.Status),
                    "ConfigurationVersion" => CellText(vm.ConfigurationVersion),
                    "Generation" => CellText(vm.Generation.ToString(CultureInfo.InvariantCulture)),
                    "ReplicationHealth" => CellText(vm.ReplicationHealth),
                    "GuestOs" => CellText(vm.GuestOs),
                    "IpAddresses" => CellText(string.Join(", ", vm.IpAddresses.Take(2))),
                    _ => CellText(""),
                };
                Grid.SetColumn(cell, i);
                grid.Children.Add(cell);
            }

            var btn = new Button { Content = grid };
            btn.Classes.Add(isSel ? "vm-row-selected" : "vm-row");
            AutomationProperties.SetName(btn, vm.Name);
            var vmId = vm.Id;
            btn.Click += (_, _) =>
            {
                var now = DateTime.UtcNow;
                var isDouble = _lastClickedVmId == vmId && (now - _lastClickTimeUtc).TotalMilliseconds < 450;
                _lastClickedVmId = vmId;
                _lastClickTimeUtc = now;
                _controller.SelectVm(vmId);
                if (isDouble)
                {
                    LaunchSelectedConsole();
                }
            };
            btn.ContextMenu = BuildVmContextMenu(vm);
            _vmRowsPanel.Children.Add(btn);
        }
    }

    private static TextBlock CellText(string text) => new()
    {
        Text = text,
        VerticalAlignment = VerticalAlignment.Center,
        TextTrimming = TextTrimming.CharacterEllipsis,
    };

    private void RenderCheckpoints()
    {
        _checkpointsPanel.Children.Clear();
        if (_controller.SelectedVmId is null)
        {
            var msg = UiKit.MakeMuted("Select a virtual machine to view its checkpoints.");
            msg.Margin = new Thickness(8);
            _checkpointsPanel.Children.Add(msg);
            return;
        }

        if (_controller.Checkpoints.Count == 0)
        {
            var msg = UiKit.MakeMuted("No checkpoints for this virtual machine.");
            msg.Margin = new Thickness(8);
            _checkpointsPanel.Children.Add(msg);
            return;
        }

        foreach (var cp in _controller.Checkpoints)
        {
            var isSel = _controller.SelectedCheckpointId == cp.Id;
            var row = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Spacing = 6,
                Margin = new Thickness(cp.Depth * 18, 0, 0, 0),
                Children =
                {
                    Icons.Create(Icons.Checkpoint, 13, cp.IsCurrent ? UiKit.Accent : UiKit.Muted),
                    new TextBlock
                    {
                        Text = cp.Name + (cp.IsCurrent ? "  (Now)" : ""),
                        FontWeight = cp.IsCurrent ? FontWeight.DemiBold : FontWeight.Normal,
                    },
                    UiKit.MakeMuted(cp.CreationTime),
                },
            };
            var btn = new Button { Content = row };
            btn.Classes.Add(isSel ? "nav-item-selected" : "nav-item");
            var cpId = cp.Id;
            btn.Click += (_, _) => _controller.SelectCheckpoint(cpId);
            btn.ContextMenu = BuildCheckpointContextMenu(cp);
            _checkpointsPanel.Children.Add(btn);
        }
    }

    private void RenderDetailsTabs()
    {
        _summaryTextPanel.Children.Clear();
        _memoryTabPanel.Children.Clear();
        _networkTabPanel.Children.Clear();
        _replicationTabPanel.Children.Clear();

        var vm = _controller.ActiveVm;
        if (vm is null)
        {
            _thumbnailImage.IsVisible = false;
            _thumbnailPlaceholder.IsVisible = true;
            _thumbnailPlaceholder.Text = "No VM selected";
            _summaryTextPanel.Children.Add(UiKit.MakeMuted("Select a virtual machine to view details."));
            _memoryTabPanel.Children.Add(UiKit.MakeMuted("Select a virtual machine to view memory details."));
            _networkTabPanel.Children.Add(UiKit.MakeMuted("Select a virtual machine to view network adapters."));
            _replicationTabPanel.Children.Add(UiKit.MakeMuted("Select a virtual machine to view replication status."));
            return;
        }

        // Thumbnail
        if (_controller.VmThumbnail is { } thumb && thumb.Width > 0 && thumb.Height > 0)
        {
            _thumbnailImage.Source = CreateBitmapFromRgba(thumb.Width, thumb.Height, thumb.Rgba);
            _thumbnailImage.IsVisible = true;
            _thumbnailPlaceholder.IsVisible = false;
        }
        else
        {
            _thumbnailImage.IsVisible = false;
            _thumbnailPlaceholder.IsVisible = true;
            _thumbnailPlaceholder.Text = !vm.State.IsRunning()
                ? $"VM is {vm.State.Label()}"
                : _controller.VmMemory is null
                    ? "Loading preview..."
                    : "No preview available";
        }

        // Summary tab
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Virtual Machine:", vm.Name));
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("State:", vm.State.Label()));
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Generation:", $"Generation {vm.Generation} (Version {vm.ConfigurationVersion})"));
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Processors / CPU:", $"{vm.ProcessorCount} vCPU  •  {vm.CpuUsage}%"));
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Assigned Memory:", Formatting.FormatMemoryMb(vm.AssignedMemoryMb)));
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Uptime:", Formatting.FormatUptime(vm.Uptime)));
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Heartbeat:", vm.Heartbeat));
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Guest OS:", vm.GuestOs));
        _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Created:", vm.CreationTime));
        if (!string.IsNullOrWhiteSpace(vm.Notes))
        {
            _summaryTextPanel.Children.Add(UiKit.MakeKeyValueRow("Notes:", vm.Notes));
        }

        // Memory tab
        var mem = _controller.VmMemory;
        if (mem is not null)
        {
            _memoryTabPanel.Children.Add(UiKit.MakeKeyValueRow("Dynamic Memory:", mem.DynamicMemoryEnabled ? "Enabled" : "Disabled (Static)"));
            _memoryTabPanel.Children.Add(UiKit.MakeKeyValueRow("Startup RAM:", $"{mem.StartupMb} MB"));
            _memoryTabPanel.Children.Add(UiKit.MakeKeyValueRow("Assigned Memory:", $"{mem.AssignedMb} MB"));
            _memoryTabPanel.Children.Add(UiKit.MakeKeyValueRow("Minimum RAM:", $"{mem.MinimumMb} MB"));
            _memoryTabPanel.Children.Add(UiKit.MakeKeyValueRow("Maximum RAM:", $"{mem.MaximumMb} MB"));
            _memoryTabPanel.Children.Add(UiKit.MakeKeyValueRow("Memory Buffer:", $"{mem.BufferPercent}%"));
            _memoryTabPanel.Children.Add(UiKit.MakeKeyValueRow("Memory Weight:", mem.Weight.ToString(CultureInfo.InvariantCulture)));
            _memoryTabPanel.Children.Add(UiKit.MakeKeyValueRow("Status:", mem.Status));
        }
        else
        {
            _memoryTabPanel.Children.Add(UiKit.MakeMuted("Loading memory details..."));
        }

        // Networking tab
        if (_controller.VmAdapters.Count == 0)
        {
            _networkTabPanel.Children.Add(UiKit.MakeMuted("No network adapters attached."));
        }
        else
        {
            foreach (var nic in _controller.VmAdapters)
            {
                var card = new Border
                {
                    Child = new StackPanel
                    {
                        Spacing = 2,
                        Children =
                        {
                            new TextBlock
                            {
                                Text = $"{nic.Name}{(nic.IsLegacy ? " (Legacy)" : "")}  —  {nic.SwitchName}",
                                FontWeight = FontWeight.DemiBold,
                            },
                            UiKit.MakeMuted(
                                $"MAC: {nic.MacAddress} ({(nic.StaticMacAddress ? "Static" : "Dynamic")})"
                                + (nic.VlanId is { } vid ? $"  •  VLAN {vid}" : "")
                                + $"  •  Status: {nic.Status}"),
                            UiKit.MakeMuted(
                                nic.IpAddresses.Count > 0
                                    ? $"IP Addresses: {string.Join(", ", nic.IpAddresses)}"
                                    : "IP Addresses: (none reported)"),
                        },
                    },
                };
                card.Classes.Add("card");
                _networkTabPanel.Children.Add(card);
            }
        }

        // Replication tab
        var repl = _controller.VmReplication;
        if (repl is not null)
        {
            _replicationTabPanel.Children.Add(UiKit.MakeKeyValueRow("Replication Enabled:", repl.Enabled ? "Yes" : "No"));
            _replicationTabPanel.Children.Add(UiKit.MakeKeyValueRow("Mode:", repl.Mode));
            _replicationTabPanel.Children.Add(UiKit.MakeKeyValueRow("State:", repl.State));
            _replicationTabPanel.Children.Add(UiKit.MakeKeyValueRow("Health:", repl.Health));
            if (repl.Enabled)
            {
                _replicationTabPanel.Children.Add(UiKit.MakeKeyValueRow("Primary Server:", repl.PrimaryServer));
                _replicationTabPanel.Children.Add(UiKit.MakeKeyValueRow("Replica Server:", repl.ReplicaServer));
                _replicationTabPanel.Children.Add(UiKit.MakeKeyValueRow("Last Replication:", repl.LastReplicationTime));
            }
        }
        else
        {
            _replicationTabPanel.Children.Add(UiKit.MakeMuted("Loading replication details..."));
        }
    }

    private void RenderActionsPane()
    {
        _actionsPanel.Children.Clear();
        var srv = _controller.ActiveServer;
        if (srv is null)
        {
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Server, "Connect to Server...", UiKit.Accent, () => CommonDialogs.OpenConnectServer(this, _controller)));
            return;
        }

        // Server actions
        _actionsPanel.Children.Add(UiKit.MakeSectionHeading(srv.Config.Label, new Thickness(4, 4, 4, 2)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Plus, "Quick Create...", UiKit.Accent, OpenQuickCreate));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Plus, "New Virtual Machine...", UiKit.Accent, OpenNewVmWizard));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Disk, "New Hard Disk...", null, () => StorageWizards.OpenNewVhd(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Disk, "New Floppy Disk...", null, () => StorageWizards.OpenNewFloppy(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Import, "Import Virtual Machine...", null, () => VmWizards.OpenImportVm(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Settings, "Hyper-V Settings...", null, () => _ = HostSettingsWindow.OpenAsync(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Switch, "Virtual Switch Manager...", null, () => _ = SwitchManagerWindow.OpenAsync(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.San, "Virtual SAN Manager...", null, () => _ = SanManagerWindow.OpenAsync(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Disk, "Edit Disk...", null, () => StorageWizards.OpenEditVhd(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Inspect, "Inspect Disk...", null, () => StorageWizards.OpenInspectVhd(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Refresh, "Active Jobs...", null, () => _ = JobsAndEventsWindows.OpenJobsAsync(this, _controller, srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Inspect, "Hyper-V Event Logs...", null, () => _ = JobsAndEventsWindows.OpenEventsAsync(this, _controller, srv.Key)));

        var vmmsRunning = srv.HostInfo?.VmmsRunning ?? true;
        _actionsPanel.Children.Add(UiKit.MakeIconButton(
            "action-item",
            Icons.Power,
            vmmsRunning ? "Stop Service (vmms)" : "Start Service (vmms)",
            vmmsRunning ? UiKit.Danger : UiKit.Success,
            () => _ = _controller.RunOnClientAsync(
                srv.Key,
                vmmsRunning ? "Stopping vmms service..." : "Starting vmms service...",
                c => c.SetVmmsServiceRunningAsync(!vmmsRunning),
                vmmsRunning ? "Stopped vmms service." : "Started vmms service.")));

        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Refresh, "Refresh", null, () => _ = _controller.RefreshServerAsync(srv.Key)));
        _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Delete, "Remove Server", UiKit.Muted, () => _ = _controller.RemoveServerAsync(srv.Key)));

        // Selected VM actions
        var vm = _controller.ActiveVm;
        if (vm is not null)
        {
            _actionsPanel.Children.Add(UiKit.MakeSectionHeading(vm.Name));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.ConnectConsole, "Connect...", UiKit.Accent, LaunchSelectedConsole));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Settings, "Settings...", null, () => _ = VmSettingsWindow.OpenAsync(this, _controller, srv.Key, vm.Id)));

            if (vm.State.CanStart())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Play, "Start", UiKit.Success, () => _ = _controller.VmPowerAsync(srv.Key, vm.Id, vm.Name, VirtualMachineAction.Start)));
            }

            if (vm.State.CanTurnOff())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Stop, "Turn Off...", UiKit.Danger, () => ConfirmAndPower(VirtualMachineAction.TurnOff, "Turn Off Virtual Machine", $"Turn off '{vm.Name}' immediately? Unsaved data may be lost.")));
            }

            if (vm.State.CanShutDown())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Power, "Shut Down...", null, () => _ = _controller.VmShutDownAsync(srv.Key, vm.Id, vm.Name)));
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Reset, "Restart Guest", null, () => _ = _controller.VmRestartGuestAsync(srv.Key, vm.Id, vm.Name)));
            }

            if (vm.State.CanSave())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Save, "Save", null, () => _ = _controller.VmPowerAsync(srv.Key, vm.Id, vm.Name, VirtualMachineAction.Save)));
            }

            if (vm.State.CanPause())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Pause, "Pause", UiKit.Warning, () => _ = _controller.VmPowerAsync(srv.Key, vm.Id, vm.Name, VirtualMachineAction.Pause)));
            }

            if (vm.State.CanResume())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Play, "Resume", UiKit.Success, () => _ = _controller.VmPowerAsync(srv.Key, vm.Id, vm.Name, VirtualMachineAction.Start)));
            }

            if (vm.State.CanReset())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Reset, "Reset...", UiKit.Warning, () => ConfirmAndPower(VirtualMachineAction.Reset, "Reset Virtual Machine", $"Hard reset '{vm.Name}'?")));
            }

            if (vm.State.CanDeleteSavedState())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Delete, "Delete Saved State...", UiKit.Danger, () =>
                    CommonDialogs.OpenConfirm(this, "Delete Saved State", $"Discard saved state for '{vm.Name}'?", "Delete Saved State", true, () =>
                        _ = _controller.RunOnClientAsync(srv.Key, $"Deleting saved state for '{vm.Name}'...", c => c.VmDeleteSavedStateAsync(vm.Id), $"Deleted saved state for '{vm.Name}'."))));
            }

            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Checkpoint, "Checkpoint", null, () =>
                _ = _controller.RunOnClientAsync(srv.Key, $"Creating checkpoint for '{vm.Name}'...", c => c.CreateCheckpointAsync(vm.Id, null), $"Created checkpoint for '{vm.Name}'.")));

            if (_controller.Checkpoints.Any(c => c.IsCurrent))
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Revert, "Revert...", UiKit.Warning, () =>
                    CommonDialogs.OpenConfirm(this, "Revert Virtual Machine", $"Revert '{vm.Name}' to its current checkpoint? Current changes will be lost.", "Revert", true, () =>
                        _ = _controller.RunOnClientAsync(srv.Key, $"Reverting '{vm.Name}'...", c => c.RevertToCurrentCheckpointAsync(vm.Id), $"Reverted '{vm.Name}'."))));
            }

            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Export, "Export...", null, () => VmWizards.OpenExportVm(this, _controller, srv.Key, vm.Id, vm.Name)));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Switch, "Move...", null, () => VmWizards.OpenMoveVm(this, _controller, srv.Key, vm.Id, vm.Name)));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Rename, "Rename...", null, () =>
                CommonDialogs.OpenPrompt(this, "Rename Virtual Machine", "New virtual machine name:", vm.Name, "Rename", newName =>
                    _ = _controller.RunOnClientAsync(srv.Key, $"Renaming '{vm.Name}'...", c => c.VmRenameAsync(vm.Id, newName), $"Renamed VM to '{newName}'."))));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Shield, "Enable Replication...", null, () => VmWizards.OpenEnableReplication(this, _controller, srv.Key, vm.Id, vm.Name)));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Shield, "View Replication Health...", null, () => _ = VmWizards.OpenReplicationHealthAsync(this, _controller, srv.Key, vm.Id)));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Upgrade, "Upgrade Config Version...", null, () =>
                CommonDialogs.OpenConfirm(this, "Upgrade Configuration Version", $"Upgrade '{vm.Name}' to the host's latest Hyper-V configuration version?", "Upgrade", false, () =>
                    _ = _controller.RunOnClientAsync(srv.Key, $"Upgrading '{vm.Name}'...", c => c.VmUpgradeVersionAsync(vm.Id), $"Upgraded '{vm.Name}'."))));

            if (vm.State.CanDelete())
            {
                _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Delete, "Delete...", UiKit.Danger, () =>
                    _ = OpenDeleteVmDialogAsync(srv.Key, vm.Id, vm.Name)));
            }
        }

        // Selected Checkpoint actions
        var cp = _controller.ActiveCheckpoint;
        if (vm is not null && cp is not null)
        {
            _actionsPanel.Children.Add(UiKit.MakeSectionHeading($"Checkpoint: {cp.Name}"));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Settings, "Settings...", null, () =>
                _ = CheckpointSettingsWindow.OpenAsync(this, _controller, srv.Key, vm.Id, cp.Id)));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Revert, "Apply...", UiKit.Accent, () =>
                CommonDialogs.OpenConfirm(this, "Apply Checkpoint", $"Apply checkpoint '{cp.Name}' to '{vm.Name}'?", "Apply", true, () =>
                    _ = _controller.RunOnClientAsync(srv.Key, $"Applying checkpoint '{cp.Name}'...", c => c.ApplyCheckpointAsync(vm.Id, cp.Id), $"Applied checkpoint '{cp.Name}'."))));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Rename, "Rename...", null, () =>
                CommonDialogs.OpenPrompt(this, "Rename Checkpoint", "New checkpoint name:", cp.Name, "Rename", newName =>
                    _ = _controller.RunOnClientAsync(srv.Key, $"Renaming checkpoint...", c => c.RenameCheckpointAsync(vm.Id, cp.Id, newName), $"Renamed checkpoint to '{newName}'."))));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Export, "Export Checkpoint...", null, () =>
                CommonDialogs.OpenPrompt(this, "Export Checkpoint", "Destination directory on Hyper-V host:", @"C:\HyperV-Exports", "Export", dest =>
                    _ = _controller.RunOnClientAsync(srv.Key, $"Exporting checkpoint '{cp.Name}'...", c => c.ExportCheckpointAsync(vm.Id, cp.Id, dest), $"Exported checkpoint '{cp.Name}'."))));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Delete, "Delete Checkpoint...", UiKit.Danger, () =>
                CommonDialogs.OpenConfirm(this, "Delete Checkpoint", $"Delete checkpoint '{cp.Name}'?", "Delete", true, () =>
                    _ = _controller.RunOnClientAsync(srv.Key, $"Deleting checkpoint '{cp.Name}'...", c => c.DeleteCheckpointAsync(vm.Id, cp.Id, false), $"Deleted checkpoint '{cp.Name}'."))));
            _actionsPanel.Children.Add(UiKit.MakeIconButton("action-item", Icons.Delete, "Delete Checkpoint Subtree...", UiKit.Danger, () =>
                CommonDialogs.OpenConfirm(this, "Delete Checkpoint Subtree", $"Delete checkpoint '{cp.Name}' and ALL child checkpoints?", "Delete Subtree", true, () =>
                    _ = _controller.RunOnClientAsync(srv.Key, $"Deleting checkpoint subtree...", c => c.DeleteCheckpointAsync(vm.Id, cp.Id, true), $"Deleted checkpoint subtree '{cp.Name}'."))));
        }
    }

    private void WithServer(Action<ServerEntry> action)
    {
        if (_controller.ActiveServer is { } srv)
        {
            action(srv);
        }
    }

    private void WithVm(Action<ServerEntry, VmSummary> action)
    {
        if (_controller.ActiveServer is { } srv && _controller.ActiveVm is { } vm)
        {
            action(srv, vm);
        }
    }

    private void OpenNewVmWizard() =>
        WithServer(s => VmWizards.OpenNewVm(this, _controller, s.Key, s.Switches));

    private void OpenQuickCreate() =>
        WithServer(s => QuickCreateWindow.Open(this, _controller, s.Key, s.Switches));

    private async Task OpenDeleteVmDialogAsync(string serverKey, string vmId, string vmName)
    {
        var diskPaths = await _controller.QueryClientAsync(
            serverKey, $"Checking disks for '{vmName}'...", c => c.ListVmHardDiskPathsAsync(vmId)) ?? [];
        var msg = $"Are you sure you want to permanently delete virtual machine '{vmName}'?\n\n"
            + "The virtual machine configuration will be deleted. Attached virtual hard disks remain on disk:";
        msg += diskPaths.Count == 0
            ? "\n  • (No attached virtual hard disks)"
            : string.Concat(diskPaths.Select(p => $"\n  • {p}"));
        CommonDialogs.OpenConfirm(this, "Delete Virtual Machine", msg, "Delete", true, () =>
            _ = _controller.RunOnClientAsync(serverKey, $"Deleting '{vmName}'...", c => c.VmDeleteAsync(vmId), $"Deleted '{vmName}'."));
    }

    private ContextMenu BuildServerContextMenu(ServerEntry entry)
    {
        var menu = new ContextMenu();
        var connected = entry.Status == ServerConnectionStatus.Connected;
        var sk = entry.Key;
        menu.Items.Add(UiKit.MakeMenuItem(connected ? "Refresh" : "Connect", () =>
        {
            _controller.SelectServer(sk);
            _ = _controller.RefreshServerAsync(sk);
        }));
        if (connected)
        {
            menu.Items.Add(new Separator());
            menu.Items.Add(UiKit.MakeMenuItem("Quick Create...", () => QuickCreateWindow.Open(this, _controller, sk, entry.Switches)));
            menu.Items.Add(UiKit.MakeMenuItem("New Virtual Machine...", () => VmWizards.OpenNewVm(this, _controller, sk, entry.Switches)));
            menu.Items.Add(UiKit.MakeMenuItem("Import Virtual Machine...", () => VmWizards.OpenImportVm(this, _controller, sk)));
            menu.Items.Add(new Separator());
            menu.Items.Add(UiKit.MakeMenuItem("Hyper-V Settings...", () => _ = HostSettingsWindow.OpenAsync(this, _controller, sk)));
            menu.Items.Add(UiKit.MakeMenuItem("Virtual Switch Manager...", () => _ = SwitchManagerWindow.OpenAsync(this, _controller, sk)));
            menu.Items.Add(UiKit.MakeMenuItem("Virtual SAN Manager...", () => _ = SanManagerWindow.OpenAsync(this, _controller, sk)));
            menu.Items.Add(new Separator());
            menu.Items.Add(UiKit.MakeMenuItem("Active Jobs / Tasks...", () => _ = JobsAndEventsWindows.OpenJobsAsync(this, _controller, sk)));
            menu.Items.Add(UiKit.MakeMenuItem("Hyper-V Event Logs...", () => _ = JobsAndEventsWindows.OpenEventsAsync(this, _controller, sk)));
            menu.Items.Add(new Separator());
            var vmmsRunning = entry.HostInfo?.VmmsRunning ?? true;
            menu.Items.Add(UiKit.MakeMenuItem(
                vmmsRunning ? "Stop Service (vmms)" : "Start Service (vmms)",
                () => _ = _controller.RunOnClientAsync(
                    sk,
                    vmmsRunning ? "Stopping vmms service..." : "Starting vmms service...",
                    c => c.SetVmmsServiceRunningAsync(!vmmsRunning),
                    vmmsRunning ? "Stopped vmms service." : "Started vmms service.")));
        }

        menu.Items.Add(new Separator());
        menu.Items.Add(UiKit.MakeMenuItem("Remove Server", () => _ = _controller.RemoveServerAsync(sk)));
        return menu;
    }

    private ContextMenu BuildVmContextMenu(VmSummary vm)
    {
        var menu = new ContextMenu();
        var vid = vm.Id;
        var vname = vm.Name;
        var vstate = vm.State;

        menu.Items.Add(UiKit.MakeMenuItem("Connect...", () =>
        {
            _controller.SelectVm(vid);
            LaunchSelectedConsole();
        }));
        menu.Items.Add(UiKit.MakeMenuItem("Settings...", () => WithServer(s => _ = VmSettingsWindow.OpenAsync(this, _controller, s.Key, vid))));
        menu.Items.Add(new Separator());

        if (vstate.CanStart() || vstate.CanResume())
        {
            menu.Items.Add(UiKit.MakeMenuItem(vstate.CanResume() ? "Resume" : "Start", () =>
                WithServer(s => _ = _controller.VmPowerAsync(s.Key, vid, vname, VirtualMachineAction.Start))));
        }

        if (vstate.CanShutDown())
        {
            menu.Items.Add(UiKit.MakeMenuItem("Shut Down...", () => WithServer(s => _ = _controller.VmShutDownAsync(s.Key, vid, vname))));
            menu.Items.Add(UiKit.MakeMenuItem("Restart Guest", () => WithServer(s => _ = _controller.VmRestartGuestAsync(s.Key, vid, vname))));
        }

        if (vstate.CanTurnOff())
        {
            menu.Items.Add(UiKit.MakeMenuItem("Turn Off...", () =>
            {
                _controller.SelectVm(vid);
                ConfirmAndPower(VirtualMachineAction.TurnOff, "Turn Off Virtual Machine", $"Turn off '{vname}' immediately? Unsaved data may be lost.");
            }));
        }

        if (vstate.CanSave())
        {
            menu.Items.Add(UiKit.MakeMenuItem("Save", () => WithServer(s => _ = _controller.VmPowerAsync(s.Key, vid, vname, VirtualMachineAction.Save))));
        }

        if (vstate.CanPause())
        {
            menu.Items.Add(UiKit.MakeMenuItem("Pause", () => WithServer(s => _ = _controller.VmPowerAsync(s.Key, vid, vname, VirtualMachineAction.Pause))));
        }

        if (vstate.CanReset())
        {
            menu.Items.Add(UiKit.MakeMenuItem("Reset...", () =>
            {
                _controller.SelectVm(vid);
                ConfirmAndPower(VirtualMachineAction.Reset, "Reset Virtual Machine", $"Hard reset '{vname}'?");
            }));
        }

        menu.Items.Add(new Separator());
        menu.Items.Add(UiKit.MakeMenuItem("Checkpoint", () => WithServer(s =>
            _ = _controller.RunOnClientAsync(s.Key, $"Creating checkpoint for '{vname}'...", c => c.CreateCheckpointAsync(vid, null), $"Created checkpoint for '{vname}'."))));
        menu.Items.Add(UiKit.MakeMenuItem("Export...", () => WithServer(s => VmWizards.OpenExportVm(this, _controller, s.Key, vid, vname))));
        menu.Items.Add(UiKit.MakeMenuItem("Move...", () => WithServer(s => VmWizards.OpenMoveVm(this, _controller, s.Key, vid, vname))));
        menu.Items.Add(UiKit.MakeMenuItem("Rename...", () => WithServer(s =>
            CommonDialogs.OpenPrompt(this, "Rename Virtual Machine", "New virtual machine name:", vname, "Rename", newName =>
                _ = _controller.RunOnClientAsync(s.Key, $"Renaming '{vname}'...", c => c.VmRenameAsync(vid, newName), $"Renamed VM to '{newName}'.")))));
        menu.Items.Add(new Separator());
        menu.Items.Add(UiKit.MakeMenuItem("Enable Replication...", () => WithServer(s => VmWizards.OpenEnableReplication(this, _controller, s.Key, vid, vname))));
        menu.Items.Add(UiKit.MakeMenuItem("View Replication Health...", () => WithServer(s => _ = VmWizards.OpenReplicationHealthAsync(this, _controller, s.Key, vid))));
        menu.Items.Add(UiKit.MakeMenuItem("Upgrade Configuration Version...", () => WithServer(s =>
            CommonDialogs.OpenConfirm(this, "Upgrade Configuration Version", $"Upgrade '{vname}' to the host's latest Hyper-V configuration version?", "Upgrade", false, () =>
                _ = _controller.RunOnClientAsync(s.Key, $"Upgrading '{vname}'...", c => c.VmUpgradeVersionAsync(vid), $"Upgraded '{vname}'.")))));

        if (vstate.CanDelete())
        {
            menu.Items.Add(new Separator());
            menu.Items.Add(UiKit.MakeMenuItem("Delete...", () => WithServer(s => _ = OpenDeleteVmDialogAsync(s.Key, vid, vname))));
        }

        return menu;
    }

    private ContextMenu BuildCheckpointContextMenu(CheckpointNode cp)
    {
        var menu = new ContextMenu();
        var cid = cp.Id;
        var cname = cp.Name;
        menu.Items.Add(UiKit.MakeMenuItem("Settings...", () => WithVm((s, vm) =>
            _ = CheckpointSettingsWindow.OpenAsync(this, _controller, s.Key, vm.Id, cid))));
        menu.Items.Add(UiKit.MakeMenuItem("Apply...", () => WithVm((s, vm) =>
            CommonDialogs.OpenConfirm(this, "Apply Checkpoint", $"Apply checkpoint '{cname}' to '{vm.Name}'?", "Apply", true, () =>
                _ = _controller.RunOnClientAsync(s.Key, $"Applying checkpoint '{cname}'...", c => c.ApplyCheckpointAsync(vm.Id, cid), $"Applied checkpoint '{cname}'.")))));
        menu.Items.Add(UiKit.MakeMenuItem("Rename...", () => WithVm((s, vm) =>
            CommonDialogs.OpenPrompt(this, "Rename Checkpoint", "New checkpoint name:", cname, "Rename", newName =>
                _ = _controller.RunOnClientAsync(s.Key, "Renaming checkpoint...", c => c.RenameCheckpointAsync(vm.Id, cid, newName), $"Renamed checkpoint to '{newName}'.")))));
        menu.Items.Add(UiKit.MakeMenuItem("Export...", () => WithVm((s, vm) =>
            CommonDialogs.OpenPrompt(this, "Export Checkpoint", "Destination directory on Hyper-V host:", @"C:\HyperV-Exports", "Export", dest =>
                _ = _controller.RunOnClientAsync(s.Key, $"Exporting checkpoint '{cname}'...", c => c.ExportCheckpointAsync(vm.Id, cid, dest), $"Exported checkpoint '{cname}'.")))));
        menu.Items.Add(new Separator());
        menu.Items.Add(UiKit.MakeMenuItem("Delete Checkpoint...", () => WithVm((s, vm) =>
            CommonDialogs.OpenConfirm(this, "Delete Checkpoint", $"Delete checkpoint '{cname}'?", "Delete", true, () =>
                _ = _controller.RunOnClientAsync(s.Key, $"Deleting checkpoint '{cname}'...", c => c.DeleteCheckpointAsync(vm.Id, cid, false), $"Deleted checkpoint '{cname}'.")))));
        menu.Items.Add(UiKit.MakeMenuItem("Delete Checkpoint Subtree...", () => WithVm((s, vm) =>
            CommonDialogs.OpenConfirm(this, "Delete Checkpoint Subtree", $"Delete checkpoint '{cname}' and ALL child checkpoints?", "Delete Subtree", true, () =>
                _ = _controller.RunOnClientAsync(s.Key, "Deleting checkpoint subtree...", c => c.DeleteCheckpointAsync(vm.Id, cid, true), $"Deleted checkpoint subtree '{cname}'.")))));
        return menu;
    }

    private void LaunchSelectedConsole() =>
        WithVm((srv, vm) =>
        {
            var console = new VmConsoleWindow(_controller, srv.Key, srv.Config, vm);
            console.Show();
        });

    private void ConfirmAndPower(VirtualMachineAction action, string title, string message) =>
        WithVm((srv, vm) =>
        {
            if (!_controller.Preferences.ConfirmDestructiveActions)
            {
                _ = _controller.VmPowerAsync(srv.Key, vm.Id, vm.Name, action);
                return;
            }

            CommonDialogs.OpenConfirm(this, title, message, title.Split(' ')[0], true, () =>
                _ = _controller.VmPowerAsync(srv.Key, vm.Id, vm.Name, action));
        });

    private static WriteableBitmap CreateBitmapFromRgba(int width, int height, byte[] rgba)
    {
        var bgra = new byte[width * height * 4];
        for (var i = 0; i < bgra.Length && i + 3 < rgba.Length; i += 4)
        {
            bgra[i] = rgba[i + 2];
            bgra[i + 1] = rgba[i + 1];
            bgra[i + 2] = rgba[i];
            bgra[i + 3] = rgba[i + 3];
        }

        var bmp = new WriteableBitmap(
            new PixelSize(width, height),
            new Vector(96, 96),
            PixelFormat.Bgra8888,
            AlphaFormat.Opaque);
        using var fb = bmp.Lock();
        for (var row = 0; row < height; row++)
        {
            Marshal.Copy(bgra, row * width * 4, fb.Address + (row * fb.RowBytes), width * 4);
        }

        return bmp;
    }
}
