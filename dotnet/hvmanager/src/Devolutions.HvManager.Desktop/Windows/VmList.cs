using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Windows;

public enum VmColumn
{
    Name,
    State,
    CpuUsage,
    AssignedMemory,
    Uptime,
    Status,
    ConfigurationVersion,
    Generation,
    ReplicationHealth,
    GuestOs,
    IpAddresses,
}

public static class VmColumns
{
    public static IReadOnlyList<VmColumn> All { get; } =
    [
        VmColumn.Name,
        VmColumn.State,
        VmColumn.CpuUsage,
        VmColumn.AssignedMemory,
        VmColumn.Uptime,
        VmColumn.Status,
        VmColumn.ConfigurationVersion,
        VmColumn.Generation,
        VmColumn.ReplicationHealth,
        VmColumn.GuestOs,
        VmColumn.IpAddresses,
    ];

    public static IReadOnlyList<VmColumn> Default { get; } =
    [
        VmColumn.Name,
        VmColumn.State,
        VmColumn.CpuUsage,
        VmColumn.AssignedMemory,
        VmColumn.Uptime,
        VmColumn.Status,
        VmColumn.ConfigurationVersion,
    ];

    /// <summary>Its name in the preferences.</summary>
    public static string Key(this VmColumn column) => column switch
    {
        VmColumn.Name => "Name",
        VmColumn.State => "State",
        VmColumn.CpuUsage => "CpuUsage",
        VmColumn.AssignedMemory => "AssignedMemory",
        VmColumn.Uptime => "Uptime",
        VmColumn.Status => "Status",
        VmColumn.ConfigurationVersion => "ConfigurationVersion",
        VmColumn.Generation => "Generation",
        VmColumn.ReplicationHealth => "ReplicationHealth",
        VmColumn.GuestOs => "GuestOs",
        _ => "IpAddresses",
    };

    public static VmColumn? FromKey(string? key) => All.Where(column => column.Key() == key).Select(column => (VmColumn?)column).FirstOrDefault();

    /// <summary>The columns of the preferences, which always have the name.</summary>
    public static IReadOnlyList<VmColumn> FromKeys(IEnumerable<string> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var columns = new List<VmColumn>();
        foreach (var key in keys)
        {
            if (FromKey(key) is { } column && !columns.Contains(column))
            {
                columns.Add(column);
            }
        }

        if (columns.Count == 0)
        {
            return Default;
        }

        if (!columns.Contains(VmColumn.Name))
        {
            columns.Insert(0, VmColumn.Name);
        }

        return columns;
    }

    public static string Label(this VmColumn column) => column switch
    {
        VmColumn.Name => "Name",
        VmColumn.State => "State",
        VmColumn.CpuUsage => "CPU Usage",
        VmColumn.AssignedMemory => "Assigned Memory",
        VmColumn.Uptime => "Uptime",
        VmColumn.Status => "Status",
        VmColumn.ConfigurationVersion => "Configuration Version",
        VmColumn.Generation => "Generation",
        VmColumn.ReplicationHealth => "Replication Health",
        VmColumn.GuestOs => "Operating System",
        _ => "IP Addresses",
    };

    /// <summary>Its width at first, in thousandths of the width of an average column.</summary>
    internal static uint DefaultWidth(this VmColumn column) => column switch
    {
        VmColumn.Name => 2300,
        VmColumn.State => 1100,
        VmColumn.CpuUsage => 850,
        VmColumn.AssignedMemory => 1150,
        VmColumn.Uptime => 1000,
        VmColumn.Status => 1500,
        VmColumn.ConfigurationVersion => 1250,
        VmColumn.Generation => 850,
        VmColumn.ReplicationHealth => 1250,
        VmColumn.GuestOs => 1600,
        _ => 1500,
    };

    public static int Compare(this VmColumn column, VmSummary a, VmSummary b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);
        return column switch
        {
            VmColumn.CpuUsage => a.CpuUsage.CompareTo(b.CpuUsage),
            VmColumn.AssignedMemory => a.AssignedMemoryMb.CompareTo(b.AssignedMemoryMb),
            VmColumn.Uptime => a.Uptime.CompareTo(b.Uptime),
            VmColumn.ConfigurationVersion => CompareVersions(VersionOf(a), VersionOf(b)),
            VmColumn.Generation => a.Generation.CompareTo(b.Generation),
            VmColumn.IpAddresses => CompareAddresses(a.IpAddresses.FirstOrDefault(), b.IpAddresses.FirstOrDefault()),
            _ => string.CompareOrdinal(column.Text(a).ToLowerInvariant(), column.Text(b).ToLowerInvariant()),
        };
    }

    /// <summary>What its cell says about a virtual machine.</summary>
    public static string Text(this VmColumn column, VmSummary vm)
    {
        ArgumentNullException.ThrowIfNull(vm);

        // One that does not run uses nothing.
        string IfUsed(string text) => vm.State.UsesHost() ? text : "";
        return column switch
        {
            VmColumn.Name => vm.Name,
            VmColumn.State => vm.StateLabel(),
            VmColumn.CpuUsage => IfUsed($"{vm.CpuUsage}%"),
            VmColumn.AssignedMemory => IfUsed(Format.FormatMemoryMb(vm.AssignedMemoryMb)),
            VmColumn.Uptime => IfUsed(Format.FormatUptime(vm.Uptime)),
            VmColumn.Status => vm.Task?.Label ?? vm.Status,
            VmColumn.ConfigurationVersion => vm.ConfigurationVersion,
            VmColumn.Generation => vm.Generation.ToString(CultureInfo.InvariantCulture),
            VmColumn.ReplicationHealth => vm.Replication.IsEnabled ? vm.Replication.Relationship.Health.Label() : "",
            VmColumn.GuestOs => vm.GuestOs,
            _ => string.Join(", ", vm.IpAddresses),
        };
    }

    /// <summary><c>9.0</c> comes before <c>10.0</c>.</summary>
    private static uint[] VersionOf(VmSummary vm) =>
        [.. vm.ConfigurationVersion.Split('.').Select(part => uint.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : 0)];

    private static int CompareVersions(uint[] a, uint[] b)
    {
        for (var index = 0; index < Math.Min(a.Length, b.Length); index++)
        {
            var order = a[index].CompareTo(b[index]);
            if (order != 0)
            {
                return order;
            }
        }

        return a.Length.CompareTo(b.Length);
    }

    /// <summary>None first, then IPv4 before IPv6, then by their bytes.</summary>
    private static int CompareAddresses(IPAddress? a, IPAddress? b)
    {
        if (a is null || b is null)
        {
            return (a is not null).CompareTo(b is not null);
        }

        var family = (a.AddressFamily == AddressFamily.InterNetworkV6).CompareTo(b.AddressFamily == AddressFamily.InterNetworkV6);
        return family != 0 ? family : a.GetAddressBytes().AsSpan().SequenceCompareTo(b.GetAddressBytes());
    }
}

/// <summary>The columns with their widths.</summary>
internal sealed record Layout(IReadOnlyList<(VmColumn Column, uint Width)> Columns)
{
    public static Layout New(IReadOnlyList<VmColumn> columns, IReadOnlyDictionary<string, uint> widths) =>
        new([.. columns.Select(column => (column, widths.TryGetValue(column.Key(), out var width) && width > 0 ? width : column.DefaultWidth()))]);

    public string Tracks() => string.Join(",", Columns.Select(column => $"{column.Width}*"));

    /// <summary>
    /// The widths after the user moved a separator: the whole keeps its width, so that a column that is added later has a
    /// place.
    /// </summary>
    public SortedDictionary<string, uint> Resized(IReadOnlyList<double> weights)
    {
        var all = weights.Sum();
        var whole = Columns.Aggregate(0.0, (sum, column) => sum + column.Width);
        var widths = new SortedDictionary<string, uint>(StringComparer.Ordinal);
        foreach (var ((column, _), weight) in Columns.Zip(weights))
        {
            var width = weight / Math.Max(all, double.Epsilon) * whole;
            widths[column.Key()] = (uint)Math.Clamp(Math.Round(width, MidpointRounding.AwayFromZero), 1, uint.MaxValue);
        }

        return widths;
    }

    public bool Equals(Layout? other) => other is not null && Columns.SequenceEqual(other.Columns);

    public override int GetHashCode() => Columns.Count;
}

/// <summary>The list of virtual machines, and its columns.</summary>
public static class VmList
{
    private const double RowPadding = 10;

    public static Border Build(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var scope = state.Scope;
        var layout = scope.Memo(() => Layout.New(state.Columns.Get(), state.ColumnWidths.Get()));

        var titleBar = TitleBar(state);
        DockPanel.SetDock(titleBar, Dock.Top);

        var header = new Border
        {
            ContextMenu = Menus.SmallMenu("Add/Remove Columns\u2026", () => state.ReportFailure(() => ColumnsDialog.Open(state))),
        };
        header.Classes.Add("list-header");
        DockPanel.SetDock(header, Dock.Top);
        scope.Effect(() => header.Child = HeaderRow(state, layout.Get()));

        var list = new ListBox
        {
            SelectionMode = SelectionMode.Multiple,
            Background = Brushes.Transparent,
            Padding = new(0, 2),
            ContextMenu = Menus.ContextMenu(state, state => Commands.VmSection(state) is { } section ? [section] : []),
        };
        AutomationProperties.SetName(list, "Virtual Machines");

        var rows = new Rows(state, list);
        list.SelectionChanged += (_, _) => rows.ReportSelection();
        scope.Effect(() => rows.Update(state.VisibleVms(), layout.Get()));

        var notice = new TextBlock
        {
            Margin = new(14),
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Top,
        };
        notice.Classes.Add("muted");
        scope.Effect(() =>
        {
            var text = ReasonToBeEmpty(state);
            notice.IsVisible = text is not null;
            notice.Text = text ?? "";
        });
        var body = new Grid();
        body.Children.Add(list);
        body.Children.Add(notice);

        var dock = new DockPanel();
        dock.Children.Add(titleBar);
        dock.Children.Add(header);
        dock.Children.Add(body);
        var border = new Border { Child = dock };
        border.Classes.Add("pane");
        return border;
    }

    /// <summary>Why the list has no rows. Tracked.</summary>
    private static string? ReasonToBeEmpty(AppState state)
    {
        if (state.ActiveServer() is not { } server)
        {
            return "Connect to a server to see its virtual machines.";
        }

        return server.Status switch
        {
            ServerStatus.DisconnectedStatus => "Not connected to this server.",
            ServerStatus.ConnectingStatus => "Connecting\u2026",
            ServerStatus.FailedStatus { Reason: var reason } => $"Cannot connect to this server. {reason}",
            ServerStatus.LostStatus { Reason: var reason } => $"The connection to this server was lost. {reason}",
            _ when !server.IsServiceRunning =>
                "The Virtual Machine Management service does not run on this server. Start it to manage its virtual machines.",
            _ when server.Vms.Count == 0 => "There are no virtual machines on this server.",
            _ => state.VisibleVms().Count == 0 ? "No virtual machine has this text." : null,
        };
    }

    private static Border TitleBar(AppState state)
    {
        var columns = new Button { Content = "Columns\u2026" };
        columns.Classes.Add("toolbar");
        columns.Click += (_, _) => state.ReportFailure(() => ColumnsDialog.Open(state));
        var filter = new TextBox { Watermark = "Filter virtual machines", Width = 210 };
        filter.TextChanged += (_, _) => state.FilterText.Set(filter.Text ?? "");
        var tools = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        tools.Children.Add(filter);
        tools.Children.Add(columns);
        DockPanel.SetDock(tools, Dock.Right);

        var title = new TextBlock { Text = "Virtual Machines", VerticalAlignment = VerticalAlignment.Center };
        title.Classes.Add("pane-title");
        var row = new DockPanel();
        row.Children.Add(tools);
        row.Children.Add(title);
        var border = new Border { Child = row };
        border.Classes.Add("pane-header");
        return border;
    }

    /// <summary>The names of the columns: a click sorts, and the separators can be moved. Tracked.</summary>
    private static Grid HeaderRow(AppState state, Layout layout)
    {
        var sortedBy = state.SortColumn.Get();
        var arrow = state.SortsDescending.Get() ? "\u25bc" : "\u25b2";
        var row = new Grid { ColumnDefinitions = new(layout.Tracks()), Margin = new(RowPadding, 0) };
        var last = layout.Columns.Count - 1;
        for (var index = 0; index < layout.Columns.Count; index++)
        {
            var column = layout.Columns[index].Column;
            var button = new Button
            {
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left,
            };
            button.Classes.Add("col-header");
            var label = new TextBlock
            {
                Text = column == sortedBy ? $"{column.Label()} {arrow}" : column.Label(),
                TextTrimming = TextTrimming.CharacterEllipsis,
            };
            label.Classes.Add("col-header");
            button.Content = label;
            button.Click += (_, _) => state.SortBy(column);
            Grid.SetColumn(button, index);
            row.Children.Add(button);

            if (index < last)
            {
                var splitter = new GridSplitter
                {
                    Width = 4,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    ResizeDirection = GridResizeDirection.Columns,
                    ResizeBehavior = GridResizeBehavior.CurrentAndNext,
                    Background = new SolidColorBrush(Color.Parse("#30808080")),
                };
                splitter.DragCompleted += (_, _) =>
                {
                    var weights = row.ColumnDefinitions.Select(definition => definition.Width.Value).ToList();
                    state.SetColumnWidths(layout.Resized(weights));
                };
                Grid.SetColumn(splitter, index);
                row.Children.Add(splitter);
            }
        }

        return row;
    }

    /// <summary>
    /// The rows, which keep their controls while the same virtual machines are listed: the selection, the focus and the
    /// scroll position stay.
    /// </summary>
    private sealed class Rows(AppState state, ListBox list)
    {
        private Layout? _layout;
        private IReadOnlyList<VmSummary> _vms = [];
        private List<ListBoxItem> _items = [];

        /// <summary>Whether changes of the selection come from here and not from the user.</summary>
        private bool _isUpdating;

        public void Update(IReadOnlyList<VmSummary> vms, Layout layout)
        {
            if (_vms.Select(vm => vm.Id).SequenceEqual(vms.Select(vm => vm.Id)))
            {
                Redraw(vms, layout);
            }
            else
            {
                Rebuild(vms, layout);
            }
        }

        /// <summary>Change the rows of the virtual machines that changed.</summary>
        private void Redraw(IReadOnlyList<VmSummary> vms, Layout layout)
        {
            var isNewLayout = _layout != layout;
            for (var index = 0; index < _items.Count; index++)
            {
                if (isNewLayout || !_vms[index].Equals(vms[index]))
                {
                    Fill(_items[index], vms[index], layout);
                }
            }

            _layout = layout;
            _vms = vms;
        }

        private void Rebuild(IReadOnlyList<VmSummary> vms, Layout layout)
        {
            var selected = state.SelectedVmIds.GetUntracked();
            var items = new List<ListBoxItem>(vms.Count);
            foreach (var vm in vms)
            {
                var item = Item(vm);
                Fill(item, vm, layout);
                items.Add(item);
            }

            _isUpdating = true;
            try
            {
                list.Items.Clear();
                for (var index = 0; index < items.Count; index++)
                {
                    list.Items.Add(items[index]);
                    if (selected.Contains(vms[index].Id))
                    {
                        items[index].IsSelected = true;
                    }
                }
            }
            finally
            {
                _isUpdating = false;
            }

            _layout = layout;
            _vms = vms;
            _items = items;

            // Those that the filter hides are not selected anymore.
            ReportSelection();
        }

        private ListBoxItem Item(VmSummary vm)
        {
            var item = new ListBoxItem
            {
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Padding = new(RowPadding, 5),
            };
            var id = vm.Id;
            item.DoubleTapped += (_, _) => RunOnSelected(state, id, VmAction.Connect);
            item.KeyDown += (_, args) =>
            {
                if (ActionOf(args.Key, args.KeyModifiers) is not { } action)
                {
                    return;
                }

                args.Handled = true;
                if (action == VmAction.Delete)
                {
                    // For the whole selection.
                    Menus.RunOffered(state, Commands.VmSection, new Act.Vm(action));
                }
                else
                {
                    RunOnSelected(state, id, action);
                }
            };
            return item;
        }

        public void ReportSelection()
        {
            if (_isUpdating)
            {
                return;
            }

            var ids = _items.Zip(_vms).Where(pair => pair.First.IsSelected).Select(pair => pair.Second.Id).ToList();
            state.SelectVms(ids);
        }
    }

    private static void RunOnSelected(AppState state, string vmId, VmAction action)
    {
        if (state.SelectedServerKey.GetUntracked() is { } key)
        {
            Commands.RunOnMachine(state, key, vmId, action);
        }
    }

    private static VmAction? ActionOf(Key key, KeyModifiers modifiers) => key switch
    {
        Key.Return when modifiers.HasFlag(KeyModifiers.Alt) => VmAction.Settings,
        Key.Return when modifiers == KeyModifiers.None => VmAction.Connect,
        Key.Delete => VmAction.Delete,
        Key.F2 => VmAction.Rename,
        _ => null,
    };

    private static void Fill(ListBoxItem item, VmSummary vm, Layout layout)
    {
        AutomationProperties.SetName(item, $"{vm.Name}, {vm.StateLabel()}");
        var row = new Grid { ColumnDefinitions = new(layout.Tracks()) };
        for (var index = 0; index < layout.Columns.Count; index++)
        {
            var column = layout.Columns[index].Column;
            var value = column.Text(vm);
            var text = new TextBlock
            {
                Text = value,
                FontSize = 12.5,
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis,
                Margin = new(0, 0, 8, 0),
            };
            if (column == VmColumn.Status && value.Length > 0)
            {
                // It is long when something is wrong.
                ToolTip.SetTip(text, value);
            }

            if (column == VmColumn.Name)
            {
                var icon = Icons.Icon(Icons.Vm, 14, StateColor(vm));
                DockPanel.SetDock(icon, Dock.Left);
                var cell = new DockPanel();
                text.Margin = new(6, 0);
                cell.Children.Add(icon);
                cell.Children.Add(text);
                Grid.SetColumn(cell, index);
                row.Children.Add(cell);
            }
            else
            {
                if (column == VmColumn.State)
                {
                    text.Foreground = Theme.Brush(StateColor(vm));
                }

                Grid.SetColumn(text, index);
                row.Children.Add(text);
            }
        }

        item.Content = row;
    }

    internal static Color StateColor(VmSummary vm) => vm.State switch
    {
        _ when vm.IsCritical() => Theme.Danger,
        VmState.Running => Theme.Success,
        VmState.Off or VmState.Unknown => Theme.Muted,
        VmState.Saved or VmState.FastSaved or VmState.Hibernated => Theme.Accent,
        _ => Theme.Warning,
    };
}
