using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Windows;

/// <summary>The main window: the servers, the virtual machines with their checkpoints and details, and the actions.</summary>
public static class MainWindow
{
    /// <summary>The shortest time between two refreshes that the application does by itself.</summary>
    private const uint ShortestIntervalSecs = 5;
    private const double SplitterSize = 5;

    public static Window Build(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var window = new Window
        {
            Title = "Hyper-V Manager",
            Width = 1440,
            Height = 860,
        };
        Theme.ApplyAppIcon(window);
        var root = new DockPanel();
        var menuBar = Menus.BuildMenuBar(state, window);
        DockPanel.SetDock(menuBar, Dock.Top);
        root.Children.Add(menuBar);
        foreach (var (bar, dock) in new (Control, Dock)[]
        {
            (Menus.BuildToolbar(state), Dock.Top),
            (BuildErrorBanner(state), Dock.Top),
            (BuildStatusBar(state), Dock.Bottom),
        })
        {
            DockPanel.SetDock(bar, dock);
            root.Children.Add(bar);
        }

        root.Children.Add(BuildWorkspace(state));
        window.Content = root;
        state.MainWindow = window;
        RefreshRegularly(state, window);
        return window;
    }

    private static void RefreshRegularly(AppState state, Window window)
    {
        var timer = new DispatcherTimer();
        void Arm() => timer.Interval = TimeSpan.FromSeconds(Math.Max(state.Preferences.RefreshIntervalSecs, ShortestIntervalSecs));
        Arm();
        timer.Tick += (_, _) =>
        {
            if (state.IsClosing)
            {
                timer.Stop();
                return;
            }

            state.RefreshOnTimer();
            Arm();
        };
        timer.Start();
        window.Closed += (_, _) => timer.Stop();
    }

    private static Grid BuildWorkspace(AppState state)
    {
        var center = new Grid { RowDefinitions = new("2*,Auto,1*,Auto,230") };
        Control[] panes = [VmList.Build(state), CheckpointTree.BuildCheckpointsPane(state), DetailsPane.Build(state)];
        foreach (var (pane, row) in panes.Zip([0, 2, 4]))
        {
            Grid.SetRow(pane, row);
            center.Children.Add(pane);
        }

        foreach (var row in new[] { 1, 3 })
        {
            var splitter = Splitter(GridResizeDirection.Rows);
            splitter.Height = SplitterSize;
            splitter.HorizontalAlignment = HorizontalAlignment.Stretch;
            Grid.SetRow(splitter, row);
            center.Children.Add(splitter);
        }

        var workspace = new Grid { ColumnDefinitions = new("235,Auto,*,Auto,250") };
        workspace.Children.Add(BuildServerPane(state));
        Grid.SetColumn(center, 2);
        workspace.Children.Add(center);
        var actions = Menus.BuildActionsPane(state);
        Grid.SetColumn(actions, 4);
        workspace.Children.Add(actions);
        foreach (var column in new[] { 1, 3 })
        {
            var splitter = Splitter(GridResizeDirection.Columns);
            splitter.Width = SplitterSize;
            splitter.VerticalAlignment = VerticalAlignment.Stretch;
            Grid.SetColumn(splitter, column);
            workspace.Children.Add(splitter);
        }

        return workspace;
    }

    /// <summary>It is in a track of its own, between the two that it resizes.</summary>
    private static GridSplitter Splitter(GridResizeDirection direction) => new()
    {
        ResizeDirection = direction,
        ResizeBehavior = GridResizeBehavior.PreviousAndNext,
        Background = Brushes.Transparent,
    };

    // -----------------------------------------------------------------------
    // Servers
    // -----------------------------------------------------------------------

    /// <summary>What the list shows of a server. It is drawn again only when this changes, so that its menu stays open.</summary>
    internal sealed record ServerRow(string Key, string Label, ServerStatus Status, string Summary, bool IsSelected)
    {
        public static ServerRow New(ServerEntry server, string? selected)
        {
            var summary = server.Status switch
            {
                ServerStatus.ConnectedStatus when !server.IsServiceRunning => "The service is stopped",
                ServerStatus.ConnectedStatus =>
                    $"{server.Vms.Count} virtual machines, {server.Vms.Count(vm => vm.State.IsRunning())} running",
                ServerStatus.ConnectingStatus => "Connecting\u2026",
                ServerStatus.DisconnectedStatus => "Not connected",
                ServerStatus.FailedStatus => "Cannot connect",
                ServerStatus.LostStatus => "Connection lost",
                _ => "",
            };
            return new(server.Key, server.Config.Label, server.Status, summary, selected == server.Key);
        }

        public Button Build(AppState state)
        {
            var button = new Button
            {
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left,
            };
            button.Classes.Add(IsSelected ? "nav-item-selected" : "nav-item");
            AutomationProperties.SetName(button, Label);

            var tint = Status switch
            {
                ServerStatus.ConnectedStatus => Theme.Success,
                ServerStatus.ConnectingStatus => Theme.Warning,
                ServerStatus.FailedStatus or ServerStatus.LostStatus => Theme.Danger,
                _ => Theme.Muted,
            };
            var title = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            title.Children.Add(Icons.Icon(Icons.Server, 14, tint));
            var label = new TextBlock { Text = Label };
            if (IsSelected)
            {
                label.FontWeight = FontWeight.DemiBold;
            }

            title.Children.Add(label);
            var summary = new TextBlock { Margin = new(20, 0, 0, 0), Text = Summary };
            summary.Classes.Add("muted");
            var content = new StackPanel { Orientation = Orientation.Vertical, Spacing = 2 };
            content.Children.Add(title);
            content.Children.Add(summary);
            button.Content = content;
            if (Status is ServerStatus.FailedStatus { Reason: var failed })
            {
                ToolTip.SetTip(button, failed);
            }
            else if (Status is ServerStatus.LostStatus { Reason: var lost })
            {
                ToolTip.SetTip(button, lost);
            }

            var key = Key;
            button.Click += (_, _) => state.SelectServer(key);
            // The commands of the menu are those of the server that was clicked.
            button.ContextMenu = Menus.ContextMenu(
                state, state => state.Server(key) is { } server ? [Commands.ServerSection(server)] : []);
            return button;
        }
    }

    private static Border BuildServerPane(AppState state)
    {
        var panel = new StackPanel { Orientation = Orientation.Vertical, Margin = new(6), Spacing = 2 };
        var rows = state.Scope.Memo<IReadOnlyList<ServerRow>>(
            () =>
            {
                var selected = state.SelectedServerKey.Get();
                return [.. state.Servers.Get().Where(server => server.IsListed).Select(server => ServerRow.New(server, selected))];
            },
            SequenceComparer<ServerRow>.Instance);
        state.Scope.Effect(() =>
        {
            panel.Children.Clear();
            var current = rows.Get();
            if (current.Count == 0)
            {
                var empty = new TextBlock
                {
                    Margin = new(8),
                    Text = "There are no servers. Choose \u201cConnect to Server\u2026\u201d to add one.",
                    TextWrapping = TextWrapping.Wrap,
                };
                empty.Classes.Add("muted");
                panel.Children.Add(empty);
            }

            foreach (var row in current)
            {
                panel.Children.Add(row.Build(state));
            }
        });

        var header = Menus.PaneHeader("Servers");
        DockPanel.SetDock(header, Dock.Top);
        var dock = new DockPanel();
        dock.Children.Add(header);
        dock.Children.Add(new ScrollViewer { Content = panel });
        var border = new Border { Child = dock };
        border.Classes.Add("pane");
        return border;
    }

    // -----------------------------------------------------------------------
    // Messages
    // -----------------------------------------------------------------------

    public static Border BuildErrorBanner(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var banner = state.ErrorBanner;
        var dismiss = new Button { Content = "Dismiss" };
        dismiss.Click += (_, _) => banner.Set(null);
        DockPanel.SetDock(dismiss, Dock.Right);
        var text = new TextBlock
        {
            Foreground = Theme.Brush(Theme.Danger),
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center,
        };
        var row = new DockPanel();
        row.Children.Add(dismiss);
        row.Children.Add(text);
        var border = new Border { Margin = new(8, 4), Child = row };
        border.Classes.Add("error-banner");
        state.Scope.Effect(() =>
        {
            var message = banner.Get();
            border.IsVisible = message is not null;
            text.Text = message ?? "";
        });
        return border;
    }

    /// <summary>What runs, or what ran last, and what the host is.</summary>
    private static Border BuildStatusBar(AppState state)
    {
        var host = new TextBlock();
        host.Classes.Add("muted");
        DockPanel.SetDock(host, Dock.Right);
        var status = new TextBlock { TextTrimming = TextTrimming.CharacterEllipsis };
        status.Classes.Add("muted");
        var row = new DockPanel();
        row.Children.Add(host);
        row.Children.Add(status);
        state.Scope.Effect(() =>
        {
            var labels = state.Activities.Get().Select(activity => activity.Label).ToList();
            status.Text = StatusLine(labels, state.StatusText.Get());
        });
        state.Scope.Effect(() =>
        {
            host.Text = state.ActiveServer()?.HostInfo is { } info
                ? $"{info.TransportLabel}   {info.OsCaption}   {info.LogicalProcessors} processors   {info.TotalMemoryMb / 1024} GB of memory"
                : "";
        });
        var border = new Border { Child = row };
        border.Classes.Add("status-bar");
        return border;
    }

    internal static string StatusLine(IReadOnlyList<string> running, string last) => running switch
    {
        [] => last,
        [var only] => only,
        [.., var newest] => $"{newest} ({running.Count} operations run)",
    };
}
