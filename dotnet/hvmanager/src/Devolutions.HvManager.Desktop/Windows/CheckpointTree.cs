using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Windows;

/// <summary>The checkpoints of the selected virtual machine.</summary>
public static class CheckpointTree
{
    /// <summary>What a row of the tree is.</summary>
    internal abstract record Row
    {
        public sealed record CheckpointRow(CheckpointNode Checkpoint) : Row;

        /// <summary>The virtual machine as it is now, under the checkpoint that it continues from.</summary>
        public sealed record NowRow(int Depth) : Row;

        public static List<Row> All(IReadOnlyList<CheckpointNode> checkpoints)
        {
            var rows = new List<Row>(checkpoints.Count + 1);
            foreach (var checkpoint in checkpoints)
            {
                rows.Add(new CheckpointRow(checkpoint));
                if (checkpoint.IsCurrent)
                {
                    rows.Add(new NowRow(checkpoint.Depth + 1));
                }
            }

            return rows;
        }

        public string? Id => this is CheckpointRow { Checkpoint: var checkpoint } ? checkpoint.Id : null;

        public StackPanel Content()
        {
            var (depth, icon, tint, text) = this switch
            {
                CheckpointRow { Checkpoint: var checkpoint } => (
                    checkpoint.Depth,
                    Icons.Checkpoint,
                    checkpoint.IsOfReplica ? Theme.Success : Theme.Accent,
                    $"{checkpoint.Name}   ({checkpoint.CreationTime})"),
                NowRow { Depth: var nowDepth } => (nowDepth, Icons.Play, Theme.Success, "Now"),
                _ => (0, Icons.Play, Theme.Success, ""),
            };
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Margin = new(depth * 18, 0, 0, 0) };
            row.Children.Add(Icons.Icon(icon, 13, tint));
            row.Children.Add(new TextBlock { Text = text, FontSize = 12.5, VerticalAlignment = VerticalAlignment.Center });
            return row;
        }
    }

    public static Border BuildCheckpointsPane(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var scope = state.Scope;
        var list = new ListBox
        {
            SelectionMode = SelectionMode.Single,
            Background = Brushes.Transparent,
            Padding = new(0, 2),
            ContextMenu = Menus.ContextMenu(state, state => (Commands.CheckpointSection(state) ?? NowSection(state)) is { } section ? [section] : []),
        };
        AutomationProperties.SetName(list, "Checkpoints");

        var rows = scope.Memo<IReadOnlyList<Row>>(
            () => Row.All(state.Details.Get()?.Checkpoints ?? []),
            SequenceComparer<Row>.Instance);
        IReadOnlyList<Row> shown = [];
        var isUpdating = false;
        list.SelectionChanged += (_, _) =>
        {
            if (isUpdating)
            {
                return;
            }

            var index = list.SelectedIndex;
            state.SelectCheckpoint(index >= 0 && index < shown.Count ? shown[index].Id : null);
        };
        scope.Effect(() =>
        {
            var current = rows.Get();
            var selected = state.SelectedCheckpointId.GetUntracked();
            isUpdating = true;
            try
            {
                Fill(state, list, current, selected);
                shown = current;
            }
            finally
            {
                isUpdating = false;
            }
        });

        var notice = new TextBlock { Margin = new(12), VerticalAlignment = VerticalAlignment.Top };
        notice.Classes.Add("muted");
        scope.Effect(() =>
        {
            var text = state.SelectedVmIds.Get().Count switch
            {
                0 => "Select a virtual machine to see its checkpoints.",
                1 => state.Details.Get() switch
                {
                    null => "Loading\u2026",
                    { Checkpoints.Count: 0 } => "This virtual machine has no checkpoints.",
                    _ => "",
                },
                _ => "Several virtual machines are selected.",
            };
            notice.IsVisible = text.Length > 0;
            notice.Text = text;
        });
        var body = new Grid();
        body.Children.Add(list);
        body.Children.Add(notice);

        var header = Menus.PaneHeader("Checkpoints");
        DockPanel.SetDock(header, Dock.Top);
        var dock = new DockPanel();
        dock.Children.Add(header);
        dock.Children.Add(body);
        var border = new Border { Child = dock };
        border.Classes.Add("pane");
        return border;
    }

    private static void Fill(AppState state, ListBox list, IReadOnlyList<Row> rows, string? selected)
    {
        list.Items.Clear();
        foreach (var row in rows)
        {
            var item = new ListBoxItem { Padding = new(10, 4), Content = row.Content() };
            AutomationProperties.SetName(item, row is Row.CheckpointRow { Checkpoint: var checkpoint } ? checkpoint.Name : "Now");
            item.KeyDown += (_, args) =>
            {
                if (ActionOf(args.Key, args.KeyModifiers) is { } action)
                {
                    args.Handled = true;
                    Menus.RunOffered(state, Commands.CheckpointSection, new Act.Checkpoint(action));
                }
            };
            list.Items.Add(item);
            if (selected is not null && row.Id == selected)
            {
                item.IsSelected = true;
            }
        }
    }

    private static CheckpointAction? ActionOf(Key key, KeyModifiers modifiers) => key switch
    {
        Key.Return when modifiers.HasFlag(KeyModifiers.Alt) => CheckpointAction.Settings,
        Key.Delete => CheckpointAction.Delete,
        Key.F2 => CheckpointAction.Rename,
        _ => null,
    };

    /// <summary>The commands for "Now".</summary>
    private static Section? NowSection(AppState state) =>
        Commands.VmSection(state) is { } section
            ? section with
            {
                Commands = [.. section.Commands.Where(command => command.Act is Act.Vm { Action: VmAction.Connect or VmAction.Settings })],
            }
            : null;
}
