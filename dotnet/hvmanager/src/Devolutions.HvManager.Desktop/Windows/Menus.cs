using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Desktop.Windows;

/// <summary>Shows the commands of <see cref="Commands"/> as menus, buttons and the Actions pane.</summary>
public static class Menus
{
    internal const string Replication = "Replication";

    /// <summary>Commands as a menu has them: those of replication are together in a menu of their own when there are several.</summary>
    internal abstract record Entry
    {
        public sealed record SeparatorEntry : Entry;

        public sealed record CommandEntry(Command Command) : Entry;

        public sealed record SubmenuEntry(string Label, IReadOnlyList<Command> Commands) : Entry;
    }

    internal static List<Entry> Entries(IReadOnlyList<Command> commands)
    {
        var replication = commands.Where(command => command.Act is Act.Replication).ToList();
        var others = commands.Where(command => command.Act is not Act.Replication);
        var entries = new List<Entry>();
        byte? group = null;
        foreach (var command in others)
        {
            if (group is { } current && current != command.Group)
            {
                entries.Add(new Entry.SeparatorEntry());
            }

            group = command.Group;
            entries.Add(new Entry.CommandEntry(command));
        }

        if (replication.Count > 0 && entries.Count > 0)
        {
            entries.Add(new Entry.SeparatorEntry());
        }

        switch (replication.Count)
        {
            case 0:
                break;
            case 1:
                entries.Add(new Entry.CommandEntry(replication[0]));
                break;
            default:
                entries.Add(new Entry.SubmenuEntry(Replication, replication));
                break;
        }

        return entries;
    }

    /// <summary>Run a command on the selection, when it is offered now.</summary>
    public static void RunOffered(AppState state, Func<AppState, Section?> section, Act act)
    {
        ArgumentNullException.ThrowIfNull(section);
        if (section(state) is { } offered && offered.Commands.Any(command => command.Act == act))
        {
            Commands.Run(state, offered.Target, act);
        }
    }

    // -----------------------------------------------------------------------
    // Context menus
    // -----------------------------------------------------------------------

    /// <summary>A context menu that is filled when it opens.</summary>
    public static ContextMenu ContextMenu(AppState state, Func<AppState, IEnumerable<Section>> sections)
    {
        ArgumentNullException.ThrowIfNull(sections);
        var menu = new ContextMenu();
        menu.Opening += (_, args) =>
        {
            var items = menu.Items;
            items.Clear();
            foreach (var section in Computation.Untracked(() => sections(state).ToList()))
            {
                if (items.Count > 0 && section.Commands.Count > 0)
                {
                    items.Add(new Separator());
                }

                foreach (var entry in Entries(section.Commands))
                {
                    switch (entry)
                    {
                        case Entry.SeparatorEntry:
                            items.Add(new Separator());
                            break;
                        case Entry.CommandEntry { Command: var command }:
                            items.Add(MenuItem(state, section.Target, command));
                            break;
                        case Entry.SubmenuEntry { Label: var label, Commands: var commands }:
                            var submenu = new MenuItem { Header = label };
                            foreach (var command in commands)
                            {
                                submenu.Items.Add(MenuItem(state, section.Target, command));
                            }

                            items.Add(submenu);
                            break;
                        default:
                            break;
                    }
                }
            }

            args.Cancel = items.Count == 0;
        };
        return menu;
    }

    private static MenuItem MenuItem(AppState state, Target target, Command command)
    {
        var item = new MenuItem { Header = command.Label, Icon = Icons.Icon(command.Icon, 13, command.Tint) };
        item.Click += (_, _) => Commands.Run(state, target, command.Act);
        return item;
    }

    /// <summary>A menu with a single item.</summary>
    public static ContextMenu SmallMenu(string label, Action run)
    {
        ArgumentNullException.ThrowIfNull(run);
        var item = new MenuItem { Header = label };
        item.Click += (_, _) => run();
        var menu = new ContextMenu();
        menu.Items.Add(item);
        return menu;
    }

    // -----------------------------------------------------------------------
    // Menu bar
    // -----------------------------------------------------------------------

    private static KeyModifiers Primary => OperatingSystem.IsMacOS() ? KeyModifiers.Meta : KeyModifiers.Control;

    /// <summary>Shortcuts of the whole window: those of a list, such as Delete, are handled there.</summary>
    internal static KeyGesture? Shortcut(Act act) => act switch
    {
        Act.Server { Action: ServerAction.NewMachine } => new(Key.N, Primary),
        Act.Server { Action: ServerAction.Refresh } => new(Key.F5),
        Act.Vm { Action: VmAction.Start } => new(Key.S, Primary),
        Act.Vm { Action: VmAction.TurnOff } => new(Key.S, Primary | KeyModifiers.Shift),
        Act.Vm { Action: VmAction.ShutDown } => new(Key.D, Primary),
        _ => null,
    };

    /// <summary>What the menu bar depends on.</summary>
    private sealed record BarContent(Section? Server, Section? Vms, Section? Checkpoint, bool RefreshesItself, ThemePreference Theme)
    {
        /// <summary>Tracked.</summary>
        public static BarContent Read(AppState state) => new(
            state.ActiveServer() is { } server ? Commands.ServerSection(server) : null,
            Commands.VmSection(state),
            Commands.CheckpointSection(state),
            state.IsRefreshingItself.Get(),
            state.ThemePref.Get());
    }

    /// <summary>The items of the menu bar, and the shortcuts of their commands.</summary>
    private sealed class Bar(AppState state)
    {
        public List<(KeyGesture Gesture, Action Run)> Shortcuts { get; } = [];

        public MenuItem Item(string label, Action run, KeyGesture? gesture = null)
        {
            var item = new MenuItem { Header = label, InputGesture = gesture };
            item.Click += (_, _) => run();
            if (gesture is not null)
            {
                Shortcuts.Add((gesture, run));
            }

            return item;
        }

        private MenuItem Command(Target target, Command command)
        {
            // An underscore marks an access key.
            var label = command.Label.Replace("_", "__", StringComparison.Ordinal);
            var item = Item(label, () => Commands.Run(state, target, command.Act), Shortcut(command.Act));
            item.Icon = Icons.Icon(command.Icon, 13, command.Tint);
            return item;
        }

        public List<Control> Section(Section section)
        {
            var items = new List<Control>();
            foreach (var entry in Entries(section.Commands))
            {
                switch (entry)
                {
                    case Entry.SeparatorEntry:
                        items.Add(new Separator());
                        break;
                    case Entry.CommandEntry { Command: var command }:
                        items.Add(Command(section.Target, command));
                        break;
                    case Entry.SubmenuEntry { Label: var label, Commands: var commands }:
                        var submenu = new MenuItem { Header = label };
                        foreach (var command in commands)
                        {
                            submenu.Items.Add(Command(section.Target, command));
                        }

                        items.Add(submenu);
                        break;
                    default:
                        break;
                }
            }

            return items;
        }

        public List<MenuItem> Items(BarContent content)
        {
            var connect = Item("_Connect to Server\u2026", () => OpenConnect(state), new(Key.C, Primary | KeyModifiers.Shift));
            var exit = Item("E_xit", Exit, new(Key.Q, Primary));
            var menus = new List<MenuItem> { Submenu("_File", [connect, new Separator(), exit]) };
            foreach (var (label, section) in new[] { ("_Action", content.Server), ("Virtual _Machine", content.Vms), ("Chec_kpoint", content.Checkpoint) })
            {
                if (section is { Commands.Count: > 0 })
                {
                    menus.Add(Submenu(label, Section(section)));
                }
            }

            var refreshes = Item("_Refresh Automatically", () => state.IsRefreshingItself.Update(isOn => !isOn));
            refreshes.ToggleType = MenuItemToggleType.CheckBox;
            refreshes.IsChecked = content.RefreshesItself;
            List<Control> view =
            [
                Item("_Add/Remove Columns\u2026", () => state.ReportFailure(() => ColumnsDialog.Open(state))),
                refreshes,
                new Separator(),
            ];
            foreach (var (theme, label) in new[]
            {
                (ThemePreference.System, "Theme of the _System"),
                (ThemePreference.Light, "_Light Theme"),
                (ThemePreference.Dark, "_Dark Theme"),
            })
            {
                var item = Item(label, () => state.SetTheme(theme));
                item.ToggleType = MenuItemToggleType.Radio;
                item.GroupName = "theme";
                item.IsChecked = content.Theme == theme;
                view.Add(item);
            }

            menus.Add(Submenu("_View", view));
            var about = Item("_About Hyper-V Manager\u2026", () => state.ReportFailure(() => AboutDialog.Open(state)));
            menus.Add(Submenu("_Help", [about]));
            return menus;
        }

        private static MenuItem Submenu(string label, IEnumerable<Control> items)
        {
            var menu = new MenuItem { Header = label };
            foreach (var item in items)
            {
                menu.Items.Add(item);
            }

            return menu;
        }
    }

    private static void OpenConnect(AppState state) => state.ReportFailure(() => ConnectServerDialog.Open(state, null));

    private static void Exit()
    {
        if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime lifetime)
        {
            lifetime.Shutdown();
        }
    }

    /// <summary>The menu bar of the window, with the shortcuts of its items.</summary>
    public static Menu BuildMenuBar(AppState state, Window window)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(window);
        var menu = new Menu();
        List<(KeyGesture Gesture, Action Run)> shortcuts = [];
        window.KeyDown += (_, args) =>
        {
            if (args.Handled)
            {
                return;
            }

            foreach (var (gesture, run) in shortcuts)
            {
                if (gesture.Matches(args))
                {
                    args.Handled = true;
                    run();
                    return;
                }
            }
        };
        var content = state.Scope.Memo(() => BarContent.Read(state));
        state.Scope.Effect(() =>
        {
            var bar = new Bar(state);
            var items = bar.Items(content.Get());
            shortcuts = bar.Shortcuts;
            menu.Items.Clear();
            foreach (var item in items)
            {
                menu.Items.Add(item);
            }
        });
        return menu;
    }

    // -----------------------------------------------------------------------
    // Toolbar
    // -----------------------------------------------------------------------

    /// <summary>The commands that have a button of the toolbar at all times.</summary>
    private static readonly (Act Act, string Label, string Icon)[] Toolbar =
    [
        (new Act.Server(ServerAction.Refresh), "Refresh", Icons.Refresh),
        (new Act.Server(ServerAction.NewMachine), "New", Icons.Plus),
        (new Act.Vm(VmAction.Connect), "Connect", Icons.ConnectConsole),
        (new Act.Vm(VmAction.Settings), "Settings", Icons.Settings),
        (new Act.Vm(VmAction.Start), "Start", Icons.Play),
        (new Act.Vm(VmAction.ShutDown), "Shut Down", Icons.Power),
        (new Act.Vm(VmAction.TurnOff), "Turn Off", Icons.Stop),
        (new Act.Vm(VmAction.Save), "Save", Icons.Save),
        (new Act.Vm(VmAction.Pause), "Pause", Icons.Pause),
        (new Act.Vm(VmAction.Resume), "Resume", Icons.Play),
        (new Act.Vm(VmAction.Checkpoint), "Checkpoint", Icons.Checkpoint),
    ];

    /// <summary>Tracked.</summary>
    internal static Section? ActiveServerSection(AppState state) =>
        state.ActiveServer() is { } server ? Commands.ServerSection(server) : null;

    public static Border BuildToolbar(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var strip = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        strip.Children.Add(IconButton("toolbar", Icons.Server, "Connect to Server\u2026", Theme.Accent, () => OpenConnect(state)));
        foreach (var (act, label, icon) in Toolbar)
        {
            Func<AppState, Section?> section = act is Act.Server ? ActiveServerSection : Commands.VmSection;
            var button = IconButton("toolbar", icon, label, null, () => RunOffered(state, section, act));
            strip.Children.Add(button);
            var isOffered = state.Scope.Memo(() => section(state)?.Commands.Any(command => command.Act == act) ?? false);
            state.Scope.Effect(() => button.IsEnabled = isOffered.Get());
        }

        var border = new Border { Child = strip };
        border.Classes.Add("toolbar-strip");
        return border;
    }

    public static Button IconButton(string style, string icon, string label, Color? tint, Action clicked)
    {
        ArgumentNullException.ThrowIfNull(clicked);
        var button = new Button();
        button.Classes.Add(style);
        var row = new DockPanel();
        var image = Icons.Icon(icon, 14, tint);
        DockPanel.SetDock(image, Dock.Left);
        row.Children.Add(image);
        row.Children.Add(new TextBlock
        {
            Text = label,
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
            FontSize = 12.5,
            Margin = new(6, 0, 0, 0),
        });
        button.Content = row;
        AutomationProperties.SetName(button, label);
        button.Click += (_, _) => clicked();
        return button;
    }

    // -----------------------------------------------------------------------
    // Actions pane
    // -----------------------------------------------------------------------

    public static Border BuildActionsPane(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var panel = new StackPanel { Orientation = Orientation.Vertical, Margin = new(8), Spacing = 2 };
        var sections = state.Scope.Memo<IReadOnlyList<Section>>(
            () => new[] { ActiveServerSection(state), Commands.VmSection(state), Commands.CheckpointSection(state) }
                .OfType<Section>()
                .ToList(),
            SequenceComparer<Section>.Instance);
        state.Scope.Effect(() =>
        {
            panel.Children.Clear();
            foreach (var section in sections.Get())
            {
                panel.Children.Add(SectionHeading(section.Title));
                foreach (var command in section.Commands)
                {
                    var (target, act) = (section.Target, command.Act);
                    var button = IconButton("action-item", command.Icon, command.Label, command.Tint, () => Commands.Run(state, target, act));
                    button.HorizontalAlignment = HorizontalAlignment.Stretch;
                    button.HorizontalContentAlignment = HorizontalAlignment.Left;
                    panel.Children.Add(button);
                }
            }
        });

        var header = PaneHeader("Actions");
        DockPanel.SetDock(header, Dock.Top);
        var dock = new DockPanel();
        dock.Children.Add(header);
        dock.Children.Add(new ScrollViewer { Content = panel });
        var border = new Border { Child = dock };
        border.Classes.Add("pane");
        return border;
    }

    private static TextBlock SectionHeading(string title)
    {
        var heading = new TextBlock { Text = title, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new(8, 8, 0, 2) };
        heading.Classes.Add("section-heading");
        ToolTip.SetTip(heading, title);
        return heading;
    }

    public static Border PaneHeader(string title)
    {
        var text = new TextBlock { Text = title };
        text.Classes.Add("pane-title");
        var border = new Border { Child = text };
        border.Classes.Add("pane-header");
        return border;
    }
}
