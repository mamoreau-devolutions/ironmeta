using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Ui;
using Devolutions.HvManager.Desktop.Windows;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>What is done about what the notice tells.</summary>
internal enum Remedy
{
    Start,
    Connect,
    Close,
}

/// <summary>What the window says while there is no screen to show.</summary>
internal sealed record Notice(string Title, string Hint, (string Label, Remedy Remedy)? Offer = null)
{
    public static Notice? Of(Phase phase, Machine? machine)
    {
        switch (phase)
        {
            case Phase.ConnectedPhase:
                return null;
            case Phase.ConnectingPhase:
                return new Notice("Connecting\u2026", "");
            case Phase.ReconnectingPhase reconnecting:
                return new Notice("Connecting again\u2026", $"Attempt {reconnecting.Attempt}");
            case Phase.StoppedPhase stopped:
                return new Notice("Not connected", stopped.Reason, ("Connect", Remedy.Connect));
            case Phase.GonePhase gone:
                return new Notice("The virtual machine is not here anymore", gone.Reason, ("Close", Remedy.Close));
        }

        if (machine is null)
        {
            return new Notice("Reading the virtual machine\u2026", "");
        }

        var (title, hint) = machine.State switch
        {
            VmState.Off => ("is off", "Start it to see its screen."),
            VmState.Saved or VmState.FastSaved => ("is saved", "Start it to go on where it was."),
            VmState.Hibernated => ("is hibernated", "Start it to go on where it was."),
            VmState.Starting => ("starts\u2026", ""),
            _ => ("has no screen at the moment", ""),
        };
        return new Notice($"{machine.Name} {title}", hint, machine.Allows(VmAction.Start) ? ("Start", Remedy.Start) : null);
    }

    public static string StateLine(Machine machine) =>
        machine.Task is { IsMove: true } ? "Status: Moving to another host" : $"Status: {machine.StateLabel}";
}

internal sealed partial class ConsoleWindow
{
    private static readonly TimeSpan BarTime = TimeSpan.FromSeconds(3);

    /// <summary>Where the pointer shows the bar, and where it is far enough to hide it.</summary>
    private const double BarEdge = 2;

    private const double BarEnd = 48;

    private static readonly Color Light = Color.Parse("#f0f0f0");

    private static readonly (Pick Pick, string Icon, string Label, Color? Tint)?[] Tools =
    [
        (Pick.CtrlAltDelete, Icons.Keyboard, "Ctrl+Alt+Delete (Ctrl+Alt+End)", null),
        null,
        (new Pick.Act(VmAction.Start), Icons.Play, "Start", Theme.Success),
        (new Pick.Act(VmAction.TurnOff), Icons.Stop, "Turn Off", Theme.Danger),
        (new Pick.Act(VmAction.ShutDown), Icons.Power, "Shut Down", null),
        (new Pick.Act(VmAction.Save), Icons.Save, "Save", null),
        null,
        (new Pick.Act(VmAction.Pause), Icons.Pause, "Pause", Theme.Warning),
        (new Pick.Act(VmAction.Resume), Icons.Play, "Resume", Theme.Success),
        (new Pick.Act(VmAction.Reset), Icons.Reset, "Reset", Theme.Danger),
        null,
        (new Pick.Act(VmAction.Checkpoint), Icons.Checkpoint, "Checkpoint", null),
        (new Pick.Act(VmAction.Revert), Icons.Revert, "Revert", Theme.Warning),
        null,
        (Pick.Enhanced, Icons.Enhanced, "Enhanced Session", null),
        (Pick.FullScreen, Icons.ConnectConsole, "Full Screen", null),
        (Pick.Share, Icons.Share, "Share", null),
    ];

    private readonly ScrollViewer _scroller = new();

    /// <summary>At the top of the full screen.</summary>
    private readonly Border _bar = new();
    private bool _isBarPinned;

    /// <summary>Until when the bar stays, wherever the pointer is.</summary>
    private long _barEnd;

    /// <summary>Put everything in the window. What changes follows the signals of the console.</summary>
    private DockPanel BuildView()
    {
        AutomationProperties.SetName(_surface, "Screen of the virtual machine");
        _scroller.Content = _surface;
        AttachInput();

        var root = new DockPanel();
        var menu = BuildMenu();
        DockPanel.SetDock(menu, Dock.Top);
        root.Children.Add(menu);
        var toolbar = BuildToolbar();
        DockPanel.SetDock(toolbar, Dock.Top);
        root.Children.Add(toolbar);
        var banner = MainWindow.BuildErrorBanner(_state);
        DockPanel.SetDock(banner, Dock.Top);
        root.Children.Add(banner);
        var status = BuildStatus();
        DockPanel.SetDock(status, Dock.Bottom);
        root.Children.Add(status);

        var center = new Grid();
        center.Children.Add(_scroller);
        center.Children.Add(BuildNotice());
        FillBar();
        center.Children.Add(_bar);
        root.Children.Add(center);

        _scope.Effect(() =>
        {
            var isWindowed = !_isFullScreen.Get();
            menu.IsVisible = isWindowed;
            status.IsVisible = isWindowed;
            toolbar.IsVisible = isWindowed && _showsToolbar.Get();
        });
        return root;
    }

    /// <summary>A button with an icon only. The keyboard stays in the screen of the virtual machine.</summary>
    private static Button Tool(string icon, string label, Color? tint, Action clicked)
    {
        var button = Menus.IconButton("toolbar", icon, label, tint, clicked);
        button.Focusable = false;
        return button;
    }

    private Border BuildToolbar()
    {
        var strip = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
        var offers = Offers();
        foreach (var tool in Tools)
        {
            if (tool is not var (pick, icon, label, tint))
            {
                strip.Children.Add(new Border
                {
                    Width = 1,
                    Height = 18,
                    Background = new SolidColorBrush(Color.Parse("#80808050")),
                    Margin = new Thickness(4, 0),
                });
                continue;
            }

            var button = Tool(icon, label, tint, () => OnPick(pick));
            strip.Children.Add(button);
            _scope.Effect(() =>
            {
                var offer = offers.Get();
                var isEnabled = offer.IsEnabled(pick);
                button.IsEnabled = isEnabled;

                // The colors of the icons do not tell.
                button.Opacity = isEnabled ? 1 : 0.35;
                if (pick is Pick.Act { Action: VmAction.Pause or VmAction.Resume } act)
                {
                    button.IsVisible = offer.Toggled(VmAction.Pause, VmAction.Resume) == act.Action;
                }
                else if (pick == Pick.Enhanced)
                {
                    var isOn = offer.IsEnhanced;
                    ToolTip.SetTip(button, isOn ? "Change to a basic session" : "Change to an enhanced session");
                    button.Background = isOn ? new SolidColorBrush(Color.Parse("#0067c040")) : Brushes.Transparent;
                }
                else if (pick == Pick.Share)
                {
                    button.IsVisible = offer.CanShare;
                }
            });
        }

        var border = new Border { Child = strip };
        border.Classes.Add("toolbar-strip");
        return border;
    }

    /// <summary>What the virtual machine does, what was done, and what the session holds.</summary>
    private Border BuildStatus()
    {
        var row = new DockPanel();
        var marks = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        DockPanel.SetDock(marks, Dock.Right);
        row.Children.Add(marks);
        foreach (var (icon, signal, text) in new[]
        {
            (Icons.Mouse, _hasMouse, "The virtual machine has the mouse"),
            (Icons.Keyboard, _hasKeyboard, "The virtual machine gets the Windows key combinations"),
        })
        {
            var mark = Mark(icon, text);
            marks.Children.Add(mark);
            _scope.Effect(() => mark.IsVisible = signal.Get());
        }

        var lockMark = Mark(Icons.Lock, "");
        marks.Children.Add(lockMark);
        _scope.Effect(() =>
        {
            var text = _security.Get();
            lockMark.IsVisible = text is not null;
            ToolTip.SetTip(lockMark, text ?? "");
        });

        var stateText = new TextBlock { Margin = new Thickness(0, 0, 16, 0) };
        stateText.Classes.Add("muted");
        DockPanel.SetDock(stateText, Dock.Left);
        row.Children.Add(stateText);
        var messageText = new TextBlock { TextTrimming = TextTrimming.CharacterEllipsis };
        messageText.Classes.Add("muted");
        row.Children.Add(messageText);
        _scope.Effect(() => stateText.Text = _machine.Get() is { } machine ? Notice.StateLine(machine) : "");
        _scope.Effect(() =>
        {
            var machine = _machine.Get();
            var name = machine?.Name ?? "";
            var running = _state.Activities.Get().Select(activity => activity.Label).Reverse()
                .FirstOrDefault(label => name.Length > 0 && label.Contains(name, StringComparison.Ordinal));
            var message = _message.Get();
            var hasMouse = _hasMouse.Get();
            messageText.Text = message.Length > 0 ? message
                : machine?.Task is { } task ? task.Label
                : running ?? (hasMouse ? $"Press {_state.Preferences.VmConnectReleaseKey} to release the mouse" : "");
        });

        var border = new Border { Child = row };
        border.Classes.Add("status-bar");
        return border;
    }

    private static Border Mark(string icon, string text)
    {
        // Without a color, the pointer is only on the lines of the icon.
        var mark = new Border { Background = Brushes.Transparent, Child = Icons.Icon(icon, 14, Theme.Muted) };
        AutomationProperties.SetName(mark, text);
        ToolTip.SetTip(mark, text);
        return mark;
    }

    private Border BuildNotice()
    {
        var title = new TextBlock { FontSize = 20, Foreground = new SolidColorBrush(Light) };
        var hint = new TextBlock { Foreground = new SolidColorBrush(Color.Parse("#b8b8c0")) };
        foreach (var text in new[] { title, hint })
        {
            text.TextWrapping = TextWrapping.Wrap;
            text.TextAlignment = TextAlignment.Center;
            text.MaxWidth = 560;
        }

        var button = new Button { HorizontalAlignment = HorizontalAlignment.Center };
        button.Classes.Add("primary");
        var panel = new StackPanel
        {
            Orientation = Orientation.Vertical,
            Spacing = 12,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(24),
        };
        panel.Children.Add(title);
        panel.Children.Add(hint);
        panel.Children.Add(button);
        var border = new Border { Background = new SolidColorBrush(Color.Parse("#141418")), Child = panel };

        var shown = _scope.Memo(() => Notice.Of(_phase.Get(), _machine.Get()));
        button.Click += (_, _) =>
        {
            switch (Computation.Untracked(shown.Get)?.Offer?.Remedy)
            {
                case Remedy.Start:
                    Act(VmAction.Start);
                    break;
                case Remedy.Connect:
                    Reconnect();
                    break;
                case Remedy.Close:
                    _window.Close();
                    break;
            }
        };
        _scope.Effect(() =>
        {
            var notice = shown.Get();
            border.IsVisible = notice is not null;
            if (notice is null)
            {
                return;
            }

            title.Text = notice.Title;
            hint.IsVisible = notice.Hint.Length > 0;
            hint.Text = notice.Hint;
            button.IsVisible = notice.Offer is not null;
            button.Content = notice.Offer?.Label;
        });
        return border;
    }

    // ---------------------------------------------------------------------
    // The bar of the full screen
    // ---------------------------------------------------------------------

    private void FillBar()
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 4 };
        Button? pin = null;
        pin = Tool(Icons.Pin, "Keep this bar here", Light, () =>
        {
            _isBarPinned = !_isBarPinned;
            pin!.Background = _isBarPinned ? new SolidColorBrush(Color.Parse("#ffffff40")) : Brushes.Transparent;
        });
        row.Children.Add(pin);
        var name = new TextBlock
        {
            Foreground = new SolidColorBrush(Light),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(24, 0),
        };
        row.Children.Add(name);
        _scope.Effect(() => name.Text = _machine.Get() is { } machine ? $"{machine.Name} on {machine.Server}" : "");
        row.Children.Add(Tool(Icons.Minimize, "Minimize", Light, () => _window.WindowState = WindowState.Minimized));
        row.Children.Add(Tool(Icons.Restore, "Leave Full Screen", Light, () => SetFullScreen(false)));
        row.Children.Add(Tool(Icons.Close, "Close", Light, _window.Close));
        _bar.Background = new SolidColorBrush(Color.Parse("#1f4e79"));
        _bar.Padding = new Thickness(8, 2);
        _bar.HorizontalAlignment = HorizontalAlignment.Center;
        _bar.VerticalAlignment = VerticalAlignment.Top;
        _bar.Child = row;
        _bar.IsVisible = false;
        _scope.Effect(() =>
        {
            if (!_isFullScreen.Get())
            {
                _bar.IsVisible = false;
            }
        });
    }

    /// <summary>Show the bar for a moment.</summary>
    private void ShowBar()
    {
        _bar.IsVisible = true;
        _barEnd = Environment.TickCount64 + (long)BarTime.TotalMilliseconds;
        DispatcherTimer.RunOnce(
            () =>
            {
                if (!_isClosed && !_bar.IsPointerOver)
                {
                    HideBar();
                }
            },
            BarTime);
    }

    private void HideBar()
    {
        var stays = Environment.TickCount64 < _barEnd;
        if (!stays && !_isBarPinned)
        {
            _bar.IsVisible = false;
        }
    }

    /// <summary>The pointer is at this height of the screen.</summary>
    private void WatchBar(double y)
    {
        if (y <= BarEdge && !_bar.IsVisible)
        {
            _bar.IsVisible = true;
        }
        else if (y > BarEnd && _bar.IsVisible)
        {
            HideBar();
        }
    }
}
