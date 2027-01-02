using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Windows;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>What an item of a menu or a button does.</summary>
internal abstract record Pick
{
    private Pick()
    {
    }

    public static Pick Settings { get; } = new Simple(nameof(Settings));

    public static Pick Exit { get; } = new Simple(nameof(Exit));

    public static Pick CtrlAltDelete { get; } = new Simple(nameof(CtrlAltDelete));

    public static Pick Share { get; } = new Simple(nameof(Share));

    public static Pick EjectFloppy { get; } = new Simple(nameof(EjectFloppy));

    public static Pick InsertFloppy { get; } = new Simple(nameof(InsertFloppy));

    public static Pick TypeClipboard { get; } = new Simple(nameof(TypeClipboard));

    public static Pick CopyScreen { get; } = new Simple(nameof(CopyScreen));

    public static Pick FullScreen { get; } = new Simple(nameof(FullScreen));

    public static Pick Toolbar { get; } = new Simple(nameof(Toolbar));

    public static Pick Enhanced { get; } = new Simple(nameof(Enhanced));

    public static Pick SessionSettings { get; } = new Simple(nameof(SessionSettings));

    public static Pick CustomZoom { get; } = new Simple(nameof(CustomZoom));

    public static Pick Help { get; } = new Simple(nameof(Help));

    public static Pick About { get; } = new Simple(nameof(About));

    /// <summary>A pick without data, told by its name.</summary>
    public sealed record Simple(string Name) : Pick;

    public sealed record Act(VmAction Action) : Pick;

    /// <summary>The nth DVD drive.</summary>
    public sealed record EjectDisc(int Number) : Pick;

    public sealed record InsertDisc(int Number) : Pick;

    /// <summary>Use a drive of the host as the nth drive.</summary>
    public sealed record CaptureDrive(int Number, string Device) : Pick;

    public sealed record Zoom(uint? Percent) : Pick;
}

/// <summary>What the menus and the toolbar depend on.</summary>
internal sealed record Offer
{
    public Machine? Machine { get; init; }

    public Phase Phase { get; init; } = Phase.Waiting;

    public bool IsEnhanced { get; init; }

    public ConsoleMedia Media { get; init; } = new();

    public uint? Zoom { get; init; }

    public bool ShowsToolbar { get; init; }

    public bool IsFullScreen { get; init; }

    public bool NamesCheckpoints { get; init; }

    private bool IsConnected => Phase == Phase.Connected;

    private bool IsRunning => Machine?.State.IsRunning() == true;

    public bool CanShare => Machine?.CanShare == true;

    public bool Equals(Offer? other) =>
        other is not null
        && Equals(Machine, other.Machine) && Phase == other.Phase && IsEnhanced == other.IsEnhanced
        && MediaComparer.Instance.Equals(Media, other.Media) && Zoom == other.Zoom && ShowsToolbar == other.ShowsToolbar
        && IsFullScreen == other.IsFullScreen && NamesCheckpoints == other.NamesCheckpoints;

    public override int GetHashCode() => HashCode.Combine(Machine, Phase, IsEnhanced, Zoom);

    private bool Allows(VmAction action) => Machine?.Allows(action) == true;

    /// <summary>One item starts and turns off, as another pauses and resumes.</summary>
    public VmAction Toggled(VmAction first, VmAction second) => !Allows(first) && Allows(second) ? second : first;

    public bool IsEnabled(Pick pick)
    {
        var isThere = Machine is not null && Phase is not Phase.GonePhase;
        return pick switch
        {
            _ when pick == Pick.Exit || pick == Pick.Help || pick == Pick.About || pick == Pick.Toolbar => true,
            _ when pick == Pick.Settings => Allows(VmAction.Settings),
            _ when pick == Pick.CtrlAltDelete || pick == Pick.TypeClipboard => IsRunning && IsConnected,
            Pick.Act act => Allows(act.Action),
            _ when pick == Pick.Share => Machine is { CanShare: true } machine && machine.Allows(VmAction.Export),
            Pick.EjectDisc or Pick.InsertDisc or Pick.CaptureDrive => isThere,
            _ when pick == Pick.EjectFloppy || pick == Pick.InsertFloppy => isThere,
            _ when pick == Pick.CopyScreen => IsConnected && Machine?.State is VmState.Running or VmState.Paused,
            _ when pick == Pick.FullScreen => IsConnected || IsFullScreen,
            _ when pick == Pick.Enhanced => Machine is { CanBeEnhanced: true, IsShielded: false },
            _ when pick == Pick.SessionSettings => Machine?.CanBeEnhanced == true,
            Pick.Zoom => !IsEnhanced && IsRunning && !IsFullScreen,
            _ when pick == Pick.CustomZoom => !IsEnhanced && IsRunning && !IsFullScreen,
            _ => false,
        };
    }

    public IReadOnlyList<MenuEntry> File(Bar bar) =>
    [
        bar.Command(this, "_Settings\u2026", Pick.Settings, Bar.Primary(Key.O)),
        MenuEntry.Separator,
        bar.Command(this, "E_xit", Pick.Exit, null),
    ];

    public IReadOnlyList<MenuEntry> Action(Bar bar)
    {
        var power = Toggled(VmAction.Start, VmAction.TurnOff);
        var pause = Toggled(VmAction.Pause, VmAction.Resume);
        List<MenuEntry> items =
        [
            bar.Command(this, "_Ctrl+Alt+Delete", Pick.CtrlAltDelete, new KeyGesture(Key.End, KeyModifiers.Control | KeyModifiers.Alt)),
            MenuEntry.Separator,
            bar.Command(this, power == VmAction.Start ? "_Start" : "_Turn Off\u2026", new Pick.Act(power), Bar.Primary(Key.S)),
            bar.Command(this, "Shut _Down\u2026", new Pick.Act(VmAction.ShutDown), Bar.Primary(Key.D)),
            bar.Command(this, "S_ave", new Pick.Act(VmAction.Save), Bar.Primary(Key.A)),
            MenuEntry.Separator,
            bar.Command(this, pause == VmAction.Pause ? "_Pause" : "_Resume", new Pick.Act(pause), Bar.Primary(Key.P)),
            bar.Command(this, "R_eset\u2026", new Pick.Act(VmAction.Reset), Bar.Primary(Key.R)),
            MenuEntry.Separator,
            bar.Command(this, NamesCheckpoints ? "Check_point\u2026" : "Check_point", new Pick.Act(VmAction.Checkpoint), Bar.Primary(Key.N)),
            bar.Command(this, "Re_vert\u2026", new Pick.Act(VmAction.Revert), Bar.Primary(Key.E)),
        ];
        if (CanShare)
        {
            items.Add(MenuEntry.Separator);
            items.Add(bar.Command(this, "S_hare\u2026", Pick.Share, Bar.Primary(Key.H)));
        }

        return items;
    }

    public IReadOnlyList<MenuEntry> MediaItems(Bar bar)
    {
        List<MenuEntry> menus = [];
        var isFirstGeneration = Machine?.Generation == 1;
        for (var number = 0; number < Media.DvdDrives.Count; number++)
        {
            var drive = Media.DvdDrives[number];
            List<MenuEntry> items = [];
            var captured = Media.Captured(drive);
            if (ContentOf(drive, captured?.Name) is { } name)
            {
                items.Add(bar.Command(this, $"_Eject {name}", new Pick.EjectDisc(number), null));
            }

            items.Add(bar.Command(this, "_Insert Disc\u2026", new Pick.InsertDisc(number), null));
            if (isFirstGeneration && Media.HostDvdDrives.Count > 0)
            {
                items.Add(MenuEntry.Separator);
                foreach (var device in Media.HostDvdDrives)
                {
                    var isUsed = captured is not null && captured.Id == device.Id;
                    Pick pick = isUsed ? new Pick.EjectDisc(number) : new Pick.CaptureDrive(number, device.Id);
                    items.Add(new MenuEntry($"Use {Plain(device.Name)} of the Host")
                    {
                        Pick = bar.Number(pick),
                        IsEnabled = IsEnabled(pick),
                        Mark = MenuMark.Check,
                        IsChecked = isUsed,
                    });
                }
            }

            var place = $"DVD Drive ({drive.ControllerKind.Label()} {drive.ControllerNumber}, Location {drive.ControllerLocation})";
            menus.Add(new MenuEntry(place) { Items = items });
        }

        if (Media.Floppy is { } disk)
        {
            List<MenuEntry> items = [];
            if (disk.Length > 0)
            {
                items.Add(bar.Command(this, $"_Eject {Plain(HostPaths.HostFileName(disk))}", Pick.EjectFloppy, null));
            }

            items.Add(bar.Command(this, "_Insert Disk\u2026", Pick.InsertFloppy, null));
            menus.Add(new MenuEntry("Floppy Drive") { Items = items });
        }

        if (menus.Count == 0)
        {
            menus.Add(new MenuEntry("There Are No Drives for Discs") { IsEnabled = false });
        }

        return menus;
    }

    public IReadOnlyList<MenuEntry> View(Bar bar)
    {
        List<MenuEntry> zoom = [bar.Zoom(this, "_Automatic", null), MenuEntry.Separator];
        zoom.AddRange(ConsoleDefaults.ZoomLevels.Select(level => bar.Zoom(this, $"{level}%", level)));
        zoom.Add(MenuEntry.Separator);
        var custom = Zoom is { } percent && !ConsoleDefaults.ZoomLevels.Contains(percent) ? Zoom : null;
        zoom.Add(new MenuEntry(custom is { } customPercent ? $"_Custom ({customPercent}%)\u2026" : "_Custom\u2026")
        {
            Pick = bar.Number(Pick.CustomZoom),
            IsEnabled = IsEnabled(Pick.CustomZoom),
            Mark = MenuMark.Radio,
            IsChecked = custom is not null,
        });
        return
        [
            bar.Command(this, "_Full Screen", Pick.FullScreen, new KeyGesture(Key.Pause, KeyModifiers.Control | KeyModifiers.Alt)),
            new MenuEntry("_Toolbar") { Pick = bar.Number(Pick.Toolbar), Mark = MenuMark.Check, IsChecked = ShowsToolbar },
            MenuEntry.Separator,
            new MenuEntry("_Enhanced Session")
            {
                Pick = bar.Number(Pick.Enhanced),
                Mark = MenuMark.Check,
                IsChecked = IsEnhanced,
                IsEnabled = IsEnabled(Pick.Enhanced),
            },
            bar.Command(this, "Enhanced Session _Settings\u2026", Pick.SessionSettings, null),
            MenuEntry.Separator,
            new MenuEntry("_Zoom") { Items = zoom },
        ];
    }

    public IReadOnlyList<MenuEntry> Items(Bar bar)
    {
        var (file, action, media) = (File(bar), Action(bar), MediaItems(bar));
        IReadOnlyList<MenuEntry> clipboard =
        [
            bar.Command(this, "_Type Text of the Clipboard", Pick.TypeClipboard, Bar.Primary(Key.V)),
            bar.Command(this, "_Copy the Screen", Pick.CopyScreen, Bar.Primary(Key.C)),
        ];
        var view = View(bar);
        IReadOnlyList<MenuEntry> help =
        [
            bar.Command(this, "_Keys\u2026", Pick.Help, new KeyGesture(Key.F1)),
            MenuEntry.Separator,
            bar.Command(this, "_About Hyper-V Manager\u2026", Pick.About, null),
        ];
        return
        [
            new MenuEntry("_File") { Items = file },
            new MenuEntry("_Action") { Items = action },
            new MenuEntry("_Media") { Items = media },
            new MenuEntry("_Clipboard") { Items = clipboard },
            new MenuEntry("_View") { Items = view },
            new MenuEntry("_Help") { Items = help },
        ];
    }

    /// <summary>An underscore marks an access key.</summary>
    private static string Plain(string text) => text.Replace("_", "__", StringComparison.Ordinal);

    /// <summary>What is in a drive, or what it uses of the host.</summary>
    private static string? ContentOf(VmDriveAttachment drive, string? captured)
    {
        var name = captured ?? HostPaths.HostFileName(drive.HostResourcePath);
        return name.Length == 0 ? null : Plain(name);
    }
}

internal enum MenuMark
{
    None,
    Check,
    Radio,
}

/// <summary>An item of the menus, before it is a control.</summary>
/// <param name="Label">With an underscore before the access key.</param>
internal sealed record MenuEntry(string Label)
{
    public static MenuEntry Separator { get; } = new("-");

    /// <summary>The number of the pick in its bar, if it does something.</summary>
    public int? Pick { get; init; }

    public bool IsEnabled { get; init; } = true;

    public MenuMark Mark { get; init; }

    public bool IsChecked { get; init; }

    public KeyGesture? Gesture { get; init; }

    public IReadOnlyList<MenuEntry> Items { get; init; } = [];

    public bool IsSeparator => ReferenceEquals(this, Separator);
}

/// <summary>The picks of the menus, by their number.</summary>
internal sealed class Bar
{
    private readonly List<Pick> _picks = [];

    public IReadOnlyList<Pick> Picks => _picks;

    /// <summary>The usual modifier of the shortcuts: Command on macOS, Control elsewhere.</summary>
    public static KeyGesture Primary(Key key) => new(key, OperatingSystem.IsMacOS() ? KeyModifiers.Meta : KeyModifiers.Control);

    public int Number(Pick pick)
    {
        _picks.Add(pick);
        return _picks.Count - 1;
    }

    public MenuEntry Command(Offer offer, string label, Pick pick, KeyGesture? gesture) =>
        new(label) { IsEnabled = offer.IsEnabled(pick), Pick = Number(pick), Gesture = gesture };

    public MenuEntry Zoom(Offer offer, string label, uint? zoom)
    {
        var pick = new Pick.Zoom(zoom);
        return new MenuEntry(label) { Pick = Number(pick), IsEnabled = offer.IsEnabled(pick), Mark = MenuMark.Radio, IsChecked = offer.Zoom == zoom };
    }

    /// <summary>The enabled pick of a shortcut.</summary>
    public static Pick? Find(Bar bar, IReadOnlyList<MenuEntry> entries, KeyEventArgs e)
    {
        foreach (var entry in entries)
        {
            if (entry.Gesture is { } gesture && entry.IsEnabled && entry.Pick is { } number && gesture.Matches(e))
            {
                return bar.Picks[number];
            }

            if (Find(bar, entry.Items, e) is { } found)
            {
                return found;
            }
        }

        return null;
    }
}

internal sealed partial class ConsoleWindow
{
    private readonly Menu _menu = new();
    private Bar _picks = new();
    private IReadOnlyList<MenuEntry> _entries = [];

    /// <summary>Alt went to the guest: its release must not open the menus.</summary>
    private bool _guestAlt;

    /// <summary>Tracked.</summary>
    private Offer ReadOffer()
    {
        var machine = _machine.Get();
        return new Offer
        {
            // It changes all the time, and nothing here depends on it.
            Machine = machine is null ? null : machine with { Task = null },
            Phase = _phase.Get(),
            IsEnhanced = _isEnhanced.Get(),
            Media = _media.Get(),
            Zoom = _zoom.Get(),
            ShowsToolbar = _showsToolbar.Get(),
            IsFullScreen = _isFullScreen.Get(),
            NamesCheckpoints = _state.Asks(Question.NameCheckpoint),
        };
    }

    private Ui.Memo<Offer>? _offers;

    private Ui.Memo<Offer> Offers() => _offers ??= _scope.Memo(ReadOffer);

    private Menu BuildMenu()
    {
        var offers = Offers();
        _scope.Effect(() =>
        {
            var bar = new Bar();
            var entries = offers.Get().Items(bar);
            (_picks, _entries) = (bar, entries);
            _menu.ItemsSource = entries.Select(entry => ItemOf(bar, entry)).ToList();
        });
        _menu.Opened += (_, _) =>
        {
            if (_guestAlt)
            {
                _guestAlt = false;
                _menu.Close();
                _surface.Focus();
            }
        };
        _window.AddHandler(InputElement.KeyDownEvent, OnWindowKey, RoutingStrategies.Tunnel);
        return _menu;
    }

    private Control ItemOf(Bar bar, MenuEntry entry)
    {
        if (entry.IsSeparator)
        {
            return new Separator();
        }

        var item = new MenuItem
        {
            Header = entry.Label,
            IsEnabled = entry.IsEnabled,
            InputGesture = entry.Gesture,
            ToggleType = entry.Mark switch
            {
                MenuMark.Check => MenuItemToggleType.CheckBox,
                MenuMark.Radio => MenuItemToggleType.Radio,
                _ => MenuItemToggleType.None,
            },
            IsChecked = entry.IsChecked,
        };
        if (entry.Items.Count > 0)
        {
            item.ItemsSource = entry.Items.Select(child => ItemOf(bar, child)).ToList();
        }
        else if (entry.Pick is { } number)
        {
            var pick = bar.Picks[number];
            item.Click += (_, e) =>
            {
                e.Handled = true;
                OnPick(pick);
            };
        }

        return item;
    }

    /// <summary>The shortcuts of the menus, while the keys are not for the guest.</summary>
    private void OnWindowKey(object? sender, KeyEventArgs e)
    {
        var isForGuest = _surface.IsFocused && IsConnected;
        if (e.Key is Key.LeftAlt or Key.RightAlt)
        {
            _guestAlt = isForGuest;
        }

        if (isForGuest || e.Handled)
        {
            return;
        }

        if (Bar.Find(_picks, _entries, e) is { } pick)
        {
            e.Handled = true;
            OnPick(pick);
        }
    }

    private void OnPick(Pick pick)
    {
        if (_isClosed)
        {
            return;
        }

        var key = _serverKey.GetUntracked();
        switch (pick)
        {
            case Pick.Act act:
                Act(act.Action);
                break;
            case Pick.EjectDisc eject:
                SetDisc(eject.Number, null);
                break;
            case Pick.CaptureDrive capture:
                SetDisc(capture.Number, capture.Device);
                break;
            case Pick.InsertDisc insert:
                {
                    var drives = _media.GetUntracked().DvdDrives;
                    var current = insert.Number < drives.Count ? drives[insert.Number].HostResourcePath : "";
                    Browse(PathKind.IsoFiles, current, file => SetDisc(insert.Number, file));
                    break;
                }

            case Pick.Zoom zoom:
                SetZoom(zoom.Percent);
                break;
            case var _ when pick == Pick.Settings:
                _state.ReportFailure(() => DialogLauncher.OpenVmSettings(_state, key, _vmId));
                break;
            case var _ when pick == Pick.Exit:
                _window.Close();
                break;
            case var _ when pick == Pick.CtrlAltDelete:
                PressCtrlAltDelete();
                break;
            case var _ when pick == Pick.Share:
                ShareMachine();
                break;
            case var _ when pick == Pick.EjectFloppy:
                SetFloppy(null);
                break;
            case var _ when pick == Pick.InsertFloppy:
                Browse(PathKind.FloppyFiles, _media.GetUntracked().Floppy ?? "", file => SetFloppy(file));
                break;
            case var _ when pick == Pick.TypeClipboard:
                TypeClipboard();
                break;
            case var _ when pick == Pick.CopyScreen:
                CopyScreen();
                break;
            case var _ when pick == Pick.FullScreen:
                SetFullScreen(!_isFullScreen.GetUntracked());
                break;
            case var _ when pick == Pick.Toolbar:
                SetToolbar(!_showsToolbar.GetUntracked());
                break;
            case var _ when pick == Pick.Enhanced:
                SetEnhanced(!_isEnhanced.GetUntracked());
                break;
            case var _ when pick == Pick.SessionSettings:
                EditOptions();
                break;
            case var _ when pick == Pick.CustomZoom:
                AskForZoom();
                break;
            case var _ when pick == Pick.Help:
                ShowKeys();
                break;
            case var _ when pick == Pick.About:
                _state.ReportFailure(() => AboutDialog.Open(_state));
                break;
        }
    }

    private void Browse(PathKind kind, string current, Action<string> picked)
    {
        var place = new HostPlace(_serverKey.GetUntracked());

        // A captured drive of the host has no path to start from.
        var start = current.IndexOfAny(['\\', '/']) >= 0 && !current.Contains("Msvm_", StringComparison.Ordinal) ? current : "";
        _state.ReportFailure(() => Dialogs.Browse.OpenHostBrowser(_state, place, kind, start, file =>
        {
            if (!_isClosed)
            {
                picked(file);
            }
        }));
    }

    private void SetDisc(int number, string? source)
    {
        var drives = _media.GetUntracked().DvdDrives;
        if (number >= drives.Count)
        {
            return;
        }

        var (id, drive) = (_vmId, drives[number].DrivePath);
        var (label, done) = source is null
            ? ("Ejecting the disc\u2026", "The disc is ejected.")
            : ("Inserting the disc\u2026", "The disc is inserted.");
        Run(label, done, client => client.SetDvdMediaAsync(id, drive, source));
    }

    private void SetFloppy(string? file)
    {
        var id = _vmId;
        var (label, done) = file is null
            ? ("Ejecting the floppy disk\u2026", "The floppy disk is ejected.")
            : ("Inserting the floppy disk\u2026", "The floppy disk is inserted.");
        Run(label, done, client => client.SetFloppyMediaAsync(id, file));
    }

    private sealed class ZoomDraft(ConsoleWindow console, uint percent)
    {
        public ConsoleWindow Console { get; } = console;

        public uint Percent { get; set; } = percent;
    }

    private void AskForZoom()
    {
        var dialog = new Dialog<ZoomDraft>
        {
            Title = "Custom Zoom Level",
            Size = (400, 220),
            Accept = "OK",
            Pages =
            [
                new Page<ZoomDraft>("Zoom", form => form.Number(
                    "Size of the desktop, in percent:",
                    form.Draft.Percent,
                    ConsoleDefaults.MinZoom,
                    ConsoleDefaults.MaxZoom,
                    (draft, value) => draft.Percent = (uint)value)),
            ],
            Submit = form =>
            {
                var (console, percent) = (form.Draft.Console, form.Draft.Percent);
                form.Close();
                if (!console._isClosed)
                {
                    console.SetZoom(percent);
                }
            },
        };
        _state.ReportFailure(() => Forms.OpenDialog(_state, "", dialog, new ZoomDraft(this, _zoom.GetUntracked() ?? 100)));
    }

    private sealed record KeysDraft(string Release, string Keys);

    private void ShowKeys()
    {
        var release = _state.Preferences.VmConnectReleaseKey;
        var keys = _state.Preferences.KeyboardMode.Label().ToLowerInvariant();
        var dialog = new Dialog<KeysDraft>
        {
            Title = "Keys of the Console",
            Size = (560, 420),
            Accept = "Close",
            Pages =
            [
                new Page<KeysDraft>("Keys", form =>
                {
                    var (release, keys) = (form.Draft.Release, form.Draft.Keys);
                    form.Fact("Ctrl+Alt+End:", "Ctrl+Alt+Delete in the virtual machine");
                    form.Fact("Ctrl+Alt+Break:", "Full screen, and back to the window");
                    form.Fact($"{release}:", "Gives the mouse back to this computer, when the guest has no integration services");
                    form.Fact("Windows key combinations:", $"Go {keys}");
                    form.Note("The menus have the other keys. They work while the keyboard is not in the screen of the virtual machine: click the toolbar first.");
                    form.Note("The settings of Hyper-V choose where the Windows key combinations go, and how the mouse is released.");
                }),
            ],
            Submit = form => form.Close(),
        };
        _state.ReportFailure(() => Forms.OpenDialog(_state, "", dialog, new KeysDraft(release, keys)));
    }
}
