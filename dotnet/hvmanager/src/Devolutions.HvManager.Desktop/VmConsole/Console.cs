using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>Where the session is.</summary>
internal abstract record Phase
{
    private Phase()
    {
    }

    public static Phase Waiting { get; } = new WaitingPhase();

    public static Phase Connecting { get; } = new ConnectingPhase();

    public static Phase Connected { get; } = new ConnectedPhase();

    /// <summary>The virtual machine has no screen at the moment, or is not known yet.</summary>
    public sealed record WaitingPhase : Phase;

    public sealed record ConnectingPhase : Phase;

    public sealed record ConnectedPhase : Phase;

    /// <summary>The connection was lost, and this is the attempt to come back.</summary>
    public sealed record ReconnectingPhase(uint Attempt) : Phase;

    /// <summary>It does not go on by itself: the reason says why.</summary>
    public sealed record StoppedPhase(string Reason) : Phase;

    /// <summary>The virtual machine is not there anymore.</summary>
    public sealed record GonePhase(string Reason) : Phase;
}

/// <summary>What the console shows of the virtual machine.</summary>
internal sealed record Machine
{
    public string Name { get; init; } = "";

    /// <summary>The label of the host.</summary>
    public string Server { get; init; } = "";

    public VmState State { get; init; }

    public string StateLabel { get; init; } = "";

    public byte Generation { get; init; }

    public EnhancedSession Enhanced { get; init; }

    public bool IsShielded { get; init; }

    public IReadOnlyList<VmAction> Actions { get; init; } = [];

    public VmTask? Task { get; init; }

    public bool CanShare { get; init; }

    /// <summary>Whether there is a screen to look at.</summary>
    public bool HasScreen => State is not (VmState.Unknown or VmState.Off or VmState.Saved or VmState.FastSaved
        or VmState.Hibernated or VmState.Starting or VmState.Servicing) && !State.IsOther();

    public bool CanBeEnhanced => IsShielded || (State.IsRunning() && Enhanced == EnhancedSession.Ready);

    public static Machine Of(ServerEntry server, VmSummary vm)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(vm);
        return new Machine
        {
            Name = vm.Name,
            Server = server.Config.Label,
            State = vm.State,
            StateLabel = vm.StateLabel(),
            Generation = vm.Generation,
            Enhanced = vm.EnhancedSession,
            IsShielded = vm.IsShielded,
            Actions = [.. VmActions.All.Where(vm.Allows)],
            Task = vm.Task,
            CanShare = CanShareFrom(server.HostInfo?.OsCaption, server.Config),
        };
    }

    /// <summary>A share is made on this computer, and only a client has what it takes.</summary>
    public static bool CanShareFrom(string? osCaption, ServerConnectionConfig config) =>
        osCaption is not null && !osCaption.Contains("Server", StringComparison.Ordinal) && config.IsLocal;

    public bool Allows(VmAction action) => Actions.Contains(action);

    public bool Equals(Machine? other) =>
        other is not null
        && (Name, Server, State, StateLabel, Generation, Enhanced, IsShielded, CanShare)
            == (other.Name, other.Server, other.State, other.StateLabel, other.Generation, other.Enhanced, other.IsShielded, other.CanShare)
        && Equals(Task, other.Task)
        && Actions.SequenceEqual(other.Actions);

    public override int GetHashCode() => HashCode.Combine(Name, State);
}

/// <summary>What is known of the virtual machine.</summary>
internal abstract record Presence
{
    private Presence()
    {
    }

    /// <summary>There is no connection to its host at the moment.</summary>
    public static Presence Unknown { get; } = new UnknownPresence();

    public static Presence Absent { get; } = new AbsentPresence();

    public sealed record UnknownPresence : Presence;

    public sealed record AbsentPresence : Presence;

    public sealed record There(Machine Machine) : Presence;
}

/// <summary>Compares the drives by their content, as the host tells them.</summary>
internal sealed class MediaComparer : IEqualityComparer<ConsoleMedia>
{
    public static MediaComparer Instance { get; } = new();

    public bool Equals(ConsoleMedia? x, ConsoleMedia? y) =>
        ReferenceEquals(x, y)
        || (x is not null && y is not null && x.Floppy == y.Floppy
            && x.DvdDrives.SequenceEqual(y.DvdDrives) && x.HostDvdDrives.SequenceEqual(y.HostDvdDrives));

    public int GetHashCode(ConsoleMedia obj) => obj?.DvdDrives.Count ?? 0;
}

/// <summary>
/// The window of a virtual machine, as Virtual Machine Connection: its screen in a session, the keyboard and the mouse, and
/// the commands for it.
/// </summary>
internal sealed partial class ConsoleWindow
{
    /// <summary>How often the host is asked whether the virtual machine changed.</summary>
    private static readonly TimeSpan Pulse = TimeSpan.FromSeconds(2);

    /// <summary>One pulse in so many reads everything.</summary>
    private const uint FullPulse = 5;

    /// <summary>How many pulses a virtual machine that moved may be absent from its new host.</summary>
    private const uint MovePulses = 10;

    private static readonly TimeSpan MessageTime = TimeSpan.FromSeconds(5);

    /// <summary>How far the next window is from the last one, in pixels.</summary>
    private const int Cascade = 20;

    private static readonly List<ConsoleWindow> Consoles = [];

    private readonly AppState _state;
    private readonly string _vmId;
    private readonly Scope _scope = new();
    private readonly Window _window;

    /// <summary>The host, which changes when the virtual machine moves.</summary>
    private readonly Signal<string> _serverKey;

    /// <summary>As it was when it was there last.</summary>
    private readonly Signal<Machine?> _machine = new(null);
    private readonly Signal<Phase> _phase = new(Phase.Waiting);

    /// <summary>Whether the session is, or will be, an enhanced one.</summary>
    private readonly Signal<bool> _isEnhanced = new(false);
    private readonly Signal<ConsoleMedia> _media = new(new ConsoleMedia(), MediaComparer.Instance);
    private readonly Signal<string> _message = new("");
    private readonly Signal<uint?> _zoom;
    private readonly Signal<bool> _showsToolbar;
    private readonly Signal<bool> _isFullScreen = new(false);

    /// <summary>What proved the identity of the host.</summary>
    private readonly Signal<string?> _security = new(null);
    private readonly Signal<bool> _hasMouse = new(false);
    private readonly Signal<bool> _hasKeyboard = new(false);

    private readonly DispatcherTimer _pulse;
    private ulong _messages;
    private ConsolePulse? _lastPulse;
    private uint _pulses;

    /// <summary>How many pulses the virtual machine may still be absent.</summary>
    private uint _patience;
    private bool _isClosed;

    private ConsoleWindow(AppState state, string serverKey, string vmId)
    {
        _state = state;
        _vmId = vmId;
        _serverKey = new Signal<string>(serverKey);
        var preferences = state.Preferences.Console;
        _zoom = new Signal<uint?>(preferences.Zoom);
        _showsToolbar = new Signal<bool>(preferences.ShowsToolbar);
        _link.WantsEnhanced = state.Preferences.PreferEnhancedSession;
        _window = new Window { Title = "Virtual Machine Connection", Width = 1040, Height = 800 };
        Theme.ApplyAppIcon(_window);
        _surface = new Surface();
        _pulse = new DispatcherTimer { Interval = Pulse };
        _pulse.Tick += (_, _) => Beat(++_pulses % FullPulse == 0);
    }

    /// <summary>Open the console of a virtual machine, or bring it to the front when it is open.</summary>
    public static void Open(AppState state, string serverKey, string vmId, ConsoleOpening opening)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(vmId);
        ArgumentNullException.ThrowIfNull(opening);
        var known = Consoles.FirstOrDefault(console =>
            console._vmId.Equals(vmId, StringComparison.OrdinalIgnoreCase) && console._serverKey.GetUntracked() == serverKey);
        if (known is not null)
        {
            if (opening.EditsOptions)
            {
                known.EditOptions();
            }

            known._window.Activate();
            return;
        }

        var console = new ConsoleWindow(state, serverKey, vmId);
        Consoles.Add(console);
        try
        {
            console.Show(opening);
        }
        catch
        {
            Consoles.Remove(console);
            console.Close();
            throw;
        }
    }

    private void Show(ConsoleOpening opening)
    {
        _link.EditsOptions = opening.EditsOptions;
        _window.Content = BuildView();
        AttachWindow();
        FitWindow();
        if (_state.Preferences.Console.Position is var (x, y) && IsOnAScreen(x, y))
        {
            var number = Consoles.Count - 1 + (opening.Number ?? 0);
            var offset = Cascade * (number % 10);
            _window.WindowStartupLocation = WindowStartupLocation.Manual;
            _window.Position = new Avalonia.PixelPoint(x + offset, y + offset);
        }

        _state.Mount(_window);
        FollowMachine();
        _pulse.Start();
        ReadMedia();
    }

    private bool IsOnAScreen(int x, int y)
    {
        var screens = Platform.Screens(_window);
        return screens.Count == 0 || screens.Any(screen =>
            x >= screen.Left && x < screen.Left + screen.Width && y >= screen.Top && y < screen.Top + screen.Height);
    }

    private void AttachWindow()
    {
        _window.Activated += (_, _) => UpdateCapture();
        _window.Deactivated += (_, _) => UpdateCapture();
        _window.ScalingChanged += (_, _) => FitWindow();
        _surface.GotFocus += (_, _) => UpdateCapture();
        _surface.LostFocus += (_, _) => UpdateCapture();
        _window.Closing += (_, _) => RememberPosition();
        _window.Closed += (_, _) =>
        {
            Consoles.Remove(this);
            Close();
        };
    }

    private void Close()
    {
        if (_isClosed)
        {
            return;
        }

        _isClosed = true;
        _pulse.Stop();
        ReleaseHeld();
        _link.Close();
        _scope.Dispose();
    }

    private void RememberPosition()
    {
        if (_isFullScreen.GetUntracked())
        {
            return;
        }

        var position = (_window.Position.X, _window.Position.Y);
        if (_state.Preferences.Console.Position != position)
        {
            _state.ChangePreferences(preferences => preferences.Console.Position = position);
        }
    }

    /// <summary>Show a message for a while.</summary>
    private void Inform(string text)
    {
        var number = ++_messages;
        _message.Set(text);
        DispatcherTimer.RunOnce(
            () =>
            {
                if (_messages == number)
                {
                    _message.Set("");
                }
            },
            MessageTime);
    }

    // ---------------------------------------------------------------------
    // The virtual machine
    // ---------------------------------------------------------------------

    /// <summary>Tracked.</summary>
    private Presence ReadPresence()
    {
        var key = _serverKey.Get();
        var server = _state.Servers.Get().FirstOrDefault(server => server.Key == key);
        if (server is null || !server.Status.IsConnected || !server.IsServiceRunning)
        {
            return Presence.Unknown;
        }

        var vm = server.Vms.FirstOrDefault(vm => vm.Id.Equals(_vmId, StringComparison.OrdinalIgnoreCase));
        return vm is null ? Presence.Absent : new Presence.There(Machine.Of(server, vm));
    }

    private Presence PresenceUntracked() => Computation.Untracked(ReadPresence);

    private void FollowMachine()
    {
        var presence = _scope.Memo(ReadPresence);
        _scope.Effect(() =>
        {
            var current = presence.Get();

            // What follows changes other signals, which an effect should not.
            Dispatcher.UIThread.Post(() =>
            {
                if (_isClosed)
                {
                    return;
                }

                switch (current)
                {
                    case Presence.AbsentPresence:
                        OnAbsent();
                        break;
                    case Presence.There there:
                        OnMachine(there.Machine);
                        break;
                }
            });
        });
    }

    private void OnMachine(Machine machine)
    {
        _patience = 0;
        _window.Title = $"{machine.Name} on {machine.Server}";
        _machine.SetChanged(machine);
        Adapt();
    }

    private void OnAbsent()
    {
        if (_patience > 0 || _phase.GetUntracked() is Phase.GonePhase)
        {
            return;
        }

        if (_machine.GetUntracked() is not { } machine)
        {
            End("There is no such virtual machine on the server.");
            return;
        }

        var wasMoving = machine.Task is { IsMove: true };
        var (id, name) = (_vmId, machine.Name);
        _state.RunQuietly(
            _serverKey.GetUntracked(),
            async client =>
            {
                var host = await client.MovedToAsync(id, name).ConfigureAwait(false);
                return host is null ? null : client.ConfigFor(host);
            },
            (_, result) =>
            {
                // It may be back meanwhile.
                if (_isClosed || PresenceUntracked() is not Presence.AbsentPresence)
                {
                    return;
                }

                if (result is { IsOk: true, Value: { } config })
                {
                    FollowMove(config);
                }
                else
                {
                    End(wasMoving ? $"{machine.Name} moved to another host." : $"{machine.Name} was deleted.");
                }
            });
    }

    private void End(string message)
    {
        CloseSession();
        _phase.Set(new Phase.GonePhase(message));
    }

    private void FollowMove(ServerConnectionConfig config)
    {
        CloseSession();
        _phase.Set(Phase.Waiting);
        _link.Facts = null;
        _patience = MovePulses;
        Inform($"Following the virtual machine to {config.Label}\u2026");
        var key = _state.ConnectForConsole(config, (_, error) =>
        {
            if (!_isClosed && error is not null)
            {
                End($"The virtual machine moved to another host. {error}");
            }
        });
        _serverKey.Set(key);
    }

    /// <summary>Ask the host whether something changed.</summary>
    private void Beat(bool isFull)
    {
        if (_isClosed || _phase.GetUntracked() is Phase.GonePhase)
        {
            return;
        }

        var key = _serverKey.GetUntracked();
        switch (_state.Server(key)?.Status)
        {
            case ServerStatus.ConnectedStatus:
                break;
            case ServerStatus.LostStatus when isFull:
                _state.ConnectServer(key);
                return;
            default:
                return;
        }

        if (_patience > 0)
        {
            _patience--;
            _state.RefreshServer(key);
            if (_patience == 0)
            {
                OnAbsent();
            }

            return;
        }

        if (isFull)
        {
            ReadMedia();
            _state.RefreshServer(key);
            return;
        }

        var id = _vmId;
        _state.RunQuietly(key, client => client.ConsolePulseAsync(id), (state, result) =>
        {
            // When the connection is lost, the next complete reading tells.
            if (!_isClosed && result.IsOk && _lastPulse != result.Value)
            {
                _lastPulse = result.Value;
                state.RefreshServer(_serverKey.GetUntracked());
            }
        });
    }

    private void ReadMedia()
    {
        var id = _vmId;
        _state.RunQuietly(_serverKey.GetUntracked(), client => client.ConsoleMediaAsync(id), (_, result) =>
        {
            if (_isClosed)
            {
                return;
            }

            if (result.IsOk)
            {
                _media.SetChanged(result.Value!);
            }
            else
            {
                Log.Debug("Cannot read the drives of the virtual machine", result.Error);
            }
        });
    }

    /// <summary>The virtual machine as the host told it last.</summary>
    private VmSummary? Summary() =>
        _state.Server(_serverKey.GetUntracked())?.Vms.FirstOrDefault(vm => vm.Id.Equals(_vmId, StringComparison.OrdinalIgnoreCase));

    // ---------------------------------------------------------------------
    // Commands
    // ---------------------------------------------------------------------

    private void Act(VmAction action)
    {
        if (action == VmAction.Checkpoint)
        {
            TakeCheckpoint();
        }
        else
        {
            Commands.RunOnMachine(_state, _serverKey.GetUntracked(), _vmId, action);
        }
    }

    private void TakeCheckpoint()
    {
        if (Summary() is not { } vm)
        {
            return;
        }

        var key = _serverKey.GetUntracked();
        if (!_state.Asks(Question.NameCheckpoint))
        {
            Commands.TakeCheckpoint(_state, key, vm, null);
            return;
        }

        var dialog = new Dialog<CheckpointName>
        {
            Title = "Checkpoint Name",
            Size = (480, 260),
            Accept = "Take Checkpoint",
            Pages = [new Page<CheckpointName>("Name", RenderCheckpointName)],
            Submit = SubmitCheckpointName,
        };
        _state.ReportFailure(() => Forms.OpenDialog(_state, key, dialog, new CheckpointName(vm)));
    }

    private sealed class CheckpointName(VmSummary vm)
    {
        public VmSummary Vm { get; } = vm;

        public string Name { get; set; } = "";

        public bool NeverAsks { get; set; }
    }

    private static void RenderCheckpointName(Form<CheckpointName> form)
    {
        var text = form.Text("Name:", form.Draft.Name, (draft, value) => draft.Name = value);
        text.Watermark = "The name of the virtual machine and the time";
        form.Check(
            "Always use the name that the host gives, without asking",
            form.Draft.NeverAsks,
            (draft, value) => draft.NeverAsks = value);
    }

    private static void SubmitCheckpointName(Form<CheckpointName> form)
    {
        var (vm, name, neverAsks) = (form.Draft.Vm, form.Draft.Name.Trim(), form.Draft.NeverAsks);
        if (neverAsks)
        {
            form.State.ChangePreferences(preferences => preferences.HiddenQuestions.Add(Question.NameCheckpoint));
        }

        form.Close();
        Commands.TakeCheckpoint(form.State, form.ServerKey, vm, name.Length == 0 ? null : name);
    }

    private async void TypeClipboard()
    {
        try
        {
            if (_window.Clipboard is not { } clipboard)
            {
                throw new InvalidOperationException("There is no clipboard.");
            }

            var text = await clipboard.TryGetTextAsync().ConfigureAwait(true);
            if (string.IsNullOrEmpty(text))
            {
                Inform("There is no text on the clipboard.");
            }
            else
            {
                TypeText(text);
            }
        }
        catch (Exception error)
        {
            Inform($"Cannot read the clipboard: {AppState.ErrorText(error)}");
        }
    }

    private void TypeText(string text)
    {
        var id = _vmId;
        Run("Typing the text\u2026", "The text is typed.", client => client.TypeTextAsync(id, text));
    }

    private void PressCtrlAltDelete()
    {
        if (_isEnhanced.GetUntracked())
        {
            WithInput(Keys.PressCtrlAltDelete);
            return;
        }

        var id = _vmId;
        Run("Pressing Ctrl+Alt+Delete\u2026", "", client => client.TypeCtrlAltDeleteAsync(id));
    }

    /// <summary>Put a picture of the screen on the clipboard. The host makes it, so that it is complete in any session.</summary>
    private void CopyScreen()
    {
        var (id, size) = (_vmId, _desktop);
        _state.Run(_serverKey.GetUntracked(), Lane.Shared, "Reading the screen\u2026", client => client.VmPictureAsync(id, size), (state, result) =>
        {
            if (_isClosed)
            {
                return;
            }

            if (!result.IsOk)
            {
                state.ReportError($"Cannot read the screen: {AppState.ErrorText(result.Error)}");
                return;
            }

            if (result.Value is not { } picture)
            {
                Inform("The host has no picture of the screen.");
                return;
            }

            string? file;
            try
            {
                file = Platform.CopyPicture(picture.Width, picture.Height, picture.Rgba);
            }
            catch (Exception error) when (error is InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                state.ReportError($"Cannot use the clipboard: {error.Message}");
                return;
            }

            if (file is null)
            {
                Inform("The screen is on the clipboard.");
                return;
            }

            // Where the clipboard cannot take a picture, it takes where the picture is.
            AppState.CopyText(_window, file, error =>
            {
                if (error is null)
                {
                    Inform("The screen is on the clipboard.");
                }
                else
                {
                    state.ReportError($"Cannot use the clipboard: {AppState.ErrorText(error)}");
                }
            });
        });
    }

    /// <summary>Run a short operation on the virtual machine.</summary>
    private void Run(string label, string done, Func<HyperVClient, Task> work) =>
        _state.FollowOperation(_serverKey.GetUntracked(), Lane.Shared, label, work, (state, result, what) =>
        {
            if (!result.IsOk)
            {
                state.ReportError($"{what}: {AppState.ErrorText(result.Error)}");
            }
            else if (!_isClosed)
            {
                Inform(done);
                ReadMedia();
            }
        });

    private async void ShareMachine()
    {
        if (_machine.GetUntracked() is not { } machine)
        {
            return;
        }

        try
        {
            var file = await _window.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Share Virtual Machine",
                SuggestedFileName = $"{machine.Name}.{Core.Share.ShareExtension}",
                DefaultExtension = Core.Share.ShareExtension,
                ShowOverwritePrompt = true,
                FileTypeChoices = [new FilePickerFileType("Shared virtual machines") { Patterns = [$"*.{Core.Share.ShareExtension}"] }],
            }).ConfigureAwait(true);
            if (file?.TryGetLocalPath() is { } path && !_isClosed)
            {
                ShareTo(path, machine.Name);
            }
        }
        catch (Exception error) when (error is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            _state.ReportError($"Cannot pick a file: {error.Message}");
        }
    }

    private void ShareTo(string file, string name)
    {
        var follower = new Follower(text => Dispatcher.UIThread.Post(() =>
        {
            if (!_isClosed)
            {
                Inform(text);
            }
        }));
        var id = _vmId;
        var done = $"{name} is in {file}.";
        _state.FollowOperation(
            _serverKey.GetUntracked(),
            Lane.Dedicated,
            $"Sharing {name}\u2026",
            client => client.ShareVmAsync(id, file, follower),
            (state, result, what) =>
            {
                if (result.IsOk)
                {
                    state.StatusText.Set(done);
                    if (!_isClosed)
                    {
                        Inform(done);
                    }
                }
                else
                {
                    state.ReportError($"{what}: {AppState.ErrorText(result.Error)}");
                }
            });
    }

    private void SetZoom(uint? zoom)
    {
        _zoom.Set(zoom);
        _state.ChangePreferences(preferences => preferences.Console.Zoom = zoom);
        FitWindow();
    }

    private void SetToolbar(bool isShown)
    {
        _showsToolbar.Set(isShown);
        _state.ChangePreferences(preferences => preferences.Console.ShowsToolbar = isShown);
    }
}
