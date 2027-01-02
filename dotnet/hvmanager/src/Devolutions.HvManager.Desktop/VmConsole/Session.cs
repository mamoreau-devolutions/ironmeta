using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Rdp;
using Devolutions.IronRdp;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>The connection of a console with the screen of its virtual machine.</summary>
internal sealed class Link
{
    public Session? Session { get; set; }

    /// <summary>Of the session, so that what comes late from the one before does nothing.</summary>
    public ulong Number { get; set; }

    public ConsoleFacts? Facts { get; set; }

    /// <summary>Those of the enhanced sessions, once they are known.</summary>
    public SessionOptions? Options { get; set; }

    public bool WantsEnhanced { get; set; }

    /// <summary>Ask for the options even when they are known.</summary>
    public bool EditsOptions { get; set; }

    public bool IsAsking { get; set; }

    /// <summary>
    /// Ask before somebody else is disconnected. Not when this window was connected a moment ago: the host may not have
    /// noticed yet that it is not anymore.
    /// </summary>
    public bool ChecksOthers { get; set; } = true;

    /// <summary>The host accepted this user once, so that trying again does not lock the account.</summary>
    public bool IsProven { get; set; }

    public uint Retries { get; set; }

    public long? ConnectedAt { get; set; }

    public bool IsLoggedOn { get; set; }

    /// <summary>The guest cannot change the size of the desktop.</summary>
    public bool HasFixedSize { get; set; }

    /// <summary>Forget the session. The caller disposes it.</summary>
    public Session? Close()
    {
        var old = Session;
        Number++;
        Session = null;
        ConnectedAt = null;
        IsLoggedOn = false;
        HasFixedSize = false;
        return old;
    }
}

/// <summary>What to do after the end of a session.</summary>
internal abstract record Next
{
    private Next()
    {
    }

    public static Next Nothing { get; } = new NothingNext();

    public static Next CloseWindow { get; } = new CloseWindowNext();

    public sealed record NothingNext : Next;

    /// <summary>At once. The sentence is for the user.</summary>
    public sealed record Basic(string? Text) : Next;

    /// <summary>In a moment, because something may have to start again.</summary>
    public sealed record Retry(string Reason) : Next;

    public sealed record Stop(string Reason) : Next;

    public sealed record CloseWindowNext : Next;

    /// <param name="isProven">A session worked before in this window.</param>
    public static Next After(End end, bool isEnhanced, bool isProven) => end switch
    {
        End.Closed { Close: Close.Here } => Nothing,
        End.Closed { Close: Close.TakenOver } => new Stop("Somebody else connected to this virtual machine."),
        End.Closed { Close: Close.Disconnected } when isEnhanced => CloseWindow,
        End.Closed { Close: Close.LoggedOff } when isEnhanced => new Basic(null),
        End.Closed { Close: Close.Disconnected or Close.LoggedOff } => new Retry("The host closed the session."),
        End.Closed { Close: Close.GuestStops } => new Retry("The guest stopped or restarted."),
        End.Closed { Close: Close.Other other } => new Retry($"The session was closed: {other.Message}"),
        End.NotConnected failed when isEnhanced => new Basic($"The enhanced session did not start: {failed.Message}"),
        End.NotConnected failed when isProven => new Retry($"Cannot connect: {failed.Message}"),
        End.NotConnected failed => new Stop($"Cannot connect: {failed.Message}"),
        End.Lost lost => new Retry($"The connection was lost: {lost.Message}"),
        _ => Nothing,
    };
}

internal sealed partial class ConsoleWindow
{
    /// <summary>How often to connect again by itself.</summary>
    private const uint Retries = 5;

    private static readonly TimeSpan RetryPause = TimeSpan.FromSeconds(2);

    /// <summary>A session that lasted this long was a good one: what fails after it starts to count again.</summary>
    private static readonly TimeSpan GoodSession = TimeSpan.FromSeconds(30);

    /// <summary>Why there is no session when the user leaves it to somebody else.</summary>
    private const string Taken = "Somebody else is connected to this virtual machine.";

    private readonly Link _link = new();
    private DispatcherTimer? _clipboardPoll;

    /// <summary>Use the keyboard and the mouse of the session, if there is one.</summary>
    private void WithInput(Action<Input> run)
    {
        if (_link.Session is { } session)
        {
            run(session.Input);
        }
    }

    private bool IsConnected => _phase.GetUntracked() is Phase.ConnectedPhase;

    private bool CanResizeSession => _isEnhanced.GetUntracked() && _link.IsLoggedOn && !_link.HasFixedSize;

    private bool CoversAllScreens => _isEnhanced.GetUntracked() && _link.Options is { AllMonitors: true };

    private (ushort Width, ushort Height) WindowSizeOfSession =>
        _link.Options is { FullScreen: false } options ? (options.Width, options.Height) : ((ushort)1024, (ushort)768);

    /// <summary>End the session, with its picture.</summary>
    private void CloseSession()
    {
        _link.Close()?.Dispose();
        StopClipboardPoll();
        ForgetMouse();
        _hasMouse.Set(false);
        _security.Set(null);
        UpdateCapture();
        ClearScreen();
    }

    /// <summary>Do what the state of the virtual machine asks for, after it changed.</summary>
    private void Adapt()
    {
        if (_machine.GetUntracked() is not { } machine)
        {
            return;
        }

        var phase = _phase.GetUntracked();
        if (!machine.HasScreen)
        {
            if (phase is not Phase.WaitingPhase)
            {
                CloseSession();
                _link.Retries = 0;
                _phase.Set(Phase.Waiting);
                SetFullScreen(false);
            }

            return;
        }

        var isEnhanced = _isEnhanced.GetUntracked();
        switch (phase)
        {
            case Phase.WaitingPhase or Phase.GonePhase:
                Connect();
                break;

            // A guest that is paused does not answer, but its screen is still there.
            case Phase.ConnectedPhase when isEnhanced && machine.State.IsPaused() && !machine.IsShielded:
                Connect();
                break;
            case Phase.ConnectedPhase when !isEnhanced && machine.CanBeEnhanced && _link.WantsEnhanced:
                Connect();
                break;
        }
    }

    /// <summary>The user wants to connect again.</summary>
    private void Reconnect()
    {
        _link.Retries = 0;
        _link.IsProven = false;
        Connect();
    }

    /// <summary>The user changes between the two kinds of sessions.</summary>
    private void SetEnhanced(bool isEnhanced)
    {
        _link.WantsEnhanced = isEnhanced;
        Connect();
    }

    /// <summary>Connect again after the user has changed the options of the enhanced session.</summary>
    private void EditOptions()
    {
        _link.EditsOptions = true;
        _link.WantsEnhanced = true;
        Connect();
    }

    /// <summary>Start a session in the way that suits the virtual machine now, in place of the one that there is.</summary>
    private void Connect()
    {
        if (_machine.GetUntracked() is not { HasScreen: true } machine || _link.IsAsking)
        {
            return;
        }

        var needsOptions = _link.EditsOptions || (_link.Options is null && !HasSavedOptions);
        if (_link.Facts is not { } facts)
        {
            ReadFacts();
            return;
        }

        var isEnhanced = machine.CanBeEnhanced && (_link.WantsEnhanced || machine.IsShielded);
        if (isEnhanced && needsOptions)
        {
            AskForOptions(facts);
        }
        else if (isEnhanced)
        {
            var options = KnownOptions();
            _link.Options = options;
            OpenSession(new Mode.Enhanced(options, FirstDesktop(options)), facts);
        }
        else if (_link.ChecksOthers)
        {
            LookForOthers(facts);
        }
        else
        {
            OpenSession(new Mode.Basic(), facts);
        }
    }

    private void ReadFacts()
    {
        _phase.Set(Phase.Connecting);
        var id = _vmId;
        _state.RunQuietly(_serverKey.GetUntracked(), client => client.ConsoleFactsAsync(id), (_, result) =>
        {
            if (_isClosed)
            {
                return;
            }

            if (result.IsOk)
            {
                _link.Facts = result.Value;
                ConnectOrWait();
            }
            else
            {
                _phase.Set(new Phase.StoppedPhase($"Cannot read the virtual machine: {AppState.ErrorText(result.Error)}"));
            }
        });
    }

    /// <summary>Connect, unless the virtual machine stopped while something else was done.</summary>
    private void ConnectOrWait()
    {
        if (_machine.GetUntracked() is { HasScreen: true })
        {
            Connect();
        }
        else
        {
            _phase.Set(Phase.Waiting);
        }
    }

    private bool HasSavedOptions => _state.Preferences.Sessions.ContainsKey(_vmId);

    private SessionOptions KnownOptions()
    {
        if (_link.Options is { } options)
        {
            return OptionsDialog.Copy(options);
        }

        return _state.Preferences.Sessions.TryGetValue(_vmId, out var saved) ? OptionsDialog.Copy(saved) : new SessionOptions();
    }

    private void AskForOptions(ConsoleFacts facts)
    {
        _link.IsAsking = true;
        if (!IsConnected)
        {
            _phase.Set(Phase.Connecting);
        }

        var request = new OptionsDialog.Request(
            _vmId, Title, KnownOptions(), HasSavedOptions, facts.UsesHyperVSocket, Platform.Screens(_window));
        try
        {
            OptionsDialog.Open(_state, request, answer =>
            {
                if (!_isClosed)
                {
                    OnOptions(answer);
                }
            });
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            _link.IsAsking = false;
            _state.ReportFailure(error);
        }
    }

    private string Title => _machine.GetUntracked()?.Name ?? "";

    /// <param name="answer">Null when the user does not want an enhanced session after all.</param>
    private void OnOptions(SessionOptions? answer)
    {
        var isShielded = _machine.GetUntracked() is { IsShielded: true };
        _link.IsAsking = false;
        _link.EditsOptions = false;
        var hasSession = _link.Session is not null;
        if (answer is null && !hasSession)
        {
            _link.WantsEnhanced = false;
        }

        if (answer is not null)
        {
            _link.Options = answer;
        }
        else if (hasSession)
        {
            // The session that there is goes on.
            _link.WantsEnhanced = _isEnhanced.GetUntracked();
            return;
        }

        if (isShielded && !hasSession && _link.Options is null)
        {
            _phase.Set(new Phase.StoppedPhase("A shielded virtual machine only has enhanced sessions."));
            return;
        }

        ConnectOrWait();
    }

    /// <summary>Only one person at a time can look at the basic console.</summary>
    private void LookForOthers(ConsoleFacts facts)
    {
        _phase.Set(Phase.Connecting);
        var id = _vmId;
        _state.RunQuietly(_serverKey.GetUntracked(), client => client.IsConsoleInUseAsync(id), (state, result) =>
        {
            if (_isClosed)
            {
                return;
            }

            // When the host does not tell, the other one is disconnected.
            if (result is { IsOk: true, Value: true } && state.Asks(Question.TakeConsoleOver))
            {
                AskToTakeOver(facts);
            }
            else
            {
                _link.ChecksOthers = false;
                ConnectOrWait();
            }
        });
    }

    private void AskToTakeOver(ConsoleFacts facts)
    {
        _phase.Set(new Phase.StoppedPhase(Taken));
        var answer = new Answer("Connect", _ =>
        {
            if (_isClosed)
            {
                return;
            }

            _link.ChecksOthers = false;
            if (_machine.GetUntracked() is { HasScreen: true })
            {
                OpenSession(new Mode.Basic(), facts);
            }
        });
        var text = $"Somebody else is connected to {Title}. Connecting to it disconnects them.";
        _state.ReportFailure(() => Questions.OpenQuestion(_state, "Connect", text, Question.TakeConsoleOver, [answer]));
    }

    private void OpenSession(Mode mode, ConsoleFacts facts)
    {
        if (_state.Server(_serverKey.GetUntracked()) is not { } server)
        {
            return;
        }

        CloseSession();
        _phase.Set(Phase.Connecting);
        var isEnhanced = mode.IsEnhanced;
        if (_isEnhanced.GetUntracked() != isEnhanced)
        {
            _isEnhanced.Set(isEnhanced);
            if (!isEnhanced)
            {
                SetFullScreen(false);
                FitWindow();
            }
        }

        if (mode is Mode.Enhanced enhanced)
        {
            if (!enhanced.Options.FullScreen)
            {
                OpenToSize((enhanced.Options.Width, enhanced.Options.Height));
            }

            SetDesktop((enhanced.Desktop.Width, enhanced.Desktop.Height));
        }

        var handle = Handle;
        var request = new SessionRequest
        {
            Server = server.Config,
            Port = facts.Port,
            VmId = _vmId,
            Mode = mode,
            Window = handle == 0 ? null : handle,
            KeyboardLayout = Platform.KeyboardLayout(),
        };
        Session session;
        try
        {
            session = Session.Open(request);
        }
        catch (Exception error) when (error is HvException or IronRdpException)
        {
            _phase.Set(new Phase.StoppedPhase(error.Message));
            return;
        }

        _link.Session = session;
        var number = ++_link.Number;
        StartClipboardPoll(session);
        _ = ReadEventsAsync(session, number);
    }

    private async Task ReadEventsAsync(Session session, ulong number)
    {
        try
        {
            await foreach (var sessionEvent in session.ReadEventsAsync().ConfigureAwait(true))
            {
                if (_isClosed || _link.Number != number)
                {
                    break;
                }

                OnEvent(sessionEvent);
            }
        }
        catch (Exception error) when (error is OperationCanceledException or ObjectDisposedException)
        {
            Log.Debug("The events of the session stopped", error);
        }
    }

    private void OnEvent(SessionEvent sessionEvent)
    {
        switch (sessionEvent)
        {
            case SessionEvent.Authenticated authenticated:
                _security.Set(SecurityText(authenticated.Certificate, authenticated.Kerberos));
                break;
            case SessionEvent.Connected:
                _link.ConnectedAt = Environment.TickCount64;
                _link.IsProven = true;
                _link.ChecksOthers = false;
                _phase.Set(Phase.Connected);
                _surface.Focus();
                UpdateCapture();
                break;
            case SessionEvent.RelativeMouse relative:
                SetRelativeMouse(relative.IsRelative);
                break;
            case SessionEvent.Resized resized:
                SetDesktop((resized.Width, resized.Height));
                break;
            case SessionEvent.LoggedOn:
                _link.IsLoggedOn = true;
                if (_isEnhanced.GetUntracked() && KnownOptions().FullScreen)
                {
                    SetFullScreen(true);
                }

                AskForSize();
                break;
            case SessionEvent.FrameChanged changed:
                Draw(changed.Frame);
                break;
            case SessionEvent.Pointer pointer:
                SetPointer(pointer.Shape);
                break;
            case SessionEvent.PointerMoved moved:
                MovePointer((moved.X, moved.Y));
                break;
            case SessionEvent.FixedSize:
                _link.HasFixedSize = true;
                break;
            case SessionEvent.Reconnecting reconnecting:
                _phase.Set(new Phase.ReconnectingPhase(reconnecting.Attempt));
                break;
            case SessionEvent.Ended ended:
                OnEnd(ended.End);
                break;
        }
    }

    private void OnEnd(End end)
    {
        Log.Debug($"The session ended: {end}");
        var isTaken = end is End.Closed { Close: Rdp.Close.TakenOver };
        if (_link.ConnectedAt is { } start && TimeSpan.FromMilliseconds(Environment.TickCount64 - start) > GoodSession)
        {
            _link.Retries = 0;
        }

        _link.ChecksOthers = isTaken;
        var next = Next.After(end, _isEnhanced.GetUntracked(), _link.IsProven);
        CloseSession();
        switch (next)
        {
            case Next.CloseWindowNext:
                _window.Close();
                break;
            case Next.Stop stop:
                StopSession(stop.Reason);
                break;
            case Next.Basic basic:
                GoBasic(basic.Text);
                break;
            case Next.Retry retry:
                RetrySession(retry.Reason);
                break;
        }
    }

    private void StopSession(string reason)
    {
        _phase.Set(new Phase.StoppedPhase(reason));
        SetFullScreen(false);
    }

    private void GoBasic(string? text)
    {
        if (_machine.GetUntracked() is { IsShielded: true })
        {
            StopSession(text ?? "The session ended.");
            return;
        }

        if (text is not null)
        {
            Inform(text);
        }

        _link.WantsEnhanced = false;
        _link.Retries = 0;
        _phase.Set(Phase.Connecting);
        ConnectOrWait();
    }

    /// <summary>Connect again in a moment.</summary>
    private void RetrySession(string reason)
    {
        var retries = ++_link.Retries;
        if (retries > Retries)
        {
            if (_isEnhanced.GetUntracked())
            {
                GoBasic(reason);
            }
            else
            {
                StopSession(reason);
            }

            return;
        }

        _phase.Set(new Phase.ReconnectingPhase(retries));
        var number = _link.Number;
        _state.RefreshServer(_serverKey.GetUntracked());
        DispatcherTimer.RunOnce(
            () =>
            {
                if (!_isClosed && _link.Number == number && _phase.GetUntracked() is Phase.ReconnectingPhase)
                {
                    ConnectOrWait();
                }
            },
            RetryPause);
    }

    /// <summary>macOS leaves the work of the clipboard to the thread of the user interface.</summary>
    private void StartClipboardPoll(Session session)
    {
        if (!OperatingSystem.IsMacOS())
        {
            return;
        }

        _clipboardPoll = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(50) };
        _clipboardPoll.Tick += (_, _) => session.PollClipboard();
        _clipboardPoll.Start();
    }

    private void StopClipboardPoll()
    {
        _clipboardPoll?.Stop();
        _clipboardPoll = null;
    }

    internal static string SecurityText(bool certificate, bool kerberos) => (certificate, kerberos) switch
    {
        (true, true) => "A certificate and Kerberos prove the identity of the host.",
        (true, false) => "A certificate proves the identity of the host.",
        (false, true) => "Kerberos proves the identity of the host.",
        (false, false) => "Nothing proves the identity of the host, but the connection is encrypted.",
    };
}
