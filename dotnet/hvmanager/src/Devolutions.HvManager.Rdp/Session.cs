using System.Diagnostics;
using System.Threading.Channels;
using Devolutions.HvManager.Core;
using Devolutions.IronRdp;

namespace Devolutions.HvManager.Rdp;

/// <summary>A monitor of this computer, relative to the top left corner of the primary one.</summary>
public readonly record struct MonitorArea(int Left, int Top, ushort Width, ushort Height, bool IsPrimary);

/// <summary>The desktop to ask the guest for.</summary>
public sealed record Desktop
{
    public ushort Width { get; init; }

    public ushort Height { get; init; }

    /// <summary>In percent.</summary>
    public uint Scale { get; init; } = 100;

    /// <summary>The monitors that the desktop covers, if it covers more than one.</summary>
    public IReadOnlyList<MonitorArea> Monitors { get; init; } = [];
}

public abstract record Mode
{
    private Mode()
    {
    }

    public bool IsEnhanced => this is Enhanced;

    /// <summary>The screen of the virtual machine, from its start on. Its size is that of the guest.</summary>
    public sealed record Basic : Mode;

    /// <summary>A session of Remote Desktop in the guest.</summary>
    public sealed record Enhanced(SessionOptions Options, Desktop Desktop) : Mode;
}

public sealed record SessionRequest
{
    public required ServerConnectionConfig Server { get; init; }

    /// <summary>Of the console service of the host.</summary>
    public ushort Port { get; init; } = ConsoleDefaults.DefaultConsolePort;

    public required string VmId { get; init; }

    public required Mode Mode { get; init; }

    /// <summary>The native window, which the dialogs of Windows for passkeys belong to.</summary>
    public nint? Window { get; init; }

    /// <summary>The keyboard layout of Windows.</summary>
    public uint? KeyboardLayout { get; init; }
}

/// <summary>Pixels that changed, in rows without a gap, as blue, green, red and alpha (opaque).</summary>
public sealed record Frame(
    (ushort Width, ushort Height) Desktop,
    ushort X,
    ushort Y,
    ushort Width,
    ushort Height,
    byte[] Pixels)
{
    /// <summary>Write the pixels at their place in a bitmap of the whole desktop, of <paramref name="stride"/> bytes per row.</summary>
    /// <exception cref="ArgumentException">The bitmap is too small.</exception>
    public void CopyTo(Span<byte> desktop, int stride)
    {
        var row = Width * 4;
        if (Height == 0 || row == 0)
        {
            return;
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(stride, (X * 4) + row);
        if (desktop.Length < ((Y + Height - 1) * stride) + (X * 4) + row || Pixels.Length < Height * row)
        {
            throw new ArgumentException("The bitmap is smaller than the desktop.", nameof(desktop));
        }

        for (var line = 0; line < Height; line++)
        {
            Pixels.AsSpan(line * row, row).CopyTo(desktop[(((Y + line) * stride) + (X * 4))..]);
        }
    }
}

public abstract record PointerShape
{
    private PointerShape()
    {
    }

    public sealed record Default : PointerShape;

    public sealed record Hidden : PointerShape;

    /// <summary>As red, green, blue and alpha, the colors multiplied by the alpha, <c>4 × Width</c> bytes per row.</summary>
    public sealed record Bitmap(ushort Width, ushort Height, (ushort X, ushort Y) Hotspot, byte[] Pixels) : PointerShape;
}

/// <summary>Why the other side closed a session.</summary>
public abstract record Close
{
    private Close()
    {
    }

    /// <summary>This side did.</summary>
    public sealed record Here : Close;

    /// <summary>Somebody else connected to the same virtual machine.</summary>
    public sealed record TakenOver : Close;

    /// <summary>The user of the guest disconnected.</summary>
    public sealed record Disconnected : Close;

    /// <summary>The user of the guest logged off.</summary>
    public sealed record LoggedOff : Close;

    /// <summary>The guest shuts down or restarts.</summary>
    public sealed record GuestStops : Close;

    public sealed record Other(string Message) : Close;
}

/// <summary>How a session ended.</summary>
public abstract record End
{
    private End()
    {
    }

    /// <summary>It never started.</summary>
    public sealed record NotConnected(string Message) : End;

    public sealed record Closed(Close Close) : End;

    /// <summary>The network failed, or the host did.</summary>
    public sealed record Lost(string Message) : End;
}

public abstract record SessionEvent
{
    private SessionEvent()
    {
    }

    /// <summary>What proved the identity of the server.</summary>
    public sealed record Authenticated(bool Certificate, bool Kerberos) : SessionEvent;

    public sealed record Connected : SessionEvent;

    /// <summary>The guest takes, or stops taking, the movements of a mouse without position.</summary>
    public sealed record RelativeMouse(bool IsRelative) : SessionEvent;

    public sealed record Resized(ushort Width, ushort Height) : SessionEvent;

    public sealed record LoggedOn : SessionEvent;

    public sealed record FrameChanged(Frame Frame) : SessionEvent;

    public sealed record Pointer(PointerShape Shape) : SessionEvent;

    /// <summary>The guest moved the pointer.</summary>
    public sealed record PointerMoved(ushort X, ushort Y) : SessionEvent;

    /// <summary>The guest cannot change the size of its desktop during a session.</summary>
    public sealed record FixedSize : SessionEvent;

    /// <summary>The network failed, and the session tries to come back.</summary>
    public sealed record Reconnecting(uint Attempt) : SessionEvent;

    /// <summary>The last event.</summary>
    public sealed record Ended(End End) : SessionEvent;
}

/// <summary>
/// A session with the console of a virtual machine, until it is disposed. It runs on threads of its own and reports by
/// <see cref="Events"/>, whose last one is <see cref="SessionEvent.Ended"/>.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="Open"/> does it all. Step by step: <see cref="Create"/>, then on Windows and macOS
/// <see cref="AttachClipboard"/> on the thread of the user interface, then <see cref="Start"/>. A session with a clipboard
/// is disposed on that thread too; on macOS, that thread calls <see cref="PollClipboard"/> every few tens of milliseconds.
/// </para>
/// </remarks>
public sealed class Session : IDisposable
{
    /// <summary>How many events wait for the user interface before the session waits for it.</summary>
    private const int EventCapacity = 64;

    /// <summary>How long the pump waits for an event before it looks whether the session is disposed.</summary>
    private const uint PollMs = 100;

    /// <summary>How long to wait when the user interface is slower than the session.</summary>
    private static readonly TimeSpan Retry = TimeSpan.FromMilliseconds(5);

    private readonly RdpClientSession _native;
    private readonly bool _wantsClipboard;
    private readonly Channel<SessionEvent> _events = Channel.CreateBounded<SessionEvent>(
        new BoundedChannelOptions(EventCapacity) { SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });

    private readonly CancellationTokenSource _stop = new();
    private readonly Lock _gate = new();
    private NativeClipboard? _clipboard;
    private Thread? _pump;
    private bool _isStarted;
    private bool _isDisposed;

    private Session(RdpClientSession native, bool wantsClipboard)
    {
        _native = native;
        _wantsClipboard = wantsClipboard;
        Input = new Input(native);
    }

    public Input Input { get; }

    /// <summary>What happens in the session; it completes after <see cref="SessionEvent.Ended"/>, or when it is disposed.</summary>
    public ChannelReader<SessionEvent> Events => _events.Reader;

    /// <summary>The events, until the last one.</summary>
    public IAsyncEnumerable<SessionEvent> ReadEventsAsync(CancellationToken cancellationToken = default) =>
        _events.Reader.ReadAllAsync(cancellationToken);

    /// <summary>Connect, on the thread of the user interface: <see cref="Create"/>, <see cref="AttachClipboard"/> and <see cref="Start"/>.</summary>
    /// <exception cref="HvException">The request cannot be met on this system.</exception>
    /// <exception cref="IronRdpException">The engine refused the configuration, or could not start.</exception>
    public static Session Open(SessionRequest request)
    {
        var session = Create(request);
        try
        {
            session.AttachClipboard();
            session.Start();
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>A session that is configured, but not started yet.</summary>
    /// <exception cref="HvException">The request cannot be met on this system.</exception>
    /// <exception cref="IronRdpException">The engine refused the configuration.</exception>
    public static Session Create(SessionRequest request)
    {
        var settings = ClientSettings.Of(request);
        using var config = settings.ToConfig();
        return new Session(RdpClientSession.New(config), settings.Redirection.Clipboard);
    }

    /// <summary>
    /// Connect the clipboard of this computer, before <see cref="Start"/>, on the thread of the user interface, which runs
    /// a message loop. False when the session goes without it: it is not asked for, or this system has none to attach (the
    /// engine uses the clipboard of the desktop on Linux).
    /// </summary>
    public bool AttachClipboard()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (_isStarted)
            {
                throw new InvalidOperationException("The session is started.");
            }

            if (!_wantsClipboard || _clipboard is not null || !(OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()))
            {
                return _clipboard is not null;
            }

            try
            {
                _clipboard = _native.AttachNativeClipboard();
                return true;
            }
            catch (IronRdpException error)
            {
                Log.Warn("The session goes without the clipboard", error);
                return false;
            }
        }
    }

    /// <summary>macOS: the pending work of the clipboard, on the main thread, every few tens of milliseconds.</summary>
    public void PollClipboard()
    {
        lock (_gate)
        {
            if (!_isDisposed)
            {
                _clipboard?.Poll();
            }
        }
    }

    /// <summary>Connect. The events come by <see cref="Events"/>.</summary>
    /// <exception cref="IronRdpException">The engine could not start.</exception>
    public void Start()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (_isStarted)
            {
                throw new InvalidOperationException("The session is started.");
            }

            _native.Start();
            _isStarted = true;
            _pump = new Thread(Pump) { Name = "console", IsBackground = true };
            _pump.Start();
        }
    }

    /// <summary>Close the session right away. It ends with <see cref="SessionEvent.Ended"/>.</summary>
    public void RequestClose() => WithNative(native => native.Close());

    /// <summary>Ask the guest to end the session, as its user would.</summary>
    public void RequestGracefulClose() => WithNative(native => native.CloseGracefully());

    /// <summary>Close the session, and let go of what it holds. With a clipboard, on the thread of the user interface.</summary>
    public void Dispose()
    {
        Thread? pump;
        lock (_gate)
        {
            if (_isDisposed)
            {
                return;
            }

            _isDisposed = true;
            pump = _pump;
        }

        _native.Close();
        _stop.Cancel();
        if (pump is not null && pump != Thread.CurrentThread)
        {
            pump.Join();
        }

        Input.Detach();
        lock (_gate)
        {
            _clipboard?.Dispose();
            _clipboard = null;
            _native.Dispose();
        }

        _events.Writer.TryComplete();
        _stop.Dispose();
    }

    private void WithNative(Action<RdpClientSession> action)
    {
        lock (_gate)
        {
            if (!_isDisposed)
            {
                action(_native);
            }
        }
    }

    /// <summary>The thread that passes the events of the engine on to the user interface.</summary>
    private void Pump()
    {
        var stop = _stop.Token;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var clientEvent = _native.NextEvent(PollMs);
                if (clientEvent is null)
                {
                    continue;
                }

                if (Translate(clientEvent) is not { } sessionEvent)
                {
                    continue;
                }

                // False: the session is disposed, and the window gone.
                if (!Deliver(sessionEvent, stop) || sessionEvent is SessionEvent.Ended)
                {
                    return;
                }
            }
        }
        catch (Exception error) when (error is IronRdpException or ObjectDisposedException)
        {
            Log.Warn("The session stopped", error);
            Deliver(new SessionEvent.Ended(new End.Lost(error.Message)), stop);
        }
        finally
        {
            _events.Writer.TryComplete();
            Log.Debug("The session is over");
        }
    }

    private bool Deliver(SessionEvent sessionEvent, CancellationToken stop)
    {
        while (!_events.Writer.TryWrite(sessionEvent))
        {
            if (stop.IsCancellationRequested)
            {
                return false;
            }

            Thread.Sleep(Retry);
        }

        return true;
    }

    private static SessionEvent? Translate(ClientEvent clientEvent) => clientEvent.Kind switch
    {
        ClientEventKind.Authentication => new SessionEvent.Authenticated(clientEvent.Certificate, clientEvent.Kerberos),
        ClientEventKind.Connected or ClientEventKind.AutoReconnected => new SessionEvent.Connected(),
        ClientEventKind.InputMode => new SessionEvent.RelativeMouse(clientEvent.RelativeMouse),
        ClientEventKind.DesktopSize => new SessionEvent.Resized(clientEvent.Width, clientEvent.Height),
        ClientEventKind.LoginComplete => new SessionEvent.LoggedOn(),
        ClientEventKind.Frame => new SessionEvent.FrameChanged(FrameOf(clientEvent)),
        ClientEventKind.PointerDefault => new SessionEvent.Pointer(new PointerShape.Default()),
        ClientEventKind.PointerHidden => new SessionEvent.Pointer(new PointerShape.Hidden()),
        ClientEventKind.PointerPosition => new SessionEvent.PointerMoved(clientEvent.X, clientEvent.Y),
        ClientEventKind.PointerBitmap => new SessionEvent.Pointer(new PointerShape.Bitmap(
            clientEvent.Width,
            clientEvent.Height,
            (clientEvent.X, clientEvent.Y),
            clientEvent.GetPointerPixels())),
        ClientEventKind.DisplayResizeFallback => new SessionEvent.FixedSize(),
        ClientEventKind.AutoReconnecting => new SessionEvent.Reconnecting(clientEvent.Attempt),
        ClientEventKind.Ended => new SessionEvent.Ended(EndOf(clientEvent.End, clientEvent.CloseReason, clientEvent.Message())),
        _ => null,
    };

    private static Frame FrameOf(ClientEvent clientEvent)
    {
        var pixels = new byte[clientEvent.RegionWidth * clientEvent.RegionHeight * 4];
        clientEvent.CopyFrameRegion(pixels);
        return new Frame(
            (clientEvent.Width, clientEvent.Height),
            clientEvent.X,
            clientEvent.Y,
            clientEvent.RegionWidth,
            clientEvent.RegionHeight,
            pixels);
    }

    internal static End EndOf(ClientSessionEnd end, ClientCloseReason reason, string message) => end switch
    {
        ClientSessionEnd.NotConnected => new End.NotConnected(message),
        ClientSessionEnd.Closed => new End.Closed(CloseOf(reason, message)),
        _ => new End.Lost(message),
    };

    internal static Close CloseOf(ClientCloseReason reason, string message) => reason switch
    {
        ClientCloseReason.Local => new Close.Here(),
        ClientCloseReason.TakenOver => new Close.TakenOver(),
        ClientCloseReason.Disconnected => new Close.Disconnected(),
        ClientCloseReason.LoggedOff => new Close.LoggedOff(),
        ClientCloseReason.ServerStops => new Close.GuestStops(),
        _ => new Close.Other(message),
    };
}

/// <summary>What the engine is told for a request.</summary>
/// <remarks>A class rather than a record, so that the password never ends up in a <c>ToString</c>.</remarks>
internal sealed class ClientSettings
{
    /// <summary>The host, or the guest, may have to wake up.</summary>
    internal const uint ConnectionTimeoutMs = 30_000;

    /// <summary>How often a session with the guest comes back by itself after the network failed.</summary>
    internal const uint Reconnections = 5;

    public required string Host { get; init; }

    public required ushort Port { get; init; }

    public required string VmId { get; init; }

    public required ClientVmConnectMode Mode { get; init; }

    public required string ClientName { get; init; }

    public bool CurrentUser { get; init; }

    public string? Username { get; init; }

    public string? Password { get; init; }

    public string? Domain { get; init; }

    public string? KdcUrl { get; init; }

    public uint? KeyboardLayout { get; init; }

    public nint? Window { get; init; }

    public (ushort Width, ushort Height)? DesktopSize { get; init; }

    public uint? Scale { get; init; }

    public IReadOnlyList<MonitorArea> Monitors { get; init; } = [];

    /// <summary>0 does not.</summary>
    public uint AutoReconnect { get; init; }

    public required RedirectionSettings Redirection { get; init; }

    /// <exception cref="HvException">The request cannot be met on this system.</exception>
    public static ClientSettings Of(SessionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var server = request.Server;
        var host = server.Host.Trim();
        var options = (request.Mode as Mode.Enhanced)?.Options;
        var desktop = (request.Mode as Mode.Enhanced)?.Desktop;
        if (server.UseCurrentUser && !OperatingSystem.IsWindows())
        {
            throw HvException.InvalidInput("Only Windows can connect as the current user. Connect to the server with a user name.");
        }

        var (domain, user) = server.UseCurrentUser ? (null, null) : SplitUser(server.Username.Trim());
        var kdc = server.UseCurrentUser ? null : server.KdcUrl?.Trim();
        return new ClientSettings
        {
            Host = host == "." ? "localhost" : host,
            Port = request.Port,
            VmId = request.VmId,
            Mode = options is null ? ClientVmConnectMode.Basic : ClientVmConnectMode.Enhanced,
            ClientName = Environment.GetEnvironmentVariable("COMPUTERNAME") ?? Environment.GetEnvironmentVariable("HOSTNAME") ?? "hvmanager",
            CurrentUser = server.UseCurrentUser,
            Username = user,
            Password = server.UseCurrentUser ? null : server.Password,
            Domain = domain,
            KdcUrl = string.IsNullOrEmpty(kdc) ? null : kdc,
            KeyboardLayout = request.KeyboardLayout,
            Window = OperatingSystem.IsWindows() ? request.Window : null,

            // An odd width is not allowed.
            DesktopSize = desktop is null ? null : ((ushort)(desktop.Width & ~1), desktop.Height),
            Scale = desktop is null ? null : Math.Clamp(desktop.Scale, 100, 500),
            Monitors = desktop is { Monitors.Count: >= 2 } ? desktop.Monitors : [],
            AutoReconnect = options is null ? 0 : Reconnections,
            Redirection = Rdp.Redirection.Configure(options),
        };
    }

    /// <summary>The domain of <c>DOMAIN\user</c>, and its user.</summary>
    internal static (string? Domain, string User) SplitUser(string name)
    {
        var separator = name.IndexOf('\\', StringComparison.Ordinal);
        return separator < 0 ? (null, name) : (name[..separator], name[(separator + 1)..]);
    }

    public ClientConfig ToConfig()
    {
        var config = ClientConfig.New();
        try
        {
            config.SetDestination(Host, Port);
            config.SetVmconnect(VmId, Mode);
            config.SetClientName(ClientName);
            config.SetClientBuild(0);
            config.SetClientDir("hvmanager");
            config.SetConnectionTimeoutMs(ConnectionTimeoutMs);
            config.SetRelativeMouseInput(true);
            if (CurrentUser)
            {
                config.SetVmconnectCurrentUser(true);
            }

            if (Username is not null)
            {
                config.SetUsername(Username);
            }

            if (Password is not null)
            {
                config.SetPassword(Password);
            }

            if (Domain is not null)
            {
                config.SetDomain(Domain);
            }

            if (KdcUrl is not null)
            {
                config.SetKdcUrl(KdcUrl);
            }

            if (KeyboardLayout is { } layout)
            {
                config.SetKeyboardLayout(layout);
            }

            if (Window is { } window)
            {
                config.SetWebauthnParentHwnd(window);
            }

            if (DesktopSize is var (width, height))
            {
                config.SetDesktopSize(width, height);
            }

            if (Scale is { } scale)
            {
                config.SetDesktopScaleFactor(scale);
            }

            foreach (var monitor in Monitors)
            {
                config.AddMonitor(monitor.Left, monitor.Top, monitor.Width, monitor.Height, monitor.IsPrimary);
            }

            if (AutoReconnect > 0)
            {
                config.SetAutoReconnect(AutoReconnect);
            }

            Redirection.Apply(config);
            return config;
        }
        catch
        {
            config.Dispose();
            throw;
        }
    }
}

/// <summary>The <c>warn!</c> and <c>debug!</c> of the Rust <c>tracing</c>, through <see cref="Trace"/>.</summary>
internal static class Log
{
    private const string Category = "hvmanager";

    public static void Warn(string message, Exception? error = null) =>
        Trace.TraceWarning(error is null ? $"{Category}: {message}" : $"{Category}: {message}: {error.Message}");

    public static void Debug(string message) => Trace.WriteLine(message, Category);
}
