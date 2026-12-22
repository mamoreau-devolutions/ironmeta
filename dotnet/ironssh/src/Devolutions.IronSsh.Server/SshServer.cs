using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Server;

/// <summary>
/// A server for tests. It runs no program of the system; its commands are:
/// <list type="bullet">
/// <item><c>echo X</c> prints X, <c>cat</c> its input, <c>flood N</c> N bytes;</item>
/// <item><c>exit N</c> exits with N, and an unknown command with 127;</item>
/// <item><c>ssh-add -l</c> lists the keys of the forwarded agent by comment;</item>
/// <item><c>xclient</c> says <c>hello X</c> to the forwarded display, and prints what it answers;</item>
/// <item>
/// the shell has <c>echo</c>, <c>env NAME</c>, <c>pty</c> and <c>exit N</c>, a <c>$ </c> prompt, and ends with 130 on a signal.
/// </item>
/// </list>
/// Connections to the targets of the configuration are answered as by <c>cat</c>, and each remote forwarding gets one connection
/// that says where it went.
/// </summary>
/// <param name="config">Who may log in, and what is allowed. Not <see cref="ServerConfig.Delegate"/>.</param>
/// <param name="subsystems">
/// Serves a subsystem over a stream, in the background; false for one that it does not know. It is also asked for the target of
/// a direct connection, as <c>direct-tcpip HOST:PORT</c>, before the server answers it itself.
/// </param>
public sealed class SshServer(ServerConfig config, Func<string, Stream, bool>? subsystems = null)
{
    /// <summary>
    /// Creates the Kerberos context of a login with <c>gssapi-with-mic</c>, which <see cref="ServerConfig.AcceptGssapi"/>
    /// offers; without it, these logins are refused.
    /// </summary>
    public Func<ISecurityContext>? KerberosAcceptor { get; init; }

    /// <summary>
    /// How long a client may take to log in; <see cref="Timeout.InfiniteTimeSpan"/> for no limit.
    /// </summary>
    public TimeSpan LoginGraceTime { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>
    /// Serves one connection until the client or <paramref name="cancellationToken"/> ends it, and disposes of the stream.
    /// Whatever the client does, it does not fail. As a harsh test for clients, it reads nothing while it writes.
    /// </summary>
    public async Task ServeAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        await using (stream.ConfigureAwait(false))
        {
            try
            {
                using var session = new Session(config, subsystems, KerberosAcceptor, LoginGraceTime);
                await session.RunAsync(stream, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException
                or SshConnectionException or WireFormatException)
            {
            }
        }
    }

    /// <summary>What a session set before its shell, or is typing in it.</summary>
    private sealed class Shell
    {
        public Dictionary<string, string> Environment { get; } = [];

        public (string Term, uint Columns, uint Rows)? Terminal { get; set; }

        public List<byte> Line { get; } = [];

        public bool IsRunning { get; set; }
    }

    /// <param name="Stream">This side of its connection.</param>
    /// <param name="Input">What it is yet to read.</param>
    /// <param name="Writing">Ends once it was given all its input.</param>
    private sealed record Subsystem(DuplexStream Stream, ChannelWriter<ReadOnlyMemory<byte>> Input, Task Writing);

    private sealed class Session(
        ServerConfig config, Func<string, Stream, bool>? subsystems, Func<ISecurityContext>? kerberos, TimeSpan graceTime)
        : IDisposable
    {
        /// <summary>
        /// The output that may wait on a channel for the client's window: above, nothing more is taken of what makes it.
        /// </summary>
        private const int MaxQueued = 1 << 20;

        /// <summary>The longest names and values of the variables of a session, together. Others are ignored.</summary>
        private const int MaxEnvironment = 4096;

        /// <summary>The longest line of a shell: a longer one ends it.</summary>
        private const int MaxLine = 64 * 1024;

        /// <summary>The longest answer of an agent, as in OpenSSH.</summary>
        private const int MaxAgentReply = 256 * 1024;

        private readonly ServerConnector _server = new(config with { AutoWindowAdjust = false });
        private readonly GssapiAcceptor _gssapi = new(kerberos);
        private readonly HashSet<ChannelId> _cats = [];
        private readonly Dictionary<ChannelId, Shell> _shells = [];

        /// <summary>The channels to an agent, with the session to answer and what the agent said so far.</summary>
        private readonly Dictionary<ChannelId, (ChannelId Session, List<byte> Reply)> _agents = [];

        /// <summary>The channels to a display, with their session.</summary>
        private readonly Dictionary<ChannelId, ChannelId> _displays = [];
        private readonly Dictionary<ChannelId, X11Cookie> _cookies = [];
        private readonly Dictionary<ChannelId, Subsystem> _subsystems = [];

        /// <summary>The input whose window is not open again yet, and the channel where its output goes.</summary>
        private readonly Dictionary<ChannelId, (ChannelId Output, int Count)> _owed = [];

        /// <summary>The bytes that the <c>flood</c> commands still have to print.</summary>
        private readonly Dictionary<ChannelId, uint> _floods = [];

        /// <summary>The subsystems that wait until the client takes their output.</summary>
        private readonly Dictionary<ChannelId, TaskCompletionSource> _held = [];

        /// <summary>What to do next, in order: with what was read, or with the output of a subsystem.</summary>
        private readonly Channel<Action> _work = Channel.CreateBounded<Action>(1);
        private CancellationToken _stopping;

        /// <summary>Ends the connection, also when the login takes too long.</summary>
        private CancellationTokenSource? _login;

        public async Task RunAsync(Stream stream, CancellationToken cancellationToken)
        {
            using var stopping = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _stopping = stopping.Token;
            stopping.CancelAfter(graceTime);
            _login = stopping;
            var reading = Task.Run(() => ReadAsync(stream, stopping.Token), CancellationToken.None);
            try
            {
                while (true)
                {
                    while (_server.TryGetEvent(out var received))
                    {
                        await HandleAsync(received, stopping.Token).ConfigureAwait(false);
                    }

                    var hasMore = Continue();
                    if (_server.HasOutput)
                    {
                        await stream.WriteAsync(_server.TakeOutput(), stopping.Token).ConfigureAwait(false);
                        await stream.FlushAsync(stopping.Token).ConfigureAwait(false);
                    }

                    if (!hasMore && !await _work.Reader.WaitToReadAsync(stopping.Token).ConfigureAwait(false))
                    {
                        return;
                    }

                    if (_work.Reader.TryRead(out var work))
                    {
                        work();
                    }
                }
            }
            catch (SshConnectionException)
            {
                if (_server.HasOutput)
                {
                    // The disconnect message that says why.
                    await stream.WriteAsync(_server.TakeOutput(), stopping.Token).ConfigureAwait(false);
                }

                throw;
            }
            finally
            {
                await stopping.CancelAsync().ConfigureAwait(false);
                await stream.DisposeAsync().ConfigureAwait(false);
                await reading.ConfigureAwait(false);
            }
        }

        public void Dispose()
        {
            _server.Dispose();
            _gssapi.Dispose();
            foreach (var subsystem in _subsystems.Values)
            {
                subsystem.Stream.Dispose();
            }
        }

        private async Task ReadAsync(Stream stream, CancellationToken cancellationToken)
        {
            try
            {
                while (true)
                {
                    var buffer = new byte[64 * 1024];
                    var count = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                    if (count == 0)
                    {
                        break;
                    }

                    await _work.Writer.WriteAsync(() => _server.Receive(buffer.AsSpan(0, count)), cancellationToken)
                        .ConfigureAwait(false);
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException)
            {
            }

            _work.Writer.TryComplete();
        }

        private async ValueTask HandleAsync(ServerEvent received, CancellationToken cancellationToken)
        {
            switch (received)
            {
                case ServerEvent.GssapiStep step:
                    GssapiAcceptor.Answer(
                        _server, await _gssapi.StepAsync(step, cancellationToken).ConfigureAwait(false));
                    break;
                case ServerEvent.GssapiMic mic:
                    _gssapi.Verify(_server, mic);
                    break;
                case ServerEvent.Authenticated:
                    // No limit from here on.
                    _login?.CancelAfter(Timeout.InfiniteTimeSpan);
                    break;
                case ServerEvent.ChannelData data when _subsystems.TryGetValue(data.Channel, out var subsystem):
                    subsystem.Input.TryWrite(data.Data);
                    break;
                case ServerEvent.ChannelEof eof when _subsystems.TryGetValue(eof.Channel, out var subsystem):
                    subsystem.Input.TryComplete();
                    break;
                case ServerEvent.ChannelClosed closed when _subsystems.Remove(closed.Channel, out var subsystem):
                    subsystem.Input.TryComplete();
                    _ = subsystem.Writing.ContinueWith(
                        _ => subsystem.Stream.Dispose(),
                        CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                    break;
                default:
                    if (received is ServerEvent.ChannelData { Channel: var channel, Data.Length: var length })
                    {
                        _owed.TryGetValue(channel, out var owed);
                        _owed[channel] = (_displays.GetValueOrDefault(channel, channel), owed.Count + length);
                    }

                    try
                    {
                        Handle(received);
                    }
                    catch (InvalidOperationException)
                    {
                        // About a channel or a forwarding that the client ended right after.
                    }

                    if (received is ServerEvent.ChannelExtendedData extended)
                    {
                        Consume(extended.Channel, extended.Data.Length);
                    }

                    break;
            }
        }

        /// <summary>
        /// Goes on with what waited for the client to take the output so far, and tells whether there is more to do at once.
        /// </summary>
        private bool Continue()
        {
            foreach (var (channel, (output, count)) in _owed.ToArray())
            {
                if (_server.GetPendingLength(output) < MaxQueued)
                {
                    _owed.Remove(channel);
                    Consume(channel, count);
                }
            }

            foreach (var (channel, taken) in _held.ToArray())
            {
                if (_server.GetPendingLength(channel) < MaxQueued)
                {
                    _held.Remove(channel);
                    taken.SetResult();
                }
            }

            var hasMore = false;
            foreach (var (channel, left) in _floods.ToArray())
            {
                if (!_server.IsOpen(channel))
                {
                    _floods.Remove(channel);
                }
                else if (_server.GetPendingLength(channel) < MaxQueued)
                {
                    var flood = new byte[Math.Min(left, MaxQueued)];
                    flood.AsSpan().Fill((byte)'f');
                    _server.SendData(channel, flood);
                    _floods[channel] = left - (uint)flood.Length;
                    hasMore = true;
                    if (left == flood.Length)
                    {
                        _floods.Remove(channel);
                        Exit(channel, 0);
                    }
                }
            }

            return hasMore;
        }

        /// <summary>Lets the client send as much again, unless the configuration leaves that out.</summary>
        private void Consume(ChannelId channel, int count)
        {
            if (config.AutoWindowAdjust)
            {
                _server.Consume(channel, count);
            }
        }

        private void Handle(ServerEvent received)
        {
            switch (received)
            {
                case ServerEvent.ChannelOpened { Type: ChannelType.DirectTcpip target } opened
                    when StartSubsystem(opened.Channel, $"direct-tcpip {target.Host}:{target.Port}"):
                    break;
                case ServerEvent.ChannelOpened { Type: ChannelType.DirectTcpip or ChannelType.DirectStreamlocal } opened:
                    _cats.Add(opened.Channel);
                    break;
                case ServerEvent.ChannelRequest request:
                    HandleRequest(request.Channel, request.Request);
                    break;
                case ServerEvent.GlobalRequest { Request: GlobalRequestKind.TcpipForward forward }:
                    Greet(
                        _server.OpenForwarded(forward.Address, forward.Port, "198.51.100.7", 5555),
                        $"{forward.Address}:{forward.Port}");
                    break;
                case ServerEvent.GlobalRequest { Request: GlobalRequestKind.StreamlocalForward forward }:
                    Greet(_server.OpenForwardedStreamlocal(forward.SocketPath), forward.SocketPath);
                    break;
                case ServerEvent.ChannelData data:
                    HandleData(data.Channel, data.Data);
                    break;
                case ServerEvent.ChannelEof eof when _displays.TryGetValue(eof.Channel, out var session):
                    // The end of the display's connection ends its session.
                    _displays.Remove(eof.Channel);
                    Close(eof.Channel);
                    Exit(session, 0);
                    break;
                case ServerEvent.ChannelEof eof when _cats.Remove(eof.Channel):
                    Exit(eof.Channel, 0);
                    break;
                case ServerEvent.ChannelRefused refused:
                    HandleClosed(refused.Channel);
                    break;
                case ServerEvent.ChannelClosed closed:
                    HandleClosed(closed.Channel);
                    break;
            }
        }

        private void Greet(ChannelId channel, string where)
        {
            Print(channel, $"forwarded to {where}\n");
            Close(channel);
        }

        /// <summary>A channel to an agent or to a display that was refused, or closed before it answered.</summary>
        private void HandleClosed(ChannelId channel)
        {
            _cats.Remove(channel);
            _shells.Remove(channel);
            _cookies.Remove(channel);
            if (_displays.Remove(channel, out var session))
            {
                Print(session, "display unavailable\n");
                Exit(session, 2);
            }
            else if (_agents.Remove(channel, out var agent))
            {
                Print(agent.Session, "agent unavailable\n");
                Exit(agent.Session, 2);
            }
        }

        private Shell GetShell(ChannelId channel)
        {
            if (!_shells.TryGetValue(channel, out var shell))
            {
                _shells.Add(channel, shell = new Shell());
            }

            return shell;
        }

        private void HandleRequest(ChannelId channel, ChannelRequestKind request)
        {
            switch (request)
            {
                case ChannelRequestKind.Exec exec:
                    Execute(channel, exec.Command);
                    break;
                case ChannelRequestKind.Shell:
                    GetShell(channel).IsRunning = true;
                    Print(channel, "$ ");
                    break;
                case ChannelRequestKind.Subsystem subsystem:
                    if (!StartSubsystem(channel, subsystem.SubsystemId))
                    {
                        Exit(channel, 127);
                    }

                    break;
                case ChannelRequestKind.Env env:
                    var variables = GetShell(channel).Environment;
                    if (variables.Sum(pair => pair.Key.Length + pair.Value.Length) + env.Variable.Length + env.Value.Length
                        <= MaxEnvironment)
                    {
                        variables[env.Variable] = env.Value;
                    }

                    break;
                case ChannelRequestKind.Pty pty:
                    GetShell(channel).Terminal = (pty.Term, pty.WidthChars, pty.HeightRows);
                    break;
                case ChannelRequestKind.WindowChange change when GetShell(channel).Terminal is var (term, _, _):
                    GetShell(channel).Terminal = (term, change.WidthChars, change.HeightRows);
                    break;
                case ChannelRequestKind.Signal signal when GetShell(channel).IsRunning:
                    _shells.Remove(channel);
                    Print(channel, $"signal {signal.SignalId}\n");
                    Exit(channel, 130);
                    break;
                case ChannelRequestKind.X11 x11:
                    try
                    {
                        _cookies[channel] = new X11Cookie(x11.AuthProtocol, Convert.FromHexString(x11.AuthCookie));
                    }
                    catch (FormatException)
                    {
                    }

                    break;
            }
        }

        private void Execute(ChannelId channel, string command)
        {
            var (name, argument) = Split(command);
            switch (name)
            {
                case "echo":
                    Print(channel, argument + "\n");
                    Exit(channel, 0);
                    break;
                case "flood":
                    _floods.Add(channel, ParseNumber(argument, 0));
                    break;
                case "cat":
                    _cats.Add(channel);
                    break;
                case "ssh-add":
                    ListAgentKeys(channel);
                    break;
                case "xclient":
                    ShowOnDisplay(channel);
                    break;
                case "exit":
                    Exit(channel, ParseNumber(argument, 1));
                    break;
                default:
                    Exit(channel, 127);
                    break;
            }
        }

        private void ListAgentKeys(ChannelId channel)
        {
            ChannelId agent;
            try
            {
                agent = _server.OpenAgent(channel);
            }
            catch (InvalidOperationException)
            {
                Print(channel, "no agent\n");
                Exit(channel, 2);
                return;
            }

            // SSH_AGENTC_REQUEST_IDENTITIES.
            _server.SendData(agent, [0, 0, 0, 1, 11]);
            _agents.Add(agent, (channel, []));
        }

        private void ShowOnDisplay(ChannelId channel)
        {
            if (!_cookies.TryGetValue(channel, out var cookie))
            {
                Print(channel, "no display\n");
                Exit(channel, 2);
                return;
            }

            var display = _server.OpenX11(channel, "127.0.0.1", 6100);
            _server.SendData(display, cookie.CreateSetup());
            Print(display, "hello X");
            _server.SendEof(display);
            _displays.Add(display, channel);
        }

        private bool StartSubsystem(ChannelId channel, string name)
        {
            var (ours, theirs) = DuplexStream.Create();
            if (subsystems is null || !subsystems(name, theirs))
            {
                ours.Dispose();
                return false;
            }

            // No longer than the window of the channel, which opens again only once the subsystem took the data.
            var input = Channel.CreateUnbounded<ReadOnlyMemory<byte>>();
            _subsystems.Add(channel, new Subsystem(
                ours, input.Writer, Task.Run(() => WriteInputAsync(channel, ours, input.Reader))));
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        // Of this turn of the loop: the work runs later.
                        var buffer = new byte[64 * 1024];
                        var count = await ours.ReadAsync(buffer, _stopping).ConfigureAwait(false);
                        var taken = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        await _work.Writer.WriteAsync(
                            () =>
                            {
                                HandleOutput(channel, buffer.AsSpan(0, count));
                                _held.Add(channel, taken);
                            },
                            _stopping).ConfigureAwait(false);
                        if (count == 0)
                        {
                            break;
                        }

                        await taken.Task.WaitAsync(_stopping).ConfigureAwait(false);
                    }
                }
                catch (Exception e) when (e is ObjectDisposedException or OperationCanceledException or ChannelClosedException)
                {
                }
            });
            return true;
        }

        /// <summary>
        /// Gives a subsystem its input, apart from the session: that one must go on taking the output, for which the subsystem
        /// may wait before it reads.
        /// </summary>
        private async Task WriteInputAsync(ChannelId channel, DuplexStream stream, ChannelReader<ReadOnlyMemory<byte>> input)
        {
            var isOpen = true;
            try
            {
                await foreach (var data in input.ReadAllAsync(_stopping).ConfigureAwait(false))
                {
                    try
                    {
                        if (isOpen)
                        {
                            await stream.WriteAsync(data, _stopping).ConfigureAwait(false);
                        }
                    }
                    catch (Exception e) when (e is IOException or ObjectDisposedException)
                    {
                        // A subsystem that ended loses the data, as a dead process would.
                        isOpen = false;
                    }

                    await _work.Writer.WriteAsync(() => Consume(channel, data.Length), _stopping).ConfigureAwait(false);
                }

                stream.EndWriting();
            }
            catch (Exception e) when (e is OperationCanceledException or ChannelClosedException)
            {
            }
        }

        private void HandleOutput(ChannelId channel, ReadOnlySpan<byte> data)
        {
            // The client may have closed the channel first.
            if (_subsystems.ContainsKey(channel) && _server.IsOpen(channel))
            {
                if (data.IsEmpty)
                {
                    Exit(channel, 0);
                }
                else
                {
                    _server.SendData(channel, data);
                }
            }
        }

        private void HandleData(ChannelId channel, ReadOnlyMemory<byte> data)
        {
            if (_cats.Contains(channel))
            {
                _server.SendData(channel, data.Span);
            }
            else if (_displays.TryGetValue(channel, out var session))
            {
                _server.SendData(session, data.Span);
            }
            else if (_agents.TryGetValue(channel, out var agent))
            {
                agent.Reply.AddRange(data.Span);
                if (agent.Reply.Count > MaxAgentReply)
                {
                    Close(channel);
                    HandleClosed(channel);
                    return;
                }

                if (ReadComments(agent.Reply.ToArray()) is { } comments)
                {
                    _agents.Remove(channel);
                    Close(channel);
                    Print(agent.Session, string.Concat(comments.Select(comment => comment + "\n")));
                    Exit(agent.Session, 0);
                }
            }
            else if (_shells.TryGetValue(channel, out var shell) && shell.IsRunning)
            {
                shell.Line.AddRange(data.Span);
                int end;
                while (shell.IsRunning && (end = shell.Line.IndexOf((byte)'\n')) >= 0)
                {
                    var line = Encoding.UTF8.GetString(shell.Line.Take(end).ToArray()).TrimEnd();
                    shell.Line.RemoveRange(0, end + 1);
                    RunLine(channel, shell, line);
                }

                if (shell.IsRunning && shell.Line.Count > MaxLine)
                {
                    _shells.Remove(channel);
                    Print(channel, "line too long\n");
                    Exit(channel, 1);
                }
            }
        }

        private void RunLine(ChannelId channel, Shell shell, string line)
        {
            var (name, argument) = Split(line);
            string output;
            switch (name)
            {
                case "exit":
                    shell.IsRunning = false;
                    _shells.Remove(channel);
                    Exit(channel, ParseNumber(argument, 0));
                    return;
                case "":
                    output = "";
                    break;
                case "echo":
                    output = argument + "\n";
                    break;
                case "env":
                    output = shell.Environment.GetValueOrDefault(argument, "") + "\n";
                    break;
                case "pty":
                    output = shell.Terminal is var (term, columns, rows) ? $"{term} {columns}x{rows}\n" : "no pty\n";
                    break;
                default:
                    output = $"{name}: not found\n";
                    break;
            }

            Print(channel, output + "$ ");
        }

        /// <summary>The comments of the keys in an agent's answer; null while it is not whole.</summary>
        private static List<string>? ReadComments(byte[] reply)
        {
            if (reply.Length < sizeof(uint) || reply.Length - sizeof(uint) < BinaryPrimitives.ReadUInt32BigEndian(reply))
            {
                return null;
            }

            var comments = new List<string>();
            try
            {
                var reader = new WireReader(reply.AsSpan(sizeof(uint)));
                if (reader.ReadByte() != 12)
                {
                    return ["unexpected agent reply"];
                }

                for (var left = reader.ReadUInt32BigEndian(); left != 0; left--)
                {
                    reader.ReadSshBytes();
                    comments.Add(Encoding.UTF8.GetString(reader.ReadSshBytes()));
                }
            }
            catch (WireFormatException)
            {
                comments.Add("malformed agent reply");
            }

            return comments;
        }

        private static (string Name, string Argument) Split(string line) =>
            line.IndexOf(' ', StringComparison.Ordinal) is >= 0 and var space ? (line[..space], line[(space + 1)..]) : (line, "");

        private static uint ParseNumber(string text, uint fallback) =>
            uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : fallback;

        private void Print(ChannelId channel, string text)
        {
            if (_server.IsOpen(channel))
            {
                _server.SendData(channel, Encoding.UTF8.GetBytes(text));
            }
        }

        private void Exit(ChannelId channel, uint status)
        {
            if (_server.IsOpen(channel))
            {
                _server.SendChannelRequest(channel, new ChannelRequestKind.ExitStatus(status));
                _server.CloseChannel(channel);
            }
        }

        private void Close(ChannelId channel)
        {
            if (_server.IsOpen(channel))
            {
                _server.CloseChannel(channel);
            }
        }
    }
}
