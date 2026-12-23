using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh;

/// <summary>How the program of a channel ended.</summary>
/// <param name="Status">Its exit status; null when a signal ended it, or when the server did not say.</param>
/// <param name="Signal">The signal that ended it, such as <c>KILL</c>.</param>
/// <param name="CoreDumped">With a signal, whether it left a core dump.</param>
/// <param name="Message">With a signal, the server's explanation.</param>
public sealed record SshExit(uint? Status, string? Signal = null, bool CoreDumped = false, string Message = "");

/// <summary>The terminal of a session.</summary>
/// <param name="Term">The <c>TERM</c> variable.</param>
/// <param name="Columns">The width in characters.</param>
/// <param name="Rows">The height in characters.</param>
public sealed record SshTerminal(string Term = "xterm-256color", uint Columns = 80, uint Rows = 24)
{
    public uint WidthPixels { get; init; }

    public uint HeightPixels { get; init; }

    public TerminalModes Modes { get; init; } = TerminalModes.Empty;
}

/// <summary>
/// A channel of an <see cref="SshClient"/>: a program or a shell, with its three streams, or a forwarded connection.
/// </summary>
/// <remarks>
/// <para>
/// The streams can be used at the same time, from different threads, also with blocking calls. The server may send about 2 MiB
/// that was not read yet. A standard error that no one reads does not stop the standard output for its first 16 MiB.
/// </para>
/// <para>
/// Disposing of the channel closes it, which ends the program on most servers, and fails the calls that wait on it. The
/// channel also ends with its connection: reads then fail, unless the server had sent the end of the stream.
/// </para>
/// </remarks>
[SuppressMessage("Naming", "CA1711", Justification = "SSH calls it a channel.")]
public sealed class SshChannel : IDisposable, IAsyncDisposable
{
    private const int FreeErrorOutput = 16 * 1024 * 1024;

    private readonly Connection _connection;
    private readonly ReceiveBuffer _output;
    private readonly ReceiveBuffer _errorOutput;
    private readonly Queue<TaskCompletionSource<bool>> _requests = [];
    private readonly TaskCompletionSource<SshExit> _exit = Connection.CreateSource<SshExit>();
    private readonly TaskCompletionSource _ended = Connection.CreateSource();
    private TaskCompletionSource? _writable;
    private Func<Exception>? _closed;
    private bool _isInputEnded;

    internal SshChannel(Connection connection, ChannelId id)
    {
        _connection = connection;
        Id = id;
        _output = new ReceiveBuffer(Credit, 0);
        _errorOutput = new ReceiveBuffer(Credit, FreeErrorOutput);
        StandardInput = new ChannelStream(this, null, isWritable: true, EndInput);
        StandardOutput = new ChannelStream(this, _output, isWritable: false, null);
        StandardError = new ChannelStream(this, _errorOutput, isWritable: false, null);
    }

    public ChannelId Id { get; }

    /// <summary>Completes when the channel is closed, by either side, or with the connection.</summary>
    internal Task Closed => _ended.Task;

    /// <summary>
    /// The input of the program. Writes return once the data is queued, and wait while too much is. Disposing of it tells the
    /// program that no more input comes.
    /// </summary>
    public Stream StandardInput { get; }

    /// <summary>The output of the program. Disposing of it does nothing.</summary>
    public Stream StandardOutput { get; }

    /// <summary>The error output of the program, empty with a terminal. Disposing of it does nothing.</summary>
    public Stream StandardError { get; }

    /// <summary>
    /// The input and the output as one stream, for a shell or a forwarded connection. The error output is dropped. Disposing
    /// of the stream closes the channel; <see cref="EndInput"/> ends the input only.
    /// </summary>
    public Stream AsStream()
    {
        lock (_connection.Gate)
        {
            _errorOutput.Discard();
            _connection.AfterChange();
        }

        return new ChannelStream(this, _output, isWritable: true, Dispose);
    }

    // ---- Requests ----

    /// <summary>Sends a request, and returns whether the server did it.</summary>
    public async Task<bool> RequestAsync(ChannelRequestKind request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = Connection.CreateSource<bool>();
        lock (_connection.Gate)
        {
            // Answers come in the order of the requests: one that is given up keeps its place.
            Send(request, true);
            _requests.Enqueue(result);
        }

        return await result.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Starts a program; its streams and <see cref="WaitForExitAsync"/> follow it.</summary>
    /// <exception cref="SshException">The server refused (<see cref="SshError.RequestRefused"/>).</exception>
    public Task ExecuteAsync(string command, CancellationToken cancellationToken = default) =>
        RequireAsync(new ChannelRequestKind.Exec(command), cancellationToken);

    /// <summary>Starts the shell of the user.</summary>
    /// <inheritdoc cref="ExecuteAsync"/>
    public Task StartShellAsync(CancellationToken cancellationToken = default) =>
        RequireAsync(new ChannelRequestKind.Shell(), cancellationToken);

    /// <summary>Starts a subsystem of the server, such as <c>sftp</c>.</summary>
    /// <inheritdoc cref="ExecuteAsync"/>
    public Task StartSubsystemAsync(string name, CancellationToken cancellationToken = default) =>
        RequireAsync(new ChannelRequestKind.Subsystem(name), cancellationToken);

    /// <summary>Asks for a terminal, before the program or the shell starts.</summary>
    /// <inheritdoc cref="ExecuteAsync"/>
    public Task RequestTerminalAsync(SshTerminal terminal, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(terminal);
        return RequireAsync(
            new ChannelRequestKind.Pty(
                terminal.Term, terminal.Columns, terminal.Rows, terminal.WidthPixels, terminal.HeightPixels, terminal.Modes),
            cancellationToken);
    }

    /// <summary>
    /// Sets a variable for the program to come. Servers take only those that their configuration lists, and refuse the others.
    /// </summary>
    public Task<bool> SetEnvironmentAsync(string name, string value, CancellationToken cancellationToken = default) =>
        RequestAsync(new ChannelRequestKind.Env(name, value), cancellationToken);

    /// <summary>
    /// Lets the programs of this session use the agent of <see cref="SshClient.ForwardAgent"/>. Call it before the program or
    /// the shell starts.
    /// </summary>
    /// <inheritdoc cref="ExecuteAsync"/>
    public Task RequestAgentForwardingAsync(CancellationToken cancellationToken = default) =>
        RequireAsync(new ChannelRequestKind.Other(ChannelRequestKind.AuthAgentName, []), cancellationToken);

    /// <summary>
    /// Lets the programs of this session show windows on the display of <see cref="SshClient.ForwardX11"/>. Call it before the
    /// program or the shell starts.
    /// </summary>
    /// <inheritdoc cref="ExecuteAsync"/>
    public Task RequestX11ForwardingAsync(X11Forwarding forwarding, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(forwarding);
        return RequireAsync(
            new ChannelRequestKind.X11(false, forwarding.Cookie.Protocol, forwarding.Cookie.DataText, forwarding.Screen),
            cancellationToken);
    }

    /// <summary>Tells the server the new size of the terminal.</summary>
    public void Resize(uint columns, uint rows, uint widthPixels = 0, uint heightPixels = 0) =>
        Notify(new ChannelRequestKind.WindowChange(columns, rows, widthPixels, heightPixels));

    /// <summary>
    /// Sends a signal, such as <c>INT</c> or <c>TERM</c>, to the program. Many servers ignore it, OpenSSH for Windows among
    /// them.
    /// </summary>
    public void SendSignal(string name) => Notify(new ChannelRequestKind.Signal(name));

    /// <summary>
    /// Sends a break (RFC 4335), which network devices take on their console. Returns whether the server did it.
    /// </summary>
    /// <param name="milliseconds">How long, 0 for the server's default.</param>
    /// <param name="cancellationToken">Gives up waiting for the answer.</param>
    public Task<bool> SendBreakAsync(uint milliseconds = 0, CancellationToken cancellationToken = default)
    {
        var data = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(data, milliseconds);
        return RequestAsync(new ChannelRequestKind.Other("break", data), cancellationToken);
    }

    /// <summary>Tells the server that no more input comes, once what is queued is out. Again, it does nothing.</summary>
    public void EndInput()
    {
        lock (_connection.Gate)
        {
            if (_closed is null && !_isInputEnded)
            {
                _isInputEnded = true;
                _connection.Connector.SendEof(Id);
                _connection.AfterChange();
            }
        }
    }

    /// <summary>
    /// Waits for the end of the program: until the server reports it, or closes the channel. Output may still be waiting to be
    /// read then.
    /// </summary>
    /// <exception cref="SshException">The connection ended before.</exception>
    public Task<SshExit> WaitForExitAsync(CancellationToken cancellationToken = default) =>
        _exit.Task.WaitAsync(cancellationToken);

    /// <summary>Closes the channel. What is queued still goes out, as far as the server takes it.</summary>
    public void Dispose()
    {
        lock (_connection.Gate)
        {
            if (Finish(() => new ObjectDisposedException(nameof(SshChannel)), isEnd: false))
            {
                _connection.Abandon(Id);
            }

            // What was received is not needed any more.
            _output.Discard();
            _errorOutput.Discard();
        }
    }

    /// <inheritdoc cref="Dispose"/>
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    private async Task RequireAsync(ChannelRequestKind request, CancellationToken cancellationToken)
    {
        if (!await RequestAsync(request, cancellationToken).ConfigureAwait(false))
        {
            throw new SshException(SshError.RequestRefused, $"the server refused the request `{request.Name}`");
        }
    }

    private void Notify(ChannelRequestKind request)
    {
        lock (_connection.Gate)
        {
            Send(request, false);
        }
    }

    private void Send(ChannelRequestKind request, bool wantReply)
    {
        ThrowIfClosed();
        _connection.Connector.SendChannelRequest(Id, request, wantReply);
        _connection.AfterChange();
    }

    // ---- For the streams ----

    /// <summary>Reads what is there; otherwise gives what to wait for before trying again.</summary>
    internal bool TryRead(ReceiveBuffer source, Span<byte> destination, out int count, out Task changed)
    {
        lock (_connection.Gate)
        {
            var isDone = source.TryRead(destination, out count, out changed);
            _connection.AfterChange();
            return isDone;
        }
    }

    /// <summary>Queues data, and gives what to wait for before queuing more.</summary>
    internal Task Write(ReadOnlySpan<byte> data)
    {
        lock (_connection.Gate)
        {
            ThrowIfClosed();
            _connection.Connector.SendData(Id, data);
            _connection.AfterChange();
            return IsFull ? (_writable ??= Connection.CreateSource()).Task : Task.CompletedTask;
        }
    }

    // ---- For the connection, under the lock ----

    internal void ReleaseWriters()
    {
        if (_writable is not null && !IsFull)
        {
            _writable.TrySetResult();
            _writable = null;
        }
    }

    internal void OnData(ReadOnlyMemory<byte> data) => _output.Add(data);

    internal void OnExtendedData(uint type, ReadOnlyMemory<byte> data)
    {
        if (type == ChannelExtendedData.Stderr)
        {
            _errorOutput.Add(data);
        }
        else
        {
            Credit(data.Length);
        }
    }

    internal void OnEof()
    {
        _output.End(() => null);
        _errorOutput.End(() => null);
    }

    internal void OnRequestResult(bool success)
    {
        if (_requests.TryDequeue(out var request))
        {
            request.TrySetResult(success);
        }
    }

    internal void OnExit(SshExit exit) => _exit.TrySetResult(exit);

    /// <summary>The server closed the channel: its streams end.</summary>
    internal void OnClosed()
    {
        _exit.TrySetResult(new SshExit(null));
        Finish(() => new SshException(SshError.ChannelClosed, "the server closed the channel"), isEnd: true);
    }

    internal void OnConnectionEnded(SshException error) => Finish(error.Copy, isEnd: false);

    private bool IsFull => _connection.Connector.GetPendingLength(Id) > Connection.WriteHighWater
        || _connection.Connector.OutputLength > Connection.MaxUnwritten;

    /// <summary>Fails what waits, and what comes, except the reads with <paramref name="isEnd"/>: those end.</summary>
    private bool Finish(Func<Exception> error, bool isEnd)
    {
        if (_closed is not null)
        {
            return false;
        }

        _closed = error;
        Func<Exception?> end = error;
        if (isEnd)
        {
            end = () => null;
        }

        _output.End(end);
        _errorOutput.End(end);
        foreach (var request in _requests)
        {
            Fail(request, error());
        }

        _requests.Clear();
        Fail(_exit, error());
        if (_writable is not null)
        {
            _writable.TrySetException(error());
            _ = _writable.Task.Exception;
            _writable = null;
        }

        _ended.TrySetResult();
        return true;
    }

    /// <summary>Fails a task that no one may be waiting for.</summary>
    private static void Fail<T>(TaskCompletionSource<T> source, Exception error)
    {
        source.TrySetException(error);
        _ = source.Task.Exception;
    }

    private void ThrowIfClosed()
    {
        if (_closed is not null)
        {
            throw _closed();
        }
    }

    private void Credit(int count)
    {
        if (_closed is null)
        {
            _connection.Connector.Consume(Id, count);
        }
    }
}
