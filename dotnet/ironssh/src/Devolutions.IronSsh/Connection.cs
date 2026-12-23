using System.Diagnostics.CodeAnalysis;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh;

/// <summary>
/// Drives a <see cref="ClientConnector"/> over a stream: logs in, then reads and writes at the same time until the connection
/// ends. A server that writes before it reads again, and so waits to be read, cannot block it.
/// </summary>
/// <remarks>
/// One lock, <see cref="Gate"/>, guards the connector and everything that hangs from it, the buffers of the channels
/// included. Nothing waits, calls the application or does I/O while holding it, and the tasks it completes run their
/// continuations elsewhere.
/// </remarks>
internal sealed class Connection
{
    /// <summary>The bytes queued on a channel, for lack of window, above which writers wait.</summary>
    internal const int WriteHighWater = 256 * 1024;

    /// <summary>
    /// The output that waits for the write under way above which writers wait: the server may open a window as far as it likes.
    /// </summary>
    internal const int MaxUnwritten = 1 << 20;

    /// <summary>
    /// The answers and the like that may wait for the server to read them before nothing more is read from it: it asks without
    /// reading. Channel data does not count, as a server may write before it reads what it opened its windows for.
    /// </summary>
    private const int MaxUnreadAnswers = 4 << 20;

    /// <summary>How much goes out in one write: its end shows that the server is still there.</summary>
    private const int MaxWrite = 32 * 1024;

    private readonly SshClientOptions _options;
    private readonly Stream _stream;
    private readonly ClientConnector _connector;
    private readonly List<string> _banners = [];
    private readonly Queue<ClientEvent> _questions = [];
    private readonly Dictionary<ChannelId, PendingChannel> _opening = [];
    private readonly Dictionary<ChannelId, SshChannel> _channels = [];
    private readonly Queue<PendingRequest> _globalRequests = [];
    private readonly RemoteForwards<RemoteListener> _portForwards = new();
    private readonly Dictionary<string, RemoteListener> _socketForwards = [];
    private readonly TaskCompletionSource<SshException?> _ended = CreateSource<SshException?>();
    private readonly TaskCompletionSource<IReadOnlyList<byte[]>?> _hostKeys = CreateSource<IReadOnlyList<byte[]>?>();
    private readonly CancellationTokenSource _stopping = new();

    /// <summary>Cancelled when a caller gives up the last writes.</summary>
    private readonly CancellationTokenSource _givingUp = new();
    private TaskCompletionSource _outputReady = CreateSource();

    /// <summary>Completes when what is being written is, or nothing is any more.</summary>
    private TaskCompletionSource _written = CreateSource();

    /// <summary>The part of what is being written that is no channel data.</summary>
    private int _answersInFlight;
    private Task _finished = Task.CompletedTask;
    private Task _closing = Task.CompletedTask;
    private readonly TaskCompletionSource _readingEnded = CreateSource();

    /// <summary>Not null once the connection ended.</summary>
    private LastWrites? _lastWrites;

    /// <summary>
    /// This side ended the connection, and the goodbye waits: the server has to end a key exchange, or to open a window, before
    /// all that is queued can go out. The connector still runs, and its output goes to <see cref="_lastOutput"/>.
    /// </summary>
    private bool _isDraining;

    /// <summary>After the goodbye; what the server sends then does not hold the connection open.</summary>
    private bool _isAllWritten;
    private bool _isRunning;
    private bool _isWritingBroken;
    private bool _answered;
    private SshException? _error;
    private byte[]? _lastOutput;
    private long _lastActivity;
    private uint _unansweredKeepalives;

    /// <summary>Output is on its way out.</summary>
    private bool _isWriting;

    /// <summary>Some of it went out since the keepalive timer last looked.</summary>
    private bool _hasWritten;

    private Connection(Stream stream, SshClientOptions options)
    {
        _options = options;
        _stream = stream;

        // The window follows what the application reads.
        _connector = new ClientConnector(options.Config with
        {
            AutoWindowAdjust = false,
            AskUser = options.Config.AskUser || options.PasswordCallback is not null || options.PromptCallback is not null,
        });
    }

    public object Gate { get; } = new();

    public ClientConnector Connector => _connector;

    public IReadOnlyList<string> Banners => _banners;

    /// <summary>Completes when the connection ends, with the error that ended it, or null when this side did.</summary>
    public Task<SshException?> Ended => _ended.Task;

    /// <summary>The host keys that the server proved to hold; null when the connection ends first.</summary>
    public Task<IReadOnlyList<byte[]>?> HostKeys => _hostKeys.Task;

    /// <summary>Takes the channels that the server opens to the forwarded agent.</summary>
    public Action<SshChannel>? AgentHandler { get; set; }

    /// <summary>Takes the channels that the server opens to the forwarded X display.</summary>
    public Action<SshChannel>? X11Handler { get; set; }

    /// <summary>A task to complete under the lock: its continuations run elsewhere.</summary>
    public static TaskCompletionSource<T> CreateSource<T>() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    public static TaskCompletionSource CreateSource() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Logs in over a stream, which it owns from then on.</summary>
    public static async Task<Connection> OpenAsync(Stream stream, SshClientOptions options, LoginTimer timer)
    {
        Connection? connection = null;
        try
        {
            connection = new Connection(stream, options);
            await connection.LogInAsync(timer).ConfigureAwait(false);
        }
        catch
        {
            connection?._connector.Dispose();
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        connection.Start();
        return connection;
    }

    // ---- Login ----

    private async Task LogInAsync(LoginTimer timer)
    {
        using var kerberos = new GssapiInitiator(_options.Kerberos is { } account ? account.CreateContext : null);
        var buffer = new byte[32 * 1024];
        try
        {
            while (true)
            {
                Dispatch();
                await FlushLoginAsync(timer).ConfigureAwait(false);
                if (!_isWritingBroken && _questions.TryDequeue(out var question))
                {
                    await AnswerAsync(question, kerberos, timer).ConfigureAwait(false);
                    continue;
                }

                if (_connector.IsAuthenticated)
                {
                    return;
                }

                var count = await timer.RunAsync(token => _stream.ReadAsync(buffer, token)).ConfigureAwait(false);
                if (count == 0)
                {
                    throw new SshException(SshError.Disconnected, "the server closed the connection before the login");
                }

                try
                {
                    _connector.Receive(buffer.AsSpan(0, count));
                }
                finally
                {
                    // Also the banner that says why the server disconnects.
                    Dispatch();
                }
            }
        }
        catch (SshConnectionException e) when (e.Error == SshConnectionError.AuthenticationFailed && kerberos.Error is not null)
        {
            // The error of the Kerberos context says more.
            throw new SshException(SshError.AuthenticationFailed, $"Kerberos: {kerberos.Error} ({e.Message})", e);
        }
        catch (WireFormatException e)
        {
            throw SshException.From(e);
        }
    }

    private async ValueTask FlushLoginAsync(LoginTimer timer)
    {
        if (_connector.HasOutput && !_isWritingBroken)
        {
            var output = _connector.TakeOutput();
            try
            {
                await timer.RunAsync(async token =>
                {
                    await _stream.WriteAsync(output, token).ConfigureAwait(false);
                    await _stream.FlushAsync(token).ConfigureAwait(false);
                    return 0;
                }).ConfigureAwait(false);
            }
            catch (IOException)
            {
                // What the server sent before it left says more: the reading ends with it, or fails too.
                _isWritingBroken = true;
            }
        }
    }

    private async ValueTask AnswerAsync(ClientEvent question, GssapiInitiator kerberos, LoginTimer timer)
    {
        switch (question)
        {
            case ClientEvent.HostKeyReceived received:
                var policy = (HostKeyPolicy.Ask)_options.Config.HostKeyPolicy;
                var accepted = await timer.AskAsync(token => _options.HostKeyCallback!(
                    new HostKeyQuestion(policy.Host, policy.Port, received.Key, received.Status), token)).ConfigureAwait(false);
                if (accepted)
                {
                    _connector.AcceptHostKey();
                    break;
                }

                var refused = _connector.RejectHostKey();
                await FlushLoginAsync(timer).ConfigureAwait(false);
                throw refused;
            case ClientEvent.PasswordRequest request:
                _connector.ProvidePassword(_options.PasswordCallback is { } askPassword
                    ? await timer.AskAsync(token => askPassword(request.Attempt, token)).ConfigureAwait(false)
                    : null);
                break;
            case ClientEvent.PromptRequest request:
                _connector.AnswerPrompts(_options.PromptCallback is { } ask
                    ? await timer.AskAsync(token => ask(
                        new PromptQuestion(request.Name, request.Instruction, request.Prompts), token)).ConfigureAwait(false)
                    : AnswerAutomatically(request.Prompts));
                break;
            case ClientEvent.GssapiStep step:
                if (await timer.RunAsync(token => kerberos.StepAsync(step.ServerToken, _connector.GetGssapiMicData(), token))
                        .ConfigureAwait(false) is { } output)
                {
                    _connector.GssapiStep(output.Token, output.Mic);
                }
                else
                {
                    _connector.GssapiFailed();
                }

                break;
            case ClientEvent.SignRequest request:
                // An agent may ask the user to confirm. One that refuses leaves the other keys to try.
                if (await timer.AskAsync(token => SignAsync(request, token)).ConfigureAwait(false) is { } signature)
                {
                    _connector.ProvideSignature(signature);
                }
                else
                {
                    _connector.SignatureFailed();
                }

                break;
        }
    }

    /// <summary>
    /// The hidden prompts get the password, and the others the user name. Asked again, the server refused them.
    /// </summary>
    private string[]? AnswerAutomatically(IReadOnlyList<Prompt> prompts)
    {
        var credentials = _options.Config.Credentials;
        if (prompts.Count != 0 && (credentials.Password is null || _answered))
        {
            return null;
        }

        _answered = prompts.Count != 0;
        return [.. prompts.Select(prompt => prompt.Echo ? credentials.UserName : credentials.Password!)];
    }

    private async ValueTask<byte[]?> SignAsync(ClientEvent.SignRequest request, CancellationToken cancellationToken)
    {
        if (_options.Agent is null)
        {
            return null;
        }

        try
        {
            return await _options.Agent.SignAsync(request.PublicKey, request.Data, request.Algorithm, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (SshException)
        {
            return null;
        }
    }

    // ---- Session ----

    private void Start()
    {
        // What followed the login in the same packets, and has no one waiting for it yet.
        lock (Gate)
        {
            _isRunning = true;
            _lastActivity = _options.Clock.GetTimestamp();
            AfterChange();
        }

        _finished = Task.WhenAll(
            Task.Run(ReadAsync),
            Task.Run(WriteAsync),
            Task.Run(WatchAsync));
    }

    private async Task ReadAsync()
    {
        var buffer = new byte[64 * 1024];
        try
        {
            while (true)
            {
                if (WaitForAnswersToGoOut() is { } written)
                {
                    await written.ConfigureAwait(false);
                    continue;
                }

                var count = await _stream.ReadAsync(buffer).ConfigureAwait(false);
                if (count == 0)
                {
                    throw new SshException(SshError.Disconnected, "the server closed the connection");
                }

                lock (Gate)
                {
                    if (_error is not null)
                    {
                        // The end: what still arrives is dropped, as the server may write before it reads again.
                        if (!_isAllWritten)
                        {
                            _lastWrites?.OnMoved();
                        }

                        if (_isDraining)
                        {
                            Drain(buffer.AsSpan(0, count));
                        }

                        continue;
                    }

                    _lastActivity = _options.Clock.GetTimestamp();
                    _unansweredKeepalives = 0;
                    try
                    {
                        _connector.Receive(buffer.AsSpan(0, count));
                    }
                    finally
                    {
                        // Also what arrived right before a disconnect.
                        Dispatch();
                    }

                    ReleaseWriters();
                    AfterChange();
                }
            }
        }
        catch (Exception e)
        {
            End(e);
            bool isAllWritten;
            lock (Gate)
            {
                isAllWritten = _isAllWritten;
                if (_isDraining)
                {
                    SayGoodbye();
                }
            }

            if (isAllWritten && _stream is TlsStream && e is not SshException)
            {
                // TLS that ended its writing may read no more, and the server is not done yet.
                await IronMeta.Core.LastWrites.DropRawAsync(_stream, static () => { }, _givingUp.Token).ConfigureAwait(false);
            }
        }

        _readingEnded.TrySetResult();
    }

    /// <summary>What to wait for before the server is read again, if it is far behind with the answers it asked for.</summary>
    private Task? WaitForAnswersToGoOut()
    {
        lock (Gate)
        {
            if (_error is not null)
            {
                return null;
            }

            if (_isWritingBroken)
            {
                // Nothing goes there any more.
                _connector.TakeOutput();
                return null;
            }

            if (_answersInFlight + _connector.ControlOutputLength < MaxUnreadAnswers)
            {
                return null;
            }

            if (_written.Task.IsCompleted)
            {
                _written = CreateSource();
            }

            return _written.Task;
        }
    }

    private async Task WriteAsync()
    {
        try
        {
            while (true)
            {
                byte[] output;
                Task ready;
                bool isLast;
                lock (Gate)
                {
                    var isEnded = _error is not null;
                    isLast = isEnded && !_isDraining;
                    _answersInFlight = isEnded ? 0 : _connector.ControlOutputLength;
                    _written.TrySetResult();
                    output = isEnded ? Interlocked.Exchange(ref _lastOutput, null) ?? [] : _connector.TakeOutput();
                    if (_outputReady.Task.IsCompleted)
                    {
                        _outputReady = CreateSource();
                    }

                    ready = _outputReady.Task;
                    _isWriting = output.Length != 0;
                    ReleaseWriters();
                }

                if (output.Length != 0)
                {
                    for (var written = 0; written < output.Length; written += MaxWrite)
                    {
                        await _stream.WriteAsync(output.AsMemory(written, Math.Min(MaxWrite, output.Length - written)))
                            .ConfigureAwait(false);
                        lock (Gate)
                        {
                            _hasWritten = true;
                            _lastWrites?.OnMoved();
                        }
                    }

                    await _stream.FlushAsync().ConfigureAwait(false);
                }
                else if (isLast)
                {
                    await WaitForTheServerToCloseAsync().ConfigureAwait(false);
                    break;
                }
                else
                {
                    await ready.ConfigureAwait(false);
                }
            }
        }
        catch (Exception e)
        {
            lock (Gate)
            {
                _isWritingBroken = true;
                _written.TrySetResult();
            }

            // What the server sent before it left can still be read, and may say why.
            await Task.WhenAny(_ended.Task, Task.Delay(LastWrites.Patience, _options.Clock)).ConfigureAwait(false);
            End(e);
        }

        // Ends the reading too.
        await DisposeStreamAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// After the goodbye. The server closes the connection then; until it does, or for the time that a server which takes nothing
    /// gets, what it sends is read: a socket that is closed before all of it was read resets the connection, and what was just
    /// written may not get there.
    /// </summary>
    private async Task WaitForTheServerToCloseAsync()
    {
        LastWrites? lastWrites;
        lock (Gate)
        {
            _isAllWritten = true;
            lastWrites = _error is { Error: SshError.Closed } ? _lastWrites : null;
        }

        if (lastWrites is not null)
        {
            await IronMeta.Core.LastWrites.EndWritingAsync(_stream, _givingUp.Token).ConfigureAwait(false);
            await lastWrites.WaitAsync(_readingEnded.Task, _givingUp.Token).ConfigureAwait(false);
        }
    }

    private async Task DisposeStreamAsync()
    {
        try
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException)
        {
            // The connection is over all the same.
        }
    }

    /// <summary>Asks the server for a sign of life whenever it is silent for the interval.</summary>
    private async Task WatchAsync()
    {
        if (_options.Config.KeepaliveInterval is not { } interval)
        {
            return;
        }

        try
        {
            while (true)
            {
                TimeSpan wait;
                lock (Gate)
                {
                    if (_error is not null)
                    {
                        return;
                    }

                    wait = interval - _options.Clock.GetElapsedTime(_lastActivity);
                    if (wait <= TimeSpan.Zero && _isWriting && _hasWritten)
                    {
                        // The keepalives wait behind what still goes out, which shows as well that the server is there.
                        _hasWritten = false;
                        _lastActivity = _options.Clock.GetTimestamp();
                        wait = interval;
                    }
                    else if (wait <= TimeSpan.Zero)
                    {
                        _hasWritten = false;
                        if (_unansweredKeepalives >= _options.Config.KeepaliveCountMax)
                        {
                            throw new SshException(
                                SshError.Timeout, $"no answer from the server to {_unansweredKeepalives} keepalives");
                        }

                        _unansweredKeepalives++;
                        _lastActivity = _options.Clock.GetTimestamp();
                        wait = interval;
                        SendKeepalive(CreateSource<bool>());
                    }
                }

                // Rounded up, as the delay itself is not: a wait of less than a millisecond would spin.
                // In steps, as it takes no more than some weeks.
                wait = wait < TimeSpan.FromDays(1) ? wait + TimeSpan.FromMilliseconds(1) : TimeSpan.FromDays(1);
                await Task.Delay(wait, _options.Clock, _stopping.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception e)
        {
            End(e);
        }
    }

    /// <summary>
    /// Ends the connection for this side: everything that waits on it fails now, and what is queued still goes out for as long as
    /// it goes on, up to a limit, or until the caller cancels.
    /// </summary>
    public async Task CloseAsync(CancellationToken cancellationToken = default)
    {
        End(new SshException(SshError.Closed, "the connection was closed by this side"));
        using (cancellationToken.UnsafeRegister(static state => ((CancellationTokenSource)state!).Cancel(), _givingUp))
        {
            await _closing.ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
    }

    /// <summary>Fails everything that waits, once, and lets the stream close.</summary>
    private void End(Exception exception)
    {
        lock (Gate)
        {
            if (_error is not null)
            {
                return;
            }

            _error = SshException.From(exception);
            var isOurs = _error.Error == SshError.Closed;
            if (isOurs)
            {
                _lastOutput = _connector.TakeOutput();
                _isDraining = _connector.AwaitsServer;
            }

            foreach (var pending in _opening.Values)
            {
                pending.Result.TrySetException(_error.Copy());
            }

            foreach (var channel in _channels.Values)
            {
                channel.OnConnectionEnded(_error);
            }

            foreach (var request in _globalRequests)
            {
                request.Fail(_error.Copy());
            }

            foreach (var listener in _portForwards.Targets.Concat(_socketForwards.Values))
            {
                listener.OnEnded();
            }

            _opening.Clear();
            _channels.Clear();
            _globalRequests.Clear();
            if (isOurs && !_isDraining)
            {
                SayGoodbye();
            }
            else if (!isOurs)
            {
                _connector.Dispose();
            }

            _hostKeys.TrySetResult(null);
            _outputReady.TrySetResult();
            _written.TrySetResult();
            _ended.TrySetResult(isOurs ? null : _error);
            var lastWrites = _lastWrites = new LastWrites(_options.Clock, LastWrites.Longest);
            _closing = Task.Run(() => CloseStreamAsync(isOurs ? lastWrites : null));
        }

        _stopping.Cancel();
    }

    /// <summary>
    /// Takes what the server sends while the goodbye waits. Its data goes nowhere, but opens its window again: one that waits to
    /// write may not read.
    /// </summary>
    private void Drain(ReadOnlySpan<byte> received)
    {
        try
        {
            _connector.Receive(received);
            while (_connector.TryGetEvent(out var happened))
            {
                switch (happened)
                {
                    case ClientEvent.ChannelData data:
                        _connector.Consume(data.Channel, data.Data.Length);
                        break;
                    case ClientEvent.ChannelExtendedData data:
                        _connector.Consume(data.Channel, data.Data.Length);
                        break;
                }
            }
        }
        catch (WireFormatException)
        {
            SayGoodbye();
            return;
        }

        _answersInFlight += _connector.ControlOutputLength;
        _lastOutput = [.. _lastOutput ?? [], .. _connector.TakeOutput()];

        // One that asks without reading the answers is not heard any more.
        if (!_connector.AwaitsServer || _answersInFlight >= MaxUnreadAnswers)
        {
            SayGoodbye();
        }
        else if (_lastOutput.Length != 0)
        {
            _outputReady.TrySetResult();
        }
    }

    /// <summary>Adds the goodbye to the last output: nothing goes out after it.</summary>
    private void SayGoodbye()
    {
        _isDraining = false;
        _connector.Disconnect("disconnected by the client");
        _lastOutput = [.. _lastOutput ?? [], .. _connector.TakeOutput()];
        _connector.Dispose();
        _outputReady.TrySetResult();
    }

    /// <summary>A server that takes nothing any more does not hold the stream open.</summary>
    private async Task CloseStreamAsync(LastWrites? lastWrites)
    {
        if (lastWrites is not null)
        {
            await lastWrites.WaitAsync(_finished, _givingUp.Token).ConfigureAwait(false);
        }

        await DisposeStreamAsync().ConfigureAwait(false);
    }

    // ---- What channels and clients call, under the lock ----

    /// <summary>The error that ended the connection, for this caller, if it ended.</summary>
    public void ThrowIfEnded()
    {
        if (_error is not null)
        {
            throw _error.Copy();
        }
    }

    /// <summary>Wakes the writer up when there is something to send. To call after each use of the connector.</summary>
    public void AfterChange()
    {
        if (_error is null && _connector.HasOutput)
        {
            _outputReady.TrySetResult();
        }
    }

    public async Task<SshChannel> OpenChannelAsync(ChannelType type, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = CreateSource<SshChannel>();
        lock (Gate)
        {
            ThrowIfEnded();
            _opening.Add(_connector.OpenChannel(type), new PendingChannel(result));
            AfterChange();
        }

        return await WaitAsync(result, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Waits for a result that needs cleaning up. The cancellation competes for the same task, so either the caller gets the
    /// result, or the one who sets it learns that no one takes it.
    /// </summary>
    private static async Task<T> WaitAsync<T>(TaskCompletionSource<T> result, CancellationToken cancellationToken)
    {
        using var registration = cancellationToken.UnsafeRegister(
            (state, token) => ((TaskCompletionSource<T>)state!).TrySetCanceled(token), result);
        return await result.Task.ConfigureAwait(false);
    }

    /// <summary>Asks for a remote forwarding. The listener is told of its port.</summary>
    public async Task ForwardAsync(RemoteListener listener, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = CreateSource<bool>();
        lock (Gate)
        {
            ThrowIfEnded();
            _connector.SendGlobalRequest(
                listener.SocketPath is null
                    ? new GlobalRequestKind.TcpipForward(listener.Address, listener.Port)
                    : new GlobalRequestKind.StreamlocalForward(listener.SocketPath),
                true);
            _globalRequests.Enqueue(new PendingRequest(result, listener));
            AfterChange();
        }

        if (!await WaitAsync(result, cancellationToken).ConfigureAwait(false))
        {
            throw new SshException(SshError.RequestRefused, "the server refused the forwarding");
        }
    }

    public void CancelForward(RemoteListener listener)
    {
        lock (Gate)
        {
            if (_error is not null)
            {
                return;
            }

            if (listener.SocketPath is { } path)
            {
                _socketForwards.Remove(path);
                _connector.SendGlobalRequest(new GlobalRequestKind.CancelStreamlocalForward(path), false);
            }
            else
            {
                _portForwards.Remove(listener.Address, listener.Port);
                _connector.SendGlobalRequest(
                    new GlobalRequestKind.CancelTcpipForward(listener.Address, listener.Port), false);
            }

            AfterChange();
        }
    }

    public async Task CheckAliveAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = CreateSource<bool>();
        lock (Gate)
        {
            ThrowIfEnded();
            SendKeepalive(result);
        }

        await result.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private void SendKeepalive(TaskCompletionSource<bool> result)
    {
        _connector.SendKeepalive();
        _globalRequests.Enqueue(new PendingRequest(result, null));
        AfterChange();
    }

    /// <summary>Forgets a channel, and closes it if the server has not.</summary>
    public void Abandon(ChannelId id)
    {
        _channels.Remove(id);
        if (_error is null && _connector.IsOpen(id))
        {
            _connector.CloseChannel(id);
            AfterChange();
        }
    }

    // ---- Events ----

    /// <summary>Lets the writers of the channels that sent enough go on.</summary>
    private void ReleaseWriters()
    {
        foreach (var channel in _channels.Values)
        {
            channel.ReleaseWriters();
        }
    }

    /// <summary>Hands the events of the connector out.</summary>
    private void Dispatch()
    {
        while (_connector.TryGetEvent(out var received))
        {
            switch (received)
            {
                case ClientEvent.HostKeyReceived or ClientEvent.PasswordRequest or ClientEvent.PromptRequest
                    or ClientEvent.GssapiStep or ClientEvent.SignRequest:
                    _questions.Enqueue(received);
                    break;
                case ClientEvent.Banner banner when !_isRunning:
                    _banners.Add(banner.Text);
                    _options.BannerCallback?.Invoke(banner.Text);
                    break;
                case ClientEvent.HostKeys keys:
                    _hostKeys.TrySetResult(keys.Keys);
                    break;
                case ClientEvent.ChannelOpened opened when _opening.Remove(opened.Channel, out var pending):
                    var channel = AddChannel(opened.Channel);
                    if (!pending.Result.TrySetResult(channel))
                    {
                        // The caller gave up.
                        Abandon(opened.Channel);
                    }

                    break;
                case ClientEvent.ChannelOpenFailed failed when _opening.Remove(failed.Channel, out var pending):
                    pending.Result.TrySetException(new SshException(
                        SshError.ChannelRefused,
                        $"the server refused the channel ({failed.Reason}): {failed.Description}")
                    {
                        ChannelOpenFailureReason = failed.Reason,
                    });
                    break;
                case ClientEvent.ServerChannelOpened opened:
                    HandleServerChannel(opened);
                    break;
                case ClientEvent.GlobalRequestResult result when _globalRequests.TryDequeue(out var request):
                    HandleGlobalResult(request, result);
                    break;
                case ClientEvent.ChannelData data when TryGet(data.Channel, out var target):
                    target.OnData(data.Data);
                    break;
                case ClientEvent.ChannelExtendedData data when TryGet(data.Channel, out var target):
                    target.OnExtendedData(data.DataType, data.Data);
                    break;
                case ClientEvent.ChannelEof eof when TryGet(eof.Channel, out var target):
                    target.OnEof();
                    break;
                case ClientEvent.ChannelRequestResult result when TryGet(result.Channel, out var target):
                    target.OnRequestResult(result.Success);
                    break;
                case ClientEvent.ExitStatus exit when TryGet(exit.Channel, out var target):
                    target.OnExit(new SshExit(exit.Status));
                    break;
                case ClientEvent.ExitSignal exit when TryGet(exit.Channel, out var target):
                    target.OnExit(new SshExit(null, exit.Signal, exit.CoreDumped, exit.Message));
                    break;
                case ClientEvent.ChannelClosed closed when _channels.Remove(closed.Channel, out var target):
                    target.OnClosed();
                    break;
            }
        }
    }

    private bool TryGet(ChannelId id, [NotNullWhen(true)] out SshChannel? channel) => _channels.TryGetValue(id, out channel);

    private SshChannel AddChannel(ChannelId id)
    {
        var channel = new SshChannel(this, id);
        _channels.Add(id, channel);
        return channel;
    }

    private void HandleServerChannel(ClientEvent.ServerChannelOpened opened)
    {
        var channel = AddChannel(opened.Channel);
        var isTaken = false;
        switch (opened.Type)
        {
            case ChannelType.ForwardedTcpip type when _portForwards.TryGet(type.ConnectedAddress, type.ConnectedPort, out var listener):
                isTaken = listener.OnConnection(new RemoteConnection(channel, type.OriginatorAddress, type.OriginatorPort));
                break;
            case ChannelType.ForwardedStreamlocal type when _socketForwards.TryGetValue(type.SocketPath, out var listener):
                isTaken = listener.OnConnection(new RemoteConnection(channel, "", 0));
                break;
            case ChannelType.X11 when X11Handler is { } handler:
                handler(channel);
                isTaken = true;
                break;
            case { Name: ClientConnector.AgentChannel } when AgentHandler is { } handler:
                handler(channel);
                isTaken = true;
                break;
        }

        if (!isTaken)
        {
            Abandon(opened.Channel);
        }
    }

    private void HandleGlobalResult(PendingRequest request, ClientEvent.GlobalRequestResult result)
    {
        if (request.Listener is not { } listener)
        {
            // Servers answer a keepalive with a failure: any answer will do.
            request.Result.TrySetResult(true);
            return;
        }

        if (result.Success)
        {
            if (listener.SocketPath is { } path)
            {
                _socketForwards[path] = listener;
            }
            else
            {
                listener.SetPort(result.Data);
                _portForwards.Set(listener.Address, listener.Port, listener);
            }
        }

        if (!request.Result.TrySetResult(result.Success) && result.Success)
        {
            // The caller gave up.
            listener.Dispose();
        }
    }

    private sealed record PendingChannel(TaskCompletionSource<SshChannel> Result);

    /// <param name="Result">Whether the server did it.</param>
    /// <param name="Listener">For a forwarding; null for a keepalive.</param>
    private sealed record PendingRequest(TaskCompletionSource<bool> Result, RemoteListener? Listener)
    {
        public void Fail(SshException error)
        {
            Result.TrySetException(error);

            // No one may be waiting for a keepalive.
            _ = Result.Task.Exception;
        }
    }
}
