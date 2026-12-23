using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Proxy;

/// <summary>
/// Relays one connection: a <see cref="ServerConnector"/> for the client, a <see cref="ClientConnector"/> for the server, and
/// the channels in between. One loop does it all, so there is no lock.
/// </summary>
internal sealed class RelaySession(
    RelaySide down, ServerConnector server, ProxyFilter filter, Func<ISecurityContext>? kerberosAcceptor, TimeProvider clock)
    : IDisposable
{
    /// <summary>
    /// The bytes that wait on a channel of one side above which the other side may not send more: a slow reader holds the writer
    /// back, and does not fill the memory of the proxy.
    /// </summary>
    private const int MaxQueued = 1 << 20;

    /// <summary>
    /// The requests of the client that may wait for the server's answers, those of the connection and those of each channel: a
    /// client that asks more of a server that does not answer is disconnected.
    /// </summary>
    private const int MaxUnanswered = 1024;

    private readonly GssapiAcceptor _acceptor = new(kerberosAcceptor);
    private readonly CancellationTokenSource _ending = new();

    /// <summary>The channels by their number on each side, until that side closes them.</summary>
    private readonly Dictionary<ChannelId, Link> _byDown = [];
    private readonly Dictionary<ChannelId, Link> _byUp = [];

    /// <summary>The channels that are open on a side.</summary>
    private readonly HashSet<Link> _links = [];

    /// <summary>The channels that the server is asked for, with those of the client.</summary>
    private readonly Dictionary<ChannelId, (ChannelId Down, ChannelType Type)> _opening = [];

    /// <summary>The requests for the connection that wait for an answer, in order.</summary>
    private readonly Queue<PendingGlobal> _globals = [];
    private Upside? _up;

    /// <summary>The sessions that last asked for these: what the server opens for them goes through these.</summary>
    private ChannelId? _agentSession;
    private ChannelId? _x11Session;

    private uint _unansweredKeepalives;
    private long _lastActivity;
    private Task? _keepaliveTimer;
    private bool _hasClientLeft;
    private bool _hasServerLeft;

    /// <summary>Cancelled when the client may not take longer to log in, or when the caller ends the connection.</summary>
    private CancellationToken _login;

    private enum PendingRequest
    {
        Forwarded,
        Sftp,

        /// <summary>Refused by the proxy, behind others: the answers go out in the order of the requests.</summary>
        Refused,
    }

    public async Task RunAsync(TimeSpan graceTime, CancellationToken cancellationToken)
    {
        using var login = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        login.CancelAfter(graceTime);
        _login = login.Token;
        var hasEnded = false;
        try
        {
            await RelayAsync(cancellationToken).ConfigureAwait(false);
            hasEnded = server.IsAuthenticated;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            server.Disconnect(DisconnectReason.ByApplication, "the proxy ends the connection");
            throw;
        }
        catch (OperationCanceledException) when (login.IsCancellationRequested && !server.IsAuthenticated)
        {
            const string Message = "the login took too long";
            server.Disconnect(DisconnectReason.ByApplication, Message);
            throw new TimeoutException(Message);
        }
        finally
        {
            // The message that says why goes out even after a cancellation.
            await FinishAsync(hasEnded, hasEnded ? cancellationToken : CancellationToken.None).ConfigureAwait(false);
        }
    }

    public void Dispose()
    {
        _ending.Dispose();
        _acceptor.Dispose();
        _up?.Dispose();
        server.Dispose();
    }

    /// <summary>
    /// What is queued still goes out: the last data of the side that left, or the message that says why. The filter learns that
    /// the channels are closed.
    /// </summary>
    /// <param name="hasEnded">Whether a side left, rather than an error: the other one still gets it all, even if it is slow.</param>
    /// <param name="cancellationToken">Ends it at once.</param>
    private async Task FinishAsync(bool hasEnded, CancellationToken cancellationToken)
    {
        await _ending.CancelAsync().ConfigureAwait(false);
        var lastWrites = new LastWrites(clock, hasEnded ? LastWrites.Longest : LastWrites.Patience);
        down.Target = null;
        var finishing = FinishAsync(
            down,
            server.TakeOutput,
            data =>
            {
                server.Receive(data.Span);

                // What else the client sends has nowhere to go.
                while (server.TryGetEvent(out _))
                {
                }
            },
            () => hasEnded && !_hasClientLeft && server.AwaitsClient,
            lastWrites,
            cancellationToken);
        if (_up is { Connector: var connector, Side: var side })
        {
            side.Target = null;
            finishing = Task.WhenAll(finishing, FinishAsync(
                side,
                connector.TakeOutput,
                data =>
                {
                    connector.Receive(data.Span);
                    while (connector.TryGetEvent(out var received))
                    {
                        // Nor has the data of the server, but one that waits to write may not read.
                        switch (received)
                        {
                            case ClientEvent.ChannelData output:
                                connector.Consume(output.Channel, output.Data.Length);
                                break;
                            case ClientEvent.ChannelExtendedData output:
                                connector.Consume(output.Channel, output.Data.Length);
                                break;
                        }
                    }
                },
                () => hasEnded && !_hasServerLeft && connector.AwaitsServer,
                lastWrites,
                cancellationToken));
        }

        await finishing.ConfigureAwait(false);
        foreach (var link in _links)
        {
            filter.OnChannelClosed(link.Down);
        }

        _links.Clear();
    }

    /// <summary>
    /// The end of one side. What waits for a window goes out as the peer opens it. Waits for nothing but within the limits, so that
    /// nothing uses the connector any more once this is over.
    /// </summary>
    private static async Task FinishAsync(
        RelaySide side,
        Func<byte[]> takeOutput,
        Action<ReadOnlyMemory<byte>> receive,
        Func<bool> isWaiting,
        LastWrites lastWrites,
        CancellationToken cancellationToken)
    {
        side.LastWrites = lastWrites;
        var tasks = new List<Task>();
        try
        {
            while (isWaiting())
            {
                side.Send(takeOutput());
                tasks.Clear();
                side.Start(tasks);
                if (!await lastWrites.WaitAsync(Task.WhenAny(tasks), cancellationToken).ConfigureAwait(false))
                {
                    return;
                }

                await side.FinishWriteAsync().ConfigureAwait(false);
                if (await side.TakeReadAsync().ConfigureAwait(false) is { } data)
                {
                    if (data.IsEmpty)
                    {
                        break;
                    }

                    lastWrites.OnMoved();
                    receive(data);
                }
            }
        }
        catch (Exception)
        {
            // It is over, whatever the peer or its stream did.
        }

        side.Send(takeOutput());
        await lastWrites.WaitAsync(side.FinishAsync(), cancellationToken).ConfigureAwait(false);
    }

    // ---- The loop ----

    /// <summary>
    /// Relays until either side ends. Both sides are read while output waits for the other one: two peers that write before they
    /// read would otherwise block each other for good.
    /// </summary>
    private async Task RelayAsync(CancellationToken cancellationToken)
    {
        var cancelled = Task.Delay(Timeout.Infinite, cancellationToken);
        var expired = Task.Delay(Timeout.Infinite, _login);
        var tasks = new List<Task>();
        while (true)
        {
            await StepAsync().ConfigureAwait(false);
            tasks.Clear();
            tasks.Add(cancelled);
            if (!server.IsAuthenticated)
            {
                tasks.Add(expired);
            }

            down.Send(server.TakeOutput());
            down.Start(tasks);
            if (_up is not null)
            {
                _up.Side.Send(_up.Connector.TakeOutput());
                _up.Side.Start(tasks);
                if (StartKeepaliveTimer() is { } timer)
                {
                    tasks.Add(timer);
                }
            }

            await Task.WhenAny(tasks).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (!server.IsAuthenticated)
            {
                _login.ThrowIfCancellationRequested();
            }

            await down.FinishWriteAsync().ConfigureAwait(false);
            var isEnd = await ReceiveFromClientAsync().ConfigureAwait(false);
            isEnd |= await ReceiveFromServerAsync().ConfigureAwait(false);
            if (isEnd)
            {
                // What that side sent before still goes through.
                await StepAsync().ConfigureAwait(false);
                return;
            }
        }
    }

    /// <summary>Returns whether the client left.</summary>
    private async ValueTask<bool> ReceiveFromClientAsync()
    {
        if (await down.TakeReadAsync().ConfigureAwait(false) is not { } data)
        {
            return false;
        }

        if (data.IsEmpty)
        {
            _hasClientLeft = true;
            return true;
        }

        try
        {
            server.Receive(data.Span);
            return false;
        }
        catch (SshConnectionException e) when (e.Error == SshConnectionError.Disconnected)
        {
            _hasClientLeft = true;
            return true;
        }
    }

    /// <summary>Returns whether the server left, after the login. Before that, only the login fails.</summary>
    private async ValueTask<bool> ReceiveFromServerAsync()
    {
        if (_up is not { } up)
        {
            return false;
        }

        try
        {
            await up.Side.FinishWriteAsync().ConfigureAwait(false);
            if (await up.Side.TakeReadAsync().ConfigureAwait(false) is { } data)
            {
                if (data.IsEmpty)
                {
                    _hasServerLeft = up.IsAuthenticated;
                    return _hasServerLeft ? true : throw new IOException("the server closed the connection");
                }

                // Anything from the server shows that it is alive.
                _unansweredKeepalives = 0;
                _lastActivity = clock.GetTimestamp();
                up.Connector.Receive(data.Span);
            }

            SendKeepaliveIfDue(up);
            return false;
        }
        catch (SshConnectionException e) when (up.IsAuthenticated && e.Error == SshConnectionError.Disconnected)
        {
            _hasServerLeft = true;
            return true;
        }
        catch (Exception e) when (IsLoginFailure(up, e))
        {
            RefuseLogin(up, e);
            return false;
        }
    }

    private Task? StartKeepaliveTimer()
    {
        if (_up is not { IsAuthenticated: true, Connector.Config.KeepaliveInterval: { } interval })
        {
            return null;
        }

        if (_keepaliveTimer is null or { IsCompleted: true })
        {
            // Rounded up, as the delay itself is not: a wait of less than a millisecond would spin.
            var wait = interval - clock.GetElapsedTime(_lastActivity) + TimeSpan.FromMilliseconds(1);
            // In steps, as it takes no more than some weeks.
            wait = TimeSpan.FromTicks(Math.Clamp(wait.Ticks, TimeSpan.TicksPerMillisecond, TimeSpan.TicksPerDay));
            _keepaliveTimer = Task.Delay(wait, clock, _ending.Token);
        }

        return _keepaliveTimer;
    }

    private void SendKeepaliveIfDue(Upside up)
    {
        if (!up.IsAuthenticated
            || up.Connector.Config is not { KeepaliveInterval: { } interval, KeepaliveCountMax: var max }
            || clock.GetElapsedTime(_lastActivity) < interval)
        {
            return;
        }

        if (up.Side.IsTakingOutput() || up.Side.IsHeld)
        {
            // The keepalives wait behind what still goes out, which shows as well that the server is there. Nor are its answers
            // read while the client does not read.
            _lastActivity = clock.GetTimestamp();
            return;
        }

        if (_unansweredKeepalives >= max)
        {
            throw new IOException($"no answer from the server to {_unansweredKeepalives} keepalives");
        }

        up.Connector.SendKeepalive();
        _globals.Enqueue(new PendingGlobal(PendingGlobalKind.Keepalive));
        _unansweredKeepalives++;
        _lastActivity = clock.GetTimestamp();
    }

    /// <summary>Handles the events of both sides until there is none.</summary>
    private async ValueTask StepAsync()
    {
        bool isIdle;
        do
        {
            isIdle = true;
            while (server.TryGetEvent(out var received))
            {
                isIdle = false;
                await HandleAsync(received).ConfigureAwait(false);
            }

            while (_up is { } up && up.Connector.TryGetEvent(out var received))
            {
                isIdle = false;
                try
                {
                    await HandleAsync(up, received).ConfigureAwait(false);
                }
                catch (Exception e) when (IsLoginFailure(up, e))
                {
                    RefuseLogin(up, e);
                }
            }

            Credit();
        }
        while (!isIdle);
    }

    /// <summary>
    /// Lets each side send as much as the other one took, on the channels where little waits.
    /// </summary>
    private void Credit()
    {
        if (_up is not { } up)
        {
            return;
        }

        // A client may open its windows as far as it likes, and then read nothing: what they let through counts too.
        var isClientReading = down.Waiting + server.OutputLength < MaxQueued;
        foreach (var link in _links)
        {
            var queued = server.GetPendingLength(link.Down);
            if (link.OwedToServer != 0 && !link.IsUpClosed && isClientReading && queued < MaxQueued)
            {
                up.Connector.Consume(link.Up, link.OwedToServer);
                link.OwedToServer = 0;
            }

            // The refusals of the filter answer requests that never wait for the server.
            var isRefusedMuch = link.Sftp is { } sftp && sftp.Held + queued >= MaxQueued;
            if (link.OwedToClient != 0 && !link.IsDownClosed && !isRefusedMuch
                && up.Connector.GetPendingLength(link.Up) < MaxQueued)
            {
                server.Consume(link.Down, link.OwedToClient);
                link.OwedToClient = 0;
            }
        }
    }

    // ---- The login ----

    private async ValueTask LogInAsync(ServerEvent.AuthRequest request)
    {
        // The filter may take its time, and connect.
        var upstream = await WaitAsync(
            token => filter.AuthenticateAsync(request.UserName, request.Attempt, token),
            late => late?.Stream.Dispose()).ConfigureAwait(false);
        if (upstream is null)
        {
            server.RejectAuth();
            return;
        }

        var side = new RelaySide(upstream.Stream);
        try
        {
            // The client is answered once this login is done.
            var config = upstream.Config with { AutoWindowAdjust = false };
            if (upstream.Agent is { } agent)
            {
                var identities = await WaitAsync(
                    token => new ValueTask<IReadOnlyList<SshAgentIdentity>>(agent.GetIdentitiesAsync(token))).ConfigureAwait(false);
                var known = config.Credentials.ExternalKeys;
                config = config with
                {
                    Credentials = config.Credentials with
                    {
                        ExternalKeys =
                        [
                            .. known,
                            .. identities.Select(identity => identity.PublicKey)
                                .Where(key => !known.Any(other => other.AsSpan().SequenceEqual(key))),
                        ],
                    },
                };
            }

            _up = new Upside(side, new ClientConnector(config), upstream);
            down.Target = side;
            side.Target = down;
        }
        catch (Exception e)
        {
            side.Dispose();
            if (!IsFailure(e))
            {
                throw;
            }

            filter.OnUpstreamLoginFailed(e.Message);
            server.RejectAuth();
        }
    }

    /// <summary>
    /// Waits for something outside of the proxy, for as long as the login may take, even if it ignores the cancellation.
    /// </summary>
    private async ValueTask<T> WaitAsync<T>(Func<CancellationToken, ValueTask<T>> operation, Action<T>? abandon = null)
    {
        var task = operation(_login).AsTask();
        try
        {
            return await task.WaitAsync(_login).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!task.IsCompleted || task.IsCompletedSuccessfully)
        {
            _ = task.ContinueWith(
                late =>
                {
                    if (late.IsCompletedSuccessfully)
                    {
                        abandon?.Invoke(late.Result);
                    }

                    _ = late.Exception;
                },
                CancellationToken.None,
                TaskContinuationOptions.None,
                TaskScheduler.Default);
            throw;
        }
    }

    /// <summary>What a stream, a peer, an agent or a key can cause. (An error of the .NET cryptography is one of a key.)</summary>
    private static bool IsFailure(Exception exception) => exception
        is IOException or WireFormatException or SocketException or ObjectDisposedException or CryptographicException;

    private static bool IsLoginFailure(Upside up, Exception exception) => !up.IsAuthenticated && IsFailure(exception);

    /// <summary>
    /// The login to the server failed: so does that of the client, who may try again. The filter hears why.
    /// </summary>
    private void RefuseLogin(Upside up, Exception error)
    {
        _up = null;
        down.Target = null;
        up.Dispose();
        filter.OnUpstreamLoginFailed(
            up.Kerberos.Error is { } kerberos ? $"{error.Message} (Kerberos: {kerberos})" : error.Message);
        server.RejectAuth();
    }

    // ---- From the client ----

    private async ValueTask HandleAsync(ServerEvent received)
    {
        switch (received)
        {
            case ServerEvent.AuthRequest request:
                await LogInAsync(request).ConfigureAwait(false);
                break;
            case ServerEvent.GssapiStep step:
                GssapiAcceptor.Answer(
                    server, await WaitAsync(token => _acceptor.StepAsync(step, token)).ConfigureAwait(false));
                break;
            case ServerEvent.GssapiMic mic:
                _acceptor.Verify(server, mic);
                break;
            case ServerEvent.ChannelOpenRequest request:
                OpenChannel(request);
                break;
            case ServerEvent.ChannelRequest request:
                ForwardChannelRequest(request);
                break;
            case ServerEvent.GlobalRequest request:
                ForwardGlobalRequest(request);
                break;
            case ServerEvent.ChannelData data when _byDown.TryGetValue(data.Channel, out var link):
                PassToServer(link, data.Data);
                break;
            case ServerEvent.ChannelExtendedData data when _byDown.TryGetValue(data.Channel, out var link):
                // Servers have no use for it, and drop it: it is no standard input.
                link.OwedToClient += data.Data.Length;
                break;
            case ServerEvent.ChannelEof eof when _byDown.TryGetValue(eof.Channel, out var link):
                IfOpen(() => Upstream.SendEof(link.Up));
                break;
            case ServerEvent.ChannelClosed closed when _byDown.TryGetValue(closed.Channel, out var link):
                OnDownClosed(link);
                break;
            case ServerEvent.ChannelRefused refused when _byDown.TryGetValue(refused.Channel, out var link):
                OnDownClosed(link);
                break;
        }
    }

    /// <summary>The connector for the server: what comes from a client that is logged in has one.</summary>
    private ClientConnector Upstream => _up!.Connector;

    /// <summary>
    /// What concerns a channel that the other side closed meanwhile is dropped: that is no error of the connection.
    /// </summary>
    private static void IfOpen(Action action)
    {
        try
        {
            action();
        }
        catch (InvalidOperationException)
        {
        }
    }

    private void OpenChannel(ServerEvent.ChannelOpenRequest request)
    {
        // To the filter, malformed fields of a known type would look like an unknown type.
        if (request.Type.IsMalformed || !filter.AllowChannel(request.Type))
        {
            server.RejectChannel(
                request.Channel, ChannelOpenFailureReason.AdministrativelyProhibited, "refused by the proxy");
        }
        else if (_links.Count + _opening.Count >= server.Config.MaxChannels)
        {
            // Those that the client closed count too while the server still takes their data: they hold memory.
            server.RejectChannel(request.Channel, ChannelOpenFailureReason.ResourceShortage, "too many channels");
        }
        else
        {
            _opening.Add(Upstream.OpenChannel(request.Type), (request.Channel, request.Type));
        }
    }

    private void ForwardChannelRequest(ServerEvent.ChannelRequest received)
    {
        var (channel, request, wantReply) = received;
        _byDown.TryGetValue(channel, out var link);
        if (wantReply && link is { Requests.Count: >= MaxUnanswered })
        {
            EndForUnansweredRequests();
        }

        // To the filter, a malformed request of a known type (a command that is not UTF-8) would look like an unknown one. Nor
        // would it hear of the SFTP requests that went before the one for the subsystem.
        var isSftp = request is ChannelRequestKind.Subsystem { SubsystemId: "sftp" };
        if (link is null || request.IsMalformed || (isSftp && link.HasRawData) || !filter.AllowChannelRequest(channel, request))
        {
            if (wantReply && link is { Requests.Count: > 0 })
            {
                link.Requests.Enqueue(PendingRequest.Refused);
            }
            else if (wantReply)
            {
                IfOpen(() => server.ReplyToRequest(channel, false));
            }

            return;
        }

        if (request.Name == ChannelRequestKind.AuthAgentName)
        {
            _agentSession = channel;
        }
        else if (request is ChannelRequestKind.X11)
        {
            _x11Session = channel;
        }

        if (isSftp)
        {
            link.Sftp ??= new SftpInspector(channel, filter);
            link.IsSftpAccepted |= !wantReply;
        }

        if (wantReply)
        {
            link.Requests.Enqueue(isSftp ? PendingRequest.Sftp : PendingRequest.Forwarded);
        }

        IfOpen(() => Upstream.SendChannelRequest(link.Up, request, wantReply));
    }

    private void ForwardGlobalRequest(ServerEvent.GlobalRequest received)
    {
        var (request, wantReply) = received;
        if (wantReply && _globals.Count >= MaxUnanswered)
        {
            EndForUnansweredRequests();
        }

        if (!request.IsMalformed && filter.AllowGlobalRequest(request) && !IsOneForwardTooMany(request))
        {
            if (wantReply)
            {
                _globals.Enqueue(new PendingGlobal(PendingGlobalKind.Client, request));
            }
            else
            {
                // OpenSSH's client cancels its forwardings without asking for an answer.
                TrackForward(request, []);
            }

            Upstream.SendGlobalRequest(request, wantReply);
        }
        else if (wantReply && _globals.Any(pending => pending.Kind == PendingGlobalKind.Client))
        {
            _globals.Enqueue(new PendingGlobal(PendingGlobalKind.Refused));
        }
        else if (wantReply)
        {
            server.ReplyToGlobalRequest(null);
        }
    }

    /// <summary>Whether this asks for a forwarding past the limit, with those that the server did not answer yet.</summary>
    private bool IsOneForwardTooMany(GlobalRequestKind request) =>
        IsForward(request)
        && server.ForwardCount + _globals.Count(pending => IsForward(pending.Request)) >= server.Config.MaxForwards;

    private static bool IsForward(GlobalRequestKind? request) =>
        request is GlobalRequestKind.TcpipForward or GlobalRequestKind.StreamlocalForward;

    [DoesNotReturn]
    private void EndForUnansweredRequests()
    {
        const string Reason = "too many requests without an answer";
        server.Disconnect(DisconnectReason.ProtocolError, Reason);
        throw new SshConnectionException(SshConnectionError.Protocol, Reason);
    }

    private void PassToServer(Link link, ReadOnlyMemory<byte> data)
    {
        link.OwedToClient += data.Length;
        filter.OnData(link.Down, ProxyDirection.ToServer, false, data.Span);
        if (link.Sftp is { } sftp)
        {
            if (sftp.InspectRequests(data.Span) is not { } allowed)
            {
                IfOpen(() => server.CloseChannel(link.Down));
                IfOpen(() => Upstream.CloseChannel(link.Up));
                return;
            }

            data = allowed;
            SendRefusals(link);
        }
        else
        {
            link.HasRawData = true;
        }

        if (!data.IsEmpty)
        {
            IfOpen(() => Upstream.SendData(link.Up, data.Span));
        }
    }

    private void OnDownClosed(Link link)
    {
        link.IsDownClosed = true;
        _byDown.Remove(link.Down);
        if (!link.IsUpClosed)
        {
            IfOpen(() => Upstream.CloseChannel(link.Up));
        }

        ForgetIfClosed(link);
    }

    // ---- From the server ----

    private async ValueTask HandleAsync(Upside up, ClientEvent received)
    {
        switch (received)
        {
            case ClientEvent.Authenticated:
                up.IsAuthenticated = true;
                _lastActivity = clock.GetTimestamp();
                filter.OnUpstreamLoggedIn(up.Kerberos.IsDelegated);
                server.AcceptAuth();
                break;
            case ClientEvent.HostKeyReceived:
                throw up.Connector.RejectHostKey();
            case ClientEvent.PasswordRequest:
                up.Connector.ProvidePassword(null);
                break;
            case ClientEvent.PromptRequest:
                up.Connector.AnswerPrompts(null);
                break;
            case ClientEvent.SignRequest request:
                await SignAsync(up, request).ConfigureAwait(false);
                break;
            case ClientEvent.GssapiStep step:
                if (await WaitAsync(token => up.Kerberos.StepAsync(step.ServerToken, up.Connector.GetGssapiMicData(), token))
                        .ConfigureAwait(false) is { } output)
                {
                    up.Connector.GssapiStep(output.Token, output.Mic);
                }
                else
                {
                    up.Connector.GssapiFailed();
                }

                break;
            case ClientEvent.ChannelOpened opened when _opening.Remove(opened.Channel, out var pending):
                server.AcceptChannel(pending.Down);
                Join(pending.Down, opened.Channel, pending.Type);
                break;
            case ClientEvent.ChannelOpenFailed failed when _opening.Remove(failed.Channel, out var pending):
                server.RejectChannel(pending.Down, failed.Reason, failed.Description);
                break;
            case ClientEvent.ServerChannelOpened opened:
                OpenFromServer(opened);
                break;
            case ClientEvent.GlobalRequestResult result:
                HandleGlobalResult(result);
                break;
            case ClientEvent.ChannelData data when _byUp.TryGetValue(data.Channel, out var link):
                PassToClient(link, data.Data, isStandardError: false);
                break;
            case ClientEvent.ChannelExtendedData data when _byUp.TryGetValue(data.Channel, out var link):
                PassToClient(link, data.Data, isStandardError: true);
                break;
            case ClientEvent.ChannelRequestResult result when _byUp.TryGetValue(result.Channel, out var link):
                HandleRequestResult(link, result.Success);
                break;
            case ClientEvent.ExitStatus exit when _byUp.TryGetValue(exit.Channel, out var link):
                PassExit(link, new ChannelRequestKind.ExitStatus(exit.Status));
                break;
            case ClientEvent.ExitSignal exit when _byUp.TryGetValue(exit.Channel, out var link):
                PassExit(link, new ChannelRequestKind.ExitSignal(exit.Signal, exit.CoreDumped, exit.Message));
                break;
            case ClientEvent.ChannelEof eof when _byUp.TryGetValue(eof.Channel, out var link):
                IfOpen(() => server.SendEof(link.Down));
                break;
            case ClientEvent.ChannelClosed closed when _byUp.TryGetValue(closed.Channel, out var link):
                link.IsUpClosed = true;
                _byUp.Remove(link.Up);
                if (!link.IsDownClosed)
                {
                    // The client gets what is queued first.
                    IfOpen(() => server.CloseChannel(link.Down));
                }

                ForgetIfClosed(link);
                break;
        }
    }

    private async ValueTask SignAsync(Upside up, ClientEvent.SignRequest request)
    {
        byte[]? signature = null;
        try
        {
            if (up.Agent is { } agent)
            {
                signature = await WaitAsync(token => new ValueTask<byte[]>(
                    agent.SignAsync(request.PublicKey, request.Data, request.Algorithm, token))).ConfigureAwait(false);
            }
        }
        catch (IOException)
        {
            // An agent that refuses leaves the other keys to try.
        }

        if (signature is null)
        {
            up.Connector.SignatureFailed();
        }
        else
        {
            up.Connector.ProvideSignature(signature);
        }
    }

    private void OpenFromServer(ClientEvent.ServerChannelOpened opened)
    {
        ChannelId? channel = null;
        if (filter.AllowChannel(opened.Type))
        {
            IfOpen(() => channel = opened.Type switch
            {
                ChannelType.ForwardedTcpip type => server.OpenForwarded(
                    type.ConnectedAddress, type.ConnectedPort, type.OriginatorAddress, type.OriginatorPort),
                ChannelType.ForwardedStreamlocal type => server.OpenForwardedStreamlocal(type.SocketPath),
                ChannelType.X11 type when _x11Session is { } session =>
                    server.OpenX11(session, type.OriginatorAddress, type.OriginatorPort),
                { Name: ClientConnector.AgentChannel } when _agentSession is { } session => server.OpenAgent(session),
                _ => null,
            });
        }

        if (channel is { } accepted)
        {
            // The data of the server waits until the client confirms the channel.
            Join(accepted, opened.Channel, opened.Type);
        }
        else
        {
            IfOpen(() => Upstream.CloseChannel(opened.Channel));
        }
    }

    private void Join(ChannelId downChannel, ChannelId upChannel, ChannelType type)
    {
        var link = new Link(downChannel, upChannel);
        _links.Add(link);
        _byDown.Add(downChannel, link);
        _byUp.Add(upChannel, link);
        filter.OnChannelOpened(downChannel, type);
    }

    private void ForgetIfClosed(Link link)
    {
        if (link is { IsDownClosed: true, IsUpClosed: true } && _links.Remove(link))
        {
            filter.OnChannelClosed(link.Down);
        }
    }

    private void PassToClient(Link link, ReadOnlyMemory<byte> data, bool isStandardError)
    {
        link.OwedToServer += data.Length;
        filter.OnData(link.Down, ProxyDirection.ToClient, isStandardError, data.Span);
        if (isStandardError)
        {
            // An SFTP server writes its diagnostics there: they are no SFTP.
            IfOpen(() => server.SendStderr(link.Down, data.Span));
            return;
        }

        link.Sftp?.InspectResponses(data.Span);
        IfOpen(() => server.SendData(link.Down, data.Span));
        SendRefusals(link);
    }

    private void SendRefusals(Link link)
    {
        if (link.Sftp?.TakeRefusals() is { Length: > 0 } refusals)
        {
            IfOpen(() => server.SendData(link.Down, refusals));
        }
    }

    private void PassExit(Link link, ChannelRequestKind exit)
    {
        filter.OnChannelExit(link.Down, exit);
        IfOpen(() => server.SendChannelRequest(link.Down, exit));
    }

    private void HandleRequestResult(Link link, bool success)
    {
        if (link.Requests.TryDequeue(out var request) && request == PendingRequest.Sftp)
        {
            link.IsSftpAccepted |= success;
            if (!link.IsSftpAccepted && !link.Requests.Contains(PendingRequest.Sftp))
            {
                // The client may ask for something else on the channel, which is no SFTP.
                link.Sftp = null;
            }
        }

        IfOpen(() => server.ReplyToRequest(link.Down, success));
        while (link.Requests.TryPeek(out request) && request == PendingRequest.Refused)
        {
            link.Requests.Dequeue();
            IfOpen(() => server.ReplyToRequest(link.Down, false));
        }
    }

    private void HandleGlobalResult(ClientEvent.GlobalRequestResult result)
    {
        // The client did not ask for the keepalives.
        if (_globals.TryDequeue(out var pending) && pending is { Kind: PendingGlobalKind.Client, Request: { } request })
        {
            if (result.Success)
            {
                TrackForward(request, result.Data);
            }

            server.ReplyToGlobalRequest(result.Success ? result.Data : null);
        }

        while (_globals.TryPeek(out pending) && pending.Kind == PendingGlobalKind.Refused)
        {
            _globals.Dequeue();
            server.ReplyToGlobalRequest(null);
        }
    }

    /// <summary>
    /// Keeps the forwardings of the client's side, for the channels that the server opens. <paramref name="reply"/> has the port
    /// when the server chose it.
    /// </summary>
    private void TrackForward(GlobalRequestKind request, byte[] reply)
    {
        switch (request)
        {
            case GlobalRequestKind.TcpipForward { Port: 0 } forward:
                server.AddForward(
                    forward.Address, reply.Length >= sizeof(uint) ? BinaryPrimitives.ReadUInt32BigEndian(reply) : 0);
                break;
            case GlobalRequestKind.TcpipForward forward:
                server.AddForward(forward.Address, forward.Port);
                break;
            case GlobalRequestKind.CancelTcpipForward forward:
                server.RemoveForward(forward.Address, forward.Port);
                break;
            case GlobalRequestKind.StreamlocalForward forward:
                server.AddSocketForward(forward.SocketPath);
                break;
            case GlobalRequestKind.CancelStreamlocalForward forward:
                server.RemoveSocketForward(forward.SocketPath);
                break;
        }
    }

    /// <summary>The connection to the server.</summary>
    private sealed class Upside(RelaySide side, ClientConnector connector, ProxyUpstream upstream) : IDisposable
    {
        public RelaySide Side => side;

        public ClientConnector Connector => connector;

        public ISshAgent? Agent => upstream.Agent;

        public GssapiInitiator Kerberos { get; } = new(upstream.Kerberos);

        public bool IsAuthenticated { get; set; }

        public void Dispose()
        {
            side.Dispose();
            Kerberos.Dispose();
            connector.Dispose();
        }
    }

    /// <summary>A channel on both sides.</summary>
    private sealed class Link(ChannelId down, ChannelId up)
    {
        public ChannelId Down => down;

        public ChannelId Up => up;

        public bool IsDownClosed { get; set; }

        public bool IsUpClosed { get; set; }

        /// <summary>The data that this side sent, and may not send again yet.</summary>
        public int OwedToServer { get; set; }

        public int OwedToClient { get; set; }

        /// <summary>Once the client asked for the <c>sftp</c> subsystem.</summary>
        public SftpInspector? Sftp { get; set; }

        /// <summary>Whether the server took such a request, or was not asked to say: it speaks SFTP for good.</summary>
        public bool IsSftpAccepted { get; set; }

        /// <summary>
        /// Whether data of the client went to the server without inspection. Many servers keep what comes before a request
        /// and give it to the program or subsystem that it starts.
        /// </summary>
        public bool HasRawData { get; set; }

        /// <summary>The requests of the client that wait for an answer, in order.</summary>
        public Queue<PendingRequest> Requests { get; } = [];
    }

    private enum PendingGlobalKind
    {
        Client,

        /// <summary>Of the proxy itself.</summary>
        Keepalive,

        /// <summary>Refused by the proxy, behind others.</summary>
        Refused,
    }

    private readonly record struct PendingGlobal(PendingGlobalKind Kind, GlobalRequestKind? Request = null);
}
