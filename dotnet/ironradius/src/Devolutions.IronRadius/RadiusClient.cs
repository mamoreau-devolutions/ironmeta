using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius;

/// <summary>
/// A RADIUS client, for any number of requests at the same time. Disposing it closes the connections that it keeps.
/// </summary>
public sealed class RadiusClient : IAsyncDisposable
{
    /// <summary>Connections kept for the next request, for each server.</summary>
    private const int MaxIdle = 8;

    private const string NoAnswerInTime = "no answer in time";

    /// <summary>Servers close idle connections, after some minutes.</summary>
    private static readonly TimeSpan s_maxIdleTime = TimeSpan.FromSeconds(60);

    private readonly RadiusClientOptions _options;
    private readonly ServerState[] _servers;

    /// <exception cref="ArgumentException">There is no server, or one without a secret.</exception>
    public RadiusClient(RadiusClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Servers.Count == 0)
        {
            throw new ArgumentException("there is no RADIUS server", nameof(options));
        }

        foreach (var server in options.Servers)
        {
            ReceivedRequest.CheckSecret(server.Secret);
        }

        _options = options;
        _servers = [.. options.Servers.Select(_ => new ServerState())];
    }

    /// <summary>Asks whether the user may come in.</summary>
    /// <param name="user">The name.</param>
    /// <param name="credential">What proves it.</param>
    /// <param name="attributes">
    /// More for the request, such as <c>Calling-Station-Id</c> with the address of the user, or <c>Service-Type</c>.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    /// <exception cref="RadiusNoAnswerException">No server answered.</exception>
    /// <exception cref="RadiusException">The server accepted, and did not prove that it knows the password.</exception>
    /// <exception cref="ArgumentException">Something is too long for a packet.</exception>
    public Task<RadiusOutcome> AuthenticateAsync(
        string user,
        RadiusCredential credential,
        IReadOnlyList<RadiusAttribute>? attributes = null,
        CancellationToken cancellationToken = default) =>
        LogInAsync(user, credential, attributes ?? [], null, null, cancellationToken);

    /// <summary>
    /// Goes on with a login: <paramref name="credential"/> is what the user answered, as a rule a
    /// <see cref="RadiusCredential.Password"/> with a code. The server may ask again.
    /// </summary>
    public Task<RadiusOutcome> AnswerAsync(
        RadiusOutcome.Challenged challenge,
        RadiusCredential credential,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        return LogInAsync(
            challenge.User,
            credential,
            challenge.Attributes,
            challenge.Response.State,
            challenge.Server,
            cancellationToken);
    }

    /// <summary>Tells the server about a session (RFC 2866).</summary>
    /// <param name="status">What happened.</param>
    /// <param name="session">The same for the start and the end of a session.</param>
    /// <param name="attributes">More about it, such as <c>User-Name</c> and <c>Acct-Session-Time</c>.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public async Task AccountAsync(
        AccountingStatus status,
        string session,
        IReadOnlyList<RadiusAttribute>? attributes = null,
        CancellationToken cancellationToken = default)
    {
        attributes ??= [];
        var request = new RadiusRequest(RadiusCode.AccountingRequest);
        request.Attributes.Add(new RadiusAttribute(AttributeKind.AcctStatusType, (uint)status));
        request.Attributes.Add(new RadiusAttribute(AttributeKind.AcctSessionId, session));
        AddNas(request, attributes);
        request.Attributes.AddRange(attributes);
        await ForwardAsync(request, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Whether the server of this number is there and knows the secret, with <c>Status-Server</c> (RFC 5997). Not every server
    /// answers it.
    /// </summary>
    public async Task<RadiusResponse> GetStatusAsync(int server = 0, CancellationToken cancellationToken = default)
    {
        var request = new RadiusRequest(RadiusCode.StatusServer);
        AddNas(request, []);
        return (await ForwardAsync(request, server, cancellationToken).ConfigureAwait(false)).Response;
    }

    /// <summary>
    /// Sends the request as it is, with the <paramref name="server"/> of this number or else with the first that answers, and
    /// gives that server's number and its answer.
    /// </summary>
    public async Task<(int Server, RadiusResponse Response)> ForwardAsync(
        RadiusRequest request,
        int? server = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (server is { } given)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(given, nameof(server));
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(given, _servers.Length, nameof(server));
        }

        var start = Stopwatch.GetTimestamp();
        var attempts = new List<(string, string)>();
        foreach (var index in server is { } only ? [only] : Order())
        {
            var elapsed = Stopwatch.GetElapsedTime(start);
            var late = request.Code == RadiusCode.AccountingRequest && elapsed.TotalSeconds >= 1
                ? WithDelay(request, elapsed)
                : request;
            var (response, reason) = await ExchangeAsync(index, late, cancellationToken).ConfigureAwait(false);
            if (response is not null)
            {
                _servers[index].DeadSince = 0;
                return (index, response);
            }

            var host = _options.Servers[index].Host;
            _options.Log?.Invoke($"RADIUS server {host} without an answer: {reason}");
            _servers[index].DeadSince = Stopwatch.GetTimestamp();
            attempts.Add((host, reason));
        }

        throw new RadiusNoAnswerException(attempts);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var server in _servers)
        {
            List<Idle> idle;
            lock (server.Idle)
            {
                server.IsDisposed = true;
                idle = [.. server.Idle];
                server.Idle.Clear();
            }

            foreach (var one in idle)
            {
                await CloseAsync(one.Stream).ConfigureAwait(false);
            }
        }
    }

    private async Task<RadiusOutcome> LogInAsync(
        string user,
        RadiusCredential credential,
        IReadOnlyList<RadiusAttribute> attributes,
        RadiusAttribute? state,
        int? server,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(credential);
        var request = new RadiusRequest(RadiusCode.AccessRequest);
        request.Attributes.Add(new RadiusAttribute(AttributeKind.UserName, user));
        AddNas(request, attributes);
        var expected = credential.AddTo(request, user);
        request.Attributes.AddRange(attributes);
        if (state is not null)
        {
            request.Attributes.Add(state);
        }

        var (index, response) = await ForwardAsync(request, server, cancellationToken).ConfigureAwait(false);
        switch (response.Code)
        {
            case RadiusCode.AccessAccept:
                RadiusCredential.CheckAccept(response, expected);
                return new RadiusOutcome.Accepted(response);
            case RadiusCode.AccessChallenge:
                return new RadiusOutcome.Challenged(response, user, attributes, index);
            default:
                return new RadiusOutcome.Rejected(response);
        }
    }

    /// <summary>One of the two has to be there, by RFC 2865.</summary>
    private void AddNas(RadiusRequest request, IReadOnlyList<RadiusAttribute> given)
    {
        if (_options.NasIdentifier is { } name && given.Find(AttributeKind.NasIdentifier) is null)
        {
            request.Attributes.Add(new RadiusAttribute(AttributeKind.NasIdentifier, name));
        }

        if (_options.NasIPAddress is { } address
            && RadiusAttribute.NasIp(address) is var attribute
            && given.Find(attribute.Kind) is null)
        {
            request.Attributes.Add(attribute);
        }
    }

    /// <summary>Those that did not answer lately come last.</summary>
    private int[] Order()
    {
        var isDead = _servers
            .Select(server => server.DeadSince)
            .Select(since => since != 0 && Stopwatch.GetElapsedTime(since) < _options.DeadTime)
            .ToArray();
        return [.. Enumerable.Range(0, _servers.Length).OrderBy(index => isDead[index])];
    }

    /// <summary>The answer, or why there is none.</summary>
    private async Task<(RadiusResponse? Response, string Reason)> ExchangeAsync(
        int index,
        RadiusRequest request,
        CancellationToken cancellationToken)
    {
        var server = _options.Servers[index];
        var port = request.Code == RadiusCode.AccountingRequest ? server.AccountingPort : server.Port;

        // What cannot be sent is an error of the caller's, not of the server.
        var sealedRequest = request.Seal((byte)RandomNumberGenerator.GetInt32(256), server.Secret);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_options.Retry.MaxDuration);
        var reason = "its name was not resolved in time";
        try
        {
            if (server.Transport != RadiusTransport.Udp)
            {
                reason = NoAnswerInTime;
                return await ExchangeStreamAsync(index, port, sealedRequest, deadline.Token).ConfigureAwait(false);
            }

            var host = Bare(server.Host);
            var addresses = IPAddress.TryParse(host, out var address)
                ? [address]
                : await ProcessUser.RunAsync(() => Dns.GetHostAddressesAsync(host, deadline.Token)).ConfigureAwait(false);
            reason = "its name has no address";
            foreach (var one in addresses)
            {
                (var response, reason) = await ExchangeUdpAsync(
                    server, new IPEndPoint(one, port), sealedRequest, cancellationToken).ConfigureAwait(false);
                if (response is not null)
                {
                    return (response, reason);
                }
            }

            return (null, reason);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (null, reason);
        }
        catch (Exception e) when (IsOfConnection(e))
        {
            return (null, e.Message);
        }
    }

    /// <summary>
    /// With a socket of its own, whose port nobody can know beforehand, and that takes only what comes from the server's
    /// address.
    /// </summary>
    private async Task<(RadiusResponse? Response, string Reason)> ExchangeUdpAsync(
        RadiusServer server,
        IPEndPoint address,
        SealedRequest request,
        CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_options.Retry.MaxDuration);
        string? reason = null;
        using var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        await socket.ConnectAsync(address, deadline.Token).ConfigureAwait(false);
        var sending = SendAsync();
        try
        {
            // No datagram is longer.
            var buffer = new byte[0x1_0000];
            while (true)
            {
                try
                {
                    var length = await socket.ReceiveAsync(buffer, SocketFlags.None, deadline.Token).ConfigureAwait(false);
                    return (request.Open(buffer.AsSpan(0, length), server.Secret, server.MessageAuthenticator), "");
                }
                catch (RadiusException e)
                {
                    // Not from the server, or not for this request: the real answer may still come.
                    _options.Log?.Invoke($"RADIUS packet from {server.Host} dropped: {e.Message}");
                    reason = $"its answer was dropped: {e.Message}";
                }
                catch (SocketException e)
                {
                    // The port is closed. Anybody can cause it, so it ends nothing.
                    reason ??= e.Message;
                    await Task.Delay(10, deadline.Token).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (null, reason ?? NoAnswerInTime);
        }
        finally
        {
            await deadline.CancelAsync().ConfigureAwait(false);
            await sending.ConfigureAwait(false);
        }

        async Task SendAsync()
        {
            var retransmitter = new Retransmitter(_options.Retry);
            try
            {
                while (true)
                {
                    try
                    {
                        await socket.SendAsync(request.Bytes, SocketFlags.None, deadline.Token).ConfigureAwait(false);
                    }
                    catch (SocketException e)
                    {
                        reason = e.Message;
                    }

                    if (retransmitter.NextWait(RandomNumberGenerator.GetBytes(1)[0]) is not { } wait)
                    {
                        return;
                    }

                    await Task.Delay(wait, deadline.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // There is an answer, or no more time.
            }
        }
    }

    private async Task<(RadiusResponse? Response, string Reason)> ExchangeStreamAsync(
        int index,
        int port,
        SealedRequest request,
        CancellationToken cancellationToken)
    {
        // The server may have closed an idle connection: then a new one is worth a try.
        if (await TakeIdleAsync(index, port).ConfigureAwait(false) is { } idle)
        {
            try
            {
                return await ExchangeOnAsync(index, port, idle, request, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (IsOfConnection(e))
            {
                _options.Log?.Invoke($"an idle RADIUS connection could not be used: {e.Message}");
            }
        }

        var stream = await ConnectAsync(index, port, cancellationToken).ConfigureAwait(false);
        return stream is null
            ? (null, "no connection in time")
            : await ExchangeOnAsync(index, port, stream, request, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The connection carries one request at a time, and is only used again after an answer.</summary>
    private async Task<(RadiusResponse? Response, string Reason)> ExchangeOnAsync(
        int index,
        int port,
        Stream stream,
        SealedRequest request,
        CancellationToken cancellationToken)
    {
        var server = _options.Servers[index];
        var isKept = false;
        try
        {
            await PacketStream.WriteAsync(stream, request.Bytes, cancellationToken).ConfigureAwait(false);
            var packet = await PacketStream.ReadAsync(stream, cancellationToken).ConfigureAwait(false)
                ?? throw new IOException("it closed the connection");
            RadiusResponse response;
            try
            {
                response = request.Open(packet, server.Secret, server.MessageAuthenticator);
            }
            catch (RadiusException e)
            {
                throw new IOException($"its answer was dropped: {e.Message}", e);
            }

            var state = _servers[index];
            lock (state.Idle)
            {
                if (state.Idle.Count < MaxIdle && !state.IsDisposed)
                {
                    state.Idle.Add(new Idle(stream, port, Stopwatch.GetTimestamp()));
                    isKept = true;
                }
            }

            return (response, "");
        }
        finally
        {
            if (!isKept)
            {
                await CloseAsync(stream).ConfigureAwait(false);
            }
        }
    }

    private async Task<Stream?> TakeIdleAsync(int index, int port)
    {
        List<Idle> old;
        Stream? found = null;
        var state = _servers[index];
        lock (state.Idle)
        {
            old = state.Idle.FindAll(idle => Stopwatch.GetElapsedTime(idle.Since) >= s_maxIdleTime);
            state.Idle.RemoveAll(old.Contains);
            var position = state.Idle.FindLastIndex(idle => idle.Port == port);
            if (position >= 0)
            {
                found = state.Idle[position].Stream;
                state.Idle.RemoveAt(position);
            }
        }

        foreach (var idle in old)
        {
            await CloseAsync(idle.Stream).ConfigureAwait(false);
        }

        return found;
    }

    /// <summary>Null when it takes too long.</summary>
    private async Task<Stream?> ConnectAsync(int index, int port, CancellationToken cancellationToken)
    {
        var server = _options.Servers[index];
        var host = Bare(server.Host);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.ConnectTimeout);
        try
        {
            var connection = await _options.Connector.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
            return server.Transport == RadiusTransport.Tls && !connection.IsTlsTerminated
                ? await Tls.ConnectAsync(connection.Stream, host, server.Tls, timeout.Token).ConfigureAwait(false)
                : connection.Stream;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    private static async ValueTask CloseAsync(Stream stream)
    {
        try
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception e) when (IsOfConnection(e))
        {
            // It is gone anyway.
        }
    }

    private static bool IsOfConnection(Exception e) =>
        e is IOException or SocketException or RadiusException or AuthenticationException or ObjectDisposedException;

    /// <summary>An IPv6 address without its brackets.</summary>
    private static string Bare(string host) => host is ['[', .., ']'] ? host[1..^1] : host;

    /// <summary><c>Acct-Delay-Time</c>: how long the event is over.</summary>
    private static RadiusRequest WithDelay(RadiusRequest request, TimeSpan elapsed)
    {
        var late = request.Copy();
        var before = late.Attributes.UInt32(AttributeKind.AcctDelayTime) ?? 0;
        late.Attributes.RemoveAll(attribute => attribute.Kind == AttributeKind.AcctDelayTime);
        var delay = Math.Min(before + (ulong)elapsed.TotalSeconds, uint.MaxValue);
        late.Attributes.Add(new RadiusAttribute(AttributeKind.AcctDelayTime, (uint)delay));
        return late;
    }

    private sealed record Idle(Stream Stream, int Port, long Since);

    private sealed class ServerState
    {
        private long _deadSince;

        /// <summary>Since when it does not answer; 0 when it does.</summary>
        public long DeadSince
        {
            get => Volatile.Read(ref _deadSince);
            set => Volatile.Write(ref _deadSince, value);
        }

        /// <summary>Also the lock of both.</summary>
        public List<Idle> Idle { get; } = [];

        public bool IsDisposed { get; set; }
    }
}
