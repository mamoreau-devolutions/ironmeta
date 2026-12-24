using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius;

/// <summary>
/// Takes requests from known clients, checks them, and gives them to an <see cref="IRadiusHandler"/>. Each
/// <c>Serve...Async</c> runs until it is canceled, then closes its socket and ends its work.
/// </summary>
/// <param name="peers">
/// The first whose network has the address of a client counts. Requests from others are dropped.
/// </param>
/// <param name="handler">Makes the answers.</param>
/// <param name="limits">How much clients may take.</param>
public sealed class RadiusListener(
    IReadOnlyList<RadiusPeerOptions> peers,
    IRadiusHandler handler,
    RadiusLimits? limits = null)
{
    /// <summary>In a row, of the socket itself.</summary>
    private const int MaxFailures = 100;

    private readonly RadiusLimits _limits = limits ?? new RadiusLimits();

    /// <summary>
    /// Gets a line for each packet or connection that was dropped. Names in it come from clients; secrets are not in it.
    /// </summary>
    public Action<string>? Log { get; init; }

    /// <summary>Serves a UDP port, with a socket that is bound to it.</summary>
    /// <exception cref="SocketException">The socket failed.</exception>
    public async Task ServeUdpAsync(Socket socket, RadiusService service, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(socket);
        using var owned = socket;
        await using var work = new Work(cancellationToken);
        var remembered = new Remembered(_limits.DuplicateTime);

        // No datagram is longer. Windows would report each one as an error.
        var buffer = new byte[0x1_0000];
        EndPoint any = new IPEndPoint(
            socket.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0);
        var failures = 0;
        while (true)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, any, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (SocketException e) when (IsPassing(e))
            {
                // Windows reports here that an answer reached nobody.
                continue;
            }
            catch (SocketException e) when (failures < MaxFailures)
            {
                Log?.Invoke($"RADIUS socket: {e.Message}");
                await Task.Delay(++failures, cancellationToken).ConfigureAwait(false);
                continue;
            }

            failures = 0;
            var address = (IPEndPoint)result.RemoteEndPoint;
            if (Open(buffer.AsSpan(0, result.ReceivedBytes), address, service) is not { } opened)
            {
                continue;
            }

            var key = new Key(address, buffer[1], new UInt128(
                BitConverter.ToUInt64(buffer, 4), BitConverter.ToUInt64(buffer, 12)));
            if (remembered.TryGet(key, out var answer))
            {
                if (answer is not null)
                {
                    await SendAsync(socket, answer, address, cancellationToken).ConfigureAwait(false);
                }

                continue;
            }

            if (work.Count >= _limits.MaxRequests)
            {
                Log?.Invoke($"{opened.Peer.Name}: too many RADIUS requests, one dropped");
                continue;
            }

            remembered.Start(key);
            work.Run(async token =>
            {
                byte[]? made = null;
                try
                {
                    made = await AnswerAsync(opened.Peer, opened.Received, opened.Options.Secret, service, token)
                        .ConfigureAwait(false);
                }
                finally
                {
                    remembered.End(key, made);
                }

                if (made is not null)
                {
                    await SendAsync(socket, made, address, token).ConfigureAwait(false);
                }
            });
        }
    }

    /// <summary>Serves a TCP port (RFC 6613).</summary>
    /// <exception cref="SocketException">The listener failed.</exception>
    public Task ServeTcpAsync(TcpListener listener, RadiusService service, CancellationToken cancellationToken = default) =>
        AcceptAsync(listener, null, null, service, cancellationToken);

    /// <summary>Serves a TLS port (RFC 6614).</summary>
    /// <param name="listener">The port.</param>
    /// <param name="certificate">
    /// The server's. On Windows its private key cannot be only in memory: import it from a PKCS#12 file.
    /// </param>
    /// <param name="clientAuthorities">
    /// A client needs a certificate of one of these issuers, as RFC 6614 wants it. When it is null, only the address of a
    /// client says who it is.
    /// </param>
    /// <param name="service">What the port is for.</param>
    /// <param name="cancellationToken">Ends it.</param>
    /// <exception cref="SocketException">The listener failed.</exception>
    public Task ServeTlsAsync(
        TcpListener listener,
        SslStreamCertificateContext certificate,
        X509Certificate2Collection? clientAuthorities,
        RadiusService service,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (clientAuthorities is { Count: 0 })
        {
            throw new ArgumentException("there is no issuer in it, so no client could come in", nameof(clientAuthorities));
        }

        return AcceptAsync(listener, certificate, clientAuthorities, service, cancellationToken);
    }

    private static bool Takes(RadiusService service, RadiusCode code) => code switch
    {
        RadiusCode.AccessRequest => service != RadiusService.Accounting,
        RadiusCode.AccountingRequest => service != RadiusService.Authentication,
        _ => true,
    };

    /// <summary>
    /// Whether an error says nothing about the socket itself: a client is gone, or there are too many open files. Clients can
    /// cause as many as they like.
    /// </summary>
    private static bool IsPassing(SocketException e) => e.SocketErrorCode is SocketError.ConnectionReset
        or SocketError.ConnectionAborted
        or SocketError.ConnectionRefused
        or SocketError.NetworkReset
        or SocketError.HostUnreachable
        or SocketError.NetworkUnreachable
        or SocketError.Interrupted
        or SocketError.MessageSize
        or SocketError.TooManyOpenSockets;

    private (RadiusPeerOptions Options, RadiusPeer Peer)? Find(IPEndPoint address)
    {
        var plain = address.Address.IsIPv4MappedToIPv6 ? address.Address.MapToIPv4() : address.Address;
        foreach (var options in peers)
        {
            if (options.Network.Contains(plain))
            {
                return (options, new RadiusPeer(options.Name, address));
            }
        }

        return null;
    }

    private (RadiusPeerOptions Options, RadiusPeer Peer, ReceivedRequest Received)? Open(
        ReadOnlySpan<byte> bytes,
        IPEndPoint address,
        RadiusService service)
    {
        if (Find(address) is not var (options, peer))
        {
            Log?.Invoke($"RADIUS packet of the unknown client {address} dropped");
            return null;
        }

        try
        {
            var received = ReceivedRequest.Open(bytes, options.Secret, options.MessageAuthenticator);
            if (Takes(service, received.Request.Code))
            {
                return (options, peer, received);
            }

            Log?.Invoke($"{peer.Name} {address}: {received.Request.Code.GetName()} on the wrong port dropped");
        }
        catch (RadiusException e)
        {
            Log?.Invoke($"{peer.Name} {address}: RADIUS packet dropped: {e.Message}");
        }

        return null;
    }

    private async Task<byte[]?> AnswerAsync(
        RadiusPeer peer,
        ReceivedRequest received,
        Secret secret,
        RadiusService service,
        CancellationToken cancellationToken)
    {
        try
        {
            var response = received.Request.Code == RadiusCode.StatusServer
                ? new RadiusResponse(
                    service == RadiusService.Accounting ? RadiusCode.AccountingResponse : RadiusCode.AccessAccept)
                : await handler.HandleAsync(peer, received.Request, cancellationToken).ConfigureAwait(false);
            return response is null ? null : received.Seal(response, secret);
        }
        catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // One request must not end the others.
            Log?.Invoke($"{peer.Name}: RADIUS request without an answer: {e.Message}");
            return null;
        }
    }

    private async Task SendAsync(Socket socket, byte[] answer, IPEndPoint address, CancellationToken cancellationToken)
    {
        try
        {
            await socket.SendToAsync(answer, SocketFlags.None, address, cancellationToken).ConfigureAwait(false);
        }
        catch (SocketException e)
        {
            Log?.Invoke($"RADIUS answer to {address} not sent: {e.Message}");
        }
    }

    private async Task AcceptAsync(
        TcpListener listener,
        SslStreamCertificateContext? certificate,
        X509Certificate2Collection? clientAuthorities,
        RadiusService service,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(listener);
        listener.Start();
        await using var work = new Work(cancellationToken);
        try
        {
            var failures = 0;
            while (true)
            {
                Socket socket;
                try
                {
                    socket = await listener.AcceptSocketAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (SocketException e) when (IsPassing(e) || failures++ < MaxFailures)
                {
                    Log?.Invoke($"RADIUS connection not accepted: {e.Message}");
                    await Task.Delay(10, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                failures = 0;
                IPEndPoint address;
                try
                {
                    address = (IPEndPoint)socket.RemoteEndPoint!;
                    socket.NoDelay = true;
                }
                catch (SocketException)
                {
                    // It is gone already.
                    socket.Dispose();
                    continue;
                }

                if (Find(address) is not var (options, peer))
                {
                    Log?.Invoke($"RADIUS connection of the unknown client {address} closed");
                    socket.Dispose();
                    continue;
                }

                if (work.Count >= _limits.MaxConnections)
                {
                    Log?.Invoke($"{peer.Name}: too many RADIUS connections, one closed");
                    socket.Dispose();
                    continue;
                }

                if (certificate is not null)
                {
                    options = options with { Secret = RadiusServer.RadSecSecret };
                }

                work.Run(async token =>
                {
                    try
                    {
                        await ServeAsync(socket, certificate, clientAuthorities, options, peer, service, token)
                            .ConfigureAwait(false);
                    }
                    catch (Exception e) when (!token.IsCancellationRequested)
                    {
                        // Whatever it is, it is of this connection.
                        Log?.Invoke($"{peer.Name} {address}: RADIUS connection ended: {e.Message}");
                    }
                });
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private async Task ServeAsync(
        Socket socket,
        SslStreamCertificateContext? certificate,
        X509Certificate2Collection? clientAuthorities,
        RadiusPeerOptions options,
        RadiusPeer peer,
        RadiusService service,
        CancellationToken cancellationToken)
    {
        Stream stream = new NetworkStream(socket, ownsSocket: true);
        if (certificate is not null)
        {
            using var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            handshake.CancelAfter(_limits.HandshakeTimeout);
            stream = await Tls.AcceptAsync(stream, certificate, clientAuthorities, handshake.Token).ConfigureAwait(false);
        }

        await using var owned = stream;
        using var broken = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var room = new SemaphoreSlim(_limits.MaxRequests);
        using var writing = new SemaphoreSlim(1);
        await using var work = new Work(broken.Token);
        while (true)
        {
            await room.WaitAsync(broken.Token).ConfigureAwait(false);
            byte[]? packet;
            using (var idle = CancellationTokenSource.CreateLinkedTokenSource(broken.Token))
            {
                idle.CancelAfter(_limits.IdleTimeout);
                packet = await PacketStream.ReadAsync(stream, idle.Token).ConfigureAwait(false);
            }

            if (packet is null)
            {
                break;
            }

            // After a wrong packet nothing on the connection can be trusted (RFC 6613 section 2.6.4).
            var received = ReceivedRequest.Open(packet, options.Secret, options.MessageAuthenticator);
            if (!Takes(service, received.Request.Code))
            {
                room.Release();
                continue;
            }

            work.Run(async token =>
            {
                try
                {
                    if (await AnswerAsync(peer, received, options.Secret, service, token).ConfigureAwait(false) is { } answer)
                    {
                        await WriteAsync(answer, token).ConfigureAwait(false);
                    }
                }
                finally
                {
                    room.Release();
                }
            });
        }

        // The client may close its side and still wait for the answers.
        await work.WhenAllAsync().ConfigureAwait(false);

        async Task WriteAsync(byte[] answer, CancellationToken token)
        {
            await writing.WaitAsync(token).ConfigureAwait(false);
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(_limits.IdleTimeout);
                await PacketStream.WriteAsync(stream, answer, timeout.Token).ConfigureAwait(false);
            }
            catch
            {
                // Half a packet may be out: no other may follow it.
                await broken.CancelAsync().ConfigureAwait(false);
                throw;
            }
            finally
            {
                writing.Release();
            }
        }
    }

    /// <summary>A client that asks again sends the same three.</summary>
    private readonly record struct Key(IPEndPoint Address, byte Identifier, UInt128 Authenticator);

    /// <summary>Tasks that end with their owner.</summary>
    private sealed class Work(CancellationToken cancellationToken) : IAsyncDisposable
    {
        private readonly CancellationTokenSource _ending =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        private readonly ConcurrentDictionary<long, Task> _tasks = new();
        private long _last;
        private int _count;

        public int Count => Volatile.Read(ref _count);

        /// <summary>An exception of <paramref name="run"/> is lost: it has to tell of it.</summary>
        public void Run(Func<CancellationToken, Task> run)
        {
            Interlocked.Increment(ref _count);
            var number = ++_last;
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _tasks[number] = RunAsync();
            start.SetResult();

            async Task RunAsync()
            {
                await start.Task.ConfigureAwait(false);
                try
                {
                    await run(_ending.Token).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // It is canceled, or its connection is broken.
                }
                finally
                {
                    Interlocked.Decrement(ref _count);
                    _tasks.TryRemove(number, out _);
                }
            }
        }

        public Task WhenAllAsync() => Task.WhenAll(_tasks.Values);

        public async ValueTask DisposeAsync()
        {
            await _ending.CancelAsync().ConfigureAwait(false);
            await WhenAllAsync().ConfigureAwait(false);
            _ending.Dispose();
        }
    }

    /// <summary>Answers of the last seconds: 16 MiB at most.</summary>
    private sealed class Remembered(TimeSpan maxAge)
    {
        private const int Max = 4096;

        /// <summary>Null while the handler works on it.</summary>
        private readonly Dictionary<Key, byte[]?> _answers = [];

        /// <summary>The answered ones, in the order of their time.</summary>
        private readonly Queue<(long Time, Key Key)> _order = new();

        public bool TryGet(Key key, out byte[]? answer)
        {
            lock (_answers)
            {
                while (_order.TryPeek(out var first)
                    && (Stopwatch.GetElapsedTime(first.Time) >= maxAge || _order.Count > Max))
                {
                    _answers.Remove(first.Key);
                    _order.Dequeue();
                }

                return _answers.TryGetValue(key, out answer);
            }
        }

        public void Start(Key key)
        {
            lock (_answers)
            {
                _answers[key] = null;
            }
        }

        /// <summary>Without an answer, the next time may go better.</summary>
        public void End(Key key, byte[]? answer)
        {
            lock (_answers)
            {
                if (answer is null)
                {
                    _answers.Remove(key);
                }
                else
                {
                    _answers[key] = answer;
                    _order.Enqueue((Stopwatch.GetTimestamp(), key));
                }
            }
        }
    }
}
