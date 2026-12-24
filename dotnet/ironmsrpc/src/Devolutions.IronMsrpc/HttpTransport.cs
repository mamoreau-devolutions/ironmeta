using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc;

/// <summary>
/// <c>ncacn_http</c>, RPC over HTTP (MS-RPCH). Version 2 makes a virtual connection of an IN channel and an OUT channel, on
/// a connection each, through an RPC proxy (<see cref="ConnectProxyAsync"/>) or straight to the server, the client then
/// playing the part of the proxy (<see cref="ConnectDirectAsync"/>). Version 1 (<see cref="ConnectV1Async"/>) is plain RPC
/// after a banner.
/// </summary>
/// <remarks>
/// <para>Bind on it with <see cref="RpcClient.BindAsync"/> and <see cref="RpcConnectionOptions.CreateBinder"/>.</para>
/// <para>
/// A channel through a proxy is an HTTP request with a content length, and is replaced when that is used up (recycling): the
/// IN channel by the client, the OUT channel when the proxy asks. Receiving must go on while sending, as
/// <see cref="RpcClient"/> does, since the proxy answers for the IN channel on the OUT channel.
/// </para>
/// </remarks>
public sealed class HttpTransport : IRpcTransport
{
    /// <summary>The receive window of the OUT channel.</summary>
    private const uint ReceiveWindowSize = 0x1_0000;
    private const uint ChannelLifetime = 0x4000_0000;

    /// <summary>In milliseconds, as the keep-alive interval.</summary>
    private const uint ConnectionTimeout = 120_000;
    private const uint Keepalive = 300_000;

    /// <summary>How long a server may take that got no acknowledgment.</summary>
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    /// <summary>What an IN channel keeps for the PDU that ends it, and the acknowledgments sent meanwhile.</summary>
    private const long InReserve = 4096;

    private static readonly byte[] LegacyServerResponse = "ncacn_http/1.0"u8.ToArray();

    private readonly CancellationTokenSource _closing = new();

    /// <summary>The proxy and the cookie of the virtual connection; null for a direct one, which cannot recycle.</summary>
    private readonly HttpProxyOptions? _proxy;
    private readonly Guid _connection;
    private readonly SendWindow _inWindow;

    /// <summary>Guards the connections, which <see cref="DisposeAsync"/> closes: those of the channels and older ones.</summary>
    private readonly HashSet<Stream> _connections;

    /// <summary>Held to send an RPC PDU, also while it waits for room in the window, so that they go in order.</summary>
    private readonly SemaphoreSlim _sending = new(1, 1);

    /// <summary>
    /// Held for the whole recycling of the IN channel, and from the room that a PDU takes in the window of the channel to its
    /// writing. Not while a PDU waits for room: the proxy may be waiting itself for an acknowledgment that only the successor
    /// of a channel that is used up can carry. Guards the cookie of the channel. Taken after <see cref="_sending"/>.
    /// </summary>
    private readonly SemaphoreSlim _recycling = new(1, 1);

    /// <summary>Held to write on the IN channel. Guards the four fields after it.</summary>
    private readonly SemaphoreSlim _writingIn = new(1, 1);
    private Stream _in;
    private Stream? _inPredecessor;
    private long _inRemaining = long.MaxValue;
    private byte[]? _deferredAcknowledgment;
    private Guid _inCookie;

    /// <summary>The receiver found the IN channel nearly used up, and the recycling has not begun.</summary>
    private int _recyclingAsked;

    /// <summary>Why the recycling that nobody waited for failed: the virtual connection ended with it.</summary>
    private Exception? _recyclingFailure;

    /// <summary>Completes with the receive window of the successor of the IN channel, when the proxy took it.</summary>
    private TaskCompletionSource<uint?>? _inAnswer;

    /// <summary>Since when the receiver waits for a PDU, in milliseconds; 0 while nobody receives.</summary>
    private long _receivingSince;

    // Of the receiver only.
    private Stream _out;
    private ReceiveWindow _outWindow;
    private OutSuccessor? _successor;

    /// <summary>
    /// Why the acknowledgments can no longer go: the server may have closed the connection after its last answers, which are
    /// still received.
    /// </summary>
    private IOException? _acknowledgmentFailure;
    private int _recycledIn;
    private int _recycledOut;

    private HttpTransport(
        HttpProxyOptions? proxy,
        Guid connection,
        Stream inChannel,
        Stream outChannel,
        SendWindow inWindow,
        Guid inCookie,
        Guid outCookie)
    {
        _proxy = proxy;
        _connection = connection;
        _in = inChannel;
        _out = outChannel;
        _inWindow = inWindow;
        _inCookie = inCookie;
        _outWindow = new ReceiveWindow(outCookie, ReceiveWindowSize);
        _connections = [inChannel, outChannel];
    }

    /// <summary>Where the recycling of the OUT channel stands.</summary>
    private enum OutState
    {
        /// <summary>Waiting for OUT_R1/A6 or OUT_R2/A6.</summary>
        A6,

        /// <summary>Waiting for OUT_R1/A10.</summary>
        A10,

        /// <summary>Waiting for OUT_R2/B3.</summary>
        B3,
    }

    /// <summary>How many times each channel was recycled.</summary>
    internal (int In, int Out) Recycled => (_recycledIn, _recycledOut);

    /// <summary>Opens a virtual connection through an RPC proxy.</summary>
    /// <exception cref="HttpRequestException">The proxy refused: see its status code.</exception>
    /// <exception cref="TimeoutException">It took longer than <see cref="HttpProxyOptions.Timeout"/>.</exception>
    public static async Task<HttpTransport> ConnectProxyAsync(
        HttpProxyOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        options = options.WithCapturedUser();
        return await WithTimeoutAsync(
            token => OpenAsync(options, token),
            options.Timeout,
            "the RPC proxy did not open the virtual connection in time",
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Opens a virtual connection straight to the <c>ncacn_http</c> endpoint of a server, such as port 593.
    /// </summary>
    public static async Task<HttpTransport> ConnectDirectAsync(
        string host, int port, IStreamConnector? connector = null, CancellationToken cancellationToken = default)
    {
        connector ??= TcpStreamConnector.Instance;
        Guid connection = Guid.NewGuid(), inCookie = Guid.NewGuid(), outCookie = Guid.NewGuid();
        Stream? outChannel = null, inChannel = null;
        try
        {
            outChannel = (await connector.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false)).Stream;
            inChannel = (await connector.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false)).Stream;
            await ReadLegacyResponseAsync(outChannel, cancellationToken).ConfigureAwait(false);
            await ReadLegacyResponseAsync(inChannel, cancellationToken).ConfigureAwait(false);
            await SendAsync(
                outChannel,
                RtsPdu.ConnA2(connection, outCookie, ChannelLifetime, ReceiveWindowSize).Encode(),
                cancellationToken).ConfigureAwait(false);
            var b2 = RtsPdu.ConnB2(
                connection, inCookie, ReceiveWindowSize, ConnectionTimeout, Guid.NewGuid(), LocalAddress(inChannel));
            await SendAsync(inChannel, b2.Encode(), cancellationToken).ConfigureAwait(false);
            var c1 = await ReadRtsAsync(outChannel, "CONN/C1", cancellationToken).ConfigureAwait(false);
            if (c1.Commands.Count != 3)
            {
                throw new WireFormatException("an unexpected RTS PDU instead of CONN/C1");
            }

            // The server answers with its receive window, then acknowledges on the same connection what it receives there.
            var b3 = await ReadRtsAsync(inChannel, "CONN/B3", cancellationToken).ConfigureAwait(false);
            var window = new SendWindow(inCookie, WindowOf(b3) ?? ReceiveWindowSize);
            _ = ReadInAsync(window, inChannel);
            return new HttpTransport(null, connection, inChannel, outChannel, window, inCookie, outCookie);
        }
        catch
        {
            await CloseAsync(outChannel).ConfigureAwait(false);
            await CloseAsync(inChannel).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// RPC over HTTP v1 straight to the <c>ncacn_http</c> endpoint of a server: plain RPC after the banner of the server.
    /// </summary>
    public static async Task<StreamTransport> ConnectV1Async(
        string host, int port, IStreamConnector? connector = null, CancellationToken cancellationToken = default)
    {
        connector ??= TcpStreamConnector.Instance;
        var stream = (await connector.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false)).Stream;
        try
        {
            await ReadLegacyResponseAsync(stream, cancellationToken).ConfigureAwait(false);
            return new StreamTransport(stream);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <inheritdoc/>
    public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        byte[]? pdu = null;
        Volatile.Write(ref _receivingSince, Math.Max(1, Environment.TickCount64));
        try
        {
            pdu = await ReceivePduAsync(cancellationToken).ConfigureAwait(false);
            return pdu;
        }
        catch (Exception) when (Volatile.Read(ref _recyclingFailure) is { } failure)
        {
            throw new IOException("the IN channel to the RPC proxy could not be recycled", failure);
        }
        finally
        {
            Volatile.Write(ref _receivingSince, 0);
            if (pdu is null)
            {
                EndReceiving();
            }
        }
    }

    /// <inheritdoc/>
    public async ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
    {
        await _sending.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var deadline = _inWindow.Deadline();
            while (true)
            {
                Task changed;
                await _recycling.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    if (await IsInUsedUpAsync(pdu.Length + InReserve, cancellationToken).ConfigureAwait(false))
                    {
                        await RecycleInAsync(cancellationToken).ConfigureAwait(false);
                    }

                    if (_inWindow.TryReserve(pdu.Length, deadline, out changed))
                    {
                        await SendInAsync(pdu, cancellationToken).ConfigureAwait(false);
                        return;
                    }
                }
                finally
                {
                    _recycling.Release();
                }

                await SendWindow.WaitAsync(changed, deadline, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _sending.Release();
        }
    }

    /// <inheritdoc/>
    public async ValueTask<bool> EndSendingAsync(CancellationToken cancellationToken = default)
    {
        await _writingIn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await LastWrites.EndWritingAsync(_in, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writingIn.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        Stream[] connections;
        lock (_connections)
        {
            if (_closing.IsCancellationRequested)
            {
                return;
            }

            _closing.Cancel();
            connections = [.. _connections];
            _connections.Clear();
        }

        EndReceiving();
        foreach (var connection in connections)
        {
            await CloseAsync(connection).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Nobody reads the OUT channel any more, on which the acknowledgments for the IN channel and the answers to its recycling
    /// come: who waits for one fails.
    /// </summary>
    private void EndReceiving()
    {
        _inWindow.Close();
        Volatile.Read(ref _inAnswer)?.TrySetException(
            new IOException("the OUT channel ended during the recycling of the IN channel"));
    }

    private static async Task<HttpTransport> OpenAsync(HttpProxyOptions options, CancellationToken cancellationToken)
    {
        Guid connection = Guid.NewGuid(), inCookie = Guid.NewGuid(), outCookie = Guid.NewGuid();
        Stream? outChannel = null, inChannel = null;
        try
        {
            (outChannel, var outOptions) = await options.OpenAsync("RPC_OUT_DATA", cancellationToken).ConfigureAwait(false);
            (inChannel, var inOptions) = await options.OpenAsync("RPC_IN_DATA", cancellationToken).ConfigureAwait(false);
            var a1 = RtsPdu.ConnA1(connection, outCookie, ReceiveWindowSize).Encode();
            await SendAsync(
                outChannel,
                (byte[])[.. outOptions.Request("RPC_OUT_DATA", (uint)a1.Length), .. a1],
                cancellationToken).ConfigureAwait(false);
            var b1 = RtsPdu.ConnB1(connection, inCookie, options.ChannelLifetime, Keepalive, Guid.NewGuid()).Encode();
            await SendAsync(
                inChannel,
                (byte[])[.. inOptions.Request("RPC_IN_DATA", options.ChannelLifetime), .. b1],
                cancellationToken).ConfigureAwait(false);

            await ReadResponseAsync(outChannel, cancellationToken).ConfigureAwait(false);
            _ = await ReadRtsAsync(outChannel, "CONN/A3", cancellationToken).ConfigureAwait(false);
            var c2 = await ReadRtsAsync(outChannel, "CONN/C2", cancellationToken).ConfigureAwait(false);
            if (c2.Commands.Count != 3)
            {
                throw new WireFormatException("an unexpected RTS PDU instead of CONN/C2");
            }

            var window = new SendWindow(inCookie, WindowOf(c2) ?? ReceiveWindowSize);
            var transport = new HttpTransport(options, connection, inChannel, outChannel, window, inCookie, outCookie)
            {
                _inRemaining = options.ChannelLifetime - b1.Length,
            };
            _ = DrainAsync(inChannel);
            return transport;
        }
        catch
        {
            await CloseAsync(outChannel).ConfigureAwait(false);
            await CloseAsync(inChannel).ConfigureAwait(false);
            throw;
        }
    }

    private static async Task SendAsync(
        Stream stream, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task ReadLegacyResponseAsync(Stream stream, CancellationToken cancellationToken)
    {
        var banner = new byte[LegacyServerResponse.Length];
        await stream.ReadExactlyAsync(banner, cancellationToken).ConfigureAwait(false);
        if (!banner.AsSpan().SequenceEqual(LegacyServerResponse))
        {
            throw new WireFormatException("the server did not send the banner of ncacn_http");
        }
    }

    /// <summary>Reads the head of the response of the proxy, which must be a success.</summary>
    private static async Task ReadResponseAsync(Stream stream, CancellationToken cancellationToken)
    {
        var head = await HttpHead.ReadAsync(stream, cancellationToken).ConfigureAwait(false)
            ?? throw new EndOfStreamException("the RPC proxy closed the connection without an answer");
        if (head.Status != 200)
        {
            throw new HttpRequestException(
                $"the RPC proxy answered with status {head.Status}", null, (HttpStatusCode)head.Status);
        }
    }

    /// <summary>Reads an RTS PDU, and skips pings and acknowledgments.</summary>
    private static async Task<RtsPdu> ReadRtsAsync(Stream stream, string expected, CancellationToken cancellationToken)
    {
        while (true)
        {
            var pdu = await StreamTransport.ReadPduAsync(stream, cancellationToken).ConfigureAwait(false)
                ?? throw new EndOfStreamException($"the connection ended before {expected}");
            if (!RtsPdu.IsRts(pdu))
            {
                throw new WireFormatException($"an RPC PDU instead of {expected}");
            }

            var rts = RtsPdu.Decode(pdu);
            if ((rts.Flags & (RtsFlags.Ping | RtsFlags.OtherCommand)) == 0)
            {
                return rts;
            }
        }
    }

    private static uint? WindowOf(RtsPdu rts) => rts.Find<RtsCommand.ReceiveWindowSize>()?.Bytes;

    private static IPAddress LocalAddress(Stream stream) =>
        stream is NetworkStream { Socket.LocalEndPoint: IPEndPoint { Address: var address } }
            ? address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address
            : IPAddress.Any;

    /// <summary>Drops what the proxy sends on an IN channel, only on errors, so that it does not fill up.</summary>
    private static Task DrainAsync(Stream stream) =>
        LastWrites.DropAsync(stream, null, static () => { }, CancellationToken.None);

    /// <summary>
    /// Takes the acknowledgments of a server on the IN channel. What comes after something else than a PDU is read all the same,
    /// as the connection would be reset otherwise.
    /// </summary>
    private static async Task ReadInAsync(SendWindow window, Stream stream)
    {
        await window.ReadAcknowledgmentsAsync(stream).ConfigureAwait(false);
        await LastWrites.DropAsync(stream, null, static () => { }, CancellationToken.None).ConfigureAwait(false);
    }

    private static async ValueTask CloseAsync(Stream? stream)
    {
        if (stream is null)
        {
            return;
        }

        try
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
        catch (IOException)
        {
            // It was broken already.
        }
    }

    private static async Task<T> WithTimeoutAsync<T>(
        Func<CancellationToken, Task<T>> action, TimeSpan timeout, string failure, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        try
        {
            return await action(limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(failure, e);
        }
    }

    private async Task<byte[]?> ReceivePduAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            // While the OUT channel recycles, the proxy owes the next step.
            var pdu = _acknowledgmentFailure is not null
                ? await ReceiveUnacknowledgedAsync(cancellationToken).ConfigureAwait(false)
                : _successor is null
                ? await StreamTransport.ReadPduAsync(_out, cancellationToken).ConfigureAwait(false)
                : await WithTimeoutAsync(
                    token => StreamTransport.ReadPduAsync(_out, token).AsTask(),
                    _proxy!.RecycleTimeout,
                    "the RPC proxy did not go on with the recycling of the OUT channel",
                    cancellationToken).ConfigureAwait(false);
            if (pdu is null)
            {
                return null;
            }

            if (!RtsPdu.IsRts(pdu))
            {
                if (_outWindow.Consume(pdu.Length) is { } ack && _acknowledgmentFailure is null)
                {
                    try
                    {
                        await AcknowledgeAsync(ack, cancellationToken).ConfigureAwait(false);
                    }
                    catch (IOException e)
                    {
                        _acknowledgmentFailure = e;
                    }
                }

                return pdu;
            }

            var rts = RtsPdu.Decode(pdu);
            if (!_inWindow.Acknowledge(rts))
            {
                await RecycleAsync(rts, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Receives without the acknowledgments: a server that is still there would wait for them.</summary>
    private async Task<byte[]?> ReceiveUnacknowledgedAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await WithTimeoutAsync(
                token => StreamTransport.ReadPduAsync(_out, token).AsTask(),
                _proxy?.RecycleTimeout ?? DefaultTimeout,
                "the server went silent",
                cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            throw new IOException("the OUT channel can no longer be acknowledged", _acknowledgmentFailure);
        }
    }

    private async Task AcknowledgeAsync(RtsCommand.FlowControlAck ack, CancellationToken cancellationToken)
    {
        if (_proxy is null)
        {
            // Straight to the server. Nothing else is written on the OUT connection.
            await SendAsync(_out, RtsPdu.Acknowledge(ack).Encode(), cancellationToken).ConfigureAwait(false);
            return;
        }

        var pdu = RtsPdu.AcknowledgeTo(RtsDestination.OutProxy, ack).Encode();
        await _writingIn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_inRemaining >= InReserve / 2)
            {
                await WriteInAsync(pdu, cancellationToken).ConfigureAwait(false);
                return;
            }

            // Kept for the successor. It counts everything received, so it stands for those before it, and the proxy sends no
            // more than the window until it comes, however long the successor takes.
            _deferredAcknowledgment = pdu;
        }
        finally
        {
            _writingIn.Release();
        }

        // On its own, since the receiver has to read the answer of the proxy.
        if (Interlocked.Exchange(ref _recyclingAsked, 1) == 0)
        {
            _ = Task.Run(RecycleIdleInAsync, CancellationToken.None);
        }
    }

    /// <summary>A step of the recycling of a channel, which the proxy sent on the OUT channel (MS-RPCH 3.2.2.5).</summary>
    private async Task RecycleAsync(RtsPdu rts, CancellationToken cancellationToken)
    {
        var isToClient = rts.Commands is [RtsCommand.Destination { Value: RtsDestination.Client }, ..];
        var hasAnce = rts.Find<RtsCommand.Ance>() is not null;
        var count = rts.Commands.Count;
        switch (rts.Flags)
        {
            case RtsFlags.RecycleChannel when isToClient:
                await StartOutSuccessorAsync(cancellationToken).ConfigureAwait(false);
                break;
            case RtsFlags.OutChannel when isToClient:
                await SendInAsync(RtsPdu.OutR1A7(Expect(OutState.A6, "OUT_R1/A6").Cookie).Encode(), cancellationToken)
                    .ConfigureAwait(false);
                _successor!.State = OutState.A10;
                break;
            case RtsFlags.None when isToClient && hasAnce:
                await SendInAsync(RtsPdu.OutR2A7(Expect(OutState.A6, "OUT_R2/A6").Cookie).Encode(), cancellationToken)
                    .ConfigureAwait(false);
                await SendAsync(_successor!.Stream, RtsPdu.OutR2C1().Encode(), cancellationToken).ConfigureAwait(false);
                _successor.State = OutState.B3;
                break;
            case RtsFlags.None when isToClient && (count is 1 or 4):
                // IN_R1/A4 or IN_R2/A4.
                if (Interlocked.Exchange(ref _inAnswer, null) is not { } answer)
                {
                    throw new WireFormatException("IN_R1/A4 without a recycling of the IN channel");
                }

                answer.TrySetResult(WindowOf(rts));
                break;
            case RtsFlags.None when hasAnce && count == 1:
                var successor = Expect(OutState.A10, "OUT_R1/A10");
                await SendAsync(successor.Stream, RtsPdu.OutR1A10().Encode(), cancellationToken).ConfigureAwait(false);
                await SwitchOutAsync(successor, cancellationToken).ConfigureAwait(false);
                break;
            case RtsFlags.Eof when hasAnce && count == 1:
                await SwitchOutAsync(Expect(OutState.B3, "OUT_R2/B3"), cancellationToken).ConfigureAwait(false);
                break;
            case var flags when flags.HasFlag(RtsFlags.RecycleChannel):
                throw new WireFormatException("an unexpected RTS PDU about the recycling of a channel");
            default:
                // A ping, or something of no concern.
                break;
        }
    }

    private OutSuccessor Expect(OutState state, string pdu) =>
        _successor is { } successor && successor.State == state
            ? successor
            : throw new WireFormatException($"{pdu} out of the sequence of the recycling of the OUT channel");

    /// <summary>OUT_R1/A2: the proxy asks for a new OUT channel. Answers OUT_R1/A3 on it.</summary>
    private async Task StartOutSuccessorAsync(CancellationToken cancellationToken)
    {
        if (_proxy is null || _successor is not null)
        {
            throw new WireFormatException("OUT_R1/A2 on a direct connection, or during a recycling of the OUT channel");
        }

        var cookie = Guid.NewGuid();
        var (stream, options) = await OpenChannelAsync("RPC_OUT_DATA", cancellationToken).ConfigureAwait(false);

        // The body of the request is OUT_R1/A3, then OUT_R1/A11 or OUT_R2/C1, of the same length.
        var a3 = RtsPdu.OutR1A3(_connection, _outWindow.Cookie, cookie, ReceiveWindowSize).Encode();
        var length = a3.Length + RtsPdu.OutR1A10().Encode().Length;
        await SendAsync(stream, (byte[])[.. options.Request("RPC_OUT_DATA", (uint)length), .. a3], cancellationToken)
            .ConfigureAwait(false);
        _successor = new OutSuccessor(cookie, stream);
    }

    private async Task SwitchOutAsync(OutSuccessor successor, CancellationToken cancellationToken)
    {
        await WithTimeoutAsync(
            async token =>
            {
                await ReadResponseAsync(successor.Stream, token).ConfigureAwait(false);
                return true;
            },
            _proxy!.RecycleTimeout,
            "the RPC proxy did not answer the successor of the OUT channel",
            cancellationToken).ConfigureAwait(false);
        var predecessor = _out;
        _out = successor.Stream;
        _outWindow = new ReceiveWindow(successor.Cookie, ReceiveWindowSize);
        _successor = null;
        _recycledOut++;
        await ForgetAsync(predecessor).ConfigureAwait(false);
    }

    /// <summary>Recycles the IN channel that acknowledgments have used up while nothing was sent.</summary>
    private async Task RecycleIdleInAsync()
    {
        try
        {
            await _recycling.WaitAsync(_closing.Token).ConfigureAwait(false);
            try
            {
                // From here on, a new demand waits for this one and looks again.
                Volatile.Write(ref _recyclingAsked, 0);
                if (await IsInUsedUpAsync(InReserve, _closing.Token).ConfigureAwait(false))
                {
                    await RecycleInAsync(_closing.Token).ConfigureAwait(false);
                }
            }
            finally
            {
                _recycling.Release();
            }
        }
        catch (Exception e)
        {
            // The next one to send learns it, and so does the receiver: without the acknowledgments, the rest of the responses
            // would come one window at a time, each after a long wait.
            _inWindow.Close();

            // Another recycling may have been asked for during this one, and fails because of it.
            Interlocked.CompareExchange(ref _recyclingFailure, e, null);
            Stream[] connections;
            lock (_connections)
            {
                connections = [.. _connections];
            }

            foreach (var connection in connections)
            {
                await CloseAsync(connection).ConfigureAwait(false);
            }
        }
    }

    private async Task<bool> IsInUsedUpAsync(long needed, CancellationToken cancellationToken)
    {
        await _writingIn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return _inRemaining < needed;
        }
        finally
        {
            _writingIn.Release();
        }
    }

    /// <summary>
    /// Replaces the IN channel (MS-RPCH 3.2.2.5.12): IN_R1/A1 on the successor, then, once the proxy answers IN_R1/A4 on the
    /// OUT channel, IN_R1/A5 as the last PDU of the predecessor. The caller holds <see cref="_recycling"/>.
    /// </summary>
    private async Task RecycleInAsync(CancellationToken cancellationToken)
    {
        var proxy = _proxy!;
        var cookie = Guid.NewGuid();
        var (stream, options) = await OpenChannelAsync("RPC_IN_DATA", cancellationToken).ConfigureAwait(false);
        var answer = new TaskCompletionSource<uint?>(TaskCreationOptions.RunContinuationsAsynchronously);
        Volatile.Write(ref _inAnswer, answer);
        if (_inWindow.IsClosed)
        {
            // Nobody reads the OUT channel any more, and would complete it.
            throw new IOException("the OUT channel ended: the IN channel cannot be recycled");
        }

        var a1 = RtsPdu.InR1A1(_connection, _inCookie, cookie).Encode();
        await SendAsync(stream, (byte[])[.. options.Request("RPC_IN_DATA", proxy.ChannelLifetime), .. a1], cancellationToken)
            .ConfigureAwait(false);
        _ = DrainAsync(stream);
        var window = await AnswerAsync(answer.Task, proxy.RecycleTimeout, cancellationToken).ConfigureAwait(false);

        Stream? older;
        await _writingIn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await WriteInAsync(RtsPdu.InR1A5(cookie).Encode(), cancellationToken).ConfigureAwait(false);

            // The proxy closes the predecessor once it has read it whole. It stays open until the next recycling for that.
            (older, _inPredecessor, _in) = (_inPredecessor, _in, stream);
            _inRemaining = proxy.ChannelLifetime - a1.Length;
            if (_deferredAcknowledgment is { } ack)
            {
                _deferredAcknowledgment = null;
                await WriteInAsync(ack, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _writingIn.Release();
        }

        _inCookie = cookie;
        _inWindow.Reset(cookie, window);
        _recycledIn++;
        if (older is not null)
        {
            await ForgetAsync(older).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Waits for IN_R1/A4, which the receiver takes from the OUT channel. The time during which nobody receives does not count:
    /// the answer may have come, behind a response that its caller takes its time with.
    /// </summary>
    private async Task<uint?> AnswerAsync(Task<uint?> answer, TimeSpan limit, CancellationToken cancellationToken)
    {
        var start = Environment.TickCount64;
        var left = limit;
        while (true)
        {
            try
            {
                return await answer.WaitAsync(left, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                var since = Volatile.Read(ref _receivingSince);
                left = since == 0
                    ? limit
                    : limit - TimeSpan.FromMilliseconds(Environment.TickCount64 - Math.Max(start, since));
                if (left <= TimeSpan.Zero)
                {
                    throw new TimeoutException("the RPC proxy did not answer the recycling of the IN channel");
                }
            }
        }
    }

    private async Task SendInAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken)
    {
        await _writingIn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await WriteInAsync(pdu, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writingIn.Release();
        }
    }

    /// <summary>Writes on the IN channel. The caller holds <see cref="_writingIn"/>.</summary>
    private async Task WriteInAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken)
    {
        if (pdu.Length > _inRemaining)
        {
            throw new IOException("the content length of the IN channel is used up");
        }

        if (_proxy is not null)
        {
            _inRemaining -= pdu.Length;
        }

        await SendAsync(_in, pdu, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Opens a connection for the successor of a channel.</summary>
    private async Task<ProxyChannel> OpenChannelAsync(string method, CancellationToken cancellationToken)
    {
        using var closing = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closing.Token);
        var channel = await WithTimeoutAsync(
            token => _proxy!.OpenAsync(method, token),
            _proxy!.RecycleTimeout,
            "the successor of a channel to the RPC proxy did not open in time",
            closing.Token).ConfigureAwait(false);
        bool closed;
        lock (_connections)
        {
            closed = _closing.IsCancellationRequested;
            if (!closed)
            {
                _connections.Add(channel.Stream);
            }
        }

        if (closed)
        {
            await CloseAsync(channel.Stream).ConfigureAwait(false);
            throw new ObjectDisposedException(nameof(HttpTransport));
        }

        return channel;
    }

    private async Task ForgetAsync(Stream stream)
    {
        lock (_connections)
        {
            _connections.Remove(stream);
        }

        await CloseAsync(stream).ConfigureAwait(false);
    }

    /// <summary>The successor of the OUT channel, while it is set up.</summary>
    private sealed class OutSuccessor(Guid cookie, Stream stream)
    {
        public Guid Cookie { get; } = cookie;

        public Stream Stream { get; } = stream;

        public OutState State { get; set; } = OutState.A6;
    }
}
