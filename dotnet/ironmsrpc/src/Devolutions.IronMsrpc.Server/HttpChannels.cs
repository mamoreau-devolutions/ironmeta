using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>What the two sides that take HTTP channels share.</summary>
internal static class HttpWire
{
    /// <summary>The receive window of an IN channel.</summary>
    public const uint ReceiveWindow = 0x1_0000;

    /// <summary>In milliseconds.</summary>
    public const uint ConnectionTimeout = 120_000;

    public static readonly byte[] LegacyServerResponse = "ncacn_http/1.0"u8.ToArray();

    public static IReadOnlyList<Guid> Cookies(RtsPdu rts) =>
        [.. rts.Commands.OfType<RtsCommand.Cookie>().Select(cookie => cookie.Value)];

    public static uint? Window(RtsPdu rts) => rts.Find<RtsCommand.ReceiveWindowSize>()?.Bytes;

    /// <summary>CONN/C1 or CONN/C2.</summary>
    public static RtsPdu Opened(uint version) => new(
        RtsFlags.None,
        new RtsCommand.Version(version),
        new RtsCommand.ReceiveWindowSize(ReceiveWindow),
        new RtsCommand.ConnectionTimeout(ConnectionTimeout));

    public static async Task WriteAsync(Stream stream, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads the RTS PDU that opens a channel.</summary>
    public static async Task<RtsPdu> ReadFirstAsync(Stream stream, CancellationToken cancellationToken)
    {
        var pdu = await StreamTransport.ReadPduAsync(stream, cancellationToken).ConfigureAwait(false)
            ?? throw new EndOfStreamException("the connection ended before the first RTS PDU of its channel");
        return RtsPdu.IsRts(pdu)
            ? RtsPdu.Decode(pdu)
            : throw new WireFormatException("an HTTP channel does not start with an RTS PDU");
    }

    /// <summary>Runs <paramref name="action"/> within a time limit of <paramref name="clock"/>.</summary>
    public static async Task<T> LimitAsync<T>(
        Func<CancellationToken, Task<T>> action,
        TimeSpan limit,
        TimeProvider clock,
        string failure,
        CancellationToken cancellationToken)
    {
        using var timer = new CancellationTokenSource(limit, clock);
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        try
        {
            return await action(source.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(failure, e);
        }
    }

    public static async ValueTask CloseAsync(Stream stream)
    {
        try
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
        catch (IOException)
        {
            // It was broken already.
        }
    }
}

/// <summary>
/// Pairs the channels of virtual connections by the cookie of the connection. A channel whose other half does not come in
/// time is closed: abandoned ones would otherwise fill the table, and shut every new client out.
/// </summary>
internal sealed class PendingChannels<T>(TimeSpan timeout, TimeProvider clock)
    where T : IAsyncDisposable
{
    private const int MaxPending = 1024;

    private readonly Dictionary<Guid, T> _waiting = [];

    public int Count
    {
        get
        {
            lock (_waiting)
            {
                return _waiting.Count;
            }
        }
    }

    /// <summary>
    /// The channel that waits under the same cookie; or null if <paramref name="channel"/> is the first, which then waits.
    /// </summary>
    public T? Pair(Guid connection, T channel)
    {
        lock (_waiting)
        {
            if (_waiting.Remove(connection, out var other))
            {
                return other;
            }

            if (_waiting.Count >= MaxPending)
            {
                throw new InvalidOperationException("too many half-open virtual connections over HTTP");
            }

            _waiting.Add(connection, channel);
        }

        _ = ExpireAsync(connection, channel);
        return default;
    }

    private async Task ExpireAsync(Guid connection, T channel)
    {
        await Task.Delay(timeout, clock).ConfigureAwait(false);
        lock (_waiting)
        {
            // The cookie may be that of another channel by now.
            if (!_waiting.TryGetValue(connection, out var waiting) || !ReferenceEquals(waiting, channel))
            {
                return;
            }

            _waiting.Remove(connection);
        }

        await channel.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>
/// The server side of <c>ncacn_http</c> (MS-RPCH): what an RPC server, or a proxy, does on its <c>ncacn_http</c> endpoint. A
/// client of version 2, or its RPC proxy, opens an OUT channel and an IN channel on a connection each, which are paired here.
/// Channels are not recycled.
/// </summary>
public sealed class HttpChannels
{
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(30);

    private readonly PendingChannels<Channel> _pending = new(HandshakeTimeout, TimeProvider.System);

    /// <summary>
    /// Takes a connection of version 1: plain RPC after a banner. With TLS, the stream should be a <see cref="TlsStream"/>, as for
    /// <see cref="StreamTransport"/>.
    /// </summary>
    public static async Task<StreamTransport> AcceptV1Async(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        await HttpWire.WriteAsync(stream, HttpWire.LegacyServerResponse, cancellationToken).ConfigureAwait(false);
        return new StreamTransport(stream);
    }

    /// <summary>
    /// Takes a connection accepted on the endpoint, which it then owns. Returns the virtual connection once both of its
    /// channels came, and null for the first one. The two come at the same time: call it for each connection concurrently. With
    /// TLS, the stream should be a <see cref="TlsStream"/>, as for <see cref="StreamTransport"/>.
    /// </summary>
    public async Task<IRpcTransport?> OfferAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        Channel? channel = null, other = null;
        try
        {
            await HttpWire.WriteAsync(stream, HttpWire.LegacyServerResponse, cancellationToken).ConfigureAwait(false);
            var rts = await HttpWire.LimitAsync(
                token => HttpWire.ReadFirstAsync(stream, token),
                HandshakeTimeout,
                TimeProvider.System,
                "no RTS PDU on the ncacn_http connection",
                cancellationToken).ConfigureAwait(false);
            var isOut = rts.Flags.HasFlag(RtsFlags.OutChannel);
            if (HttpWire.Cookies(rts) is not [var connection, var cookie, ..]
                || (!isOut && !rts.Flags.HasFlag(RtsFlags.InChannel)))
            {
                throw new WireFormatException("neither CONN/A2 nor CONN/B2 on the ncacn_http connection");
            }

            channel = new Channel(
                stream,
                isOut,
                rts.Find<RtsCommand.Version>()?.Value ?? RtsPdu.RtsVersion,
                cookie,
                HttpWire.Window(rts) ?? HttpWire.ReceiveWindow);
            other = _pending.Pair(connection, channel);
            if (other is null)
            {
                return null;
            }

            if (other.IsOut == isOut)
            {
                throw new WireFormatException("two HTTP channels of the same kind for a virtual connection");
            }

            var (outChannel, inChannel) = isOut ? (channel, other) : (other, channel);
            var version = Math.Min(RtsPdu.RtsVersion, Math.Min(channel.Version, other.Version));
            await HttpWire.WriteAsync(outChannel.Stream, HttpWire.Opened(version).Encode(), cancellationToken)
                .ConfigureAwait(false);
            var b3 = new RtsPdu(
                RtsFlags.None,
                new RtsCommand.ReceiveWindowSize(HttpWire.ReceiveWindow),
                new RtsCommand.Version(version));
            await HttpWire.WriteAsync(inChannel.Stream, b3.Encode(), cancellationToken).ConfigureAwait(false);
            return new Transport(inChannel, outChannel);
        }
        catch
        {
            await HttpWire.CloseAsync(stream).ConfigureAwait(false);
            if (other is not null)
            {
                await other.DisposeAsync().ConfigureAwait(false);
            }

            throw;
        }
    }

    private sealed record Channel(Stream Stream, bool IsOut, uint Version, Guid Cookie, uint Window) : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => HttpWire.CloseAsync(Stream);
    }

    /// <summary>The end of the server: it reads the IN channel and writes the OUT channel.</summary>
    private sealed class Transport : IRpcTransport
    {
        private readonly Stream _in;
        private readonly Stream _out;
        private readonly ReceiveWindow _inWindow;
        private readonly SendWindow _outWindow;
        private readonly CancellationTokenSource _outEnded = new();
        private volatile bool _isEnding;

        public Transport(Channel inChannel, Channel outChannel)
        {
            (_in, _out) = (inChannel.Stream, outChannel.Stream);
            _inWindow = new ReceiveWindow(inChannel.Cookie, HttpWire.ReceiveWindow);
            _outWindow = new SendWindow(outChannel.Cookie, outChannel.Window);
            _ = WatchOutAsync();
        }

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _outEnded.Token);
            while (true)
            {
                byte[]? pdu;
                try
                {
                    pdu = await StreamTransport.ReadPduAsync(_in, ending.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    return null;
                }

                if (pdu is null)
                {
                    return null;
                }

                if (!RtsPdu.IsRts(pdu))
                {
                    if (_inWindow.Consume(pdu.Length) is { } ack)
                    {
                        await HttpWire.WriteAsync(_in, RtsPdu.Acknowledge(ack).Encode(), cancellationToken)
                            .ConfigureAwait(false);
                    }

                    return pdu;
                }

                if (RtsPdu.Decode(pdu).Flags.HasFlag(RtsFlags.RecycleChannel))
                {
                    throw new WireFormatException("the client recycles the IN channel, which the server does not support");
                }
            }
        }

        public async ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
        {
            await _outWindow.ReserveAsync(pdu.Length, cancellationToken).ConfigureAwait(false);
            await HttpWire.WriteAsync(_out, pdu, cancellationToken).ConfigureAwait(false);
        }

        public ValueTask<bool> EndSendingAsync(CancellationToken cancellationToken = default)
        {
            _isEnding = true;
            return new(LastWrites.EndWritingAsync(_out, cancellationToken));
        }

        public async ValueTask DisposeAsync()
        {
            _outWindow.Close();
            await HttpWire.CloseAsync(_out).ConfigureAwait(false);
            await HttpWire.CloseAsync(_in).ConfigureAwait(false);
        }

        /// <summary>
        /// The client only acknowledges on the OUT connection. Its end is that of the virtual connection (MS-RPCH 3.2.5.5.13).
        /// </summary>
        private async Task WatchOutAsync()
        {
            await _outWindow.ReadAcknowledgmentsAsync(_out).ConfigureAwait(false);
            if (_isEnding)
            {
                // It sent something else than a PDU, but the client is still there.
                await LastWrites.DropAsync(_out, null, static () => { }, CancellationToken.None).ConfigureAwait(false);
            }

            await _outEnded.CancelAsync().ConfigureAwait(false);
        }
    }
}
