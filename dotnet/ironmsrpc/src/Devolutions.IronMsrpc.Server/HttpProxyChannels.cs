using System.Globalization;
using System.Net;
using System.Text;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>What an RPC proxy on a TLS endpoint asks of its clients (Extended Protection).</summary>
public enum HttpChannelBinding
{
    /// <summary>It is not checked.</summary>
    None,

    /// <summary>A client that is bound to a channel must be bound to this one, as with "Accept" in IIS.</summary>
    WhenSupported,

    /// <summary>
    /// Every client must be bound to this channel, as with "Require" in IIS. When the security context cannot tell whether a
    /// client is, it is let in as with <see cref="WhenSupported"/>.
    /// </summary>
    Required,
}

/// <summary>How a proxy recycles channels. Clients take both.</summary>
public enum HttpChannelRecycling
{
    /// <summary>As when the successor reaches the same proxy (IN_R2, OUT_R2).</summary>
    SameProxy,

    /// <summary>As when it reaches another one of a farm (IN_R1, OUT_R1).</summary>
    OtherProxy,
}

/// <summary>The settings of <see cref="HttpProxyChannels"/>.</summary>
public sealed record HttpProxyChannelsOptions
{
    /// <summary>
    /// The accounts that clients authenticate with, by NTLM or SPNEGO, which need a <see cref="SecurityContextFactory"/>;
    /// null to let anyone in.
    /// </summary>
    public IReadOnlyList<NetworkCredential>? Accounts { get; init; }

    /// <summary>
    /// The service that Kerberos clients ask for, <c>HTTP/server.example.com</c>, as <see cref="RpcServerOptions.KerberosKey"/>.
    /// </summary>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <inheritdoc cref="RpcServerOptions.NetBiosDomainName"/>
    public string? NetBiosDomainName { get; init; }

    /// <inheritdoc cref="RpcServerOptions.NetBiosComputerName"/>
    public string? NetBiosComputerName { get; init; }

    /// <inheritdoc cref="NetBiosComputerName"/>
    public string? DnsDomainName { get; init; }

    /// <inheritdoc cref="NetBiosComputerName"/>
    public string? DnsComputerName { get; init; }

    /// <summary>Creates the security contexts, as <see cref="RpcServerOptions.SecurityContextFactory"/>.</summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    /// <summary>
    /// By default, <see cref="HttpChannelBinding.WhenSupported"/> with a <see cref="ServerCertificate"/>: otherwise a login made
    /// for another server could be relayed to this one.
    /// </summary>
    public HttpChannelBinding? ChannelBinding { get; init; }

    /// <summary>The certificate of the TLS endpoint in DER, for <see cref="ChannelBinding"/>.</summary>
    public ReadOnlyMemory<byte> ServerCertificate { get; init; }

    /// <summary>
    /// How many bytes an OUT channel carries before it is recycled, as when the content length of the response of a real proxy
    /// is used up. Null for never.
    /// </summary>
    public long? OutChannelLifetime { get; init; }

    public HttpChannelRecycling Recycling { get; init; }

    /// <summary>How long a client may take for each step of a recycling.</summary>
    public TimeSpan RecycleTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>How long a client may take to send each request of a connection, and to open the other channel.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>For the tests of the time limits.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;
}

/// <summary>A virtual connection that a client opened through the proxy.</summary>
/// <param name="Transport">The PDUs of the client: received on the IN channel, sent on the OUT channel.</param>
/// <param name="Server">The server that the client asked for, in the URL.</param>
/// <param name="Port">Its <c>ncacn_http</c> port.</param>
/// <param name="User">Who the client authenticated as, on both channels.</param>
public sealed record ProxiedConnection(IRpcTransport Transport, string Server, int Port, string? User);

/// <summary>
/// The side of the client of an RPC proxy (MS-RPCH 3.2.3 and 3.2.4), which is <c>/rpc/rpcproxy.dll</c> in IIS. It
/// authenticates the connections of clients, answers their echo requests, and pairs their IN and OUT channels. What to do
/// with the PDUs is up to the caller: serve them, or forward them, with
/// <see cref="HttpTransport.ConnectDirectAsync"/> for example.
/// </summary>
public sealed class HttpProxyChannels
{
    private const int MaxRequests = 16;

    /// <summary>The longest body of an echo request (MS-RPCH 2.1.2.1.5). A longer one opens a channel.</summary>
    private const int MaxEchoBody = 0x10;
    private const int MaxLinger = 64 * 1024;

    private static readonly byte[] ChannelResponse = Encoding.ASCII.GetBytes(
        "HTTP/1.1 200 Success\r\nContent-Type: application/rpc\r\nContent-Length: 1073741824\r\n\r\n");

    private readonly HttpProxyChannelsOptions _options;
    private readonly byte[]? _binding;
    private readonly PendingChannels<Half> _pending;
    private readonly Dictionary<Guid, Transport> _open = [];
    private long _recycledIn;
    private long _recycledOut;

    public HttpProxyChannels(HttpProxyChannelsOptions? options = null)
    {
        _options = options ?? new HttpProxyChannelsOptions();
        _ = RpcServerOptions.FactoryFor(_options.Accounts, _options.KerberosKey, _options.SecurityContextFactory);
        _pending = new PendingChannels<Half>(_options.RequestTimeout, _options.Clock);
        var policy = _options.ChannelBinding
            ?? (_options.ServerCertificate.IsEmpty ? HttpChannelBinding.None : HttpChannelBinding.WhenSupported);
        if (policy != HttpChannelBinding.None)
        {
            _binding = ChannelBindings.TlsServerEndPoint(_options.ServerCertificate.Span);
        }
    }

    /// <summary>How many IN and OUT channels were recycled so far.</summary>
    public (long In, long Out) Recycled => (Interlocked.Read(ref _recycledIn), Interlocked.Read(ref _recycledOut));

    /// <summary>
    /// Takes a connection accepted on the HTTP endpoint, after TLS if any, which it then owns. With TLS, the stream should be a
    /// <see cref="TlsStream"/>, as for <see cref="StreamTransport"/>. Returns the virtual connection
    /// once both of its channels came, and null for the first one, and for the channels that replace others. Call it for each
    /// connection concurrently. It throws when it refuses a client, after it answered.
    /// </summary>
    public async Task<ProxiedConnection?> OfferAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        try
        {
            return await ServeAsync(stream, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await HttpWire.CloseAsync(stream).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>The method and the target of <c>RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1</c>; null if it is not
    /// such a request.</summary>
    internal static (bool IsOut, string Server, int Port)? ParseRequestLine(string line)
    {
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || parts[0] is not ("RPC_IN_DATA" or "RPC_OUT_DATA"))
        {
            return null;
        }

        var query = parts[1].IndexOf('?', StringComparison.Ordinal);
        var colon = parts[1].LastIndexOf(':');
        return query >= 0 && colon > query + 1
            && ushort.TryParse(parts[1].AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            ? (parts[0] == "RPC_OUT_DATA", parts[1][(query + 1)..colon], port)
            : null;
    }

    private static byte[] Unauthorized(params string[] challenges)
    {
        var headers = string.Concat(challenges.Select(challenge => $"WWW-Authenticate: {challenge}\r\n"));
        return Encoding.ASCII.GetBytes(
            $"HTTP/1.1 401 Unauthorized\r\nConnection: Keep-Alive\r\nContent-Length: 0\r\n{headers}\r\n");
    }

    /// <summary>The echo response (MS-RPCH 2.1.2.1.6), with the last token of the authentication if there is one.</summary>
    private static byte[] EchoResponse(string? challenge)
    {
        var echo = new RtsPdu(RtsFlags.Echo).Encode();
        var header = challenge is null ? "" : $"WWW-Authenticate: {challenge}\r\n";
        return
        [
            .. Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 Success\r\nConnection: Keep-Alive\r\nContent-Type: application/rpc\r\n"
                + $"Content-Length: {echo.Length}\r\n{header}\r\n"),
            .. echo,
        ];
    }

    /// <summary>
    /// Answers a client that is refused, then reads for a while what it still sends: closing with the body of its request
    /// unread would reset the connection, and the client could lose the answer.
    /// </summary>
    private static async Task<Exception> RefuseAsync(Stream stream, byte[] response, string reason)
    {
        using var linger = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        try
        {
            await HttpWire.WriteAsync(stream, response, linger.Token).ConfigureAwait(false);
            var buffer = new byte[4096];
            var total = 0;
            int read;
            while (total < MaxLinger && (read = await stream.ReadAsync(buffer, linger.Token).ConfigureAwait(false)) > 0)
            {
                total += read;
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // It is refused all the same.
        }

        return new UnauthorizedAccessException(reason);
    }

    private async Task<ProxiedConnection?> ServeAsync(Stream stream, CancellationToken cancellationToken)
    {
        ISecurityContext? context = null;
        ServerSecurityOptions? options = null;
        string? scheme = null, user = null, lastChallenge = null;
        var isAuthenticated = _options.Accounts is null;
        try
        {
            for (var request = 0; request < MaxRequests; request++)
            {
                var head = await WithinRequestAsync(
                    async token => await HttpHead.ReadAsync(stream, token).ConfigureAwait(false), cancellationToken)
                    .ConfigureAwait(false) ?? throw new EndOfStreamException("the client closed the connection to the proxy");
                if (ParseRequestLine(head.FirstLine) is not { } target)
                {
                    var response = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"u8.ToArray();
                    throw await RefuseAsync(stream, response, "not a request of RPC over HTTP").ConfigureAwait(false);
                }

                var isEcho = head.ContentLength() <= MaxEchoBody;
                if (!isAuthenticated)
                {
                    byte[] response;
                    var authorization = head.Authorization();
                    if (authorization is not { } sent)
                    {
                        response = Unauthorized("Negotiate", "NTLM");
                    }
                    else
                    {
                        if (context is null || !sent.Scheme.Equals(scheme, StringComparison.OrdinalIgnoreCase))
                        {
                            context?.Dispose();
                            context = null;
                            scheme = sent.Scheme;
                            options = OptionsFor(scheme) ?? throw await RefuseAsync(
                                stream, Unauthorized("Negotiate", "NTLM"), "the client uses a scheme that is not offered")
                                .ConfigureAwait(false);
                            context = _options.SecurityContextFactory!.CreateServer(options);
                        }

                        SecurityStep step;
                        try
                        {
                            step = await context.StepAsync(sent.Token, cancellationToken).ConfigureAwait(false);
                        }
                        catch (SecurityContextException e)
                        {
                            throw await RefuseAsync(stream, Unauthorized(), $"the authentication failed: {e.Message}")
                                .ConfigureAwait(false);
                        }

                        var challenge = step.Token.IsEmpty ? null : $"{scheme} {Convert.ToBase64String(step.Token.Span)}";
                        isAuthenticated = step.IsComplete;
                        if (isAuthenticated
                            && ClientAccounts.Find(context, options!) is null)
                        {
                            throw await RefuseAsync(stream, Unauthorized(), "the client has no account")
                                .ConfigureAwait(false);
                        }

                        if (isAuthenticated
                            && _options.ChannelBinding == HttpChannelBinding.Required
                            && context.IsChannelBound == false)
                        {
                            throw await RefuseAsync(
                                stream, Unauthorized(), "the client did not bind its authentication to the channel")
                                .ConfigureAwait(false);
                        }

                        lastChallenge = challenge;
                        user = isAuthenticated ? context.ClientName : null;
                        response = Unauthorized(challenge ?? scheme!);
                    }

                    if (!isAuthenticated)
                    {
                        if (!isEcho)
                        {
                            throw await RefuseAsync(stream, response, "a request for a channel without authentication")
                                .ConfigureAwait(false);
                        }

                        await SkipBodyAsync(head, stream, cancellationToken).ConfigureAwait(false);
                        await HttpWire.WriteAsync(stream, response, cancellationToken).ConfigureAwait(false);
                        continue;
                    }
                }

                if (!isEcho)
                {
                    return await OpenAsync(stream, target, user, cancellationToken).ConfigureAwait(false);
                }

                await SkipBodyAsync(head, stream, cancellationToken).ConfigureAwait(false);
                await HttpWire.WriteAsync(stream, EchoResponse(lastChallenge), cancellationToken).ConfigureAwait(false);
                lastChallenge = null;
            }
        }
        finally
        {
            context?.Dispose();
        }

        throw new WireFormatException("too many requests on a connection to the RPC proxy");
    }

    private ServerSecurityOptions? OptionsFor(string scheme)
    {
        SecurityPackage package;
        if (scheme.Equals("NTLM", StringComparison.OrdinalIgnoreCase))
        {
            package = SecurityPackage.Ntlm;
        }
        else if (scheme.Equals("Negotiate", StringComparison.OrdinalIgnoreCase))
        {
            package = SecurityPackage.Negotiate;
        }
        else
        {
            return null;
        }

        return new ServerSecurityOptions
        {
            Package = package,
            Accounts = _options.Accounts!,
            KerberosKey = _options.KerberosKey,
            NetBiosDomainName = _options.NetBiosDomainName,
            NetBiosComputerName = _options.NetBiosComputerName,
            DnsDomainName = _options.DnsDomainName,
            DnsComputerName = _options.DnsComputerName,
            ChannelBinding = _binding,
            RequireChannelBinding = _options.ChannelBinding == HttpChannelBinding.Required,
        };
    }

    private Task<T> WithinRequestAsync<T>(Func<CancellationToken, Task<T>> action, CancellationToken cancellationToken) =>
        HttpWire.LimitAsync(
            action,
            _options.RequestTimeout,
            _options.Clock,
            "the client did not send its request to the proxy in time",
            cancellationToken);

    private Task SkipBodyAsync(HttpHead head, Stream stream, CancellationToken cancellationToken) =>
        WithinRequestAsync(
            async token =>
            {
                await head.SkipBodyAsync(stream, token).ConfigureAwait(false);
                return true;
            },
            cancellationToken);

    /// <summary>A request for a channel.</summary>
    private async Task<ProxiedConnection?> OpenAsync(
        Stream stream, (bool IsOut, string Server, int Port) target, string? user, CancellationToken cancellationToken)
    {
        var rts = await WithinRequestAsync(token => HttpWire.ReadFirstAsync(stream, token), cancellationToken)
            .ConfigureAwait(false);
        var cookies = HttpWire.Cookies(rts);
        if (rts.Flags.HasFlag(RtsFlags.RecycleChannel))
        {
            // IN_R1/A1 or OUT_R1/A3.
            if (cookies is not [var open, _, var successor])
            {
                throw new WireFormatException("an RTS PDU about recycling without its three cookies");
            }

            Transport? transport;
            lock (_open)
            {
                _open.TryGetValue(open, out transport);
            }

            if (transport is null || transport.User != user)
            {
                throw new WireFormatException("a channel to replace another of an unknown virtual connection");
            }

            await transport.ReplaceAsync(new Successor(stream, successor), target.IsOut, cancellationToken)
                .ConfigureAwait(false);
            Interlocked.Increment(ref target.IsOut ? ref _recycledOut : ref _recycledIn);
            return null;
        }

        if (cookies is not [var connection, var cookie, ..])
        {
            throw new WireFormatException("neither CONN/A1 nor CONN/B1 on a connection to the RPC proxy");
        }

        var half = new Half(stream, target, user, cookie, HttpWire.Window(rts) ?? HttpWire.ReceiveWindow);
        var other = _pending.Pair(connection, half);
        if (other is null)
        {
            return null;
        }

        try
        {
            var (outHalf, inHalf) = target.IsOut ? (half, other) : (other, half);
            if (other.Target != (!target.IsOut, target.Server, target.Port) || other.User != user)
            {
                throw new WireFormatException("the two channels of a virtual connection do not go together");
            }

            // CONN/A3 and CONN/C2.
            byte[] response =
            [
                .. ChannelResponse,
                .. new RtsPdu(RtsFlags.None, new RtsCommand.ConnectionTimeout(HttpWire.ConnectionTimeout)).Encode(),
                .. HttpWire.Opened(RtsPdu.RtsVersion).Encode(),
            ];
            await HttpWire.WriteAsync(outHalf.Stream, response, cancellationToken).ConfigureAwait(false);
            var transport = new Transport(this, connection, user, inHalf, outHalf);
            lock (_open)
            {
                if (!_open.TryAdd(connection, transport))
                {
                    throw new WireFormatException("a virtual connection with the cookie of another");
                }
            }

            transport.Start();
            return new ProxiedConnection(transport, target.Server, target.Port, user);
        }
        catch
        {
            await other.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private sealed record Half(
        Stream Stream, (bool IsOut, string Server, int Port) Target, string? User, Guid Cookie, uint Window)
        : IAsyncDisposable
    {
        public ValueTask DisposeAsync() => HttpWire.CloseAsync(Stream);
    }

    /// <summary>A channel that replaces another of an open virtual connection.</summary>
    private sealed record Successor(Stream Stream, Guid Cookie);

    /// <summary>What comes in: a PDU, or, for null, that what follows comes on another channel.</summary>
    private readonly record struct Incoming(byte[]? Pdu, Guid Channel);

    /// <summary>
    /// The end of the proxy: it reads the IN channel and writes the OUT channel, and follows their recycling.
    /// </summary>
    private sealed class Transport : IRpcTransport
    {
        /// <summary>
        /// The most that is queued for a caller that does not receive. A client that keeps to the window has 64 KiB on the
        /// way; the rest is for those that go on without acknowledgment.
        /// </summary>
        private const int MaxQueued = 16 * (int)HttpWire.ReceiveWindow;

        private readonly HttpProxyChannels _owner;
        private readonly Guid _connection;
        private readonly CancellationTokenSource _closing = new();
        private readonly Channel<Incoming> _incoming = Channel.CreateUnbounded<Incoming>();
        private readonly Channel<Successor> _inSuccessors = Channel.CreateBounded<Successor>(2);
        private readonly Channel<Successor> _outSuccessors = Channel.CreateBounded<Successor>(2);
        private readonly SendWindow _outWindow;
        private Stream _in;
        private int _queued;
        private ReceiveWindow _inWindow;

        /// <summary>Held to write on the OUT channel. Guards the three fields after it.</summary>
        private readonly SemaphoreSlim _writingOut = new(1, 1);
        private Stream _out;
        private long _sent;

        /// <summary>The OUT channel whose end is that of the virtual connection; none while a successor replaces it.</summary>
        private Stream? _watched;
        private volatile bool _isEnding;

        public Transport(HttpProxyChannels owner, Guid connection, string? user, Half inHalf, Half outHalf)
        {
            _owner = owner;
            _connection = connection;
            User = user;
            (_in, _out) = (inHalf.Stream, outHalf.Stream);
            _inWindow = new ReceiveWindow(inHalf.Cookie, HttpWire.ReceiveWindow);
            _outWindow = new SendWindow(outHalf.Cookie, outHalf.Window);
        }

        public string? User { get; }

        public void Start()
        {
            // On a task of its own, so that the acknowledgments of the client are taken even while the caller does not
            // receive: it may be waiting for them to send.
            _ = ReadInAsync();
            _watched = _out;
            _ = WatchOutAsync(_out);
        }

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            while (await _incoming.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                while (_incoming.Reader.TryRead(out var incoming))
                {
                    if (incoming.Pdu is not { } pdu)
                    {
                        _inWindow = new ReceiveWindow(incoming.Channel, HttpWire.ReceiveWindow);
                        continue;
                    }

                    Interlocked.Add(ref _queued, -pdu.Length);
                    if (_inWindow.Consume(pdu.Length) is { } ack)
                    {
                        await WriteOutAsync(RtsPdu.Acknowledge(ack).Encode(), cancellationToken).ConfigureAwait(false);
                    }

                    return pdu;
                }
            }

            return null;
        }

        public async ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
        {
            if (_owner._options.OutChannelLifetime is { } lifetime && Interlocked.Read(ref _sent) + pdu.Length > lifetime)
            {
                try
                {
                    await RecycleOutAsync(cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    // The OUT channel is spent. A client that still waits for the recycling would wait for ever on it.
                    _outWindow.Close();
                    _incoming.Writer.TryComplete();
                    await HttpWire.CloseAsync(_out).ConfigureAwait(false);
                    throw;
                }
            }

            await _outWindow.ReserveAsync(pdu.Length, cancellationToken).ConfigureAwait(false);
            await WriteOutAsync(pdu, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Takes a channel that the client opened to replace the IN channel or the OUT channel.</summary>
        public async Task ReplaceAsync(Successor successor, bool isOut, CancellationToken cancellationToken)
        {
            if (!(isOut ? _outSuccessors : _inSuccessors).Writer.TryWrite(successor))
            {
                throw new WireFormatException("a channel to replace another that is not to be replaced");
            }

            if (!isOut)
            {
                // The client then ends the predecessor with IN_R1/A5, and goes on with the successor.
                var a4 = _owner._options.Recycling == HttpChannelRecycling.SameProxy
                    ? RtsPdu.InR2A4()
                    : RtsPdu.InR1A4(RtsPdu.RtsVersion, HttpWire.ReceiveWindow, HttpWire.ConnectionTimeout);
                await WriteOutAsync(a4.Encode(), cancellationToken).ConfigureAwait(false);
            }
        }

        public async ValueTask<bool> EndSendingAsync(CancellationToken cancellationToken = default)
        {
            await _writingOut.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                _isEnding = true;
                return await LastWrites.EndWritingAsync(_out, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writingOut.Release();
            }
        }

        public async ValueTask DisposeAsync()
        {
            lock (_owner._open)
            {
                if (_owner._open.TryGetValue(_connection, out var open) && ReferenceEquals(open, this))
                {
                    _owner._open.Remove(_connection);
                }
            }

            await _closing.CancelAsync().ConfigureAwait(false);
            _outWindow.Close();
            _incoming.Writer.TryComplete();
            foreach (var successors in new[] { _inSuccessors, _outSuccessors })
            {
                successors.Writer.TryComplete();
                while (successors.Reader.TryRead(out var successor))
                {
                    await HttpWire.CloseAsync(successor.Stream).ConfigureAwait(false);
                }
            }

            await HttpWire.CloseAsync(_out).ConfigureAwait(false);
            await HttpWire.CloseAsync(_in).ConfigureAwait(false);
        }

        private async Task<Successor> TakeAsync(
            Channel<Successor> successors, TimeSpan limit, string failure, CancellationToken cancellationToken)
        {
            try
            {
                return await HttpWire.LimitAsync(
                    token => successors.Reader.ReadAsync(token).AsTask(),
                    limit,
                    _owner._options.Clock,
                    failure,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException e)
            {
                throw new IOException("the virtual connection is closed", e);
            }
        }

        private async Task WriteOutAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken)
        {
            await _writingOut.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await HttpWire.WriteAsync(_out, pdu, cancellationToken).ConfigureAwait(false);
                Interlocked.Add(ref _sent, pdu.Length);
            }
            finally
            {
                _writingOut.Release();
            }
        }

        /// <summary>
        /// Reads the IN channel: the RPC PDUs go to the queue, and the acknowledgments of the client open the window of the
        /// OUT channel.
        /// </summary>
        private async Task ReadInAsync()
        {
            Exception? failure = null;
            try
            {
                while (await StreamTransport.ReadPduAsync(_in, _closing.Token).ConfigureAwait(false) is { } pdu)
                {
                    if (!RtsPdu.IsRts(pdu))
                    {
                        if (Interlocked.Add(ref _queued, pdu.Length) > MaxQueued)
                        {
                            throw new WireFormatException("the client sends far beyond the window of the IN channel");
                        }

                        _incoming.Writer.TryWrite(new Incoming(pdu, default));
                        continue;
                    }

                    var rts = RtsPdu.Decode(pdu);
                    if (_outWindow.Acknowledge(rts))
                    {
                        continue;
                    }

                    // IN_R1/A5, the last PDU of the predecessor, which names its successor.
                    if (rts.Flags == RtsFlags.None && rts.Commands is [RtsCommand.Cookie { Value: var cookie }])
                    {
                        var successor = await TakeAsync(
                            _inSuccessors,
                            _owner._options.RecycleTimeout,
                            "no successor of the IN channel after IN_R1/A5",
                            _closing.Token).ConfigureAwait(false);
                        await HttpWire.CloseAsync(_in).ConfigureAwait(false);
                        _in = successor.Stream;
                        if (_closing.IsCancellationRequested || successor.Cookie != cookie)
                        {
                            await HttpWire.CloseAsync(_in).ConfigureAwait(false);
                            throw new WireFormatException("IN_R1/A5 names another successor of the IN channel");
                        }

                        _incoming.Writer.TryWrite(new Incoming(null, cookie));
                    }
                    else if (rts.Flags.HasFlag(RtsFlags.RecycleChannel))
                    {
                        throw new WireFormatException("an unexpected RTS PDU about the recycling of a channel");
                    }
                }
            }
            catch (Exception e)
            {
                failure = _closing.IsCancellationRequested ? null : e;
            }

            // The acknowledgments of the client came on this channel. A client that still sends has to learn that it ended.
            _outWindow.Close();
            _incoming.Writer.TryComplete(failure);
            await HttpWire.CloseAsync(_in).ConfigureAwait(false);
        }

        /// <summary>
        /// The client sends nothing more on an OUT channel. Its end is that of the virtual connection (MS-RPCH 3.2.4.5.14),
        /// unless a successor replaced it.
        /// </summary>
        private async Task WatchOutAsync(Stream channel)
        {
            var buffer = new byte[256];
            try
            {
                while (await channel.ReadAsync(buffer).ConfigureAwait(false) > 0)
                {
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException)
            {
                // It ended.
            }

            if (_isEnding)
            {
                // TLS may decrypt no more, but the client is still there.
                await LastWrites.DropRawAsync(channel, static () => { }, CancellationToken.None).ConfigureAwait(false);
            }

            // Not during the switch to a successor.
            await _writingOut.WaitAsync().ConfigureAwait(false);
            var isCurrent = ReferenceEquals(_watched, channel);
            _writingOut.Release();
            if (isCurrent)
            {
                _outWindow.Close();
                _incoming.Writer.TryComplete();
            }
        }

        /// <summary>
        /// OUT_R1/A2 to the client, which opens the successor (OUT_R1/A3). Then OUT_R1/A6 and OUT_R1/A10, answered with A11 on
        /// the successor, or OUT_R2/A6, answered with C1, then OUT_R2/B3.
        /// </summary>
        private async Task RecycleOutAsync(CancellationToken cancellationToken)
        {
            var limit = _owner._options.RecycleTimeout;
            await WriteOutAsync(RtsPdu.OutR1A2().Encode(), cancellationToken).ConfigureAwait(false);
            var successor = await TakeAsync(
                _outSuccessors, limit, "the client did not open the successor of the OUT channel", cancellationToken)
                .ConfigureAwait(false);
            Stream predecessor;
            await _writingOut.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                // From here on, the client may close the predecessor: on OUT_R1/A10 or OUT_R2/B3, before the response of the
                // successor (MS-RPCH 3.2.2.5.8 and 3.2.2.5.10).
                _watched = null;
                var isSameProxy = _owner._options.Recycling == HttpChannelRecycling.SameProxy;
                byte[] a6 = isSameProxy
                    ? RtsPdu.OutR2A6().Encode()
                    :
                    [
                        .. RtsPdu.OutR1A6(RtsPdu.RtsVersion, HttpWire.ConnectionTimeout).Encode(),
                        .. RtsPdu.OutR1A10().Encode(),
                    ];
                await HttpWire.WriteAsync(_out, a6, cancellationToken).ConfigureAwait(false);

                // It completes the body of the request of the successor.
                await HttpWire.LimitAsync(
                    token => HttpWire.ReadFirstAsync(successor.Stream, token),
                    limit,
                    _owner._options.Clock,
                    "the client did not complete the successor of the OUT channel",
                    cancellationToken).ConfigureAwait(false);
                if (isSameProxy)
                {
                    await HttpWire.WriteAsync(_out, RtsPdu.OutR2B3().Encode(), cancellationToken).ConfigureAwait(false);
                }

                await HttpWire.WriteAsync(successor.Stream, ChannelResponse, cancellationToken).ConfigureAwait(false);
                (predecessor, _out) = (_out, successor.Stream);
                _sent = 0;
                _outWindow.Reset(successor.Cookie, null);
                if (_closing.IsCancellationRequested)
                {
                    await HttpWire.CloseAsync(_out).ConfigureAwait(false);
                }

                _watched = _out;
                _ = WatchOutAsync(_out);
            }
            catch
            {
                await HttpWire.CloseAsync(successor.Stream).ConfigureAwait(false);
                throw;
            }
            finally
            {
                _writingOut.Release();
            }

            await HttpWire.CloseAsync(predecessor).ConfigureAwait(false);
        }
    }
}
