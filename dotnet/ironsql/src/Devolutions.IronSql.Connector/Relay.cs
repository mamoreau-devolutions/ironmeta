using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>The way a message travels.</summary>
public enum Direction
{
    ClientToServer,
    ServerToClient,
}

/// <summary>A whole TDS message.</summary>
/// <param name="Status">
/// The status of the first packet, without <see cref="PacketStatus.EndOfMessage"/> (it carries session resets), and
/// <see cref="PacketStatus.Ignore"/> when the last packet has it: the client abandoned the message.
/// </param>
public sealed record TdsMessage(PacketType Type, byte[] Payload, PacketStatus Status = PacketStatus.None)
{
    /// <summary>A response that refuses a request: an error, and the end with its error flag.</summary>
    public static TdsMessage ErrorResponse(ServerMessage error)
    {
        var writer = new WireWriter();
        new MessageToken(error, IsError: true).Encode(writer);
        new DoneToken(DoneKind.Statement, DoneStatus.Error).Encode(writer);
        return new TdsMessage(PacketType.TabularResult, writer.ToArray());
    }

    /// <summary>The packets of the message, of <paramref name="packetSize"/> bytes at most.</summary>
    public byte[] ToPackets(int packetSize)
    {
        var writer = new WireWriter(Payload.Length + (PacketHeader.Size * ((Payload.Length / 504) + 2)));
        byte id = 1;
        Packet.WriteMessage(writer, Type, Payload, packetSize, Status, ref id);
        return writer.ToArray();
    }

    public override string ToString() => $"{Type} ({Payload.Length} bytes, {Status})";
}

/// <summary>A message, decoded for a filter.</summary>
public abstract record MessageContent
{
    private MessageContent()
    {
    }

    /// <summary>The client's request or the server's response.</summary>
    public sealed record PreLogin(Pdu.PreLogin Value) : MessageContent;

    /// <summary>The client's login, visible only without encryption.</summary>
    public sealed record Login(Login7 Value) : MessageContent;

    public sealed record Batch(SqlBatch Value) : MessageContent;

    public sealed record Rpc(RpcRequest Value) : MessageContent;

    public sealed record TransactionManager(TransactionManagerRequest Value) : MessageContent;

    public sealed record Attention : MessageContent;

    /// <summary>The data of <c>INSERT BULK</c>; its rows are not decoded.</summary>
    public sealed record Bulk : MessageContent;

    /// <summary>A security token of the client, after the one of its login.</summary>
    public sealed record Sspi : MessageContent;

    public sealed record FedAuthToken : MessageContent;

    /// <summary>A response: its tokens are left to the filter (see <see cref="DecodeTokens"/>).</summary>
    public sealed record Response : MessageContent;

    /// <summary>Something else, or a message that cannot be decoded.</summary>
    public sealed record Other : MessageContent;

    /// <summary>Decodes a message of the client. What cannot be decoded is <see cref="Other"/>.</summary>
    public static MessageContent OfRequest(TdsMessage message)
    {
        try
        {
            return message.Type switch
            {
                PacketType.PreLogin => new PreLogin(Pdu.PreLogin.Decode(message.Payload)),
                PacketType.Login7 => new Login(Login7.Decode(message.Payload)),
                PacketType.SqlBatch => new Batch(SqlBatch.Decode(message.Payload)),
                PacketType.Rpc => new Rpc(RpcRequest.Decode(message.Payload)),
                PacketType.TransactionManager => new TransactionManager(TransactionManagerRequest.Decode(message.Payload)),
                PacketType.Attention => new Attention(),
                PacketType.BulkLoad => new Bulk(),
                PacketType.Sspi => new Sspi(),
                PacketType.FedAuthToken => new FedAuthToken(),
                _ => new Other(),
            };
        }
        catch (WireFormatException)
        {
            return new Other();
        }
    }

    /// <summary>The tokens of a response, in the version of the login.</summary>
    public static List<Token> DecodeTokens(ReadOnlySpan<byte> payload, TdsVersion version)
    {
        var decoder = new TokenDecoder(version);
        var reader = new TdsReader(payload);
        var tokens = new List<Token>();
        while (!reader.IsEmpty)
        {
            tokens.Add(decoder.Decode(ref reader));
        }

        return tokens;
    }
}

/// <summary>What to do with a message.</summary>
public abstract record Verdict
{
    private Verdict()
    {
    }

    /// <summary>Send it on, unchanged: the packets that came in go out.</summary>
    public sealed record Forward : Verdict;

    /// <summary>
    /// Send this in its place. A rewritten request keeps its headers when the filter keeps them: they carry the
    /// transaction.
    /// </summary>
    public sealed record Rewrite(TdsMessage Message) : Verdict;

    /// <summary>
    /// For a request: answer the client with this error and send nothing to the server. A denied login or PRELOGIN also
    /// closes the connection, and a denied attention is dropped. For a response: send this error in its place.
    /// </summary>
    public sealed record Deny(ServerMessage Error) : Verdict;

    /// <summary>Send nothing.</summary>
    public sealed record Drop : Verdict;

    /// <summary>Close both connections.</summary>
    public sealed record Disconnect : Verdict;
}

/// <summary>Decides on each message of a relay or proxy.</summary>
public interface IMessageFilter
{
    Verdict Filter(Direction direction, TdsMessage message, MessageContent content);
}

/// <summary>A filter made of a function.</summary>
public sealed class DelegateFilter(Func<Direction, TdsMessage, MessageContent, Verdict> filter) : IMessageFilter
{
    public Verdict Filter(Direction direction, TdsMessage message, MessageContent content) =>
        filter(direction, message, content);
}

/// <summary>A filter that forwards everything.</summary>
public sealed class ForwardAll : IMessageFilter
{
    public Verdict Filter(Direction direction, TdsMessage message, MessageContent content) => new Verdict.Forward();
}

/// <summary>
/// The session resets that requests kept from the server asked for. A reset travels on a request ([MS-TDS] 2.2.3.1.2): when
/// a filter keeps that request, the session is still to be reset before the next one, or it would run in the state the
/// previous user of a pool left.
/// </summary>
public sealed class PendingReset
{
    internal const PacketStatus ResetBits = PacketStatus.ResetConnection | PacketStatus.ResetConnectionSkipTran;

    private PacketStatus _pending;

    /// <summary>The server does not get this request.</summary>
    public void Withheld(TdsMessage request)
    {
        if (MayReset(request.Type))
        {
            _pending = Merge(_pending, request.Status);
        }
    }

    /// <summary>The status to send a request with, given its own: with the reset that is still to be done.</summary>
    public PacketStatus Apply(PacketType type, PacketStatus status)
    {
        if (_pending == PacketStatus.None || !MayReset(type))
        {
            return status;
        }

        var merged = Merge(_pending, status);
        _pending = PacketStatus.None;
        return (status & ~ResetBits) | merged;
    }

    private static bool MayReset(PacketType type) =>
        type is PacketType.SqlBatch or PacketType.Rpc or PacketType.TransactionManager;

    /// <summary>The flags exclude each other: the one that also ends the transaction wins.</summary>
    private static PacketStatus Merge(PacketStatus a, PacketStatus b)
    {
        var both = (a | b) & ResetBits;
        return (both & PacketStatus.ResetConnection) != 0 ? PacketStatus.ResetConnection : both;
    }
}

/// <summary>The settings of a <see cref="Relay"/>.</summary>
public sealed record RelayOptions
{
    /// <summary>Lets through the traffic the relay cannot see (TLS end to end, MARS). Otherwise the relay fails.</summary>
    public bool AllowOpaque { get; init; } = true;

    /// <summary>
    /// Lets MARS be negotiated. Otherwise the relay turns it off in both PRELOGIN messages, so that messages stay visible and
    /// the server does not expect SMP packets.
    /// </summary>
    public bool AllowMars { get; init; }

    /// <summary>
    /// Gives responses to the filter, which buffers them whole. Otherwise they go through packet by packet once the login
    /// is over.
    /// </summary>
    public bool FilterResponses { get; init; }

    /// <summary>The largest message to buffer: 64 MiB by default.</summary>
    public int MaxMessageLength { get; init; } = 64 * 1024 * 1024;
}

/// <summary>What the driver of a relay does.</summary>
public enum RelayAction
{
    ToServer,
    ToClient,

    /// <summary>From here on the traffic goes through unseen.</summary>
    Opaque,

    /// <summary>Close both connections, after everything before.</summary>
    Close,
}

/// <summary>One thing for the driver of a relay to do.</summary>
public readonly record struct RelayOutput(RelayAction Action, byte[] Data);

/// <summary>
/// A TDS relay without I/O: it frames the bytes of either side into messages, gives each to a filter, and says what to send
/// where. A message the filter forwards goes out as the very packets that came in.
/// </summary>
/// <remarks>
/// <para>
/// The relay terminates nothing, so what it sees depends on the encryption the client and the server negotiate. Without
/// any, it sees everything. With login-only encryption, it sees everything but LOGIN7. With full encryption, it only sees
/// PRELOGIN, and with TDS 8.0, nothing. MARS also hides messages, in SMP packets.
/// </para>
/// <para>
/// A proxy that must see everything terminates the connection instead, with a certificate and credentials of its own.
/// </para>
/// </remarks>
public sealed class Relay(IMessageFilter filter, RelayOptions? options = null)
{
    private const byte TlsHandshake = 0x16;
    private const int TlsRecordHeader = 5;

    private readonly RelayOptions _options = options ?? new RelayOptions();
    private readonly Side _client = new();
    private readonly Side _server = new();
    private readonly PendingReset _pendingReset = new();
    private readonly List<RelayOutput> _output = [];
    private Phase _phase;
    private PreLoginEncryption? _clientEncryption;
    private TdsVersion _version = TdsVersion.V7_4;

    private enum Phase
    {
        PreLogin,

        /// <summary>The TLS handshake runs inside PRELOGIN packets.</summary>
        Handshake,
        Login,
        LoggedIn,
        Opaque,
        Closed,
    }

    /// <summary>Whether the traffic goes through unseen.</summary>
    public bool IsOpaque => _phase == Phase.Opaque;

    /// <summary>Whether the server accepted the login.</summary>
    public bool IsLoggedIn => _phase == Phase.LoggedIn;

    /// <summary>The encryption negotiated; null when it is not known, or when the two sides cannot agree.</summary>
    public NegotiatedEncryption? Encryption { get; private set; }

    /// <summary>
    /// The packet size the server granted. No limit of TLS applies: the relay only splits messages it sees, in clear.
    /// </summary>
    public int PacketSize { get; private set; } = Packet.DefaultSize;

    /// <summary>Handles bytes read from the client.</summary>
    public IReadOnlyList<RelayOutput> FromClient(ReadOnlySpan<byte> bytes) => Receive(Direction.ClientToServer, bytes);

    /// <summary>Handles bytes read from the server.</summary>
    public IReadOnlyList<RelayOutput> FromServer(ReadOnlySpan<byte> bytes) => Receive(Direction.ServerToClient, bytes);

    /// <summary>
    /// The negotiation table of [MS-TDS] 2.2.6.5; null when the two sides cannot agree, and one closes the connection.
    /// </summary>
    internal static NegotiatedEncryption? Negotiate(PreLoginEncryption client, PreLoginEncryption server) =>
        (client, server) switch
        {
            (PreLoginEncryption.NotSupported, PreLoginEncryption.NotSupported or PreLoginEncryption.Off) =>
                NegotiatedEncryption.None,
            (PreLoginEncryption.Off, PreLoginEncryption.NotSupported) => NegotiatedEncryption.None,
            (PreLoginEncryption.Off, PreLoginEncryption.Off) => NegotiatedEncryption.LoginOnly,
            (PreLoginEncryption.NotSupported, _) or (_, PreLoginEncryption.NotSupported) => null,
            _ => NegotiatedEncryption.Full,
        };

    private RelayOutput[] Receive(Direction direction, ReadOnlySpan<byte> bytes)
    {
        _output.Clear();
        if (_phase == Phase.Closed)
        {
            return [];
        }

        if (_phase == Phase.Opaque)
        {
            return bytes.IsEmpty ? [] : [new RelayOutput(Toward(direction), bytes.ToArray())];
        }

        var side = direction == Direction.ClientToServer ? _client : _server;
        side.Received.Append(bytes);
        while (_phase is not (Phase.Opaque or Phase.Closed) && Advance(direction, side))
        {
        }

        if (_phase == Phase.Opaque)
        {
            // Whatever is buffered on either side goes through as it is.
            Flush(Direction.ClientToServer, _client);
            Flush(Direction.ServerToClient, _server);
        }

        return [.. _output];
    }

    private void Flush(Direction direction, Side side)
    {
        Send(direction, side.Raw.Take(side.Raw.Length));
        Send(direction, side.Received.Take(side.Received.Length));
        side.Reset();
    }

    private void Send(Direction direction, byte[] bytes)
    {
        if (bytes.Length != 0)
        {
            _output.Add(new RelayOutput(Toward(direction), bytes));
        }
    }

    private static RelayAction Toward(Direction direction) =>
        direction == Direction.ClientToServer ? RelayAction.ToServer : RelayAction.ToClient;

    private void GoOpaque()
    {
        if (!_options.AllowOpaque)
        {
            throw new SqlProtocolException(
                "the traffic is encrypted end to end or multiplexed (MARS), and opaque traffic is not allowed");
        }

        _phase = Phase.Opaque;
        _output.Add(new RelayOutput(RelayAction.Opaque, []));
    }

    /// <summary>Handles the next packet or TLS record of a side; false when it is not all there.</summary>
    private bool Advance(Direction direction, Side side)
    {
        var received = side.Received.Span;
        if (received.IsEmpty)
        {
            return false;
        }

        if (side.First is null)
        {
            var atStart = _phase == Phase.PreLogin && direction == Direction.ClientToServer;
            if (received[0] == SmpHeader.Smid || (atStart && received[0] == TlsHandshake))
            {
                GoOpaque();
                return true;
            }

            if (received[0] is >= 0x14 and <= 0x17)
            {
                return AdvanceTlsRecord(direction, side);
            }
        }

        if (received.Length < PacketHeader.Size)
        {
            return false;
        }

        var header = PacketHeader.Decode(received);
        if (received.Length < header.Length)
        {
            return false;
        }

        if (side.First is { } first && first.Type != header.Type)
        {
            throw new SqlProtocolException("the type of the packets changed inside a message");
        }

        var ignore = (header.Status & PacketStatus.Ignore) != 0;
        if (direction == Direction.ClientToServer && ignore && !header.IsEndOfMessage)
        {
            // [MS-TDS] 2.2.3.1.2: the end must be marked too. The server goes by the last packet, so the message may still
            // run: it must not pass for an abandoned one, which the filter does not see.
            throw new SqlProtocolException("IGNORE on a packet that does not end its message");
        }

        if (side.First is null)
        {
            side.First = header;
            side.IsStreaming = direction == Direction.ServerToClient
                && _phase == Phase.LoggedIn
                && !_options.FilterResponses
                && header.Type == PacketType.TabularResult;
        }

        if (side.IsStreaming)
        {
            Send(direction, side.Received.Take(header.Length));
            if (header.IsEndOfMessage)
            {
                side.Reset();
            }

            return true;
        }

        if (side.Payload.Length + header.Length > _options.MaxMessageLength)
        {
            throw new SqlProtocolException($"a message is larger than {_options.MaxMessageLength} bytes");
        }

        side.Payload.Append(received[PacketHeader.Size..header.Length]);
        side.Raw.Append(received[..header.Length]);
        side.Received.Skip(header.Length);
        if (header.IsEndOfMessage)
        {
            var message = new TdsMessage(
                header.Type,
                side.Payload.Take(side.Payload.Length),
                (side.First.Value.Status & ~PacketStatus.EndOfMessage) | (header.Status & PacketStatus.Ignore));
            var raw = side.Raw.Take(side.Raw.Length);
            side.Reset();
            OnMessage(direction, raw, message);
        }

        return true;
    }

    private bool AdvanceTlsRecord(Direction direction, Side side)
    {
        var received = side.Received.Span;
        if (received.Length < TlsRecordHeader)
        {
            return false;
        }

        var length = TlsRecordHeader + BinaryPrimitives.ReadUInt16BigEndian(received[3..]);
        if (received.Length < length)
        {
            return false;
        }

        Send(direction, side.Received.Take(length));
        if (_phase is Phase.Handshake or Phase.Login
            && Encryption == NegotiatedEncryption.LoginOnly
            && direction == Direction.ClientToServer)
        {
            // The handshake ended and LOGIN7 travels in TLS records; the server answers in clear.
            _phase = Phase.Login;
        }
        else
        {
            GoOpaque();
        }

        return true;
    }

    private void OnMessage(Direction direction, byte[] raw, TdsMessage message)
    {
        // The records of the TLS handshake, inside PRELOGIN packets.
        if (_phase == Phase.Handshake && (message.Type == PacketType.PreLogin || direction == Direction.ServerToClient))
        {
            Send(direction, raw);
            return;
        }

        if (direction == Direction.ClientToServer && (message.Status & PacketStatus.Ignore) != 0)
        {
            // An abandoned message: the server discards it, whatever it holds. It goes through as it is, so that it stays
            // abandoned: a rewritten one would lose its flag and run.
            Send(direction, raw);
            return;
        }

        var content = Decode(direction, message);
        var verdict = filter.Filter(direction, message, content);
        if (direction == Direction.ClientToServer && verdict is Verdict.Deny or Verdict.Drop)
        {
            _pendingReset.Withheld(message);
        }

        byte[]? forwarded = null;
        switch (verdict)
        {
            case Verdict.Forward:
                forwarded = raw;
                break;
            case Verdict.Rewrite rewrite:
                message = rewrite.Message;
                break;
            case Verdict.Deny deny:
                Deny(direction, content, deny.Error);
                return;
            case Verdict.Disconnect:
                Close();
                return;
            default:
                return;
        }

        if (direction == Direction.ClientToServer)
        {
            var status = _pendingReset.Apply(message.Type, message.Status);
            if (status != message.Status)
            {
                message = message with { Status = status };
                if (forwarded is not null)
                {
                    // The status of the first packet.
                    forwarded[1] = (byte)((forwarded[1] & ~(byte)PendingReset.ResetBits) | (byte)status);
                }
            }
        }

        // The state of the connection follows from what goes out.
        var tracked = Track(direction, message);
        Send(direction, forwarded is not null && ReferenceEquals(tracked, message) ? forwarded : tracked.ToPackets(PacketSize));
    }

    private void Close()
    {
        _phase = Phase.Closed;
        _output.Add(new RelayOutput(RelayAction.Close, []));
    }

    private void Deny(Direction direction, MessageContent content, ServerMessage error)
    {
        var request = direction == Direction.ClientToServer;
        if (request && content is MessageContent.Attention)
        {
            return;
        }

        if (!request || content is not MessageContent.PreLogin)
        {
            Send(Direction.ServerToClient, TdsMessage.ErrorResponse(error).ToPackets(PacketSize));
        }

        if (request
            && content is MessageContent.PreLogin or MessageContent.Login or MessageContent.Sspi or MessageContent.FedAuthToken)
        {
            Close();
        }
    }

    private MessageContent Decode(Direction direction, TdsMessage message)
    {
        if (_phase == Phase.PreLogin && (direction == Direction.ServerToClient || message.Type == PacketType.PreLogin))
        {
            return TryDecodePreLogin(message) is { } preLogin
                ? new MessageContent.PreLogin(preLogin)
                : new MessageContent.Other();
        }

        if (direction == Direction.ServerToClient)
        {
            return new MessageContent.Response();
        }

        // Before TDS 7.2, requests have no ALL_HEADERS: the start of their text could pass for them, and hide the rest.
        // The version is only certain once the server confirmed it.
        return message.Type is PacketType.SqlBatch or PacketType.Rpc or PacketType.TransactionManager
            && !(_phase == Phase.LoggedIn && _version.Is72OrLater)
            ? new MessageContent.Other()
            : MessageContent.OfRequest(message);
    }

    private static PreLogin? TryDecodePreLogin(TdsMessage message)
    {
        try
        {
            return PreLogin.Decode(message.Payload);
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    /// <summary>Follows the connection; returns another message when the relay itself changes it.</summary>
    private TdsMessage Track(Direction direction, TdsMessage message)
    {
        switch (_phase, direction)
        {
            case (Phase.PreLogin, Direction.ClientToServer) when message.Type == PacketType.PreLogin:
                var request = TryDecodePreLogin(message)
                    ?? throw new SqlProtocolException("the PRELOGIN of the client is malformed");
                _clientEncryption = request.Encryption;
                return WithoutMars(message, request);
            case (Phase.PreLogin, Direction.ServerToClient) when _clientEncryption is { } client:
                var preLogin = TryDecodePreLogin(message)
                    ?? throw new SqlProtocolException("the PRELOGIN of the server is malformed");
                Encryption = Negotiate(client, preLogin.Encryption);

                // Sides that cannot agree end the connection themselves.
                _phase = Encryption == NegotiatedEncryption.None ? Phase.Login : Phase.Handshake;
                return WithoutMars(message, preLogin);
            case (Phase.Login, Direction.ClientToServer) when message.Type == PacketType.Login7:
                if (MessageContent.OfRequest(message) is MessageContent.Login login)
                {
                    _version = login.Value.TdsVersion;
                }

                break;
            case (Phase.Login, Direction.ServerToClient):
                OnLoginResponse(message);
                break;
        }

        return message;
    }

    private TdsMessage WithoutMars(TdsMessage message, PreLogin preLogin)
    {
        if (!preLogin.Mars || _options.AllowMars)
        {
            return message;
        }

        preLogin.Mars = false;
        return message with { Payload = preLogin.Encode() };
    }

    private void OnLoginResponse(TdsMessage message)
    {
        // A LOGIN7 inside TLS does not tell its version, and tokens changed with TDS 7.2. A response that cannot be read is
        // still passed on.
        var tokens = TryDecodeTokens(message.Payload, _version) ?? TryDecodeTokens(message.Payload, TdsVersion.V7_1);
        foreach (var token in tokens ?? [])
        {
            if (token is LoginAckToken ack)
            {
                _version = ack.TdsVersion;
                _phase = Phase.LoggedIn;
            }
            else if (token is EnvChangeToken.PacketSize size)
            {
                PacketSize = (int)Math.Clamp(size.New, Packet.MinSize, Packet.MaxSize);
            }
        }
    }

    private static List<Token>? TryDecodeTokens(byte[] payload, TdsVersion version)
    {
        try
        {
            return MessageContent.DecodeTokens(payload, version);
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    /// <summary>The framing of one direction.</summary>
    private sealed class Side
    {
        /// <summary>Bytes not framed yet.</summary>
        public ByteQueue Received { get; } = new();

        /// <summary>The packets of the message being received, as they came.</summary>
        public ByteQueue Raw { get; } = new();

        public ByteQueue Payload { get; } = new();

        /// <summary>The header of its first packet; null between messages.</summary>
        public PacketHeader? First { get; set; }

        /// <summary>Whether it goes through packet by packet.</summary>
        public bool IsStreaming { get; set; }

        public void Reset()
        {
            Raw.Clear();
            Payload.Clear();
            First = null;
            IsStreaming = false;
        }
    }
}
