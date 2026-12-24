using System.Runtime.ExceptionServices;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Connector;

/// <summary>The way a message travels.</summary>
public enum Direction
{
    /// <summary>A request (or an abandon, an unbind) from the client.</summary>
    ClientToServer,

    /// <summary>A response (or an unsolicited notification) from the server.</summary>
    ServerToClient,
}

/// <summary>What to do with a message.</summary>
public abstract record Verdict
{
    private Verdict()
    {
    }

    /// <summary>Send it on, unchanged: the bytes that came in go out.</summary>
    public static Verdict Forward { get; } = new ForwardVerdict();

    /// <summary>Send nothing.</summary>
    public static Verdict Drop { get; } = new DropVerdict();

    /// <summary>Close both connections.</summary>
    public static Verdict Disconnect { get; } = new DisconnectVerdict();

    /// <summary>
    /// Send this message in its place. A rewritten request keeps its message ID, so its responses still reach the
    /// client.
    /// </summary>
    public sealed record Rewrite(LdapMessage Message) : Verdict;

    /// <summary>
    /// For a request: answer the client with this result, and send nothing to the server (an abandon or unbind request
    /// is dropped). For a final response: send it with this result instead. For another response (a search entry or
    /// reference, an intermediate response): drop it.
    /// </summary>
    public sealed record Deny(LdapResult Result) : Verdict;

    private sealed record ForwardVerdict : Verdict;

    private sealed record DropVerdict : Verdict;

    private sealed record DisconnectVerdict : Verdict;
}

/// <summary>Decides the fate of each message a <see cref="Relay"/> frames.</summary>
public interface IMessageFilter
{
    Verdict Filter(Direction direction, LdapMessage message);
}

/// <summary>How a relay handles a StartTLS request that the filter lets through.</summary>
public enum StartTlsMode
{
    /// <summary>Answers it with <c>unavailable</c>: the proxy cannot offer TLS to the client.</summary>
    Deny,

    /// <summary>Sends it to the server; on success, TLS starts with the server, then with the client.</summary>
    Forward,

    /// <summary>
    /// Answers it with success: the connection to the server already uses TLS, and TLS starts with the client only.
    /// </summary>
    Local,
}

/// <summary>Settings of a <see cref="Relay"/>.</summary>
public sealed record RelayOptions
{
    /// <summary>The largest message accepted by default: 64 MiB.</summary>
    public const int DefaultMaxMessageLength = 64 * 1024 * 1024;

    public StartTlsMode StartTls { get; init; }

    /// <summary>
    /// Passes through the traffic a SASL security layer protects, unseen. When false, the relay fails once a layer is
    /// in place.
    /// </summary>
    public bool AllowSaslLayer { get; init; } = true;

    public int MaxMessageLength { get; init; } = DefaultMaxMessageLength;
}

/// <summary>What the driver of a <see cref="Relay"/> does, in order.</summary>
public abstract record RelayOutput
{
    private RelayOutput()
    {
    }

    /// <summary>Write these bytes to the server.</summary>
    public sealed record ToServer(byte[] Bytes) : RelayOutput;

    /// <summary>Write these bytes to the client.</summary>
    public sealed record ToClient(byte[] Bytes) : RelayOutput;

    /// <summary>
    /// Start TLS, after writing every output before this one: with the server first when <paramref name="Upstream"/>,
    /// then with the client. Then call <see cref="Relay.TlsStarted"/>.
    /// </summary>
    public sealed record StartTls(bool Upstream) : RelayOutput;

    /// <summary>A SASL security layer protects the traffic from here on: the bytes pass through unseen.</summary>
    public sealed record SaslLayer : RelayOutput;

    /// <summary>Close both connections.</summary>
    public sealed record Close : RelayOutput;
}

/// <summary>
/// The core of a proxy between a client and a server, without I/O: takes the bytes read from either side, frames them
/// into messages, lets a filter see, allow, deny or rewrite each one, and returns what to write where.
/// </summary>
/// <remarks>
/// <para>
/// TLS ends at the proxy, so the relay sees every message on it. A SASL security layer, on the other hand, is
/// negotiated between the client and the server with keys the proxy does not have: the relay notices the first
/// protected buffer and from then on passes the bytes through, or refuses them
/// (<see cref="RelayOptions.AllowSaslLayer"/>). A proxy that must see everything ends the bind instead, and binds to
/// the server with credentials of its own.
/// </para>
/// </remarks>
public sealed class Relay
{
    private readonly IMessageFilter _filter;
    private readonly RelayOptions _options;
    private readonly ReceiveBuffer _client = new();
    private readonly ReceiveBuffer _server = new();
    private readonly Dictionary<int, Pending> _pending = [];
    private Mode _mode;

    /// <summary>Why nothing more can be relayed, once the driver has what came before.</summary>
    private ExceptionDispatchInfo? _failure;

    public Relay(IMessageFilter filter, RelayOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(filter);
        _filter = filter;
        _options = options ?? new RelayOptions();
    }

    /// <summary>The kind of a request waiting for its responses.</summary>
    private enum Pending
    {
        /// <summary>
        /// A bind that may end with a SASL security layer (SASL other than <c>EXTERNAL</c>, or the last Sicily step).
        /// </summary>
        LayeredBind,
        Bind,
        StartTls,
        Other,
    }

    private enum Mode
    {
        /// <summary>Framing and filtering messages.</summary>
        Messages,

        /// <summary>
        /// A <see cref="Pending.LayeredBind"/> succeeded: the next bytes tell whether a layer is in place.
        /// </summary>
        AfterLayeredBind,

        /// <summary>Waiting for the server's StartTLS response, or for the driver to run the handshakes.</summary>
        StartingTls,

        /// <summary>Passing the bytes through.</summary>
        Opaque,
    }

    /// <summary>Whether a SASL security layer hides the messages.</summary>
    public bool IsOpaque => _mode == Mode.Opaque;

    /// <summary>The requests waiting for their final response.</summary>
    internal IReadOnlyCollection<int> PendingRequests => _pending.Keys;

    /// <summary>
    /// Handles bytes read from the client. When a message cannot be relayed, what came before it is returned if there
    /// is any, and <see cref="ThrowIfFailed"/> then throws.
    /// </summary>
    public IReadOnlyList<RelayOutput> FromClient(ReadOnlySpan<byte> bytes) =>
        Receive(Direction.ClientToServer, bytes);

    /// <summary>Handles bytes read from the server, as <see cref="FromClient"/> does.</summary>
    public IReadOnlyList<RelayOutput> FromServer(ReadOnlySpan<byte> bytes) =>
        Receive(Direction.ServerToClient, bytes);

    /// <summary>
    /// Throws when a message could not be relayed: call it once the outputs of <see cref="FromClient"/> or
    /// <see cref="FromServer"/> are handled. The connections must then close.
    /// </summary>
    public void ThrowIfFailed() => _failure?.Throw();

    /// <summary>The driver ran the handshakes of <see cref="RelayOutput.StartTls"/>: messages flow again.</summary>
    public void TlsStarted()
    {
        if (_mode != Mode.StartingTls)
        {
            throw new InvalidOperationException("TLS is not starting");
        }

        // Sent in clear after the StartTLS response: it must not pass for something TLS carried.
        if (!_server.IsEmpty)
        {
            throw new LdapProtocolException("the server sent data before TLS started");
        }

        _mode = Mode.Messages;
    }

    /// <summary>
    /// The response that answers <paramref name="request"/> with <paramref name="result"/>; null for the requests
    /// without a response.
    /// </summary>
    public static ProtocolOp? ResponseTo(ProtocolOp request, LdapResult result) => request switch
    {
        BindRequest => new BindResponse(result),
        SearchRequest => new SearchResultDone(result),
        ModifyRequest => new ModifyResponse(result),
        AddRequest => new AddResponse(result),
        DelRequest => new DelResponse(result),
        ModifyDnRequest => new ModifyDnResponse(result),
        CompareRequest => new CompareResponse(result),
        ExtendedRequest extended => new ExtendedResponse(result, extended.RequestName),
        _ => null,
    };

    /// <summary>
    /// Why a client cannot send <paramref name="operation"/> as an ordinary request and wait for its response: it has
    /// none, or it changes the connection itself. Null for the requests it can.
    /// </summary>
    public static string? RequestRefusal(ProtocolOp operation) => operation switch
    {
        BindRequest => "a bind is not an ordinary request: use the client's bind",
        UnbindRequest => "an unbind has no response: use the client's unbind",
        AbandonRequest => "an abandon has no response: use the client's abandon",
        ExtendedRequest { RequestName: ExtendedOids.StartTls } =>
            "StartTLS is not an ordinary request: it runs when the connection opens",
        SearchRequest or ModifyRequest or AddRequest or DelRequest or ModifyDnRequest or CompareRequest
            or ExtendedRequest => null,
        _ => "not a request",
    };

    private static RelayOutput Pass(Direction direction, byte[] bytes) => direction == Direction.ClientToServer
        ? new RelayOutput.ToServer(bytes)
        : new RelayOutput.ToClient(bytes);

    private static RelayOutput.ToClient ToClient(int messageId, ProtocolOp operation) =>
        new(new LdapMessage(messageId, operation).Encode());

    private List<RelayOutput> Receive(Direction direction, ReadOnlySpan<byte> bytes)
    {
        ThrowIfFailed();
        List<RelayOutput> output = [];
        try
        {
            Receive(direction, bytes, output);
        }
        catch (WireFormatException e) when (output.Count > 0 && _mode != Mode.StartingTls)
        {
            // When TLS starts, no handshake takes place over what must not be there.
            _failure = ExceptionDispatchInfo.Capture(e);
        }

        return output;
    }

    private void Receive(Direction direction, ReadOnlySpan<byte> bytes, List<RelayOutput> output)
    {
        if (_mode == Mode.Opaque)
        {
            if (!bytes.IsEmpty)
            {
                output.Add(Pass(direction, bytes.ToArray()));
            }

            return;
        }

        if (_mode == Mode.StartingTls && direction == Direction.ClientToServer && !bytes.IsEmpty)
        {
            throw ClientDataBeforeTls();
        }

        var buffer = direction == Direction.ClientToServer ? _client : _server;
        buffer.Append(bytes);
        while (true)
        {
            if (_mode == Mode.AfterLayeredBind)
            {
                if (buffer.IsEmpty)
                {
                    return;
                }

                // A SASL buffer starts with its length, whose first byte is 0 for any buffer under 16 MiB.
                if (buffer.Span[0] != 0x30)
                {
                    if (!_options.AllowSaslLayer)
                    {
                        throw new LdapProtocolException(
                            "a SASL security layer hides the messages, and the relay does not pass them through");
                    }

                    _mode = Mode.Opaque;
                    output.Add(new RelayOutput.SaslLayer());
                    output.Add(Pass(direction, buffer.TakeAll()));
                    return;
                }

                // No layer: the bind ran on TLS, or without integrity.
                _mode = Mode.Messages;
            }

            if (!LdapMessage.TryGetLength(buffer.Span, out var length))
            {
                return;
            }

            if (length > _options.MaxMessageLength)
            {
                throw new LdapProtocolException($"message of {length} bytes");
            }

            if (buffer.Count < length)
            {
                return;
            }

            var frame = buffer.Span[..(int)length].ToArray();
            buffer.Consume(frame.Length);
            var message = LdapMessage.Decode(frame);
            if (direction == Direction.ClientToServer)
            {
                HandleRequest(message, frame, output);
            }
            else
            {
                HandleResponse(message, frame, output);
            }

            if (output.Count > 0 && output[^1] is RelayOutput.Close)
            {
                return;
            }

            if (_mode == Mode.StartingTls)
            {
                // Nothing else may come before TLS: the client waits for the StartTLS response.
                if (!_client.IsEmpty)
                {
                    throw ClientDataBeforeTls();
                }

                // The server may still answer earlier requests, up to its StartTLS response.
                if (direction == Direction.ClientToServer || (output.Count > 0 && output[^1] is RelayOutput.StartTls))
                {
                    return;
                }
            }
        }
    }

    private static LdapProtocolException ClientDataBeforeTls() => new("the client sent data before TLS started");

    private void HandleRequest(LdapMessage message, byte[] frame, List<RelayOutput> output)
    {
        switch (_filter.Filter(Direction.ClientToServer, message))
        {
            case Verdict.Rewrite rewrite:
                message = rewrite.Message;
                frame = message.Encode();
                break;
            case Verdict.Deny deny:
                if (ResponseTo(message.ProtocolOp, deny.Result) is { } response)
                {
                    output.Add(ToClient(message.MessageId, response));
                }

                return;
            case var verdict when verdict == Verdict.Drop:
                return;
            case var verdict when verdict == Verdict.Disconnect:
                output.Add(new RelayOutput.Close());
                return;
        }

        var id = message.MessageId;
        switch (message.ProtocolOp)
        {
            case ExtendedRequest { RequestName: ExtendedOids.StartTls }:
                HandleStartTls(id, frame, output);
                return;
            case BindRequest bind:
                var layered = bind.Authentication switch
                {
                    BindAuthentication.Sasl sasl => sasl.Mechanism != MechanismNames.External,
                    BindAuthentication.SicilyResponse => true,
                    _ => false,
                };
                _pending[id] = layered ? Pending.LayeredBind : Pending.Bind;
                break;

            // The server answers an abandoned request no more. A bind or StartTLS cannot be abandoned (RFC 4511 section
            // 4.11): what its response changes still counts.
            case AbandonRequest abandon:
                if (_pending.TryGetValue(abandon.MessageId, out var abandoned) && abandoned == Pending.Other)
                {
                    _pending.Remove(abandon.MessageId);
                }

                break;
            case UnbindRequest:
                break;
            default:
                _pending[id] = Pending.Other;
                break;
        }

        output.Add(new RelayOutput.ToServer(frame));
    }

    private void HandleStartTls(int id, byte[] frame, List<RelayOutput> output)
    {
        if (_options.StartTls != StartTlsMode.Deny
            && _pending.Values.Any(p => p is Pending.LayeredBind or Pending.Bind))
        {
            // RFC 4511 section 4.14.1. The response to the bind tells how to read what follows it.
            var busy = new LdapResult(ResultCode.OperationsError, "a bind is in progress");
            output.Add(ToClient(id, new ExtendedResponse(busy, ExtendedOids.StartTls)));
            return;
        }

        switch (_options.StartTls)
        {
            case StartTlsMode.Forward:
                _pending[id] = Pending.StartTls;
                _mode = Mode.StartingTls;
                output.Add(new RelayOutput.ToServer(frame));
                break;
            case StartTlsMode.Local:
                output.Add(ToClient(id, new ExtendedResponse(LdapResult.Success, ExtendedOids.StartTls)));
                _mode = Mode.StartingTls;
                output.Add(new RelayOutput.StartTls(Upstream: false));
                break;
            default:
                var unavailable = new LdapResult(ResultCode.Unavailable, "StartTLS is not available");
                output.Add(ToClient(id, new ExtendedResponse(unavailable, ExtendedOids.StartTls)));
                break;
        }
    }

    private void HandleResponse(LdapMessage message, byte[] frame, List<RelayOutput> output)
    {
        var id = message.MessageId;
        var response = message.ProtocolOp as ResultResponse;
        var isFinal = message.ProtocolOp is not (SearchResultEntry or SearchResultReference or IntermediateResponse);
        Pending? pending = _pending.TryGetValue(id, out var kind) ? kind : null;
        if (isFinal)
        {
            _pending.Remove(id);
        }

        var succeeded = response?.Result.IsSuccess == true;

        // What the client is told of a StartTLS or a bind changes nothing on the wire.
        var delivered = false;
        switch (_filter.Filter(Direction.ServerToClient, message))
        {
            case Verdict.Rewrite rewrite:
                output.Add(new RelayOutput.ToClient(rewrite.Message.Encode()));
                delivered = true;
                break;
            case Verdict.Deny deny:
                if (isFinal)
                {
                    var denied = response is null ? message.ProtocolOp : response with { Result = deny.Result };
                    output.Add(new RelayOutput.ToClient((message with { ProtocolOp = denied }).Encode()));
                }

                break;
            case var verdict when verdict == Verdict.Drop:
                break;
            case var verdict when verdict == Verdict.Disconnect:
                output.Add(new RelayOutput.Close());
                return;
            default:
                output.Add(new RelayOutput.ToClient(frame));
                delivered = true;
                break;
        }

        if (pending == Pending.StartTls && isFinal)
        {
            if (!succeeded)
            {
                _mode = Mode.Messages;
            }
            else if (delivered)
            {
                output.Add(new RelayOutput.StartTls(Upstream: true));
            }
            else
            {
                // The server runs TLS now; the client, told otherwise, would not.
                output.Add(new RelayOutput.Close());
            }
        }
        else if (pending == Pending.LayeredBind && isFinal && succeeded)
        {
            _mode = Mode.AfterLayeredBind;
        }
    }
}
