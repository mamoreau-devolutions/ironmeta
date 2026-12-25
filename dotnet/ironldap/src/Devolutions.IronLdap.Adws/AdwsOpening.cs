using System.Buffers;
using System.Security.Authentication;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Adws;

/// <summary>What to do next to open a session.</summary>
/// <param name="ToSend">Bytes to send; empty when there are none.</param>
/// <param name="NeedsMore">Whether to receive more bytes before the next step.</param>
/// <param name="Channel">The open session, once <paramref name="ToSend"/> is sent; it is then the caller's.</param>
public readonly record struct AdwsOpeningStep(byte[] ToSend, bool NeedsMore, AdwsChannel? Channel)
{
    internal static AdwsOpeningStep Receive { get; } = new([], true, null);

    internal static AdwsOpeningStep Send(byte[] bytes) => new(bytes, false, null);
}

/// <summary>
/// The opening of a session, on one side, without I/O: call <see cref="AdvanceAsync"/> and do what it says until it gives a
/// channel. It owns the security context until then.
/// </summary>
public abstract class AdwsOpening : IDisposable
{
    private readonly int _maxMessage;
    private bool _isOver;

    private protected AdwsOpening(int maxMessage) => _maxMessage = maxMessage;

    private protected ReceiveBuffer Buffer { get; } = new();

    private protected AdwsChannel? Channel { get; private set; }

    /// <summary>Adds bytes that came from the network.</summary>
    public void Receive(ReadOnlySpan<byte> bytes)
    {
        if (Channel is null)
        {
            Buffer.Append(bytes);
        }
        else
        {
            Channel.Receive(bytes);
        }
    }

    /// <summary>Goes on with what was received. After an exception, the session has failed.</summary>
    public async ValueTask<AdwsOpeningStep> AdvanceAsync(CancellationToken cancellationToken = default)
    {
        if (_isOver)
        {
            throw new InvalidOperationException("the opening of the session is over");
        }

        // Until this step succeeds.
        _isOver = true;
        var step = await StepAsync(cancellationToken).ConfigureAwait(false);
        _isOver = step.Channel is not null;
        if (_isOver)
        {
            Channel = null;
        }

        return step;
    }

    public void Dispose()
    {
        _isOver = true;
        DisposeSecurity();
        Channel?.Dispose();
        Channel = null;
        GC.SuppressFinalize(this);
    }

    /// <summary>Disposes of what authenticates, when the session does not have it.</summary>
    private protected abstract void DisposeSecurity();

    private protected abstract ValueTask<AdwsOpeningStep> StepAsync(CancellationToken cancellationToken);

    /// <summary>Goes on with the protected stream, which starts with the bytes left.</summary>
    private protected AdwsChannel Protect(ISecurityContext context)
    {
        Channel = new AdwsChannel(context, _maxMessage);
        Channel.Receive(Buffer.TakeAll());
        return Channel;
    }

    /// <summary>Takes a frame of the handshake; null when more bytes are needed.</summary>
    private protected (HandshakeType Type, byte[] Token)? TakeHandshake()
    {
        if (!NegotiateFraming.TryReadHandshake(Buffer.Span, out var type, out var payload, out var length))
        {
            return null;
        }

        var token = payload.ToArray();
        Buffer.Consume(length);
        return type == HandshakeType.Error
            ? throw new AdwsLogonException(NegotiateFraming.ReadError(token))
            : (type, token);
    }

    /// <summary>The frame of a token; done is said once this side has nothing more to do.</summary>
    private protected static byte[] Handshake(ReadOnlySpan<byte> token, bool isDone)
    {
        var writer = new ArrayBufferWriter<byte>();
        NegotiateFraming.WriteHandshake(writer, isDone ? HandshakeType.Done : HandshakeType.InProgress, token);
        return writer.WrittenSpan.ToArray();
    }
}

/// <summary>
/// The opening of a session by the client. The security context must sign and encrypt, for the SPNEGO package.
/// </summary>
public sealed class AdwsClientOpening : AdwsOpening
{
    private readonly byte[] _preamble;
    private readonly ISecurityContext _context;
    private State _state;
    private bool _isGiven;

    /// <param name="via">The service, a <c>net.tcp://</c> URI: see <see cref="AdwsServices.GetAddress"/>.</param>
    /// <param name="context">The security context, of which this takes the ownership.</param>
    /// <param name="maxMessage">The largest message that the server may send.</param>
    public AdwsClientOpening(string via, ISecurityContext context, int maxMessage = AdwsChannel.DefaultMaxMessage)
        : base(maxMessage)
    {
        ArgumentNullException.ThrowIfNull(context);
        _preamble = MessageFraming.Preamble(via);
        _context = context;
    }

    /// <summary>
    /// Whether the server has the client's token and did not answer it yet. A connection that ends here was most likely
    /// refused.
    /// </summary>
    public bool IsAuthenticating => _state == State.Handshake;

    private enum State
    {
        Start,
        Upgrade,
        Handshake,
        Preamble,
    }

    private protected override void DisposeSecurity()
    {
        if (Channel is null && !_isGiven)
        {
            _context.Dispose();
        }
    }

    private protected override async ValueTask<AdwsOpeningStep> StepAsync(CancellationToken cancellationToken)
    {
        switch (_state)
        {
            case State.Start:
                _state = State.Upgrade;
                return AdwsOpeningStep.Send(_preamble);

            case State.Upgrade:
                if (!MessageFraming.TryRead(Buffer.Span, 0, out var record, out var length))
                {
                    return AdwsOpeningStep.Receive;
                }

                Buffer.Consume(length);
                Expect(record, FramingRecordType.UpgradeResponse);
                _state = State.Handshake;
                var first = await _context.StepAsync(default, cancellationToken).ConfigureAwait(false);
                return AdwsOpeningStep.Send(Handshake(first.Token.Span, first.IsComplete));

            case State.Handshake:
                if (TakeHandshake() is not { } frame)
                {
                    return AdwsOpeningStep.Receive;
                }

                byte[] toSend = [];
                if (frame.Type == HandshakeType.InProgress)
                {
                    var step = await _context.StepAsync(frame.Token, cancellationToken).ConfigureAwait(false);
                    return AdwsOpeningStep.Send(Handshake(step.Token.Span, step.IsComplete));
                }

                if (frame.Token.Length > 0)
                {
                    var step = await _context.StepAsync(frame.Token, cancellationToken).ConfigureAwait(false);
                    toSend = step.Token.IsEmpty ? [] : Handshake(step.Token.Span, isDone: true);
                }

                if (!_context.IsComplete)
                {
                    throw new WireFormatException("the server ended the authentication too early");
                }

                _state = State.Preamble;
                return AdwsOpeningStep.Send([.. toSend, .. Protect(_context).Record(FramingRecordType.PreambleEnd)]);

            default:
                if (!Channel!.TryRead(out var incoming))
                {
                    return AdwsOpeningStep.Receive;
                }

                Expect(incoming.Record, FramingRecordType.PreambleAck);
                _isGiven = true;
                return new([], false, Channel);
        }
    }

    private static void Expect(FramingRecord record, FramingRecordType type)
    {
        if (record.Type == FramingRecordType.Fault)
        {
            throw new AdwsSessionException(record.Text);
        }

        if (record.Type != type)
        {
            throw new WireFormatException($"{record.Type} in place of {type}");
        }
    }
}

/// <summary>The opening of a session by the server.</summary>
public sealed class AdwsServerOpening : AdwsOpening
{
    /// <summary><c>SEC_E_LOGON_DENIED</c>.</summary>
    private const uint LogonDenied = 0x8009030C;

    private readonly Acceptor _acceptor;
    private State _state;

    /// <param name="acceptor">Whom to accept: <see cref="Acceptor.Spnego"/>. This takes the ownership of it.</param>
    /// <param name="maxMessage">The largest message that the client may send.</param>
    public AdwsServerOpening(Acceptor acceptor, int maxMessage = AdwsChannel.DefaultMaxMessage)
        : base(maxMessage)
    {
        ArgumentNullException.ThrowIfNull(acceptor);
        _acceptor = acceptor;
    }

    private enum State
    {
        Preamble,
        Handshake,
        PreambleEnd,
        Open,
    }

    /// <summary>The URI of the service that the client asked for: check it, as this does not.</summary>
    public string Via { get; private set; } = "";

    /// <summary>The client, once it is authenticated.</summary>
    public AcceptedClient? Client { get; private set; }

    /// <summary>
    /// Whether <see cref="Client"/> is one of the accounts of the acceptor. A Kerberos ticket proves who a client is, not that
    /// it may come in.
    /// </summary>
    public bool HasAccount => _acceptor.ClientAccount is not null;

    /// <summary>
    /// What tells a client that its authentication failed with <paramref name="error"/>; empty for another error.
    /// </summary>
    public static byte[] Refusal(Exception error) => error is AuthenticationException and not AdwsLogonException
        ? NegotiateFraming.Error(LogonDenied)
        : [];

    private protected override void DisposeSecurity() => _acceptor.Dispose();

    private protected override async ValueTask<AdwsOpeningStep> StepAsync(CancellationToken cancellationToken)
    {
        switch (_state)
        {
            case State.Preamble:
                while (MessageFraming.TryRead(Buffer.Span, 0, out var record, out var length))
                {
                    Buffer.Consume(length);
                    if (ReadPreamble(record))
                    {
                        _state = State.Handshake;
                        return AdwsOpeningStep.Send([(byte)FramingRecordType.UpgradeResponse]);
                    }
                }

                return AdwsOpeningStep.Receive;

            case State.Handshake:
                if (TakeHandshake() is not { } frame)
                {
                    return AdwsOpeningStep.Receive;
                }

                var step = await _acceptor.StepAsync(frame.Token, cancellationToken).ConfigureAwait(false);
                if (step.Client is not null)
                {
                    Client = step.Client;
                    Protect(_acceptor.TakeContext());
                    _state = State.PreambleEnd;
                }

                return AdwsOpeningStep.Send(Handshake(step.Token, step.Client is not null));

            case State.PreambleEnd:
                if (!Channel!.TryRead(out var incoming))
                {
                    return AdwsOpeningStep.Receive;
                }

                if (incoming.Record.Type != FramingRecordType.PreambleEnd)
                {
                    throw new WireFormatException("the client did not end the preamble");
                }

                _state = State.Open;
                return AdwsOpeningStep.Send(Channel.Record(FramingRecordType.PreambleAck));

            default:
                return new([], false, Channel);
        }
    }

    /// <summary>Checks a record of the preamble; true for the last one.</summary>
    private bool ReadPreamble(FramingRecord record)
    {
        var payload = record.Payload.Span;
        switch (record.Type)
        {
            case FramingRecordType.Version when payload[0] == 1:
            case FramingRecordType.Mode when payload[0] == MessageFraming.DuplexMode:
            case FramingRecordType.KnownEncoding when payload[0] == MessageFraming.BinarySessionEncoding:
                return false;
            case FramingRecordType.Via:
                Via = record.Text;
                return false;
            case FramingRecordType.UpgradeRequest when record.Text == MessageFraming.NegotiateUpgrade && Via.Length > 0:
                return true;
            default:
                throw new WireFormatException($"unexpected record {record.Type}");
        }
    }
}
