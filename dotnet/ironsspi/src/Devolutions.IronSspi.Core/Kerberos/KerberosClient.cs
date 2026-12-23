using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// The client side of Kerberos (RFC 4120, RFC 4121, MS-KILE). The first step gets a ticket for the user (AS exchange),
/// and with it one for the service (TGS exchange), if need be from one realm to the next. The rest is between the
/// client and the server: AP-REQ, then AP-REP, which proves the server too.
/// </summary>
internal sealed class KerberosClient : KerberosMechanism
{
    private readonly KdcSession _kdc;
    private readonly PrincipalName _service;
    private readonly byte[]? _channelBinding;
    private readonly GssFlags _flags;

    private State _state;
    private KerberosKey? _sessionKey;
    private KerberosKey? _subkey;
    private DateTimeOffset _authenticatorTime;
    private uint _sequenceNumber;

    /// <param name="kdc">Disposed with this.</param>
    internal KerberosClient(ClientSecurityOptions options, IKdcClient kdc)
    {
        _kdc = new KdcSession(options.Credential!, kdc) { Workstation = options.Workstation };
        _service = ParseService(options.TargetName);
        _channelBinding = options.ChannelBinding is { } binding ? ChannelBindingHash.Compute(binding) : null;
        IsConfidential = options.Encrypt;
        _flags = GssFlags.Mutual
            | (options.Encrypt ? GssFlags.Confidentiality : 0)
            | (options.Encrypt || options.Sign ? GssFlags.Integrity | GssFlags.Replay | GssFlags.Sequence : 0)
            | (options.DceStyle ? GssFlags.DceStyle : 0);
    }

    private enum State
    {
        Initial,

        /// <summary>The client is waiting for the server's AP-REP.</summary>
        ApplicationReply,

        Complete,
    }

    internal override bool MayWait => true;

    internal override bool IsConfidential { get; }

    private bool IsDceStyle => (_flags & GssFlags.DceStyle) != 0;

    /// <summary>The parts of a service principal name.</summary>
    /// <exception cref="ArgumentException">It is none.</exception>
    internal static PrincipalName ParseService(string name)
    {
        var parts = name.Split('/');
        return parts.Length > 1 && !parts.Contains(string.Empty)
            ? new PrincipalName(PrincipalName.Service, parts)
            : throw new ArgumentException("the target name must be a service principal name, such as host/server.example.com");
    }

    internal override async ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        switch (_state)
        {
            case State.Initial:
                var request = await RequestAsync(cancellationToken).ConfigureAwait(false);
                _state = State.ApplicationReply;
                return new SecurityStep(request, false);
            case State.ApplicationReply:
                var answer = Accept(token);
                _state = State.Complete;
                return new SecurityStep(answer, true);
            default:
                throw SspiError.InvalidToken("the server sent one more Kerberos token than expected");
        }
    }

    public override void Dispose()
    {
        _sessionKey?.Dispose();
        _subkey?.Dispose();
        _kdc.Dispose();
        base.Dispose();
    }

    /// <summary>Gets the tickets, and makes the AP-REQ.</summary>
    private async ValueTask<byte[]> RequestAsync(CancellationToken cancellationToken)
    {
        using var granting = await _kdc.LogOnAsync(cancellationToken).ConfigureAwait(false);
        var service = await _kdc.GetServiceTicketAsync(granting, _service, cancellationToken).ConfigureAwait(false);
        _sessionKey = service.SessionKey;
        _subkey = KerberosKey.Generate(_sessionKey.Type);
        _sequenceNumber = CreateSequenceNumber();
        _authenticatorTime = TruncateToMicroseconds(_kdc.Now);

        var checksum = new byte[GssChecksumLength];
        BinaryPrimitives.WriteInt32LittleEndian(checksum, ChannelBindingHash.Length);
        _channelBinding?.CopyTo(checksum, sizeof(int));
        BinaryPrimitives.WriteInt32LittleEndian(checksum.AsSpan(sizeof(int) + ChannelBindingHash.Length), (int)_flags);
        var authenticator = new Authenticator
        {
            ClientRealm = service.ClientRealm,
            Client = service.Client,
            Checksum = new Checksum(GssChecksumType, checksum),
            Time = _authenticatorTime,
            Subkey = _subkey,
            SequenceNumber = _sequenceNumber,
            IsChannelBound = _channelBinding is not null,
        };
        var message = ApplicationRequest.Encode(
            ApplicationRequest.MutualRequired,
            service.Ticket,
            EncryptedData.Encrypt(_sessionKey, KeyUsage.Authenticator, authenticator.Encode()));
        return IsDceStyle ? message : KerberosFraming.Encode(KerberosFraming.ApplicationRequest, message);
    }

    /// <summary>Checks the server's AP-REP, and answers it in the DCE style.</summary>
    private byte[] Accept(ReadOnlyMemory<byte> token)
    {
        var message = token;
        var type = KerberosAsn.GetMessageType(token.Span);
        if (!IsDceStyle && type != KerberosError.MessageType)
        {
            (var tokenType, message) = KerberosFraming.Decode(token);
            type = KerberosAsn.GetMessageType(message.Span);
            if (tokenType != (type == KerberosError.MessageType ? KerberosFraming.Error : KerberosFraming.ApplicationReply))
            {
                throw new WireFormatException("the server's Kerberos token is not a reply");
            }
        }

        if (type == KerberosError.MessageType)
        {
            throw SspiError.OfKerberos(KerberosError.Decode(message).Code);
        }

        var part = Open(ApplicationReply.Decode(message), _sessionKey!);

        // Only who can read the ticket knows the time in the authenticator, which makes this the server's proof.
        if (part.Time.UtcTicks != _authenticatorTime.UtcTicks - (_authenticatorTime.UtcTicks % TimeSpan.TicksPerSecond)
            || part.Microseconds != _authenticatorTime.GetMicroseconds()
            || part.SequenceNumber is not { } sequenceNumber)
        {
            part.Subkey?.Dispose();
            throw SspiError.MutualAuthenticationFailed();
        }

        var hasAcceptorSubkey = part.Subkey is not null;
        var key = part.Subkey ?? _subkey!;
        if (!hasAcceptorSubkey)
        {
            _subkey = null;
        }

        Protection = new KerberosProtection(key, true, hasAcceptorSubkey, _sequenceNumber, sequenceNumber, IsDceStyle);
        if (!IsDceStyle)
        {
            return [];
        }

        // The third leg tells the server that the client has its number (MS-KILE 3.4.5.1).
        var now = _kdc.Now;
        var answer = new ApplicationReplyPart(now, now.GetMicroseconds(), null, sequenceNumber);
        return ApplicationReply.Encode(EncryptedData.Encrypt(_sessionKey!, KeyUsage.ApplicationReply, answer.Encode()));
    }

    private static DateTimeOffset TruncateToMicroseconds(DateTimeOffset time) =>
        new(time.UtcTicks - (time.UtcTicks % TimeSpan.TicksPerMicrosecond), TimeSpan.Zero);
}
