using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos.Pkinit;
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
    private readonly bool _isUserToUser;
    private readonly byte[]? _channelBinding;
    private readonly GssFlags _flags;

    private State _state;
    private KerberosKey? _sessionKey;
    private KerberosKey? _subkey;
    private DateTimeOffset _authenticatorTime;
    private uint _sequenceNumber;

    /// <param name="kdc">Disposed with this.</param>
    internal KerberosClient(ClientSecurityOptions options, KerberosClientOptions kerberos, IKdcClient kdc)
    {
        _kdc = new KdcSession(GetAccount(options.Credential!, kerberos.Certificate), kdc)
        {
            Workstation = options.Workstation,
            IsForwardable = kerberos.Forwardable,
            Certificate = kerberos.Certificate is null
                ? null
                : new PkinitCredential(
                    kerberos.Certificate, kerberos.KdcAuthorities, kerberos.KdcHostName ?? GetHostName(options.KdcUrl)),
        };
        _isUserToUser = kerberos.UserToUser;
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

        /// <summary>The client is waiting for the server's own ticket.</summary>
        UserTicketReply,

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

    /// <summary>The account, which the certificate names when the caller does not.</summary>
    /// <exception cref="ArgumentException">
    /// The certificate cannot be used, does not name the account, or there is a password too.
    /// </exception>
    internal static NetworkCredential GetAccount(NetworkCredential account, X509Certificate2? certificate)
    {
        if (certificate is null)
        {
            return account;
        }

        if (!certificate.HasPrivateKey || !SignatureAlgorithm.Supports(certificate))
        {
            throw new ArgumentException("the certificate has no private key, or not one for RSA or an elliptic curve");
        }

        if (account.Password.Length != 0)
        {
            throw new ArgumentException("there is a password besides the certificate");
        }

        if (AccountName.Of(account).User.Length != 0)
        {
            return account;
        }

        var name = certificate.GetNameInfo(X509NameType.UpnName, forIssuer: false);
        return string.IsNullOrEmpty(name)
            ? throw new ArgumentException("the credential has no user name, and the certificate no user principal name")
            : new NetworkCredential(name, string.Empty);
    }

    /// <summary>The name of the KDC, when the caller told it.</summary>
    private static string? GetHostName(Uri? url) =>
        url is { HostNameType: UriHostNameType.Dns } && url.Scheme != Uri.UriSchemeHttps ? url.IdnHost : null;

    internal override async ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        switch (_state)
        {
            case State.Initial when _isUserToUser:
                _state = State.UserTicketReply;
                return new SecurityStep(Frame(KerberosFraming.UserTicketRequest, UserTicketRequest.Encode(_service)), false);
            case State.Initial:
            case State.UserTicketReply:
                var user = _state == State.Initial
                    ? null
                    : UserTicketReply.Decode(Unframe(token, KerberosFraming.UserTicketReply));
                using (var granting = await _kdc.LogOnAsync(cancellationToken).ConfigureAwait(false))
                {
                    var service = await _kdc.GetServiceTicketAsync(granting, _service, user, cancellationToken)
                        .ConfigureAwait(false);
                    _state = State.ApplicationReply;
                    return new SecurityStep(Request(service, user is not null), false);
                }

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

    /// <summary>Makes the AP-REQ.</summary>
    /// <param name="service">The ticket for the service, whose key this takes.</param>
    /// <param name="isUserToUser">Whether the ticket is encrypted with the session key of the server's own.</param>
    private byte[] Request(KerberosCredentials service, bool isUserToUser)
    {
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
            ApplicationRequest.MutualRequired | (isUserToUser ? ApplicationRequest.UseSessionKey : 0),
            service.Ticket,
            EncryptedData.Encrypt(_sessionKey, KeyUsage.Authenticator, authenticator.Encode()));
        return Frame(KerberosFraming.ApplicationRequest, message);
    }

    private byte[] Frame(ushort type, byte[] message) =>
        IsDceStyle ? message : KerberosFraming.Encode(type, message, _isUserToUser);

    /// <summary>The message of the server, unless it is an error.</summary>
    private ReadOnlyMemory<byte> Unframe(ReadOnlyMemory<byte> token, ushort expectedType)
    {
        var message = token;
        var type = expectedType;
        var isError = KerberosAsn.GetMessageType(token.Span) == KerberosError.MessageType;
        if (!IsDceStyle && !isError)
        {
            (type, message) = KerberosFraming.Decode(token);
            isError = type == KerberosFraming.Error;
        }

        if (isError)
        {
            throw SspiError.OfKerberos(KerberosError.Decode(message).Code);
        }

        return type == expectedType
            ? message
            : throw new WireFormatException("the server's Kerberos token is not the expected one");
    }

    /// <summary>Checks the server's AP-REP, and answers it in the DCE style.</summary>
    private byte[] Accept(ReadOnlyMemory<byte> token)
    {
        var part = Open(ApplicationReply.Decode(Unframe(token, KerberosFraming.ApplicationReply)), _sessionKey!);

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
