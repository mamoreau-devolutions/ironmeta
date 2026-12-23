using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// The client side of Kerberos (RFC 4120, RFC 4121, MS-KILE). The first step gets a ticket for the user (AS exchange),
/// and with it one for the service (TGS exchange), if need be from one realm to the next. The rest is between the
/// client and the server: AP-REQ, then AP-REP, which proves the server too.
/// </summary>
internal sealed class KerberosClient : Mechanism
{
    /// <summary>The type of the checksum that has the flags and the channel binding (RFC 4121 4.1.1).</summary>
    private const int GssChecksumType = 0x8003;
    private const int GssChecksumLength = 24;

    /// <summary>The realms that the ticket may take to the one of the service.</summary>
    private const int MaxReferrals = 10;

    private static readonly TimeSpan s_lifetime = TimeSpan.FromDays(3);

    private readonly IKdcClient _kdc;
    private readonly string _password;
    private readonly PrincipalName _client;
    private readonly string _domain;
    private readonly PrincipalName _service;
    private readonly string? _workstation;
    private readonly byte[]? _channelBinding;
    private readonly GssFlags _flags;

    private State _state;
    private TimeSpan _clockOffset;
    private KerberosKey? _sessionKey;
    private KerberosKey? _subkey;
    private KerberosProtection? _protection;
    private DateTimeOffset _authenticatorTime;
    private uint _sequenceNumber;

    /// <param name="kdc">Disposed with this.</param>
    internal KerberosClient(ClientSecurityOptions options, AccountName account, IKdcClient kdc)
    {
        _kdc = kdc;
        _password = options.Credential!.Password;
        _service = ParseService(options.TargetName);
        _workstation = options.Workstation;
        _channelBinding = options.ChannelBinding is { } binding ? ChannelBindingHash.Compute(binding) : null;
        IsConfidential = options.Encrypt;
        _flags = GssFlags.Mutual
            | (options.Encrypt ? GssFlags.Confidentiality : 0)
            | (options.Encrypt || options.Sign ? GssFlags.Integrity | GssFlags.Replay | GssFlags.Sequence : 0)
            | (options.DceStyle ? GssFlags.DceStyle : 0);

        var suffix = account.User.LastIndexOf('@');
        _client = suffix >= 0
            ? new PrincipalName(PrincipalName.Enterprise, [account.User])
            : new PrincipalName(PrincipalName.Principal, account.User.Split('/'));
        _domain = account.Domain.Length == 0 && suffix >= 0 ? account.User[(suffix + 1)..] : account.Domain;
    }

    private enum State
    {
        Initial,

        /// <summary>The client is waiting for the server's AP-REP.</summary>
        ApplicationReply,

        Complete,
    }

    [Flags]
    private enum GssFlags
    {
        Mutual = 0x2,
        Replay = 0x4,
        Sequence = 0x8,
        Confidentiality = 0x10,
        Integrity = 0x20,
        DceStyle = 0x1000,
    }

    internal override string PackageName => "Kerberos";

    internal override bool MayWait => true;

    internal override SecuritySizes Sizes => Established.Sizes;

    internal override bool IsConfidential { get; }

    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    private bool IsDceStyle => (_flags & GssFlags.DceStyle) != 0;

    private KerberosProtection Established =>
        _protection ?? throw new InvalidOperationException("the authentication is not complete");

    /// <summary>The time as the KDC has it.</summary>
    private DateTimeOffset Now => Clock.GetUtcNow() + _clockOffset;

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

    internal override byte[] GetSessionKey() => Established.GetSessionKey();

    internal override byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix) =>
        Established.Seal(prefix, data, suffix);

    internal override void Unseal(
        ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token) =>
        Established.Unseal(prefix, data, suffix, token);

    internal override byte[] Sign(ReadOnlySpan<byte> data) => Established.Sign(data);

    internal override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
        Established.VerifySignature(data, token);

    internal override byte[] Wrap(ReadOnlySpan<byte> data) => Established.Wrap(data);

    internal override byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => Established.Unwrap(token, out encrypted);

    internal override byte[] SignMechanismList(ReadOnlySpan<byte> list) => Established.Sign(list);

    internal override void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature) =>
        Established.VerifyMechanismList(list, signature);

    public override void Dispose()
    {
        _sessionKey?.Dispose();
        _subkey?.Dispose();
        _protection?.Dispose();
        _kdc.Dispose();
    }

    /// <summary>Gets the tickets, and makes the AP-REQ.</summary>
    private async ValueTask<byte[]> RequestAsync(CancellationToken cancellationToken)
    {
        var realm = _domain.Length == 0 ? string.Empty : _kdc.GetRealm(_domain);
        if (realm.Length == 0)
        {
            throw SspiError.NoAuthority("the account has no domain, which Kerberos needs to find its KDC");
        }

        using var granting = await LogOnAsync(realm, cancellationToken).ConfigureAwait(false);
        var service = await GetServiceTicketAsync(granting, cancellationToken).ConfigureAwait(false);
        _sessionKey = service.SessionKey;
        _subkey = KerberosKey.Generate(_sessionKey.Type);
        _sequenceNumber = BinaryPrimitives.ReadUInt32LittleEndian(RandomNumberGenerator.GetBytes(sizeof(uint)));
        _authenticatorTime = TruncateToMicroseconds(Now);

        var checksum = new byte[GssChecksumLength];
        BinaryPrimitives.WriteInt32LittleEndian(checksum, ChannelBindingHash.Length);
        _channelBinding?.CopyTo(checksum, sizeof(int));
        BinaryPrimitives.WriteInt32LittleEndian(checksum.AsSpan(sizeof(int) + ChannelBindingHash.Length), (int)_flags);
        var authenticator = new Authenticator
        {
            ClientRealm = service.ClientRealm,
            Client = service.Client,
            ChecksumType = GssChecksumType,
            Checksum = checksum,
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

    /// <summary>The AS exchange: a ticket to ask the KDC of the user's realm for others, with the password.</summary>
    private async ValueTask<Credentials> LogOnAsync(string realm, CancellationToken cancellationToken)
    {
        KerberosKey? key = null;
        try
        {
            string? salt = null;
            var isAdjusted = false;
            while (true)
            {
                var nonce = CreateNonce();
                var body = new KdcRequestBody
                {
                    Options = KdcRequestBody.Renewable | KdcRequestBody.Canonicalize | KdcRequestBody.RenewableOk,
                    Client = _client,
                    Realm = realm,
                    Service = PrincipalName.OfTicketGranting(realm),
                    Till = Now + s_lifetime,
                    Nonce = nonce,
                    Workstation = _workstation,
                };
                var request = KdcRequest.Encode(
                    KdcRequest.Authentication,
                    key is null ? [KdcRequest.PacRequest] : [KdcRequest.EncryptTimestamp(key, Now), KdcRequest.PacRequest],
                    body.Encode());
                var message = await _kdc.SendAsync(realm, true, request, cancellationToken).ConfigureAwait(false);
                if (KerberosAsn.GetMessageType(message.Span) != KerberosError.MessageType)
                {
                    return ReadLogOn(KdcReply.Decode(message, KdcReply.Authentication), key, salt, nonce);
                }

                var error = KerberosError.Decode(message);
                if (error.Code == KerberosErrorCode.TimeSkew && !isAdjusted)
                {
                    // The clock of the KDC is the one that counts, if it takes the password with that time.
                    isAdjusted = true;
                    _clockOffset = error.ServerTime - Clock.GetUtcNow();
                    continue;
                }

                if (error.Code != KerberosErrorCode.PreAuthenticationRequired || key is not null)
                {
                    throw SspiError.OfKerberos(error.Code);
                }

                (key, salt) = ChooseKey(error.Data, realm);
            }
        }
        finally
        {
            key?.Dispose();
        }
    }

    /// <summary>The key of the password, of the first type in the KDC's list that is supported.</summary>
    private (KerberosKey Key, string Salt) ChooseKey(byte[]? data, string realm)
    {
        var infos = data is null ? null : FindKeyInfo(PreAuthenticationData.Decode(data));
        var salt = realm + string.Concat(_client.Components);
        if (infos is null)
        {
            return (EncryptionType.Aes256Sha1.DeriveKey(_password, salt, default), salt);
        }

        foreach (var info in infos)
        {
            if (EncryptionType.Find(info.Type) is { } type)
            {
                salt = info.Salt ?? salt;
                return (type.DeriveKey(_password, salt, info.Parameters), salt);
            }
        }

        throw SspiError.NoCommonEncryption("the account has no AES key, the only kind that is supported");
    }

    private static List<EncryptionTypeInfo>? FindKeyInfo(List<PreAuthenticationData> data)
    {
        foreach (var item in data)
        {
            if (item.Type == PreAuthenticationData.EncryptionTypeInfo)
            {
                return EncryptionTypeInfo.Decode(item.Value);
            }
        }

        return null;
    }

    /// <param name="key">The key that the KDC has accepted; null when it asked for none.</param>
    private Credentials ReadLogOn(KdcReply reply, KerberosKey? key, string? salt, uint nonce)
    {
        KerberosKey? other = null;
        try
        {
            if (key?.Type.Id != reply.Part.EncryptionType)
            {
                var type = EncryptionType.Find(reply.Part.EncryptionType)
                    ?? throw SspiError.NoCommonEncryption("the KDC answered with an encryption type that is not supported");
                var info = FindKeyInfo(reply.Data)?.Find(info => info.Type == type.Id);
                salt = info?.Salt ?? salt ?? (reply.ClientRealm + string.Concat(reply.Client.Components));
                other = type.DeriveKey(_password, salt, info?.Parameters);
            }

            byte[] clear;
            try
            {
                clear = reply.Part.Decrypt(other ?? key!, KeyUsage.AuthenticationReply);
            }
            catch (SecurityContextException e) when (key is null && e.Error == SecurityError.MessageAltered)
            {
                // This KDC gives the ticket to anyone, and leaves it to the client to find out about the password.
                throw SspiError.LogonDenied("the password is most likely wrong: it does not decrypt the ticket of the user");
            }

            var credentials = ReadPart(reply, clear, nonce);
            if (reply.Ticket.Service.TicketGrantingRealm is null)
            {
                credentials.Dispose();
                throw SspiError.InvalidToken("the KDC sent a ticket for something else than was asked for");
            }

            return credentials;
        }
        finally
        {
            other?.Dispose();
        }
    }

    /// <summary>The TGS exchange: a ticket for the service, from the KDC of its realm.</summary>
    private async ValueTask<Credentials> GetServiceTicketAsync(Credentials granting, CancellationToken cancellationToken)
    {
        var home = granting.Realm;
        var realm = home;
        var current = granting;
        try
        {
            for (var referrals = 0; referrals <= MaxReferrals; referrals++)
            {
                var next = await AskAsync(realm).ConfigureAwait(false);
                if (next.Ticket.Service.Names(_service) || next.Ticket.Service.TicketGrantingRealm is not { } nextRealm)
                {
                    return next;
                }

                // A ticket for the KDC of another realm, which is closer to the service.
                Release(next);
                if (nextRealm.Equals(realm, StringComparison.OrdinalIgnoreCase))
                {
                    throw SspiError.NoAuthority("the KDC refers the client to its own realm");
                }

                realm = nextRealm;
            }

            throw SspiError.NoAuthority("the KDCs refer the client to too many realms");
        }
        finally
        {
            Release(null);
        }

        async ValueTask<Credentials> AskAsync(string realm)
        {
            var nonce = CreateNonce();
            var body = new KdcRequestBody
            {
                Options = KdcRequestBody.Renewable | KdcRequestBody.Canonicalize,
                Realm = realm,
                Service = _service,
                Till = Now + s_lifetime,
                Nonce = nonce,
            }.Encode();
            var authenticator = new Authenticator
            {
                ClientRealm = current.ClientRealm,
                Client = current.Client,
                ChecksumType = current.SessionKey.Type.ChecksumType,
                Checksum = current.SessionKey.ComputeChecksum(KeyUsage.TicketGrantingRequestChecksum, body),
                Time = Now,
                SequenceNumber = CreateNonce(),
            };
            var proof = ApplicationRequest.Encode(
                0,
                current.Ticket,
                EncryptedData.Encrypt(
                    current.SessionKey, KeyUsage.TicketGrantingRequestAuthenticator, authenticator.Encode()));
            var request = KdcRequest.Encode(
                KdcRequest.TicketGranting,
                [new(PreAuthenticationData.TicketGrantingRequest, proof), KdcRequest.PacOptions],
                body);
            var isHome = realm.Equals(home, StringComparison.OrdinalIgnoreCase);
            var message = await _kdc.SendAsync(realm, isHome, request, cancellationToken).ConfigureAwait(false);
            if (KerberosAsn.GetMessageType(message.Span) == KerberosError.MessageType)
            {
                throw SspiError.OfKerberos(KerberosError.Decode(message).Code);
            }

            var reply = KdcReply.Decode(message, KdcReply.TicketGranting);
            return ReadPart(reply, reply.Part.Decrypt(current.SessionKey, KeyUsage.TicketGrantingReply), nonce);
        }

        // The first ones are the caller's.
        void Release(Credentials? next)
        {
            if (current != granting)
            {
                current.Dispose();
            }

            current = next ?? granting;
        }
    }

    /// <summary>
    /// Checks what the KDC has encrypted, which is what proves that it is the KDC, against the rest of its reply.
    /// </summary>
    private static Credentials ReadPart(KdcReply reply, byte[] clear, uint nonce)
    {
        try
        {
            var part = KdcReplyPart.Decode(clear);
            if (part.Nonce != nonce)
            {
                part.SessionKey.Dispose();
                throw SspiError.MessageAltered("the KDC's reply is for another request");
            }

            if (!part.Realm.Equals(reply.Ticket.Realm, StringComparison.OrdinalIgnoreCase)
                || !part.Service.Names(reply.Ticket.Service))
            {
                part.SessionKey.Dispose();
                throw SspiError.MessageAltered("the KDC's ticket is not for the service that its reply names");
            }

            return new Credentials(reply.ClientRealm, reply.Client, part.Realm, reply.Ticket, part.SessionKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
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

        var clear = ApplicationReply.Decode(message).Decrypt(_sessionKey!, KeyUsage.ApplicationReply);
        ApplicationReplyPart part;
        try
        {
            part = ApplicationReplyPart.Decode(clear);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }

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

        _protection = new KerberosProtection(key, true, hasAcceptorSubkey, _sequenceNumber, sequenceNumber, IsDceStyle);
        if (!IsDceStyle)
        {
            return [];
        }

        // The third leg tells the server that the client has its number (MS-KILE 3.4.5.1).
        var now = Now;
        var answer = new ApplicationReplyPart(now, now.GetMicroseconds(), null, sequenceNumber);
        return ApplicationReply.Encode(EncryptedData.Encrypt(_sessionKey!, KeyUsage.ApplicationReply, answer.Encode()));
    }

    private static uint CreateNonce() => (uint)RandomNumberGenerator.GetInt32(1, int.MaxValue);

    private static DateTimeOffset TruncateToMicroseconds(DateTimeOffset time) =>
        new(time.UtcTicks - (time.UtcTicks % TimeSpan.TicksPerMicrosecond), TimeSpan.Zero);

    /// <summary>A ticket, whose it is, and the key that goes with it.</summary>
    /// <param name="Realm">The realm of the KDC that gave the ticket.</param>
    private sealed record Credentials(
        string ClientRealm, PrincipalName Client, string Realm, Ticket Ticket, KerberosKey SessionKey) : IDisposable
    {
        public void Dispose() => SessionKey.Dispose();
    }
}
