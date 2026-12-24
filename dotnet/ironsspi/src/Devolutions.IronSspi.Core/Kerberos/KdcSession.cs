using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos.Pkinit;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>A ticket, whose it is, and the key that goes with it.</summary>
/// <param name="Realm">The realm of the KDC that gave the ticket.</param>
internal sealed record KerberosCredentials(
    string ClientRealm, PrincipalName Client, string Realm, Ticket Ticket, KerberosKey SessionKey) : IDisposable
{
    public void Dispose() => SessionKey.Dispose();
}

/// <summary>The exchanges of one account with the KDCs (RFC 4120 3.1 and 3.3), for its tickets.</summary>
/// <param name="account">
/// The account with its password, if it has one, whose realm is its domain or what follows its <c>@</c>.
/// </param>
/// <param name="kdc">Disposed with this.</param>
internal sealed class KdcSession(NetworkCredential account, IKdcClient kdc) : IDisposable
{
    /// <summary>The realms that the ticket may take to the one of the service.</summary>
    private const int MaxReferrals = 10;

    private static readonly TimeSpan s_lifetime = TimeSpan.FromDays(3);

    private readonly string _password = account.Password;
    private readonly PrincipalName _client = GetClient(AccountName.Of(account).User);
    private readonly string _domain = GetDomain(AccountName.Of(account));

    private TimeSpan _clockOffset;

    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>The name of this computer for the KDC; null to leave it out.</summary>
    internal string? Workstation { get; init; }

    /// <summary>
    /// Asks for tickets that can be exchanged for others for another address, which delegating them to a server takes.
    /// </summary>
    internal bool IsForwardable { get; init; }

    /// <summary>What the account logs on with instead of the password; null for the password.</summary>
    internal PkinitCredential? Certificate { get; init; }

    /// <summary>The time as the KDC has it.</summary>
    internal DateTimeOffset Now => Clock.GetUtcNow() + _clockOffset;

    public void Dispose() => kdc.Dispose();

    /// <summary>
    /// The AS exchange: a ticket to ask the KDC of the user's realm for others, with the password or the certificate.
    /// </summary>
    internal ValueTask<KerberosCredentials> LogOnAsync(CancellationToken cancellationToken)
    {
        var realm = _domain.Length == 0 ? string.Empty : kdc.GetRealm(_domain);
        if (realm.Length == 0)
        {
            throw SspiError.NoAuthority("the account has no domain, which Kerberos needs to find its KDC");
        }

        return Certificate is null
            ? LogOnAsync(realm, cancellationToken)
            : LogOnAsync(realm, Certificate, cancellationToken);
    }

    private async ValueTask<KerberosCredentials> LogOnAsync(string realm, CancellationToken cancellationToken)
    {
        KerberosKey? key = null;
        try
        {
            string? salt = null;
            var isAdjusted = false;
            while (true)
            {
                var nonce = CreateNonce();
                var request = KdcRequest.Encode(
                    KdcRequest.Authentication,
                    key is null ? [KdcRequest.PacRequest] : [KdcRequest.EncryptTimestamp(key, Now), KdcRequest.PacRequest],
                    CreateLogOnBody(realm, nonce));
                var message = await kdc.SendAsync(realm, true, request, cancellationToken).ConfigureAwait(false);
                if (KerberosAsn.GetMessageType(message) != KerberosError.MessageType)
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

    /// <summary>The AS exchange with PKINIT (RFC 4556).</summary>
    private async ValueTask<KerberosCredentials> LogOnAsync(
        string realm, PkinitCredential certificate, CancellationToken cancellationToken)
    {
        using var exchange = new PkinitExchange(certificate);
        byte[]? freshness = null;
        var isSigned = false;
        var isAdjusted = false;
        while (true)
        {
            // The first request is only for what the KDC wants to be signed with the next one, if anything (RFC 8070).
            var nonce = CreateNonce();
            var body = CreateLogOnBody(realm, nonce);
            PreAuthenticationData[] data = isSigned
                ? [exchange.CreateRequest(body, nonce, Now, freshness), KdcRequest.PacRequest, KdcRequest.ChecksumRequest]
                : [KdcRequest.FreshnessRequest, KdcRequest.PacRequest];
            var request = KdcRequest.Encode(KdcRequest.Authentication, data, body);
            var message = await kdc.SendAsync(realm, true, request, cancellationToken).ConfigureAwait(false);
            if (KerberosAsn.GetMessageType(message) != KerberosError.MessageType)
            {
                if (isSigned)
                {
                    return ReadLogOn(KdcReply.Decode(message, KdcReply.Authentication), exchange, realm, nonce, request);
                }

                // The KDC gives the ticket to anyone, encrypted with the key of a password.
                isSigned = true;
                continue;
            }

            var error = KerberosError.Decode(message);
            switch (error.Code)
            {
                case KerberosErrorCode.TimeSkew when !isAdjusted:
                    isAdjusted = true;
                    _clockOffset = error.ServerTime - Clock.GetUtcNow();
                    break;
                case KerberosErrorCode.PreAuthenticationRequired when !isSigned:
                    freshness = error.Data is null
                        ? null
                        : Find(PreAuthenticationData.Decode(error.Data), PreAuthenticationData.Freshness);
                    isSigned = true;
                    break;

                // What Windows Server 2016 says to the first request.
                case KerberosErrorCode.EncryptionTypeUnsupported when !isSigned:
                    isSigned = true;
                    break;
                case KerberosErrorCode.KeyParametersNotAccepted when exchange.TryNextCurve():
                    break;
                default:
                    throw SspiError.OfCertificateLogOn(error.Code);
            }
        }
    }

    private byte[] CreateLogOnBody(string realm, uint nonce) => new KdcRequestBody
    {
        Options = KdcRequestBody.Renewable | KdcRequestBody.Canonicalize | KdcRequestBody.RenewableOk
            | (IsForwardable ? KdcRequestBody.Forwardable : 0),
        Client = _client,
        Realm = realm,
        Service = PrincipalName.OfTicketGranting(realm),
        Till = Now + s_lifetime,
        Nonce = nonce,
        Workstation = Workstation,
    }.Encode();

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

    private static List<EncryptionTypeInfo>? FindKeyInfo(List<PreAuthenticationData> data) =>
        Find(data, PreAuthenticationData.EncryptionTypeInfo) is { } value ? EncryptionTypeInfo.Decode(value) : null;

    /// <summary>The first of the type; null when there is none.</summary>
    private static byte[]? Find(List<PreAuthenticationData> data, int type)
    {
        foreach (var item in data)
        {
            if (item.Type == type)
            {
                return item.Value;
            }
        }

        return null;
    }

    /// <param name="key">The key that the KDC has accepted; null when it asked for none.</param>
    private KerberosCredentials ReadLogOn(KdcReply reply, KerberosKey? key, string? salt, uint nonce)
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

            return ReadGranting(reply, ReadPart(reply, clear, nonce));
        }
        finally
        {
            other?.Dispose();
        }
    }

    /// <summary>Checks that the KDC is one, and reads its reply with the key that both agreed on.</summary>
    private KerberosCredentials ReadLogOn(
        KdcReply reply, PkinitExchange exchange, string realm, uint nonce, byte[] request)
    {
        var type = EncryptionType.Find(reply.Part.EncryptionType)
            ?? throw SspiError.NoCommonEncryption("the KDC answered with an encryption type that is not supported");
        var answer = Find(reply.Data, PreAuthenticationData.PublicKeyReply)
            ?? throw SspiError.UntrustedKdc("the KDC did not answer to the certificate");

        // Not the time of the KDC, which anyone could have told: a certificate that has expired would be valid again.
        using var key = exchange.ReadReply(answer, type, realm, nonce, Clock.GetUtcNow());
        var clear = reply.Part.Decrypt(key, KeyUsage.AuthenticationReply);
        return ReadGranting(reply, ReadPart(reply, clear, nonce, part => CheckClient(reply, part, key, realm, request)));
    }

    /// <summary>
    /// Checks that the ticket is for the account that was asked for. The key does not tell, as it does with a password:
    /// the KDC agrees on one with whoever signs the request.
    /// </summary>
    /// <param name="key">That of the encrypted part.</param>
    /// <param name="request">The whole message to the KDC.</param>
    private void CheckClient(KdcReply reply, KdcReplyPart part, KerberosKey key, string realm, byte[] request)
    {
        var data = part.Data is null ? null : Find(PreAuthenticationData.Decode(part.Data), PreAuthenticationData.RequestChecksum);
        if (data is not null)
        {
            var checksum = Checksum.Decode(data);
            if (checksum.Type != key.Type.ChecksumType
                || !key.VerifyChecksum(KeyUsage.AuthenticationRequest, checksum.Value, request))
            {
                throw SspiError.MessageAltered("the KDC answered to another request than the one that was sent");
            }

            return;
        }

        // Nothing protects this name, but a KDC takes the ticket only from the client that is named in it. The name that
        // the KDC has for a user principal name could be any.
        if (_client.Type == PrincipalName.Enterprise
            || !reply.Client.Names(_client)
            || !WindowsCapitals.AreSame(reply.ClientRealm, realm))
        {
            throw SspiError.UntrustedKdc("the KDC did not confirm that its ticket is for the account that was asked for");
        }
    }

    private static KerberosCredentials ReadGranting(KdcReply reply, KerberosCredentials credentials)
    {
        if (reply.Ticket.Service.TicketGrantingRealm is null)
        {
            credentials.Dispose();
            throw SspiError.InvalidToken("the KDC sent a ticket for something else than was asked for");
        }

        return credentials;
    }

    /// <summary>The TGS exchange: a ticket for the service, from the KDC of its realm.</summary>
    /// <param name="granting">The ticket of <see cref="LogOnAsync"/>.</param>
    /// <param name="service">The name of the service.</param>
    /// <param name="user">
    /// The ticket of the user who is the service, whose session key is to encrypt the new one; null for the key of the
    /// service.
    /// </param>
    /// <param name="cancellationToken">Ends the exchange.</param>
    internal async ValueTask<KerberosCredentials> GetServiceTicketAsync(
        KerberosCredentials granting, PrincipalName service, Ticket? user, CancellationToken cancellationToken)
    {
        var home = granting.Realm;
        var realm = home;
        var current = granting;
        try
        {
            for (var referrals = 0; referrals <= MaxReferrals; referrals++)
            {
                var nonce = CreateNonce();
                var request = CreateServiceRequest(current, realm, service, user, nonce);
                var isHome = WindowsCapitals.AreSame(realm, home);
                var message = await kdc.SendAsync(realm, isHome, request, cancellationToken).ConfigureAwait(false);
                var next = ReadService(message, current.SessionKey, nonce);
                if (next.Ticket.Service.Names(service) || next.Ticket.Service.TicketGrantingRealm is not { } nextRealm)
                {
                    return next;
                }

                // A ticket for the KDC of another realm, which is closer to the service.
                Release(next);
                if (WindowsCapitals.AreSame(nextRealm, realm))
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

        // The first ones are the caller's.
        void Release(KerberosCredentials? next)
        {
            if (current != granting)
            {
                current.Dispose();
            }

            current = next ?? granting;
        }
    }

    /// <param name="current">The ticket for the KDC of the realm.</param>
    private byte[] CreateServiceRequest(
        KerberosCredentials current, string realm, PrincipalName service, Ticket? user, uint nonce)
    {
        var body = new KdcRequestBody
        {
            Options = KdcRequestBody.Renewable | KdcRequestBody.Canonicalize
                | (IsForwardable ? KdcRequestBody.Forwardable : 0)
                | (user is null ? 0 : KdcRequestBody.EncryptInSessionKey),
            Realm = realm,
            Service = service,
            Till = Now + s_lifetime,
            Nonce = nonce,
            AdditionalTicket = user,
        }.Encode();
        var authenticator = new Authenticator
        {
            ClientRealm = current.ClientRealm,
            Client = current.Client,
            Checksum = new Checksum(
                current.SessionKey.Type.ChecksumType,
                current.SessionKey.ComputeChecksum(KeyUsage.TicketGrantingRequestChecksum, body)),
            Time = Now,
            SequenceNumber = CreateNonce(),
        };
        var proof = ApplicationRequest.Encode(
            0,
            current.Ticket,
            EncryptedData.Encrypt(current.SessionKey, KeyUsage.TicketGrantingRequestAuthenticator, authenticator.Encode()));
        return KdcRequest.Encode(
            KdcRequest.TicketGranting,
            [new(PreAuthenticationData.TicketGrantingRequest, proof), KdcRequest.PacOptions],
            body);
    }

    private static KerberosCredentials ReadService(byte[] message, KerberosKey sessionKey, uint nonce)
    {
        if (KerberosAsn.GetMessageType(message) == KerberosError.MessageType)
        {
            throw SspiError.OfKerberos(KerberosError.Decode(message).Code);
        }

        var reply = KdcReply.Decode(message, KdcReply.TicketGranting);
        return ReadPart(reply, reply.Part.Decrypt(sessionKey, KeyUsage.TicketGrantingReply), nonce);
    }

    /// <summary>
    /// Checks what the KDC has encrypted, which is what proves that it is the KDC, against the rest of its reply.
    /// </summary>
    /// <param name="check">What else to check, if anything.</param>
    private static KerberosCredentials ReadPart(
        KdcReply reply, byte[] clear, uint nonce, Action<KdcReplyPart>? check = null)
    {
        KerberosKey? sessionKey = null;
        try
        {
            var part = KdcReplyPart.Decode(clear);
            sessionKey = part.SessionKey;
            if (part.Nonce != nonce)
            {
                throw SspiError.MessageAltered("the KDC's reply is for another request");
            }

            if (!WindowsCapitals.AreSame(part.Realm, reply.Ticket.Realm)
                || !part.Service.Names(reply.Ticket.Service))
            {
                throw SspiError.MessageAltered("the KDC's ticket is not for the service that its reply names");
            }

            check?.Invoke(part);
            return new KerberosCredentials(reply.ClientRealm, reply.Client, part.Realm, reply.Ticket, part.SessionKey);
        }
        catch
        {
            sessionKey?.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }

    private static PrincipalName GetClient(string user) => user.Contains('@', StringComparison.Ordinal)
        ? new PrincipalName(PrincipalName.Enterprise, [user])
        : new PrincipalName(PrincipalName.Principal, user.Split('/'));

    private static string GetDomain(AccountName account) =>
        account.Domain.Length == 0 && account.User.LastIndexOf('@') is >= 0 and var suffix
            ? account.User[(suffix + 1)..]
            : account.Domain;

    private static uint CreateNonce() => (uint)RandomNumberGenerator.GetInt32(1, int.MaxValue);
}
