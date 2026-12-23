using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>A ticket, whose it is, and the key that goes with it.</summary>
/// <param name="Realm">The realm of the KDC that gave the ticket.</param>
internal sealed record KerberosCredentials(
    string ClientRealm, PrincipalName Client, string Realm, Ticket Ticket, KerberosKey SessionKey) : IDisposable
{
    public void Dispose() => SessionKey.Dispose();
}

/// <summary>The exchanges of one account with the KDCs (RFC 4120 3.1 and 3.3), for its tickets.</summary>
/// <param name="account">The account with its password, whose realm is its domain or what follows its <c>@</c>.</param>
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

    /// <summary>The time as the KDC has it.</summary>
    internal DateTimeOffset Now => Clock.GetUtcNow() + _clockOffset;

    public void Dispose() => kdc.Dispose();

    /// <summary>The AS exchange: a ticket to ask the KDC of the user's realm for others, with the password.</summary>
    internal async ValueTask<KerberosCredentials> LogOnAsync(CancellationToken cancellationToken)
    {
        var realm = _domain.Length == 0 ? string.Empty : kdc.GetRealm(_domain);
        if (realm.Length == 0)
        {
            throw SspiError.NoAuthority("the account has no domain, which Kerberos needs to find its KDC");
        }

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
                    Options = KdcRequestBody.Renewable | KdcRequestBody.Canonicalize | KdcRequestBody.RenewableOk
                        | (IsForwardable ? KdcRequestBody.Forwardable : 0),
                    Client = _client,
                    Realm = realm,
                    Service = PrincipalName.OfTicketGranting(realm),
                    Till = Now + s_lifetime,
                    Nonce = nonce,
                    Workstation = Workstation,
                };
                var request = KdcRequest.Encode(
                    KdcRequest.Authentication,
                    key is null ? [KdcRequest.PacRequest] : [KdcRequest.EncryptTimestamp(key, Now), KdcRequest.PacRequest],
                    body.Encode());
                var message = await kdc.SendAsync(realm, true, request, cancellationToken).ConfigureAwait(false);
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
                var next = await AskAsync(realm).ConfigureAwait(false);
                if (next.Ticket.Service.Names(service) || next.Ticket.Service.TicketGrantingRealm is not { } nextRealm)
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

        async ValueTask<KerberosCredentials> AskAsync(string realm)
        {
            var nonce = CreateNonce();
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
                EncryptedData.Encrypt(
                    current.SessionKey, KeyUsage.TicketGrantingRequestAuthenticator, authenticator.Encode()));
            var request = KdcRequest.Encode(
                KdcRequest.TicketGranting,
                [new(PreAuthenticationData.TicketGrantingRequest, proof), KdcRequest.PacOptions],
                body);
            var isHome = realm.Equals(home, StringComparison.OrdinalIgnoreCase);
            var message = await kdc.SendAsync(realm, isHome, request, cancellationToken).ConfigureAwait(false);
            if (KerberosAsn.GetMessageType(message.Span) == KerberosError.MessageType)
            {
                throw SspiError.OfKerberos(KerberosError.Decode(message).Code);
            }

            var reply = KdcReply.Decode(message, KdcReply.TicketGranting);
            return ReadPart(reply, reply.Part.Decrypt(current.SessionKey, KeyUsage.TicketGrantingReply), nonce);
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

    /// <summary>
    /// Checks what the KDC has encrypted, which is what proves that it is the KDC, against the rest of its reply.
    /// </summary>
    private static KerberosCredentials ReadPart(KdcReply reply, byte[] clear, uint nonce)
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

            return new KerberosCredentials(reply.ClientRealm, reply.Client, part.Realm, reply.Ticket, part.SessionKey);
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
