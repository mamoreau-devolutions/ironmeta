using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.KdcServer;

/// <summary>
/// A small KDC (RFC 4120 3.1 and 3.3) for users with a password and for a few services, without I/O. Any number of
/// threads can use it.
/// </summary>
/// <remarks>
/// It gives tickets with AES and HMAC-SHA1 only, which every service has, for an hour at most. They can be neither
/// renewed nor forwarded, and have no groups of the user. A client can use an authenticator again as long as its time
/// is right: it only gets another ticket for itself.
/// </remarks>
public sealed class KeyDistributionCenter : IDisposable
{
    /// <summary>In bytes, that of the keys in the options.</summary>
    public const int KeyLength = 32;

    /// <summary>What would need a ticket that this KDC has given before, and what comes with it.</summary>
    private const uint UnsupportedOptions = 0x2A000003;

    private const uint KeptFlags = TicketPart.PreAuthenticated | TicketPart.HardwareAuthenticated;

    private static readonly TimeSpan s_maxLifetime = TimeSpan.FromHours(1);

    private readonly string _realm;
    private readonly PrincipalName _ticketGranting;
    private readonly Dictionary<string, UserKeys> _users = new(WindowsCapitals.NameComparer);
    private readonly List<PrincipalName> _services;
    private readonly string? _serviceUser;
    private readonly TimeSpan _maxClockSkew;
    private readonly TimeProvider _clock;
    private readonly byte[] _ticketGrantingKey;
    private readonly byte[] _serviceKey;

    /// <exception cref="ArgumentException">A name, a password, a key or the clock skew cannot be used.</exception>
    public KeyDistributionCenter(KdcOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Realm, nameof(options));
        if (options.TicketGrantingKey.Length != KeyLength || options.ServiceKey.Length is not (0 or KeyLength))
        {
            throw new ArgumentException($"the keys must have {KeyLength} bytes", nameof(options));
        }

        if (options.MaxClockSkew < TimeSpan.Zero || options.MaxClockSkew > TimeSpan.FromDays(1))
        {
            throw new ArgumentException("the clocks may be off by a day at most", nameof(options));
        }

        foreach (var user in options.Users)
        {
            if (!user.UserPrincipalName.Contains('@', StringComparison.Ordinal) || user.Password.Length == 0)
            {
                throw new ArgumentException("a user needs a name with a realm, and a password", nameof(options));
            }

            if (!_users.TryAdd(user.UserPrincipalName, new UserKeys(user.Salt, new PasswordKeys(user.Password, user.Salt))))
            {
                throw new ArgumentException("two users have the same name", nameof(options));
            }
        }

        _services = [.. options.Services.Select(ParseService)];
        _realm = options.Realm;
        _ticketGranting = PrincipalName.OfTicketGranting(_realm);
        _serviceUser = options.ServiceUser;
        _maxClockSkew = options.MaxClockSkew;
        _clock = options.Clock;
        _ticketGrantingKey = options.TicketGrantingKey.ToArray();
        _serviceKey = options.ServiceKey.ToArray();
    }

    /// <summary>The <see cref="KdcOptions.ServiceKey"/> of a service that has a password.</summary>
    /// <param name="password">The password of the service's account.</param>
    /// <param name="salt">
    /// That of <see cref="KerberosServiceKey.Salt"/>; without one, the realm in capitals and the account's name.
    /// </param>
    public static byte[] DeriveKey(string password, string salt)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        ArgumentNullException.ThrowIfNull(salt);
        using var key = EncryptionType.Aes256Sha1.DeriveKey(password, salt, default);
        return key.Value.ToArray();
    }

    /// <summary>
    /// Answers a Kerberos message, without the length before it that it has over TCP. Whatever is wrong with it, the
    /// answer is an error for the client.
    /// </summary>
    public byte[] Answer(ReadOnlyMemory<byte> message)
    {
        KdcRequestMessage? request = null;
        try
        {
            request = KdcRequestMessage.Decode(message);
            return Answer(request);
        }
        catch (KdcRefusal e)
        {
            return WriteError(e.Code, e.Message, request);
        }
        catch (Exception e) when (e is WireFormatException or AsnContentException or SecurityContextException)
        {
            return WriteError(KerberosErrorCode.Generic, "the message is not a valid AS-REQ or TGS-REQ", null);
        }
    }

    /// <summary>
    /// Answers a <c>KDC-PROXY-MESSAGE</c> (MS-KKDCP 2.2.2), as the server of a KDC proxy gets it over HTTPS.
    /// </summary>
    /// <exception cref="WireFormatException">It is not one, so that there is no client of Kerberos to tell.</exception>
    public byte[] AnswerProxyMessage(ReadOnlyMemory<byte> message)
    {
        byte[] framed;
        string? domain;
        uint? hint;
        try
        {
            var fields = KerberosAsn.ReadSequence(message);
            framed = fields.ReadOctets(0);
            domain = fields.ReadOptionalText(1);
            hint = fields.ReadOptionalUInt32(2);
            fields.ThrowIfNotEmpty();
        }
        catch (AsnContentException e)
        {
            throw new WireFormatException("the message to a KDC proxy is malformed", e);
        }

        if (framed.Length < sizeof(uint)
            || BinaryPrimitives.ReadUInt32BigEndian(framed) != (uint)(framed.Length - sizeof(uint)))
        {
            throw new WireFormatException("the length in a message to a KDC proxy is not that of its Kerberos message");
        }

        var answer = Answer(framed.AsMemory(sizeof(uint)));
        var reply = new byte[sizeof(uint) + answer.Length];
        BinaryPrimitives.WriteInt32BigEndian(reply, answer.Length);
        answer.CopyTo(reply, sizeof(uint));
        return KerberosAsn.Write(writer =>
        {
            writer.WriteOctets(0, reply);
            if (domain is not null)
            {
                writer.WriteText(1, domain);
            }

            if (hint is { } value)
            {
                writer.WriteInteger(2, value);
            }
        });
    }

    /// <summary>Clears the keys. Nothing may use the KDC at that time, or later.</summary>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_ticketGrantingKey);
        CryptographicOperations.ZeroMemory(_serviceKey);
    }

    private static PrincipalName ParseService(string name)
    {
        var parts = name.Split('/');
        return parts.Contains(string.Empty) || name.Contains('@', StringComparison.Ordinal)
            ? throw new ArgumentException(
                "a service principal name must have neither an empty part nor a realm", nameof(name))
            : new PrincipalName(PrincipalName.Service, parts);
    }

    private byte[] Answer(KdcRequestMessage request)
    {
        if (request.Version != KerberosAsn.Version)
        {
            throw new KdcRefusal(KerberosErrorCode.BadProtocolVersion, "the version of Kerberos is not 5");
        }

        if (request.MessageType != request.Kind)
        {
            throw new KdcRefusal(KerberosErrorCode.BadMessageType, "the type of the message is not that of its tag");
        }

        if ((request.Options & UnsupportedOptions) != 0)
        {
            throw new KdcRefusal(KerberosErrorCode.BadOption, "an option of the request is not supported");
        }

        return request.Kind == KdcRequest.Authentication ? LogOn(request) : Grant(request);
    }

    /// <summary>The AS exchange: a ticket for this KDC, with the password.</summary>
    private byte[] LogOn(KdcRequestMessage request)
    {
        if ((request.Options & KdcRequestBody.EncryptInSessionKey) != 0)
        {
            throw new KdcRefusal(KerberosErrorCode.BadOption, "the key of another ticket is only for a TGS-REQ");
        }

        if (request.Service is not { } service || !service.Names(_ticketGranting))
        {
            throw UnknownService();
        }

        CheckRealm(request.Realm);
        if (request.Client is not { } client || FindUser(client, request.Realm) is not { } user)
        {
            throw new KdcRefusal(KerberosErrorCode.ClientUnknown, "the user is not known");
        }

        CheckTimestamp(request.Data, user);
        var type = ChooseType(request);
        var (start, end) = ChooseTimes(request);
        using var part = new TicketPart
        {
            Flags = TicketPart.Initial | TicketPart.PreAuthenticated,
            SessionKey = KerberosKey.Generate(type),
            ClientRealm = request.Realm,
            Client = client,
            AuthenticationTime = start,
            StartTime = start,
            EndTime = end,
        };
        using var ticketKey = CreateKey(_ticketGrantingKey);
        using var replyKey = user.Keys.CreateKey(type);
        return WriteReply(
            request,
            service,
            KdcReply.Authentication,
            part,
            ticketKey,
            replyKey,
            KeyUsage.AuthenticationReply,
            [WriteKeyInfo(type, user)]);
    }

    private void CheckTimestamp(List<PreAuthenticationData> data, UserKeys user)
    {
        if (FindData(data, PreAuthenticationData.EncryptedTimestamp) is not { } value)
        {
            throw new KdcRefusal(KerberosErrorCode.PreAuthenticationRequired, "the request has no encrypted timestamp");
        }

        var encrypted = Read(() => EncryptedData.Decode(value), KerberosErrorCode.PreAuthenticationFailed);
        using var key = user.Keys.CreateKey(FindType(encrypted.EncryptionType));
        var time = Read(
            () => KerberosAsn.ReadSequence(encrypted.Decrypt(key, KeyUsage.Timestamp)).ReadTime(0),
            KerberosErrorCode.PreAuthenticationFailed);
        CheckClock(time);
    }

    /// <summary>The TGS exchange: a ticket for a service, with one of <see cref="LogOn"/>.</summary>
    private byte[] Grant(KdcRequestMessage request)
    {
        CheckRealm(request.Realm);
        if (request.Service is not { } service || !_services.Exists(service.Names))
        {
            throw UnknownService();
        }

        if (FindData(request.Data, PreAuthenticationData.TicketGrantingRequest) is not { } value)
        {
            throw new KdcRefusal(KerberosErrorCode.PreAuthenticationRequired, "the request has no ticket for the KDC");
        }

        var (encodedTicket, encryptedProof) = Read(() => ReadProof(value), KerberosErrorCode.PreAuthenticationFailed);
        using var granting = OpenTicket(encodedTicket);
        using var proof = OpenProof(encryptedProof, granting, request.Body.Span);
        using var serviceKey = CreateServiceKey(request);
        var type = ChooseType(request);
        var (start, end) = ChooseTimes(request);
        end = end < granting.EndTime ? end : granting.EndTime;
        if (end < start)
        {
            throw new KdcRefusal(KerberosErrorCode.NeverValid, "the ticket for the KDC ends before the one for the service starts");
        }

        using var part = new TicketPart
        {
            Flags = granting.Flags & KeptFlags,
            SessionKey = KerberosKey.Generate(type),
            ClientRealm = granting.ClientRealm,
            Client = granting.Client,
            AuthenticationTime = granting.AuthenticationTime,
            StartTime = start,
            EndTime = end,
        };
        return WriteReply(
            request,
            service,
            KdcReply.TicketGranting,
            part,
            serviceKey,
            proof.Subkey ?? granting.SessionKey,
            proof.Subkey is null ? KeyUsage.TicketGrantingReply : KeyUsage.TicketGrantingReplyWithSubkey,
            []);
    }

    /// <summary>The AP-REQ in a TGS-REQ. The ticket stays encoded, as its version has an error of its own.</summary>
    private static (ReadOnlyMemory<byte> Ticket, EncryptedData Authenticator) ReadProof(byte[] value)
    {
        var fields = KerberosAsn.ReadMessage(value, ApplicationRequest.MessageType);
        fields.ReadExpected(0, KerberosAsn.Version);
        fields.ReadExpected(1, ApplicationRequest.MessageType);
        _ = fields.ReadFlags(2);
        var ticket = fields.EnterRequired(3).ReadEncodedValue();
        var authenticator = EncryptedData.Read(fields, 4);
        fields.ThrowIfNotEmpty();
        return (ticket, authenticator);
    }

    /// <summary>Checks a ticket for this KDC (RFC 4120 3.2.3), and returns what is in it.</summary>
    private TicketPart OpenTicket(ReadOnlyMemory<byte> encoded)
    {
        if (Read(() => Ticket.ReadVersion(encoded), KerberosErrorCode.PreAuthenticationFailed) != KerberosAsn.Version)
        {
            throw new KdcRefusal(KerberosErrorCode.BadVersion, "the version of the ticket is not 5");
        }

        var ticket = Read(() => Ticket.Decode(encoded), KerberosErrorCode.PreAuthenticationFailed);
        CheckRealm(ticket.Realm);
        if (!ticket.Service.Names(_ticketGranting))
        {
            throw UnknownService();
        }

        _ = FindType(ticket.Part.EncryptionType);
        using var key = CreateKey(_ticketGrantingKey);
        var clear = Read(() => ticket.Part.Decrypt(key, KeyUsage.Ticket), KerberosErrorCode.Modified);
        TicketPart part;
        try
        {
            part = Read(() => TicketPart.Decode(clear), KerberosErrorCode.PreAuthenticationFailed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }

        // Compared as differences, because a time may be close to the last one that there is.
        var now = _clock.GetUtcNow();
        var refusal = now - part.EndTime > _maxClockSkew
            ? new KdcRefusal(KerberosErrorCode.TicketExpired, "the ticket has expired")
            : (part.Flags & TicketPart.Invalid) != 0
                || (part.StartTime ?? part.AuthenticationTime) - now > _maxClockSkew
                ? new KdcRefusal(KerberosErrorCode.TicketNotYetValid, "the ticket is not valid yet")
                : null;
        if (refusal is not null)
        {
            part.Dispose();
            throw refusal;
        }

        return part;
    }

    /// <summary>
    /// Checks that the client has the key of its ticket, and that the request is its own (RFC 4120 3.3.2).
    /// </summary>
    private Authenticator OpenProof(EncryptedData encrypted, TicketPart ticket, ReadOnlySpan<byte> body)
    {
        _ = FindType(encrypted.EncryptionType);
        var clear = Read(
            () => encrypted.Decrypt(ticket.SessionKey, KeyUsage.TicketGrantingRequestAuthenticator), KerberosErrorCode.Modified);
        Authenticator proof;
        try
        {
            proof = Read(() => Authenticator.Decode(clear), KerberosErrorCode.PreAuthenticationFailed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }

        try
        {
            CheckProof(proof, ticket, body);
            return proof;
        }
        catch
        {
            proof.Dispose();
            throw;
        }
    }

    private void CheckProof(Authenticator proof, TicketPart ticket, ReadOnlySpan<byte> body)
    {
        if (proof.Checksum is not { } checksum || checksum.Type != ticket.SessionKey.Type.ChecksumType)
        {
            throw new KdcRefusal(KerberosErrorCode.InappropriateChecksum, "the request is not signed with the session key");
        }

        if (!ticket.SessionKey.VerifyChecksum(KeyUsage.TicketGrantingRequestChecksum, checksum.Value, body))
        {
            throw new KdcRefusal(KerberosErrorCode.Modified, "the request does not match its checksum");
        }

        if (!proof.ClientRealm.Equals(ticket.ClientRealm, StringComparison.Ordinal)
            || !proof.Client.Components.SequenceEqual(ticket.Client.Components, StringComparer.Ordinal))
        {
            throw new KdcRefusal(KerberosErrorCode.BadMatch, "the ticket is not that of the client");
        }

        CheckClock(proof.Time);
        if ((proof.UnsupportedSubkeyType ?? proof.Subkey?.Type.Id) is { } type)
        {
            _ = FindType(type);
        }
    }

    /// <summary>The key of the ticket for the service: its own, or that of the ticket that its user has.</summary>
    private KerberosKey CreateServiceKey(KdcRequestMessage request)
    {
        if ((request.Options & KdcRequestBody.EncryptInSessionKey) == 0)
        {
            return _serviceKey.Length == 0
                ? throw new KdcRefusal(KerberosErrorCode.Generic, "the services have no key")
                : CreateKey(_serviceKey);
        }

        if (request.AdditionalTickets is not [var encoded, ..])
        {
            throw new KdcRefusal(KerberosErrorCode.BadOption, "the ticket of the service's user is missing");
        }

        using var ticket = OpenTicket(encoded);

        // Otherwise the client could bring a ticket of its own, and so choose the key.
        if (_serviceUser is null)
        {
            throw new KdcRefusal(KerberosErrorCode.BadOption, "the services do not run as a user");
        }

        if (!WindowsCapitals.NameComparer.Equals(_serviceUser, GetUserName(ticket.Client, ticket.ClientRealm)))
        {
            throw new KdcRefusal(KerberosErrorCode.ServerNoMatch, "the second ticket is not that of the service's user");
        }

        var key = ticket.SessionKey;
        return new KerberosKey(FindType(key.Type.Id), key.Value.ToArray());
    }

    private byte[] WriteReply(
        KdcRequestMessage request,
        PrincipalName service,
        int type,
        TicketPart part,
        KerberosKey ticketKey,
        KerberosKey replyKey,
        int replyUsage,
        IReadOnlyList<PreAuthenticationData> data)
    {
        var ticket = Ticket.Create(
            request.Realm, service, EncryptedData.Encrypt(ticketKey, KeyUsage.Ticket, part.Encode()));
        var clear = KdcReplyPart.Encode(type, part, request.Nonce, request.Realm, service, request.Addresses);
        var reply = new KdcReply(
            [.. data], part.ClientRealm, part.Client, ticket, EncryptedData.Encrypt(replyKey, replyUsage, clear));
        return reply.Encode(type);
    }

    private byte[] WriteError(int code, string text, KdcRequestMessage? request)
    {
        var now = _clock.GetUtcNow();
        var realm = request?.Realm ?? _realm;
        byte[]? data = null;
        if (request?.Client is { } client && FindUser(client, realm) is { } user)
        {
            // What the client needs to make its key.
            data = PreAuthenticationData.Encode(
                [WriteKeyInfo(EncryptionType.Aes256Sha1, user), new(PreAuthenticationData.EncryptedTimestamp, [])]);
        }

        return new KerberosError(code, now, data)
            .Encode(realm, request?.Service ?? PrincipalName.OfTicketGranting(realm), text);
    }

    private static PreAuthenticationData WriteKeyInfo(EncryptionType type, UserKeys user) => new(
        PreAuthenticationData.EncryptionTypeInfo,
        EncryptionTypeInfo.Encode([new EncryptionTypeInfo(type.Id, user.Salt, [])]));

    private static byte[]? FindData(List<PreAuthenticationData> data, int type)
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

    private UserKeys? FindUser(PrincipalName client, string realm) =>
        GetUserName(client, realm) is { } name && _users.TryGetValue(name, out var user) ? user : null;

    /// <summary>
    /// The name of a client with its realm. A name with more parts is another principal than that of its first one.
    /// </summary>
    private static string? GetUserName(PrincipalName client, string realm) => client switch
    {
        { Type: PrincipalName.Principal, Components: [var name] } => $"{name}@{realm}",
        { Type: PrincipalName.Enterprise, Components: [var name] } => name,
        _ => null,
    };

    private void CheckRealm(string realm)
    {
        if (!WindowsCapitals.AreSame(realm, _realm))
        {
            throw new KdcRefusal(KerberosErrorCode.WrongRealm, "this is the KDC of another realm");
        }
    }

    private void CheckClock(DateTimeOffset time)
    {
        if ((_clock.GetUtcNow() - time).Duration() > _maxClockSkew)
        {
            throw new KdcRefusal(KerberosErrorCode.TimeSkew, "the clocks differ too much");
        }
    }

    /// <summary>When a new ticket starts and ends (RFC 4120 3.1.3).</summary>
    private (DateTimeOffset Start, DateTimeOffset End) ChooseTimes(KdcRequestMessage request)
    {
        var now = _clock.GetUtcNow();
        if (request.From - now >= _maxClockSkew)
        {
            throw new KdcRefusal(KerberosErrorCode.CannotPostdate, "a ticket cannot start later");
        }

        var max = now + s_maxLifetime;
        var end = request.Till < max ? request.Till : max;
        return end < now
            ? throw new KdcRefusal(KerberosErrorCode.NeverValid, "the ticket would end before it starts")
            : (now, end);
    }

    private static EncryptionType ChooseType(KdcRequestMessage request)
    {
        foreach (var id in request.EncryptionTypes)
        {
            if (IsSupported(id))
            {
                return FindType(id);
            }
        }

        throw UnsupportedType();
    }

    /// <summary>
    /// Those that every service with AES has: the client cannot tell which ones the service of its ticket has.
    /// </summary>
    private static bool IsSupported(int id) => id == EncryptionType.Aes256Sha1.Id || id == EncryptionType.Aes128Sha1.Id;

    private static EncryptionType FindType(int id) => IsSupported(id) ? EncryptionType.Find(id)! : throw UnsupportedType();

    private static KdcRefusal UnsupportedType() =>
        new(KerberosErrorCode.EncryptionTypeUnsupported, "only AES with HMAC-SHA1 is supported");

    private static KdcRefusal UnknownService() => new(KerberosErrorCode.ServiceUnknown, "the service is not known");

    /// <summary>A copy, as a <see cref="KerberosKey"/> is for one thread at a time.</summary>
    private static KerberosKey CreateKey(byte[] value) => new(EncryptionType.Aes256Sha1, [.. value]);

    /// <summary>Reads a part of a message whose faults have an error of their own.</summary>
    private static T Read<T>(Func<T> read, int code)
    {
        try
        {
            return read();
        }
        catch (Exception e) when (e is WireFormatException or AsnContentException or SecurityContextException)
        {
            throw new KdcRefusal(code, "a part of the request is malformed, or encrypted with another key");
        }
    }

    private sealed record UserKeys(string Salt, PasswordKeys Keys)
    {
        public override string ToString() => nameof(UserKeys);
    }
}
