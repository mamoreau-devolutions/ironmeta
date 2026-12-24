using System.Formats.Asn1;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>The KDCs of some realms, in memory, for one account and one service. They check what a KDC does.</summary>
internal sealed class TestKdc : IKdcClient
{
    internal const string Realm = "EXAMPLE.COM";
    internal const string ServiceName = "host/server.example.com";

    /// <summary><c>KRB_AP_ERR_BADMATCH</c>.</summary>
    private const int BadMatch = 36;

    private const uint AuthenticationOptions = 0x00810010;
    private const uint TicketGrantingOptions = 0x00810000;

    /// <summary>All the realms trust each other.</summary>
    private readonly KerberosKey _ticketGrantingKey = KerberosKey.Generate(EncryptionType.Aes256Sha1);

    private readonly KerberosKey _serviceKey;

    internal TestKdc(EncryptionType? serviceKeyType = null) => _serviceKey = (serviceKeyType ?? EncryptionType.Aes256Sha1)
        .DeriveKey(Service.Account.Password, Realm + Service.Account.UserName, default);

    /// <summary>The key of the service, for a server.</summary>
    internal static KerberosServiceKey Service { get; } = new()
    {
        ServicePrincipalName = ServiceName,
        Realm = Realm,
        Account = new NetworkCredential("svc-server", "Another 7 staple ü"),
    };

    /// <summary>What was asked: the realm, whether it is the user's own, and the name of the service.</summary>
    internal List<(string Realm, bool IsHome, string Service)> Requests { get; } = [];

    internal int Authentications { get; private set; }

    internal bool IsDisposed { get; private set; }

    /// <summary>The realm to go to from another one, for the service.</summary>
    internal Dictionary<string, string> Referrals { get; init; } = [];

    /// <summary>The type and the salt of the account's key.</summary>
    internal EncryptionType AccountKeyType { get; init; } = EncryptionType.Aes256Sha1;

    internal string Salt { get; init; } = Realm + "alice";

    /// <summary>The types that the KDC says that the account has, before the true one.</summary>
    internal int[] OtherTypes { get; init; } = [];

    /// <summary>Leaves the salt out of the reply, for the client to know the usual one.</summary>
    internal bool HidesSalt { get; init; }

    internal EncryptionType SessionKeyType { get; init; } = EncryptionType.Aes256Sha1;

    internal bool RequiresPreAuthentication { get; init; } = true;

    /// <summary>How far the clock of the KDC is ahead.</summary>
    internal TimeSpan ClockOffset { get; init; }

    /// <summary>An error instead of a reply, for a type of request.</summary>
    internal Func<int, int?> Refuse { get; init; } = static _ => null;

    /// <summary>Changes a reply on the way.</summary>
    internal Func<int, byte[], byte[]> Alter { get; init; } = static (_, reply) => reply;

    /// <summary>Changes the name of the service in the encrypted part of a reply.</summary>
    internal string? OtherService { get; init; }

    internal uint NonceOffset { get; init; }

    /// <summary>For the client of sspi-rs, whose requests differ in their details.</summary>
    internal bool IsForAnyClient { get; init; }

    /// <summary>Answers to logons with a certificate; null when there are none.</summary>
    internal PkinitKdc? Pkinit { get; init; }

    /// <summary>Whom the tickets are for, whoever asks.</summary>
    internal string ClientName { get; init; } = "alice";

    /// <summary>The name of the client in the replies, when it is not the one in the tickets.</summary>
    internal string? OtherClient { get; init; }

    /// <summary>
    /// What the KDC took for the request with a certificate, for its checksum of it; null when the KDC has none.
    /// </summary>
    internal Func<byte[], byte[]?> Confirm { get; init; } = static request => request;

    internal string? Workstation { get; private set; }

    public string GetRealm(string domain) => domain.Equals("EXAMPLE", StringComparison.OrdinalIgnoreCase)
        ? Realm
        : domain.ToUpperInvariant();

    public async ValueTask<byte[]> SendAsync(
        string realm, bool isHome, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        await Task.Yield();
        cancellationToken.ThrowIfCancellationRequested();
        return Answer(realm, isHome, message);
    }

    internal byte[] Answer(string realm, bool isHome, ReadOnlyMemory<byte> message)
    {
        var type = KerberosAsn.GetMessageType(message.Span) ?? 0;
        return Alter(type, Answer(realm, isHome, type, message));
    }

    public void Dispose() => IsDisposed = true;

    /// <summary>Reads the client's AP-REQ, as the service.</summary>
    internal (KerberosKey Session, ClientProof Authenticator) ReadRequest(ReadOnlyMemory<byte> request)
    {
        var fields = KerberosAsn.ReadMessage(request, 14);
        fields.ReadExpected(0, 5);
        fields.ReadExpected(1, 14);
        fields.Skip(2);
        var session = ReadTicket(fields, _serviceKey).Session;
        var authenticator = KerberosAsn.ReadMessage(EncryptedData.Read(fields, 4).Decrypt(session, 11), 2);
        for (var tag = 0; tag < 4; tag++)
        {
            authenticator.Skip(tag);
        }

        var microseconds = authenticator.ReadInt32(4);
        var time = authenticator.ReadTime(5);
        using var subkey = SessionKeys.Read(authenticator, 6);
        return (session, new ClientProof(time, microseconds, subkey.Value.ToArray(), authenticator.ReadUInt32(7)));
    }

    private static (KerberosKey Session, AsnReader Fields) ReadTicket(AsnReader request, KerberosKey key)
    {
        var ticket = KerberosAsn.ReadMessage(request.EnterRequired(3).ReadEncodedValue(), 1);
        ticket.Skip(0);
        ticket.Skip(1);
        ticket.Skip(2);
        var part = KerberosAsn.ReadMessage(EncryptedData.Read(ticket, 3).Decrypt(key, 2), 3);
        part.Skip(0);
        return (SessionKeys.Read(part, 1), part);
    }

    private byte[] Answer(string realm, bool isHome, int type, ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, KdcRequest.Authentication, KdcRequest.TicketGranting);
        fields.ReadExpected(1, 5);
        fields.ReadExpected(2, type);
        var data = PreAuthenticationData.Read(fields.EnterSequence(3)).ToDictionary(item => item.Type, item => item.Value);
        var encodedBody = fields.EnterRequired(4).ReadEncodedValue();
        fields.ThrowIfNotEmpty();

        var body = new AsnReader(encodedBody, AsnEncodingRules.DER).ReadSequence();
        var options = Convert.ToHexString(body.EnterRequired(0).ReadBitString(out _));
        var expectedOptions = type == KdcRequest.Authentication ? AuthenticationOptions : TicketGrantingOptions;
        Assert.True(IsForAnyClient || expectedOptions.ToString("X8") == options, options);
        var client = type == KdcRequest.Authentication ? PrincipalName.Read(body, 1) : null;
        Assert.Equal(realm, body.ReadText(2));
        var service = PrincipalName.Read(body, 3);
        var till = body.ReadTime(5) - Now;
        Assert.True(IsForAnyClient || (till > TimeSpan.FromDays(2.8) && till < TimeSpan.FromDays(3.2)));
        body.Skip(6);
        var nonce = body.ReadUInt32(7);
        var types = KerberosAsn.ReadList(body.EnterSequence(8), static items => (int)items.ReadInteger());
        Assert.True(IsForAnyClient || types is [20, 18, 19, 17]);
        if (body.Enter(9) is { } addresses && !IsForAnyClient)
        {
            var address = addresses.ReadSequence().ReadSequence();
            address.ReadExpected(0, 20);
            Workstation = Encoding.UTF8.GetString(address.ReadOctets(1));
        }

        body.ThrowIfNotEmpty();
        Requests.Add((realm, isHome, string.Join('/', service.Components)));
        if (Refuse(type) is { } code)
        {
            return Error(code);
        }

        return type == KdcRequest.Authentication
            ? LogOn(realm, client!, data, message, encodedBody, nonce)
            : Grant(realm, service, data, encodedBody, nonce);
    }

    private DateTimeOffset Now => DateTimeOffset.UtcNow + ClockOffset;

    private byte[] LogOn(
        string realm,
        PrincipalName client,
        Dictionary<int, byte[]> data,
        ReadOnlyMemory<byte> message,
        ReadOnlyMemory<byte> body,
        uint nonce)
    {
        Authentications++;
        Assert.Contains(PreAuthenticationData.PacRequest, data.Keys);
        if (!client.Components[0].Split('@')[0].Equals("alice", StringComparison.OrdinalIgnoreCase))
        {
            return Error(KerberosErrorCode.ClientUnknown);
        }

        if (Pkinit is not null && data.TryGetValue(PreAuthenticationData.PublicKeyRequest, out var signed))
        {
            if (Pkinit.Accept(signed, body, nonce, Now) is { } refusal)
            {
                return Error(refusal);
            }

            using var agreed = Pkinit.Answer(nonce, AccountKeyType, out var answer);
            var confirmed = data.ContainsKey(PreAuthenticationData.RequestChecksum) ? Confirm(message.ToArray()) : null;
            return Grant(agreed, [new(PreAuthenticationData.PublicKeyReply, answer)], confirmed);
        }

        using var key = AccountKeyType.DeriveKey(Peers.Password, Salt, default);
        if (RequiresPreAuthentication)
        {
            if (!data.TryGetValue(PreAuthenticationData.EncryptedTimestamp, out var encrypted))
            {
                return Error(KerberosErrorCode.PreAuthenticationRequired, WriteMethods());
            }

            byte[] clear;
            try
            {
                clear = ReadEncrypted(encrypted).Decrypt(key, KeyUsage.Timestamp);
            }
            catch (SecurityContextException)
            {
                return Error(KerberosErrorCode.PreAuthenticationFailed);
            }

            var time = new AsnReader(clear, AsnEncodingRules.DER).ReadSequence().ReadTime(0);
            if ((time - Now).Duration() > TimeSpan.FromMinutes(5))
            {
                return Error(KerberosErrorCode.TimeSkew);
            }
        }

        return Grant(key, []);

        byte[] Grant(KerberosKey key, PreAuthenticationData[] data, byte[]? confirmed = null)
        {
            using var session = KerberosKey.Generate(SessionKeyType);
            var ticketGranting = PrincipalName.OfTicketGranting(realm);
            var ticket = WriteTicket(realm, ticketGranting, _ticketGrantingKey, session);
            return Reply(KdcReply.Authentication, 25, realm, ticketGranting, nonce, ticket, session, key, 3, data, confirmed);
        }
    }

    private byte[] Grant(
        string realm, PrincipalName service, Dictionary<int, byte[]> data, ReadOnlyMemory<byte> body, uint nonce)
    {
        Assert.True(IsForAnyClient || data.ContainsKey(PreAuthenticationData.PacOptions));
        using var key = ReadProof(data[PreAuthenticationData.TicketGrantingRequest], body.Span);
        if (key is null)
        {
            return Error(BadMatch);
        }

        using var session = KerberosKey.Generate(SessionKeyType);
        if (Referrals.TryGetValue(realm, out var next))
        {
            var other = PrincipalName.OfTicketGranting(next);
            var referral = WriteTicket(realm, other, _ticketGrantingKey, session);
            return Reply(KdcReply.TicketGranting, 26, realm, other, nonce, referral, session, key, 8);
        }

        if (!string.Join('/', service.Components).Equals(ServiceName, StringComparison.OrdinalIgnoreCase))
        {
            return Error(KerberosErrorCode.ServiceUnknown);
        }

        var ticket = WriteTicket(realm, service, _serviceKey, session);
        return Reply(KdcReply.TicketGranting, 26, realm, service, nonce, ticket, session, key, 8);
    }

    /// <summary>
    /// Checks the AP-REQ of a TGS-REQ, and returns the session key of its ticket; null when it is of another client.
    /// </summary>
    private KerberosKey? ReadProof(byte[] request, ReadOnlySpan<byte> body)
    {
        var fields = KerberosAsn.ReadMessage(request, 14);
        fields.ReadExpected(0, 5);
        fields.ReadExpected(1, 14);
        fields.Skip(2);
        var (session, ticketPart) = ReadTicket(fields, _ticketGrantingKey);

        var authenticator = KerberosAsn.ReadMessage(EncryptedData.Read(fields, 4).Decrypt(session, 7), 2);
        authenticator.ReadExpected(0, 5);
        if (ticketPart.ReadText(2) != authenticator.ReadText(1)
            || !PrincipalName.Read(ticketPart, 3).Components.SequenceEqual(PrincipalName.Read(authenticator, 2).Components))
        {
            session.Dispose();
            return null;
        }

        var checksum = authenticator.EnterSequence(3);
        checksum.ReadExpected(0, session.Type.ChecksumType);
        Assert.True(session.VerifyChecksum(6, checksum.ReadOctets(1), body));
        authenticator.Skip(4);
        Assert.InRange((authenticator.ReadTime(5) - Now).Duration(), TimeSpan.Zero, TimeSpan.FromMinutes(5));
        return session;
    }

    private static EncryptedData ReadEncrypted(byte[] data)
    {
        var fields = new AsnReader(data, AsnEncodingRules.DER).ReadSequence();
        var type = fields.ReadInt32(0);
        fields.Skip(1);
        return new EncryptedData(type, fields.ReadOctets(2));
    }

    private byte[] WriteTicket(string realm, PrincipalName service, KerberosKey key, KerberosKey session)
    {
        var clear = KerberosAsn.Write(3, writer =>
        {
            writer.WriteFlags(0, 0x00200000);
            SessionKeys.Write(writer, 1, session);
            writer.WriteText(2, Realm);
            new PrincipalName(PrincipalName.Principal, [ClientName]).Write(writer, 3);
            writer.WriteField(4, () =>
            {
                using (writer.PushSequence())
                {
                    writer.WriteInteger(0, 1);
                    writer.WriteOctets(1, []);
                }
            });
            WriteTimes(writer);
        });
        return KerberosAsn.Write(1, writer =>
        {
            writer.WriteInteger(0, 5);
            writer.WriteText(1, realm);
            service.Write(writer, 2);
            writer.WriteField(3, () => EncryptedData.Encrypt(key, 2, clear).Write(writer));
        });
    }

    private byte[] Reply(
        int type,
        int partType,
        string realm,
        PrincipalName service,
        uint nonce,
        byte[] ticket,
        KerberosKey session,
        KerberosKey key,
        int usage,
        PreAuthenticationData[]? data = null,
        byte[]? confirmed = null)
    {
        var part = KerberosAsn.Write(partType, writer =>
        {
            SessionKeys.Write(writer, 0, session);
            writer.WriteField(1, () =>
            {
                using (writer.PushSequence())
                using (writer.PushSequence())
                {
                    writer.WriteInteger(0, 0);
                    writer.WriteTime(1, Now);
                }
            });
            writer.WriteInteger(2, nonce + NonceOffset);
            writer.WriteFlags(4, 0x00200000);
            WriteTimes(writer);
            writer.WriteText(9, realm);
            (OtherService is null ? service : new PrincipalName(2, OtherService.Split('/'))).Write(writer, 10);
            if (confirmed is not null)
            {
                // Windows has something else first.
                var checksum = new Checksum(key.Type.ChecksumType, key.ComputeChecksum(KeyUsage.AuthenticationRequest, confirmed));
                PreAuthenticationData.Write(
                    writer, 12, [new(165, [31, 0, 0, 0]), new(PreAuthenticationData.RequestChecksum, checksum.Encode())]);
            }
        });
        return KerberosAsn.Write(type, writer =>
        {
            writer.WriteInteger(0, 5);
            writer.WriteInteger(1, type);
            if (data is not null and not [])
            {
                PreAuthenticationData.Write(writer, 2, data);
            }

            writer.WriteText(3, Realm);
            new PrincipalName(PrincipalName.Principal, [OtherClient ?? ClientName]).Write(writer, 4);
            writer.WriteField(5, () => writer.WriteEncodedValue(ticket));
            writer.WriteField(6, () => EncryptedData.Encrypt(key, usage, part).Write(writer));
        });
    }

    private void WriteTimes(AsnWriter writer)
    {
        writer.WriteTime(5, Now);
        writer.WriteTime(6, Now);
        writer.WriteTime(7, Now.AddHours(1));
    }

    private byte[] Error(int code, byte[]? data = null) => WriteError(code, Now, data);

    internal static byte[] WriteError(int code, DateTimeOffset now, byte[]? data = null) => KerberosAsn.Write(30, writer =>
    {
        writer.WriteInteger(0, 5);
        writer.WriteInteger(1, 30);
        writer.WriteTime(4, now);
        writer.WriteInteger(5, now.GetMicroseconds());
        writer.WriteInteger(6, code);
        writer.WriteText(9, Realm);
        PrincipalName.OfTicketGranting(Realm).Write(writer, 10);
        if (data is not null)
        {
            writer.WriteOctets(12, data);
        }
    });

    private byte[] WriteMethods()
    {
        var info = new AsnWriter(AsnEncodingRules.DER);
        using (info.PushSequence())
        {
            foreach (var type in OtherTypes.Append(AccountKeyType.Id))
            {
                using (info.PushSequence())
                {
                    info.WriteInteger(0, type);
                    if (!HidesSalt)
                    {
                        info.WriteText(1, Salt);
                    }
                }
            }
        }

        var methods = new AsnWriter(AsnEncodingRules.DER);
        using (methods.PushSequence())
        {
            var freshness = Pkinit?.FreshnessToken is { } token ? new[] { (150, token) } : [];
            foreach (var (type, value) in new[] { (2, []), (16, []), (19, info.Encode()) }.Concat(freshness))
            {
                using (methods.PushSequence())
                {
                    methods.WriteInteger(1, type);
                    methods.WriteOctets(2, value);
                }
            }
        }

        return methods.Encode();
    }
}

/// <summary>What a server needs of an authenticator.</summary>
internal sealed record ClientProof(DateTimeOffset Time, int Microseconds, byte[] Subkey, uint SequenceNumber);
