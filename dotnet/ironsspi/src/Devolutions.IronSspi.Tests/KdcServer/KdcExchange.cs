using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using Devolutions.IronSspi.KdcServer;
using Devolutions.IronSspi.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.KdcServer;

/// <summary>The names and the keys of the KDC in the tests, which are those of the tests of sspi-rs.</summary>
internal static class KdcExchange
{
    internal const string Realm = "EXAMPLE.COM";
    internal const string Host = "gateway.example.com";
    internal const string User = "user";
    internal const string Password = "password";
    internal const string Salt = "EXAMPLE.COMuser";
    internal const uint Nonce = 0x01020304;

    internal static byte[] TicketGrantingKey { get; } = Fill(0x11);

    internal static byte[] ServiceKey { get; } = Fill(0x22);

    internal static TimeSpan MaxSkew { get; } = TimeSpan.FromSeconds(300);

    internal static PrincipalName Service { get; } = new(PrincipalName.Service, ["TERMSRV", Host]);

    internal static byte[] Fill(byte value, int length = 32)
    {
        var bytes = new byte[length];
        bytes.AsSpan().Fill(value);
        return bytes;
    }

    internal static KeyDistributionCenter Create(
        string? serviceUser = null, bool hasServiceKey = true, params string[] services) => new(new KdcOptions
        {
            Realm = Realm,
            Users = [new KdcUser { UserPrincipalName = "user@example.com", Password = Password, Salt = Salt }],
            Services = services.Length == 0 ? [$"TERMSRV/{Host}"] : services,
            TicketGrantingKey = TicketGrantingKey,
            ServiceKey = hasServiceKey ? ServiceKey : default,
            ServiceUser = serviceUser,
            MaxClockSkew = MaxSkew,
        });

    internal static KerberosKey UserKey(EncryptionType type) => type.DeriveKey(Password, Salt, default);

    internal static KerberosKey Key(byte[] value) => new(EncryptionType.Aes256Sha1, [.. value]);

    internal static PreAuthenticationData Timestamp(KerberosKey key, DateTimeOffset? time = null) =>
        KdcRequest.EncryptTimestamp(key, time ?? DateTimeOffset.UtcNow);

    internal static KerberosError ReadError(byte[] answer)
    {
        Assert.Equal(KerberosError.MessageType, KerberosAsn.GetMessageType(answer));
        return KerberosError.Decode(answer);
    }

    /// <summary>The reply, and what is in it for the client.</summary>
    internal static (KdcReply Reply, ReplyPart Part) ReadReply(byte[] answer, int type, KerberosKey key, int usage)
    {
        Assert.Equal(type, KerberosAsn.GetMessageType(answer));
        var reply = KdcReply.Decode(answer, type);
        return (reply, ReplyPart.Decode(reply.Part.Decrypt(key, usage)));
    }

    internal static TicketPart OpenTicket(Ticket ticket, KerberosKey key) =>
        TicketPart.Decode(ticket.Part.Decrypt(key, KeyUsage.Ticket));
}

/// <summary>All of the encrypted part of a reply.</summary>
internal sealed record ReplyPart(
    KerberosKey SessionKey,
    uint Nonce,
    uint Flags,
    DateTimeOffset AuthenticationTime,
    DateTimeOffset StartTime,
    DateTimeOffset EndTime,
    string Realm,
    PrincipalName Service,
    byte[]? Addresses)
{
    internal static ReplyPart Decode(byte[] clear)
    {
        var fields = KerberosAsn.ReadMessage(clear, 25, 26);
        var key = SessionKeys.Read(fields, 0);
        fields.Skip(1);
        var part = new ReplyPart(
            key,
            fields.ReadUInt32(2),
            fields.ReadFlags(4),
            fields.ReadTime(5),
            fields.ReadTime(6),
            fields.ReadTime(7),
            fields.ReadText(9),
            PrincipalName.Read(fields, 10),
            fields.Enter(11)?.ReadEncodedValue().ToArray());
        fields.ThrowIfNotEmpty();
        return part;
    }
}

/// <summary>A request that can be wrong in any part.</summary>
internal sealed class RequestBuilder
{
    internal int Kind { get; init; } = KdcRequest.Authentication;

    internal int Version { get; set; } = 5;

    internal int? MessageType { get; set; }

    internal List<PreAuthenticationData>? Data { get; set; }

    internal uint Options { get; set; }

    internal PrincipalName? Client { get; set; } = new(PrincipalName.Principal, [KdcExchange.User]);

    internal string Realm { get; set; } = KdcExchange.Realm;

    internal PrincipalName? Service { get; set; } = PrincipalName.OfTicketGranting(KdcExchange.Realm);

    internal DateTimeOffset? From { get; set; }

    internal DateTimeOffset Till { get; set; } = DateTimeOffset.UtcNow.AddHours(1);

    internal long Nonce { get; set; } = KdcExchange.Nonce;

    internal int[] Types { get; set; } = [18];

    internal byte[]? Addresses { get; set; }

    internal byte[][]? AdditionalTickets { get; set; }

    /// <summary>One that the KDC accepts.</summary>
    internal static RequestBuilder LogOn()
    {
        using var key = KdcExchange.UserKey(EncryptionType.Aes256Sha1);
        return new RequestBuilder { Data = [KdcExchange.Timestamp(key)] };
    }

    internal static RequestBuilder Grant() => new()
    {
        Kind = KdcRequest.TicketGranting,
        Client = null,
        Service = KdcExchange.Service,
    };

    internal byte[] EncodeBody() => KerberosAsn.Write(writer =>
    {
        writer.WriteFlags(0, Options);
        Client?.Write(writer, 1);
        writer.WriteText(2, Realm);
        Service?.Write(writer, 3);
        if (From is { } from)
        {
            writer.WriteTime(4, from);
        }

        writer.WriteTime(5, Till);
        writer.WriteInteger(7, Nonce);
        writer.WriteField(8, () =>
        {
            using (writer.PushSequence())
            {
                foreach (var type in Types)
                {
                    writer.WriteInteger(type);
                }
            }
        });
        if (Addresses is not null)
        {
            writer.WriteField(9, () => writer.WriteEncodedValue(Addresses));
        }

        if (AdditionalTickets is not null)
        {
            writer.WriteField(11, () =>
            {
                using (writer.PushSequence())
                {
                    foreach (var ticket in AdditionalTickets)
                    {
                        writer.WriteEncodedValue(ticket);
                    }
                }
            });
        }
    });

    internal byte[] Encode(byte[]? body = null) => KerberosAsn.Write(Kind, writer =>
    {
        writer.WriteInteger(1, Version);
        writer.WriteInteger(2, MessageType ?? Kind);
        if (Data is not null)
        {
            PreAuthenticationData.Write(writer, 3, Data);
        }

        writer.WriteField(4, () => writer.WriteEncodedValue(body ?? EncodeBody()));
    });

    /// <summary>With the proof for this very body.</summary>
    internal byte[] Encode(GrantingTicket ticket)
    {
        var body = EncodeBody();
        Data = [ticket.Prove(body)];
        return Encode(body);
    }
}

/// <summary>A ticket for the KDC and the client's proof, which can be wrong in any part.</summary>
internal sealed class GrantingTicket
{
    internal int TicketVersion { get; set; } = 5;

    internal string TicketRealm { get; set; } = KdcExchange.Realm;

    internal PrincipalName Service { get; set; } = PrincipalName.OfTicketGranting(KdcExchange.Realm);

    internal byte[] TicketKey { get; set; } = KdcExchange.TicketGrantingKey;

    internal uint Flags { get; set; }

    internal EncryptionType KeyType { get; set; } = EncryptionType.Aes256Sha1;

    internal byte[] SessionKey { get; set; } = KdcExchange.Fill(0x33);

    internal PrincipalName Client { get; set; } = new(PrincipalName.Principal, [KdcExchange.User]);

    internal DateTimeOffset AuthenticationTime { get; set; } =
        DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1800);

    internal DateTimeOffset? StartTime { get; set; }

    internal DateTimeOffset EndTime { get; set; } = DateTimeOffset.UtcNow.AddHours(1);

    internal PrincipalName? ProofClient { get; set; }

    internal string ProofRealm { get; set; } = KdcExchange.Realm;

    internal DateTimeOffset ProofTime { get; set; } = DateTimeOffset.UtcNow;

    internal byte[]? ProofKey { get; set; }

    internal byte[]? Subkey { get; set; }

    internal int SubkeyType { get; set; } = 18;

    internal bool HasChecksum { get; set; } = true;

    internal int? ChecksumType { get; set; }

    /// <summary>Instead of what is encrypted.</summary>
    internal EncryptedData? RawTicketPart { get; set; }

    internal EncryptedData? RawProof { get; set; }

    internal KerberosKey CreateSessionKey() => new(KeyType, [.. SessionKey]);

    internal byte[] EncodeTicket()
    {
        using var key = KdcExchange.Key(TicketKey);
        using var part = new TicketPart
        {
            Flags = Flags,
            SessionKey = CreateSessionKey(),
            ClientRealm = KdcExchange.Realm,
            Client = Client,
            AuthenticationTime = AuthenticationTime,
            StartTime = StartTime,
            EndTime = EndTime,
        };
        var data = RawTicketPart ?? EncryptedData.Encrypt(key, KeyUsage.Ticket, part.Encode());
        return KerberosAsn.Write(1, writer =>
        {
            writer.WriteInteger(0, TicketVersion);
            writer.WriteText(1, TicketRealm);
            Service.Write(writer, 2);
            writer.WriteField(3, () => data.Write(writer));
        });
    }

    /// <summary>The <c>PA-TGS-REQ</c> for the body.</summary>
    internal PreAuthenticationData Prove(byte[] body)
    {
        using var key = CreateSessionKey();
        using var proofKey = new KerberosKey(KeyType, [.. ProofKey ?? SessionKey]);
        var clear = KerberosAsn.Write(2, writer =>
        {
            writer.WriteInteger(0, 5);
            writer.WriteText(1, ProofRealm);
            (ProofClient ?? Client).Write(writer, 2);
            if (HasChecksum)
            {
                writer.WriteField(3, () =>
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteInteger(0, ChecksumType ?? KeyType.ChecksumType);
                        writer.WriteOctets(1, key.ComputeChecksum(KeyUsage.TicketGrantingRequestChecksum, body));
                    }
                });
            }

            writer.WriteInteger(4, 0);
            writer.WriteTime(5, ProofTime);
            if (Subkey is not null)
            {
                writer.WriteField(6, () =>
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteInteger(0, SubkeyType);
                        writer.WriteOctets(1, Subkey);
                    }
                });
            }
        });
        var proof = RawProof ?? EncryptedData.Encrypt(proofKey, KeyUsage.TicketGrantingRequestAuthenticator, clear);
        var request = KerberosAsn.Write(14, writer =>
        {
            writer.WriteInteger(0, 5);
            writer.WriteInteger(1, 14);
            writer.WriteFlags(2, 0);
            writer.WriteField(3, () => writer.WriteEncodedValue(EncodeTicket()));
            writer.WriteField(4, () => proof.Write(writer));
        });
        return new PreAuthenticationData(PreAuthenticationData.TicketGrantingRequest, request);
    }
}
