using System.Formats.Asn1;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>The name of a user or of a service in its realm (RFC 4120 5.2.2).</summary>
internal sealed record PrincipalName(int Type, IReadOnlyList<string> Components)
{
    internal const int Principal = 1;
    internal const int Service = 2;

    /// <summary>A user principal name, of which the KDC makes the client's true name (RFC 6806 5).</summary>
    internal const int Enterprise = 10;

    internal const string TicketGrantingService = "krbtgt";

    private const int MaxComponents = 16;

    /// <summary>The realm of the KDC that the ticket for this service is for; null for any other service.</summary>
    internal string? TicketGrantingRealm =>
        Components.Count == 2 && Components[0].Equals(TicketGrantingService, StringComparison.OrdinalIgnoreCase)
            ? Components[1]
            : null;

    internal static PrincipalName OfTicketGranting(string realm) => new(Service, [TicketGrantingService, realm]);

    internal void Write(AsnWriter writer, int tag) => writer.WriteField(tag, () =>
    {
        using (writer.PushSequence())
        {
            writer.WriteInteger(0, Type);
            writer.WriteField(1, () =>
            {
                using (writer.PushSequence())
                {
                    foreach (var component in Components)
                    {
                        writer.WriteText(component);
                    }
                }
            });
        }
    });

    internal static PrincipalName Read(AsnReader fields, int tag)
    {
        var name = fields.EnterSequence(tag);
        var type = name.ReadInt32(0);
        var components = KerberosAsn.ReadList(name.EnterSequence(1), static items => items.ReadText());
        name.ThrowIfNotEmpty();
        return components.Count is 0 or > MaxComponents
            ? throw new WireFormatException("a Kerberos name has no part, or too many")
            : new PrincipalName(type, components);
    }

    /// <summary>Whether both are the same name, whose type says nothing (RFC 4120 6.2).</summary>
    internal bool Names(PrincipalName other) => Components.SequenceEqual(other.Components, WindowsCapitals.NameComparer);

    public override string ToString() => string.Join('/', Components);
}

/// <summary>Data that is encrypted with a key that both sides know (RFC 4120 5.2.9).</summary>
internal sealed record EncryptedData(int EncryptionType, byte[] Cipher)
{
    internal static EncryptedData Encrypt(KerberosKey key, int usage, byte[] clear)
    {
        try
        {
            return new EncryptedData(key.Type.Id, key.Encrypt(usage, clear));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }

    internal byte[] Decrypt(KerberosKey key, int usage) => EncryptionType == key.Type.Id
        ? key.Decrypt(usage, Cipher)
        : throw SspiError.InvalidToken("a part of a Kerberos message is encrypted with an unexpected type of key");

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            writer.WriteInteger(0, EncryptionType);
            writer.WriteOctets(2, Cipher);
        }
    }

    internal static EncryptedData Decode(ReadOnlyMemory<byte> encoded) => Read(KerberosAsn.ReadSequence(encoded));

    internal static EncryptedData Read(AsnReader fields, int tag) => Read(fields.EnterSequence(tag));

    private static EncryptedData Read(AsnReader data)
    {
        var type = data.ReadInt32(0);

        // The version of the key, which Windows also has as a negative number.
        _ = data.ReadOptionalUInt32(1);
        var cipher = data.ReadOctets(2);
        data.ThrowIfNotEmpty();
        return new EncryptedData(type, cipher);
    }
}

/// <summary>A ticket (RFC 4120 5.3).</summary>
/// <param name="Part">What it has for the service, which the client cannot read: a <see cref="TicketPart"/>.</param>
/// <param name="Encoded">The ticket as the KDC wrote it, which is how it is given to the service.</param>
internal sealed record Ticket(string Realm, PrincipalName Service, EncryptedData Part, ReadOnlyMemory<byte> Encoded)
{
    private const int Application = 1;

    internal static Ticket Read(AsnReader fields, int tag)
    {
        var field = fields.EnterRequired(tag);
        var ticket = Decode(field.ReadEncodedValue());
        field.ThrowIfNotEmpty();
        return ticket;
    }

    internal static Ticket Decode(ReadOnlyMemory<byte> encoded)
    {
        var ticket = KerberosAsn.ReadMessage(encoded, Application);
        ticket.ReadExpected(0, KerberosAsn.Version);
        var realm = ticket.ReadText(1);
        var service = PrincipalName.Read(ticket, 2);
        var part = EncryptedData.Read(ticket, 3);
        ticket.ThrowIfNotEmpty();
        return new Ticket(realm, service, part, encoded);
    }

    /// <summary>The version alone, for who has an error of its own for that.</summary>
    internal static int ReadVersion(ReadOnlyMemory<byte> encoded) =>
        KerberosAsn.ReadMessage(encoded, Application).ReadInt32(0);

    internal static Ticket Create(string realm, PrincipalName service, EncryptedData part) => new(
        realm,
        service,
        part,
        KerberosAsn.Write(Application, writer =>
        {
            writer.WriteInteger(0, KerberosAsn.Version);
            writer.WriteText(1, realm);
            service.Write(writer, 2);
            writer.WriteField(3, () => part.Write(writer));
        }));
}

/// <summary>
/// What a ticket has for its service (<c>EncTicketPart</c>, RFC 4120 5.3): whose it is, and for how long.
/// </summary>
internal sealed record TicketPart : IDisposable
{
    /// <summary>The KDC must validate the ticket before it can be used.</summary>
    internal const uint Invalid = 0x01000000;

    /// <summary>The ticket is from an AS exchange, not from another ticket.</summary>
    internal const uint Initial = 0x00400000;

    internal const uint PreAuthenticated = 0x00200000;
    internal const uint HardwareAuthenticated = 0x00100000;

    private const int Application = 3;
    private const int NoTransitedRealms = 0;

    internal required uint Flags { get; init; }

    internal required KerberosKey SessionKey { get; init; }

    internal required string ClientRealm { get; init; }

    internal required PrincipalName Client { get; init; }

    internal required DateTimeOffset AuthenticationTime { get; init; }

    internal DateTimeOffset? StartTime { get; init; }

    internal required DateTimeOffset EndTime { get; init; }

    internal byte[] Encode() => KerberosAsn.Write(Application, writer =>
    {
        writer.WriteFlags(0, Flags);
        SessionKeys.Write(writer, 1, SessionKey);
        writer.WriteText(2, ClientRealm);
        Client.Write(writer, 3);
        writer.WriteField(4, () =>
        {
            using (writer.PushSequence())
            {
                // No other realm was on the way (RFC 4120 3.3.3.2).
                writer.WriteInteger(0, NoTransitedRealms);
                writer.WriteOctets(1, []);
            }
        });
        writer.WriteTime(5, AuthenticationTime);
        if (StartTime is { } time)
        {
            writer.WriteTime(6, time);
        }

        writer.WriteTime(7, EndTime);
    });

    internal static TicketPart Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, Application);
        var flags = fields.ReadFlags(0);
        var key = SessionKeys.Read(fields, 1);
        try
        {
            var realm = fields.ReadText(2);
            var client = PrincipalName.Read(fields, 3);

            // The realms on the way, which the KDC of the service has checked.
            _ = fields.EnterRequired(4);
            var authenticationTime = fields.ReadTime(5);
            var startTime = fields.ReadOptionalTime(6);
            var endTime = fields.ReadTime(7);

            // Until when it can be renewed, addresses, and the groups of the client, which nothing here needs.
            return new TicketPart
            {
                Flags = flags,
                SessionKey = key,
                ClientRealm = realm,
                Client = client,
                AuthenticationTime = authenticationTime,
                StartTime = startTime,
                EndTime = endTime,
            };
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public void Dispose() => SessionKey.Dispose();
}

/// <summary>Data for or from the pre-authentication (RFC 4120 5.2.7).</summary>
internal sealed record PreAuthenticationData(int Type, byte[] Value)
{
    internal const int TicketGrantingRequest = 1;
    internal const int EncryptedTimestamp = 2;

    /// <summary>
    /// <c>PA-PK-AS-REQ</c> and <c>PA-PK-AS-REP</c> (RFC 4556 3.1.3), for a certificate instead of a password.
    /// </summary>
    internal const int PublicKeyRequest = 16;
    internal const int PublicKeyReply = 17;

    internal const int EncryptionTypeInfo = 19;
    internal const int PacRequest = 128;

    /// <summary>
    /// <c>PA-REQ-ENC-PA-REP</c> (RFC 6806 11): asks the KDC for a checksum of the whole request, which comes in the
    /// encrypted part of the reply.
    /// </summary>
    internal const int RequestChecksum = 149;

    /// <summary>What shows the KDC that a signature is a new one (RFC 8070), and asks it for that.</summary>
    internal const int Freshness = 150;

    internal const int PacOptions = 167;

    internal static void Write(AsnWriter writer, int tag, IReadOnlyList<PreAuthenticationData> items) =>
        writer.WriteField(tag, () => writer.WriteEncodedValue(Encode(items)));

    internal static byte[] Encode(IReadOnlyList<PreAuthenticationData> items) => KerberosAsn.Write(writer =>
    {
        foreach (var item in items)
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(1, item.Type);
                writer.WriteOctets(2, item.Value);
            }
        }
    });

    internal static List<PreAuthenticationData> Read(AsnReader items) => KerberosAsn.ReadList(items, static items =>
    {
        var fields = items.ReadSequence();
        var type = fields.ReadInt32(1);
        var value = fields.ReadOctets(2);
        fields.ThrowIfNotEmpty();
        return new PreAuthenticationData(type, value);
    });

    /// <summary>
    /// What the KDC says about the keys of the account: <c>METHOD-DATA</c>, in an error that asks for more.
    /// </summary>
    internal static List<PreAuthenticationData> Decode(ReadOnlyMemory<byte> data) => Read(KerberosAsn.ReadSequence(data));
}

/// <summary>An encryption type that the account has a key of (<c>ETYPE-INFO2-ENTRY</c>, RFC 4120 5.2.7.5).</summary>
internal sealed record EncryptionTypeInfo(int Type, string? Salt, byte[] Parameters)
{
    internal static byte[] Encode(IReadOnlyList<EncryptionTypeInfo> items) => KerberosAsn.Write(writer =>
    {
        foreach (var item in items)
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0, item.Type);
                if (item.Salt is not null)
                {
                    writer.WriteText(1, item.Salt);
                }

                if (item.Parameters.Length != 0)
                {
                    writer.WriteOctets(2, item.Parameters);
                }
            }
        }
    });

    internal static List<EncryptionTypeInfo> Decode(ReadOnlyMemory<byte> data) =>
        KerberosAsn.ReadList(KerberosAsn.ReadSequence(data), static items =>
        {
            var fields = items.ReadSequence();
            var info = new EncryptionTypeInfo(
                fields.ReadInt32(0), fields.ReadOptionalText(1), fields.ReadOptionalOctets(2) ?? []);
            fields.ThrowIfNotEmpty();
            return info;
        });
}
