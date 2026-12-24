using System.Buffers.Binary;
using System.Formats.Asn1;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>The checksum of an authenticator, or what GSS-API has in its place (RFC 4120 5.2.9).</summary>
internal readonly record struct Checksum(int Type, byte[] Value)
{
    internal byte[] Encode()
    {
        var (type, value) = (Type, Value);
        return KerberosAsn.Write(writer =>
        {
            writer.WriteInteger(0, type);
            writer.WriteOctets(1, value);
        });
    }

    internal static Checksum Decode(ReadOnlyMemory<byte> data)
    {
        var fields = KerberosAsn.ReadSequence(data);
        var checksum = new Checksum(fields.ReadInt32(0), fields.ReadOctets(1));
        fields.ThrowIfNotEmpty();
        return checksum;
    }
}

/// <summary>
/// What proves that the client has the session key of its ticket (<c>Authenticator</c>, RFC 4120 5.5.1).
/// </summary>
internal sealed record Authenticator : IDisposable
{
    private const int Application = 2;
    private const int AuthenticatorVersion = 5;
    private const int MaxMicroseconds = 999_999;

    /// <summary>
    /// <c>AD-AUTH-DATA-AP-OPTIONS</c> with <c>KERB_AP_OPTIONS_CBT</c> (MS-KILE 2.2.13): the client knows of channel
    /// bindings, so that a server can tell those that left theirs out.
    /// </summary>
    private const int ApplicationOptionsType = 143;
    private const int ChannelBindingOption = 0x4000;

    /// <summary><c>AD-IF-RELEVANT</c>: more authorization data, in which Windows has the options.</summary>
    private const int IfRelevantType = 1;

    internal required string ClientRealm { get; init; }

    internal required PrincipalName Client { get; init; }

    internal required Checksum? Checksum { get; init; }

    /// <summary>The time of the client. It is written in seconds, and what is left of it in microseconds.</summary>
    internal required DateTimeOffset Time { get; init; }

    internal KerberosKey? Subkey { get; init; }

    /// <summary>The type of a subkey that was left out because this type is not supported.</summary>
    internal int? UnsupportedSubkeyType { get; init; }

    internal required uint? SequenceNumber { get; init; }

    /// <summary>Whether the client says that it knows of channel bindings.</summary>
    internal bool IsChannelBound { get; init; }

    internal byte[] Encode() => KerberosAsn.Write(Application, writer =>
    {
        writer.WriteInteger(0, AuthenticatorVersion);
        writer.WriteText(1, ClientRealm);
        Client.Write(writer, 2);
        if (Checksum is { } checksum)
        {
            writer.WriteField(3, () =>
            {
                using (writer.PushSequence())
                {
                    writer.WriteInteger(0, checksum.Type);
                    writer.WriteOctets(1, checksum.Value);
                }
            });
        }

        writer.WriteInteger(4, Time.GetMicroseconds());
        writer.WriteTime(5, Time);
        if (Subkey is not null)
        {
            SessionKeys.Write(writer, 6, Subkey);
        }

        if (SequenceNumber is { } number)
        {
            writer.WriteInteger(7, number);
        }

        if (IsChannelBound)
        {
            writer.WriteField(8, () =>
            {
                using (writer.PushSequence())
                using (writer.PushSequence())
                {
                    var options = new byte[sizeof(int)];
                    BinaryPrimitives.WriteInt32LittleEndian(options, ChannelBindingOption);
                    writer.WriteInteger(0, ApplicationOptionsType);
                    writer.WriteOctets(1, options);
                }
            });
        }
    });

    internal static Authenticator Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, Application);
        fields.ReadExpected(0, AuthenticatorVersion);
        var realm = fields.ReadText(1);
        var client = PrincipalName.Read(fields, 2);
        Checksum? checksum = null;
        if (fields.Enter(3) is { } field)
        {
            var parts = KerberosAsn.ReadOnly(field);
            checksum = new Checksum(parts.ReadInt32(0), parts.ReadOctets(1));
            parts.ThrowIfNotEmpty();
        }

        var microseconds = fields.ReadUInt32(4);
        if (microseconds > MaxMicroseconds)
        {
            throw new WireFormatException("the microseconds of a Kerberos message are more than a second");
        }

        var time = fields.ReadTime(5);

        // Only some servers need this key, so an unknown type of it is not an error here.
        var subkeyType = SessionKeys.PeekType(fields, 6);
        var isUnsupported = subkeyType is { } type && EncryptionType.Find(type) is null;
        if (isUnsupported)
        {
            fields.Skip(6);
        }

        var subkey = SessionKeys.ReadOptional(fields, 6);
        try
        {
            var number = fields.ReadOptionalUInt32(7);
            var isChannelBound = fields.Enter(8) is { } data && AnnouncesChannelBinding(KerberosAsn.ReadOnly(data), 1);
            fields.ThrowIfNotEmpty();
            return new Authenticator
            {
                ClientRealm = realm,
                Client = client,
                Checksum = checksum,
                Time = time.AddTicks(microseconds * TimeSpan.TicksPerMicrosecond),
                Subkey = subkey,
                UnsupportedSubkeyType = isUnsupported ? subkeyType : null,
                SequenceNumber = number,
                IsChannelBound = isChannelBound,
            };
        }
        catch
        {
            subkey?.Dispose();
            throw;
        }
    }

    public void Dispose() => Subkey?.Dispose();

    /// <param name="depth">How many levels of authorization data may be inside of this one.</param>
    private static bool AnnouncesChannelBinding(AsnReader data, int depth) => KerberosAsn.ReadList(data, items =>
    {
        var fields = items.ReadSequence();
        var type = fields.ReadInt32(0);
        var value = fields.ReadOctets(1);
        fields.ThrowIfNotEmpty();
        if (type == IfRelevantType && depth > 0)
        {
            var inner = new AsnReader(value, AsnEncodingRules.BER);
            var list = inner.ReadSequence();
            inner.ThrowIfNotEmpty();
            return AnnouncesChannelBinding(list, depth - 1);
        }

        // sspi-rs has the two bytes that matter alone, and in the other order.
        return type == ApplicationOptionsType
            && (value is [0x40, 0]
                || (value.Length >= sizeof(int)
                    && (BinaryPrimitives.ReadInt32LittleEndian(value) & ChannelBindingOption) != 0));
    }).Contains(true);
}

/// <summary>
/// A ticket for a service, with the client's proof that it is its own (<c>AP-REQ</c>, RFC 4120 5.5.1).
/// </summary>
internal sealed record ApplicationRequest(uint Options, Ticket Ticket, EncryptedData Authenticator)
{
    internal const uint MutualRequired = 0x20000000;

    /// <summary>The ticket is encrypted with the session key of the server's own ticket.</summary>
    internal const uint UseSessionKey = 0x40000000;

    internal const int MessageType = 14;

    /// <summary>These, and one that is reserved.</summary>
    private const uint KnownOptions = 0xE0000000;

    internal static byte[] Encode(uint options, Ticket ticket, EncryptedData authenticator) =>
        KerberosAsn.Write(MessageType, writer =>
        {
            writer.WriteInteger(0, KerberosAsn.Version);
            writer.WriteInteger(1, MessageType);
            writer.WriteFlags(2, options);
            writer.WriteField(3, () => writer.WriteEncodedValue(ticket.Encoded.Span));
            writer.WriteField(4, () => authenticator.Write(writer));
        });

    internal static ApplicationRequest Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, MessageType);
        fields.ReadExpected(0, KerberosAsn.Version);
        fields.ReadExpected(1, MessageType);
        var options = fields.ReadFlags(2);
        if ((options & ~KnownOptions) != 0)
        {
            throw new WireFormatException("a Kerberos request has unknown options");
        }

        var ticket = Ticket.Read(fields, 3);
        var authenticator = EncryptedData.Read(fields, 4);
        fields.ThrowIfNotEmpty();
        return new ApplicationRequest(options, ticket, authenticator);
    }
}

/// <summary>The proof of the other side that it has the session key too (<c>AP-REP</c>, RFC 4120 5.5.2).</summary>
internal static class ApplicationReply
{
    internal const int MessageType = 15;

    internal static byte[] Encode(EncryptedData part) => KerberosAsn.Write(MessageType, writer =>
    {
        writer.WriteInteger(0, KerberosAsn.Version);
        writer.WriteInteger(1, MessageType);
        writer.WriteField(2, () => part.Write(writer));
    });

    internal static EncryptedData Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, MessageType);
        fields.ReadExpected(0, KerberosAsn.Version);
        fields.ReadExpected(1, MessageType);
        var part = EncryptedData.Read(fields, 2);
        fields.ThrowIfNotEmpty();
        return part;
    }
}

/// <summary>What is encrypted in an AP-REP (<c>EncAPRepPart</c>).</summary>
/// <param name="Time">The time in the authenticator that this answers.</param>
internal sealed record ApplicationReplyPart(
    DateTimeOffset Time, int Microseconds, KerberosKey? Subkey, uint? SequenceNumber)
{
    private const int Application = 27;

    internal byte[] Encode() => KerberosAsn.Write(Application, writer =>
    {
        writer.WriteTime(0, Time);
        writer.WriteInteger(1, Microseconds);
        if (Subkey is not null)
        {
            SessionKeys.Write(writer, 2, Subkey);
        }

        if (SequenceNumber is { } number)
        {
            writer.WriteInteger(3, number);
        }
    });

    internal static ApplicationReplyPart Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadMessage(message, Application);
        var time = fields.ReadTime(0);
        var microseconds = fields.ReadInt32(1);
        var subkey = SessionKeys.ReadOptional(fields, 2);
        try
        {
            var number = fields.ReadOptionalUInt32(3);
            fields.ThrowIfNotEmpty();
            return new ApplicationReplyPart(time, microseconds, subkey, number);
        }
        catch
        {
            subkey?.Dispose();
            throw;
        }
    }
}

/// <summary>
/// Asks a server that has no key at hand for its own ticket, to get one for its session key (<c>TGT-REQ</c>,
/// draft-swift-win2k-krb-user2user-03).
/// </summary>
internal static class UserTicketRequest
{
    private const int MessageType = 16;

    internal static byte[] Encode(PrincipalName service) => KerberosAsn.Write(writer =>
    {
        writer.WriteInteger(0, KerberosAsn.Version);
        writer.WriteInteger(1, MessageType);
        service.Write(writer, 2);
    });

    /// <summary>The name of the service, without which the server does not know who it is to be.</summary>
    internal static PrincipalName Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadSequence(message);
        fields.ReadExpected(0, KerberosAsn.Version);
        fields.ReadExpected(1, MessageType);
        var service = PrincipalName.Read(fields, 2);

        // Its realm, as the client believes.
        fields.Skip(3);
        fields.ThrowIfNotEmpty();
        return service;
    }
}

/// <summary>The ticket of the server (<c>TGT-REP</c>).</summary>
internal static class UserTicketReply
{
    private const int MessageType = 17;

    internal static byte[] Encode(Ticket ticket) => KerberosAsn.Write(writer =>
    {
        writer.WriteInteger(0, KerberosAsn.Version);
        writer.WriteInteger(1, MessageType);
        writer.WriteField(2, () => writer.WriteEncodedValue(ticket.Encoded.Span));
    });

    internal static Ticket Decode(ReadOnlyMemory<byte> message)
    {
        var fields = KerberosAsn.ReadSequence(message);
        fields.ReadExpected(0, KerberosAsn.Version);
        fields.ReadExpected(1, MessageType);
        var ticket = Ticket.Read(fields, 2);
        fields.ThrowIfNotEmpty();
        return ticket;
    }
}

/// <summary>
/// The framing of the first tokens (RFC 4121 4.1): the mechanism, then two bytes that say which message follows, which
/// is no ASN.1. The DCE style leaves it out.
/// </summary>
internal static class KerberosFraming
{
    internal const string Oid = "1.2.840.113554.1.2.2";

    /// <summary>The object identifier that Windows used by mistake, and still offers first (MS-KILE 3.1.5.2).</summary>
    internal const string MicrosoftOid = "1.2.840.48018.1.2.2";

    /// <summary>That of an exchange that starts with the ticket of the server.</summary>
    internal const string UserToUserOid = "1.2.840.113554.1.2.2.3";

    internal const ushort ApplicationRequest = 0x0100;
    internal const ushort ApplicationReply = 0x0200;
    internal const ushort Error = 0x0300;
    internal const ushort UserTicketRequest = 0x0400;
    internal const ushort UserTicketReply = 0x0401;

    private const int MaxOidLength = 64;

    private static readonly Asn1Tag s_tag = KerberosAsn.Application(0);

    internal static byte[] Encode(ushort type, byte[] message, bool isUserToUser = false)
    {
        // The content is that of a sequence in all but its last part.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteObjectIdentifier(isUserToUser ? UserToUserOid : Oid);
        byte[] content = [.. writer.Encode(), (byte)(type >> 8), (byte)type, .. message];
        writer.Reset();
        writer.WriteOctetString(content, new Asn1Tag(TagClass.Application, 0));
        var framed = writer.Encode();
        framed[0] |= 0x20;
        return framed;
    }

    internal static (ushort Type, ReadOnlyMemory<byte> Message) Decode(ReadOnlyMemory<byte> token)
    {
        var tag = AsnDecoder.ReadEncodedValue(
            token.Span, AsnEncodingRules.BER, out var contentOffset, out var contentLength, out var consumed);
        if (tag != s_tag || consumed != token.Length)
        {
            throw new WireFormatException("a Kerberos token has no framing");
        }

        var content = token.Slice(contentOffset, contentLength);
        _ = AsnDecoder.ReadEncodedValue(content.Span, AsnEncodingRules.BER, out _, out _, out var oidLength);
        if (oidLength > MaxOidLength
            || AsnDecoder.ReadObjectIdentifier(content.Span, AsnEncodingRules.BER, out _) is not (Oid or MicrosoftOid or UserToUserOid)
            || content.Length < oidLength + sizeof(ushort))
        {
            throw new WireFormatException("a token is not one of Kerberos");
        }

        content = content[oidLength..];
        return (BinaryPrimitives.ReadUInt16BigEndian(content.Span), content[sizeof(ushort)..]);
    }
}
