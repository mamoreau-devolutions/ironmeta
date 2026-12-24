using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Text.Unicode;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The Kerberos tokens that a client sends (RFC 4120 5.5, in the framing of RFC 4121 4.1), checked before the native library
/// gets them. Nothing here is to be trusted until the library has decrypted the ticket.
/// </summary>
internal static class KerberosToken
{
    internal const string Oid = "1.2.840.113554.1.2.2";

    /// <summary>The object identifier that Windows used by mistake, and still offers first.</summary>
    internal const string MicrosoftOid = "1.2.840.48018.1.2.2";

    private const int Version = 5;
    private const int ApReqType = 14;
    private const int ApRepType = 15;
    private const ushort ApReqTokenId = 0x0100;

    /// <summary>The encoding of <see cref="Oid"/>.</summary>
    private static ReadOnlySpan<byte> MechanismPrefix => [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];

    private static readonly Asn1Tag s_framing = Application(0);
    private static readonly Asn1Tag s_generalString = new(UniversalTagNumber.GeneralString);

    internal static bool IsMechanism(string? oid) => oid is Oid or MicrosoftOid;

    /// <summary>Whether this starts as a token of Kerberos without SPNEGO, which <see cref="CheckRequest"/> then checks.</summary>
    internal static bool IsFramed(ReadOnlySpan<byte> token) =>
        AsnDecoder.TryReadEncodedValue(
            token, AsnEncodingRules.BER, out var tag, out var offset, out var length, out _)
        && tag == s_framing
        && Asn1Tag.TryDecode(token.Slice(offset, length), out var inner, out _)
        && inner == Asn1Tag.ObjectIdentifier
        && token.Slice(offset, length).StartsWith(MechanismPrefix);

    /// <summary>Whether this starts as an AP-REP, which <see cref="CheckReply"/> then checks.</summary>
    internal static bool IsReply(ReadOnlySpan<byte> token) =>
        Asn1Tag.TryDecode(token, out var tag, out _) && tag == Application(ApRepType);

    /// <summary>Checks an AP-REQ, framed unless <paramref name="dceStyle"/>.</summary>
    internal static void CheckRequest(ReadOnlyMemory<byte> token, bool dceStyle) => Guard(() =>
    {
        var message = Read(Application(ApReqType), ApReqType, dceStyle ? token : Unframe(token));
        var options = Required(message, 2);
        _ = options.ReadBitString(out _);
        options.ThrowIfNotEmpty();

        var ticketField = Required(message, 3);
        var application = ticketField.ReadSequence(Application(1));
        ticketField.ThrowIfNotEmpty();
        var ticket = application.ReadSequence();
        application.ThrowIfNotEmpty();
        CheckInteger(Required(ticket, 0), Version);
        CheckString(Required(ticket, 1));
        var nameField = Required(ticket, 2);
        var name = nameField.ReadSequence();
        nameField.ThrowIfNotEmpty();
        CheckInteger(Required(name, 0), null);
        var componentsField = Required(name, 1);
        var components = componentsField.ReadSequence();
        componentsField.ThrowIfNotEmpty();
        name.ThrowIfNotEmpty();
        while (components.HasData)
        {
            CheckString(components, isLast: false);
        }

        CheckEncryptedData(Required(ticket, 3));
        ticket.ThrowIfNotEmpty();
        CheckEncryptedData(Required(message, 4));
        message.ThrowIfNotEmpty();
    });

    /// <summary>Checks the AP-REP that ends an exchange of three legs, which has no framing.</summary>
    internal static void CheckReply(ReadOnlyMemory<byte> token) => Guard(() =>
    {
        var message = Read(Application(ApRepType), ApRepType, token);
        CheckEncryptedData(Required(message, 2));
        message.ThrowIfNotEmpty();
    });

    private static ReadOnlyMemory<byte> Unframe(ReadOnlyMemory<byte> token)
    {
        var outer = new AsnReader(token, AsnEncodingRules.DER);
        var content = outer.PeekContentBytes();
        _ = outer.ReadEncodedValue();
        outer.ThrowIfNotEmpty();
        if (!Asn1Tag.TryDecode(token.Span, out var tag, out _) || tag != s_framing)
        {
            throw new AsnContentException("the token has no framing");
        }

        // The mechanism, then two bytes that say which message follows: that is no ASN.1.
        var oid = AsnDecoder.ReadObjectIdentifier(content.Span, AsnEncodingRules.DER, out var consumed);
        content = content[consumed..];
        if (!IsMechanism(oid)
            || content.Length < sizeof(ushort)
            || BinaryPrimitives.ReadUInt16BigEndian(content.Span) != ApReqTokenId)
        {
            throw new AsnContentException("the token is not an AP-REQ");
        }

        return content[sizeof(ushort)..];
    }

    /// <summary>The fields of a message after its version and type, which are checked.</summary>
    private static AsnReader Read(Asn1Tag tag, int type, ReadOnlyMemory<byte> message)
    {
        var outer = new AsnReader(message, AsnEncodingRules.DER);
        var application = outer.ReadSequence(tag);
        outer.ThrowIfNotEmpty();
        var fields = application.ReadSequence();
        application.ThrowIfNotEmpty();
        CheckInteger(Required(fields, 0), Version);
        CheckInteger(Required(fields, 1), type);
        return fields;
    }

    private static void CheckEncryptedData(AsnReader field)
    {
        var data = field.ReadSequence();
        field.ThrowIfNotEmpty();
        CheckInteger(Required(data, 0), null);
        if (NegotiationToken.Enter(data, 1) is { } version)
        {
            CheckInteger(version, null);
        }

        var cipher = Required(data, 2);
        _ = cipher.ReadOctetString();
        cipher.ThrowIfNotEmpty();
        data.ThrowIfNotEmpty();
    }

    /// <summary>Windows writes numbers such as the version of a key, from 0 to 2^32 - 1, also as negative ones.</summary>
    private static void CheckInteger(AsnReader field, int? expected)
    {
        var value = field.ReadInteger();
        field.ThrowIfNotEmpty();
        if (value < int.MinValue || value > uint.MaxValue || (expected is { } number && value != number))
        {
            throw new AsnContentException("a number has an unexpected value");
        }
    }

    /// <summary>A name in UTF-8, as the library takes them.</summary>
    private static void CheckString(AsnReader field, bool isLast = true)
    {
        if (!field.TryReadPrimitiveCharacterStringBytes(s_generalString, out var value)
            || !Utf8.IsValid(value.Span))
        {
            throw new AsnContentException("a name is not in UTF-8");
        }

        if (isLast)
        {
            field.ThrowIfNotEmpty();
        }
    }

    private static AsnReader Required(AsnReader fields, int tag) =>
        NegotiationToken.Enter(fields, tag) ?? throw new AsnContentException("a field is missing");

    private static Asn1Tag Application(int value) => new(TagClass.Application, value, isConstructed: true);

    private static void Guard(Action check)
    {
        try
        {
            check();
        }
        catch (AsnContentException e)
        {
            throw new SecurityContextException(
                SecurityError.InvalidToken, "the client's Kerberos token is malformed", innerException: e);
        }
    }
}
