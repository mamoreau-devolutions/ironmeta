using System.Buffers.Binary;
using System.Formats.Asn1;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// What proves that the client has the session key of its ticket (<c>Authenticator</c>, RFC 4120 5.5.1).
/// </summary>
internal sealed record Authenticator
{
    private const int Application = 2;
    private const int AuthenticatorVersion = 5;

    /// <summary>
    /// <c>AD-AUTH-DATA-AP-OPTIONS</c> with <c>KERB_AP_OPTIONS_CBT</c> (MS-KILE 2.2.13): the client knows of channel
    /// bindings, so that a server can tell those that left theirs out.
    /// </summary>
    private const int ApplicationOptionsType = 143;
    private const int ChannelBindingOption = 0x4000;

    internal required string ClientRealm { get; init; }

    internal required PrincipalName Client { get; init; }

    internal required int ChecksumType { get; init; }

    internal required byte[] Checksum { get; init; }

    internal required DateTimeOffset Time { get; init; }

    internal KerberosKey? Subkey { get; init; }

    internal required uint SequenceNumber { get; init; }

    internal bool IsChannelBound { get; init; }

    internal byte[] Encode() => KerberosAsn.Write(Application, writer =>
    {
        writer.WriteInteger(0, AuthenticatorVersion);
        writer.WriteText(1, ClientRealm);
        Client.Write(writer, 2);
        writer.WriteField(3, () =>
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0, ChecksumType);
                writer.WriteOctets(1, Checksum);
            }
        });
        writer.WriteInteger(4, Time.GetMicroseconds());
        writer.WriteTime(5, Time);
        if (Subkey is not null)
        {
            SessionKeys.Write(writer, 6, Subkey);
        }

        writer.WriteInteger(7, SequenceNumber);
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
}

/// <summary>
/// A ticket for a service, with the client's proof that it is its own (<c>AP-REQ</c>, RFC 4120 5.5.1).
/// </summary>
internal static class ApplicationRequest
{
    internal const uint MutualRequired = 0x20000000;

    private const int MessageType = 14;

    internal static byte[] Encode(uint options, Ticket ticket, EncryptedData authenticator) =>
        KerberosAsn.Write(MessageType, writer =>
        {
            writer.WriteInteger(0, KerberosAsn.Version);
            writer.WriteInteger(1, MessageType);
            writer.WriteFlags(2, options);
            writer.WriteField(3, () => writer.WriteEncodedValue(ticket.Encoded.Span));
            writer.WriteField(4, () => authenticator.Write(writer));
        });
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
/// The framing of the first tokens (RFC 4121 4.1): the mechanism, then two bytes that say which message follows, which
/// is no ASN.1. The DCE style leaves it out.
/// </summary>
internal static class KerberosFraming
{
    internal const string Oid = "1.2.840.113554.1.2.2";

    /// <summary>The object identifier that Windows used by mistake, and still offers first (MS-KILE 3.1.5.2).</summary>
    internal const string MicrosoftOid = "1.2.840.48018.1.2.2";

    internal const ushort ApplicationRequest = 0x0100;
    internal const ushort ApplicationReply = 0x0200;
    internal const ushort Error = 0x0300;

    private const int MaxOidLength = 64;

    private static readonly Asn1Tag s_tag = KerberosAsn.Application(0);

    internal static byte[] Encode(ushort type, byte[] message)
    {
        // The content is that of a sequence in all but its last part.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteObjectIdentifier(Oid);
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
            || AsnDecoder.ReadObjectIdentifier(content.Span, AsnEncodingRules.BER, out _) is not (Oid or MicrosoftOid)
            || content.Length < oidLength + sizeof(ushort))
        {
            throw new WireFormatException("a token is not one of Kerberos");
        }

        content = content[oidLength..];
        return (BinaryPrimitives.ReadUInt16BigEndian(content.Span), content[sizeof(ushort)..]);
    }
}
