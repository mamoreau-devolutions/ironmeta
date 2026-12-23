using System.Formats.Asn1;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kerberos.Pkinit;

/// <summary>
/// What the client signs (<c>AuthPack</c>, RFC 4556 3.2.1): when, for which request, and its public key.
/// </summary>
/// <param name="Nonce">That of the request.</param>
/// <param name="Body">That of the request, encoded, of which the message has the hashes.</param>
/// <param name="PublicKey">For the key agreement: a <c>SubjectPublicKeyInfo</c>.</param>
/// <param name="FreshnessToken">
/// What the KDC gave to show that the signature is a new one (RFC 8070); null for none.
/// </param>
internal sealed record AuthPack(
    DateTimeOffset Time, uint Nonce, byte[] Body, ReadOnlyMemory<byte> PublicKey, byte[]? FreshnessToken)
{
    internal const string ContentType = "1.3.6.1.5.2.3.1";

    internal byte[] Encode() => KerberosAsn.Write(writer =>
    {
        writer.WriteField(0, () =>
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0, Time.GetMicroseconds());
                writer.WriteTime(1, Time);
                writer.WriteInteger(2, Nonce);

                // This one can only be SHA-1, and must be there.
                writer.WriteOctets(3, SHA1.HashData(Body));
                if (FreshnessToken is not null)
                {
                    writer.WriteOctets(4, FreshnessToken);
                }

                // The one for KDCs without SHA-1 (MS-PKCA 2.2.3). Others pass over it.
                writer.WriteField(5, () =>
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteOctets(0, SHA256.HashData(Body));
                        writer.WriteField(1, () => DigestAlgorithm.Sha256.Write(writer));
                    }
                });
            }
        });
        writer.WriteField(1, () => writer.WriteEncodedValue(PublicKey.Span));
    });
}

/// <summary>The messages around what is signed.</summary>
internal static class PkinitMessages
{
    /// <summary>The <c>PA-PK-AS-REQ</c>.</summary>
    internal static PreAuthenticationData EncodeRequest(byte[] signedAuthPack) => new(
        PreAuthenticationData.PublicKeyRequest,
        KerberosAsn.Write(writer => writer.WriteOctetString(signedAuthPack, new Asn1Tag(TagClass.ContextSpecific, 0))));

    /// <summary>The signed key of the KDC in a <c>PA-PK-AS-REP</c>.</summary>
    internal static byte[] DecodeReply(ReadOnlyMemory<byte> message)
    {
        var reply = new AsnReader(message, AsnEncodingRules.BER);
        if (!reply.HasField(0))
        {
            // The other choice, a key that is encrypted for the certificate, was not asked for.
            throw new WireFormatException("the KDC did not answer with a key agreement");
        }

        var fields = KerberosAsn.ReadOnly(reply.EnterRequired(0));
        reply.ThrowIfNotEmpty();
        var signed = fields.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0));

        // A random number of the KDC is for a key that it uses again, which it may do only when the client gave one
        // too.
        return fields.HasField(1)
            ? throw new WireFormatException("the KDC used a key again without having been asked")
            : signed;
    }
}

/// <summary>What the KDC signs (<c>KDCDHKeyInfo</c>, RFC 4556 3.2.3.1).</summary>
/// <param name="PublicKey">The point on the curve (RFC 5349 4).</param>
/// <param name="Nonce">That of the request.</param>
internal sealed record KdcPublicKey(byte[] PublicKey, uint Nonce)
{
    internal const string ContentType = "1.3.6.1.5.2.3.2";

    internal byte[] Encode() => KerberosAsn.Write(writer =>
    {
        writer.WriteField(0, () => writer.WriteBitString(PublicKey));
        writer.WriteInteger(1, Nonce);
    });

    internal static KdcPublicKey Decode(ReadOnlyMemory<byte> content)
    {
        var fields = KerberosAsn.ReadSequence(content);
        var field = fields.EnterRequired(0);
        var key = field.ReadBitString(out var unused);
        field.ThrowIfNotEmpty();
        var nonce = fields.ReadUInt32(1);

        // Until when the key can be used, if it is used again: that does not matter to a client that uses it once.
        return unused == 0
            ? new KdcPublicKey(key, nonce)
            : throw new WireFormatException("the public key of the KDC is not made of whole bytes");
    }
}
