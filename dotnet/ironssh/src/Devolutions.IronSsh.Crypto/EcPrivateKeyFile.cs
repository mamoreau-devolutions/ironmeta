using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// Elliptic curve private keys (RFC 5915) for .NET, which wants the private number at its full length. Some builds of
/// <c>ssh-keygen</c> leave its leading zeros out: in one key of two on P-521.
/// </summary>
internal static class EcPrivateKeyFile
{
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private static readonly Asn1Tag s_parameters = new(TagClass.ContextSpecific, 0, true);

    /// <summary>
    /// Finds the key in a PKCS#8 file, with its curve, and completes it. Null when the file holds a key of another type.
    /// </summary>
    /// <exception cref="AsnContentException">The file is damaged.</exception>
    public static byte[]? FromPkcs8(ReadOnlyMemory<byte> file)
    {
        var info = new AsnReader(file, AsnEncodingRules.BER).ReadSequence();
        info.ReadInteger();
        var algorithm = info.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != EcPublicKeyOid)
        {
            return null;
        }

        var curve = algorithm.ReadEncodedValue();
        var key = info.ReadOctetString();
        try
        {
            return Complete(key, curve);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>The same key, with the leading zeros of its number. The caller clears it.</summary>
    /// <param name="file">The encoded key.</param>
    /// <param name="curve">Its curve, when the key itself does not name it.</param>
    /// <exception cref="AsnContentException">The file is damaged.</exception>
    public static byte[] Complete(ReadOnlyMemory<byte> file, ReadOnlyMemory<byte> curve = default)
    {
        var key = new AsnReader(file, AsnEncodingRules.BER).ReadSequence();
        var version = key.ReadInteger();
        var number = key.ReadOctetString();
        byte[]? padded = null;
        try
        {
            if (key.HasData && key.PeekTag().HasSameClassAndValue(s_parameters))
            {
                curve = key.ReadSequence(s_parameters).ReadEncodedValue();
            }

            padded = new byte[Math.Max(number.Length, GetLength(curve))];
            number.CopyTo(padded.AsSpan(padded.Length - number.Length));

            var writer = new AsnWriter(AsnEncodingRules.DER, 512);
            using (writer.PushSequence())
            {
                writer.WriteInteger(version);
                writer.WriteOctetString(padded);
                if (!curve.IsEmpty)
                {
                    using (writer.PushSequence(s_parameters))
                    {
                        writer.WriteEncodedValue(curve.Span);
                    }
                }

                while (key.HasData)
                {
                    writer.WriteEncodedValue(key.ReadEncodedValue().Span);
                }
            }

            var encoded = writer.Encode();
            writer.Reset(); // clears its buffer
            return encoded;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(number);
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    /// <summary>The bytes in a private number of the curve; 0 for the curves that SSH does not use.</summary>
    private static int GetLength(ReadOnlyMemory<byte> curve)
    {
        var reader = new AsnReader(curve, AsnEncodingRules.BER);
        if (!reader.HasData || !reader.PeekTag().HasSameClassAndValue(Asn1Tag.ObjectIdentifier))
        {
            return 0;
        }

        return reader.ReadObjectIdentifier() switch
        {
            "1.2.840.10045.3.1.7" => 32,
            "1.3.132.0.34" => 48,
            "1.3.132.0.35" => 66,
            _ => 0,
        };
    }
}
