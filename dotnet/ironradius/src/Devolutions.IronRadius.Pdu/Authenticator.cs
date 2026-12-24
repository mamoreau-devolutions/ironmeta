using System.Security.Cryptography;

namespace Devolutions.IronRadius.Pdu;

/// <summary>The two checksums of a packet: the authenticator of the header, and <c>Message-Authenticator</c>.</summary>
internal static class Authenticator
{
    public const int Length = 16;

    public static readonly byte[] Zeros = new byte[Length];

    /// <summary>MD5 over the packet with <paramref name="authenticator"/> in its header, and the secret.</summary>
    public static byte[] Header(RadiusPacket packet, byte[] authenticator, Secret secret) =>
        Md5(packet.With(authenticator).Encode(), secret.Bytes);

    public static byte[] Md5(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, ReadOnlySpan<byte> third = default)
    {
#pragma warning disable CA5351 // RADIUS has no other hash.
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
#pragma warning restore CA5351
        hash.AppendData(first);
        hash.AppendData(second);
        hash.AppendData(third);
        return hash.GetHashAndReset();
    }

    /// <summary>
    /// Puts a <c>Message-Authenticator</c> first, where it also protects against a collision of MD5 (CVE-2024-3596).
    /// </summary>
    public static void AddMessageAuthenticator(RadiusPacket packet, byte[] authenticator, Secret secret)
    {
        packet.Attributes.Insert(0, new RadiusAttribute(AttributeKind.MessageAuthenticator, Zeros));
        packet.Attributes[0] = new RadiusAttribute(
            AttributeKind.MessageAuthenticator, MessageAuthenticator(packet, authenticator, secret));
    }

    /// <summary>Whether the packet has one, which must be right with one of these authenticators in the header.</summary>
    public static bool CheckMessageAuthenticator(RadiusPacket packet, ReadOnlySpan<byte[]> authenticators, Secret secret)
    {
        var found = packet.Attributes.Where(attribute => attribute.Kind == AttributeKind.MessageAuthenticator).ToList();
        if (found.Count == 0)
        {
            return false;
        }

        if (found.Count > 1 || found[0].Value.Length != Length)
        {
            throw RadiusException.Malformed("Message-Authenticator", "there are two, or it is not 16 bytes long");
        }

        foreach (var authenticator in authenticators)
        {
            var expected = MessageAuthenticator(packet, authenticator, secret);
            if (CryptographicOperations.FixedTimeEquals(expected, found[0].Value))
            {
                return true;
            }
        }

        throw new RadiusException(
            RadiusError.WrongMessageAuthenticator,
            "wrong Message-Authenticator: the shared secrets differ, or it is forged");
    }

    /// <summary>
    /// HMAC-MD5 over the packet with <paramref name="authenticator"/> in its header, and zeros for the value itself.
    /// </summary>
    private static byte[] MessageAuthenticator(RadiusPacket packet, byte[] authenticator, Secret secret)
    {
        var blank = new RadiusAttribute(AttributeKind.MessageAuthenticator, Zeros);
        var copy = new RadiusPacket
        {
            Code = packet.Code,
            Identifier = packet.Identifier,
            Authenticator = authenticator,
            Attributes =
            [
                .. packet.Attributes.Select(
                    attribute => attribute.Kind == AttributeKind.MessageAuthenticator ? blank : attribute),
            ],
        };
#pragma warning disable CA5351 // RADIUS has no other checksum.
        return HMACMD5.HashData(secret.Bytes, copy.Encode());
#pragma warning restore CA5351
    }
}
