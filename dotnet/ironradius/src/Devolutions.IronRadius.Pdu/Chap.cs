using System.Security.Cryptography;

namespace Devolutions.IronRadius.Pdu;

/// <summary><c>CHAP-Password</c> and <c>CHAP-Challenge</c> (RFC 2865 sections 2.2, 5.3 and 5.40).</summary>
public static class Chap
{
    public static IReadOnlyList<RadiusAttribute> Respond(Secret password, byte identifier, ReadOnlySpan<byte> challenge)
    {
        ArgumentNullException.ThrowIfNull(password);
        return
        [
            new RadiusAttribute(AttributeKind.ChapPassword, [identifier, .. Hash(password, identifier, challenge)]),
            new RadiusAttribute(AttributeKind.ChapChallenge, challenge),
        ];
    }

    /// <summary>
    /// Whether the attributes of a <see cref="ReceivedRequest"/> prove that the user knows the password; null when they have no
    /// CHAP.
    /// </summary>
    public static bool? Verify(IReadOnlyCollection<RadiusAttribute> attributes, Secret password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (attributes.Find(AttributeKind.ChapPassword) is not { } value
            || attributes.Find(AttributeKind.ChapChallenge) is not { } challenge)
        {
            return null;
        }

        return !value.Value.IsEmpty
            && CryptographicOperations.FixedTimeEquals(Hash(password, value.Value[0], challenge.Value), value.Value[1..]);
    }

    private static byte[] Hash(Secret password, byte identifier, ReadOnlySpan<byte> challenge)
    {
        var hash = Authenticator.Md5([identifier], password.Bytes, challenge);
        GC.KeepAlive(password);
        return hash;
    }
}
