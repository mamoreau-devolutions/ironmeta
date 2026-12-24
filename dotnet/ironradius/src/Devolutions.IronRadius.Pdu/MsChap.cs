using System.Security.Cryptography;
using System.Text;
using Devolutions.IronSspi.Crypto;

namespace Devolutions.IronRadius.Pdu;

/// <summary>
/// MS-CHAPv2 (RFC 2759) in the attributes of Microsoft's (RFC 2548). It proves the password both ways without sending it, but
/// its DES can be broken: who records an exchange outside of TLS can find the NT hash of the password.
/// </summary>
public static class MsChap
{
    internal const byte Response1 = 1;
    internal const byte ErrorKind = 2;
    internal const byte Challenge = 11;
    internal const byte MppeSendKey = 16;
    internal const byte MppeRecvKey = 17;
    internal const byte Response = 25;
    internal const byte Success = 26;

    private const int ChallengeLength = 16;
    private const int ResponseLength = 50;

    /// <summary>
    /// The server's side, for the attributes of a request.
    /// </summary>
    /// <param name="attributes">Of the request.</param>
    /// <param name="user">The name in it.</param>
    /// <param name="password">The user's.</param>
    /// <param name="success">With the right password, the <c>MS-CHAP2-Success</c> for the answer.</param>
    /// <returns>Whether the password is right; null when the request has no MS-CHAPv2.</returns>
    public static bool? Verify(
        IReadOnlyCollection<RadiusAttribute> attributes,
        string user,
        Secret password,
        out RadiusAttribute? success)
    {
        success = null;
        if (attributes.FindMicrosoft(Challenge) is not { } challenge || attributes.FindMicrosoft(Response) is not { } value)
        {
            return null;
        }

        if (challenge.Length != ChallengeLength || value.Length != ResponseLength)
        {
            throw RadiusException.Malformed("MS-CHAPv2", "a challenge or a response of another length");
        }

        var (response, expected) = Compute(user, password, challenge, value.AsSpan(2, ChallengeLength));
        if (!CryptographicOperations.FixedTimeEquals(response, value.AsSpan(26)))
        {
            return false;
        }

        success = RadiusAttribute.ForVendor(
            RadiusAttribute.Microsoft, Success, [value[0], .. Encoding.ASCII.GetBytes(expected)]);
        return true;
    }

    /// <summary>
    /// <c>MS-CHAP-Error</c> of a refusal, such as <c>E=691 R=0 ...</c> for a wrong password and <c>E=648</c> for one that has
    /// expired.
    /// </summary>
    public static string? Error(IEnumerable<RadiusAttribute> attributes)
    {
        if (attributes.FindMicrosoft(ErrorKind) is not { Length: > 0 } value)
        {
            return null;
        }

        // Some servers leave the identifier out.
        return Encoding.UTF8.GetString(value.AsSpan().StartsWith("E="u8) ? value : value.AsSpan(1));
    }

    /// <summary>
    /// <c>MS-CHAP-Challenge</c> and <c>MS-CHAP2-Response</c>, and what the server must answer in <c>MS-CHAP2-Success</c>.
    /// </summary>
    internal static (IReadOnlyList<RadiusAttribute> Attributes, string Expected) Respond(
        string user,
        Secret password,
        byte identifier,
        ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> peerChallenge)
    {
        var (response, expected) = Compute(user, password, challenge, peerChallenge);
        byte[] value = [identifier, 0, .. peerChallenge, .. new byte[8], .. response];
        return (
            [
                RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, Challenge, challenge),
                RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, Response, value),
            ],
            expected);
    }

    /// <summary>Whether <c>MS-CHAP2-Success</c> is the expected one; null when there is none.</summary>
    internal static bool? CheckSuccess(IEnumerable<RadiusAttribute> attributes, string expected)
    {
        if (attributes.FindMicrosoft(Success) is not { } value)
        {
            return null;
        }

        // An identifier, `S=` with 40 digits, and a message.
        return value.Length > expected.Length
            && CryptographicOperations.FixedTimeEquals(
                value.AsSpan(1, expected.Length), Encoding.ASCII.GetBytes(expected));
    }

    internal static byte[] ChallengeHash(ReadOnlySpan<byte> peerChallenge, ReadOnlySpan<byte> challenge, string user)
    {
        // The name counts without its domain (RFC 2759 section 4).
        var name = Encoding.UTF8.GetBytes(user[(user.LastIndexOf('\\') + 1)..]);
        return Sha1([.. peerChallenge, .. challenge, .. name])[..8];
    }

    /// <summary>DES with a key of 56 bits, which are spread to the first seven of each byte.</summary>
    internal static byte[] EncryptDes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> block)
    {
        ulong bits = 0;
        foreach (var part in key)
        {
            bits = (bits << 8) | part;
        }

        var spread = new byte[8];
        for (var i = 0; i < 8; i++)
        {
            spread[i] = (byte)((bits >> ((7 - i) * 7)) << 1);
        }

        try
        {
            if (!DES.IsWeakKey(spread) && !DES.IsSemiWeakKey(spread))
            {
#pragma warning disable CA5351 // MS-CHAPv2 has no other cipher.
                using var des = DES.Create();
#pragma warning restore CA5351
                des.Key = spread;
                return des.EncryptEcb(block, PaddingMode.None);
            }

            // .NET refuses some sixteen keys, of which one password in some ten thousands has one in its hash. Triple DES
            // takes them in the third place, where what the two others do can be undone beforehand.
            byte[] first = [2, 0, 0, 0, 0, 0, 0, 0];
            byte[] second = [4, 0, 0, 0, 0, 0, 0, 0];
#pragma warning disable CA5351, CA5350
            using var one = DES.Create();
            using var two = DES.Create();
            using var three = TripleDES.Create();
#pragma warning restore CA5351, CA5350
            one.Key = first;
            two.Key = second;
            three.Key = [.. first, .. second, .. spread];
            var prepared = one.DecryptEcb(two.EncryptEcb(block, PaddingMode.None), PaddingMode.None);
            return three.EncryptEcb(prepared, PaddingMode.None);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(spread);
        }
    }

    private static (byte[] Response, string Expected) Compute(
        string user,
        Secret password,
        ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> peerChallenge)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(password);
        var utf8 = password.Copy();
        var characters = Encoding.UTF8.GetChars(utf8);
        CryptographicOperations.ZeroMemory(utf8);
        var unicode = Encoding.Unicode.GetBytes(characters);
        Array.Clear(characters);
        var padded = new byte[21];
        Md4.HashData(unicode, padded.AsSpan(0, 16));
        CryptographicOperations.ZeroMemory(unicode);

        var challengeHash = ChallengeHash(peerChallenge, challenge, user);
        byte[] response =
        [
            .. EncryptDes(padded.AsSpan(0, 7), challengeHash),
            .. EncryptDes(padded.AsSpan(7, 7), challengeHash),
            .. EncryptDes(padded.AsSpan(14, 7), challengeHash),
        ];
        var hashOfHash = Md4.HashData(padded.AsSpan(0, 16));
        CryptographicOperations.ZeroMemory(padded);
        var digest = Sha1([.. hashOfHash, .. response, .. "Magic server to client signing constant"u8]);
        digest = Sha1([.. digest, .. challengeHash, .. "Pad to make it do more than one iteration"u8]);
        CryptographicOperations.ZeroMemory(hashOfHash);
        return (response, "S=" + Convert.ToHexString(digest));
    }

    private static byte[] Sha1(byte[] data)
    {
#pragma warning disable CA5350 // MS-CHAPv2 has no other hash.
        return SHA1.HashData(data);
#pragma warning restore CA5350
    }
}
