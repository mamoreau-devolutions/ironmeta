using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSspi.Crypto;

namespace Devolutions.IronSspi.Ntlm;

/// <summary>The computations of NTLMv2 (MS-NLMP 3.3.2 and 3.4). NTLMv1 is not supported.</summary>
internal static class NtlmComputations
{
    /// <summary>The size of every key and hash of NTLM.</summary>
    internal const int KeyLength = 16;

    /// <summary>
    /// In front of 32 hexadecimal digits, tells that a password is really its NT hash, as sspi-rs has it.
    /// </summary>
    internal const string HashPrefix = "$NTLM$:";

    /// <summary>
    /// The longest name that is accepted from the caller, in characters. A list of AV pairs, with all the names that it
    /// can have, must fit in 64 KiB.
    /// </summary>
    private const int MaxNameLength = 4096;

    private static readonly SearchValues<char> s_hexDigits = SearchValues.Create("0123456789abcdefABCDEF");

    /// <summary>Refuses a name of the caller's that a message cannot have.</summary>
    internal static void CheckName(string name, string what)
    {
        // Some peers would take what comes before a null character, which is another name.
        if (name.Contains('\0', StringComparison.Ordinal) || name.Length > MaxNameLength)
        {
            throw new ArgumentException($"the {what} has a null character, or is too long");
        }
    }

    /// <summary>Whether a password is really its NT hash.</summary>
    internal static bool IsHash(string password) => password.StartsWith(HashPrefix, StringComparison.Ordinal);

    /// <summary>Refuses a password that <see cref="NtHash"/> would.</summary>
    internal static void CheckPassword(string password)
    {
        if (IsHash(password)
            && (password.Length != HashPrefix.Length + (2 * KeyLength)
                || password.AsSpan(HashPrefix.Length).ContainsAnyExcept(s_hexDigits)))
        {
            throw new ArgumentException("the NT hash must have 32 hexadecimal digits");
        }
    }

    /// <summary>The NT hash of a password, <c>NTOWFv1</c>, which is all that NTLM ever uses of it.</summary>
    /// <exception cref="ArgumentException">The password announces a hash, but has none.</exception>
    internal static byte[] NtHash(string password)
    {
        CheckPassword(password);
        if (IsHash(password))
        {
            return Convert.FromHexString(password.AsSpan(HashPrefix.Length));
        }

        var bytes = Utf16.GetBytes(password);
        try
        {
            return Md4.HashData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary><c>NTOWFv2</c>. The names are those of the message, exactly.</summary>
    internal static byte[] ResponseKey(ReadOnlySpan<byte> ntHash, string user, string domain) =>
        HMACMD5.HashData(ntHash, Utf16.GetBytes(ToUpper(user) + domain));

    /// <summary>
    /// The capitals of Windows (<c>RtlUpcaseUnicodeChar</c>): one for each UTF-16 unit. Those of .NET are of a later
    /// Unicode, which has some that Windows leaves as they are, and other keys come from them.
    /// </summary>
    internal static string ToUpper(string name) => string.Create(name.Length, name, static (result, name) =>
    {
        for (var i = 0; i < result.Length; i++)
        {
            result[i] = IsWithoutCapital(name[i]) ? name[i] : char.ToUpperInvariant(name[i]);
        }
    });

    /// <summary>The <c>LMv2_RESPONSE</c>.</summary>
    internal static byte[] LmResponse(
        ReadOnlySpan<byte> responseKey, ReadOnlySpan<byte> serverChallenge, ReadOnlySpan<byte> clientChallenge) =>
        [.. Hmac(responseKey, serverChallenge, clientChallenge), .. clientChallenge];

    /// <summary>
    /// The key that encrypts the session key, or that is it: <c>SessionBaseKey</c>, which is the same in NTLMv2.
    /// </summary>
    internal static byte[] KeyExchangeKey(ReadOnlySpan<byte> responseKey, ReadOnlySpan<byte> proof) =>
        HMACMD5.HashData(responseKey, proof);

    /// <summary>Encrypts or decrypts the session key.</summary>
    internal static byte[] ExchangeKey(ReadOnlySpan<byte> keyExchangeKey, ReadOnlySpan<byte> sessionKey)
    {
        using var cipher = new Rc4(keyExchangeKey);
        var result = sessionKey.ToArray();
        cipher.Process(result);
        return result;
    }

    /// <summary>The MIC of the three messages. That of the last one counts as zeros.</summary>
    internal static byte[] Mic(
        ReadOnlySpan<byte> sessionKey,
        ReadOnlySpan<byte> negotiate,
        ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> authenticate,
        int micOffset)
    {
        Span<byte> zeros = stackalloc byte[AuthenticateMessage.MicLength];
        zeros.Clear();
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, sessionKey);
        hmac.AppendData(negotiate);
        hmac.AppendData(challenge);
        hmac.AppendData(authenticate[..micOffset]);
        hmac.AppendData(zeros);
        hmac.AppendData(authenticate[(micOffset + zeros.Length)..]);
        return hmac.GetHashAndReset();
    }

    /// <summary>
    /// Whether .NET has a capital for this character while Windows leaves it as it is. The others in these ranges have
    /// none in either.
    /// </summary>
    private static bool IsWithoutCapital(char value) => value
        is '\u00B5' or '\u017F' or '\u01C5' or '\u01C8' or '\u01CB' or '\u01F2'
        or '\u023F' or '\u0240' or '\u0252' or '\u025C' or '\u0261' or '\u0265' or '\u0266' or '\u026A' or '\u026C'
        or '\u0282' or '\u0287' or '\u029D' or '\u029E' or '\u0345'
        or '\u03C2' or '\u03D0' or '\u03D1' or '\u03D5' or '\u03D6' or '\u03F0' or '\u03F1' or '\u03F3' or '\u03F5'
        or (>= '\u0525' and <= '\u052F')
        or (>= '\u10D0' and <= '\u10FF')
        or (>= '\u13F8' and <= '\u13FD')
        or (>= '\u1C80' and <= '\u1C88')
        or '\u1D8E' or '\u1E9B' or '\u1FBE'
        or '\u2C5F' or (>= '\u2CEC' and <= '\u2CF3') or (>= '\u2D27' and <= '\u2D2D')
        or '\uA661' or (>= '\uA699' and <= '\uA69B') or (>= '\uA791' and <= '\uA7F6') or (>= '\uAB53' and <= '\uABBF');

    internal static byte[] Hmac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, key);
        hmac.AppendData(first);
        hmac.AppendData(second);
        return hmac.GetHashAndReset();
    }
}

/// <summary>
/// The <c>NTLMv2_RESPONSE</c> of a client (MS-NLMP 2.2.2.8): its proof of the password, then what the proof covers.
/// </summary>
internal sealed class NtResponse
{
    private const int ProofLength = NtlmComputations.KeyLength;

    /// <summary>The fixed part of <c>NTLMv2_CLIENT_CHALLENGE</c> (2.2.2.7), before the AV pairs.</summary>
    private const int FixedLength = 28;

    private readonly ReadOnlyMemory<byte> _response;

    private NtResponse(ReadOnlyMemory<byte> response)
    {
        _response = response;
        Pairs = TargetInfo.Read(response[(ProofLength + FixedLength)..]);
    }

    internal ReadOnlySpan<byte> Proof => _response.Span[..ProofLength];

    internal List<AvPair> Pairs { get; }

    internal static byte[] Encode(
        ReadOnlySpan<byte> responseKey,
        ReadOnlySpan<byte> serverChallenge,
        ReadOnlySpan<byte> clientChallenge,
        long timestamp,
        ReadOnlySpan<byte> targetInfo)
    {
        var response = new byte[ProofLength + FixedLength + targetInfo.Length];
        var covered = response.AsSpan(ProofLength);

        // The version, and the highest one that the client knows.
        covered[0] = 1;
        covered[1] = 1;
        BinaryPrimitives.WriteInt64LittleEndian(covered[8..], timestamp);
        clientChallenge.CopyTo(covered[16..]);
        targetInfo.CopyTo(covered[FixedLength..]);
        NtlmComputations.Hmac(responseKey, serverChallenge, covered).CopyTo(response, 0);
        return response;
    }

    /// <summary>Reads the response. Nothing in it is to be trusted before <see cref="IsValid"/>.</summary>
    internal static NtResponse Decode(ReadOnlyMemory<byte> response)
    {
        // NTLMv1 has 24 bytes.
        if (response.Length < ProofLength + FixedLength
            || response.Span[ProofLength] != 1
            || response.Span[ProofLength + 1] != 1)
        {
            throw new WireFormatException("the client's response is not one of NTLMv2");
        }

        var decoded = new NtResponse(response);
        var pairs = decoded.Pairs;
        var seen = new HashSet<AvId>();
        foreach (var pair in pairs)
        {
            if (!seen.Add(pair.Id))
            {
                // Which one the client meant would depend on who reads them.
                throw new WireFormatException("the client's response has an AV pair twice");
            }
        }

        return decoded;
    }

    /// <summary>Whether the client knew the password.</summary>
    internal bool IsValid(ReadOnlySpan<byte> responseKey, ReadOnlySpan<byte> serverChallenge) =>
        CryptographicOperations.FixedTimeEquals(
            Proof, NtlmComputations.Hmac(responseKey, serverChallenge, _response.Span[ProofLength..]));
}
