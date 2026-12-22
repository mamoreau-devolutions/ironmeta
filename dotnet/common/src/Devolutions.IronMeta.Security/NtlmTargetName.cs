using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// Puts the service principal name in the client's AUTHENTICATE (<c>MsvAvTargetName</c>, MS-NLMP 3.1.5.1.2), without which
/// servers that enforce Extended Protection, such as SQL Server, refuse it. The native library leaves it out, but copies
/// there what the server's CHALLENGE lists: it is given a challenge with the name added, then the MIC, which covers the
/// three messages as they were exchanged, is computed again with the server's own.
/// </summary>
internal static class NtlmTargetName
{
    private const int TargetInfoField = 40;
    private const int ChallengeHeaderLength = 48;
    private const int MicOffset = 72;
    private const int MicLength = 16;
    private const ushort EndOfList = 0;
    private const ushort TargetName = 9;

    /// <summary>
    /// The challenge with the name in its target information; null when it has none, or is malformed, which is for the
    /// library to refuse.
    /// </summary>
    internal static byte[]? AddTo(ReadOnlySpan<byte> challenge, string targetName)
    {
        if (NtlmAuthenticateMessage.TypeOf(challenge) != 2 || challenge.Length < ChallengeHeaderLength)
        {
            return null;
        }

        var length = BinaryPrimitives.ReadUInt16LittleEndian(challenge[TargetInfoField..]);
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(challenge[(TargetInfoField + 4)..]);
        if (length == 0 || offset > challenge.Length || length > challenge.Length - offset)
        {
            return null;
        }

        var name = Encoding.Unicode.GetBytes(targetName);
        var info = new List<byte>();
        var pairs = challenge.Slice((int)offset, length);
        while (pairs.Length >= 4 && BinaryPrimitives.ReadUInt16LittleEndian(pairs) is var id && id != EndOfList)
        {
            var size = 4 + BinaryPrimitives.ReadUInt16LittleEndian(pairs[2..]);
            if (size > pairs.Length)
            {
                return null;
            }

            // A name that the server put there is not ours to repeat.
            if (id != TargetName)
            {
                info.AddRange(pairs[..size]);
            }

            pairs = pairs[size..];
        }

        info.AddRange([(byte)TargetName, 0, (byte)name.Length, (byte)(name.Length >> 8), .. name, 0, 0, 0, 0]);
        if (info.Count > ushort.MaxValue)
        {
            return null;
        }

        byte[] changed = [.. challenge, .. info];
        BinaryPrimitives.WriteUInt16LittleEndian(changed.AsSpan(TargetInfoField), (ushort)info.Count);
        BinaryPrimitives.WriteUInt16LittleEndian(changed.AsSpan(TargetInfoField + 2), (ushort)info.Count);
        BinaryPrimitives.WriteInt32LittleEndian(changed.AsSpan(TargetInfoField + 4), challenge.Length);
        return changed;
    }

    /// <summary>Replaces the MIC that covers the changed challenge with the one that covers the server's.</summary>
    internal static void ReplaceMic(
        Span<byte> authenticate,
        ReadOnlySpan<byte> sessionKey,
        ReadOnlySpan<byte> negotiate,
        ReadOnlySpan<byte> changedChallenge,
        ReadOnlySpan<byte> challenge)
    {
        var mic = authenticate.Slice(MicOffset, MicLength);
        var current = mic.ToArray();
        mic.Clear();
        if (!CryptographicOperations.FixedTimeEquals(
            current, Compute(sessionKey, negotiate, changedChallenge, authenticate)))
        {
            throw new InvalidOperationException("the security package did not make the expected NTLM message");
        }

        Compute(sessionKey, negotiate, challenge, authenticate).CopyTo(mic);
    }

    private static byte[] Compute(
        ReadOnlySpan<byte> sessionKey,
        ReadOnlySpan<byte> negotiate,
        ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> authenticate)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, sessionKey);
        hmac.AppendData(negotiate);
        hmac.AppendData(challenge);
        hmac.AppendData(authenticate);
        return hmac.GetHashAndReset();
    }
}
