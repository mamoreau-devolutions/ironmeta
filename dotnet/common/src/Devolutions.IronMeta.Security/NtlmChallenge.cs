using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The target information of a server's CHALLENGE (MS-NLMP 2.2.1.2), which the client's AUTHENTICATE repeats, with what the
/// client adds. The names and the time are the server's to give. The flags, the channel binding and the target name are the
/// client's alone (3.1.5.1.2): the native library is given a challenge without them, then the MIC, which covers the three
/// messages as they were exchanged, is computed again with the server's own.
/// </summary>
internal static class NtlmChallenge
{
    private const int TargetInfoField = 40;
    private const int HeaderLength = 48;
    private const int MicOffset = 72;
    private const int MicLength = 16;
    private const ushort EndOfList = 0;
    private const ushort LastName = 5;
    private const ushort Timestamp = 7;

    /// <summary>The challenge with only the pairs that are the server's to give; null when it has no others.</summary>
    /// <exception cref="SecurityContextException">The target information is malformed.</exception>
    internal static byte[]? KeepServerPairs(ReadOnlySpan<byte> challenge)
    {
        if (challenge.Length < HeaderLength)
        {
            throw Invalid();
        }

        var length = BinaryPrimitives.ReadUInt16LittleEndian(challenge[TargetInfoField..]);
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(challenge[(TargetInfoField + 4)..]);
        if (length == 0)
        {
            return null;
        }

        if (offset > challenge.Length || length > challenge.Length - offset)
        {
            throw Invalid();
        }

        var kept = new List<byte>();
        var hasOthers = false;
        var pairs = challenge.Slice((int)offset, length);
        while (pairs.Length >= 4)
        {
            var id = BinaryPrimitives.ReadUInt16LittleEndian(pairs);
            if (id == EndOfList)
            {
                // Nothing after the end is for the library, which may read on.
                hasOthers |= pairs[2..].ContainsAnyExcept((byte)0);
                break;
            }

            var size = 4 + BinaryPrimitives.ReadUInt16LittleEndian(pairs[2..]);
            if (size > pairs.Length
                || (id <= LastName && size % 2 != 0)
                || (id == Timestamp && size != 4 + sizeof(ulong)))
            {
                throw Invalid();
            }

            if (id is <= LastName or Timestamp)
            {
                kept.AddRange(pairs[..size]);
            }
            else
            {
                hasOthers = true;
            }

            pairs = pairs[size..];
        }

        if (!hasOthers)
        {
            return null;
        }

        // No longer than it was, even with an end that the server may have left out: what was left out took at least as much.
        kept.AddRange([0, 0, 0, 0]);
        byte[] changed = [.. challenge, .. kept];
        BinaryPrimitives.WriteUInt16LittleEndian(changed.AsSpan(TargetInfoField), (ushort)kept.Count);
        BinaryPrimitives.WriteUInt16LittleEndian(changed.AsSpan(TargetInfoField + 2), (ushort)kept.Count);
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

    private static SecurityContextException Invalid() =>
        new(SecurityError.InvalidToken, "the server's NTLM CHALLENGE message is malformed");
}
