using System.Buffers.Binary;
using System.Text;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// What a server needs to know of an NTLM AUTHENTICATE message (MS-NLMP 2.2.1.3) before the security package checks it:
/// the names, to find the account, and whether the client sent a channel binding. Nothing here is to be trusted until the
/// package has verified the message.
/// </summary>
/// <param name="HasChannelBinding">Whether its AV pairs hold a non-zero <c>MsvAvChannelBindings</c>.</param>
/// <param name="CanSign">Whether the client negotiated <c>NTLMSSP_NEGOTIATE_SIGN</c>.</param>
/// <param name="CanSeal">Whether the client negotiated <c>NTLMSSP_NEGOTIATE_SEAL</c>.</param>
internal readonly record struct NtlmAuthenticateMessage(
    string User, string Domain, bool HasChannelBinding, bool CanSign, bool CanSeal)
{
    private const int NtResponseField = 20;
    private const int DomainField = 28;
    private const int UserField = 36;
    private const int FlagsField = 60;
    private const int HeaderLength = 64;
    private const uint NegotiateUnicode = 0x00000001;
    private const uint NegotiateSign = 0x00000010;
    private const uint NegotiateSeal = 0x00000020;

    /// <summary>The proof (16 bytes), then the fixed part of NTLMv2_CLIENT_CHALLENGE (28), before the AV pairs.</summary>
    private const int AvPairsInResponse = 16 + 28;

    private static ReadOnlySpan<byte> Signature => "NTLMSSP\0"u8;

    /// <summary>The type of an NTLM message (1, 2 or 3); 0 when it is not one.</summary>
    internal static uint TypeOf(ReadOnlySpan<byte> message) =>
        message.Length >= 12 && message.StartsWith(Signature) ? BinaryPrimitives.ReadUInt32LittleEndian(message[8..]) : 0;

    internal static NtlmAuthenticateMessage Parse(ReadOnlySpan<byte> message)
    {
        if (TypeOf(message) != 3 || message.Length < HeaderLength)
        {
            throw Invalid();
        }

        var flags = BinaryPrimitives.ReadUInt32LittleEndian(message[FlagsField..]);
        if ((flags & NegotiateUnicode) == 0)
        {
            // The names would be in the client's OEM code page, which the security package does not support either.
            throw Invalid();
        }

        return new NtlmAuthenticateMessage(
            Text(Field(message, UserField)),
            Text(Field(message, DomainField)),
            FindChannelBinding(Field(message, NtResponseField)),
            (flags & NegotiateSign) != 0,
            (flags & NegotiateSeal) != 0);
    }

    private static bool FindChannelBinding(ReadOnlySpan<byte> response)
    {
        const ushort endOfList = 0;
        const ushort channelBindings = 0x000A;
        if (response.Length < AvPairsInResponse)
        {
            return false;
        }

        bool? found = null;
        var pairs = response[AvPairsInResponse..];
        while (pairs.Length >= 4)
        {
            var id = BinaryPrimitives.ReadUInt16LittleEndian(pairs);
            var length = BinaryPrimitives.ReadUInt16LittleEndian(pairs[2..]);
            pairs = pairs[4..];
            if (id == endOfList)
            {
                break;
            }

            if (length > pairs.Length)
            {
                throw Invalid();
            }

            if (id == channelBindings)
            {
                // With two, which one the client meant depends on who reads them.
                if (found is not null)
                {
                    throw Invalid();
                }

                // Clients without a binding send zeros.
                found = pairs[..length].ContainsAnyExcept((byte)0);
            }

            pairs = pairs[length..];
        }

        return found == true;
    }

    private static ReadOnlySpan<byte> Field(ReadOnlySpan<byte> message, int at)
    {
        var length = BinaryPrimitives.ReadUInt16LittleEndian(message[at..]);
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(message[(at + 4)..]);
        if (length == 0)
        {
            return default;
        }

        if (offset > message.Length || length > message.Length - offset)
        {
            throw Invalid();
        }

        return message.Slice((int)offset, length);
    }

    private static string Text(ReadOnlySpan<byte> value) =>
        value.Length % 2 == 0 ? Encoding.Unicode.GetString(value) : throw Invalid();

    private static SecurityContextException Invalid() =>
        new(SecurityError.InvalidToken, "the client's NTLM AUTHENTICATE message is malformed");
}
