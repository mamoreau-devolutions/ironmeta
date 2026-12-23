using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.CredSsp;

/// <summary>Where a message of CredSSP ends, for those who read them from a stream.</summary>
public static class CredSspMessage
{
    /// <summary>
    /// The longest message that is accepted. That of a client with a large ticket has some 50,000 bytes.
    /// </summary>
    public const int MaxLength = 128 * 1024;

    private const byte Sequence = 0x30;

    /// <summary>
    /// The length of the message that starts here, from its first bytes; false when more of them are needed to tell. At
    /// most six are.
    /// </summary>
    /// <exception cref="SecurityContextException">It is no such message, or it is too long.</exception>
    public static bool TryGetLength(ReadOnlySpan<byte> start, out int length)
    {
        length = 0;
        if (!start.IsEmpty && start[0] != Sequence)
        {
            throw SspiError.InvalidToken("this is no CredSSP message");
        }

        if (start.Length < 2)
        {
            return false;
        }

        // A length below 128, or in as many bytes as the rest of this one says.
        const int isLong = 0x80;
        long content = start[1];
        var count = 0;
        if (content >= isLong)
        {
            count = (int)content - isLong;
            if (count is 0 or > sizeof(uint))
            {
                throw SspiError.InvalidToken("a CredSSP message does not tell its length");
            }

            if (start.Length < 2 + count)
            {
                return false;
            }

            content = 0;
            foreach (var next in start.Slice(2, count))
            {
                content = (content << 8) | next;
            }
        }

        if (content > MaxLength - 2 - count)
        {
            throw SspiError.InvalidToken("a CredSSP message is too long");
        }

        length = 2 + count + (int)content;
        return true;
    }
}
