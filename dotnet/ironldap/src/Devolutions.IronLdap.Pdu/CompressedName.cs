using System.Text;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// Domain names in labels, compressed as in DNS messages (RFC 1035 section 4.1.4): those of DNS and of an LDAP ping.
/// </summary>
internal static class CompressedName
{
    private const int MaxLength = 255;
    private const int MaxLabel = 63;

    /// <summary>
    /// Reads the name at <paramref name="position"/>, which moves behind it; false when it is malformed.
    /// </summary>
    /// <param name="message">The message, from which pointers count.</param>
    /// <param name="position">Where the name starts.</param>
    /// <param name="name">The labels, with dots between them; empty for the root.</param>
    /// <param name="allowDots">
    /// Whether a label may have a dot in it, which then reads as two labels: names that identify a host must not.
    /// </param>
    public static bool TryRead(ReadOnlySpan<byte> message, ref int position, out string name, bool allowDots = false)
    {
        name = "";
        var builder = new StringBuilder();
        var cursor = position;
        var hasJumped = false;
        while (cursor < message.Length)
        {
            var start = cursor;
            int length = message[cursor++];
            if (length == 0)
            {
                position = hasJumped ? position : cursor;
                name = builder.ToString();
                return true;
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (cursor == message.Length)
                {
                    return false;
                }

                var target = ((length & 0x3F) << 8) | message[cursor++];
                position = hasJumped ? position : cursor;
                hasJumped = true;

                // Only backwards: pointers in a row then end, and a loop with labels in it goes over the maximum
                // length.
                if (target >= start)
                {
                    return false;
                }

                cursor = target;
                continue;
            }

            if (length > MaxLabel || length > message.Length - cursor || builder.Length + length >= MaxLength)
            {
                return false;
            }

            var label = message.Slice(cursor, length);
            if (!System.Text.Unicode.Utf8.IsValid(label) || label.Contains((byte)0)
                || (!allowDots && label.Contains((byte)'.')))
            {
                return false;
            }

            _ = builder.Length > 0 ? builder.Append('.') : builder;
            builder.Append(Encoding.UTF8.GetString(label));
            cursor += length;
        }

        return false;
    }

    /// <summary>
    /// Writes a name without compression. A label that is empty or too long is an <see cref="ArgumentException"/>.
    /// </summary>
    public static void Write(List<byte> destination, string name)
    {
        var start = destination.Count;
        foreach (var label in name.Length == 0 ? [] : name.Split('.'))
        {
            var bytes = Encoding.UTF8.GetBytes(label);
            if (bytes.Length is 0 or > MaxLabel)
            {
                throw new ArgumentException($"not a domain name: {name}", nameof(name));
            }

            destination.Add((byte)bytes.Length);
            destination.AddRange(bytes);
        }

        destination.Add(0);
        if (destination.Count - start > MaxLength)
        {
            throw new ArgumentException($"domain name too long: {name}", nameof(name));
        }
    }
}
