using System.Globalization;
using System.Text;

namespace Devolutions.IronSsh.Sftp;

/// <summary>
/// A line of the side that sends files with <c>scp</c> (the protocol of the old <c>rcp</c>). Each is answered by a zero byte, or
/// by 1 or 2 and a line that tells what is wrong. There is no specification; this is what OpenSSH does.
/// </summary>
/// <remarks>Names are strings as <see cref="SftpPath"/> has them.</remarks>
public abstract record ScpMessage
{
    private ScpMessage()
    {
    }

    /// <summary>The times of the file or directory in the next message, in seconds since 1970.</summary>
    public sealed record Times(ulong Modified, ulong Accessed) : ScpMessage;

    /// <summary>A file: its contents follow once this is answered, then a zero byte, or an error.</summary>
    public sealed record File(uint Mode, ulong Size, string Name) : ScpMessage;

    /// <summary>What follows is in this directory, up to its <see cref="EndDirectory"/>.</summary>
    public sealed record Directory(uint Mode, string Name) : ScpMessage;

    /// <summary>The end of a <see cref="Directory"/>.</summary>
    public sealed record EndDirectory : ScpMessage;

    /// <summary>The line, with its end; null when its name is not one that <see cref="IsName"/> allows.</summary>
    public byte[]? Encode()
    {
        var (line, name) = this switch
        {
            Times times => (string.Create(CultureInfo.InvariantCulture, $"T{times.Modified} 0 {times.Accessed} 0"), null),
            File file => (string.Create(CultureInfo.InvariantCulture, $"C{Octal(file.Mode)} {file.Size} "), file.Name),
            Directory directory => ($"D{Octal(directory.Mode)} 0 ", directory.Name),
            _ => ("E", null),
        };
        return name is null ? Encoding.ASCII.GetBytes(line + "\n")
            : IsName(name) ? [.. Encoding.ASCII.GetBytes(line), .. SftpPath.GetBytes(name), (byte)'\n']
            : null;
    }

    /// <summary>
    /// Reads a line, given without its end. Null when it is not a message, or when the name in it is not one: a server could
    /// otherwise have files written outside of the directory they are meant for.
    /// </summary>
    public static ScpMessage? Decode(ReadOnlySpan<byte> line)
    {
        if (line.IsEmpty)
        {
            return null;
        }

        var rest = line[1..];
        switch (line[0])
        {
            case (byte)'T':
                return TryReadNumber(ref rest, 10, out var modified) && TryReadNumber(ref rest, 10, out _)
                    && TryReadNumber(ref rest, 10, out var accessed) && TryReadNumber(ref rest, 10, out _) && rest.IsEmpty
                    ? new Times(modified, accessed)
                    : null;
            case (byte)'C' or (byte)'D':
                if (!TryReadNumber(ref rest, 8, out var mode) || mode > 0x1FFFFF || !TryReadNumber(ref rest, 10, out var size))
                {
                    return null;
                }

                var name = SftpPath.FromBytes(rest);
                return !IsName(name) ? null
                    : line[0] == 'C' ? new File((uint)mode & 0xFFF, size, name)
                    : new Directory((uint)mode & 0xFFF, name);
            case (byte)'E' when rest.IsEmpty:
                return new EndDirectory();
            default:
                return null;
        }
    }

    /// <summary>
    /// Whether this is the name of a file in a directory, which the protocol can carry: not empty, not <c>.</c> or <c>..</c>,
    /// without a slash, a zero character or the end of a line.
    /// </summary>
    public static bool IsName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return name is not ("" or "." or "..") && name.AsSpan().IndexOfAny('/', '\n', '\0') < 0;
    }

    /// <summary>
    /// The path as one word of a Unix shell. One without special characters stays as it is, for other systems.
    /// </summary>
    public static string QuoteForShell(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return path.Length > 0 && path.All(c => char.IsAsciiLetterOrDigit(c) || "/._-+:,@%".Contains(c, StringComparison.Ordinal))
            ? path
            : $"'{path.Replace("'", "'\\''", StringComparison.Ordinal)}'";
    }

    private static string Octal(uint mode) => Convert.ToString(mode & 0xFFF, 8).PadLeft(4, '0');

    /// <summary>Digits, and the space after them unless they are the last thing.</summary>
    private static bool TryReadNumber(ref ReadOnlySpan<byte> line, uint radix, out ulong value)
    {
        value = 0;
        var end = line.IndexOf((byte)' ');
        var digits = end < 0 ? line : line[..end];
        line = end < 0 ? default : line[(end + 1)..];
        foreach (var digit in digits)
        {
            var number = (uint)digit - '0';
            if (number >= radix || value > (ulong.MaxValue - number) / radix)
            {
                return false;
            }

            value = (value * radix) + number;
        }

        return !digits.IsEmpty;
    }
}
