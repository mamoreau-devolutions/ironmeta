using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary>Encoded-String ([MS-WMIO] 2.2.78) and the string dictionary ([MS-WMIO] 2.2.80).</summary>
public static class EncodedString
{
    private const string Ctx = "Encoded-String";

    /// <summary><c>Encoded-String-Flag</c> of a string compressed to one octet per character (U+0000 to U+00FF).</summary>
    public const byte FlagCompressed = 0x00;

    /// <summary><c>Encoded-String-Flag</c> of a UTF-16LE string.</summary>
    public const byte FlagUtf16 = 0x01;

    /// <summary>The strings a <c>DictionaryReference</c> can name, by ordinal ([MS-WMIO] 2.2.80).</summary>
    public static IReadOnlyList<string> Dictionary { get; } =
        ["\"", "key", "", "read", "write", "volatile", "provider", "dynamic", "cimwin32", "DWORD", "CIMTYPE"];

    /// <summary>Returns the ordinal of <paramref name="s"/> in the string dictionary.</summary>
    public static uint? DictionaryIndex(string s)
    {
        for (var i = 0; i < Dictionary.Count; i++)
        {
            if (string.Equals(Dictionary[i], s, StringComparison.Ordinal))
            {
                return (uint)i;
            }
        }

        return null;
    }

    /// <summary>Size, in octets, of the Encoded-String of <paramref name="s"/>, flag and terminator included.</summary>
    public static int EncodedLength(string s) => IsCompressible(s) ? 1 + s.Length + 1 : 1 + (s.Length * 2) + 2;

    private static bool IsCompressible(string s)
    {
        foreach (var c in s)
        {
            if (c > 0xFF)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Writes the Encoded-String of <paramref name="s"/>: compressed when every character is in U+0000 to U+00FF,
    /// UTF-16 otherwise. A string that contains U+0000 is cut at that character by decoders.
    /// </summary>
    public static void Write(WireWriter dst, string s)
    {
        if (IsCompressible(s))
        {
            dst.WriteByte(FlagCompressed);
            foreach (var c in s)
            {
                dst.WriteByte((byte)c);
            }

            dst.WriteByte(0);
        }
        else
        {
            dst.WriteByte(FlagUtf16);
            foreach (var c in s)
            {
                dst.WriteUInt16LittleEndian(c);
            }

            dst.WriteUInt16LittleEndian(0);
        }
    }

    /// <summary>Reads an Encoded-String; unpaired surrogates are replaced with U+FFFD.</summary>
    /// <exception cref="DecodeException">The string is malformed or truncated.</exception>
    public static string Read(ref WireReader src)
    {
        var cursor = new ReadCursor(src.RemainingSpan);
        var value = Read(ref cursor);
        src.Skip(cursor.Position);
        return value;
    }

    internal static string Read(ref ReadCursor src)
    {
        var flag = src.ReadByte();
        switch (flag)
        {
            case FlagCompressed:
                {
                    var rest = src.Remaining;
                    var end = rest.IndexOf((byte)0);
                    if (end < 0)
                    {
                        throw DecodeException.NotEnoughBytes(Ctx, rest.Length, rest.Length + 1L);
                    }

                    var value = System.Text.Encoding.Latin1.GetString(rest[..end]);
                    src.Advance(end + 1);
                    return value;
                }

            case FlagUtf16:
                {
                    var units = new System.Text.StringBuilder();
                    while (true)
                    {
                        var unit = src.ReadUInt16();
                        if (unit == 0)
                        {
                            break;
                        }

                        units.Append((char)unit);
                    }

                    return ReplaceUnpairedSurrogates(units);
                }

            default:
                throw DecodeException.InvalidField(Ctx, "Encoded-String-Flag", $"unknown flag 0x{flag:x2}");
        }
    }

    private static string ReplaceUnpairedSurrogates(System.Text.StringBuilder units)
    {
        for (var i = 0; i < units.Length; i++)
        {
            var c = units[i];
            if (char.IsHighSurrogate(c) && i + 1 < units.Length && char.IsLowSurrogate(units[i + 1]))
            {
                i++;
            }
            else if (char.IsSurrogate(c))
            {
                units[i] = '\uFFFD';
            }
        }

        return units.ToString();
    }
}
