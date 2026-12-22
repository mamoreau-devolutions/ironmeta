using System.Collections.Concurrent;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>A collation, as it is on the wire ([MS-TDS] 2.2.5.1.2).</summary>
/// <param name="Info">The LCID (20 bits), <c>ColFlags</c> (8 bits) and <c>Version</c> (4 bits).</param>
public readonly record struct Collation(uint Info, byte SortId)
{
    public const int Size = 5;

    private const uint Utf8Flag = 1u << 26;

    private static readonly ConcurrentDictionary<int, Encoding> Encodings = new();

    /// <summary><c>SQL_Latin1_General_CP1_CI_AS</c>, the default of SQL Server.</summary>
    public static readonly Collation Default = new(0x00D0_0409, 52);

    /// <summary>All zero: the server's default.</summary>
    public static readonly Collation Raw = default;

    public uint Lcid => Info & 0x000F_FFFF;

    public bool IsUtf8 => (Info & Utf8Flag) != 0;

    public bool IgnoreCase => (Info & (1 << 20)) != 0;

    public bool IsBinary => (Info & (3 << 24)) != 0;

    /// <summary>
    /// The code page of non-Unicode character data, as <c>COLLATIONPROPERTY(name, 'CodePage')</c> gives it; 65001 for
    /// UTF-8.
    /// </summary>
    public int CodePage => IsUtf8 ? 65001 : SortIdCodePage(SortId) ?? LcidCodePage(Lcid);

    public static Collation Decode(ref TdsReader reader) => new(reader.ReadUInt32(), reader.ReadByte());

    public void Encode(WireWriter writer)
    {
        writer.WriteUInt32LittleEndian(Info);
        writer.WriteByte(SortId);
    }

    public byte[] ToBytes() => [(byte)Info, (byte)(Info >> 8), (byte)(Info >> 16), (byte)(Info >> 24), SortId];

    /// <summary>Decodes character data in this collation's code page, replacing invalid sequences.</summary>
    public string DecodeText(ReadOnlySpan<byte> data) => GetEncoding(CodePage).GetString(data);

    /// <summary>Encodes text in this collation's code page; null when a character is not in it.</summary>
    public byte[]? EncodeText(string text)
    {
        try
        {
            return GetEncoding(CodePage).GetBytes(text);
        }
        catch (EncoderFallbackException)
        {
            return null;
        }
    }

    private static Encoding GetEncoding(int codePage) => Encodings.GetOrAdd(codePage, static cp =>
    {
        var encoder = EncoderFallback.ExceptionFallback;
        var decoder = DecoderFallback.ReplacementFallback;
        return cp == 65001
            ? Encoding.GetEncoding(cp, encoder, decoder)
            : CodePagesEncodingProvider.Instance.GetEncoding(cp, encoder, decoder)
                ?? throw new InvalidOperationException($"code page {cp} is missing");
    });

    /// <summary>The code page of a SQL sort order (non-zero <c>SortId</c>).</summary>
    private static int? SortIdCodePage(byte sortId) => sortId switch
    {
        >= 30 and <= 34 => 437,
        (>= 40 and <= 44) or 49 or (>= 55 and <= 61) => 850,
        (>= 50 and <= 54) or (>= 71 and <= 75) or (>= 183 and <= 186) or (>= 210 and <= 217) => 1252,
        >= 80 and <= 96 => 1250,
        >= 104 and <= 108 => 1251,
        (>= 112 and <= 114) or (>= 120 and <= 122) or 124 => 1253,
        >= 128 and <= 130 => 1254,
        >= 136 and <= 138 => 1255,
        >= 144 and <= 146 => 1256,
        >= 152 and <= 160 => 1257,
        192 or 193 or 200 => 932,
        194 or 195 or 201 => 949,
        196 or 197 or 202 => 950,
        198 or 199 or 203 => 936,
        >= 204 and <= 206 => 874,
        _ => null,
    };

    /// <summary>The code page of a Windows collation (<c>SortId</c> 0), from the language of its LCID.</summary>
    private static int LcidCodePage(uint lcid) => (lcid & 0xFFFF) switch
    {
        // Chinese variants.
        0x0804 or 0x1004 => 936,
        0x0404 or 0x0C04 or 0x1404 => 950,

        // Serbian and Bosnian, Azeri and Uzbek, in Cyrillic.
        0x0C1A or 0x1C1A or 0x201A or 0x301A or 0x082C or 0x0843 => 1251,
        var language => (language & 0x03FF) switch
        {
            0x01 or 0x20 or 0x29 or 0x8C or 0x80 => 1256,
            0x02 or 0x19 or 0x22 or 0x23 or 0x2F or 0x3F or 0x40 or 0x44 or 0x50 or 0x6D or 0x85 => 1251,
            0x05 or 0x0E or 0x15 or 0x18 or 0x1A or 0x1B or 0x1C or 0x24 or 0x42 => 1250,
            0x08 => 1253,
            0x0D => 1255,
            0x11 => 932,
            0x12 => 949,
            0x1E => 874,
            0x1F or 0x2C or 0x43 => 1254,
            0x25 or 0x26 or 0x27 => 1257,
            0x2A => 1258,
            _ => 1252,
        },
    };
}
