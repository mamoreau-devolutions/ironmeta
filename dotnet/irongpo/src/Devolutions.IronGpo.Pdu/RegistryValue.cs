using System.Buffers.Binary;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>The data of a value in the registry, by its type.</summary>
public abstract record RegistryValue
{
    internal const uint None = 0;
    private const uint TypeText = 1;
    private const uint TypeExpandText = 2;
    private const uint TypeBinary = 3;
    private const uint TypeDWord = 4;
    private const uint TypeDWordBigEndian = 5;
    private const uint TypeMultiText = 7;
    private const uint TypeQWord = 11;

    private RegistryValue()
    {
    }

    /// <summary><c>REG_SZ</c></summary>
    public sealed record Text(string Value) : RegistryValue;

    /// <summary><c>REG_EXPAND_SZ</c></summary>
    public sealed record ExpandText(string Value) : RegistryValue;

    /// <summary><c>REG_BINARY</c></summary>
    public sealed record Binary(byte[] Value) : RegistryValue;

    /// <summary><c>REG_DWORD</c></summary>
    public sealed record DWord(uint Value) : RegistryValue;

    /// <summary><c>REG_DWORD_BIG_ENDIAN</c></summary>
    public sealed record DWordBigEndian(uint Value) : RegistryValue;

    /// <summary><c>REG_MULTI_SZ</c></summary>
    public sealed record MultiText(IReadOnlyList<string> Values) : RegistryValue;

    /// <summary><c>REG_QWORD</c></summary>
    public sealed record QWord(ulong Value) : RegistryValue;

    /// <summary>Another type, or data that its type cannot have.</summary>
    public sealed record Other(uint Kind, byte[] Data) : RegistryValue;

    public static RegistryValue Decode(uint kind, ReadOnlySpan<byte> data)
    {
        RegistryValue? value = kind switch
        {
            TypeText => TextOf(data) is { } text ? new Text(text) : null,
            TypeExpandText => TextOf(data) is { } text ? new ExpandText(text) : null,
            TypeBinary => new Binary(data.ToArray()),
            TypeDWord when data.Length == 4 => new DWord(BinaryPrimitives.ReadUInt32LittleEndian(data)),
            TypeDWordBigEndian when data.Length == 4 =>
                new DWordBigEndian(BinaryPrimitives.ReadUInt32BigEndian(data)),
            TypeMultiText => TextsOf(data) is { } texts ? new MultiText(texts) : null,
            TypeQWord when data.Length == 8 => new QWord(BinaryPrimitives.ReadUInt64LittleEndian(data)),
            _ => null,
        };
        return value ?? new Other(kind, data.ToArray());
    }

    /// <summary>The type, such as 4 for <c>REG_DWORD</c>, and the data.</summary>
    /// <exception cref="ArgumentException">A text has a NUL, or one in a list is empty.</exception>
    public (uint Kind, byte[] Data) Encode()
    {
        switch (this)
        {
            case Text text:
                return (TypeText, WithNul(text.Value));
            case ExpandText text:
                return (TypeExpandText, WithNul(text.Value));
            case Binary binary:
                return (TypeBinary, binary.Value);
            case DWord number:
                var little = new byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(little, number.Value);
                return (TypeDWord, little);
            case DWordBigEndian number:
                var big = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(big, number.Value);
                return (TypeDWordBigEndian, big);
            case MultiText { Values: var texts }:
                if (texts.Any(string.IsNullOrEmpty))
                {
                    throw new ArgumentException("A list of texts cannot have an empty one.");
                }

                return (TypeMultiText, texts.Count == 0 ? new byte[4] : [.. texts.SelectMany(WithNul), 0, 0]);
            case QWord number:
                var data = new byte[8];
                BinaryPrimitives.WriteUInt64LittleEndian(data, number.Value);
                return (TypeQWord, data);
            default:
                var other = (Other)this;
                return (other.Kind, other.Data);
        }
    }

    private static byte[] WithNul(string text) => text.Contains('\0')
        ? throw new ArgumentException("A text in the registry cannot have a NUL.")
        : FileText.EncodeUtf16(text + '\0');

    private static string? Decode(ReadOnlySpan<byte> data)
    {
        try
        {
            return FileText.DecodeUtf16(data);
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    private static string? TextOf(ReadOnlySpan<byte> data)
    {
        if (Decode(data) is not { } text)
        {
            return null;
        }

        // What follows a NUL would not be seen.
        var end = text.IndexOf('\0');
        return end < 0 ? text : end == text.Length - 1 ? text[..end] : null;
    }

    private static string[]? TextsOf(ReadOnlySpan<byte> data)
    {
        if (Decode(data) is not { } text)
        {
            return null;
        }

        if (text is "" or "\0" or "\0\0")
        {
            return [];
        }

        if (!text.EndsWith("\0\0", StringComparison.Ordinal))
        {
            return null;
        }

        var texts = text[..^2].Split('\0');
        return texts.Contains("") ? null : texts;
    }
}
