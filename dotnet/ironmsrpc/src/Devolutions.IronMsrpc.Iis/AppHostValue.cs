using System.Globalization;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Iis;

/// <summary>
/// The value of a configuration property, or an index into a collection: a <c>VARIANT</c>.
/// </summary>
/// <remarks>
/// A string may be a password, such as that of an application pool, which the server sends in clear to its administrators:
/// <see cref="ToString"/> does not show the text of a string. <see cref="Content"/> has it.
/// </remarks>
public readonly record struct AppHostValue
{
    private AppHostValue(object? content) => Content = content;

    /// <summary>
    /// A <see cref="string"/>, <see cref="bool"/>, <see cref="int"/>, <see cref="uint"/>, <see cref="long"/>,
    /// <see cref="ulong"/> or <see cref="double"/>, or null without a value.
    /// </summary>
    public object? Content { get; }

    /// <summary>The value of any integer.</summary>
    public long? Integer => Content switch
    {
        int value => value,
        uint value => value,
        long value => value,
        ulong value and <= long.MaxValue => (long)value,
        _ => null,
    };

    public static implicit operator AppHostValue(string value) => new(value);

    public static implicit operator AppHostValue(bool value) => new(value);

    public static implicit operator AppHostValue(int value) => new(value);

    public static implicit operator AppHostValue(uint value) => new(value);

    public static implicit operator AppHostValue(long value) => new(value);

    public static implicit operator AppHostValue(ulong value) => new(value);

    public static implicit operator AppHostValue(double value) => new(value);

    /// <summary>The value, but the text of a string.</summary>
    public override string ToString() => Content switch
    {
        null => "(empty)",
        string => "(string)",
        var content => Convert.ToString(content, CultureInfo.InvariantCulture) ?? "",
    };

    internal void Write(NdrEncoder encoder) => encoder.WriteValue(Variant.Ndr, new Variant(Content));

    /// <summary>
    /// Reads a parameter. An array, an object or a reference fails to decode: no property has one.
    /// </summary>
    internal static AppHostValue Read(NdrDecoder decoder) => new(decoder.ReadValue(Variant.Ndr)?.Content);
}

/// <summary><c>BSTR</c> (MS-OAUT 2.2.23): a unique pointer to a <c>FLAGGED_WORD_BLOB</c>.</summary>
internal sealed class Bstr
{
    public static readonly NdrType<Bstr?> Ndr = Unique(Struct<Bstr>()
        .Field(U32, b => b.ByteCount, (b, v) => b.ByteCount = v)
        .Field(U32, b => b.Size, (b, v) => b.Size = v)
        .Field(Conformant(U16), b => b.Data, (b, v) => b.Data = v));

    public Bstr()
    {
    }

    public Bstr(string text)
    {
        ByteCount = checked((uint)text.Length * 2);
        Size = (uint)text.Length;
        Data = [.. text.Select(c => (ushort)c)];
    }

    /// <summary><c>0xFFFFFFFF</c> for a NULL string.</summary>
    public uint ByteCount { get; set; }

    public uint Size { get; set; }

    public ushort[] Data { get; set; } = [];

    public string Text => string.Create(Data.Length, Data, (chars, units) =>
    {
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = (char)units[i];
        }
    });

    public static void Write(NdrEncoder encoder, string text) => encoder.WriteValue(Ndr, new Bstr(text));

    /// <summary>Reads a parameter; a NULL string is empty.</summary>
    public static string Read(NdrDecoder decoder) => decoder.ReadValue(Ndr)?.Text ?? "";
}

/// <summary><c>_wireVARIANT</c> (MS-OAUT 2.2.29.1).</summary>
internal sealed class Variant(object? content)
{
    public static readonly NdrType<Variant?> Ndr = Unique(new Wire());

    /// <summary>The value; of a string, an empty one until the deferred phase of a read.</summary>
    public object? Content { get; private set; } = content;

    private sealed class Wire : NdrType<Variant>
    {
        private const ushort Empty = 0;
        private const ushort Int32 = 3;
        private const ushort Double = 5;
        private const ushort String = 8;
        private const ushort Boolean = 11;
        private const ushort UInt32 = 19;
        private const ushort Int64 = 20;
        private const ushort UInt64 = 21;

        /// <summary>The structure up to the value.</summary>
        private const int HeaderSize = 20;

        public override int Alignment(NdrSyntax syntax) => 8;

        public override void EncodeInline(NdrEncoder encoder, Variant value)
        {
            // The size of the structure with what it points to: a string has a referent ID, three counts and its text.
            var (type, size) = value.Content switch
            {
                null => (Empty, HeaderSize),
                bool => (Boolean, HeaderSize + 2),
                int => (Int32, HeaderSize + 4),
                uint => (UInt32, HeaderSize + 4),
                long => (Int64, HeaderSize + 12),
                ulong => (UInt64, HeaderSize + 12),
                double => (Double, HeaderSize + 12),
                string text => (String, checked(HeaderSize + 16 + (text.Length * 2))),
                var other => throw new ArgumentException($"a VARIANT cannot hold {other.GetType()}", nameof(value)),
            };
            encoder.Align(8);
            encoder.WriteUInt32(((uint)size + 7) / 8);
            encoder.WriteUInt32(0);
            encoder.WriteUInt16(type);
            encoder.WriteUInt16(0);
            encoder.WriteUInt16(0);
            encoder.WriteUInt16(0);
            encoder.WriteUInt32(type);
            switch (value.Content)
            {
                case bool content:
                    encoder.WriteUInt16(content ? ushort.MaxValue : (ushort)0);
                    break;
                case int content:
                    I32.EncodeInline(encoder, content);
                    break;
                case uint content:
                    U32.EncodeInline(encoder, content);
                    break;
                case long content:
                    I64.EncodeInline(encoder, content);
                    break;
                case ulong content:
                    U64.EncodeInline(encoder, content);
                    break;
                case double content:
                    F64.EncodeInline(encoder, content);
                    break;
                case string content:
                    Bstr.Ndr.EncodeInline(encoder, new Bstr(content));
                    break;
            }
        }

        public override void EncodeDeferred(NdrEncoder encoder, Variant value)
        {
            if (value.Content is string text)
            {
                Bstr.Ndr.EncodeDeferred(encoder, new Bstr(text));
            }
        }

        public override Variant DecodeInline(NdrDecoder decoder)
        {
            decoder.Align(8);
            decoder.ReadUInt32();
            decoder.ReadUInt32();
            var type = decoder.ReadUInt16();
            decoder.ReadUInt16();
            decoder.ReadUInt16();
            decoder.ReadUInt16();
            var arm = decoder.ReadUInt32();
            if (arm != type)
            {
                throw new WireFormatException($"VARIANT: type {type} with a value of type {arm}");
            }

            return new Variant(type switch
            {
                Empty or 1 => null,
                2 => (int)I16.DecodeInline(decoder),
                16 => (int)I8.DecodeInline(decoder),
                Int32 or 22 => I32.DecodeInline(decoder),
                17 => (uint)U8.DecodeInline(decoder),
                18 => (uint)U16.DecodeInline(decoder),
                UInt32 or 23 or 10 => U32.DecodeInline(decoder),
                Int64 => I64.DecodeInline(decoder),
                UInt64 => U64.DecodeInline(decoder),
                4 => (double)F32.DecodeInline(decoder),
                Double => F64.DecodeInline(decoder),
                Boolean => U16.DecodeInline(decoder) != 0,
                String => Bstr.Ndr.DecodeInline(decoder)?.Text ?? "",
                _ => throw new WireFormatException($"VARIANT: type {type} is not that of a property"),
            });
        }

        public override void DecodeDeferred(NdrDecoder decoder, ref Variant value)
        {
            if (value.Content is string)
            {
                Bstr? read = null;
                Bstr.Ndr.DecodeDeferred(decoder, ref read);
                value.Content = read?.Text ?? "";
            }
        }
    }
}
