using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary>
/// A <see cref="WireReader"/> whose reads past the end fail with <see cref="DecodeErrorKind.NotEnoughBytes"/>, and
/// whose lengths are 64-bit so that a 32-bit length field never overflows.
/// </summary>
internal ref struct ReadCursor
{
    private WireReader _inner;

    public ReadCursor(ReadOnlySpan<byte> bytes)
    {
        _inner = new WireReader(bytes);
    }

    /// <summary>Number of bytes left to read.</summary>
    public readonly int Length => _inner.Remaining;

    public readonly bool IsEmpty => _inner.IsEmpty;

    /// <summary>Number of bytes consumed so far.</summary>
    public readonly int Position => _inner.Position;

    /// <summary>The bytes left to read.</summary>
    public readonly ReadOnlySpan<byte> Remaining => _inner.RemainingSpan;

    private readonly void Need(long count)
    {
        if (count > _inner.Remaining)
        {
            throw DecodeException.NotEnoughBytes("ReadCursor", _inner.Remaining, count);
        }
    }

    public ReadOnlySpan<byte> ReadSlice(long count)
    {
        Need(count);
        return _inner.ReadBytes((int)count);
    }

    public void Advance(long count) => ReadSlice(count);

    /// <summary>Splits off a cursor over the next <paramref name="count"/> bytes and advances past them.</summary>
    public ReadCursor Split(long count) => new(ReadSlice(count));

    public readonly uint PeekUInt32()
    {
        Need(4);
        return BinaryPrimitives.ReadUInt32LittleEndian(_inner.RemainingSpan);
    }

    public byte ReadByte() => ReadSlice(1)[0];

    public sbyte ReadSByte() => (sbyte)ReadByte();

    public ushort ReadUInt16() => BinaryPrimitives.ReadUInt16LittleEndian(ReadSlice(2));

    public short ReadInt16() => (short)ReadUInt16();

    public uint ReadUInt32() => BinaryPrimitives.ReadUInt32LittleEndian(ReadSlice(4));

    public int ReadInt32() => (int)ReadUInt32();

    public ulong ReadUInt64() => BinaryPrimitives.ReadUInt64LittleEndian(ReadSlice(8));

    public long ReadInt64() => (long)ReadUInt64();

    public float ReadSingle() => BitConverter.Int32BitsToSingle(ReadInt32());

    public double ReadDouble() => BitConverter.Int64BitsToDouble(ReadInt64());
}

/// <summary>Helpers shared by the encoders and the model.</summary>
internal static class Wire
{
    /// <summary>Converts a length or an offset to the <c>uint</c> of a wire field, or fails.</summary>
    public static uint U32Field(string context, string field, long value) =>
        value is >= 0 and <= uint.MaxValue
            ? (uint)value
            : throw new EncodeException(context, field, $"{value} does not fit in 32 bits");

    public static void PatchUInt32(WireWriter writer, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(writer.Patch(offset, 4), value);

    public static void WriteSingle(WireWriter writer, float value) =>
        writer.WriteInt32LittleEndian(BitConverter.SingleToInt32Bits(value));

    public static void WriteDouble(WireWriter writer, double value) =>
        writer.WriteInt64LittleEndian(BitConverter.DoubleToInt64Bits(value));

    /// <summary>Compares two strings ignoring the case of ASCII letters only, as Rust's <c>eq_ignore_ascii_case</c>.</summary>
    public static bool AsciiEqualsIgnoreCase(string a, string b)
    {
        if (a.Length != b.Length)
        {
            return false;
        }

        for (var i = 0; i < a.Length; i++)
        {
            if (AsciiLower(a[i]) != AsciiLower(b[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static char AsciiLower(char c) => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;

    public static bool SequenceEqual<T>(IReadOnlyList<T>? a, IReadOnlyList<T>? b)
    {
        if (ReferenceEquals(a, b))
        {
            return true;
        }

        if (a is null || b is null || a.Count != b.Count)
        {
            return false;
        }

        var comparer = EqualityComparer<T>.Default;
        for (var i = 0; i < a.Count; i++)
        {
            if (!comparer.Equals(a[i], b[i]))
            {
                return false;
            }
        }

        return true;
    }

    public static List<Qualifier> Clone(List<Qualifier> qualifiers) => qualifiers.ConvertAll(q => q.Clone());
}
