using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary>Heaps and heap references ([MS-WMIO] 2.2.66 Heap, 2.2.69 HeapRef, 2.3.4 Heap Encoding).</summary>
public static class Heap
{
    /// <summary>A NULL <c>HeapRef</c>: the item is absent.</summary>
    public const uint NullRef = 0xFFFF_FFFF;

    /// <summary>The bit of a <c>HeapStringRef</c> that marks a <c>DictionaryReference</c>, and of a <c>HeapLength</c> that is always set.</summary>
    public const uint HighBit = 0x8000_0000;

    /// <summary>Reads a <c>HeapLength</c> and the heap that follows it.</summary>
    internal static ReadOnlySpan<byte> ReadHeap(string context, ref ReadCursor src)
    {
        var length = src.ReadUInt32();
        if ((length & HighBit) == 0)
        {
            throw DecodeException.InvalidField(context, "HeapLength", $"0x{length:x} lacks the most significant bit");
        }

        return src.ReadSlice(length & ~HighBit);
    }

    /// <summary>Writes a <c>HeapLength</c> and the heap.</summary>
    internal static void WriteHeap(WireWriter dst, ReadOnlySpan<byte> heap)
    {
        // A HeapBuilder never grows past 31 bits.
        dst.WriteUInt32LittleEndian((uint)heap.Length | HighBit);
        dst.WriteBytes(heap);
    }
}

/// <summary>
/// Resolves heap references of one heap (class, instance or method heap). Unreferenced octets and garbage between
/// items are tolerated, as [MS-WMIO] 2.3.4 requires.
/// </summary>
internal readonly ref struct HeapReader
{
    private readonly ReadOnlySpan<byte> _bytes;

    public HeapReader(ReadOnlySpan<byte> bytes, DecodeBudget budget)
    {
        _bytes = bytes;
        Budget = budget;
    }

    /// <summary>The budget of the object being decoded.</summary>
    public DecodeBudget Budget { get; }

    /// <summary>A cursor from the item at <paramref name="heapRef"/> to the end of the heap.</summary>
    public ReadCursor CursorAt(string context, uint heapRef)
    {
        if ((heapRef & Heap.HighBit) != 0)
        {
            throw DecodeException.InvalidField(context, "HeapRef", $"0x{heapRef:x} is not an offset");
        }

        if (heapRef >= (uint)_bytes.Length)
        {
            throw DecodeException.InvalidField(
                context, "HeapRef", $"offset 0x{heapRef:x} outside of a {_bytes.Length}-byte heap");
        }

        return new ReadCursor(_bytes[(int)heapRef..]);
    }

    /// <summary>Resolves a <c>HeapStringRef</c>, dictionary references included; <c>null</c> for a NULL reference.</summary>
    public string? String(string context, uint heapRef)
    {
        if (heapRef == Heap.NullRef)
        {
            return null;
        }

        if ((heapRef & Heap.HighBit) != 0)
        {
            var index = heapRef & ~Heap.HighBit;
            return index < (uint)EncodedString.Dictionary.Count
                ? EncodedString.Dictionary[(int)index]
                : throw DecodeException.InvalidField(context, "DictionaryReference", $"unknown dictionary entry {index}");
        }

        var cursor = CursorAt(context, heapRef);
        var value = EncodedString.Read(ref cursor);
        // References can share one string: count each.
        Budget.Spend(context, System.Text.Encoding.UTF8.GetByteCount(value));
        return value;
    }

    /// <summary>Resolves a <c>HeapStringRef</c> that must not be NULL.</summary>
    public string RequiredString(string context, string field, uint heapRef) =>
        String(context, heapRef) ?? throw DecodeException.InvalidField(context, field, "NULL string reference");
}

/// <summary>Builds a heap, items packed in the order they are pushed (no item is shared).</summary>
internal sealed class HeapBuilder
{
    private const string Ctx = "Heap";

    private readonly WireWriter _buffer = new();

    public int Length => _buffer.Length;

    private uint NextRef(long size)
    {
        var offset = _buffer.Length;
        if (size < 0 || offset + size >= Heap.HighBit)
        {
            throw new EncodeException(Ctx, "HeapLength", "the heap exceeds 31 bits");
        }

        return (uint)offset;
    }

    /// <summary>Appends an item and returns its <c>HeapRef</c>.</summary>
    public uint Push(ReadOnlySpan<byte> item)
    {
        var heapRef = NextRef(item.Length);
        _buffer.WriteBytes(item);
        return heapRef;
    }

    /// <summary>Reserves <paramref name="size"/> zeroed octets for an item patched once the items it references are pushed.</summary>
    public uint Reserve(long size)
    {
        var heapRef = NextRef(size);
        _buffer.WriteZeros((int)size);
        return heapRef;
    }

    /// <summary>Overwrites a reserved item.</summary>
    public void Patch(uint heapRef, ReadOnlySpan<byte> item) => item.CopyTo(_buffer.Patch((int)heapRef, item.Length));

    /// <summary>
    /// Returns the <c>HeapStringRef</c> of <paramref name="s"/>: a <c>DictionaryReference</c> for a dictionary string,
    /// otherwise a new Encoded-String item.
    /// </summary>
    public uint PushString(string s)
    {
        if (EncodedString.DictionaryIndex(s) is { } index)
        {
            return Heap.HighBit | index;
        }

        return PushPlainString(s);
    }

    /// <summary>
    /// Appends <paramref name="s"/> as an Encoded-String, also when the dictionary has it: Windows refuses an object with a
    /// <c>DictionaryReference</c> for a value.
    /// </summary>
    public uint PushPlainString(string s)
    {
        var item = new WireWriter(EncodedString.EncodedLength(s));
        EncodedString.Write(item, s);
        return Push(item.WrittenSpan);
    }

    /// <summary>Returns the <c>HeapStringRef</c> of an optional string: NULL for <c>null</c>.</summary>
    public uint PushOptionalString(string? s) => s is null ? Heap.NullRef : PushString(s);

    public byte[] ToArray() => _buffer.ToArray();
}
