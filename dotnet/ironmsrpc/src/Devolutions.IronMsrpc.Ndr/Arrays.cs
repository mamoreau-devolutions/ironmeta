using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// The elements of arrays (C706 14.3.3, MS-RPCE 2.2.5.3.2): marshaled inline one after the other, the referents of their
/// embedded pointers following the last one.
/// </summary>
internal static class Elements
{
    public static void EncodeInline<T>(NdrEncoder encoder, NdrType<T> element, T[] items)
    {
        foreach (var item in items)
        {
            element.EncodeInline(encoder, item);
        }
    }

    public static void EncodeDeferred<T>(NdrEncoder encoder, NdrType<T> element, T[] items)
    {
        foreach (var item in items)
        {
            element.EncodeDeferred(encoder, item);
        }
    }

    /// <summary>
    /// Reads <paramref name="count"/> elements. The count is the sender's: the list grows with what is really there, rather
    /// than being allocated from it.
    /// </summary>
    public static T[] DecodeInline<T>(NdrDecoder decoder, NdrType<T> element, long count)
    {
        var left = decoder.CheckCount(count);
        var items = new List<T>(Math.Min(left, 64));
        for (; left > 0; left--)
        {
            items.Add(element.DecodeInline(decoder));
        }

        return [.. items];
    }

    public static void DecodeDeferred<T>(NdrDecoder decoder, NdrType<T> element, T[] items)
    {
        for (var i = 0; i < items.Length; i++)
        {
            element.DecodeDeferred(decoder, ref items[i]);
        }
    }

    /// <summary>Writes the offset and actual count of a varying array, checked against its maximum count.</summary>
    public static void EncodeVariance(NdrEncoder encoder, long maximum, long offset, long count)
    {
        if (offset < 0 || offset > maximum || count > maximum - offset)
        {
            throw new ArgumentException($"offset {offset} + {count} elements exceed the maximum count {maximum}");
        }

        encoder.WriteCount(offset);
        encoder.WriteCount(count);
    }

    /// <summary>Reads the offset and actual count of a varying array, checked against its maximum count.</summary>
    public static (long Offset, long Count) DecodeVariance(NdrDecoder decoder, long maximum)
    {
        var offset = decoder.ReadCount();
        var count = decoder.ReadCount();
        return offset <= maximum && count <= maximum - offset
            ? (offset, count)
            : throw new WireFormatException($"NDR offset {offset} + {count} elements exceed the maximum count {maximum}");
    }

    /// <summary>The number of elements of an array of these dimensions.</summary>
    public static long? Product(ReadOnlySpan<long> dimensions)
    {
        UInt128 product = 1;
        foreach (var dimension in dimensions)
        {
            product *= (ulong)dimension;
            if (product > long.MaxValue)
            {
                return null;
            }
        }

        return (long)product;
    }
}

/// <summary><c>byte x[N]</c> or, without a length, <c>[size_is(n)] byte x[]</c>.</summary>
internal sealed class BytesType(int? length) : NdrType<byte[]>
{
    public override bool IsConformant => length is null;

    public override int Alignment(NdrSyntax syntax) => 1;

    public override void EncodeConformance(NdrEncoder encoder, byte[] value)
    {
        if (length is null)
        {
            encoder.WriteCount(value.Length);
        }
    }

    public override void EncodeInline(NdrEncoder encoder, byte[] value)
    {
        if (length is not null && value.Length != length)
        {
            throw new ArgumentException($"{value.Length} bytes for an array of {length}", nameof(value));
        }

        encoder.WriteBytes(value);
    }

    public override void DecodeConformance(NdrDecoder decoder)
    {
        if (length is null)
        {
            decoder.PushConformance(decoder.ReadCount());
        }
    }

    public override byte[] DecodeInline(NdrDecoder decoder) =>
        decoder.ReadBytes(length ?? decoder.PopConformance()).ToArray();

    internal override Int128? RangeValue(byte[] value) => value.Length;
}

internal sealed class FixedArrayType<T>(NdrType<T> element, int length) : NdrType<T[]>
{
    public override int Alignment(NdrSyntax syntax) => element.Alignment(syntax);

    public override void EncodeInline(NdrEncoder encoder, T[] value)
    {
        if (value.Length != length)
        {
            throw new ArgumentException($"{value.Length} elements for an array of {length}", nameof(value));
        }

        Elements.EncodeInline(encoder, element, value);
    }

    public override void EncodeDeferred(NdrEncoder encoder, T[] value) =>
        Elements.EncodeDeferred(encoder, element, value);

    public override T[] DecodeInline(NdrDecoder decoder) => Elements.DecodeInline(decoder, element, length);

    public override void DecodeDeferred(NdrDecoder decoder, ref T[] value) =>
        Elements.DecodeDeferred(decoder, element, value);
}

internal sealed class ConformantArrayType<T>(NdrType<T> element) : NdrType<T[]>
{
    public override bool IsConformant => true;

    public override int Alignment(NdrSyntax syntax) => element.Alignment(syntax);

    public override void EncodeConformance(NdrEncoder encoder, T[] value) => encoder.WriteCount(value.Length);

    public override void EncodeInline(NdrEncoder encoder, T[] value) => Elements.EncodeInline(encoder, element, value);

    public override void EncodeDeferred(NdrEncoder encoder, T[] value) =>
        Elements.EncodeDeferred(encoder, element, value);

    public override void DecodeConformance(NdrDecoder decoder) => decoder.PushConformance(decoder.ReadCount());

    public override T[] DecodeInline(NdrDecoder decoder) =>
        Elements.DecodeInline(decoder, element, decoder.PopConformance());

    public override void DecodeDeferred(NdrDecoder decoder, ref T[] value) =>
        Elements.DecodeDeferred(decoder, element, value);

    internal override Int128? RangeValue(T[] value) => value.Length;
}

/// <summary>
/// Room for <see cref="MaximumCount"/> elements, of which <see cref="Items"/> (starting at <see cref="Offset"/>) are
/// transmitted.
/// </summary>
public sealed class ConformantVaryingArray<T>
{
    public ConformantVaryingArray(T[] items)
        : this(items, items.Length)
    {
    }

    public ConformantVaryingArray(T[] items, long maximumCount, long offset = 0)
    {
        Items = items;
        MaximumCount = maximumCount;
        Offset = offset;
    }

    public T[] Items { get; }

    public long MaximumCount { get; }

    public long Offset { get; }

    /// <summary>An array whose elements are all transmitted.</summary>
    public static implicit operator ConformantVaryingArray<T>(T[] items) => new(items);
}

internal sealed class ConformantVaryingArrayType<T>(NdrType<T> element) : NdrType<ConformantVaryingArray<T>>
{
    public override bool IsConformant => true;

    public override int Alignment(NdrSyntax syntax) => Math.Max(element.Alignment(syntax), syntax.PointerSize());

    public override void EncodeConformance(NdrEncoder encoder, ConformantVaryingArray<T> value) =>
        encoder.WriteCount(value.MaximumCount);

    public override void EncodeInline(NdrEncoder encoder, ConformantVaryingArray<T> value)
    {
        Elements.EncodeVariance(encoder, value.MaximumCount, value.Offset, value.Items.Length);
        Elements.EncodeInline(encoder, element, value.Items);
    }

    public override void EncodeDeferred(NdrEncoder encoder, ConformantVaryingArray<T> value) =>
        Elements.EncodeDeferred(encoder, element, value.Items);

    public override void DecodeConformance(NdrDecoder decoder) => decoder.PushConformance(decoder.ReadCount());

    public override ConformantVaryingArray<T> DecodeInline(NdrDecoder decoder)
    {
        var maximum = decoder.PopConformance();
        var (offset, count) = Elements.DecodeVariance(decoder, maximum);
        return new ConformantVaryingArray<T>(Elements.DecodeInline(decoder, element, count), maximum, offset);
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref ConformantVaryingArray<T> value) =>
        Elements.DecodeDeferred(decoder, element, value.Items);

    internal override Int128? RangeValue(ConformantVaryingArray<T> value) => value.MaximumCount;
}

internal sealed class VaryingArrayType<T>(NdrType<T> element, int maximum) : NdrType<T[]>
{
    public override int Alignment(NdrSyntax syntax) => Math.Max(element.Alignment(syntax), syntax.PointerSize());

    public override void EncodeInline(NdrEncoder encoder, T[] value)
    {
        Elements.EncodeVariance(encoder, maximum, 0, value.Length);
        Elements.EncodeInline(encoder, element, value);
    }

    public override void EncodeDeferred(NdrEncoder encoder, T[] value) =>
        Elements.EncodeDeferred(encoder, element, value);

    public override T[] DecodeInline(NdrDecoder decoder)
    {
        var (offset, count) = Elements.DecodeVariance(decoder, maximum);
        return offset == 0
            ? Elements.DecodeInline(decoder, element, count)
            : throw new WireFormatException($"NDR varying array with an offset of {offset}");
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T[] value) =>
        Elements.DecodeDeferred(decoder, element, value);
}

/// <summary>
/// A conformant array of several dimensions: <see cref="Items"/> holds the product of <see cref="Dimensions"/> elements, the
/// last dimension varying fastest.
/// </summary>
public sealed class MultiConformantArray<T>
{
    public MultiConformantArray(long[] dimensions, T[] items)
    {
        if (Array.Exists(dimensions, d => d < 0) || Elements.Product(dimensions) != items.Length)
        {
            throw new ArgumentException($"{items.Length} elements for the dimensions {string.Join('x', dimensions)}");
        }

        Dimensions = dimensions;
        Items = items;
    }

    public long[] Dimensions { get; }

    public T[] Items { get; }

    /// <summary>The element at these indices, one per dimension.</summary>
    public T this[params ReadOnlySpan<long> index]
    {
        get
        {
            ArgumentOutOfRangeException.ThrowIfNotEqual(index.Length, Dimensions.Length, nameof(index));
            var flat = 0L;
            for (var i = 0; i < index.Length; i++)
            {
                ArgumentOutOfRangeException.ThrowIfNegative(index[i], nameof(index));
                ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index[i], Dimensions[i], nameof(index));
                flat = (flat * Dimensions[i]) + index[i];
            }

            return Items[flat];
        }
    }
}

internal sealed class MultiConformantArrayType<T>(NdrType<T> element, int dimensions) : NdrType<MultiConformantArray<T>>
{
    public override bool IsConformant => true;

    public override int Alignment(NdrSyntax syntax) => element.Alignment(syntax);

    /// <summary>Takes the hoisted maximum counts, which were pushed in order.</summary>
    public static long[] PopDimensions(NdrDecoder decoder, int dimensions)
    {
        var sizes = new long[dimensions];
        for (var i = dimensions - 1; i >= 0; i--)
        {
            sizes[i] = decoder.PopConformance();
        }

        return sizes;
    }

    public static void PushDimensions(NdrDecoder decoder, int dimensions)
    {
        for (var i = 0; i < dimensions; i++)
        {
            decoder.PushConformance(decoder.ReadCount());
        }
    }

    public static T[] DecodeItems(NdrDecoder decoder, NdrType<T> element, long[] sizes) => Elements.DecodeInline(
        decoder, element, Elements.Product(sizes) ?? throw new WireFormatException("NDR array with too many elements"));

    public override void EncodeConformance(NdrEncoder encoder, MultiConformantArray<T> value)
    {
        CheckRank(value.Dimensions.Length, dimensions);
        foreach (var size in value.Dimensions)
        {
            encoder.WriteCount(size);
        }
    }

    public override void EncodeInline(NdrEncoder encoder, MultiConformantArray<T> value) =>
        Elements.EncodeInline(encoder, element, value.Items);

    public override void EncodeDeferred(NdrEncoder encoder, MultiConformantArray<T> value) =>
        Elements.EncodeDeferred(encoder, element, value.Items);

    public override void DecodeConformance(NdrDecoder decoder) => PushDimensions(decoder, dimensions);

    public override MultiConformantArray<T> DecodeInline(NdrDecoder decoder)
    {
        var sizes = PopDimensions(decoder, dimensions);
        return new MultiConformantArray<T>(sizes, DecodeItems(decoder, element, sizes));
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref MultiConformantArray<T> value) =>
        Elements.DecodeDeferred(decoder, element, value.Items);

    internal static void CheckRank(int rank, int expected)
    {
        if (rank != expected)
        {
            throw new ArgumentException($"{rank} dimensions instead of {expected}");
        }
    }
}

/// <summary>A conformant varying array of several dimensions, each with its own offset and actual count.</summary>
public sealed class MultiConformantVaryingArray<T>
{
    public MultiConformantVaryingArray(long[] maximumCounts, long[] offsets, long[] counts, T[] items)
    {
        if (Array.Exists(counts, c => c < 0) || Elements.Product(counts) != items.Length
            || offsets.Length != counts.Length || maximumCounts.Length != counts.Length)
        {
            throw new ArgumentException($"{items.Length} elements for the counts {string.Join('x', counts)}");
        }

        MaximumCounts = maximumCounts;
        Offsets = offsets;
        Counts = counts;
        Items = items;
    }

    public long[] MaximumCounts { get; }

    public long[] Offsets { get; }

    public long[] Counts { get; }

    /// <summary>The elements transmitted, the last dimension varying fastest.</summary>
    public T[] Items { get; }
}

internal sealed class MultiConformantVaryingArrayType<T>(NdrType<T> element, int dimensions)
    : NdrType<MultiConformantVaryingArray<T>>
{
    public override bool IsConformant => true;

    public override int Alignment(NdrSyntax syntax) => Math.Max(element.Alignment(syntax), syntax.PointerSize());

    public override void EncodeConformance(NdrEncoder encoder, MultiConformantVaryingArray<T> value)
    {
        MultiConformantArrayType<T>.CheckRank(value.Counts.Length, dimensions);
        foreach (var size in value.MaximumCounts)
        {
            encoder.WriteCount(size);
        }
    }

    public override void EncodeInline(NdrEncoder encoder, MultiConformantVaryingArray<T> value)
    {
        for (var i = 0; i < dimensions; i++)
        {
            Elements.EncodeVariance(encoder, value.MaximumCounts[i], value.Offsets[i], value.Counts[i]);
        }

        Elements.EncodeInline(encoder, element, value.Items);
    }

    public override void EncodeDeferred(NdrEncoder encoder, MultiConformantVaryingArray<T> value) =>
        Elements.EncodeDeferred(encoder, element, value.Items);

    public override void DecodeConformance(NdrDecoder decoder) =>
        MultiConformantArrayType<T>.PushDimensions(decoder, dimensions);

    public override MultiConformantVaryingArray<T> DecodeInline(NdrDecoder decoder)
    {
        var maximum = MultiConformantArrayType<T>.PopDimensions(decoder, dimensions);
        var offsets = new long[dimensions];
        var counts = new long[dimensions];
        for (var i = 0; i < dimensions; i++)
        {
            (offsets[i], counts[i]) = Elements.DecodeVariance(decoder, maximum[i]);
        }

        var items = MultiConformantArrayType<T>.DecodeItems(decoder, element, counts);
        return new MultiConformantVaryingArray<T>(maximum, offsets, counts, items);
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref MultiConformantVaryingArray<T> value) =>
        Elements.DecodeDeferred(decoder, element, value.Items);
}

internal sealed class RangedType<T>(NdrType<T> type, long minimum, long maximum) : NdrType<T>
{
    public override bool IsConformant => type.IsConformant;

    internal override bool IsPointer => type.IsPointer;

    public override int Alignment(NdrSyntax syntax) => type.Alignment(syntax);

    public override void EncodeConformance(NdrEncoder encoder, T value) => type.EncodeConformance(encoder, value);

    public override void EncodeInline(NdrEncoder encoder, T value)
    {
        if (Outside(value) is { } outside)
        {
            throw new ArgumentOutOfRangeException(nameof(value), outside);
        }

        type.EncodeInline(encoder, value);
    }

    public override void EncodeDeferred(NdrEncoder encoder, T value) => type.EncodeDeferred(encoder, value);

    public override void DecodeConformance(NdrDecoder decoder) => type.DecodeConformance(decoder);

    public override T DecodeInline(NdrDecoder decoder)
    {
        var value = type.DecodeInline(decoder);

        // A pointer's referent, which the range bounds, is not read yet.
        if (!type.IsPointer)
        {
            CheckDecoded(value);
        }

        return value;
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T value)
    {
        type.DecodeDeferred(decoder, ref value);
        if (type.IsPointer)
        {
            CheckDecoded(value);
        }
    }

    internal override Int128? RangeValue(T value) => type.RangeValue(value);

    private void CheckDecoded(T value)
    {
        if (Outside(value) is { } outside)
        {
            throw new WireFormatException(outside);
        }
    }

    private string? Outside(T value) =>
        type.RangeValue(value) is { } bounded && (bounded < minimum || bounded > maximum)
            ? $"{bounded} is outside the range [{minimum}, {maximum}]"
            : null;
}
