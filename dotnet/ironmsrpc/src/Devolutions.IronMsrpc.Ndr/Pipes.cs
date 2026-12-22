using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// Pipes (C706 14.3.11, MS-RPCE 2.2.5.3.4.5): chunks, each a count then its elements (and, in NDR64, the negated count),
/// ended by an empty chunk.
/// </summary>
public static class NdrPipeExtensions
{
    /// <summary>The largest chunk in NDR64.</summary>
    private const long MaxNdr64Chunk = int.MaxValue;

    /// <summary>Writes a chunk of a pipe. An empty chunk ends the pipe: write it with <see cref="WritePipeEnd"/>.</summary>
    public static void WritePipeChunk<T>(this NdrEncoder encoder, NdrType<T> element, ReadOnlySpan<T> items)
    {
        encoder.Align(ChunkAlignment(element, encoder.Syntax));
        encoder.WriteCount(items.Length);
        foreach (var item in items)
        {
            element.EncodeInline(encoder, item);
            element.EncodeDeferred(encoder, item);
        }

        if (encoder.IsNdr64)
        {
            encoder.WriteUInt64((ulong)-(long)items.Length);
        }
    }

    /// <summary>Writes the empty chunk that ends a pipe.</summary>
    public static void WritePipeEnd<T>(this NdrEncoder encoder, NdrType<T> element) =>
        encoder.WritePipeChunk(element, []);

    /// <summary>Reads a chunk of a pipe: null for the empty chunk that ends it.</summary>
    public static T[]? ReadPipeChunk<T>(this NdrDecoder decoder, NdrType<T> element)
    {
        var count = decoder.ReadChunkCount(element);
        var items = new List<T>();
        for (var left = decoder.CheckCount(count); left > 0; left--)
        {
            items.Add(decoder.ReadChunkItem(element));
        }

        decoder.ReadChunkEnd(count);
        return count > 0 ? [.. items] : null;
    }

    internal static int ChunkAlignment<T>(NdrType<T> element, NdrSyntax syntax) =>
        Math.Max(element.Alignment(syntax), syntax.PointerSize());

    /// <summary>The element count that starts a chunk.</summary>
    internal static long ReadChunkCount<T>(this NdrDecoder decoder, NdrType<T> element)
    {
        decoder.Align(ChunkAlignment(element, decoder.Syntax));
        var count = decoder.ReadCount();
        return !decoder.IsNdr64 || count <= MaxNdr64Chunk
            ? count
            : throw new WireFormatException("NDR pipe chunk of more than 2^31 - 1 elements");
    }

    internal static T ReadChunkItem<T>(this NdrDecoder decoder, NdrType<T> element)
    {
        var item = element.DecodeInline(decoder);
        element.DecodeDeferred(decoder, ref item);
        return item;
    }

    /// <summary>What follows the elements of a chunk: in NDR64, their negated count.</summary>
    internal static void ReadChunkEnd(this NdrDecoder decoder, long count)
    {
        if (decoder.IsNdr64 && (long)decoder.ReadUInt64() != -count)
        {
            throw new WireFormatException("the count that ends an NDR pipe chunk is not its negated element count");
        }
    }
}

internal sealed class PipeType<T>(NdrType<T> element) : NdrType<IReadOnlyList<T[]>>
{
    public override int Alignment(NdrSyntax syntax) => NdrPipeExtensions.ChunkAlignment(element, syntax);

    public override void EncodeInline(NdrEncoder encoder, IReadOnlyList<T[]> value)
    {
        foreach (var chunk in value)
        {
            // An empty chunk would end the pipe early.
            if (chunk.Length > 0)
            {
                encoder.WritePipeChunk(element, chunk);
            }
        }

        encoder.WritePipeEnd(element);
    }

    public override IReadOnlyList<T[]> DecodeInline(NdrDecoder decoder)
    {
        var chunks = new List<T[]>();
        while (decoder.ReadPipeChunk(element) is { } chunk)
        {
            chunks.Add(chunk);
        }

        return chunks;
    }
}
