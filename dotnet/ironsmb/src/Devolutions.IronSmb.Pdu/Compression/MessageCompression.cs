using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu.Compression;

/// <summary>A compression algorithm ([MS-SMB2] 2.2.3.1.3).</summary>
public enum CompressionAlgorithm : ushort
{
    None = 0x0000,
    Lznt1 = 0x0001,
    Lz77 = 0x0002,
    Lz77Huffman = 0x0003,

    /// <summary>Runs of one byte; only works in chained compression.</summary>
    PatternV1 = 0x0004,
    Lz4 = 0x0005,
}

public static class CompressionAlgorithms
{
    /// <summary>
    /// What this library implements, in its order of preference: LZ77 is fast, LZ77+Huffman, LZNT1 and LZ4 follow, and
    /// Pattern_V1 comes last.
    /// </summary>
    public static IReadOnlyList<CompressionAlgorithm> Supported { get; } =
    [
        CompressionAlgorithm.Lz77,
        CompressionAlgorithm.Lz77Huffman,
        CompressionAlgorithm.Lznt1,
        CompressionAlgorithm.Lz4,
        CompressionAlgorithm.PatternV1,
    ];

    /// <summary>
    /// <see langword="true"/> for the algorithms that compress arbitrary data (LZNT1, LZ77, LZ77+Huffman, LZ4).
    /// </summary>
    public static bool IsLz(this CompressionAlgorithm algorithm) => algorithm
        is CompressionAlgorithm.Lznt1
        or CompressionAlgorithm.Lz77
        or CompressionAlgorithm.Lz77Huffman
        or CompressionAlgorithm.Lz4;

    /// <summary>
    /// Compresses <paramref name="data"/> with an LZ algorithm (<see cref="IsLz"/>).
    /// </summary>
    public static byte[] Compress(CompressionAlgorithm algorithm, ReadOnlySpan<byte> data) => algorithm switch
    {
        CompressionAlgorithm.Lz77 => Lz77.Compress(data),
        CompressionAlgorithm.Lz77Huffman => Huffman.Compress(data),
        CompressionAlgorithm.Lznt1 => Lznt1.Compress(data),
        CompressionAlgorithm.Lz4 => Lz4.Compress(data),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
    };

    /// <summary>
    /// Decompresses <paramref name="data"/>, compressed with an LZ algorithm, which must give exactly
    /// <paramref name="expected"/> bytes.
    /// </summary>
    public static byte[] Decompress(CompressionAlgorithm algorithm, ReadOnlySpan<byte> data, int expected)
    {
        var output = new byte[expected];
        Decompress(algorithm, data, output);
        return output;
    }

    internal static void Decompress(CompressionAlgorithm algorithm, ReadOnlySpan<byte> data, Span<byte> output)
    {
        switch (algorithm)
        {
            case CompressionAlgorithm.Lz77:
                Lz77.Decompress(data, output);
                break;
            case CompressionAlgorithm.Lz77Huffman:
                Huffman.Decompress(data, output);
                break;
            case CompressionAlgorithm.Lznt1:
                Lznt1.Decompress(data, output);
                break;
            case CompressionAlgorithm.Lz4:
                Lz4.Decompress(data, output);
                break;
            default:
                throw Body.Unsupported("compressed data", algorithm.ToString());
        }
    }
}

/// <summary>The <c>SMB2_COMPRESSION_CAPABILITIES</c> negotiate context.</summary>
public sealed record CompressionCapabilities : NegotiateContext
{
    public const ushort Type = 0x0003;

    /// <summary><c>SMB2_COMPRESSION_CAPABILITIES_FLAG_CHAINED</c>.</summary>
    private const uint FlagChained = 0x0000_0001;

    public override ushort ContextType => Type;

    /// <summary>In order of preference.</summary>
    public IReadOnlyList<CompressionAlgorithm> Algorithms { get; init; } = [];

    /// <summary>Chained compression.</summary>
    public bool Chained { get; init; }

    internal override void EncodeData(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(CompressionCapabilities), Algorithms.Count));
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt32LittleEndian(Chained ? FlagChained : 0);
        foreach (var algorithm in Algorithms)
        {
            writer.WriteUInt16LittleEndian((ushort)algorithm);
        }
    }

    internal static CompressionCapabilities Decode(ReadOnlySpan<byte> data)
    {
        var reader = new WireReader(data);
        var count = reader.ReadUInt16LittleEndian();
        reader.Skip(2);
        var flags = reader.ReadUInt32LittleEndian();
        return new CompressionCapabilities
        {
            Algorithms = Array.ConvertAll(ReadIds(ref reader, count), id => (CompressionAlgorithm)id),
            Chained = (flags & FlagChained) != 0,
        };
    }
}

/// <summary>
/// SMB 3.1.1 message compression ([MS-SMB2] 2.2.42, 3.1.4.4, 3.1.5.3), as a connection negotiated it.
/// </summary>
/// <param name="Algorithms"><c>Connection.CompressionIds</c>, in the server's order.</param>
/// <param name="Chained"><c>Connection.SupportsChainedCompression</c>.</param>
public sealed record CompressionContext(IReadOnlyList<CompressionAlgorithm> Algorithms, bool Chained)
{
    /// <summary><c>SMB2_COMPRESSION_FLAG_CHAINED</c> in a transform or payload header.</summary>
    private const ushort FlagChained = 0x0001;

    /// <summary>The algorithms this library implements, chained.</summary>
    public static CompressionContext Supported { get; } = new(CompressionAlgorithms.Supported, true);

    private bool HasPattern => Chained && Algorithms.Contains(CompressionAlgorithm.PatternV1);

    /// <summary>
    /// What a server keeps of a client's offer ([MS-SMB2] 3.3.5.4): the algorithms both implement, in the client's
    /// order, and chaining when both support it. <see langword="null"/> when nothing is in common.
    /// </summary>
    public static CompressionContext? Negotiate(CompressionCapabilities offer, CompressionContext ours)
    {
        ArgumentNullException.ThrowIfNull(offer);
        ArgumentNullException.ThrowIfNull(ours);
        var context = new CompressionContext(
            [.. offer.Algorithms.Where(ours.Algorithms.Contains)], offer.Chained && ours.Chained);

        // Pattern_V1 alone compresses nothing unchained.
        return context.HasPattern || context.Algorithms.Any(a => a.IsLz()) ? context : null;
    }

    /// <summary>
    /// Compresses an SMB2 message (a single message or a whole compound, [MS-SMB2] 3.1.4.4), leaving its first
    /// <paramref name="keep"/> bytes as they are (for example the SMB2 header and the fixed part of a WRITE request, as
    /// Windows does). <see langword="null"/> when the message does not shrink, or when nothing can compress it.
    /// </summary>
    public byte[]? CompressMessage(ReadOnlySpan<byte> message, int keep)
    {
        keep = Math.Min(keep, message.Length);
        var head = message[..keep];
        var data = message[keep..];
        var lz = Algorithms.FirstOrDefault(a => a.IsLz());
        var writer = new WireWriter((message.Length / 2) + 64);
        writer.WriteBytes(TransformHeader.CompressionProtocolId);
        if (!Chained)
        {
            if (lz == CompressionAlgorithm.None)
            {
                return null;
            }

            // OriginalCompressedSegmentSize is the size of the compressed part.
            writer.WriteUInt32LittleEndian((uint)data.Length);
            writer.WriteUInt16LittleEndian((ushort)lz);
            writer.WriteUInt16LittleEndian(0);
            writer.WriteUInt32LittleEndian((uint)keep);
            writer.WriteBytes(head);
            writer.WriteBytes(CompressionAlgorithms.Compress(lz, data));
            return writer.Length < message.Length ? writer.ToArray() : null;
        }

        writer.WriteUInt32LittleEndian((uint)message.Length);
        if (!head.IsEmpty)
        {
            WritePayloadHeader(writer, CompressionAlgorithm.None, head.Length);
            writer.WriteBytes(head);
        }

        var (forward, backward) = HasPattern && data.Length > 32 ? ScanPatterns(data) : default;
        if (forward > 0)
        {
            WritePattern(writer, data[0], forward);
        }

        WriteMiddle(writer, lz, data[forward..^backward]);
        if (backward > 0)
        {
            WritePattern(writer, data[^1], backward);
        }

        return writer.Length < message.Length ? writer.ToArray() : null;
    }

    /// <summary>
    /// Decompresses a compressed frame into the SMB2 message it carries ([MS-SMB2] 3.1.5.3), refusing an algorithm that
    /// was not negotiated and messages over <paramref name="maxSize"/> bytes.
    /// </summary>
    public byte[] DecompressMessage(ReadOnlySpan<byte> frame, int maxSize)
    {
        var reader = new WireReader(frame);
        if (!reader.ReadBytes(4).SequenceEqual(TransformHeader.CompressionProtocolId))
        {
            throw Error("not a compressed message");
        }

        var original = reader.ReadUInt32LittleEndian();
        var peek = reader;
        peek.Skip(2);
        if ((peek.ReadUInt16LittleEndian() & FlagChained) != 0)
        {
            return DecompressChained(ref reader, original, maxSize);
        }

        // SMB2_COMPRESSION_TRANSFORM_HEADER_UNCHAINED.
        var algorithm = (CompressionAlgorithm)reader.ReadUInt16LittleEndian();
        reader.Skip(2);
        var offset = reader.ReadUInt32LittleEndian();
        if (!algorithm.IsLz() || !Algorithms.Contains(algorithm))
        {
            throw Error("an algorithm that was not negotiated");
        }

        if ((ulong)offset + original > (ulong)maxSize)
        {
            throw Error("too large");
        }

        var head = reader.ReadBytes((int)offset);
        var message = new byte[offset + original];
        head.CopyTo(message);
        CompressionAlgorithms.Decompress(algorithm, reader.RemainingSpan, message.AsSpan(head.Length));
        return message;
    }

    private byte[] DecompressChained(ref WireReader reader, uint original, int maxSize)
    {
        if (!Chained)
        {
            throw Error("chained compression was not negotiated");
        }

        if (original > (uint)maxSize)
        {
            throw Error("too large");
        }

        var message = new byte[original];
        var rest = message.AsSpan();
        while (reader.Remaining >= 8)
        {
            var algorithm = (CompressionAlgorithm)reader.ReadUInt16LittleEndian();
            reader.Skip(2);
            var payload = new WireReader(reader.ReadBytes((int)reader.ReadUInt32LittleEndian()));
            if (algorithm != CompressionAlgorithm.None && !Algorithms.Contains(algorithm))
            {
                throw Error("an algorithm that was not negotiated");
            }

            switch (algorithm)
            {
                case CompressionAlgorithm.None:
                    payload.RemainingSpan.CopyTo(Take(ref rest, (uint)payload.Remaining));
                    break;
                case CompressionAlgorithm.PatternV1:
                    var pattern = payload.ReadByte();
                    payload.Skip(3);
                    Take(ref rest, payload.ReadUInt32LittleEndian()).Fill(pattern);
                    break;
                default:
                    if (!algorithm.IsLz())
                    {
                        throw Error("an unsupported algorithm");
                    }

                    var output = Take(ref rest, payload.ReadUInt32LittleEndian());
                    CompressionAlgorithms.Decompress(algorithm, payload.RemainingSpan, output);
                    break;
            }
        }

        return rest.IsEmpty ? message : throw Error("less data than announced");
    }

    private static WireFormatException Error(string reason) =>
        Body.Invalid("COMPRESSION_TRANSFORM_HEADER", "payload", reason);

    private static Span<byte> Take(ref Span<byte> rest, uint length)
    {
        if (length > rest.Length)
        {
            throw Error("more data than announced");
        }

        var taken = rest[..(int)length];
        rest = rest[(int)length..];
        return taken;
    }

    /// <summary>
    /// The lengths of the runs of a single byte of at least 64 bytes at the start and at the end ([MS-SMB2] 3.1.4.4.1).
    /// </summary>
    private static (int Forward, int Backward) ScanPatterns(ReadOnlySpan<byte> data)
    {
        var forward = data.IndexOfAnyExcept(data[0]);
        if (forward < 0)
        {
            return data.Length < 64 ? default : (data.Length, 0);
        }

        var backward = data.Length - 1 - data.LastIndexOfAnyExcept(data[^1]);
        return (forward < 64 ? 0 : forward, backward < 64 ? 0 : backward);
    }

    private static void WriteMiddle(WireWriter writer, CompressionAlgorithm lz, ReadOnlySpan<byte> middle)
    {
        if (middle.IsEmpty)
        {
            return;
        }

        if (lz != CompressionAlgorithm.None && middle.Length > 1024)
        {
            var compressed = CompressionAlgorithms.Compress(lz, middle);
            if (compressed.Length + 4 < middle.Length)
            {
                WritePayloadHeader(writer, lz, compressed.Length + 4);
                writer.WriteUInt32LittleEndian((uint)middle.Length);
                writer.WriteBytes(compressed);
                return;
            }
        }

        WritePayloadHeader(writer, CompressionAlgorithm.None, middle.Length);
        writer.WriteBytes(middle);
    }

    private static void WritePayloadHeader(WireWriter writer, CompressionAlgorithm algorithm, int length)
    {
        var first = writer.Length == 8;
        writer.WriteUInt16LittleEndian((ushort)algorithm);
        writer.WriteUInt16LittleEndian(first ? FlagChained : (ushort)0);
        writer.WriteUInt32LittleEndian((uint)length);
    }

    private static void WritePattern(WireWriter writer, byte pattern, int repetitions)
    {
        WritePayloadHeader(writer, CompressionAlgorithm.PatternV1, 8);
        writer.WriteUInt32LittleEndian(pattern);
        writer.WriteUInt32LittleEndian((uint)repetitions);
    }
}
