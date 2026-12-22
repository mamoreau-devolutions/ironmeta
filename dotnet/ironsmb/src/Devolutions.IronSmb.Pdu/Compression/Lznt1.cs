using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu.Compression;

/// <summary>
/// LZNT1 ([MS-XCA] 2.5): 4096-byte chunks of flag groups, with a displacement/length split that grows with the position
/// in the chunk.
/// </summary>
internal static class Lznt1
{
    private const int ChunkSize = 4096;
    private const int Compressed = 0x8000;
    private const int Signature = 0x3000;

    public static byte[] Compress(ReadOnlySpan<byte> input)
    {
        var writer = new WireWriter((input.Length / 2) + 16);
        var chunk = new WireWriter(ChunkSize + (ChunkSize / 8) + 16);
        var matcher = new Matcher(input);
        for (var start = 0; start < input.Length; start += ChunkSize)
        {
            var length = Math.Min(ChunkSize, input.Length - start);
            chunk.Clear();
            CompressChunk(input, start, length, ref matcher, chunk);
            if (chunk.Length < length)
            {
                writer.WriteUInt16LittleEndian((ushort)(Compressed | Signature | (chunk.Length - 1)));
                writer.WriteBytes(chunk.WrittenSpan);
            }
            else
            {
                // Stored: the chunk does not shrink.
                writer.WriteUInt16LittleEndian((ushort)(Signature | (length - 1)));
                writer.WriteBytes(input.Slice(start, length));
            }
        }

        return writer.ToArray();
    }

    /// <summary>Decompresses <paramref name="input"/>, which must fill <paramref name="buffer"/>.</summary>
    public static void Decompress(ReadOnlySpan<byte> input, Span<byte> buffer)
    {
        var output = new Output("LZNT1", buffer);
        var reader = new WireReader(input);
        while (reader.Remaining >= 2)
        {
            var header = reader.ReadUInt16LittleEndian();
            if (header == 0)
            {
                break;
            }

            var chunk = reader.ReadBytes((header & 0x0FFF) + 1);
            if ((header & Compressed) == 0)
            {
                output.Add(chunk);
            }
            else
            {
                DecompressChunk(chunk, ref output);
            }
        }

        output.EnsureComplete();
    }

    /// <summary>
    /// Bits of displacement in a compressed word at <paramref name="offset"/> (over 0) bytes into the chunk.
    /// </summary>
    private static int DisplacementBits(int offset)
    {
        var bits = 4;
        for (var rest = offset - 1; rest >= 0x10; rest >>= 1)
        {
            bits++;
        }

        return bits;
    }

    private static void CompressChunk(
        ReadOnlySpan<byte> input, int start, int length, ref Matcher matcher, WireWriter writer)
    {
        var offset = 0;
        while (offset < length)
        {
            var flagsAt = writer.Length;
            writer.WriteByte(0);
            var flags = 0;
            for (var bit = 0; bit < 8 && offset < length; bit++)
            {
                (int Length, int Distance) found = default;
                var bits = 0;
                if (offset > 0)
                {
                    bits = DisplacementBits(offset);
                    found = matcher.Find(
                        start + offset, start + length, (1 << (16 - bits)) + 2, Math.Min(offset, 1 << bits), start);
                }

                if (found.Length == 0)
                {
                    writer.WriteByte(input[start + offset]);
                    offset++;
                    continue;
                }

                writer.WriteUInt16LittleEndian((ushort)(((found.Distance - 1) << (16 - bits)) | (found.Length - 3)));
                flags |= 1 << bit;
                offset += found.Length;
            }

            writer.Patch(flagsAt, 1)[0] = (byte)flags;
        }
    }

    private static void DecompressChunk(ReadOnlySpan<byte> chunk, ref Output output)
    {
        var start = output.Length;
        var reader = new WireReader(chunk);
        while (!reader.IsEmpty)
        {
            var flags = reader.ReadByte();
            for (var bit = 0; bit < 8 && !reader.IsEmpty; bit++)
            {
                if ((flags & (1 << bit)) == 0)
                {
                    output.Add(reader.ReadByte());
                    continue;
                }

                var word = reader.ReadUInt16LittleEndian();
                var offset = output.Length - start;
                if (offset == 0)
                {
                    throw output.Error("a match at the start of a chunk");
                }

                var bits = DisplacementBits(offset);
                var distance = (word >> (16 - bits)) + 1;
                if (distance > offset)
                {
                    throw output.Error("a match before the chunk");
                }

                output.Copy(distance, (word & ((1 << (16 - bits)) - 1)) + 3);
            }
        }
    }
}
