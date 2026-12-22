using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu.Compression;

/// <summary>Plain LZ77 ([MS-XCA] 2.3 and 2.4).</summary>
internal static class Lz77
{
    private const int MaxDistance = 1 << 13;

    public static byte[] Compress(ReadOnlySpan<byte> input)
    {
        var writer = new WireWriter((input.Length / 2) + 8);
        var matcher = new Matcher(input);
        uint flags = 0;
        var flagCount = 0;
        var flagAt = 0;
        writer.WriteUInt32LittleEndian(0);
        var halfByteAt = -1;
        var position = 0;
        while (position < input.Length)
        {
            var (matched, distance) = matcher.Find(position, input.Length, int.MaxValue, MaxDistance, 0);
            if (matched == 0)
            {
                writer.WriteByte(input[position++]);
                flags <<= 1;
            }
            else
            {
                WriteMatch(writer, matched - 3, distance, ref halfByteAt);
                position += matched;
                flags = (flags << 1) | 1;
            }

            if (++flagCount == 32)
            {
                Body.PatchUInt32(writer, flagAt, flags);
                flagCount = 0;
                flagAt = writer.Length;
                writer.WriteUInt32LittleEndian(0);
            }
        }

        // The unused flags are ones: a decoder reading one sees the end of the input.
        flags = flagCount == 0 ? uint.MaxValue : (flags << (32 - flagCount)) | ((1u << (32 - flagCount)) - 1);
        Body.PatchUInt32(writer, flagAt, flags);
        return writer.ToArray();
    }

    /// <summary>Decompresses <paramref name="input"/>, which must fill <paramref name="buffer"/>.</summary>
    public static void Decompress(ReadOnlySpan<byte> input, Span<byte> buffer)
    {
        var output = new Output("LZ77", buffer);
        var reader = new WireReader(input);
        uint flags = 0;
        var flagCount = 0;
        var halfByteAt = -1;
        while (true)
        {
            if (flagCount == 0)
            {
                if (reader.IsEmpty)
                {
                    break;
                }

                flags = reader.ReadUInt32LittleEndian();
                flagCount = 32;
            }

            flagCount--;
            if (reader.IsEmpty)
            {
                break;
            }

            if ((flags & (1u << flagCount)) == 0)
            {
                output.Add(reader.ReadByte());
                continue;
            }

            var token = reader.ReadUInt16LittleEndian();
            long length = token & 7;
            if (length == 7)
            {
                length = ReadLength(input, ref reader, ref halfByteAt, output);
            }

            output.Copy((token >> 3) + 1, length + 3);
        }

        output.EnsureComplete();
    }

    private static void WriteMatch(WireWriter writer, int length, int distance, ref int halfByteAt)
    {
        var token = (distance - 1) << 3;
        writer.WriteUInt16LittleEndian((ushort)(token | Math.Min(length, 7)));
        if (length < 7)
        {
            return;
        }

        length -= 7;
        var half = Math.Min(length, 15);
        if (halfByteAt < 0)
        {
            halfByteAt = writer.Length;
            writer.WriteByte((byte)half);
        }
        else
        {
            writer.Patch(halfByteAt, 1)[0] |= (byte)(half << 4);
            halfByteAt = -1;
        }

        if (length < 15)
        {
            return;
        }

        length -= 15;
        if (length < 255)
        {
            writer.WriteByte((byte)length);
            return;
        }

        writer.WriteByte(255);
        var total = length + 15 + 7;
        if (total <= ushort.MaxValue)
        {
            writer.WriteUInt16LittleEndian((ushort)total);
        }
        else
        {
            writer.WriteUInt16LittleEndian(0);
            writer.WriteUInt32LittleEndian((uint)total);
        }
    }

    private static long ReadLength(ReadOnlySpan<byte> input, ref WireReader reader, ref int halfByteAt, Output output)
    {
        long length;
        if (halfByteAt < 0)
        {
            halfByteAt = reader.Position;
            length = reader.ReadByte() & 0x0F;
        }
        else
        {
            length = input[halfByteAt] >> 4;
            halfByteAt = -1;
        }

        if (length == 15)
        {
            length = reader.ReadByte();
            if (length == 255)
            {
                length = reader.ReadUInt16LittleEndian();
                if (length == 0)
                {
                    length = reader.ReadUInt32LittleEndian();
                }

                // No match is longer than the output.
                if (length > output.Capacity || length < 15 + 7)
                {
                    throw output.Error("invalid match length");
                }

                length -= 15 + 7;
            }

            length += 15;
        }

        return length + 7;
    }
}
