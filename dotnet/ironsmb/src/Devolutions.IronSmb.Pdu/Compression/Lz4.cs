using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu.Compression;

/// <summary>
/// The LZ4 block format ([MS-SMB2] 2.2.3.1.3 refers to [LZ4]): sequences of a token, literals, a 16-bit offset and a
/// match length. SMB carries the uncompressed size next to the block, so no frame is used.
/// </summary>
internal static class Lz4
{
    private const int MinMatch = 4;
    private const int MaxDistance = 0xFFFF;

    /// <summary>The last five bytes are always literals.</summary>
    private const int LastLiterals = 5;

    /// <summary>A match starts at least twelve bytes before the end of the block.</summary>
    private const int MatchLimit = 12;

    public static byte[] Compress(ReadOnlySpan<byte> input)
    {
        var writer = new WireWriter((input.Length / 2) + 16);
        var matcher = new Matcher(input);
        var anchor = 0;
        var position = 0;
        while (position < input.Length - MatchLimit)
        {
            var (length, distance) =
                matcher.Find(position, input.Length - LastLiterals, int.MaxValue, MaxDistance, 0);
            if (length < MinMatch)
            {
                position++;
                continue;
            }

            WriteSequence(writer, input[anchor..position], length, distance);
            position += length;
            anchor = position;
        }

        WriteSequence(writer, input[anchor..], 0, 0);
        return writer.ToArray();
    }

    /// <summary>Decompresses one block, which must fill <paramref name="buffer"/>.</summary>
    public static void Decompress(ReadOnlySpan<byte> input, Span<byte> buffer)
    {
        var output = new Output("LZ4", buffer);
        var reader = new WireReader(input);
        while (true)
        {
            var token = reader.ReadByte();
            output.Add(reader.ReadBytes(ReadLength(ref reader, token >> 4)));
            if (reader.IsEmpty)
            {
                break;
            }

            var distance = reader.ReadUInt16LittleEndian();
            output.Copy(distance, (long)ReadLength(ref reader, token & 0x0F) + MinMatch);
        }

        output.EnsureComplete();
    }

    private static void WriteSequence(WireWriter writer, ReadOnlySpan<byte> literals, int length, int distance)
    {
        var matchLength = Math.Max(length - MinMatch, 0);
        writer.WriteByte((byte)((Math.Min(literals.Length, 15) << 4) | Math.Min(matchLength, 15)));
        WriteLength(writer, literals.Length);
        writer.WriteBytes(literals);
        if (length > 0)
        {
            writer.WriteUInt16LittleEndian((ushort)distance);
            WriteLength(writer, matchLength);
        }
    }

    private static void WriteLength(WireWriter writer, int length)
    {
        if (length < 15)
        {
            return;
        }

        for (length -= 15; length >= 255; length -= 255)
        {
            writer.WriteByte(255);
        }

        writer.WriteByte((byte)length);
    }

    /// <summary>The input, of less than 2^31 / 255 bytes in an SMB frame, bounds the sum; it saturates
    /// anyway.</summary>
    private static int ReadLength(ref WireReader reader, int length)
    {
        if (length != 15)
        {
            return length;
        }

        while (true)
        {
            var value = reader.ReadByte();
            length = (int)Math.Min((long)length + value, int.MaxValue);
            if (value != 255)
            {
                return length;
            }
        }
    }
}
