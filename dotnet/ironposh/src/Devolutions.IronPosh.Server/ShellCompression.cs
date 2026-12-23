using System.Buffers.Binary;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Server;

/// <summary>
/// How the data of a shell's streams is compressed when the client asks for <c>xpress</c>, as Windows' does ([MS-WSMV]
/// 3.1.4.1.31.6 and its note 134): chunks of up to 64 KiB, each with its two lengths, and compressed with LZ77 and Huffman codes
/// ([MS-XCA] 2.2) when that makes it smaller.
/// </summary>
internal static class ShellCompression
{
    public const string Name = "xpress";

    /// <summary>What data of a client becomes at most. A message of WinRM has 500 KB, and a client does not know more room.</summary>
    public const int MaxSize = 16 * 1024 * 1024;

    private const int ChunkSize = 64 * 1024, HeaderSize = 4;

    /// <summary>The lengths of the codes of the 512 symbols, in 4 bits each.</summary>
    private const int TableSize = 256;
    private const int MaxCodeLength = 15;

    /// <summary>
    /// Chunks that are not compressed, which every client has to read: the network matters less than the time, and than another
    /// algorithm here.
    /// </summary>
    public static byte[] Wrap(ReadOnlySpan<byte> data)
    {
        var chunks = (data.Length + ChunkSize - 1) / ChunkSize;
        var result = new byte[data.Length + (chunks * HeaderSize)];
        for (var rest = result.AsSpan(); !data.IsEmpty;)
        {
            var size = Math.Min(data.Length, ChunkSize);
            BinaryPrimitives.WriteUInt16LittleEndian(rest, (ushort)(size - 1));
            BinaryPrimitives.WriteUInt16LittleEndian(rest[2..], (ushort)(size - 1));
            data[..size].CopyTo(rest[HeaderSize..]);
            data = data[size..];
            rest = rest[(HeaderSize + size)..];
        }

        return result;
    }

    /// <exception cref="PsrpException">The data is not valid, or becomes too large.</exception>
    public static byte[] Unwrap(ReadOnlySpan<byte> data)
    {
        // First the lengths, so that nothing is allocated for data that is refused.
        var size = 0;
        for (var rest = data; !rest.IsEmpty;)
        {
            var (length, compressed) = ReadHeader(rest);
            size += length;
            if (size > MaxSize)
            {
                throw new PsrpException("the compressed data is too large");
            }

            rest = rest[(HeaderSize + compressed)..];
        }

        var result = new byte[size];
        ushort[]? codes = null;
        for (var output = result.AsSpan(); !data.IsEmpty;)
        {
            var (length, compressed) = ReadHeader(data);
            var chunk = data.Slice(HeaderSize, compressed);
            if (length == compressed)
            {
                chunk.CopyTo(output);
            }
            else
            {
                Decompress(chunk, output[..length], codes ??= new ushort[1 << MaxCodeLength]);
            }

            data = data[(HeaderSize + compressed)..];
            output = output[length..];
        }

        return result;
    }

    private static (int Length, int Compressed) ReadHeader(ReadOnlySpan<byte> data)
    {
        if (data.Length < HeaderSize)
        {
            throw Invalid();
        }

        var length = BinaryPrimitives.ReadUInt16LittleEndian(data) + 1;
        var compressed = BinaryPrimitives.ReadUInt16LittleEndian(data[2..]) + 1;
        return compressed <= data.Length - HeaderSize ? (length, compressed) : throw Invalid();
    }

    /// <summary>Decompresses one block, which fills <paramref name="output"/>.</summary>
    /// <param name="input">The lengths of the codes, and then the codes.</param>
    /// <param name="output">At most 64 KiB.</param>
    /// <param name="symbols">Room for the symbol of each possible 15 bits.</param>
    internal static void Decompress(ReadOnlySpan<byte> input, Span<byte> output, ushort[] symbols)
    {
        if (input.Length < TableSize)
        {
            throw Invalid();
        }

        var lengths = input[..TableSize];
        ReadCodes(lengths, symbols);
        var position = TableSize;
        var bits = (uint)Read16(input, ref position) << 16;
        bits |= Read16(input, ref position);

        // How many bits there are beyond the 16 that the next step may need.
        var extra = 16;
        for (var written = 0; written < output.Length;)
        {
            var symbol = symbols[bits >> (32 - MaxCodeLength)];
            Skip(LengthOf(lengths, symbol), input);
            if (symbol < 256)
            {
                output[written++] = (byte)symbol;
                continue;
            }

            var length = symbol & 15;
            var offsetBits = (symbol - 256) >> 4;
            if (length == 15)
            {
                length = Read8(input, ref position);
                if (length == 255)
                {
                    length = Read16(input, ref position);
                    if (length < 15)
                    {
                        throw Invalid();
                    }
                }
                else
                {
                    length += 15;
                }
            }

            length += 3;

            // No shift by all 32 bits: that is one by none.
            var offset = (1 << offsetBits) + (offsetBits == 0 ? 0 : (int)(bits >> (32 - offsetBits)));
            Skip(offsetBits, input);
            if (offset > written || length > output.Length - written)
            {
                throw Invalid();
            }

            // One by one: what is copied may be what was just written.
            for (var end = written + length; written < end; written++)
            {
                output[written] = output[written - offset];
            }
        }

        void Skip(int count, ReadOnlySpan<byte> input)
        {
            bits <<= count;
            extra -= count;
            if (extra < 0)
            {
                bits |= (uint)Read16(input, ref position) << -extra;
                extra += 16;
            }
        }
    }

    private static int LengthOf(ReadOnlySpan<byte> lengths, int symbol) => (lengths[symbol >> 1] >> ((symbol & 1) * 4)) & 15;

    /// <summary>The codes are in the order of their lengths, and then of their symbols, and leave none out.</summary>
    private static void ReadCodes(ReadOnlySpan<byte> lengths, ushort[] symbols)
    {
        var next = 0;
        for (var length = 1; length <= MaxCodeLength; length++)
        {
            for (var symbol = 0; symbol < 512; symbol++)
            {
                if (LengthOf(lengths, symbol) != length)
                {
                    continue;
                }

                var count = 1 << (MaxCodeLength - length);
                if (count > symbols.Length - next)
                {
                    throw Invalid();
                }

                symbols.AsSpan(next, count).Fill((ushort)symbol);
                next += count;
            }
        }

        if (next != symbols.Length)
        {
            throw Invalid();
        }
    }

    private static byte Read8(ReadOnlySpan<byte> input, ref int position) =>
        position < input.Length ? input[position++] : throw Invalid();

    private static ushort Read16(ReadOnlySpan<byte> input, ref int position)
    {
        if (input.Length - position < 2)
        {
            throw Invalid();
        }

        position += 2;
        return BinaryPrimitives.ReadUInt16LittleEndian(input[(position - 2)..]);
    }

    private static PsrpException Invalid() => new("the compressed data is not valid");
}
