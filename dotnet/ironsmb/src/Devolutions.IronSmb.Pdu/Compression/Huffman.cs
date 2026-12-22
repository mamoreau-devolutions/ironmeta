using System.Buffers.Binary;
using System.Numerics;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu.Compression;

/// <summary>
/// LZ77+Huffman ([MS-XCA] 2.1 and 2.2): LZ77 over 64 KiB blocks, each re-encoded with its own canonical Huffman code of
/// 512 symbols (literals, and matches by length and distance magnitude).
/// </summary>
internal static class Huffman
{
    private const int BlockSize = 65536;
    private const int Symbols = 512;
    private const int MaxBits = 15;
    private const int EndOfFile = 256;
    private const int MaxDistance = 65535;

    public static byte[] Compress(ReadOnlySpan<byte> input)
    {
        var writer = new WireWriter((input.Length / 2) + 300);
        var matcher = new Matcher(input);
        var tokens = new List<Token>();
        var counts = new uint[Symbols];
        var start = 0;
        while (true)
        {
            var end = Math.Min(start + BlockSize, input.Length);
            var last = end == input.Length;
            tokens.Clear();
            Array.Clear(counts);
            for (var position = start; position < end;)
            {
                var (length, distance) = matcher.Find(position, end, int.MaxValue, MaxDistance, 0);
                var token = length == 0 ? new Token(input[position], 0, 0) : Token.Match(length, distance);
                counts[token.Symbol]++;
                tokens.Add(token);
                position += Math.Max(length, 1);
            }

            if (last)
            {
                counts[EndOfFile]++;
            }

            // A code needs two symbols to be complete.
            while (counts.Count(count => count > 0) < 2)
            {
                counts[Array.IndexOf(counts, 0u)] = 1;
            }

            WriteBlock(writer, tokens, counts, last);
            if (last)
            {
                return writer.ToArray();
            }

            start = end;
        }
    }

    /// <summary>Decompresses <paramref name="input"/>, which must fill <paramref name="buffer"/>.</summary>
    public static void Decompress(ReadOnlySpan<byte> input, Span<byte> buffer)
    {
        var output = new Output("LZ77+Huffman", buffer);
        var position = 0;
        var table = new ushort[1 << MaxBits];
        Span<byte> lengths = stackalloc byte[Symbols];
        while (output.Length < output.Capacity)
        {
            if (input.Length - position < Symbols / 2)
            {
                throw output.Error("truncated Huffman table");
            }

            ReadTable(input.Slice(position, Symbols / 2), lengths, table, output);
            position += Symbols / 2;
            DecompressBlock(input, ref position, lengths, table, ref output);
        }
    }

    private static void ReadTable(ReadOnlySpan<byte> input, Span<byte> lengths, ushort[] table, Output output)
    {
        for (var i = 0; i < input.Length; i++)
        {
            lengths[2 * i] = (byte)(input[i] & 0x0F);
            lengths[(2 * i) + 1] = (byte)(input[i] >> 4);
        }

        var entry = 0;
        for (var length = 1; length <= MaxBits; length++)
        {
            for (var symbol = 0; symbol < Symbols; symbol++)
            {
                if (lengths[symbol] != length)
                {
                    continue;
                }

                var count = 1 << (MaxBits - length);
                if (count > table.Length - entry)
                {
                    throw output.Error("invalid Huffman table");
                }

                table.AsSpan(entry, count).Fill((ushort)symbol);
                entry += count;
            }
        }

        if (entry != table.Length)
        {
            throw output.Error("incomplete Huffman table");
        }
    }

    private static void DecompressBlock(
        ReadOnlySpan<byte> input,
        ref int position,
        scoped ReadOnlySpan<byte> lengths,
        ushort[] table,
        ref Output output)
    {
        var bits = (Word(input, position) << 16) | Word(input, position + 2);
        position += 4;
        var extra = 16;
        var end = Math.Min((long)output.Length + BlockSize, output.Capacity);
        while (output.Length < end)
        {
            if (position > input.Length + 4)
            {
                throw output.Error("truncated");
            }

            int symbol = table[bits >> (32 - MaxBits)];
            Consume(input, ref position, ref bits, ref extra, lengths[symbol]);
            if (symbol < 256)
            {
                output.Add((byte)symbol);
                continue;
            }

            symbol -= 256;
            long length = symbol % 16;
            var distanceBits = symbol / 16;
            if (length == 15)
            {
                length = ReadLength(input, ref position, output);
            }

            var distance = 1;
            if (distanceBits > 0)
            {
                distance = (int)(bits >> (32 - distanceBits)) + (1 << distanceBits);
            }

            Consume(input, ref position, ref bits, ref extra, distanceBits);
            output.Copy(distance, length + 3);
        }
    }

    private static void Consume(ReadOnlySpan<byte> input, ref int position, ref uint bits, ref int extra, int count)
    {
        bits <<= count;
        extra -= count;
        if (extra < 0)
        {
            bits |= Word(input, position) << -extra;
            extra += 16;
            position += 2;
        }
    }

    private static long ReadLength(ReadOnlySpan<byte> input, ref int position, Output output)
    {
        if (position >= input.Length)
        {
            throw output.Error("truncated");
        }

        long length = input[position++];
        if (length == 255)
        {
            length = Word(input, position);
            position += 2;
            if (length == 0)
            {
                length = Word(input, position) | (Word(input, position + 2) << 16);
                position += 4;
            }

            // No match is longer than the output.
            if (position > input.Length || length < 15 || length > output.Capacity)
            {
                throw output.Error("invalid match length");
            }

            length -= 15;
        }

        return length + 15;
    }

    /// <summary>Past the end reads zeros: the last words of a stream are padding.</summary>
    private static uint Word(ReadOnlySpan<byte> input, int position) =>
        position + 1 < input.Length ? BinaryPrimitives.ReadUInt16LittleEndian(input[position..])
        : position < input.Length ? input[position]
        : 0u;

    private static void WriteBlock(WireWriter writer, List<Token> tokens, uint[] counts, bool last)
    {
        var lengths = CodeLengths(counts);
        var codes = CanonicalCodes(lengths);
        for (var i = 0; i < Symbols; i += 2)
        {
            writer.WriteByte((byte)(lengths[i] | (lengths[i + 1] << 4)));
        }

        var bits = new BitWriter(writer);
        foreach (var token in tokens)
        {
            bits.WriteBits(lengths[token.Symbol], codes[token.Symbol]);
            if (token.Symbol < 256)
            {
                continue;
            }

            var length = token.Length - 3;
            if (length >= 15)
            {
                WriteLength(writer, length);
            }

            var distanceBits = BitOperations.Log2((uint)token.Distance);
            bits.WriteBits(distanceBits, (uint)(token.Distance - (1 << distanceBits)));
        }

        if (last)
        {
            bits.WriteBits(lengths[EndOfFile], codes[EndOfFile]);
        }

        bits.Finish();
    }

    private static void WriteLength(WireWriter writer, int length)
    {
        if (length - 15 < 255)
        {
            writer.WriteByte((byte)(length - 15));
            return;
        }

        writer.WriteByte(255);
        if (length <= ushort.MaxValue)
        {
            writer.WriteUInt16LittleEndian((ushort)length);
        }
        else
        {
            writer.WriteUInt16LittleEndian(0);
            writer.WriteUInt32LittleEndian((uint)length);
        }
    }

    /// <summary>
    /// Code lengths of at most 15 bits for the symbols with a count; every block has at least two symbols, so that the
    /// code is complete as the decoder requires.
    /// </summary>
    private static byte[] CodeLengths(uint[] counts)
    {
        while (true)
        {
            var lengths = HuffmanLengths(counts);
            if (lengths.Max() <= MaxBits)
            {
                return lengths;
            }

            // Too deep: flatten the counts and try again.
            for (var i = 0; i < counts.Length; i++)
            {
                counts[i] = counts[i] == 0 ? 0 : Math.Max(counts[i] >> 1, 1);
            }
        }
    }

    private static byte[] HuffmanLengths(uint[] counts)
    {
        // Nodes: leaves first, then internal ones; parent links give the depth.
        var leaves = new List<int>();
        var parents = new List<int>();
        var queue = new PriorityQueue<int, (ulong Weight, int Node)>();
        for (var symbol = 0; symbol < counts.Length; symbol++)
        {
            if (counts[symbol] > 0)
            {
                queue.Enqueue(leaves.Count, (counts[symbol], leaves.Count));
                leaves.Add(symbol);
                parents.Add(-1);
            }
        }

        while (queue.Count > 1)
        {
            queue.TryDequeue(out var first, out var firstPriority);
            queue.TryDequeue(out var second, out var secondPriority);
            var node = parents.Count;
            parents.Add(-1);
            parents[first] = node;
            parents[second] = node;
            queue.Enqueue(node, (firstPriority.Weight + secondPriority.Weight, node));
        }

        var lengths = new byte[Symbols];
        for (var leaf = 0; leaf < leaves.Count; leaf++)
        {
            var depth = 0;
            for (var node = parents[leaf]; node >= 0; node = parents[node])
            {
                depth++;
            }

            lengths[leaves[leaf]] = (byte)Math.Min(depth, byte.MaxValue);
        }

        return lengths;
    }

    /// <summary>Canonical codes: by length, then by symbol, as the decoder's table assigns them.</summary>
    private static ushort[] CanonicalCodes(byte[] lengths)
    {
        var codes = new ushort[Symbols];
        uint code = 0;
        var previous = 0;
        for (var length = 1; length <= MaxBits; length++)
        {
            for (var symbol = 0; symbol < Symbols; symbol++)
            {
                if (lengths[symbol] == length)
                {
                    code <<= length - previous;
                    previous = length;
                    codes[symbol] = (ushort)code++;
                }
            }
        }

        return codes;
    }

    /// <summary>A literal (a symbol under 256) or a match.</summary>
    private readonly record struct Token(int Symbol, int Length, int Distance)
    {
        public static Token Match(int length, int distance) =>
            new(256 + Math.Min(length - 3, 15) + (16 * BitOperations.Log2((uint)distance)), length, distance);
    }

    /// <summary>
    /// Writes the bit stream as [MS-XCA] 2.1.4.3 does: 16-bit words, two of them reserved ahead of the bytes of long
    /// match lengths, which the decoder reads where it would read its next word.
    /// </summary>
    private struct BitWriter
    {
        private readonly WireWriter _writer;
        private int _freeBits = 16;
        private uint _nextWord = 0;
        private int _position1;
        private int _position2;

        public BitWriter(WireWriter writer)
        {
            _writer = writer;
            _position1 = writer.Length;
            _position2 = _position1 + 2;
            writer.WriteUInt32LittleEndian(0);
        }

        public void WriteBits(int count, uint bits)
        {
            if (_freeBits >= count)
            {
                _freeBits -= count;
                _nextWord = (_nextWord << count) | bits;
                return;
            }

            // Bits already flushed stay above the 16 of the next word, where the cast to ushort drops them.
            _nextWord = (_nextWord << _freeBits) | (bits >> (count - _freeBits));
            _freeBits -= count;
            Body.PatchUInt16(_writer, _position1, (ushort)_nextWord);
            _position1 = _position2;
            _position2 = _writer.Length;
            _writer.WriteUInt16LittleEndian(0);
            _freeBits += 16;
            _nextWord = bits;
        }

        /// <summary>The word at the second position stays zero.</summary>
        public readonly void Finish() => Body.PatchUInt16(_writer, _position1, (ushort)(_nextWord << _freeBits));
    }
}
