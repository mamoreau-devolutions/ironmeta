using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Tests.Pdu;

public class CompressionTests
{
    private static readonly byte[] Alphabet = "abcdefghijklmnopqrstuvwxyz"u8.ToArray();
    private static readonly byte[] Abc300 = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("abc", 100)));

    /// <summary>[MS-XCA] 3.1.</summary>
    [Fact]
    public void Lz77Examples()
    {
        var compressed = TestData.Hex("3f000000 6162636465666768696a6b6c6d6e6f707172737475767778797a");
        Assert.Equal(compressed, Lz77.Compress(Alphabet));
        Assert.Equal(Alphabet, Decompress(CompressionAlgorithm.Lz77, compressed, 26));

        compressed = TestData.Hex("ffffff1f 616263 1700 0f ff 2601");
        Assert.Equal(compressed, Lz77.Compress(Abc300));
        Assert.Equal(Abc300, Decompress(CompressionAlgorithm.Lz77, compressed, 300));
    }

    /// <summary>[MS-XCA] 3.2.</summary>
    [Fact]
    public void Lz77HuffmanExamples()
    {
        static string Zeros(int count) => new('0', 2 * count);
        var compressed = TestData.Hex(
            Zeros(48) + "5055555555555555555555454404" + Zeros(66) + "04" + Zeros(127)
            + "d8523ed794115be9195ff9d67cdf8d0400000000");
        Assert.Equal(256 + 20, compressed.Length);
        Assert.Equal(Alphabet, Decompress(CompressionAlgorithm.Lz77Huffman, compressed, 26));

        compressed = TestData.Hex(
            Zeros(48) + "3023" + Zeros(78) + "02" + Zeros(14) + "20" + Zeros(112) + "a8dc0000ff2601");
        Assert.Equal(256 + 7, compressed.Length);
        Assert.Equal(Abc300, Decompress(CompressionAlgorithm.Lz77Huffman, compressed, 300));
    }

    /// <summary>[MS-XCA] 3.3.</summary>
    [Fact]
    public void Lznt1Example()
    {
        var text = Encoding.ASCII.GetBytes(
            "F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D E E F# D E F# G F# D E F# G F# E D "
            + "E A F# F# G A A G F# E D D E F# E D D\0");
        Assert.Equal(142, text.Length);
        var compressed = TestData.Hex(
            "38b08846232000204720410010a24701a045204400084501507900c045200524138805b4024a44ef0358028c0916014845"
            + "00be009e000401189000");
        Assert.Equal(59, compressed.Length);
        Assert.Equal(text, Decompress(CompressionAlgorithm.Lznt1, compressed, 142));
        Assert.Equal(text, Decompress(CompressionAlgorithm.Lznt1, Lznt1.Compress(text), 142));
    }

    [Theory]
    [InlineData(CompressionAlgorithm.Lz77)]
    [InlineData(CompressionAlgorithm.Lz77Huffman)]
    [InlineData(CompressionAlgorithm.Lznt1)]
    [InlineData(CompressionAlgorithm.Lz4)]
    public void RoundTrips(CompressionAlgorithm algorithm)
    {
        foreach (var size in (int[])[0, 1, 2, 3, 4, 31, 4095, 4096, 4097, 8193, 65535, 65536, 65537, 140_000])
        {
            (string Kind, byte[] Data)[] cases =
            [
                ("zeros", new byte[size]),
                ("noise", TestData.Noise(size, (ulong)size)),
                ("words", TestData.Words(size, (ulong)size + 7)),
                ("runs", [.. Enumerable.Range(0, size).Select(i => (byte)(i / 300))]),
            ];
            foreach (var (kind, data) in cases)
            {
                var compressed = CompressionAlgorithms.Compress(algorithm, data);
                Assert.True(data.AsSpan().SequenceEqual(Decompress(algorithm, compressed, size)), $"{kind} {size}");
                if (kind != "noise" && size >= 4096)
                {
                    Assert.True(compressed.Length < size / 2, $"{kind} {size}: {compressed.Length}");
                }

                // A wrong size is an error.
                Assert.Throws<WireFormatException>(() => Decompress(algorithm, compressed, size + 1));

                // LZ77+Huffman stops at the announced size, as [MS-XCA] 2.2.4 does.
                if (size > 0 && algorithm != CompressionAlgorithm.Lz77Huffman)
                {
                    Assert.Throws<WireFormatException>(() => Decompress(algorithm, compressed, size - 1));
                }
            }
        }
    }

    [Fact]
    public void GarbageOnlyThrowsWireFormatException()
    {
        for (var seed = 0; seed < 300; seed++)
        {
            var data = TestData.Noise(64 + (seed * 37 % 2000), (ulong)seed);
            foreach (var algorithm in CompressionAlgorithms.Supported.Where(a => a.IsLz()))
            {
                Try(() => Decompress(algorithm, data, 10_000));

                // Valid data with a few bytes changed goes further than noise.
                var compressed = CompressionAlgorithms.Compress(algorithm, TestData.Words(5000, (ulong)seed));
                compressed[seed * 31 % compressed.Length] ^= data[0];
                compressed[seed * 57 % compressed.Length] ^= data[1];
                Try(() => Decompress(algorithm, compressed, 5000));
            }

            byte[] frame = [.. TransformHeader.CompressionProtocolId, .. data];
            Try(() => CompressionContext.Supported.DecompressMessage(frame, 1 << 20));
        }

        static void Try(Func<byte[]> action)
        {
            try
            {
                action();
            }
            catch (WireFormatException)
            {
            }
        }
    }

    [Fact]
    public void MessagesRoundTripChainedAndUnchained()
    {
        CompressionContext[] contexts =
        [
            CompressionContext.Supported,
            new([CompressionAlgorithm.Lznt1], false),
            new([CompressionAlgorithm.Lz4], false),
            new([CompressionAlgorithm.Lz77Huffman, CompressionAlgorithm.PatternV1], true),
        ];
        foreach (var context in contexts)
        {
            foreach (var keep in (int[])[0, 112])
            {
                var plain = Message(200_000);
                var frame = context.CompressMessage(plain, keep);
                Assert.NotNull(frame);
                Assert.True(frame.Length < plain.Length / 2);
                Assert.Equal(plain, context.DecompressMessage(frame, 1 << 24));

                // Over the limit.
                Assert.Throws<WireFormatException>(() => context.DecompressMessage(frame, 1000));
            }

            // Random data does not shrink: sent as is.
            Assert.Null(context.CompressMessage(TestData.Noise(10_000, 9), 0));
        }
    }

    [Fact]
    public void PatternsCompressRunsAtBothEnds()
    {
        var context = new CompressionContext([CompressionAlgorithm.PatternV1], true);
        byte[] plain =
        [
            .. Message(0),
            .. new byte[100_000],
            .. TestData.Noise(500, 1),
            .. Enumerable.Repeat((byte)0xAA, 50_000),
        ];
        var frame = context.CompressMessage(plain, 112);
        Assert.NotNull(frame);
        Assert.True(frame.Length < 1000);
        Assert.Equal(plain, context.DecompressMessage(frame, 1 << 20));

        // Only zeros after the header.
        byte[] zeros = [.. Message(0), .. new byte[1 << 20]];
        frame = context.CompressMessage(zeros, 112);
        Assert.NotNull(frame);
        Assert.Equal(zeros, context.DecompressMessage(frame, 2 << 20));
    }

    [Fact]
    public void AlgorithmsMustBeNegotiated()
    {
        var frame = new CompressionContext([CompressionAlgorithm.Lznt1], true).CompressMessage(Message(50_000), 0);
        var lz77 = new CompressionContext([CompressionAlgorithm.Lz77], true);
        Assert.Throws<WireFormatException>(() => lz77.DecompressMessage(frame, 1 << 20));
        var unchained = new CompressionContext([CompressionAlgorithm.Lznt1], false);
        Assert.Throws<WireFormatException>(() => unchained.DecompressMessage(frame, 1 << 20));
    }

    [Fact]
    public void Negotiation()
    {
        CompressionAlgorithm[] algorithms =
            [CompressionAlgorithm.Lz4, CompressionAlgorithm.Lznt1, CompressionAlgorithm.PatternV1];
        var agreed = CompressionContext.Negotiate(
            new CompressionCapabilities { Algorithms = algorithms, Chained = true }, CompressionContext.Supported);
        Assert.NotNull(agreed);
        Assert.Equal(algorithms, agreed.Algorithms);
        Assert.True(agreed.Chained);
        Assert.Null(CompressionContext.Negotiate(
            new CompressionCapabilities { Algorithms = [CompressionAlgorithm.PatternV1] },
            CompressionContext.Supported));
    }

    /// <summary>Sequences with long literal runs and long matches, as the LZ4 block format describes them.</summary>
    [Fact]
    public void Lz4Blocks()
    {
        // "abc" then a 297-byte match at distance 3, then the five final literals.
        byte[] data = [.. Abc300, .. "12345"u8];
        var compressed = Lz4.Compress(data);
        Assert.Equal(TestData.Hex("3f 616263 0300 ff 17 50 3132333435"), compressed);
        Assert.Equal(data, Decompress(CompressionAlgorithm.Lz4, compressed, data.Length));

        // Too short to hold a match: literals only.
        compressed = Lz4.Compress(Alphabet);
        Assert.Equal([0xF0, 26 - 15], compressed[..2]);
        Assert.Equal([0], Lz4.Compress([]));
        Assert.Empty(Decompress(CompressionAlgorithm.Lz4, [0], 0));

        // Corrupt blocks: offset 0, before the start, truncated length and literals, less than announced.
        (string Block, int Size)[] corrupt =
        [
            ("10 61 0000", 10),
            ("10 61 0200", 10),
            ("f0 ff", 1000),
            ("30 6161", 3),
            ("1f 61 0100 ff ff ff", 100),
            ("20 6162", 3),
        ];
        foreach (var (block, size) in corrupt)
        {
            Assert.Throws<WireFormatException>(
                () => Decompress(CompressionAlgorithm.Lz4, TestData.Hex(block), size));
        }
    }

    private static byte[] Message(int length) =>
        [.. Header.ProtocolId, .. TestData.Noise(108, 3), .. TestData.Words(length, 11)];

    private static byte[] Decompress(CompressionAlgorithm algorithm, byte[] data, int expected) =>
        CompressionAlgorithms.Decompress(algorithm, data, expected);
}
