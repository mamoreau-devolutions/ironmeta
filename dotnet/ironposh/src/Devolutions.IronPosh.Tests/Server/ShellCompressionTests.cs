using System.Runtime.InteropServices;
using System.Text;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

public class ShellCompressionTests
{
    /// <summary>The second example of [MS-XCA] 3.2: "abc" a hundred times.</summary>
    private static byte[] Example()
    {
        var result = new byte[263];
        (result[0x30], result[0x31], result[0x80], result[0x8F]) = (0x30, 0x23, 0x02, 0x20);
        byte[] codes = [0xA8, 0xDC, 0x00, 0x00, 0xFF, 0x26, 0x01];
        codes.CopyTo(result, 256);
        return result;
    }

    private static byte[] Chunk(byte[] data, int length) =>
        [(byte)(length - 1), (byte)((length - 1) >> 8), (byte)(data.Length - 1), (byte)((data.Length - 1) >> 8), .. data];

    [Fact]
    public void Example_of_the_specification_is_read()
    {
        var text = string.Concat(Enumerable.Repeat("abc", 100));
        Assert.Equal(text, Encoding.ASCII.GetString(ShellCompression.Unwrap(Chunk(Example(), 300))));
        byte[] two = [.. Chunk(Example(), 300), .. ShellCompression.Wrap("and more"u8), .. Chunk(Example(), 300)];
        Assert.Equal(text + "and more" + text, Encoding.ASCII.GetString(ShellCompression.Unwrap(two)));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(65536, 1)]
    [InlineData(65537, 2)]
    [InlineData(200_000, 4)]
    public void Data_that_is_not_compressed_survives(int size, int chunks)
    {
        var data = new byte[size];
        new Random(1).NextBytes(data);
        var wrapped = ShellCompression.Wrap(data);
        Assert.Equal(size + (4 * chunks), wrapped.Length);
        Assert.Equal(data, ShellCompression.Unwrap(wrapped));
    }

    /// <summary>What Windows compresses, as its client does.</summary>
    [SkippableTheory]
    [InlineData(300, 3)]
    [InlineData(5_000, 60)]
    [InlineData(65_536, 2)]
    [InlineData(65_536, 200)]
    [InlineData(65_536, 256)]
    public void Data_that_Windows_compressed_is_read(int size, int letters)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has the compressor");
        var random = new Random(size + letters);
        var data = new byte[size];
        for (var i = 0; i < size;)
        {
            // Repeats of all lengths and from all distances, and new bytes.
            var length = Math.Min(size - i, random.Next(1, random.Next(4) == 0 ? 3000 : 20));
            var from = random.Next(i + 1);
            for (var end = i + length; i < end; i++)
            {
                data[i] = from < i && length > 3 ? data[from++] : (byte)random.Next(letters);
            }
        }

        const ushort XpressHuffman = 4;
        Assert.Equal(0u, RtlGetCompressionWorkSpaceSize(XpressHuffman, out var workSpace, out _));
        var compressed = new byte[size + 1000];
        Assert.Equal(0u, RtlCompressBuffer(
            XpressHuffman, data, size, compressed, compressed.Length, 4096, out var count, new byte[workSpace]));
        var output = new byte[size];
        ShellCompression.Decompress(compressed.AsSpan(0, count), output, new ushort[1 << 15]);
        Assert.Equal(data, output);
    }

    [Fact]
    public void Bad_data_is_an_error()
    {
        var good = Chunk(Example(), 300);
        for (var length = 1; length < good.Length; length++)
        {
            Assert.Throws<PsrpException>(() => ShellCompression.Unwrap(good.AsSpan(0, length)));
        }

        // Longer than what is there, and a match that comes before the first byte.
        Assert.Throws<PsrpException>(() => ShellCompression.Unwrap(Chunk(Example(), 301)));
        Assert.Throws<PsrpException>(() => ShellCompression.Unwrap(Chunk(Example(), 299)));

        var random = new Random(2);
        for (var i = 0; i < 20_000; i++)
        {
            var bad = (byte[])good.Clone();
            for (var n = random.Next(1, 4); n > 0; n--)
            {
                bad[random.Next(3) == 0 ? random.Next(bad.Length) : bad.Length - 1 - random.Next(8)] = (byte)random.Next(256);
            }

            try
            {
                ShellCompression.Unwrap(bad);
            }
            catch (PsrpException)
            {
            }
        }
    }

    [Fact]
    public void Little_data_does_not_become_much()
    {
        var chunk = Chunk(Example(), 65536);
        var many = Enumerable.Repeat(chunk, (ShellCompression.MaxSize / 65536) + 1).SelectMany(c => c).ToArray();
        var error = Assert.Throws<PsrpException>(() => ShellCompression.Unwrap(many));
        Assert.Contains("too large", error.Message, StringComparison.Ordinal);
    }

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint RtlGetCompressionWorkSpaceSize(ushort format, out int size, out int fragmentSize);

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint RtlCompressBuffer(
        ushort format, byte[] input, int inputSize, byte[] output, int outputSize, int chunkSize, out int size, byte[] workSpace);
}
