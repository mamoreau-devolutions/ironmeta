using System.Buffers.Binary;
using Devolutions.IronPosh.Psrp;
using Xunit;

namespace Devolutions.IronPosh.Tests.Psrp;

public class FragmentTests
{
    private static readonly Guid Pool = Guid.Parse("01020304-0506-0708-090a-0b0c0d0e0f10");

    private static PsrpMessage Message(int size) => new(
        PsrpDestination.Server, PsrpMessageType.PipelineInput, Pool, Guid.Empty,
        Enumerable.Range(0, size).Select(i => (byte)i).ToArray());

    private static byte[] Fragment(long objectId, long fragmentId, int flags, ReadOnlySpan<byte> data)
    {
        var bytes = new byte[Fragmenter.HeaderSize + data.Length];
        BinaryPrimitives.WriteInt64BigEndian(bytes, objectId);
        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(8), fragmentId);
        bytes[16] = (byte)flags;
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(17), data.Length);
        data.CopyTo(bytes.AsSpan(Fragmenter.HeaderSize));
        return bytes;
    }

    [Theory]
    [InlineData(22)]
    [InlineData(61)]
    [InlineData(100)]
    [InlineData(32768)]
    public void Messages_survive(int maxSize)
    {
        var messages = new[] { Message(0), Message(1), Message(2 * (maxSize - 21) - 40 > 0 ? 2 * (maxSize - 21) - 40 : 7), Message(1000) };
        var blocks = new Fragmenter(maxSize).Fragment(messages);
        Assert.All(blocks, b => Assert.InRange(b.Length, 22, maxSize));

        var defragmenter = new Defragmenter();
        var result = blocks.SelectMany(b => defragmenter.Add(b)).ToArray();

        Assert.Equal(messages.Length, result.Length);
        Assert.All(messages.Zip(result), pair =>
        {
            Assert.Equal(pair.First with { Data = default }, pair.Second with { Data = default });
            Assert.Equal(pair.First.Data.ToArray(), pair.Second.Data.ToArray());
        });
        Assert.Equal(0, defragmenter.PendingCount);
    }

    [Fact]
    public void Header_is_that_of_the_specification()
    {
        var message = new PsrpMessage(
            PsrpDestination.Client, PsrpMessageType.PipelineOutput, Pool, Guid.Empty, new byte[] { 0xAB });
        var block = Assert.Single(new Fragmenter(1000).Fragment(message));
        Assert.Equal(
            "0000000000000001" + "0000000000000000" + "03" + "00000029"
            + "01000000" + "04100400" + "04030201060508070" + "90A0B0C0D0E0F10" + new string('0', 32) + "AB",
            Convert.ToHexString(block));
    }

    [Fact]
    public void Objects_are_numbered_from_one()
    {
        var fragmenter = new Fragmenter(1000);
        var first = fragmenter.Fragment(Message(1), Message(2));
        var second = fragmenter.Fragment(Message(3));
        Assert.Equal(1, BinaryPrimitives.ReadInt64BigEndian(Assert.Single(first)));
        Assert.Equal(3, BinaryPrimitives.ReadInt64BigEndian(second[0]));
    }

    [Fact]
    public void Messages_may_alternate()
    {
        var a = Message(20).Encode();
        var b = Message(30).Encode();
        var defragmenter = new Defragmenter();

        Assert.Empty(defragmenter.Add(Fragment(1, 0, 1, a.AsSpan(0, 10))));
        Assert.Equal(1, defragmenter.PendingCount);
        Assert.Empty(defragmenter.Add(Fragment(2, 0, 1, b.AsSpan(0, 10))));
        Assert.Equal(2, defragmenter.PendingCount);
        Assert.Equal(30, Assert.Single(defragmenter.Add(Fragment(2, 1, 2, b.AsSpan(10)))).Data.Length);
        Assert.Equal(20, Assert.Single(defragmenter.Add(Fragment(1, 1, 2, a.AsSpan(10)))).Data.Length);
        Assert.Equal(0, defragmenter.PendingCount);
    }

    [Fact]
    public void Nothing_and_empty_fragments_are_fine()
    {
        var bytes = Message(5).Encode();
        var defragmenter = new Defragmenter();
        Assert.Empty(defragmenter.Add(Array.Empty<byte>()));
        Assert.Empty(defragmenter.Add(Fragment(9, 0, 1, bytes)));
        Assert.Single(defragmenter.Add(Fragment(9, 1, 2, [])));
    }

    public static TheoryData<string, byte[][]> Bad => new()
    {
        { "header cut", [new byte[10]] },
        { "data cut", [Fragment(1, 0, 3, new byte[50])[..^1]] },
        { "no start", [Fragment(1, 1, 2, new byte[50])] },
        { "start flag missing", [Fragment(1, 0, 2, new byte[50])] },
        { "start flag repeated", [Fragment(1, 0, 1, new byte[5]), Fragment(1, 1, 1, new byte[5])] },
        { "repeated", [Fragment(1, 0, 1, new byte[5]), Fragment(1, 0, 1, new byte[5])] },
        { "one missing", [Fragment(1, 0, 1, new byte[5]), Fragment(1, 2, 2, new byte[5])] },
        { "not a message", [Fragment(1, 0, 3, new byte[10])] },
        { "for nobody", [Fragment(1, 0, 3, new byte[40])] },
        { "large number", [Fragment(long.MaxValue, long.MaxValue, 0, new byte[5])] },
        { "too large", [Fragment(1, 0, 1, new byte[900]), Fragment(2, 0, 1, new byte[200])] },
        { "too many", [.. Enumerable.Range(1, 65).Select(i => Fragment(i, 0, 1, [1]))] },
    };

    [Theory]
    [MemberData(nameof(Bad))]
    public void Bad_fragments_are_errors(string what, byte[][] blocks)
    {
        Assert.NotNull(what);
        var defragmenter = new Defragmenter(maxMessageSize: 1000);
        Assert.Throws<PsrpException>(() =>
        {
            foreach (var block in blocks)
            {
                defragmenter.Add(block);
            }
        });
    }
}
