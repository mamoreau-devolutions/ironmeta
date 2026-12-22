using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Pdu;

public class PacketTests
{
    private static byte[] Encode(Framing framing, ReadOnlySpan<byte> payload)
    {
        var padding = new byte[framing.PaddingLength(payload.Length)];
        padding.AsSpan().Fill(0xee);
        var writer = new WireWriter();
        framing.Write(writer, payload, padding);
        return writer.ToArray();
    }

    /// <summary><c>SSH_MSG_NEWKEYS</c> before any cipher.</summary>
    [Fact]
    public void NewKeysVector()
    {
        var bytes = Encode(Framing.Initial, [21]);
        Assert.Equal(Hex.Bytes("0000000c 0a 15 eeeeeeeeeeeeeeeeeeee"), bytes);
        Assert.True(Framing.Initial.TryRead(bytes, out var packet));
        Assert.Equal(16, packet.Length);
        Assert.Equal([21], packet.Payload.ToArray());
        Assert.True(packet.Mac.IsEmpty);
    }

    [Theory]
    [InlineData(8, true)]
    [InlineData(8, false)]
    [InlineData(16, true)]
    [InlineData(16, false)]
    public void PaddingRules(int blockSize, bool lengthAligned)
    {
        var framing = new Framing(blockSize, 0, lengthAligned);
        for (var length = 0; length < 100; length++)
        {
            var padding = framing.PaddingLength(length);
            Assert.InRange(padding, Framing.MinPadding, Framing.MinPadding + blockSize - 1);
            Assert.Equal(0, (1 + length + padding + (lengthAligned ? 4 : 0)) % blockSize);
        }
    }

    [Fact]
    public void AeadFramingWithMac()
    {
        var framing = new Framing(8, 16, false);
        var bytes = Encode(framing, "hello"u8);
        Assert.Equal([0, 0, 0, 16, 10], bytes[..5]);
        Assert.False(framing.TryRead(bytes, out _));

        bytes = [.. bytes, .. Enumerable.Repeat((byte)0xaa, 16), 1, 2, 3];
        Assert.True(framing.TryRead(bytes, out var packet));
        Assert.Equal("hello"u8.ToArray(), packet.Payload.ToArray());
        Assert.Equal(Enumerable.Repeat((byte)0xaa, 16), packet.Mac.ToArray());
        Assert.Equal(4 + 16 + 16, packet.Length);
    }

    [Fact]
    public void IncompleteInput()
    {
        var bytes = Encode(Framing.Initial, "payload"u8);
        for (var length = 0; length < bytes.Length; length++)
        {
            Assert.False(Framing.Initial.TryRead(bytes.AsSpan(0, length), out _));
        }
    }

    [Theory]
    [InlineData("0000000c 03 00000000000000000000 0000")] // padding shorter than 4 bytes
    [InlineData("0000000c ff 00000000000000000000 0000")] // padding longer than the packet
    [InlineData("0000000d 04 00000000000000000000 000000")] // not aligned
    [InlineData("10000000 04")] // too large, refused before the data arrives
    [InlineData("ffffffff 04")]
    [InlineData("00000004 04")]
    public void InvalidPackets(string bytes) =>
        Assert.Throws<WireFormatException>(() => Framing.Initial.TryRead(Hex.Bytes(bytes), out _));

    [Fact]
    public void WritingChecksThePadding()
    {
        Assert.Throws<ArgumentException>(() => Framing.Initial.Write(new WireWriter(), [21], new byte[2]));
        Assert.Throws<ArgumentException>(() => Framing.Initial.Write(new WireWriter(), [21], new byte[9]));
        Framing.Initial.Write(new WireWriter(), [21], new byte[18]);
    }
}
