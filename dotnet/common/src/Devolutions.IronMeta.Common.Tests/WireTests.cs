using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

public class WireTests
{
    [Fact]
    public void RoundTripsEveryField()
    {
        var guid = Guid.NewGuid();
        var writer = new WireWriter(1);
        writer.WriteByte(1);
        writer.WriteUInt16LittleEndian(0x0203);
        writer.WriteUInt16BigEndian(0x0405);
        writer.WriteUInt32LittleEndian(0x06070809);
        writer.WriteUInt32BigEndian(0x0a0b0c0d);
        writer.WriteUInt64LittleEndian(ulong.MaxValue - 1);
        writer.WriteUInt64BigEndian(2);
        writer.WriteInt16LittleEndian(-1);
        writer.WriteInt32LittleEndian(-2);
        writer.WriteInt64LittleEndian(-3);
        writer.WriteGuid(guid);
        writer.WriteZeros(3);
        writer.WriteBytes([7, 8]);

        Assert.Equal([1, 0x03, 0x02, 0x04, 0x05, 0x09, 0x08, 0x07, 0x06, 0x0a], writer.WrittenSpan[..10].ToArray());

        var reader = new WireReader(writer.WrittenSpan);
        Assert.Equal(1, reader.ReadByte());
        Assert.Equal(0x0203, reader.ReadUInt16LittleEndian());
        Assert.Equal(0x0405, reader.ReadUInt16BigEndian());
        Assert.Equal(0x06070809u, reader.ReadUInt32LittleEndian());
        Assert.Equal(0x0a0b0c0du, reader.ReadUInt32BigEndian());
        Assert.Equal(ulong.MaxValue - 1, reader.ReadUInt64LittleEndian());
        Assert.Equal(2ul, reader.ReadUInt64BigEndian());
        Assert.Equal(-1, reader.ReadInt16LittleEndian());
        Assert.Equal(-2, reader.ReadInt32LittleEndian());
        Assert.Equal(-3, reader.ReadInt64LittleEndian());
        Assert.Equal(guid, reader.ReadGuid());
        reader.Skip(3);
        Assert.Equal([7, 8], reader.ReadBytes(2).ToArray());
        reader.EnsureEnd();
    }

    [Theory]
    [InlineData(4)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    public void ReadingPastTheEndIsAFormatError(int count)
    {
        Assert.Throws<WireFormatException>(() => new WireReader([1, 2, 3]).ReadBytes(count));
    }

    [Fact]
    public void AFailedReadDoesNotAdvance()
    {
        var reader = new WireReader([1, 2, 3]);
        try
        {
            reader.ReadUInt32LittleEndian();
            Assert.Fail("read past the end");
        }
        catch (WireFormatException)
        {
        }

        Assert.Equal(0, reader.Position);
        Assert.Equal(3, reader.Remaining);
    }

    [Fact]
    public void UnreadBytesAreAFormatError()
    {
        Assert.Throws<WireFormatException>(() => new WireReader([1]).EnsureEnd());
    }

    [Fact]
    public void PatchFillsAFieldWrittenEarlier()
    {
        var writer = new WireWriter();
        writer.WriteUInt16LittleEndian(0);
        writer.WriteBytes([9, 9, 9]);
        writer.Patch(0, 2)[0] = (byte)writer.Length;

        Assert.Equal([5, 0, 9, 9, 9], writer.ToArray());
        Assert.Throws<ArgumentOutOfRangeException>(() => writer.Patch(4, 2).Length);
    }

    /// <summary>Whether or not the buffer has to grow for it.</summary>
    [Theory]
    [InlineData(16)]
    [InlineData(64)]
    public void WritesItsOwnBytesAgain(int capacity)
    {
        var writer = new WireWriter(capacity);
        writer.WriteBytes("0123456789"u8);
        writer.WriteBytes(writer.WrittenSpan);
        writer.WriteBytes(writer.WrittenSpan[5..15]);
        Assert.Equal("012345678901234567895678901234"u8.ToArray(), writer.ToArray());
    }
}
