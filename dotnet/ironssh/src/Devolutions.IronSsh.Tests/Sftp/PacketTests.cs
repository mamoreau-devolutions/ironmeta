using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Sftp;
using Xunit;

namespace Devolutions.IronSsh.Tests.Sftp;

public class PacketTests
{
    private static readonly byte[] Handle = [1, 2, 3];

    private static readonly SftpAttributes FullAttributes = new()
    {
        Size = 10,
        Owner = (1, 2),
        Permissions = 0x81A4,
        Times = (3, 4),
        Extended = [("x@example.com", [5])],
    };

    private static readonly SftpRequest[] Requests =
    [
        new SftpRequest.Open("f", SftpOpenFlags.Create | SftpOpenFlags.Truncate, FullAttributes),
        new SftpRequest.Close(Handle),
        new SftpRequest.Read(Handle, 1UL << 40, 32768),
        new SftpRequest.Write(Handle, 5, [9, 9, 9]),
        new SftpRequest.Lstat("l"),
        new SftpRequest.Fstat(Handle),
        new SftpRequest.Setstat("s", FullAttributes),
        new SftpRequest.Fsetstat(Handle, FullAttributes),
        new SftpRequest.Opendir("d"),
        new SftpRequest.Readdir(Handle),
        new SftpRequest.Remove("r"),
        new SftpRequest.Mkdir("m", SftpAttributes.None),
        new SftpRequest.Rmdir("m"),
        new SftpRequest.Realpath("."),
        new SftpRequest.Stat("s"),
        new SftpRequest.Rename("a", "b"),
        new SftpRequest.Readlink("l"),
        new SftpRequest.Symlink("l", "t"),
        new SftpRequest.Extended("statvfs@openssh.com", [0, 0, 0, 1, (byte)'/']),
    ];

    private static readonly SftpResponse[] Responses =
    [
        new SftpResponse.Status(SftpStatus.NoSuchFile, "No such file"),
        new SftpResponse.Handle([1]),
        new SftpResponse.Data(new byte[100]),
        new SftpResponse.Name(
        [
            new SftpName(
                "a.txt",
                "-rw-r--r-- 1 u g 3 Jan 1 00:00 a.txt",
                new SftpAttributes { Size = 3, Permissions = 0x81A4 }),
            new SftpName("b", "b", FullAttributes),
        ]),
        new SftpResponse.Attributes(new SftpAttributes { Permissions = 0x41ED }),
        new SftpResponse.ExtendedReply([1, 2]),
    ];

    [Fact]
    public void InitAndVersion()
    {
        Assert.Equal(Hex.Bytes("00000005 01 00000003"), SftpHello.Init.EncodePacket(SftpPacketType.Init));
        var packet = new SftpHello(3, [("posix-rename@openssh.com", "1")]).EncodePacket(SftpPacketType.Version);
        var decoded = SftpHello.DecodePacket(packet.AsSpan(4), SftpPacketType.Version);
        Assert.Equal(3U, decoded.Version);
        Assert.Equal([("posix-rename@openssh.com", "1")], decoded.Extensions);
        Assert.Throws<WireFormatException>(() => SftpHello.DecodePacket(packet.AsSpan(4), SftpPacketType.Init));
    }

    [Fact]
    public void Layouts()
    {
        Assert.Equal(
            Hex.Bytes("00000012 03 00000001 00000001 61 00000003 00000000"),
            new SftpRequest.Open("a", SftpOpenFlags.Read | SftpOpenFlags.Write, SftpAttributes.None).EncodePacket(1));
        // OpenSSH's order: the target first.
        Assert.Equal(
            Hex.Bytes("0000000f 14 00000002 00000001 74 00000001 6c"),
            new SftpRequest.Symlink("l", "t").EncodePacket(2));
        Assert.Equal(
            Hex.Bytes("""
                0000003f 69 00000009 8000000f 000000000000000a 00000001 00000002 000081a4 00000003 00000004
                00000001 0000000d 78406578616d706c652e636f6d 00000001 05
                """),
            new SftpResponse.Attributes(FullAttributes).EncodePacket(9));
    }

    [Fact]
    public void RequestsRoundTrip()
    {
        foreach (var request in Requests)
        {
            var packet = request.EncodePacket(7);
            var reader = new SftpPacketReader();
            reader.Push(packet);
            Assert.True(reader.TryRead(out var body));
            var (id, decoded) = SftpRequest.DecodePacket(body);
            Assert.Equal(7U, id);
            Assert.IsType(request.GetType(), decoded);
            Assert.Equal(packet, decoded.EncodePacket(7));
        }

        var write = Assert.IsType<SftpRequest.Write>(
            SftpRequest.DecodePacket(Requests[3].EncodePacket(1).AsSpan(4)).Request);
        Assert.Equal(Handle, write.Handle);
        Assert.Equal(5UL, write.Offset);
        Assert.Equal([9, 9, 9], write.Data);
        var symlink = new SftpRequest.Symlink("l", "t");
        Assert.Equal(symlink, SftpRequest.DecodePacket(symlink.EncodePacket(1).AsSpan(4)).Request);
        var rename = new SftpRequest.Rename("a", "b");
        Assert.Equal(rename, SftpRequest.DecodePacket(rename.EncodePacket(1).AsSpan(4)).Request);
    }

    [Fact]
    public void ResponsesRoundTrip()
    {
        foreach (var response in Responses)
        {
            var packet = response.EncodePacket(9);
            var (id, decoded) = SftpResponse.DecodePacket(packet.AsSpan(4));
            Assert.Equal(9U, id);
            Assert.IsType(response.GetType(), decoded);
            Assert.Equal(packet, decoded.EncodePacket(9));
        }

        var name = Assert.IsType<SftpResponse.Name>(
            SftpResponse.DecodePacket(Responses[3].EncodePacket(1).AsSpan(4)).Response);
        Assert.Equal("a.txt", name.Entries[0].FileName);
        var attributes = name.Entries[1].Attributes;
        Assert.Equal((10UL, (1U, 2U), 0x81A4U, (3U, 4U)), (
            attributes.Size!.Value, attributes.Owner!.Value, attributes.Permissions!.Value, attributes.Times!.Value));
        Assert.Equal("x@example.com", attributes.Extended[0].Name);
        Assert.Equal([5], attributes.Extended[0].Data);

        // A version 3 status without message and language tag.
        Assert.Equal(
            (4U, new SftpResponse.Status(SftpStatus.Eof)),
            SftpResponse.DecodePacket(Hex.Bytes("65 00000004 00000001")));
    }

    [Fact]
    public void FileTypes()
    {
        var directory = new SftpAttributes { Permissions = 0x41ED };
        Assert.True(directory.IsDirectory && !directory.IsRegularFile && !directory.IsSymbolicLink);
        Assert.True(new SftpAttributes { Permissions = 0x81A4 }.IsRegularFile);
        Assert.True(new SftpAttributes { Permissions = 0xA1FF }.IsSymbolicLink);
        Assert.False(SftpAttributes.None.IsDirectory);
    }

    [Fact]
    public void ReaderWaitsForWholePacketsAndBoundsThem()
    {
        var packet = new SftpResponse.Data([7, 7, 7, 7, 7, 7, 7, 7, 7, 7]).EncodePacket(1);
        var reader = new SftpPacketReader();
        reader.Push(packet.AsSpan(..3));
        Assert.False(reader.TryRead(out _));
        reader.Push(packet.AsSpan(3..10));
        Assert.False(reader.TryRead(out _));
        Assert.Equal(10, reader.Buffered);
        reader.Push(packet.AsSpan(10..));
        reader.Push(packet);
        for (var i = 0; i < 2; i++)
        {
            Assert.True(reader.TryRead(out var body));
            Assert.Equal(packet[4..], body);
        }

        Assert.False(reader.TryRead(out _));
        Assert.Equal(0, reader.Buffered);
        foreach (var length in (string[])["ffffffff", "00000000", "00040401"])
        {
            reader = new SftpPacketReader();
            reader.Push(Hex.Bytes(length));
            Assert.Throws<WireFormatException>(() => reader.TryRead(out _));
        }
    }

    [Fact]
    public void ReaderKeepsPacketsWholeWhateverThePieces()
    {
        var random = new Random(1);
        var packets = Enumerable.Range(0, 200)
            .Select(i => new SftpResponse.Data(new byte[random.Next(2000)]).EncodePacket((uint)i))
            .ToArray();
        var stream = packets.SelectMany(packet => packet).ToArray();
        var reader = new SftpPacketReader();
        var read = 0;
        for (var position = 0; position < stream.Length;)
        {
            var length = Math.Min(random.Next(1, 5000), stream.Length - position);
            reader.Push(stream.AsSpan(position, length));
            position += length;
            while (reader.TryRead(out var body))
            {
                Assert.Equal(packets[read++][4..], body);
            }
        }

        Assert.Equal(packets.Length, read);
        Assert.Equal(0, reader.Buffered);
    }

    [Fact]
    public void CountsAreNotTrusted()
    {
        // 2^32 - 1 names, and as many extended attributes.
        Assert.Throws<WireFormatException>(() => SftpResponse.DecodePacket(Hex.Bytes("68 00000001 ffffffff")));
        Assert.Throws<WireFormatException>(
            () => SftpResponse.DecodePacket(Hex.Bytes("69 00000001 80000000 ffffffff")));
        Assert.Throws<WireFormatException>(() => SftpResponse.DecodePacket(Hex.Bytes("67 00000001 ffffffff 00")));
        Assert.Throws<WireFormatException>(() => SftpRequest.DecodePacket([]));
        Assert.Throws<WireFormatException>(() => SftpRequest.DecodePacket(Hex.Bytes("96 00000001")));
        Assert.Throws<WireFormatException>(() => SftpResponse.DecodePacket(Hex.Bytes("96 00000001")));
    }

    [Fact]
    public void DamagedPacketsFailCleanly()
    {
        var random = new Random(2);
        var bodies = Requests.Select(request => request.EncodePacket(1))
            .Concat(Responses.Select(response => response.EncodePacket(1)))
            .Append(new SftpHello(3, [("a", "1")]).EncodePacket(SftpPacketType.Version))
            .Select(packet => packet[4..])
            .ToArray();
        for (var i = 0; i < 20_000; i++)
        {
            var body = bodies[random.Next(bodies.Length)].ToArray();
            for (var changes = random.Next(1, 4); changes > 0; changes--)
            {
                body[random.Next(body.Length)] = (byte)random.Next(256);
            }

            body = body[..random.Next(body.Length + 1)];
            Attempt(() => SftpRequest.DecodePacket(body));
            Attempt(() => SftpResponse.DecodePacket(body));
            Attempt(() => SftpHello.DecodePacket(body, SftpPacketType.Version));
        }

        static void Attempt(Action decode)
        {
            try
            {
                decode();
            }
            catch (WireFormatException)
            {
            }
        }
    }
}
