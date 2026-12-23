using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Sftp;
using Xunit;
using static Devolutions.IronSsh.Sftp.SftpOpenFlags;

namespace Devolutions.IronSsh.Tests.Sftp;

public class ServerTests
{
    private readonly MemoryFileSystem _files = new();

    [Fact]
    public void FilesDirectoriesAndLinks()
    {
        using var server = Start(new SftpServer(_files));
        var handle = OpenFile(server, "a.txt", Write | Create);
        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Write(handle, 3, "lo"u8.ToArray())));
        Assert.Equal(SftpStatus.PermissionDenied, StatusOf(server, new SftpRequest.Read(handle, 0, 10)));
        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Close(handle)));
        Assert.Equal(SftpStatus.Failure, StatusOf(server, new SftpRequest.Close(handle)));
        Assert.Equal("\0\0\0lo", ContentsOf("/a.txt"));

        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Mkdir("/d", SftpAttributes.None)));
        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Mkdir("/d/e", SftpAttributes.None)));
        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Symlink("/d/link", "../a.txt")));
        Assert.Equal(5UL, SizeOf(server, "/d/link"));
        Assert.Equal(SftpStatus.Failure, StatusOf(server, new SftpRequest.Rmdir("/d")));

        // A directory lists in batches, then EOF.
        _files.DirectoryBatch = 1;
        var directory = Assert.IsType<SftpResponse.Handle>(Call(server, new SftpRequest.Opendir("/d/"))).Value;
        foreach (var name in (string[])["e", "link"])
        {
            var entry = Assert.Single(
                Assert.IsType<SftpResponse.Name>(Call(server, new SftpRequest.Readdir(directory))).Entries);
            Assert.Equal(name, entry.FileName);
        }

        Assert.Equal(SftpStatus.Eof, StatusOf(server, new SftpRequest.Readdir(directory)));

        // Renaming a directory moves what it holds; a plain rename does not overwrite.
        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Rename("/d", "/moved")));
        Assert.NotNull(_files.Find("/moved/e"));
        Assert.Null(_files.Find("/d/e"));
        Assert.Equal(SftpStatus.Failure, StatusOf(server, new SftpRequest.Rename("/moved/link", "/a.txt")));
        Assert.Equal("/y", PathOf(server, new SftpRequest.Realpath("x/../y/.")));
        Assert.Equal("../a.txt", PathOf(server, new SftpRequest.Readlink("/moved/link")));
    }

    [Fact]
    public void ExtensionsAndUnknownPackets()
    {
        _files.AddFile("/f", "data"u8);
        _files.AddFile("/g", "other"u8);
        using var server = Start(new SftpServer(_files));
        Assert.Equal(
            SftpStatus.Ok,
            StatusOf(server, new SftpExtendedRequest.PosixRename("/f", "/g").ToRequest()));
        Assert.Equal("data", ContentsOf("/g"));
        var limits = LimitsOf(server);
        Assert.Equal((ulong)SftpServer.MaxReadLength, limits.MaxReadLength);
        Assert.Equal(
            SftpStatus.OpUnsupported,
            StatusOf(server, new SftpRequest.Extended("nope@example.com", [])));

        // An unknown type of packet is answered by its id.
        server.Receive([0, 0, 0, 5, 150, 0, 0, 0, 42]);
        Assert.Equal((42U, SftpStatus.OpUnsupported), TakeStatus(server));

        // Garbage framing ends the session.
        Assert.Throws<WireFormatException>(() => server.Receive([0xff, 0xff, 0xff, 0xff]));
    }

    [Fact]
    public void ExtensionsAnnounced()
    {
        using var all = new SftpServer(_files);
        all.Receive(new SftpHello(6, []).EncodePacket(SftpPacketType.Init));
        Assert.True(all.TryTakeReply(out var packet));
        var hello = SftpHello.DecodePacket(packet.AsSpan(4), SftpPacketType.Version);
        Assert.Equal(3U, hello.Version);
        Assert.Equal(SftpExtensions.All, hello.Extensions.Select(extension => extension.Name));
        Assert.Equal(["2", "2"], hello.Extensions.Where(e => e.Name.Contains("statvfs")).Select(e => e.Data));

        using var few = Start(new SftpServer(_files) { Extensions = ["fsync@openssh.com", "other"] });
        Assert.Equal(["fsync@openssh.com"], few.Extensions);
        Assert.Equal(SftpStatus.OpUnsupported, StatusOf(few, new SftpExtendedRequest.Limits().ToRequest()));
    }

    [Fact]
    public void TheFirstPacketIsInit()
    {
        using var server = new SftpServer(_files);
        Assert.Throws<WireFormatException>(() => server.Receive(new SftpRequest.Stat("/").EncodePacket(1)));
    }

    [Fact]
    public void ShortReadsAndEof()
    {
        _files.AddFile("/big", new byte[5000]);
        _files.MaxRead = 1000;
        using var server = Start(new SftpServer(_files));
        var handle = OpenFile(server, "/big", Read);
        Assert.Equal(
            1000,
            Assert.IsType<SftpResponse.Data>(Call(server, new SftpRequest.Read(handle, 0, 4096))).Bytes.Length);
        Assert.Equal(
            500,
            Assert.IsType<SftpResponse.Data>(Call(server, new SftpRequest.Read(handle, 4500, 4096))).Bytes.Length);
        Assert.Equal(SftpStatus.Eof, StatusOf(server, new SftpRequest.Read(handle, 5000, 4096)));
        Assert.Equal(SftpStatus.Eof, StatusOf(server, new SftpRequest.Read(handle, ulong.MaxValue, uint.MaxValue)));
    }

    /// <summary>Opening past the limit fails; closing a handle makes room again.</summary>
    [Fact]
    public void HandleLimit()
    {
        using var server = Start(new SftpServer(_files) { MaxHandles = 2 });
        var first = Assert.IsType<SftpResponse.Handle>(Call(server, new SftpRequest.Opendir("/"))).Value;
        Assert.IsType<SftpResponse.Handle>(Call(server, new SftpRequest.Opendir("/")));
        Assert.Equal(SftpStatus.Failure, StatusOf(server, new SftpRequest.Opendir("/")));
        var open = new SftpRequest.Open("/f", Write | Create, SftpAttributes.None);
        Assert.Equal(SftpStatus.Failure, StatusOf(server, open));
        Assert.Null(_files.Find("/f"));
        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Close(first)));
        Assert.IsType<SftpResponse.Handle>(Call(server, open));
    }

    /// <summary>Round 2 bug: <c>limits@openssh.com</c> announced no limit on handles while one is enforced.</summary>
    [Fact]
    public void LimitsAnnounceTheHandleLimit()
    {
        using var server = Start(new SftpServer(_files) { MaxHandles = 3 });
        Assert.Equal(3UL, LimitsOf(server).MaxOpenHandles);
    }

    /// <summary>
    /// Round 2 bug: a known request that does not decode, here a truncated OPEN, was answered as if the server did not
    /// know it.
    /// </summary>
    [Fact]
    public void AMalformedKnownRequestIsABadMessage()
    {
        using var server = Start(new SftpServer(_files));
        // The length of the path promises more bytes than there are.
        server.Receive([0, 0, 0, 9, SftpPacketType.Open, 0, 0, 0, 7, 0, 0, 0, 9]);
        Assert.Equal((7U, SftpStatus.BadMessage), TakeStatus(server));
        server.Receive([0, 0, 0, 5, 150, 0, 0, 0, 8]);
        Assert.Equal((8U, SftpStatus.OpUnsupported), TakeStatus(server));
        Assert.Equal(
            SftpStatus.BadMessage,
            StatusOf(server, new SftpRequest.Extended(SftpExtensions.Statvfs, [0, 0, 0, 9])));
    }

    /// <summary>Round 2 bug: <c>lsetstat</c> followed a final link, and truncated the file it points to.</summary>
    [Fact]
    public void LsetstatDoesNotFollowLinks()
    {
        _files.AddFile("/target", "contents"u8);
        using var server = Start(new SftpServer(_files));
        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Symlink("/link", "/target")));
        var truncate = new SftpAttributes { Size = 0 };
        Assert.Equal(
            SftpStatus.OpUnsupported,
            StatusOf(server, new SftpExtendedRequest.Lsetstat("/link", truncate).ToRequest()));
        Assert.Equal(8UL, SizeOf(server, "/target"));
        Assert.Equal(
            SftpStatus.Ok,
            StatusOf(server, new SftpExtendedRequest.Lsetstat("/target", truncate).ToRequest()));
        Assert.Equal(0UL, SizeOf(server, "/target"));
    }

    /// <summary>
    /// Round 2 bug: <c>copy-data</c> to the end, between two handles on one file, grew the source as fast as it read
    /// it, until the capacity ran out. It copies the file as it was.
    /// </summary>
    [Fact]
    public void CopyDataToTheEndEnds()
    {
        _files.AddFile("/f", new byte[100_000]);
        using var server = Start(new SftpServer(_files));
        var source = OpenFile(server, "/f", Read | Write);
        var target = OpenFile(server, "/f", Read | Write);
        Assert.Equal(SftpStatus.Ok, Copy(source, 0, 0, target, 100_000));
        Assert.Equal(200_000UL, SizeOf(server, "/f"));

        // Nor does a length past the end grow the file as far.
        Assert.Equal(SftpStatus.Eof, Copy(source, 100_000, 50_000_000, target, 200_000));
        Assert.Equal(300_000UL, SizeOf(server, "/f"));
        Assert.Equal(SftpStatus.Ok, StatusOf(server, new SftpRequest.Setstat("/f", new SftpAttributes { Size = 200_000 })));

        // Overlapping ranges of one handle are refused, others are not.
        Assert.Equal(SftpStatus.Failure, Copy(source, 0, 10, source, 9));
        Assert.Equal(SftpStatus.Failure, Copy(source, 0, 0, source, 200_000));
        Assert.Equal(SftpStatus.Ok, Copy(source, 0, 10, source, 10));
        // Shorter than asked for.
        Assert.Equal(SftpStatus.Eof, Copy(source, 199_999, 2, target, 0));
        Assert.Equal(SftpStatus.Failure, Copy(source, 0, 1, [9], 0));

        SftpStatus Copy(byte[] from, ulong fromOffset, ulong length, byte[] to, ulong toOffset) =>
            StatusOf(server, new SftpExtendedRequest.CopyData(from, fromOffset, length, to, toOffset).ToRequest());
    }

    /// <summary>Round 8 bug: <c>expand-path</c> was announced but left <c>~</c> as it is.</summary>
    [Theory]
    [InlineData("~", "/home/user")]
    [InlineData("~/a/../b", "/home/user/b")]
    [InlineData("~alice/c", "/home/alice/c")]
    [InlineData("/a/~", "/a/~")]
    public void TheHomeDirectoryIsExpanded(string path, string expanded)
    {
        using var server = Start(new SftpServer(_files));
        Assert.Equal(expanded, PathOf(server, new SftpExtendedRequest.ExpandPath(path).ToRequest()));
    }

    /// <summary>
    /// Round 8 bug: every request received was answered at once, so 64 KB of small reads made the server hold hundreds
    /// of megabytes of replies. Requests wait for the replies before them to be taken.
    /// </summary>
    [Fact]
    public void RequestsWaitForTheRepliesToGo()
    {
        _files.AddFile("/big", new byte[300 * 1024]);
        using var server = Start(new SftpServer(_files));
        var handle = OpenFile(server, "/big", Read);
        var read = new SftpRequest.Read(handle, 0, 255 * 1024);
        // Then a packet that is no SFTP.
        server.Receive([.. Enumerable.Range(0, 64).SelectMany(id => read.EncodePacket((uint)id)), 0, 0, 0, 0]);
        // The reads that wait see the file as it is by then.
        _files.AddFile("/big", []);
        var held = 0;
        for (var id = 0U; id < 64; id++)
        {
            Assert.True(server.TryTakeReply(out var reply));
            var (replied, response) = SftpResponse.DecodePacket(reply.AsSpan(4));
            Assert.Equal(id, replied);
            held += response is SftpResponse.Data ? 1 : 0;
        }

        Assert.InRange(held, 1, 7);
        Assert.False(server.TryTakeReply(out _));
        Assert.Throws<WireFormatException>(() => server.Receive([]));
    }

    [Fact]
    public void OutputIsEveryReply()
    {
        using var server = Start(new SftpServer(_files));
        var stat = new SftpRequest.Stat("/");
        server.Receive([.. stat.EncodePacket(1), .. stat.EncodePacket(2)]);
        var reader = new SftpPacketReader();
        reader.Push(server.TakeOutput());
        Assert.True(reader.TryRead(out _));
        Assert.True(reader.TryRead(out _));
        Assert.Equal(0, reader.Buffered);
        Assert.Empty(server.TakeOutput());
    }

    /// <summary>Round 8 bug: a reply over the packet limit was sent, which ends the client's session.</summary>
    [Fact]
    public void AReplyOverThePacketLimitIsAFailure()
    {
        using var server = Start(new SftpServer(_files));
        Assert.Equal(
            SftpStatus.Failure,
            StatusOf(server, new SftpRequest.Realpath(new string('x', 200 * 1024))));
    }

    /// <summary>A read of no bytes was answered with the end of the file, or an error for one open for writing.</summary>
    [Theory]
    [InlineData(Read)]
    [InlineData(Write)]
    public void AReadOfNothingReturnsNothing(SftpOpenFlags flags)
    {
        _files.AddFile("/a", "hello"u8);
        using var server = Start(new SftpServer(_files));
        var handle = OpenFile(server, "/a", flags);
        Assert.Empty(Assert.IsType<SftpResponse.Data>(Call(server, new SftpRequest.Read(handle, 2, 0))).Bytes);
    }

    [Fact]
    public void StatisticsAndHomeDirectory()
    {
        _files.AddFile("/a", new byte[5000]);
        using var server = Start(new SftpServer(_files));
        var handle = OpenFile(server, "/a", Read);
        foreach (var request in (SftpExtendedRequest[])
            [new SftpExtendedRequest.Statvfs("/a"), new SftpExtendedRequest.Fstatvfs(handle)])
        {
            var reply = Assert.IsType<SftpResponse.ExtendedReply>(Call(server, request.ToRequest()));
            var statistics = SftpStatVfs.Decode(reply.Content);
            Assert.Equal(1UL << 30, statistics.TotalBytes);
            Assert.Equal((1UL << 30) - 8192, statistics.AvailableBytes);
        }

        Assert.Equal(
            SftpStatus.NoSuchFile,
            StatusOf(server, new SftpExtendedRequest.Statvfs("/none").ToRequest()));
        Assert.Equal("/home/bob", PathOf(server, new SftpExtendedRequest.HomeDirectory("bob").ToRequest()));
    }

    /// <summary>Whatever a client sends, the session goes on or ends with <see cref="WireFormatException"/>.</summary>
    [Fact]
    public void DamagedRequestsFailCleanly()
    {
        var random = new Random(3);
        byte[] handle = [0, 0, 0, 0];
        var attributes = new SftpAttributes { Size = 9, Permissions = 0x1A4, Times = (1, 2) };
        byte[][] packets =
        [
            .. ((SftpRequest[])
            [
                new SftpRequest.Open("/a", Read | Write | Create, attributes),
                new SftpRequest.Opendir("/"),
                new SftpRequest.Close(handle),
                new SftpRequest.Read(handle, 3, 100),
                new SftpRequest.Write(handle, 3, [1, 2, 3]),
                new SftpRequest.Readdir(handle),
                new SftpRequest.Fsetstat(handle, attributes),
                new SftpRequest.Setstat("/a", attributes),
                new SftpRequest.Mkdir("/d", attributes),
                new SftpRequest.Rename("/a", "/d/b"),
                new SftpRequest.Symlink("/l", "../a"),
                new SftpRequest.Stat("/l"),
                new SftpExtendedRequest.CopyData(handle, 0, 5, [0, 0, 0, 1], 9).ToRequest(),
                new SftpExtendedRequest.Hardlink("/a", "/h").ToRequest(),
                new SftpExtendedRequest.PosixRename("/d", "/e").ToRequest(),
            ]).Select(request => request.EncodePacket(1)),
        ];
        _files.Capacity = 1 << 20;
        using var server = Start(new SftpServer(_files) { MaxHandles = 4 });
        for (var i = 0; i < 20_000; i++)
        {
            var packet = packets[random.Next(packets.Length)].ToArray();
            for (var changes = random.Next(3); changes > 0; changes--)
            {
                // Not the length: the next packets would be taken for this one.
                packet[random.Next(4, packet.Length)] = (byte)random.Next(256);
            }

            try
            {
                server.Receive(packet);
            }
            catch (WireFormatException)
            {
                // A type below OPEN.
                continue;
            }

            Assert.True(server.TryTakeReply(out var reply));
            SftpResponse.DecodePacket(reply.AsSpan(4));
        }
    }

    private static SftpServer Start(SftpServer server)
    {
        server.Receive(SftpHello.Init.EncodePacket(SftpPacketType.Init));
        Assert.True(server.TryTakeReply(out var packet));
        Assert.Equal(3U, SftpHello.DecodePacket(packet.AsSpan(4), SftpPacketType.Version).Version);
        return server;
    }

    private static SftpResponse Call(SftpServer server, SftpRequest request)
    {
        server.Receive(request.EncodePacket(7));
        Assert.True(server.TryTakeReply(out var reply));
        var (id, response) = SftpResponse.DecodePacket(reply.AsSpan(4));
        Assert.Equal(7U, id);
        return response;
    }

    private static SftpStatus StatusOf(SftpServer server, SftpRequest request) =>
        Assert.IsType<SftpResponse.Status>(Call(server, request)).Code;

    private static (uint Id, SftpStatus Status) TakeStatus(SftpServer server)
    {
        Assert.True(server.TryTakeReply(out var reply));
        var (id, response) = SftpResponse.DecodePacket(reply.AsSpan(4));
        return (id, Assert.IsType<SftpResponse.Status>(response).Code);
    }

    private static byte[] OpenFile(SftpServer server, string path, SftpOpenFlags flags) =>
        Assert.IsType<SftpResponse.Handle>(
            Call(server, new SftpRequest.Open(path, flags, SftpAttributes.None))).Value;

    private static string PathOf(SftpServer server, SftpRequest request) =>
        Assert.Single(Assert.IsType<SftpResponse.Name>(Call(server, request)).Entries).FileName;

    private static ulong? SizeOf(SftpServer server, string path) =>
        Assert.IsType<SftpResponse.Attributes>(Call(server, new SftpRequest.Stat(path))).Value.Size;

    private static SftpLimits LimitsOf(SftpServer server) => SftpLimits.Decode(
        Assert.IsType<SftpResponse.ExtendedReply>(Call(server, new SftpExtendedRequest.Limits().ToRequest())).Content);

    private string ContentsOf(string path) =>
        Encoding.UTF8.GetString(Assert.IsType<MemoryNode.File>(_files.Find(path)).Contents);
}
