using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;
using static Devolutions.IronSmb.Tests.Client.FileTests;
using static Devolutions.IronSmb.Tests.Client.SessionTests;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>What the server does with files, as [MS-FSA] and [MS-SMB2] 3.3.5 have it.</summary>
public abstract class FileRequestTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : FileRequestTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : FileRequestTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private static readonly FileTime Dated = new(130_000_000_000_000_000);

    private static readonly FileBasicInformation ReadOnly = new() { FileAttributes = FileAttributes.ReadOnly };

    private static readonly FileBasicInformation Writable = new() { FileAttributes = FileAttributes.Normal };

    private static readonly SmbOpenOptions ForAttributes = new()
    {
        Access = AccessMask.FileReadAttributes | AccessMask.FileWriteAttributes,
    };

    private static readonly SmbOpenOptions Write = SmbOpenOptions.Create(FileMode.Open, FileAccess.Write);

    private static readonly SmbOpenOptions ReadAndDelete =
        SmbOpenOptions.Read with { Access = SmbOpenOptions.Read.Access | AccessMask.Delete };

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    [SkippableFact]
    public async Task InformationClasses()
    {
        await using var server = await StartAsync();
        await File.WriteAllTextAsync(server.PathOf("info.txt"), "12345");
        var tree = await server.ConnectTreeAsync();
        await using var file = await tree.OpenAsync("info.txt", new SmbOpenOptions());
        Task<ReadOnlyMemory<byte>> QueryAsync(FileInformationClass information, uint room) =>
            file.QueryInfoAsync(InfoType.File, (byte)information, room);
        var info = DecodeAll(await QueryAsync(FileInformationClass.All, 4096));
        Assert.Equal(5u, info.Standard.EndOfFile);
        Assert.Equal(@"\info.txt", info.Name);

        // Classes that end with a name are truncated, the others are not.
        await QueryAsync(FileInformationClass.All, 104);
        await FailsAsync(NtStatus.InfoLengthMismatch, () => QueryAsync(FileInformationClass.Basic, 8));

        static FileAllInformation DecodeAll(ReadOnlyMemory<byte> data)
        {
            var reader = new WireReader(data.Span);
            return FileAllInformation.Decode(ref reader);
        }
    }

    [SkippableFact]
    public async Task ANewSessionAfterLoggingOff()
    {
        await using var server = await StartAsync();
        var session = await server.AuthenticateAsync();
        var client = session.Client;
        var tree = await session.ConnectTreeAsync(TestServer.Share);
        await tree.WriteAllBytesAsync("x.txt", "x"u8.ToArray());
        await tree.DisconnectAsync();
        await session.LogoffAsync();
        await client.EchoAsync();
        var next = await client.AuthenticateAsync(TestServer.Credential);
        await HoldsAsync("x", await next.ConnectTreeAsync(TestServer.Share), "x.txt");
    }

    /// <summary>OPEN_IF opens a file of a read-only share, and does not create one.</summary>
    [SkippableFact]
    public async Task OpenIfCreatesNothingOnAReadOnlyShare()
    {
        await using var server = await StartAsync(new() { Shares = [new(TestServer.Share) { ReadOnly = true }] });
        await File.WriteAllTextAsync(server.PathOf("old.txt"), "old");
        var tree = await server.ConnectTreeAsync();
        var options = SmbOpenOptions.Read with { Disposition = CreateDisposition.OpenIf };
        await FailsAsync(NtStatus.AccessDenied, () => tree.OpenAsync("new.txt", options));
        Assert.False(File.Exists(server.PathOf("new.txt")));
        await using var file = await tree.OpenAsync("old.txt", options);
        Assert.Equal("old"u8.ToArray(), await file.ReadToEndAsync());
    }

    /// <summary>[MS-SMB2] 2.2.13 defines dispositions 0 to 5; any other is refused, and creates nothing.</summary>
    [SkippableFact]
    public async Task UnknownDispositionsAreRefused()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await FailsAsync(
            NtStatus.InvalidParameter,
            () => tree.OpenAsync("new.txt", SmbOpenOptions.Read with { Disposition = (CreateDisposition)6 }));
        Assert.False(File.Exists(server.PathOf("new.txt")));
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.15.1: an allocation size smaller than the file truncates it, a larger one leaves it.
    /// </summary>
    [SkippableFact]
    public async Task ASmallerAllocationTruncates()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var file = await tree.OpenAsync("file.bin", ReadWrite);
        await file.WriteAsync(0, new byte[10_000]);
        foreach (var (allocation, size) in new (ulong, ulong)[] { (1 << 20, 10_000), (4096, 4096), (0, 0) })
        {
            var buffer = new WireWriter();
            buffer.WriteUInt64LittleEndian(allocation);
            await file.SetInfoAsync(InfoType.File, (byte)FileInformationClass.Allocation, buffer.ToArray());
            Assert.Equal(size, (await file.GetMetadataAsync()).Length);
        }
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.5: a deleted file goes with its last open; until then it cannot be opened again.
    /// </summary>
    [SkippableFact]
    public async Task ADeletedFileGoesWithItsLastOpen()
    {
        await using var server = await StartAsync();
        var first = await server.ConnectTreeAsync();
        var second = await server.ConnectTreeAsync();
        await first.WriteAllBytesAsync("doomed.txt", "doomed"u8.ToArray());
        var reader = await second.OpenAsync("doomed.txt", SmbOpenOptions.Read);
        await first.DeleteFileAsync("doomed.txt");
        await FailsAsync(NtStatus.DeletePending, () => first.ReadAllBytesAsync("doomed.txt"));
        Assert.Equal("doomed"u8.ToArray(), await reader.ReadToEndAsync());
        await reader.CloseAsync();
        Assert.False(File.Exists(server.PathOf("doomed.txt")));
        await first.WriteAllBytesAsync("doomed.txt", "again"u8.ToArray());
    }

    /// <summary>[MS-SMB2] 3.3.5.9: an open must ask for something.</summary>
    [SkippableFact]
    public async Task OpensWithoutAnyAccessAreRefused()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("file.txt", "data"u8.ToArray());
        await FailsAsync(
            NtStatus.AccessDenied, () => tree.OpenAsync("file.txt", new SmbOpenOptions { Access = default }));
    }

    /// <summary>[MS-FSA] 2.1.5.1.2.2: opens respect what the others share, both ways.</summary>
    [SkippableFact]
    public async Task OpensRespectShareAccess()
    {
        await using var server = await StartAsync();
        var first = await server.ConnectTreeAsync();
        var second = await server.ConnectTreeAsync();
        await first.WriteAllBytesAsync("file.txt", "data"u8.ToArray());
        var exclusive = await first.OpenAsync("file.txt", SmbOpenOptions.Read with { Share = ShareAccess.Read });
        await FailsAsync(NtStatus.SharingViolation, () => second.OpenAsync("file.txt", Write));
        await using var reader = await second.OpenAsync("file.txt", SmbOpenOptions.Read);
        await FailsAsync(
            NtStatus.SharingViolation,
            () => second.OpenAsync("file.txt", SmbOpenOptions.Read with { Share = ShareAccess.Write }));

        // Attributes take no part in it.
        await second.GetMetadataAsync("file.txt");
        await exclusive.CloseAsync();
        await using var writer = await second.OpenAsync("file.txt", Write);
    }

    /// <summary>A rename moves the opens of every session, with what they hold.</summary>
    [SkippableFact]
    public async Task OpensOfOtherSessionsFollowARename()
    {
        await using var server = await StartAsync();
        var first = await server.ConnectTreeAsync();
        var second = await server.ConnectTreeAsync();
        await first.WriteAllBytesAsync("old.txt", "data"u8.ToArray());
        var held = await second.OpenAsync("old.txt", ReadWrite);
        await held.LockAsync(0, 1, exclusive: true);
        await first.RenameAsync("old.txt", "new.txt");

        // Another file with the old name has nothing to do with the open.
        await first.WriteAllBytesAsync("old.txt", "other file"u8.ToArray());
        Assert.Equal(4u, (await held.GetMetadataAsync()).Length);
        await using (var other = await first.OpenAsync("new.txt", ReadWrite))
        {
            Assert.False(await other.TryLockAsync(0, 1, exclusive: true), "not locked under its new name");
        }

        // The table of opens follows too: the file goes with its last open.
        await first.DeleteFileAsync("new.txt");
        Assert.Equal("data"u8.ToArray(), await held.ReadToEndAsync());
        Assert.True(File.Exists(server.PathOf("old.txt")));
        await held.CloseAsync();
        Assert.False(File.Exists(server.PathOf("new.txt")));
    }

    [SkippableFact]
    public async Task ARenameDoesNotReplaceAnOpenFile()
    {
        await using var server = await StartAsync();
        var first = await server.ConnectTreeAsync();
        var second = await server.ConnectTreeAsync();
        await first.WriteAllBytesAsync("a.txt", "a"u8.ToArray());
        await first.WriteAllBytesAsync("b.txt", "b"u8.ToArray());
        var held = await second.OpenAsync("b.txt", SmbOpenOptions.Read);
        await FailsAsync(NtStatus.AccessDenied, () => first.RenameAsync("a.txt", "b.txt", replaceIfExists: true));
        await held.CloseAsync();
        await first.RenameAsync("a.txt", "b.txt", replaceIfExists: true);
        await HoldsAsync("a", first, "b.txt");
    }

    /// <summary>Names that differ in case are one file on Windows, with one set of locks.</summary>
    [SkippableFact]
    public async Task LocksHoldWhateverTheCaseOfTheName()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "names that differ in case are two files here");
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("file.txt", "data"u8.ToArray());
        await using var lower = await tree.OpenAsync("file.txt", ReadWrite);
        await using var upper = await tree.OpenAsync("FILE.TXT", ReadWrite);
        await lower.LockAsync(0, 1, exclusive: true);
        Assert.False(await upper.TryLockAsync(0, 1, exclusive: true));
    }

    /// <summary>Requests that wait give their credits back: something else limits how many there are.</summary>
    [SkippableFact]
    public async Task WaitingRequestsAreLimited()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.CreateDirectoryAsync("watched");
        using var stop = new CancellationTokenSource();
        var waits = new List<Task>();
        for (var i = 0; i < 600; i++)
        {
            var watcher = await tree.WatchAsync("watched", CompletionFilter.FileName, recursive: false);
            waits.Add(watcher.ReadAsync(stop.Token));
        }

        var refused = await Task.WhenAny(waits).WaitAsync(TestServer.Patience);
        await FailsAsync(NtStatus.InsufficientResources, () => refused);
        await stop.CancelAsync();
        await Task.WhenAll(waits).ContinueWith(_ => { }, TaskScheduler.Default).WaitAsync(TestServer.Patience);
        await tree.WriteAllBytesAsync("after.txt", "after"u8.ToArray());
    }

    /// <summary>[MS-SMB2] 3.3.5.11: FLUSH needs write access.</summary>
    [SkippableFact]
    public async Task AFlushNeedsWriteAccess()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("flush.txt", "data"u8.ToArray());
        await using var reader = await tree.OpenAsync("flush.txt", SmbOpenOptions.Read);
        await FailsAsync(NtStatus.AccessDenied, () => reader.FlushAsync());
        await using var writer = await tree.OpenAsync("flush.txt", Write);
        await writer.FlushAsync();
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.15.3: a file marked for deletion cannot be opened, until an open of it takes that back.
    /// </summary>
    [SkippableFact]
    public async Task ADeletionIsSeenByEveryOpenAndCanBeTakenBack()
    {
        await using var server = await StartAsync();
        var first = await server.ConnectTreeAsync();
        var second = await server.ConnectTreeAsync();
        await first.WriteAllBytesAsync("undecided.txt", "data"u8.ToArray());
        var one = await first.OpenAsync("undecided.txt", ReadAndDelete);
        var other = await second.OpenAsync("undecided.txt", ReadAndDelete);
        await one.SetDeleteOnCloseAsync(true);
        await FailsAsync(NtStatus.DeletePending, () => second.ReadAllBytesAsync("undecided.txt"));
        await other.SetDeleteOnCloseAsync(false);
        await one.CloseAsync();
        await other.CloseAsync();
        await HoldsAsync("data", first, "undecided.txt");
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.1.2, 2.1.5.15.3: a read-only file is not deleted, and the client is told.
    /// </summary>
    [SkippableFact]
    public async Task AReadOnlyFileCannotBeDeleted()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("kept.txt", "data"u8.ToArray());
        var onDisk = new FileInfo(server.PathOf("kept.txt")) { IsReadOnly = true };
        await FailsAsync(NtStatus.CannotDelete, () => tree.DeleteFileAsync("kept.txt"));
        await using (var file = await tree.OpenAsync("kept.txt", ReadAndDelete))
        {
            await FailsAsync(NtStatus.CannotDelete, () => file.SetDeleteOnCloseAsync(true));
        }

        onDisk.Refresh();
        Assert.True(onDisk.Exists);
        onDisk.IsReadOnly = false;
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.15.2: the read-only attribute is set and cleared, and a file can be created with it.
    /// </summary>
    [SkippableFact]
    public async Task FilesAreMadeReadOnly()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using (var created = await tree.OpenAsync(
            "born.txt",
            SmbOpenOptions.Create(FileMode.CreateNew, FileAccess.Write) with { Attributes = FileAttributes.ReadOnly }))
        {
            await created.WriteAsync(0, "data"u8.ToArray());
        }

        await tree.WriteAllBytesAsync("made.txt", "data"u8.ToArray());
        await using (var file = await tree.OpenAsync("made.txt", ForAttributes))
        {
            await SetBasicAsync(file, ReadOnly);
            foreach (var name in new[] { "born.txt", "made.txt" })
            {
                Assert.True(new FileInfo(server.PathOf(name)).IsReadOnly, name);
                await FailsAsync(NtStatus.CannotDelete, () => tree.DeleteFileAsync(name));
            }

            // The times of a read-only file can be changed.
            await SetBasicAsync(file, new() { LastWriteTime = Dated });
            Assert.Equal(Dated, TimeOf(File.GetLastWriteTimeUtc(server.PathOf("made.txt"))));
            await SetBasicAsync(file, Writable);
        }

        await tree.DeleteFileAsync("made.txt");
        await using var born = await tree.OpenAsync("born.txt", ForAttributes);
        await SetBasicAsync(born, Writable);
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.15.2: the times of directories are set too, and values that mean nothing are refused.
    /// </summary>
    [SkippableFact]
    public async Task TimesAreSetAndChecked()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.CreateDirectoryAsync("dated");
        await using var directory = await tree.OpenAsync("dated", ForAttributes);
        await SetBasicAsync(directory, new() { CreationTime = Dated, LastWriteTime = Dated });
        var path = server.PathOf("dated");
        Assert.Equal(Dated, TimeOf(Directory.GetLastWriteTimeUtc(path)));
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(Dated, TimeOf(Directory.GetCreationTimeUtc(path)));
        }

        var below = new FileTime(ulong.MaxValue - 2);
        foreach (var refused in new FileBasicInformation[]
        {
            new() { LastWriteTime = below },
            new() { ChangeTime = below },
            new() { FileAttributes = FileAttributes.Temporary },
        })
        {
            await FailsAsync(NtStatus.InvalidParameter, () => SetBasicAsync(directory, refused));
        }

        // -1 and -2 are about the automatic updates.
        await SetBasicAsync(
            directory,
            new() { LastAccessTime = new FileTime(ulong.MaxValue - 1), LastWriteTime = new FileTime(ulong.MaxValue) });
        Assert.Equal(Dated, TimeOf(Directory.GetLastWriteTimeUtc(path)));
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.6.3: a listing keeps its pattern until it restarts with another one, and only the first request
    /// tells that no file matches.
    /// </summary>
    [SkippableFact]
    public async Task ListingsKeepTheirPattern()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        foreach (var name in new[] { "a.txt", "b.txt", "c.log" })
        {
            await tree.WriteAllBytesAsync(name, "x"u8.ToArray());
        }

        await using var directory = await tree.OpenAsync("", SmbOpenOptions.ListDirectory);
        async Task IsAsync(NtStatus status, string[] names, string pattern, QueryDirectoryFlags flags)
        {
            var answer = await tree.Session.RequestRawAsync(
                new QueryDirectoryRequest
                {
                    FileInformationClass = FileInformationClass.Names,
                    Flags = flags,
                    FileId = directory.FileId,
                    Pattern = pattern,
                    OutputBufferLength = 65536,
                },
                tree.TreeId);
            Assert.Equal(status, answer.Header.Status);
            Assert.Equal(
                names,
                answer.Body is QueryDirectoryResponse { Buffer: var buffer }
                    ? DirectoryEntry.DecodeList(FileInformationClass.Names, buffer.Span).Select(e => e.FileName)
                    : []);
        }

        string[] texts = ["a.txt", "b.txt"];
        await IsAsync(NtStatus.Success, texts, "*.txt", default);
        await IsAsync(NtStatus.NoMoreFiles, [], "*.log", default);
        await IsAsync(NtStatus.Success, texts, "", QueryDirectoryFlags.RestartScans);
        await IsAsync(NtStatus.NoMoreFiles, [], "*.none", QueryDirectoryFlags.RestartScans);
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.15.12: names that differ in case are one file on Windows, whatever their letters, and two files
    /// elsewhere, the second of which is not replaced unasked.
    /// </summary>
    [SkippableFact]
    public async Task RenamesThatChangeTheCase()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("été.txt", "summer"u8.ToArray());
        if (OperatingSystem.IsWindows())
        {
            await tree.RenameAsync("été.txt", "ÉTÉ.txt");
            Assert.Equal(["ÉTÉ.txt"], (await ToListAsync(tree.ListAsync(""))).Select(entry => entry.FileName));
        }
        else
        {
            await tree.WriteAllBytesAsync("spring.txt", "spring"u8.ToArray());
            await tree.WriteAllBytesAsync("SPRING.txt", "other"u8.ToArray());
            await FailsAsync(NtStatus.ObjectNameCollision, () => tree.RenameAsync("spring.txt", "SPRING.txt"));
            await HoldsAsync("other", tree, "SPRING.txt");
        }
    }

    /// <summary>[MS-FSA] 2.1.5.15.12: a rename does not replace a read-only file.</summary>
    [SkippableFact]
    public async Task ReadOnlyFilesAreNotReplaced()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("new.txt", "new"u8.ToArray());
        await tree.WriteAllBytesAsync("kept.txt", "kept"u8.ToArray());
        await using (var file = await tree.OpenAsync("kept.txt", ForAttributes))
        {
            await SetBasicAsync(file, ReadOnly);
        }

        await FailsAsync(
            NtStatus.AccessDenied, () => tree.RenameAsync("new.txt", "kept.txt", replaceIfExists: true));
        await HoldsAsync("kept", tree, "kept.txt");

        // The fixture deletes its directory.
        await using var again = await tree.OpenAsync("kept.txt", ForAttributes);
        await SetBasicAsync(again, Writable);
    }

    /// <summary>[MS-FSA] 2.1.5.1: directories are not overwritten, nor made by asking for it.</summary>
    [SkippableFact]
    public async Task DirectoriesAreNotOverwritten()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await FailsAsync(
            NtStatus.InvalidParameter,
            () => tree.OpenAsync("dir", new SmbOpenOptions
            {
                Disposition = CreateDisposition.OverwriteIf,
                Options = CreateOptions.DirectoryFile,
            }));
        Assert.False(Directory.Exists(server.PathOf("dir")));
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.8: directories have no ranges to lock. [MS-SMB2] 3.3.5.11: they are flushed by those who may add
    /// to them.
    /// </summary>
    [SkippableFact]
    public async Task DirectoriesAreNotLockedNorFlushedByReaders()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.CreateDirectoryAsync("dir");
        var options = SmbOpenOptions.ListDirectory;
        await using var reader = await tree.OpenAsync("dir", options);
        await FailsAsync(NtStatus.InvalidParameter, () => reader.LockAsync(0, 1, exclusive: true));
        await FailsAsync(NtStatus.AccessDenied, () => reader.FlushAsync());
        await using var writer = await tree.OpenAsync(
            "dir", options with { Access = options.Access | SmbOpenOptions.WriteAccess });
        await writer.FlushAsync();
    }

    /// <summary>
    /// Offsets are signed ([MS-FSA] 2.1.5.3, 2.1.5.4, 2.1.5.15.5): no file goes past 2^63 - 1.
    /// </summary>
    [SkippableFact]
    public async Task NothingIsPastTheLargestFile()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("a.txt", "abc"u8.ToArray());
        await using var file = await tree.OpenAsync("a.txt", ReadWrite);
        const ulong Last = long.MaxValue;
        await FailsAsync(NtStatus.InvalidParameter, () => file.ReadBlockAsync(Last, 1));
        await FailsAsync(NtStatus.InvalidParameter, () => file.WriteAsync(Last, new byte[1]));
        await FailsAsync(NtStatus.InvalidParameter, () => file.SetLengthAsync(Last + 1));
        await HoldsAsync("abc", tree, "a.txt");
    }

    /// <summary>[MS-SMB2] 3.3.5.20.1: the attributes are for those who may read them.</summary>
    [SkippableFact]
    public async Task AttributesNeedTheRightToReadThem()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("a.txt", "abc"u8.ToArray());
        await using var file = await tree.OpenAsync(
            "a.txt", new SmbOpenOptions { Access = AccessMask.FileReadData });
        foreach (var refused in new[]
        {
            FileInformationClass.Basic,
            FileInformationClass.All,
            FileInformationClass.NetworkOpen,
            FileInformationClass.AttributeTag,
        })
        {
            await FailsAsync(
                NtStatus.AccessDenied, () => file.QueryInfoAsync(InfoType.File, (byte)refused, 4096));
        }

        await file.QueryInfoAsync(InfoType.File, (byte)FileInformationClass.Standard, 4096);
    }

    /// <summary>
    /// [MS-FSA] 2.1.5.12: only the name at the end of the volume and attribute information is truncated.
    /// </summary>
    [SkippableTheory]
    [InlineData(FsInformationClass.Volume, 24)]
    [InlineData(FsInformationClass.Attribute, 12)]
    public async Task VolumeInformationIsNotCutShort(FsInformationClass information, int size)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var root = await tree.OpenAsync(
            "", new SmbOpenOptions { Options = CreateOptions.DirectoryFile });
        Task<ReadOnlyMemory<byte>> QueryAsync(int room) =>
            root.QueryInfoAsync(InfoType.Filesystem, (byte)information, (uint)room);
        await FailsAsync(NtStatus.InfoLengthMismatch, () => QueryAsync(size - 4));
        Assert.Equal(size, (await QueryAsync(size)).Length);
    }

    /// <summary>[MS-FSA] 2.1.5.6.3: a pattern is the name of a file, with wildcards.</summary>
    [SkippableFact]
    public async Task PatternsAreNames()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        foreach (var pattern in new[] { @"dir\*", "a:b", "a|b", "a\u0001" })
        {
            await FailsAsync(NtStatus.ObjectNameInvalid, () => ToListAsync(tree.ListAsync("", pattern)));
        }
    }

    private static async Task HoldsAsync(string content, SmbTree tree, string name) =>
        Assert.Equal(content, Encoding.UTF8.GetString(await tree.ReadAllBytesAsync(name)));

    private static FileTime TimeOf(DateTime time) => FileTime.FromDateTimeOffset(new DateTimeOffset(time));

    private static Task SetBasicAsync(SmbFile file, FileBasicInformation information)
    {
        var buffer = new WireWriter();
        information.Encode(buffer);
        return file.SetInfoAsync(InfoType.File, (byte)FileInformationClass.Basic, buffer.ToArray());
    }
}
