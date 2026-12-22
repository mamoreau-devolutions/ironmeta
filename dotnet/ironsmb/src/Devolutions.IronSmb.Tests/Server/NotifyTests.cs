using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;
using static Devolutions.IronSmb.Tests.Client.FileTests;
using static Devolutions.IronSmb.Tests.Client.SessionTests;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>What the watch of a directory reports ([MS-SMB2] 3.3.5.19).</summary>
public abstract class NotifyTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : NotifyTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : NotifyTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    private const CompletionFilter Names = CompletionFilter.FileName | CompletionFilter.DirName;

    [SkippableFact]
    public async Task SubdirectoriesAreReportedWhenAsked()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.CreateDirectoriesAsync("top/deep");
        await using var shallow = await StartedAsync(tree, "top", Names);
        await using var deep = await StartedAsync(tree, "top", Names, recursive: true);
        await tree.WriteAllBytesAsync("top/deep/inner.txt", new byte[1]);
        await tree.WriteAllBytesAsync("top/outer.txt", new byte[1]);
        Assert.Equal([(FileAction.Added, "outer.txt")], await CollectAsync(shallow, 1));
        Assert.Equal(
            [(FileAction.Added, @"deep\inner.txt"), (FileAction.Added, "outer.txt")], await CollectAsync(deep, 2));
    }

    [SkippableFact]
    public async Task TheFilterSelectsChanges()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("sized.txt", default);
        await using var watcher = await StartedAsync(tree, "", CompletionFilter.Size);
        await tree.WriteAllBytesAsync("other.txt", default);
        await tree.DeleteFileAsync("other.txt");
        await using var file = await tree.OpenAsync("sized.txt", ReadWrite);
        await file.WriteAsync(0, "grow"u8.ToArray());
        Assert.Equal([(FileAction.Modified, "sized.txt")], await CollectAsync(watcher, 1));
    }

    [SkippableTheory]
    [InlineData(EncryptionMode.Disabled)]
    [InlineData(EncryptionMode.Required)]
    public async Task ACancelledRequestKeepsTheWatch(EncryptionMode encryption)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(o => o with { Encryption = encryption });
        await using var directory = await tree.OpenAsync("", SmbOpenOptions.ListDirectory);
        for (var i = 0; i < 3; i++)
        {
            await CancelledAsync(tree, token => directory.WaitForChangesAsync(Names, false, token));
        }

        await tree.WriteAllBytesAsync("after.txt", new byte[1]);
        var changes = await directory.WaitForChangesAsync(Names, false).WaitAsync(TestServer.Patience);
        Assert.Equal([new FileNotifyInformation(FileAction.Added, "after.txt")], changes.Changes);

        // The credits were given back.
        await WriteFilesAsync(tree, 64);
    }

    [SkippableFact]
    public async Task TooManyChangesOverflow()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var watcher = await StartedAsync(tree, "", Names);
        await WriteFilesAsync(tree, 600);

        // The request that waited takes the first changes; the overflow comes with the next one.
        var changes = await watcher.ReadAsync().WaitAsync(TestServer.Patience);
        if (!changes.Overflow)
        {
            Assert.NotEmpty(changes.Changes);
            changes = await watcher.ReadAsync().WaitAsync(TestServer.Patience);
        }

        Assert.True(changes.Overflow);
        Assert.Empty(changes.Changes);
    }

    // The handle of a watched directory follows a rename, and so does its watch.
    [SkippableFact]
    public async Task AWatchFollowsItsDirectory()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var other = await server.ConnectTreeAsync();
        await tree.CreateDirectoryAsync("before");
        await using var watcher = await StartedAsync(tree, "before", Names);
        await other.WriteAllBytesAsync("before/a.txt", new byte[1]);
        await other.RenameAsync("before", "after");
        await other.WriteAllBytesAsync("after/b.txt", new byte[1]);
        Assert.Equal([(FileAction.Added, "a.txt"), (FileAction.Added, "b.txt")], await CollectAsync(watcher, 2));
    }

    // [MS-FSA] 2.1.5.15.12: who watches one of two directories sees a file moved between them go or come.
    [SkippableFact]
    public async Task MovesBetweenDirectoriesAreNoRenames()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.CreateDirectoryAsync("from");
        await tree.CreateDirectoryAsync("to");
        await tree.WriteAllBytesAsync("from/a.txt", new byte[1]);
        await using var from = await StartedAsync(tree, "from", Names);
        await using var to = await StartedAsync(tree, "to", Names);
        await tree.RenameAsync("from/a.txt", "to/b.txt");
        Assert.Equal([(FileAction.Removed, "a.txt")], await CollectAsync(from, 1));
        Assert.Equal([(FileAction.Added, "b.txt")], await CollectAsync(to, 1));
    }

    // [MS-FSA] 2.1.5.15.12: a file replaced by a rename changes, and the renamed one goes.
    [SkippableFact]
    public async Task AReplacedFileIsReported()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.CreateDirectoryAsync("dir");
        await tree.WriteAllBytesAsync("dir/new.txt", new byte[1]);
        await tree.WriteAllBytesAsync("dir/old.txt", new byte[1]);
        await using var watcher = await StartedAsync(tree, "dir", Names | CompletionFilter.LastWrite);
        await tree.RenameAsync("dir/new.txt", "dir/old.txt", replaceIfExists: true);
        Assert.Equal(
            [(FileAction.Removed, "new.txt"), (FileAction.Modified, "old.txt")], await CollectAsync(watcher, 2));
    }

    // [MS-FSA] 2.1.5.11: a handle watches what its first request named.
    [SkippableFact]
    public async Task TheFirstRequestSaysWhatIsWatched()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var directory = await tree.OpenAsync("", SmbOpenOptions.ListDirectory);
        await CancelledAsync(tree, token => directory.WaitForChangesAsync(Names, false, token));
        await CancelledAsync(tree, token => directory.WaitForChangesAsync(CompletionFilter.Security, false, token));
        await tree.WriteAllBytesAsync("new.txt", new byte[1]);
        var changes = await directory.WaitForChangesAsync(CompletionFilter.Security, false)
            .WaitAsync(TestServer.Patience);
        Assert.Equal([new FileNotifyInformation(FileAction.Added, "new.txt")], changes.Changes);
    }

    // [MS-FSA] 2.1.5.11: nothing more is to come of a directory that goes with its handle.
    [SkippableFact]
    public async Task ADirectoryToBeDeletedIsNotWatched()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var directory = await tree.OpenAsync("gone", SmbOpenOptions.ListDirectory with
        {
            Access = SmbOpenOptions.ListDirectory.Access | AccessMask.Delete,
            Disposition = CreateDisposition.Create,
            Options = CreateOptions.DirectoryFile | CreateOptions.DeleteOnClose,
        });
        await FailsAsync(
            NtStatus.DeletePending, () => directory.WaitForChangesAsync(Names, false).WaitAsync(TestServer.Patience));
    }

    // [MS-FSA] 2.1.5.15.3: who waits for changes of a directory learns that another client deletes it.
    [SkippableFact]
    public async Task WatchersLearnOfTheDeletion()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var other = await server.ConnectTreeAsync();
        await tree.CreateDirectoryAsync("gone");
        await using var watcher = await StartedAsync(tree, "gone", Names);
        await using var directory = await other.OpenAsync(
            "gone", new SmbOpenOptions { Access = AccessMask.Delete, Options = CreateOptions.DirectoryFile });
        await directory.SetDeleteOnCloseAsync(true);
        await FailsAsync(NtStatus.DeletePending, () => watcher.ReadAsync().WaitAsync(TestServer.Patience));
    }

    // [MS-FSA] 2.1.5.15.12.
    [SkippableFact]
    public async Task ARenameToTheSameNameIsNoChange()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("a.txt", new byte[1]);
        await using var watcher = await StartedAsync(tree, "", Names);
        await tree.RenameAsync("a.txt", "a.txt", replaceIfExists: true);
        await tree.WriteAllBytesAsync("b.txt", new byte[1]);
        Assert.Equal([(FileAction.Added, "b.txt")], await CollectAsync(watcher, 1));
    }

    // [MS-FSA] 2.1.5.4.
    [SkippableFact]
    public async Task EmptyWritesAreNoChange()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var file = await tree.OpenAsync("a.txt", ReadWrite);
        await using var watcher = await StartedAsync(
            tree, "", Names | CompletionFilter.Size | CompletionFilter.LastWrite);
        await file.WriteAsync(0, default);
        await tree.CreateDirectoryAsync("sub");
        Assert.Equal([(FileAction.Added, "sub")], await CollectAsync(watcher, 1));
    }

    /// <summary>A watch whose first request the server has.</summary>
    private static async Task<DirectoryWatcher> StartedAsync(
        SmbTree tree, string path, CompletionFilter filter, bool recursive = false)
    {
        var watcher = await tree.WatchAsync(path, filter, recursive);

        // The request stays on the server for the next call. It handles those of a connection in order.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => watcher.ReadAsync(new CancellationToken(canceled: true)));
        await tree.Session.Client.EchoAsync();
        return watcher;
    }

    /// <summary>Cancels a request that the server has, and that waits.</summary>
    private static async Task CancelledAsync(SmbTree tree, Func<CancellationToken, Task> send)
    {
        using var source = new CancellationTokenSource();
        var waiting = send(source.Token);
        await tree.Session.Client.EchoAsync();
        Assert.False(waiting.IsCompleted);
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
    }

    /// <summary>Writes files, some at a time: a slow machine takes long for one after the other.</summary>
    private static async Task WriteFilesAsync(SmbTree tree, int count)
    {
        foreach (var names in Enumerable.Range(0, count).Chunk(32))
        {
            await Task.WhenAll(names.Select(i => tree.WriteAllBytesAsync($"f{i}", default)));
        }
    }
}
