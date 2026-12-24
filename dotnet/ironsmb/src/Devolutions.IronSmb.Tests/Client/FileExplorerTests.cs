using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using static Devolutions.IronSmb.Tests.Client.FileTests;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>
/// What a file explorer needs, made of the public API only: folders that are copied there and back, with progress,
/// conflicts and cancellation, over one connection.
/// </summary>
public class FileExplorerTests
{
    private const int Chunk = 1024 * 1024;

    /// <summary>The port also counts when the host is a name, and the defaults are enough.</summary>
    [Fact]
    public async Task AHostNameWithAPort()
    {
        await using var server = LocalServer.Start();
        await using var client = await SmbClient.ConnectAsync(
            "localhost", new SmbClientOptions { Port = server.Address.Port, Connector = TestNetwork.Instance });
        Assert.Equal(TimeSpan.FromMinutes(1), client.RequestTimeout);
        var session = await client.AuthenticateAsync(
            new SmbCredential(new NetworkCredential(TestServer.User, TestServer.Password, "ANYWHERE")));
        Assert.Contains(await session.ListSharesAsync(), share => share.Name == TestServer.Share);
    }

    [Fact]
    public async Task AFolderGoesThereAndBack()
    {
        await using var server = LocalServer.Start();
        var tree = await server.ConnectTreeAsync();
        var files = new Dictionary<string, byte[]>
        {
            ["empty.txt"] = [],
            ["one.txt"] = "1"u8.ToArray(),
            ["Été/日本語.bin"] = TestData.Pattern(5000, 1),
            ["deep/er/still/big.bin"] = TestData.Pattern((3 * Chunk) + 1, 2),
        };
        var source = Directory.CreateTempSubdirectory("ironsmb");
        var target = Directory.CreateTempSubdirectory("ironsmb");
        try
        {
            foreach (var (name, data) in files)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(source.FullName, name))!);
                await File.WriteAllBytesAsync(Path.Combine(source.FullName, name), data);
            }

            var progress = new Counter();
            await UploadAsync(tree, source, "there", progress);
            Assert.Equal(files.Values.Sum(data => data.Length), progress.Total);

            // Listings give the length, not the size on the disk.
            var entries = await ToListAsync(tree.ListAsync("there"));
            Assert.Equal(1u, Assert.Single(entries, entry => entry.FileName == "one.txt").EndOfFile);
            Assert.True(Assert.Single(entries, entry => entry.FileName == "deep").IsDirectory);

            progress = new Counter();
            await DownloadAsync(tree, "there", target, progress);
            Assert.Equal(files.Values.Sum(data => data.Length), progress.Total);
            foreach (var (name, data) in files)
            {
                Same(data, await File.ReadAllBytesAsync(Path.Combine(target.FullName, name)));
            }

            await DeleteAsync(tree, "there");
            Assert.False(await tree.ExistsAsync("there"));
        }
        finally
        {
            source.Delete(true);
            target.Delete(true);
        }
    }

    /// <summary>A file that is there is seen without a race, and keeps its content until the user decides.</summary>
    [Fact]
    public async Task Conflicts()
    {
        await using var server = LocalServer.Start();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("taken.txt", "old"u8.ToArray());
        await FailsAsync(
            NtStatus.ObjectNameCollision,
            () => tree.OpenStreamAsync("taken.txt", FileMode.CreateNew, FileAccess.Write));
        Assert.Equal("old"u8.ToArray(), await tree.ReadAllBytesAsync("taken.txt"));
        await using (var stream = await tree.OpenStreamAsync("taken.txt", FileMode.Create, FileAccess.Write))
        {
            await stream.WriteAsync("new"u8.ToArray());
        }

        Assert.Equal("new"u8.ToArray(), await tree.ReadAllBytesAsync("taken.txt"));
    }

    /// <summary>
    /// A transfer holds a few blocks in memory, whatever the size of the file, and stops at once when cancelled: the
    /// session goes on, and what was written can be deleted.
    /// </summary>
    [Fact]
    public async Task TransfersAreStreamedAndCancelled()
    {
        await using var server = LocalServer.Start();
        var tree = await server.ConnectTreeAsync();
        using var cancel = new CancellationTokenSource();
        await using (var file = await tree.OpenAsync(
            "endless.bin", SmbOpenOptions.Create(FileMode.CreateNew, FileAccess.Write)))
        {
            using var endless = new Endless();
            var progress = new Counter(written =>
            {
                Assert.InRange(endless.Position - written, 0, 9 * Chunk);
                if (written >= 32 * Chunk)
                {
                    cancel.Cancel();
                }
            });
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => file.CopyFromAsync(endless, progress: progress, cancellationToken: cancel.Token)
                    .WaitAsync(TestServer.Patience));
        }

        Assert.True((await tree.GetMetadataAsync("endless.bin")).Length >= 32 * Chunk);
        await tree.DeleteFileAsync("endless.bin");
    }

    /// <summary>Browsing goes on during a transfer, over the only connection.</summary>
    [Fact]
    public async Task OneConnectionIsEnough()
    {
        await using var server = LocalServer.Start();
        var connector = new CountingConnector();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = connector });
        using var cancel = new CancellationTokenSource();
        await using var file = await tree.OpenAsync(
            "busy.bin", SmbOpenOptions.Create(FileMode.CreateNew, FileAccess.Write));
        using var endless = new Endless(length: 1024L * Chunk);
        var started = new TaskCompletionSource();
        var transfer = file.CopyFromAsync(
            endless, progress: new Counter(_ => started.TrySetResult()), cancellationToken: cancel.Token);
        await started.Task.WaitAsync(TestServer.Patience);
        await tree.CreateDirectoryAsync("meanwhile");
        Assert.Equal(2, (await ToListAsync(tree.ListAsync(""))).Count);
        Assert.Contains(await tree.Session.ListSharesAsync(), share => share.Name == TestServer.Share);
        Assert.False(transfer.IsCompleted);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => transfer.WaitAsync(TestServer.Patience));
        Assert.Equal(1, connector.Count);
    }

    /// <summary>Operations fail clearly after the connection is lost, and the client connects again.</summary>
    [Fact]
    public async Task ALostConnection()
    {
        await using var server = LocalServer.Start();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("kept.txt", "kept"u8.ToArray());
        tree.Session.Client.Dispose();
        await Assert.ThrowsAsync<SmbConnectionClosedException>(() => tree.ReadAllBytesAsync("kept.txt"));
        Assert.False(tree.Session.Client.IsConnected);

        await using var client = await tree.Session.Client.ReconnectAsync();
        var session = await tree.Session.ReestablishAsync(client);
        var again = await session.ConnectTreeAsync(TestServer.Share);
        Assert.Equal("kept"u8.ToArray(), await again.ReadAllBytesAsync("kept.txt"));
    }

    private static async Task UploadAsync(SmbTree tree, DirectoryInfo source, string path, Counter progress)
    {
        await tree.CreateDirectoryAsync(path);
        foreach (var directory in source.EnumerateDirectories())
        {
            await UploadAsync(tree, directory, $"{path}/{directory.Name}", progress);
        }

        foreach (var info in source.EnumerateFiles())
        {
            await using var from = info.OpenRead();
            await using var to = await tree.OpenAsync(
                $"{path}/{info.Name}", SmbOpenOptions.Create(FileMode.CreateNew, FileAccess.Write));
            await to.CopyFromAsync(from, progress: progress.Next());
        }
    }

    private static async Task DownloadAsync(SmbTree tree, string path, DirectoryInfo target, Counter progress)
    {
        await foreach (var entry in tree.ListAsync(path))
        {
            if (entry.IsDirectory)
            {
                await DownloadAsync(
                    tree, $"{path}/{entry.FileName}", target.CreateSubdirectory(entry.FileName), progress);
                continue;
            }

            await using var from = await tree.OpenAsync($"{path}/{entry.FileName}", SmbOpenOptions.Read);
            await using var to = File.Create(Path.Combine(target.FullName, entry.FileName));
            await from.CopyToAsync(to, progress: progress.Next());
        }
    }

    internal static async Task DeleteAsync(SmbTree tree, string path)
    {
        await foreach (var entry in tree.ListAsync(path))
        {
            var child = $"{path}/{entry.FileName}";

            // What a junction shows is not in this directory, and stays.
            var isLink = (entry.FileAttributes & FileAttributes.ReparsePoint) != 0;
            await (!entry.IsDirectory ? tree.DeleteFileAsync(child)
                : isLink ? tree.DeleteDirectoryAsync(child)
                : DeleteAsync(tree, child));
        }

        await tree.DeleteDirectoryAsync(path);
    }

    /// <summary>The progress of one file after another, told at once.</summary>
    private sealed class Counter(Action<long>? told = null) : IProgress<long>
    {
        private long _before;
        private long _current;

        public long Total => _before + _current;

        public Counter Next()
        {
            _before = Total;
            _current = 0;
            return this;
        }

        public void Report(long value)
        {
            _current = value;
            told?.Invoke(value);
        }
    }

    private sealed class CountingConnector : IStreamConnector
    {
        public int Count { get; private set; }

        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            Count++;
            return TestNetwork.Instance.ConnectAsync(host, port, cancellationToken);
        }
    }

    /// <summary>Zeros, as many as asked for.</summary>
    private sealed class Endless(long length = long.MaxValue) : Stream
    {
        private long _position;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => _position;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = (int)Math.Min(count, length - _position);
            _position += read;
            return read;
        }

        public override void Flush() => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
