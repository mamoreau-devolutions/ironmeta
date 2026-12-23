using System.Collections.Concurrent;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Sftp;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The SFTP client against <see cref="SftpServer"/>, and against servers scripted per test.</summary>
public class SftpClientTests
{
    private const int MaxRead = 1000;

    /// <summary>Short reads, short listings, one extension, and the answers of a batch in the opposite order.</summary>
    private static SftpServer Awkward(MemoryFileSystem? files = null) => new(files ?? new MemoryFileSystem
    {
        MaxRead = MaxRead,
        DirectoryBatch = 2,
    })
    {
        Extensions = [SftpExtensions.PosixRename],
    };

    internal static async Task ServeAsync(Stream stream, SftpServer server, bool reverses = true)
    {
        using (server)
        {
            await using (stream)
            {
                var buffer = new byte[64 * 1024];
                try
                {
                    while (true)
                    {
                        var replies = new List<byte[]>();
                        while (server.TryTakeReply(out var reply))
                        {
                            replies.Add(reply);
                        }

                        foreach (var reply in reverses ? replies.AsEnumerable().Reverse() : replies)
                        {
                            await stream.WriteAsync(reply);
                        }

                        var count = await stream.ReadAsync(buffer);
                        if (count == 0)
                        {
                            return;
                        }

                        server.Receive(buffer.AsSpan(0, count));
                    }
                }
                catch (IOException)
                {
                }
            }
        }
    }

    private static Task<SftpClient> ConnectAsync(SftpServer server)
    {
        var (client, stream) = DuplexStream.Create();
        _ = Task.Run(() => ServeAsync(stream, server));
        return SftpClient.ConnectAsync(client);
    }

    private static byte[] Pattern(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i * 7 % 251))];

    private static async Task FailsAsync(SftpStatus status, Func<Task> action)
    {
        var error = await Assert.ThrowsAsync<SshException>(action);
        Assert.Equal((SshError.Sftp, status), (error.Error, error.SftpStatus));
    }

    [Fact]
    public async Task VersionAndExtensions()
    {
        await using var client = await ConnectAsync(Awkward());
        Assert.Equal(3u, client.Version);
        Assert.Equal([(SftpExtensions.PosixRename, "1")], client.Extensions);
        Assert.Equal("/", await client.GetRealPathAsync("."));
        await client.WriteFileAsync("/a", "a"u8.ToArray());
        await client.WriteFileAsync("/b", "b"u8.ToArray());
        await FailsAsync(SftpStatus.Failure, () => client.RenameAsync("/a", "/b"));
        await client.RenameAsync("/a", "/b", overwrite: true);
        Assert.Equal("a"u8.ToArray(), await client.ReadFileAsync("/b"));
        await FailsAsync(SftpStatus.OpUnsupported, () => client.CreateHardLinkAsync("/b", "/c"));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(32 * 1024)]
    [InlineData((700 * 1024) + 123)]
    public async Task RoundTripWithShortReads(int length)
    {
        var files = new MemoryFileSystem { MaxRead = MaxRead };
        await using var client = await ConnectAsync(Awkward(files));
        var data = Pattern(length);
        var (sent, received) = (new List<long>(), new List<long>());
        await client.UploadAsync(new MemoryStream(data), "/big", new Progress(sent));
        Assert.Equal(data, ((MemoryNode.File)files.Find("/big")!).Contents.ToArray());
        Assert.Equal((ulong)length, (await client.GetAttributesAsync("/big")).Size);
        using var copy = new MemoryStream();
        await client.DownloadAsync("/big", copy, new Progress(received));
        Assert.Equal(data, copy.ToArray());
        foreach (var steps in new[] { sent, received })
        {
            Assert.Equal(steps.Order(), steps);
            Assert.Equal(length, steps.LastOrDefault());
        }

        using var file = await client.OpenAsync("/big", SftpOpenFlags.Read);
        Assert.Equal(0, await file.ReadAsync(length, new byte[10]));
        var buffer = new byte[4096];
        var count = await file.ReadAsync(length / 2, buffer);
        Assert.Equal(Math.Min(MaxRead, length - (length / 2)), count);
        Assert.Equal(data.AsSpan(length / 2, count), buffer.AsSpan(0, count));
    }

    [Fact]
    public async Task OffsetsAndErrors()
    {
        await using var client = await ConnectAsync(Awkward());
        using (var file = await client.OpenAsync("/f", SftpOpenFlags.Write | SftpOpenFlags.Create | SftpOpenFlags.Truncate))
        {
            await file.WriteAsync(0, "hello world"u8.ToArray());
            await file.WriteAsync(6, "WORLD"u8.ToArray());
            await FailsAsync(SftpStatus.PermissionDenied, () => file.ReadAsync(0, new byte[5]));
            await file.CloseAsync();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => file.WriteAsync(0, new byte[1]));
        }

        Assert.Equal("hello WORLD"u8.ToArray(), await client.ReadFileAsync("/f"));
        await FailsAsync(SftpStatus.NoSuchFile, () => client.ReadFileAsync("/missing"));
        await FailsAsync(SftpStatus.NoSuchFile, () => client.DeleteFileAsync("/missing"));
        await FailsAsync(SftpStatus.NoSuchFile, () => client.GetAttributesAsync("/missing"));
        await FailsAsync(
            SftpStatus.Failure,
            () => client.OpenAsync("/f", SftpOpenFlags.Write | SftpOpenFlags.Create | SftpOpenFlags.Exclusive));
        await client.SetAttributesAsync("/f", new SftpAttributes { Size = 5 });
        Assert.Equal("hello"u8.ToArray(), await client.ReadFileAsync("/f"));
    }

    [Fact]
    public async Task DirectoriesLinksAndRenames()
    {
        await using var client = await ConnectAsync(Awkward());
        await client.CreateDirectoryAsync("/d");
        await FailsAsync(SftpStatus.Failure, () => client.CreateDirectoryAsync("/d"));
        string[] names = ["a", "b", "c", "d", "e"];
        foreach (var name in names)
        {
            await client.WriteFileAsync($"/d/{name}", System.Text.Encoding.UTF8.GetBytes(name));
        }

        Assert.Equal(names, (await client.ListDirectoryAsync("/d")).Select(entry => entry.FileName).Order());
        Assert.True((await client.GetAttributesAsync("/d")).IsDirectory);
        await FailsAsync(SftpStatus.Failure, () => client.DeleteDirectoryAsync("/d"));

        await client.CreateSymbolicLinkAsync("/link", "/d/a");
        Assert.Equal("/d/a", await client.ReadLinkAsync("/link"));
        Assert.True((await client.GetLinkAttributesAsync("/link")).IsSymbolicLink);
        Assert.True((await client.GetAttributesAsync("/link")).IsRegularFile);
        Assert.Equal("a"u8.ToArray(), await client.ReadFileAsync("/link"));

        await client.RenameAsync("/d/b", "/moved");
        Assert.Equal("b"u8.ToArray(), await client.ReadFileAsync("/moved"));
        foreach (var name in names.Where(name => name != "b"))
        {
            await client.DeleteFileAsync($"/d/{name}");
        }

        await client.DeleteDirectoryAsync("/d");
        await FailsAsync(SftpStatus.NoSuchFile, () => client.ListDirectoryAsync("/d"));
    }

    [Fact]
    public async Task EveryExtension()
    {
        var files = new MemoryFileSystem();
        await using var client = await ConnectAsync(new SftpServer(files));
        Assert.All(SftpExtensions.All, name => Assert.True(client.HasExtension(name)));
        await client.WriteFileAsync("/a", "data"u8.ToArray());
        await client.CreateHardLinkAsync("/a", "/b");
        Assert.Equal("data"u8.ToArray(), await client.ReadFileAsync("/b"));

        var content = Pattern(200_000);
        await client.WriteFileAsync("/big", content);
        using var source = await client.OpenAsync("/big", SftpOpenFlags.Read | SftpOpenFlags.Write);
        using var target = await client.OpenAsync("/copy", SftpOpenFlags.Write | SftpOpenFlags.Create);
        await client.CopyDataAsync(source, 0, 0, target, 0);
        Assert.Equal(content, await client.ReadFileAsync("/copy"));

        // Within one file, and overlapping, which is refused.
        await client.CopyDataAsync(source, 0, 10, source, 200_000);
        await FailsAsync(SftpStatus.Failure, () => client.CopyDataAsync(source, 0, 100, source, 50));
        Assert.Equal((byte[])[.. content, .. content[..10]], await client.ReadFileAsync("/big"));

        // More than there is.
        await FailsAsync(SftpStatus.Eof, () => client.CopyDataAsync(source, 200_005, 10, target, 0));

        await source.FlushAsync();
        Assert.Equal(4096u, (await source.GetStatisticsAsync()).BlockSize);
        Assert.Equal(200_010u, (await source.GetAttributesAsync()).Size);
        await source.SetAttributesAsync(new SftpAttributes { Size = 3 });
        Assert.Equal(content[..3], await client.ReadFileAsync("/big"));
        var statistics = await client.GetStatisticsAsync("/");
        Assert.True(statistics.BlocksFree < statistics.Blocks);
        await FailsAsync(SftpStatus.NoSuchFile, () => client.GetStatisticsAsync("/missing"));
        Assert.Equal("/home/alice", await client.GetHomeDirectoryAsync("alice"));
        Assert.Equal("/home/user/x", await client.ExpandPathAsync("~/x"));
        Assert.True((await client.GetLimitsAsync()).MaxReadLength > 0);
        await client.SetAttributesAsync("/a", new SftpAttributes { Permissions = 0x180 }, followLink: false);
    }

    [Fact]
    public async Task ConcurrentRequests()
    {
        await using var client = await ConnectAsync(Awkward());
        await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Task.Run(async () =>
        {
            var data = Pattern((40 * 1024) + (i * 1000));
            await client.WriteFileAsync($"/file-{i}", data);
            Assert.Equal(data, await client.ReadFileAsync($"/file-{i}"));
        }))).WaitAsync(ClientFixture.Limit);
    }

    [Fact]
    public async Task OverAnSshChannel()
    {
        await using var ssh = await SshClient.ConnectAsync(
            ClientFixture.Serve(subsystems: (name, stream) =>
            {
                if (name != "sftp")
                {
                    return false;
                }

                _ = Task.Run(() => ServeAsync(stream, Awkward()));
                return true;
            }),
            ClientFixture.Options());
        var data = Pattern(3_000_000);
        await using (var client = await ssh.OpenSftpAsync())
        {
            await client.WriteFileAsync("/big", data).WaitAsync(ClientFixture.Limit);
            Assert.Equal(data, await client.ReadFileAsync("/big").WaitAsync(ClientFixture.Limit));
            await using var second = await ssh.OpenSftpAsync();
            await FailsAsync(SftpStatus.NoSuchFile, () => second.GetAttributesAsync("/big"));
            second.Dispose();
            var closed = await Assert.ThrowsAsync<SshException>(() => second.GetAttributesAsync("/big"));
            Assert.Equal(SshError.ChannelClosed, closed.Error);
        }

        // An unknown subsystem is accepted, then exits with 127.
        using (var channel = await ssh.StartSubsystemAsync("nope"))
        {
            Assert.Equal(127u, (await channel.WaitForExitAsync()).Status);
        }

        // Losing the connection is not an error of SFTP.
        await using var last = await ssh.OpenSftpAsync();
        ssh.Dispose();
        var error = await Assert.ThrowsAsync<SshException>(() => last.GetAttributesAsync("/big"));
        Assert.Equal(SshError.Closed, error.Error);
    }

    [Fact]
    public async Task ALocalDirectory()
    {
        var root = Directory.CreateTempSubdirectory("ironssh-sftp");
        try
        {
            await File.WriteAllTextAsync(Path.Combine(root.FullName, "existing"), "on disk");
            await using var client = await ConnectAsync(new SftpServer(new LocalFileSystem(root.FullName)));
            Assert.Equal("on disk"u8.ToArray(), await client.ReadFileAsync("/../../existing"));
            var data = Pattern(500_000);
            await client.CreateDirectoryAsync("/dir");
            await client.WriteFileAsync("/dir/big", data);
            Assert.Equal(data, await File.ReadAllBytesAsync(Path.Combine(root.FullName, "dir", "big")));
            Assert.Equal(data, await client.ReadFileAsync("/dir/big"));
            Assert.Equal("big", Assert.Single(await client.ListDirectoryAsync("/dir")).FileName);
            await client.RenameAsync("/dir/big", "/moved", overwrite: true);
            await client.DeleteFileAsync("/moved");
            await client.DeleteDirectoryAsync("/dir");
        }
        finally
        {
            root.Delete(true);
        }
    }

    // ---- Servers that a client should never meet ----

    /// <summary>Answers each request as told; the requests are passed on.</summary>
    private static (DuplexStream Stream, BlockingCollection<SftpRequest> Requests) Script(
        Func<SftpRequest, SftpResponse?> answer)
    {
        var (client, stream) = DuplexStream.Create(1 << 20);
        var requests = new BlockingCollection<SftpRequest>();
        _ = Task.Run(async () =>
        {
            await using (stream)
            {
                var reader = new SftpPacketReader();
                var buffer = new byte[64 * 1024];
                var isStarted = false;
                try
                {
                    while (true)
                    {
                        while (reader.TryRead(out var packet))
                        {
                            if (!isStarted)
                            {
                                isStarted = true;
                                await stream.WriteAsync(SftpHello.Init.EncodePacket(SftpPacketType.Version));
                                continue;
                            }

                            var (id, request) = SftpRequest.DecodePacket(packet);
                            var response = answer(request);
                            requests.Add(request);
                            if (response is null)
                            {
                                return;
                            }

                            await stream.WriteAsync(response.EncodePacket(id));
                        }

                        var count = await stream.ReadAsync(buffer);
                        if (count == 0)
                        {
                            return;
                        }

                        reader.Push(buffer.AsSpan(0, count));
                    }
                }
                catch (IOException)
                {
                }
                finally
                {
                    requests.CompleteAdding();
                }
            }
        });
        return (client, requests);
    }

    private static readonly SftpResponse Ok = new SftpResponse.Status(SftpStatus.Ok);

    [Fact]
    public async Task TheServerEndingFailsWhatWaits()
    {
        var (stream, _) = Script(_ => null);
        await using var client = await SftpClient.ConnectAsync(stream);
        for (var i = 0; i < 2; i++)
        {
            var error = await Assert.ThrowsAsync<SshException>(
                () => client.GetAttributesAsync("/x").WaitAsync(ClientFixture.Limit));
            Assert.Null(error.SftpStatus);
        }
    }

    /// <summary>Rust, round 2: a read answered without data nor end was sent again forever.</summary>
    [Fact]
    public async Task AnEmptyReadIsAnError()
    {
        var (stream, _) = Script(request => request switch
        {
            SftpRequest.Open => new SftpResponse.Handle("h"u8.ToArray()),
            SftpRequest.Read => new SftpResponse.Data([]),
            _ => Ok,
        });
        await using var client = await SftpClient.ConnectAsync(stream);
        var error = await Assert.ThrowsAsync<SshException>(() => client.ReadFileAsync("/f").WaitAsync(ClientFixture.Limit));
        Assert.Null(error.SftpStatus);
    }

    /// <summary>
    /// Rust, round 5: names with a slash went to the caller, who may join them to a local directory. Round 20: an empty one,
    /// joined to its directory, is that directory again, so that a walk never ended.
    /// </summary>
    [Theory]
    [InlineData("../.profile")]
    [InlineData("")]
    public async Task ABadListing(string name)
    {
        var (stream, requests) = Script(request => request switch
        {
            SftpRequest.Opendir => new SftpResponse.Handle("d"u8.ToArray()),
            SftpRequest.Readdir => new SftpResponse.Name([new SftpName(name, "", SftpAttributes.None)]),
            _ => Ok,
        });
        await using var client = await SftpClient.ConnectAsync(stream);
        var error = await Assert.ThrowsAsync<SshException>(
            () => client.ListDirectoryAsync("/").WaitAsync(ClientFixture.Limit));
        Assert.Null(error.SftpStatus);

        // The end of the connection may overtake what nobody waits for.
        using var limit = new CancellationTokenSource(ClientFixture.Limit);
        Assert.Contains(requests.GetConsumingEnumerable(limit.Token), request => request is SftpRequest.Close);
    }

    /// <summary>
    /// Round 13 bug: a server that ends a listing with an answer without names, which OpenSSH's client accepts, was an error.
    /// </summary>
    [Fact]
    public async Task AnAnswerWithoutNamesEndsAListing()
    {
        var isListed = false;
        var (stream, _) = Script(request =>
        {
            switch (request)
            {
                case SftpRequest.Opendir:
                    return new SftpResponse.Handle("d"u8.ToArray());
                case SftpRequest.Readdir:
                    var names = isListed ? [] : new[] { new SftpName("a", "", SftpAttributes.None) };
                    isListed = true;
                    return new SftpResponse.Name(names);
                default:
                    return Ok;
            }
        });
        await using var client = await SftpClient.ConnectAsync(stream);
        var entries = await client.ListDirectoryAsync("/").WaitAsync(ClientFixture.Limit);
        Assert.Equal("a", Assert.Single(entries).FileName);
    }

    /// <summary>Rust, round 5: the handle of an opening given up stayed open on the server.</summary>
    [Fact]
    public async Task TheHandleOfAnOpeningGivenUpIsClosed()
    {
        using var answering = new ManualResetEventSlim();
        var (stream, requests) = Script(request =>
        {
            if (request is SftpRequest.Open)
            {
                answering.Wait(ClientFixture.Limit);
                return new SftpResponse.Handle("lost"u8.ToArray());
            }

            return Ok;
        });
        await using var client = await SftpClient.ConnectAsync(stream);
        using var source = new CancellationTokenSource();
        var opening = client.OpenAsync("/f", SftpOpenFlags.Read, null, source.Token);
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening);
        answering.Set();
        await Task.Run(() =>
        {
            Assert.IsType<SftpRequest.Open>(requests.Take());
            Assert.True(requests.TryTake(out var next, ClientFixture.Limit));
            Assert.Equal("lost"u8.ToArray(), Assert.IsType<SftpRequest.Close>(next).Handle);
        });
    }

    /// <summary>
    /// A file whose closing was cancelled before it began stayed open on the server: disposing of it did nothing more either. A
    /// transfer cancelled by its last progress report ended like that.
    /// </summary>
    [Fact]
    public async Task ACancelledCloseClosesTheFileAllTheSame()
    {
        var (stream, requests) = Script(request => request is SftpRequest.Open ? new SftpResponse.Handle("f"u8.ToArray()) : Ok);
        await using var client = await SftpClient.ConnectAsync(stream);
        using (var file = await client.OpenAsync("/f", SftpOpenFlags.Read))
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => file.CloseAsync(new CancellationToken(true)));
        }

        await Task.Run(() =>
        {
            Assert.IsType<SftpRequest.Open>(requests.Take());
            Assert.True(requests.TryTake(out var next, ClientFixture.Limit), "nothing closes the file");
            Assert.Equal("f"u8.ToArray(), Assert.IsType<SftpRequest.Close>(next).Handle);
        });
    }

    /// <summary>A copy that the caller cancelled failed with a token of the copy, which the caller does not know.</summary>
    [Fact]
    public async Task ACancelledCopyFailsWithTheTokenOfTheCaller()
    {
        using var answering = new ManualResetEventSlim();
        var (stream, _) = Script(request =>
        {
            if (request is SftpRequest.Read)
            {
                answering.Wait(ClientFixture.Limit);
            }

            return request is SftpRequest.Open ? new SftpResponse.Handle("f"u8.ToArray()) : Ok;
        });
        await using var client = await SftpClient.ConnectAsync(stream);
        using var file = await client.OpenAsync("/f", SftpOpenFlags.Read);
        using var source = new CancellationTokenSource();
        var copying = file.CopyToAsync(Stream.Null, null, source.Token);
        await source.CancelAsync();
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => copying);
        answering.Set();
        Assert.Equal(source.Token, error.CancellationToken);
    }

    /// <summary>A stream that fails to close failed tasks that no one waits for, which .NET reports to the application.</summary>
    [Fact]
    public async Task AStreamThatFailsToCloseIsNobodysError()
    {
        var unobserved = 0;
        void OnUnobserved(object? sender, UnobservedTaskExceptionEventArgs e) =>
            unobserved += e.Exception.InnerExceptions.Any(error => error.Message == FailsToClose.Reason) ? 1 : 0;

        TaskScheduler.UnobservedTaskException += OnUnobserved;
        try
        {
            await CloseAsync();
            for (var i = 0; i < 10; i++)
            {
                await Task.Delay(10);
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= OnUnobserved;
        }

        Assert.Equal(0, unobserved);

        // Of its own, so that nothing keeps the tasks.
        static async Task CloseAsync()
        {
            var (stream, _) = Script(_ => Ok);
            var closing = new FailsToClose(stream);
            await using (await SftpClient.ConnectAsync(closing))
            {
            }

            await closing.Closed.WaitAsync(ClientFixture.Limit);
        }
    }

    private sealed class FailsToClose(Stream inner) : StubbornStream(inner)
    {
        public const string Reason = "it does not close";

        private readonly Stream _inner = inner;
        private readonly TaskCompletionSource _closed = Connection.CreateSource();
        private int _calls;

        /// <summary>Completes once both the reader's end and the writer closed the stream.</summary>
        public Task Closed => _closed.Task;

        public override async ValueTask DisposeAsync()
        {
            await _inner.DisposeAsync();
            if (Interlocked.Increment(ref _calls) == 2)
            {
                _closed.SetResult();
            }

            throw new IOException(Reason);
        }
    }

    /// <summary>Rust, round 5: after a write failed, as with a full disk, the rest was still sent.</summary>
    [Fact]
    public async Task AFailedWriteStopsTheOthers()
    {
        var (stream, requests) = Script(request => request switch
        {
            SftpRequest.Open => new SftpResponse.Handle("f"u8.ToArray()),
            SftpRequest.Write => new SftpResponse.Status(SftpStatus.Failure, "no space left"),
            _ => Ok,
        });
        await using (var client = await SftpClient.ConnectAsync(stream))
        {
            var error = await Assert.ThrowsAsync<SshException>(
                () => client.WriteFileAsync("/f", new byte[200 * 32 * 1024]).WaitAsync(ClientFixture.Limit));
            Assert.Contains("no space left", error.Message);
        }

        Assert.InRange(await Task.Run(() => requests.GetConsumingEnumerable().Count(r => r is SftpRequest.Write)), 1, 40);
    }

    /// <summary>Rust, round 5: over a buffered stream, the requests did not leave.</summary>
    [Fact]
    public async Task RequestsLeaveABufferedStream()
    {
        var (stream, _) = Script(_ => Ok);
        await using var client = await SftpClient.ConnectAsync(new UntilFlushed(stream))
            .WaitAsync(ClientFixture.Limit);
        await client.DeleteFileAsync("/f").WaitAsync(ClientFixture.Limit);
    }

    /// <summary>
    /// Keeps what is written until a flush. (<see cref="BufferedStream"/> does one operation at a time: a pending read stops its
    /// writes.)
    /// </summary>
    private sealed class UntilFlushed(Stream inner) : Stream
    {
        private readonly MemoryStream _written = new();

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _written.WriteAsync(buffer, cancellationToken);

        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            var data = _written.ToArray();
            _written.SetLength(0);
            await inner.WriteAsync(data, cancellationToken);
        }

        public override void Flush() => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing) => inner.Dispose();
    }

    /// <summary>Reports at once, in order.</summary>
    private sealed class Progress(List<long> steps) : IProgress<long>
    {
        public void Report(long value) => steps.Add(value);
    }
}
