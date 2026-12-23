using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Server;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>The client against a test server: dialects, signing, encryption, files and directories.</summary>
public abstract class FileTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : FileTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : FileTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    public static TheoryData<Dialect> AllDialects => [.. Dialects.All];

    [SkippableTheory]
    [MemberData(nameof(AllDialects))]
    public async Task EveryDialect(Dialect dialect)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(o => o.WithDialectRange(dialect, dialect));
        Assert.Equal(dialect, tree.Session.Client.Dialect);
        await ExerciseAsync(server, tree);
        await tree.DisconnectAsync();
        await tree.Session.LogoffAsync();
    }

    [SkippableTheory]
    [MemberData(nameof(AllDialects))]
    public async Task AccessControlLists(Dialect dialect)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(o => o.WithDialectRange(dialect, dialect));
        var list = Descriptors.WithList(1);
        await tree.WriteAllBytesAsync("a.txt", "content"u8.ToArray());
        await using (var file = await tree.OpenAsync(
            "a.txt", new() { Access = AccessMask.ReadControl | AccessMask.WriteDac | AccessMask.WriteOwner }))
        {
            var (owner, _) = Descriptors.PartsOf(await file.GetSecurityAsync());
            Assert.NotEmpty(owner);

            // The list changes, not the owner.
            await file.SetSecurityAsync(SecurityInformation.Dacl, list);
            Assert.Equal(list, (await file.GetSecurityAsync(SecurityInformation.Dacl)).ToArray());
            var (sameOwner, changed) = Descriptors.PartsOf(await file.GetSecurityAsync());
            Assert.Equal(owner, sameOwner);
            Assert.Equal(Descriptors.PartsOf(list).Dacl, changed);
            Assert.Empty(Descriptors.PartsOf(await file.GetSecurityAsync(SecurityInformation.Owner)).Dacl);

            // Too long for the first buffer; with 2.0.2, for any.
            await file.SetSecurityAsync(SecurityInformation.Dacl, Descriptors.WithList(3275));
            if (dialect == Dialect.Smb202)
            {
                await FailsAsync(NtStatus.BufferTooSmall, () => file.GetSecurityAsync());
            }
            else
            {
                Assert.True((await file.GetSecurityAsync()).Length > 65536);
            }

            await FailsAsync(
                NtStatus.InvalidParameter,
                () => file.SetSecurityAsync(SecurityInformation.Dacl, new byte[10]));
            await FailsAsync(
                NtStatus.InvalidParameter, () => file.SetSecurityAsync(SecurityInformation.Owner, list));
            await FailsAsync(NtStatus.AccessDenied, () => file.GetSecurityAsync(SecurityInformation.Sacl));
            await file.SetSecurityAsync(SecurityInformation.Dacl, list);
        }

        await using (var file = await tree.OpenAsync("a.txt", new() { Access = AccessMask.ReadControl }))
        {
            await FailsAsync(NtStatus.AccessDenied, () => file.SetSecurityAsync(SecurityInformation.Dacl, list));
        }

        // They follow a rename, and go with the file.
        await tree.RenameAsync("a.txt", "b.txt");
        Assert.Equal(list, await ListOfAsync("b.txt"));
        await tree.DeleteFileAsync("b.txt");
        await tree.WriteAllBytesAsync("b.txt", "content"u8.ToArray());
        Assert.NotEqual(list, await ListOfAsync("b.txt"));

        async Task<byte[]> ListOfAsync(string path)
        {
            await using var file = await tree.OpenAsync(path, new() { Access = AccessMask.ReadControl });
            return (await file.GetSecurityAsync(SecurityInformation.Dacl)).ToArray();
        }
    }

    [SkippableFact]
    public async Task HighestCommonDialectIsSelected()
    {
        await using var server = await StartAsync(
            new() { Minimum = Dialect.Smb21, Maximum = Dialect.Smb302 });
        Assert.Equal(Dialect.Smb302, (await server.ConnectAsync()).Dialect);
    }

    [SkippableFact]
    public async Task NoCommonDialect()
    {
        await using var server = await StartAsync(new() { Minimum = Dialect.Smb30 });
        await FailsAsync(
            NtStatus.NotSupported,
            () => server.ConnectAsync(o => o.WithDialectRange(Dialect.Smb202, Dialect.Smb21)));
    }

    [SkippableTheory]
    [InlineData(SigningAlgorithm.AesGmac)]
    [InlineData(SigningAlgorithm.AesCmac)]
    [InlineData(SigningAlgorithm.HmacSha256)]
    public async Task EverySigningAlgorithm(SigningAlgorithm algorithm)
    {
        await using var server = await StartAsync(
            new() { SigningAlgorithms = [algorithm], RequireSigning = true });
        var tree = await server.ConnectTreeAsync(o => o with { Encryption = EncryptionMode.Disabled });
        Assert.Equal(algorithm, tree.Session.Client.ConnectionInfo.SigningAlgorithm);
        Assert.True(tree.Session.Info.SigningRequired);
        await ExerciseAsync(server, tree);
    }

    [SkippableTheory]
    [MemberData(nameof(AllDialects))]
    public async Task SigningRequiredByTheServer(Dialect dialect)
    {
        await using var server = await StartAsync(new() { RequireSigning = true });
        var tree = await server.ConnectTreeAsync(
            o => o.WithDialectRange(dialect, dialect) with { Encryption = EncryptionMode.Disabled });
        Assert.True(tree.Session.Info.SigningRequired);
        await ExerciseAsync(server, tree);
    }

    /// <summary>Signs only what must be, as Windows clients do.</summary>
    [SkippableTheory]
    [MemberData(nameof(AllDialects))]
    public async Task UnsignedRequests(Dialect dialect)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(
            o => o.WithDialectRange(dialect, dialect) with { AlwaysSign = false });
        await ExerciseAsync(server, tree);
    }

    [SkippableTheory]
    [InlineData(Cipher.Aes128Gcm)]
    [InlineData(Cipher.Aes128Ccm)]
    [InlineData(Cipher.Aes256Gcm)]
    [InlineData(Cipher.Aes256Ccm)]
    public async Task EveryCipher(Cipher cipher)
    {
        await using var server = await StartAsync(new() { Ciphers = [cipher] });
        var tree = await server.ConnectTreeAsync(o => o with { Encryption = EncryptionMode.Required });
        Assert.Equal(cipher, tree.Session.Client.ConnectionInfo.Cipher);
        Assert.True(tree.Session.IsEncrypted);
        await ExerciseAsync(server, tree);
    }

    [SkippableTheory]
    [InlineData(Dialect.Smb30)]
    [InlineData(Dialect.Smb302)]
    public async Task EncryptionBefore311(Dialect dialect)
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync(
            o => o.WithDialectRange(dialect, dialect) with { Encryption = EncryptionMode.Required });
        Assert.Equal(Cipher.Aes128Ccm, tree.Session.Client.ConnectionInfo.Cipher);
        Assert.True(tree.IsEncrypted);
        await ExerciseAsync(server, tree);
    }

    [SkippableFact]
    public async Task ServerEncryptsSessions()
    {
        await using var server = await StartAsync(new() { EncryptSessions = true });
        var tree = await server.ConnectTreeAsync();
        Assert.True(tree.Session.IsEncrypted);
        await ExerciseAsync(server, tree);

        var old = await server.ConnectAsync(o => o.WithDialectRange(Dialect.Smb21, Dialect.Smb21));
        await FailsAsync(NtStatus.AccessDenied, () => old.AuthenticateAsync(TestServer.Credential));
    }

    [SkippableFact]
    public async Task EncryptedShare()
    {
        await using var server = await StartAsync(new()
        {
            Shares = [new(TestServer.Share), new("secret") { Encrypt = true }],
        });
        var session = await server.AuthenticateAsync();
        Assert.False(session.IsEncrypted);
        var plain = await session.ConnectTreeAsync(TestServer.Share);
        Assert.False(plain.IsEncrypted);
        var secret = await session.ConnectTreeAsync("secret");
        Assert.True(secret.IsEncrypted);
        await ExerciseAsync(server, secret);
        await ExerciseAsync(server, plain);

        var old = await server.AuthenticateAsync(o => o.WithDialectRange(Dialect.Smb21, Dialect.Smb21));
        await FailsAsync(NtStatus.AccessDenied, () => old.ConnectTreeAsync("secret"));
    }

    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LargeFile(bool largeMtu)
    {
        await using var server = await StartAsync(new() { LargeMtu = largeMtu });
        var tree = await server.ConnectTreeAsync();
        Assert.Equal(largeMtu, tree.Session.Client.ConnectionInfo.SupportsLargeMtu);
        var data = TestData.Pattern((largeMtu ? 24 : 2) * 1024 * 1024 + 12_345, 3);
        await tree.WriteAllBytesAsync("big.bin", data);
        Same(data, await File.ReadAllBytesAsync(server.PathOf("big.bin")));
        Same(data, await tree.ReadAllBytesAsync("big.bin"));

        // The same with streams, and progress.
        var progress = new Collected();
        await using (var target = await tree.OpenAsync(
            "copy.bin", SmbOpenOptions.Create(FileMode.Create, FileAccess.ReadWrite)))
        {
            using var source = new MemoryStream(data);
            Assert.Equal(data.Length, await target.CopyFromAsync(source, progress: progress));
            Assert.Equal(data.Length, progress.Values[^1]);
            Assert.True(progress.Values.Count > 2);
            using var back = new MemoryStream();
            await target.CopyToAsync(back, 100);
            Assert.True(data.AsSpan(100).SequenceEqual(back.ToArray()));
        }
    }

    /// <summary>
    /// A server may never let the client hold what its largest reads and writes cost: they shrink. A request that waits
    /// for something else (a watch here) gives no credits back, so nothing waits for its answer.
    /// </summary>
    [SkippableFact]
    public async Task FewCreditsMakeSmallRequests()
    {
        await using var server = await StartAsync(new() { MaxCredits = 4 });
        var tree = await server.ConnectTreeAsync();
        var data = TestData.Pattern(3_000_000, 5);
        async Task TransferAsync(string name)
        {
            await tree.WriteAllBytesAsync(name, data);
            Same(data, await tree.ReadAllBytesAsync(name));
            await using var file = await tree.OpenAsync(name, SmbOpenOptions.Read);
            Assert.NotEqual(0, (await file.ReadBlockAsync(0, 1 << 20)).Length);
        }

        await TransferAsync("a.bin");
        await using var watcher = await tree.WatchAsync("", CompletionFilter.Attributes, recursive: false);
        await TransferAsync("b.bin").WaitAsync(TestServer.Patience / 3);
    }

    [SkippableFact]
    public async Task LargeDirectoryListing()
    {
        const int Count = 1500;
        await using var server = await StartAsync();
        Directory.CreateDirectory(server.PathOf("many"));
        for (var i = 0; i < Count; i++)
        {
            await File.WriteAllTextAsync(server.PathOf($"many/file-with-a-longish-name-{i:D5}.txt"), "x");
        }

        var tree = await server.ConnectTreeAsync();
        var entries = await ToListAsync(tree.ListAsync("many"));
        Assert.Equal(Count, entries.Count);
        Assert.All(entries, e => Assert.True(e is { EndOfFile: 1, IsDirectory: false }));
        Assert.Equal(10, (await ToListAsync(tree.ListAsync("many", "*-0001?.txt"))).Count);
        await using var blind = await tree.OpenAsync("many", new SmbOpenOptions());
        await FailsAsync(NtStatus.AccessDenied, () => ToListAsync(blind.ListAsync()));

        // Leaving in the middle closes the directory.
        await foreach (var _ in tree.ListAsync("many"))
        {
            break;
        }

        await tree.RenameAsync("many", "renamed");
    }

    [SkippableFact]
    public async Task FileOperations()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using (var file = await tree.OpenAsync(
            "rw.bin", SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite)))
        {
            await file.WriteAsync(0, "hello world"u8.ToArray());
            await file.WriteAsync(6, "there"u8.ToArray());
            Assert.Equal("hello there", Encoding.UTF8.GetString((await file.ReadBlockAsync(0, 100)).Span));
            Assert.Equal("the", Encoding.UTF8.GetString((await file.ReadBlockAsync(6, 3)).Span));
            Assert.True((await file.ReadBlockAsync(1000, 10)).IsEmpty);
            await file.SetLengthAsync(5);
            Assert.Equal(5u, (await file.GetMetadataAsync()).Length);
            await file.FlushAsync();
        }

        Assert.Equal("hello", await File.ReadAllTextAsync(server.PathOf("rw.bin")));

        await tree.WriteAllBytesAsync("other.bin", "other"u8.ToArray());
        await FailsAsync(NtStatus.ObjectNameCollision, () => tree.RenameAsync("rw.bin", "other.bin"));
        await tree.RenameAsync("rw.bin", "other.bin", replaceIfExists: true);
        Assert.Equal("hello", Encoding.UTF8.GetString(await tree.ReadAllBytesAsync("other.bin")));
        Assert.False(await tree.ExistsAsync("rw.bin"));

        await tree.CreateDirectoriesAsync("a/b/c");
        await tree.CreateDirectoriesAsync("a/b/c");
        await tree.RenameAsync("other.bin", "a/b/c/moved.bin");
        await tree.RenameAsync("a/b", "a/renamed");
        Assert.True(File.Exists(server.PathOf("a/renamed/c/moved.bin")));

        await FailsAsync(NtStatus.DirectoryNotEmpty, () => tree.DeleteDirectoryAsync("a"));
        Assert.True((await FailsAsync(NtStatus.ObjectNameNotFound, () => tree.ReadAllBytesAsync("no.txt"))).IsNotFound);
        await FailsAsync(NtStatus.ObjectPathNotFound, () => tree.ReadAllBytesAsync("no/file.txt"));
        await FailsAsync(NtStatus.ObjectNameCollision, () => tree.CreateDirectoryAsync("a"));
        await FailsAsync(NtStatus.FileIsADirectory, () => tree.ReadAllBytesAsync("a"));

        await using (var file = await tree.OpenAsync(
            "a/renamed/c/moved.bin", new SmbOpenOptions { Access = AccessMask.Delete }))
        {
            await file.SetDeleteOnCloseAsync(true);
            await file.CloseAsync();
            Assert.False(File.Exists(server.PathOf("a/renamed/c/moved.bin")));
            await Assert.ThrowsAsync<ObjectDisposedException>(() => file.GetMetadataAsync());
        }

        var volume = await tree.GetVolumeSizeAsync();
        Assert.True(volume.TotalBytes > volume.AvailableBytes);
    }

    /// <summary>A copy onto itself is refused, and what a server cannot copy does not empty the target.</summary>
    [SkippableFact]
    public async Task CopiesThatFailLeaveTheFiles()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("a.txt", "kept"u8.ToArray());
        await tree.WriteAllBytesAsync("b.txt", "too"u8.ToArray());
        await Assert.ThrowsAsync<SmbStatusException>(
            () => tree.CopyFileAsync("a.txt", "./a.txt", replaceIfExists: true));
        Assert.Equal("kept"u8.ToArray(), await tree.ReadAllBytesAsync("a.txt"));
        try
        {
            await tree.CopyFileAsync("a.txt", "b.txt", replaceIfExists: true);
            Assert.Equal("kept"u8.ToArray(), await tree.ReadAllBytesAsync("b.txt"));
        }
        catch (SmbStatusException)
        {
            // This server does not copy.
            Assert.Equal("too"u8.ToArray(), await tree.ReadAllBytesAsync("b.txt"));
        }
    }

    /// <summary>What is deleted or renamed is the link itself, as Windows clients do, not what it leads to.</summary>
    [SkippableFact]
    public async Task LinksAreNotFollowedToDeleteThem()
    {
        await using var server = await StartAsync();
        var opens = new ConcurrentQueue<CreateOptions>();
        var relay = new RelayConnector
        {
            OnRequest = frame =>
            {
                if (Header.Decode(frame).Command == Command.Create)
                {
                    // CreateOptions ([MS-SMB2] 2.2.13).
                    opens.Enqueue((CreateOptions)BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(Header.Size + 40)));
                }

                return true;
            },
        };
        var tree = await server.ConnectTreeAsync(o => o with { Connector = relay });
        await tree.CreateDirectoryAsync("dir");
        await tree.WriteAllBytesAsync("a.txt", "a"u8.ToArray());
        opens.Clear();
        await tree.RenameAsync("a.txt", "b.txt");
        await tree.DeleteFileAsync("b.txt");
        await tree.DeleteDirectoryAsync("dir");
        Assert.Equal(3, opens.Count);
        Assert.All(opens, options => Assert.True((options & CreateOptions.OpenReparsePoint) != 0));
    }

    [SkippableFact]
    public async Task TimesAndAttributes()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("dated.txt", "x"u8.ToArray());
        var written = new DateTimeOffset(2020, 2, 29, 12, 30, 0, TimeSpan.Zero);
        await tree.SetMetadataAsync("dated.txt", lastWriteTime: written, attributes: FileAttributes.ReadOnly);
        var metadata = await tree.GetMetadataAsync("dated.txt");
        Assert.Equal(FileTime.FromDateTimeOffset(written), metadata.LastWriteTime);
        Assert.True((metadata.Attributes & FileAttributes.ReadOnly) != 0);
        await FailsAsync(NtStatus.CannotDelete, () => tree.DeleteFileAsync("dated.txt"));
        await tree.SetMetadataAsync("dated.txt", attributes: 0);
        Assert.Equal(FileTime.FromDateTimeOffset(written), (await tree.GetMetadataAsync("dated.txt")).LastWriteTime);
        await tree.DeleteFileAsync("dated.txt");
    }

    [SkippableFact]
    public async Task Streams()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var data = TestData.Pattern(300_000, 9);
        await using (var stream = await tree.OpenStreamAsync("s.bin", FileMode.CreateNew, FileAccess.ReadWrite))
        {
            await stream.WriteAsync(data);
            Assert.Equal(data.Length, stream.Length);
            Assert.Equal(data.Length, stream.Position);
            stream.Seek(-10, SeekOrigin.End);
            var end = new byte[20];
            var read = await stream.ReadAsync(end);
            Assert.Equal(10, read);
            Assert.Equal(data[^10..], end[..10]);
            read = await stream.ReadAsync(end);
            Assert.Equal(0, read);
            stream.Position = 1000;
            using var rest = new MemoryStream();
            await stream.CopyToAsync(rest);
            Assert.Equal(data[1000..], rest.ToArray());
            Assert.Equal(data.Length, stream.Position);
            await stream.SetLengthAsync(1000);
            Assert.Equal(1000, stream.Position);
            await stream.FlushAsync();
            Assert.Throws<NotSupportedException>(() => stream.Read(end, 0, 1));
            await stream.CloseAsync();
            Assert.False(stream.CanRead);
        }

        await using (var stream = await tree.OpenStreamAsync("s.bin", FileMode.Append, FileAccess.Write))
        {
            await stream.WriteAsync("tail"u8.ToArray());
            await Assert.ThrowsAsync<NotSupportedException>(() => stream.ReadExactlyAsync(new byte[1]).AsTask());
        }

        var expected = data[..1000].Concat("tail"u8.ToArray());
        Assert.Equal(expected, await File.ReadAllBytesAsync(server.PathOf("s.bin")));
    }

    [SkippableFact]
    public async Task ConcurrentRequests()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await Task.WhenAll(Enumerable.Range(0, 16).Select(async i =>
        {
            var data = TestData.Pattern(200_000 + (i * 1000), (byte)i);
            await tree.WriteAllBytesAsync($"concurrent-{i}.bin", data);
            Same(data, await tree.ReadAllBytesAsync($"concurrent-{i}.bin"));
        }));
        Assert.Equal(16, (await ToListAsync(tree.ListAsync(""))).Count);
    }

    [SkippableFact]
    public async Task Logins()
    {
        await using var server = await StartAsync(new()
        {
            Users = [(@"WORKGROUP\" + TestServer.User, TestServer.Password), ("bob", "builder-pass")],
        });
        var client = await server.ConnectAsync();
        foreach (var (user, password) in new[]
        {
            (TestServer.User, "not the password"),
            ("mallory", TestServer.Password),
            (@"OTHER\" + TestServer.User, TestServer.Password),
            ("bob", TestServer.Password),
        })
        {
            var error = await FailsAsync(
                NtStatus.LogonFailure,
                () => client.AuthenticateAsync(TestServer.CredentialOf(user, password)));
            Assert.True(error.IsLogonFailure);
            Assert.DoesNotContain(password, error.ToString(), StringComparison.Ordinal);
        }

        // The connection stays usable, for several sessions.
        var first = await client.AuthenticateAsync(TestServer.Credential);
        var second = await client.AuthenticateAsync(
            TestServer.CredentialOf(@"WORKGROUP\" + TestServer.User, TestServer.Password));
        var bob = await client.AuthenticateAsync(new SmbCredential("bob", "builder-pass"));
        Assert.Equal(3, new[] { first, second, bob }.Select(s => s.SessionId).Distinct().Count());
        var a = await first.ConnectTreeAsync(TestServer.Share);
        var b = await bob.ConnectTreeAsync(TestServer.Share);
        await a.WriteAllBytesAsync("shared.txt", "from a"u8.ToArray());
        Assert.Equal("from a", Encoding.UTF8.GetString(await b.ReadAllBytesAsync("shared.txt")));
        await FailsAsync(NtStatus.BadNetworkName, () => first.ConnectTreeAsync("nope"));

        await first.LogoffAsync();
        await client.EchoAsync();
        Assert.Equal("from a", Encoding.UTF8.GetString(await b.ReadAllBytesAsync("shared.txt")));
    }

    [SkippableFact]
    public async Task ReadOnlyShare()
    {
        await using var server = await StartAsync(
            new() { Shares = [new(TestServer.Share) { ReadOnly = true }] });
        await File.WriteAllTextAsync(server.PathOf("ro.txt"), "read only");
        var tree = await server.ConnectTreeAsync();
        Assert.Equal("read only", Encoding.UTF8.GetString(await tree.ReadAllBytesAsync("ro.txt")));
        await FailsAsync(NtStatus.AccessDenied, () => tree.WriteAllBytesAsync("new.txt", new byte[1]));
        await FailsAsync(NtStatus.AccessDenied, () => tree.DeleteFileAsync("ro.txt"));
    }

    /// <summary>A request that cannot be encoded gives its credits back.</summary>
    [SkippableFact]
    public async Task RequestsThatCannotBeEncodedCostNoCredit()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        var name = new string('x', 40_000);
        for (var i = 0; i < 1000; i++)
        {
            await Assert.ThrowsAsync<ArgumentException>(() => tree.OpenAsync(name, SmbOpenOptions.Read));
        }

        await tree.WriteAllBytesAsync("after.txt", "after"u8.ToArray());
    }

    [SkippableFact]
    public async Task PathsStayInTheShare()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => tree.ReadAllBytesAsync("../outside"));
        await Assert.ThrowsAnyAsync<Exception>(() => tree.ReadAllBytesAsync("a/../../outside"));
    }

    /// <summary>For long data, whose differences would take long to show.</summary>
    internal static void Same(byte[] expected, byte[] actual) =>
        Assert.True(expected.AsSpan().SequenceEqual(actual), "the content differs");

    internal static async Task<List<T>> ToListAsync<T>(IAsyncEnumerable<T> items)
    {
        var list = new List<T>();
        await foreach (var item in items)
        {
            list.Add(item);
        }

        return list;
    }

    internal static async Task<SmbStatusException> FailsAsync(NtStatus status, Func<Task> action)
    {
        var error = await Assert.ThrowsAsync<SmbStatusException>(action);
        Assert.Equal(status, error.Status);
        return error;
    }

    /// <summary>Writes, reads back, lists, stats and deletes a file and a directory.</summary>
    private static async Task ExerciseAsync(TestServer server, SmbTree tree)
    {
        var data = TestData.Pattern(300_000, 7);
        await tree.CreateDirectoryAsync("dir");
        await tree.WriteAllBytesAsync("dir/file.bin", data);
        Assert.Equal(data, await File.ReadAllBytesAsync(server.PathOf("dir/file.bin")));
        Assert.Equal(data, await tree.ReadAllBytesAsync(@"dir\file.bin"));
        var metadata = await tree.GetMetadataAsync("dir/file.bin");
        Assert.Equal((ulong)data.Length, metadata.Length);
        Assert.False(metadata.IsDirectory);
        Assert.True((await tree.GetMetadataAsync("dir")).IsDirectory);
        Assert.Equal(["file.bin"], (await ToListAsync(tree.ListAsync("dir"))).Select(e => e.FileName));
        await tree.DeleteFileAsync("dir/file.bin");
        await tree.DeleteDirectoryAsync("dir");
        Assert.False(Directory.Exists(server.PathOf("dir")));
    }

    private sealed class Collected : IProgress<long>
    {
        public List<long> Values { get; } = [];

        public void Report(long value) => Values.Add(value);
    }
}
