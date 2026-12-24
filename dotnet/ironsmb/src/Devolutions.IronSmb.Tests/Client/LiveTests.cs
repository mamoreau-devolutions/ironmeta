using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Tests.Proxy;
using Devolutions.IronSmb.Tests.Server;
using static Devolutions.IronSmb.Tests.Client.FileTests;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>
/// The client against a real server (Windows, Samba), with the variables of the Rust tests: <c>IRONSMB_TEST_SERVER</c>
/// (<c>host[:port]</c>), <c>IRONSMB_TEST_SHARE</c>, <c>IRONSMB_TEST_USER</c>, <c>IRONSMB_TEST_PASSWORD</c>, and
/// <c>IRONSMB_TEST_ALL_DIALECTS=1</c> for a server that accepts every dialect. The tests work in a directory of their
/// own, which they delete.
/// </summary>
public class LiveTests
{
    [SkippableFact]
    public async Task Files()
    {
        var all = Environment.GetEnvironmentVariable("IRONSMB_TEST_ALL_DIALECTS") == "1";
        foreach (var dialect in all ? Dialects.All : [Dialect.Smb311])
        {
            foreach (var encryption in new[] { EncryptionMode.Disabled, EncryptionMode.Required })
            {
                if (encryption == EncryptionMode.Required && !dialect.IsSmb3())
                {
                    continue;
                }

                await WithDirectoryAsync(
                    o => o.WithDialectRange(dialect, dialect) with { Encryption = encryption },
                    async (tree, directory) =>
                    {
                        var data = TestData.Pattern((3 * 1024 * 1024) + 17, 5);
                        await tree.WriteAllBytesAsync($"{directory}/a.bin", data);
                        Same(data, await tree.ReadAllBytesAsync($"{directory}/a.bin"));
                        await tree.CopyFileAsync($"{directory}/a.bin", $"{directory}/b.bin");
                        Same(data, await tree.ReadAllBytesAsync($"{directory}/b.bin"));
                        var written = new DateTimeOffset(2020, 2, 29, 12, 30, 0, TimeSpan.Zero);
                        await tree.SetMetadataAsync($"{directory}/a.bin", lastWriteTime: written);
                        var metadata = await tree.GetMetadataAsync($"{directory}/a.bin");
                        Assert.Equal(FileTime.FromDateTimeOffset(written), metadata.LastWriteTime);
                        await tree.RenameAsync($"{directory}/a.bin", $"{directory}/c.bin");
                        var names = await ToListAsync(tree.ListAsync(directory));
                        Assert.Equal(["b.bin", "c.bin"], names.Select(e => e.FileName).Order());
                        await FailsAsync(
                            NtStatus.DirectoryNotEmpty, () => tree.DeleteDirectoryAsync(directory));
                        await tree.Session.ReauthenticateAsync();
                        Assert.True((await tree.GetVolumeSizeAsync()).TotalBytes > 0);
                    });
            }
        }
    }

    [SkippableFact]
    public async Task AccessControlLists() => await WithDirectoryAsync(
        o => o,
        async (tree, directory) =>
        {
            await tree.WriteAllBytesAsync($"{directory}/a.txt", new byte[] { 1 });
            await using var file = await tree.OpenAsync(
                $"{directory}/a.txt", new() { Access = AccessMask.ReadControl | AccessMask.WriteDac });
            var (owner, original) = Descriptors.PartsOf(await file.GetSecurityAsync());
            Assert.NotEmpty(owner);
            Assert.NotEmpty(original);
            await file.SetSecurityAsync(SecurityInformation.Dacl, Descriptors.WithList(1));

            // Samba has POSIX permissions, and makes a list of them.
            var changed = await file.GetSecurityAsync();
            ReadOnlySpan<byte> everyone = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
            Assert.True(changed.Span.IndexOf(everyone) > 0);
            var error = await Assert.ThrowsAsync<SmbStatusException>(
                () => file.QueryInfoAsync(InfoType.Security, 0, 8, (uint)SecurityInformation.Dacl));
            Assert.Equal(NtStatus.BufferTooSmall, error.Status);
            error = await Assert.ThrowsAsync<SmbStatusException>(
                () => file.SetSecurityAsync(SecurityInformation.Owner, changed));
            Assert.Equal(NtStatus.AccessDenied, error.Status);
        });

    [SkippableFact]
    public async Task ListsShares()
    {
        await using var tree = await ConnectAsync(o => o);
        var shares = await tree.Session.ListSharesAsync();
        Assert.Contains(shares, s => s.Name.Equals("IPC$", StringComparison.OrdinalIgnoreCase));
    }

    [SkippableFact]
    public async Task CompressedData() => await WithDirectoryAsync(
        o => o with { CompressData = true },
        async (tree, directory) =>
        {
            var data = TestData.Words(3_000_000, 5);
            await tree.WriteAllBytesAsync($"{directory}/words.txt", data);
            Same(data, await tree.ReadAllBytesAsync($"{directory}/words.txt"));
        });

    [SkippableFact]
    public async Task LeasesAndNotifications() => await WithDirectoryAsync(
        o => o,
        async (tree, directory) =>
        {
            await using var other = await ConnectAsync(o => o);
            using var breaks = tree.Session.Client.SubscribeBreaks();
            await using var watcher = await tree.WatchAsync(directory, CompletionFilter.FileName, recursive: false);
            using (var limit = new CancellationTokenSource(100))
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => watcher.ReadAsync(limit.Token));
            }

            var options = SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite);
            await using var cached = await tree.OpenAsync(
                $"{directory}/leased.txt",
                options with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle), Durable = true });
            Assert.True(cached.Caching.IsLease);
            Assert.NotNull(cached.DurableHandle);
            var changes = await watcher.ReadAsync().WaitAsync(TestServer.Patience);
            Assert.Equal("leased.txt", Assert.Single(changes.Changes).FileName);
            await using var reader = await other.OpenAsync($"{directory}/leased.txt", options)
                .WaitAsync(TimeSpan.FromSeconds(20));
            Assert.IsType<CachingBreak.Lease>(
                await breaks.ReadAsync().AsTask().WaitAsync(TestServer.Patience));
        });

    /// <summary>
    /// The closings of callers that leave are made, on a connection that stays: with <c>IRONSMB_TEST_LINGER</c>
    /// (seconds) that long, to look at what the server has open.
    /// </summary>
    [SkippableFact]
    public async Task ClosingsWhoseCallersLeave() => await WithDirectoryAsync(
        o => o,
        async (tree, directory) =>
        {
            var alone = SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            var clients = new List<SmbClient>();
            foreach (var closing in new[] { "file", "tree", "session" })
            {
                var network = new ConcurrencyTests.HeldConnector();
                var leaving = await ConnectAsync(o => o with { Connector = network });
                clients.Add(leaving.Session.Client);
                var file = await leaving.OpenAsync($"{directory}/alone.bin", alone);
                var release = network.Streams[0].HoldWrites();
                var echo = leaving.Session.Client.EchoAsync();
                await network.Streams[0].WriteStarted.WaitAsync(TestServer.Patience);
                using var left = new CancellationTokenSource();
                var closed = closing switch
                {
                    "file" => file.CloseAsync(left.Token),
                    "tree" => leaving.DisconnectAsync(left.Token),
                    _ => leaving.Session.LogoffAsync(left.Token),
                };
                await left.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => closed);
                release();
                await echo.WaitAsync(TestServer.Patience);
                var clock = Stopwatch.StartNew();
                while (true)
                {
                    try
                    {
                        await (await tree.OpenAsync($"{directory}/alone.bin", alone)).CloseAsync();
                        break;
                    }
                    catch (SmbStatusException e) when (
                        e.Status == NtStatus.SharingViolation && clock.Elapsed < TimeSpan.FromSeconds(5))
                    {
                        await Task.Delay(20);
                    }
                }

                await leaving.Session.Client.EchoAsync();
            }

            if (int.TryParse(Environment.GetEnvironmentVariable("IRONSMB_TEST_LINGER"), out var linger))
            {
                await Task.Delay(TimeSpan.FromSeconds(linger));
            }

            clients.ForEach(client => client.Dispose());
        });

    /// <summary>
    /// A copy of many requests; one that is given up halfway leaves no file, whether it was to replace one or not.
    /// </summary>
    [SkippableFact]
    public async Task LargeCopies() => await WithDirectoryAsync(
        o => o,
        async (tree, directory) =>
        {
            var data = TestData.Pattern((200 << 20) + 12_345, 7);
            string from = $"{directory}/from.bin", to = $"{directory}/to.bin";
            await tree.WriteAllBytesAsync(from, data);
            await tree.CopyFileAsync(from, to);
            Same(data, await tree.ReadAllBytesAsync(to));
            await tree.WriteAllBytesAsync(to, new byte[(210 << 20) + 1]);
            await tree.CopyFileAsync(from, to, replaceIfExists: true);
            Same(data, await tree.ReadAllBytesAsync(to));
            foreach (var isThere in new[] { true, false })
            {
                Assert.Equal(isThere, await tree.ExistsAsync(to));
                using var stop = new CancellationTokenSource();
                var seen = new List<long>();
                var copy = tree.CopyFileAsync(
                    from,
                    to,
                    replaceIfExists: true,
                    new CopyTests.Reporter(copied =>
                    {
                        seen.Add(copied);
                        if (copied > data.Length / 2)
                        {
                            stop.Cancel();
                        }
                    }),
                    stop.Token);
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => copy);
                Assert.InRange(seen[^1], data.Length / 2, data.Length - 1);
                Assert.False(await tree.ExistsAsync(to));
            }

            Same(data, await tree.ReadAllBytesAsync(from));
        });

    /// <summary>A copy onto itself does not empty the file.</summary>
    [SkippableFact]
    public async Task ACopyOntoItself() => await WithDirectoryAsync(
        o => o,
        async (tree, directory) =>
        {
            await tree.WriteAllBytesAsync($"{directory}/a.txt", "kept"u8.ToArray());
            await FailsAsync(
                NtStatus.SharingViolation,
                () => tree.CopyFileAsync($"{directory}/a.txt", $"{directory}/A.TXT", replaceIfExists: true));
            Assert.Equal("kept"u8.ToArray(), await tree.ReadAllBytesAsync($"{directory}/a.txt"));
            await tree.WriteAllBytesAsync($"{directory}/b.txt", "replaced, and longer"u8.ToArray());
            await FailsAsync(
                NtStatus.ObjectNameCollision, () => tree.CopyFileAsync($"{directory}/a.txt", $"{directory}/b.txt"));
            await tree.CopyFileAsync($"{directory}/a.txt", $"{directory}/b.txt", replaceIfExists: true);
            Assert.Equal("kept"u8.ToArray(), await tree.ReadAllBytesAsync($"{directory}/b.txt"));
        });

    /// <summary>
    /// What a file manager does: uploads that nobody else opens meanwhile, conflicts, downloads, files replaced by a
    /// rename while others watch, and directories deleted with their content.
    /// </summary>
    [SkippableFact]
    public async Task ManagesFiles() => await WithDirectoryAsync(
        o => o,
        async (tree, directory) =>
        {
            await using var other = await ConnectAsync(o => o);
            var data = TestData.Pattern(20_000_003, 6);
            var path = $"{directory}/sub/a.bin";
            await tree.CreateDirectoryAsync($"{directory}/sub");
            await tree.CreateDirectoryAsync($"{directory}/sub/deep");
            await using var watcher = await other.WatchAsync(directory, CompletionFilter.FileName, recursive: true);
            foreach (var mode in new[] { FileMode.CreateNew, FileMode.Create })
            {
                await using var file = await tree.OpenAsync(
                    path, SmbOpenOptions.Create(mode, FileAccess.Write, FileShare.None));
                await FailsAsync(NtStatus.SharingViolation, () => other.ReadAllBytesAsync(path));
                var seen = new List<long>();
                await file.CopyFromAsync(new MemoryStream(data), progress: new CopyTests.Reporter(seen.Add));
                Assert.Equal(data.Length, seen[^1]);
            }

            Assert.Contains((await watcher.ReadAsync().WaitAsync(TestServer.Patience)).Changes, change =>
                change is { Action: FileAction.Added, FileName: @"sub\a.bin" });
            await FailsAsync(
                NtStatus.ObjectNameCollision,
                () => tree.OpenStreamAsync(path, FileMode.CreateNew, FileAccess.Write, FileShare.None));

            // Others read it too, and nobody writes.
            await using (var stream = await tree.OpenStreamAsync(path, FileMode.Open, FileAccess.Read))
            {
                await FailsAsync(
                    NtStatus.SharingViolation,
                    () => other.OpenStreamAsync(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite));
                await using var reader = await other.OpenStreamAsync(path, FileMode.Open, FileAccess.Read);
                using var copy = new MemoryStream();
                await reader.CopyToAsync(copy);
                Same(data, copy.ToArray());
            }

            await using (var stream = await tree.OpenStreamAsync(
                $"{path}.new", FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                await stream.WriteAsync("saved"u8.ToArray());
            }

            await FailsAsync(NtStatus.ObjectNameCollision, () => tree.RenameAsync($"{path}.new", path));
            await tree.RenameAsync($"{path}.new", path, replaceIfExists: true);
            Assert.Equal("saved"u8.ToArray(), await other.ReadAllBytesAsync(path));
            while (!(await watcher.ReadAsync().WaitAsync(TestServer.Patience)).Changes.Any(change =>
                change is { Action: FileAction.RenamedNewName, FileName: @"sub\a.bin" }))
            {
            }

            await FileExplorerTests.DeleteAsync(tree, $"{directory}/sub");
            Assert.False(await tree.ExistsAsync($"{directory}/sub"));
        });

    /// <summary>What is renamed or deleted is the junction, not the directory it leads to.</summary>
    [SkippableFact]
    public async Task Junctions()
    {
        Skip.IfNot(Settings().Share.Equals("C$", StringComparison.OrdinalIgnoreCase), "the share is not C$");
        await WithDirectoryAsync(
            o => o,
            async (tree, directory) =>
            {
                await tree.CreateDirectoryAsync($"{directory}/target");
                await tree.CreateDirectoryAsync($"{directory}/link");
                try
                {
                    // A mount point ([MS-FSCC] 2.1.2.5).
                    var name = Encoding.Unicode.GetBytes($@"\??\C:\{directory}\target");
                    var data = new byte[16 + name.Length + 4];
                    BinaryPrimitives.WriteUInt32LittleEndian(data, 0xA000_0003);
                    BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(4), (ushort)(data.Length - 8));
                    BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(10), (ushort)name.Length);
                    BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(12), (ushort)(name.Length + 2));
                    name.CopyTo(data, 16);
                    await using (var link = await tree.OpenAsync($"{directory}/link", new()
                    {
                        Access = SmbOpenOptions.WriteAccess,
                        Options = CreateOptions.DirectoryFile | CreateOptions.OpenReparsePoint,
                    }))
                    {
                        await link.ControlAsync(ControlCode.SetReparsePoint, data, 0);
                    }

                    var entry = await ToListAsync(tree.ListAsync(directory, "link"));
                    Assert.True((Assert.Single(entry).FileAttributes & FileAttributes.ReparsePoint) != 0);
                    await tree.RenameAsync($"{directory}/link", $"{directory}/moved");
                    Assert.True(await tree.ExistsAsync($"{directory}/target"));
                    await tree.WriteAllBytesAsync($"{directory}/target/kept.txt", "kept"u8.ToArray());
                    await tree.CreateDirectoryAsync($"{directory}/tree");
                    await tree.RenameAsync($"{directory}/moved", $"{directory}/tree/moved");
                    Assert.True(await tree.ExistsAsync($"{directory}/tree/moved/kept.txt"));
                    await FileExplorerTests.DeleteAsync(tree, $"{directory}/tree");
                    Assert.True(await tree.ExistsAsync($"{directory}/target/kept.txt"));
                    await tree.DeleteFileAsync($"{directory}/target/kept.txt");
                }
                finally
                {
                    await foreach (var entry in tree.ListAsync(directory))
                    {
                        await tree.DeleteDirectoryAsync($"{directory}/{entry.FileName}");
                    }
                }
            });
    }

    /// <summary>Large transfers while requests wait at the server, which grants credits as it likes.</summary>
    [SkippableFact]
    public async Task TransfersWhileWatching()
    {
        var all = Environment.GetEnvironmentVariable("IRONSMB_TEST_ALL_DIALECTS") == "1";
        foreach (var dialect in all ? Dialects.All : [Dialect.Smb311])
        {
            await WithDirectoryAsync(o => o.WithDialectRange(dialect, dialect), async (tree, directory) =>
            {
                await using var first = await tree.WatchAsync(directory, CompletionFilter.Security, recursive: false);
                await using var second = await tree.WatchAsync(directory, CompletionFilter.Security, recursive: false);
                await using var third = await tree.WatchAsync(directory, CompletionFilter.Security, recursive: false);
                var data = TestData.Pattern(20_000_000, 3);
                async Task TransferAsync(string name)
                {
                    await tree.WriteAllBytesAsync($"{directory}/{name}", data);
                    Same(data, await tree.ReadAllBytesAsync($"{directory}/{name}"));
                }

                await Task.WhenAll(TransferAsync("a.bin"), TransferAsync("b.bin")).WaitAsync(TestServer.Patience);
            });
        }
    }

    /// <summary>
    /// Reauthentications over two channels, one of which is then lost with the reauthentication on it.
    /// </summary>
    [SkippableFact]
    public async Task ReauthenticationOverChannels()
    {
        var losing = 0;
        var network = new RelayConnector
        {
            OnRequest = frame => Header.Decode(frame).Command != Command.SessionSetup
                || Interlocked.Exchange(ref losing, 0) == 0,
        };
        await WithDirectoryAsync(o => o, async (_, directory) =>
        {
            await using var tree = await ConnectAsync(
                o => o with { Connector = network, Encryption = EncryptionMode.Disabled });
            var session = tree.Session;
            Skip.IfNot(session.Client.ConnectionInfo.SupportsMultichannel, "the server does not offer multichannel");
            var address = (await Dns.GetHostAddressesAsync(Settings().Server, AddressFamily.InterNetwork))[0];
            await session.AddChannelAsync(new IPEndPoint(address, Settings().Options.Port));
            var data = TestData.Pattern(3_000_000, 4);
            foreach (var lost in new[] { false, true })
            {
                Volatile.Write(ref losing, lost ? 1 : 0);
                await session.ReauthenticateAsync();
                await session.ReauthenticateAsync();
                Assert.Equal(lost ? 1 : 2, session.ChannelCount);
                await tree.WriteAllBytesAsync($"{directory}/file.bin", data);
                Same(data, await tree.ReadAllBytesAsync($"{directory}/file.bin"));
            }

            await session.LogoffAsync();
        });
    }

    /// <summary>
    /// A watch and a lock that wait in a session end with it, and the other session of the connection goes on.
    /// </summary>
    [SkippableTheory]
    [InlineData(EncryptionMode.Disabled)]
    [InlineData(EncryptionMode.Required)]
    public async Task LogoffWhileRequestsWait(EncryptionMode encryption) => await WithDirectoryAsync(
        o => o with { Encryption = encryption },
        async (tree, directory) =>
        {
            var (_, _, share, user, password) = Settings();
            var path = $"{directory}/locked.bin";
            var options = SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite);
            await using var held = await tree.OpenAsync(path, options);
            await held.LockAsync(0, 1, exclusive: true);

            var ending = await tree.Session.Client.AuthenticateAsync(new SmbCredential(user, password));
            var other = await ending.ConnectTreeAsync(share);
            var watcher = await other.WatchAsync(directory, CompletionFilter.FileName, recursive: false);
            var file = await other.OpenAsync(path, options);
            var watching = watcher.ReadAsync();
            var locking = file.LockAsync(0, 1, exclusive: true);
            await Task.Delay(500);
            Assert.False(watching.IsCompleted || locking.IsCompleted);
            await ending.LogoffAsync();
            await Assert.ThrowsAsync<SmbStatusException>(() => watching.WaitAsync(TestServer.Patience));
            await Assert.ThrowsAsync<SmbStatusException>(() => locking.WaitAsync(TestServer.Patience));

            await file.DisposeAsync();
            await watcher.DisposeAsync();

            // Whatever the server still sends for them comes by now.
            await Task.Delay(500);
            await held.WriteAsync(0, "still here"u8.ToArray());
        });

    [SkippableFact]
    public async Task DurableHandleIsReclaimed()
    {
        var network = new SeverableConnector();
        await WithDirectoryAsync(
            o => o,
            async (_, directory) =>
            {
                await using var tree = await ConnectAsync(o => o with { Connector = network });
                var options = SmbOpenOptions.Create(FileMode.OpenOrCreate, FileAccess.ReadWrite);
                await using var file = await tree.OpenAsync(
                    $"{directory}/kept.txt",
                    options with { Lease = LeaseRequest.New(LeaseState.ReadWriteHandle), Durable = true });
                await file.WriteAsync(0, "before"u8.ToArray());
                network.Sever();
                await file.WriteAsync(6, " after"u8.ToArray());
                Assert.Equal("before after"u8.ToArray(), await file.ReadToEndAsync());
                network.Sever();
                Assert.Equal("before after"u8.ToArray(), await file.ReadToEndAsync());
            });
    }

    [SkippableFact]
    public async Task WrongPassword()
    {
        var (server, options, _, user, _) = Settings();
        await using var client = await SmbClient.ConnectAsync(server, options);
        var error = await FailsAsync(
            NtStatus.LogonFailure, () => client.AuthenticateAsync(new SmbCredential(user, "not the password")));
        Assert.True(error.IsLogonFailure);
    }

    /// <summary>
    /// Nobody, and a user that the server does not know: <c>IRONSMB_TEST_GUEST_SERVER</c> (<c>host[:port]</c>) lets
    /// both into <c>IRONSMB_TEST_GUEST_SHARE</c>.
    /// </summary>
    [SkippableFact]
    public async Task AnonymousAndGuest()
    {
        var variable = Environment.GetEnvironmentVariable("IRONSMB_TEST_GUEST_SERVER");
        Skip.If(string.IsNullOrEmpty(variable), "IRONSMB_TEST_GUEST_SERVER is not set");
        var server = UncPath.Parse($"//{variable}");
        var share = Variable("IRONSMB_TEST_GUEST_SHARE");
        var options = new SmbClientOptions { Port = server.Port ?? SmbClientOptions.DefaultPort };
        foreach (var dialect in Dialects.All)
        {
            foreach (var credential in new[] { SmbCredential.Anonymous, new SmbCredential("no-such-user", "") })
            {
                await using var client = await SmbClient.ConnectAsync(
                    server.Server, options.WithDialectRange(dialect, dialect));
                await using var session = await client.AuthenticateAsync(credential);
                Assert.Null(session.Info.Keys);
                Assert.True(credential.IsAnonymous ? session.Info.IsAnonymous || session.Info.IsGuest
                    : session.Info.IsGuest);
                Assert.Contains(await session.ListSharesAsync(), s => s.Name == share);
                await using var tree = await session.ConnectTreeAsync(share);
                var name = $"ironsmb-{Guid.NewGuid():N}.txt";
                await tree.WriteAllBytesAsync(name, "from nobody"u8.ToArray());
                Assert.Equal("from nobody"u8.ToArray(), await tree.ReadAllBytesAsync(name));
                await tree.DeleteFileAsync(name);
            }
        }
    }

    /// <summary>
    /// Kerberos, whose KDC each URL of <c>IRONSMB_TEST_KDC_URLS</c> gives: the KDC itself, or a KDC proxy whose
    /// certificate the system trusts. The variables are those of the Rust test.
    /// </summary>
    [SkippableFact]
    public async Task Kerberos()
    {
        var variable = Environment.GetEnvironmentVariable("IRONSMB_TEST_KERBEROS_SERVER");
        Skip.If(string.IsNullOrEmpty(variable), "IRONSMB_TEST_KERBEROS_SERVER is not set");
        var server = UncPath.Parse($"//{variable}");
        var options = new SmbClientOptions { Port = server.Port ?? SmbClientOptions.DefaultPort };
        foreach (var url in Variable("IRONSMB_TEST_KDC_URLS").Split(','))
        {
            await using var client = await SmbClient.ConnectAsync(server.Server, options);
            await using var session = await client.AuthenticateAsync(
                new SmbCredential(Variable("IRONSMB_TEST_KERBEROS_USER"), Variable("IRONSMB_TEST_KERBEROS_PASSWORD"))
                {
                    KdcUrl = new Uri(url),
                    ServicePrincipalName = Variable("IRONSMB_TEST_KERBEROS_SPN"),
                });
            Assert.Equal("Kerberos", session.Info.PackageName);
            await using var tree = await session.ConnectTreeAsync(Variable("IRONSMB_TEST_KERBEROS_SHARE"));
            await ToListAsync(tree.ListAsync(""));
            await session.ReauthenticateAsync();
        }
    }

    /// <summary>
    /// The SSPI of Windows, with an account of the domain of the server: by Kerberos, without a KDC to name, and by NTLM.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, "Kerberos")]
    [InlineData(SecurityPackage.Kerberos, "Kerberos")]
    [InlineData(SecurityPackage.Ntlm, "NTLM")]
    public async Task TheSspiOfWindows(SecurityPackage package, string expected)
    {
        var account = AccountForWindows();
        await LogsInByWindowsAsync(new SmbCredential(account), package, expected, run => run());
    }

    /// <summary>
    /// The same as the current user, for whom the account stands on the network: see
    /// <see cref="SecurityBackendTests.RunAsAsync"/>.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, "Kerberos")]
    [InlineData(SecurityPackage.Kerberos, "Kerberos")]
    [InlineData(SecurityPackage.Ntlm, "NTLM")]
    public async Task TheCurrentUser(SecurityPackage package, string expected)
    {
        var account = AccountForWindows();
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        await LogsInByWindowsAsync(
            SmbCredential.CurrentUser,
            package,
            expected,
            run => OperatingSystem.IsWindows() ? SecurityBackendTests.RunAsAsync(account, run) : run());
    }

    private static NetworkCredential AccountForWindows()
    {
        var (_, _, _, user, password) = Settings();
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        var separator = user.IndexOf('\\');
        return new NetworkCredential(user[(separator + 1)..], password, user[..Math.Max(separator, 0)]);
    }

    private static async Task LogsInByWindowsAsync(
        SmbCredential credential,
        SecurityPackage package,
        string expected,
        Func<Func<Task<SmbSession>>, Task<SmbSession>> runAs)
    {
        var (server, options, share, _, _) = Settings();
        await using var client = await SmbClient.ConnectAsync(server, options);
        var chosen = credential with { Package = package, Backend = SecurityBackend.System };
        await using var session = await runAs(() => client.AuthenticateAsync(chosen));
        Assert.Equal(expected, session.Info.PackageName);
        await session.ReauthenticateAsync();
        await using var tree = await session.ConnectTreeAsync(share);
        await ToListAsync(tree.ListAsync(""));
    }

    /// <summary>
    /// A DFS link to the root of the share: <c>namespace\link</c> of the server, or <c>domain\namespace\link</c>. The
    /// variables are those of the Rust tests.
    /// </summary>
    [SkippableTheory]
    [InlineData("IRONSMB_TEST_DFS_PATH")]
    [InlineData("IRONSMB_TEST_DFS_DOMAIN_PATH")]
    public async Task DfsLinks(string variable)
    {
        var value = Environment.GetEnvironmentVariable(variable);
        Skip.If(string.IsNullOrEmpty(value), $"{variable} is not set");
        var (server, options, share, user, password) = Settings();
        var link = variable == "IRONSMB_TEST_DFS_PATH" ? $@"\\{server}\{value}" : $@"\\{value}";
        await using var resolver = new DfsResolver(new SmbCredential(user, password), options);
        Assert.True((await resolver.ResolveAsync(link[..link.LastIndexOf('\\')])).Tree.IsDfs);

        var name = $"ironsmb-{Guid.NewGuid():N}.txt";
        var resolved = await resolver.ResolveAsync($@"{link}\{name}");
        Assert.Equal(name, resolved.Path);
        Assert.Contains(share, resolved.Unc, StringComparison.OrdinalIgnoreCase);
        await resolved.Tree.WriteAllBytesAsync(name, "through the link"u8.ToArray());

        await using var client = await SmbClient.ConnectAsync(server, options);
        await using var session = await client.AuthenticateAsync(new SmbCredential(user, password));
        await using var tree = await session.ConnectTreeAsync(share);
        Assert.Equal("through the link"u8.ToArray(), await tree.ReadAllBytesAsync(name));
        await tree.DeleteFileAsync(name);
    }

    /// <summary>
    /// A client that is closed while its writes are unanswered: the server gets those that it sent, and has nothing open
    /// afterwards.
    /// </summary>
    [SkippableFact]
    public async Task ClosesWithWritesUnanswered() => await WithDirectoryAsync(
        o => o,
        async (tree, directory) =>
        {
            const int Length = 65536;
            const int Count = 200;
            var path = $"{directory}/unanswered.bin";
            var closing = await ConnectAsync(o => o);
            var file = await closing.OpenAsync(
                path, SmbOpenOptions.Create(FileMode.Create, FileAccess.Write, FileShare.None));
            var writes = Enumerable.Range(0, Count)
                .Select(index => file.WriteAsync((ulong)(index * Length), TestData.Pattern(Length, 9)))
                .ToArray();
            await writes[0];
            Assert.Contains(writes, write => !write.IsCompleted);
            var clock = Stopwatch.StartNew();
            await closing.Session.Client.DisposeAsync();
            Assert.InRange(clock.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(8));
            await Task.WhenAll(writes).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

            // Nobody else may have the file open for this to work.
            clock.Restart();
            while (true)
            {
                try
                {
                    await using var again = await tree.OpenAsync(
                        path, SmbOpenOptions.Create(FileMode.Open, FileAccess.ReadWrite, FileShare.None));
                    break;
                }
                catch (SmbStatusException e) when (
                    e.Status == NtStatus.SharingViolation && clock.Elapsed < TimeSpan.FromSeconds(20))
                {
                    await Task.Delay(50);
                }
            }

            // Those that were answered are there, whole.
            var written = await tree.ReadAllBytesAsync(path);
            var expected = TestData.Pattern(Length, 9);
            for (var index = 0; index < Count; index++)
            {
                if (writes[index].IsCompletedSuccessfully)
                {
                    Same(expected, written.AsSpan(index * Length, Length).ToArray());
                }
            }
        });

    /// <summary>
    /// Through the proxy: relayed as it is, signed, then terminated, the client with an account of the proxy and the
    /// proxy with that of the server, encrypting and read-only.
    /// </summary>
    [SkippableFact]
    public async Task ThroughTheProxy() => await WithDirectoryAsync(
        o => o,
        async (_, directory) =>
        {
            var (server, options, share, user, password) = Settings();
            var path = $"{directory}/proxy.txt";
            var large = TestData.Pattern(32_000_017, 7);
            await using (var proxy = new OneConnection(async client =>
            {
                var connected = await SmbTcpConnector.Instance.ConnectAsync(server, options.Port);
                await SmbProxy.RelayAsync(client, connected.Stream, new SmbPolicy { Shares = [share] });
            }))
            {
                await using var tree = await ConnectAsync(proxy.Redirect);
                await tree.WriteAllBytesAsync(path, "relayed"u8.ToArray());
                Assert.Equal("relayed"u8.ToArray(), await tree.ReadAllBytesAsync(path));
                await tree.WriteAllBytesAsync($"{path}.large", large);
                Same(large, await tree.ReadAllBytesAsync($"{path}.large"));
                await tree.Session.LogoffAsync();
                await LeavesAsync(tree.Session.Client, proxy);
            }

            await using (var proxy = new OneConnection(async client =>
            {
                await using var upstream = await SmbClient.ConnectAsync(
                    server, options with { Encryption = EncryptionMode.Required });
                await using var session = await upstream.AuthenticateAsync(new SmbCredential(user, password));
                await SmbProxy.TerminateAsync(
                    client, session, ProxyFixture.Inbound, new SmbPolicy { Shares = [share], ReadOnly = true });
            }))
            {
                await using var inbound = await SmbClient.ConnectAsync(server, proxy.Redirect(options));
                var session = await inbound.AuthenticateAsync(ProxyFixture.ProxyCredential);
                var tree = await session.ConnectTreeAsync(share);
                Assert.Equal("relayed"u8.ToArray(), await tree.ReadAllBytesAsync(path));
                await FailsAsync(NtStatus.AccessDenied, () => tree.WriteAllBytesAsync(path, "denied"u8.ToArray()));
                Same(large, await tree.ReadAllBytesAsync($"{path}.large"));
                await FailsAsync(NtStatus.AccessDenied, () => tree.CopyFileAsync(path, $"{path}.copy"));
                await session.LogoffAsync();
                await LeavesAsync(inbound, proxy);
            }

            await using (var proxy = new OneConnection(async client =>
            {
                await using var upstream = await SmbClient.ConnectAsync(server, options);
                await using var session = await upstream.AuthenticateAsync(new SmbCredential(user, password));
                await SmbProxy.TerminateAsync(
                    client, session, ProxyFixture.Inbound, new SmbPolicy { Shares = [share] });
            }))
            {
                await using var inbound = await SmbClient.ConnectAsync(server, proxy.Redirect(options));
                var session = await inbound.AuthenticateAsync(ProxyFixture.ProxyCredential);
                var tree = await session.ConnectTreeAsync(share);
                await tree.CopyFileAsync($"{path}.large", $"{path}.copy");
                Same(large, await tree.ReadAllBytesAsync($"{path}.copy"));
                await session.LogoffAsync();
                await LeavesAsync(inbound, proxy);
            }

            // A client that has all its answers holds up neither itself nor the proxy, which wait for others.
            static async Task LeavesAsync(SmbClient client, OneConnection proxy)
            {
                var clock = Stopwatch.StartNew();
                await client.DisposeAsync();
                await proxy.Finished;
                Assert.InRange(clock.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(3));
            }
        });

    /// <summary>
    /// Outputs that fill their buffer exactly, fall one byte short or are cut (STATUS_BUFFER_OVERFLOW): the client
    /// refuses any that is longer than was asked for, and real servers must never look like that.
    /// </summary>
    [SkippableTheory]
    [InlineData("compressed")]
    [InlineData("encrypted")]
    [InlineData("2.0.2")]
    [InlineData("relayed")]
    [InlineData("terminated")]
    public async Task OddSizes(string how)
    {
        // At most 64 KiB for an output with 2.0.2.
        Func<SmbClientOptions, SmbClientOptions> customize = how switch
        {
            "compressed" => o => o with { CompressData = true },
            "encrypted" => o => o with { Encryption = EncryptionMode.Required },
            "2.0.2" => o => o.WithDialectRange(Dialect.Smb202, Dialect.Smb202),
            _ => o => o,
        };
        var policy = new SmbPolicy { AllowAnyShare = true };
        await WithDirectoryAsync(customize, async (tree, directory) =>
        {
            if (how is not ("relayed" or "terminated"))
            {
                await OddSizesAsync(tree, tree, directory);
                return;
            }

            var (server, options, share, user, password) = Settings();
            await using var proxy = new OneConnection(async client =>
            {
                if (how == "relayed")
                {
                    var connected = await SmbTcpConnector.Instance.ConnectAsync(server, options.Port);
                    await SmbProxy.RelayAsync(client, connected.Stream, policy);
                    return;
                }

                await using var upstream = await SmbClient.ConnectAsync(server, options);
                await using var session = await upstream.AuthenticateAsync(new SmbCredential(user, password));
                await SmbProxy.TerminateAsync(
                    client, session, ProxyFixture.Inbound, policy);
            });
            await using var inbound = await SmbClient.ConnectAsync(server, proxy.Redirect(options));
            var through = await inbound.AuthenticateAsync(
                how == "relayed" ? new SmbCredential(user, password) : ProxyFixture.ProxyCredential);
            await OddSizesAsync(await through.ConnectTreeAsync(share), tree, directory);
            await through.LogoffAsync();
            inbound.Dispose();
            await proxy.Finished;
        });
    }

    private static async Task OddSizesAsync(SmbTree tree, SmbTree other, string directory)
    {
        await ReadsOfOddSizesAsync(tree, $"{directory}/data.bin");
        await QueriesOfOddSizesAsync(tree, $"{directory}/a name of an odd length.bin");
        await PipeAnswersOfOddSizesAsync(tree);
        await FullListingsAndNotificationsAsync(tree, other, directory);
    }

    private static async Task ReadsOfOddSizesAsync(SmbTree tree, string path)
    {
        // What any server reads at once.
        const int MaxRead = 65536;
        foreach (var size in new[]
        {
            1, 7, 4095, 4096, 4097, 65535, 65536, 65537, (1 << 20) - 1, 1 << 20, (3 << 20) + 13,
        })
        {
            // Half of it compresses.
            var data = TestData.Pattern(size, 3);
            data.AsSpan(0, size / 2).Fill((byte)'a');
            await tree.WriteAllBytesAsync(path, data);
            Same(data, await tree.ReadAllBytesAsync(path));
            await using var file = await tree.OpenAsync(path, SmbOpenOptions.Read);
            foreach (var (offset, length) in new[]
            {
                (0, 1), (0, size), (size / 2, 4097), (size - 1, 65536), (size / 3, size),
            })
            {
                var part = await file.ReadBlockAsync((ulong)offset, (uint)Math.Min(length, MaxRead));
                Same(data[offset..Math.Min(size, offset + Math.Min(length, MaxRead))], part.ToArray());
            }
        }

        await tree.DeleteFileAsync(path);
    }

    private static async Task QueriesOfOddSizesAsync(SmbTree tree, string path)
    {
        const ControlCode SetSparse = (ControlCode)0x0009_00C4;
        const ControlCode QueryAllocatedRanges = (ControlCode)0x0009_40CF;

        // The output, or nothing when the server refuses the size with an error.
        static async Task<ReadOnlyMemory<byte>?> OutputAsync(Task<ReadOnlyMemory<byte>> query)
        {
            try
            {
                return await query;
            }
            catch (SmbStatusException)
            {
                return null;
            }
        }

        await using (var file = await tree.OpenAsync(
            path, SmbOpenOptions.Create(FileMode.Create, FileAccess.ReadWrite)))
        {
            foreach (var (type, informationClass) in new[]
            {
                (InfoType.File, (byte)FileInformationClass.All),
                (InfoType.File, (byte)FileInformationClass.NetworkOpen),
                (InfoType.File, (byte)FileInformationClass.Stream),
                (InfoType.Filesystem, (byte)1), // FileFsVolumeInformation
                (InfoType.Filesystem, (byte)5), // FileFsAttributeInformation
            })
            {
                var whole = (await file.QueryInfoAsync(type, informationClass, 65536)).Length;
                for (var limit = 1; limit < whole + 10; limit++)
                {
                    // A cut output may say how long the whole is; one with room is the whole.
                    var part = await OutputAsync(file.QueryInfoAsync(type, informationClass, (uint)limit));
                    Assert.True(limit < whole || part?.Length == whole, $"{type} {informationClass}: {limit}");
                }
            }

            for (uint limit = 0; limit < 40; limit++)
            {
                await OutputAsync(file.ControlAsync(ControlCode.SrvRequestResumeKey, default, limit));
                await OutputAsync(file.ControlAsync(ControlCode.SrvEnumerateSnapshots, default, limit));
            }

            // Three ranges of 16 bytes each, where the file system has sparse files.
            if (await OutputAsync(file.ControlAsync(SetSparse, default, 0)) is not null)
            {
                for (var index = 0UL; index < 3; index++)
                {
                    await file.WriteAsync(index << 22, TestData.Pattern(65536, 1));
                }

                var all = new byte[16];
                BinaryPrimitives.WriteInt64LittleEndian(all.AsSpan(8), 1 << 24);
                for (uint limit = 0; limit <= 50; limit++)
                {
                    var ranges = await OutputAsync(file.ControlAsync(QueryAllocatedRanges, all, limit));
                    Assert.True(limit < 48 || ranges?.Length == 48, $"{limit}: {ranges?.Length}");
                }
            }
        }

        await tree.DeleteFileAsync(path);
    }

    /// <summary>
    /// A pipe gives the answer in as many parts as it takes, all but the last with STATUS_BUFFER_OVERFLOW.
    /// </summary>
    private static async Task PipeAnswersOfOddSizesAsync(SmbTree tree)
    {
        // A bind to srvsvc with NDR ([C706] 12.6.4.3).
        var bind = Convert.FromHexString(
            "05000B03100000004800000001000000B810B810000000000100000000000100"
            + "C84F324B7016D30112785A47BF6EE18803000000045D888AEB1CC9119FE808002B10486002000000");
        await using var ipc = await tree.Session.ConnectTreeAsync("IPC$");
        foreach (var limit in new uint[] { 1, 7, 16, 17, 31, 32, 33, 66, 67, 68, 69, 70, 4096 })
        {
            await using var pipe = await ipc.OpenAsync("srvsvc", SmbOpenOptions.Pipe);
            var answer = new List<byte>((await pipe.TransceiveAsync(bind, limit)).ToArray());
            Assert.NotEmpty(answer);
            while (answer.Count < 10 || answer.Count < answer[8] + (answer[9] << 8))
            {
                answer.AddRange((await pipe.ReadBlockAsync(0, limit)).ToArray());
            }

            Assert.Equal(answer[8] + (answer[9] << 8), answer.Count);
            Assert.Equal(12, answer[2]); // bind_ack
        }
    }

    /// <summary>
    /// Listings of several buffers, and notifications that fill theirs to the last bytes or overflow it.
    /// </summary>
    private static async Task FullListingsAndNotificationsAsync(SmbTree tree, SmbTree other, string directory)
    {
        // 412 bytes for each notification: 159 of them fit in 64 KiB.
        foreach (var (count, first) in new[] { (158, 180), (159, 180), (160, 180), (159, 199), (420, 3) })
        {
            await using var watcher = await tree.WatchAsync(directory, CompletionFilter.FileName, recursive: false);
            using (var limit = new CancellationTokenSource(200))
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => watcher.ReadAsync(limit.Token));
            }

            var names = Enumerable.Range(0, count)
                .Select(i => $"{i:D3}{new string('n', i == 0 ? first : 197)}").ToList();
            foreach (var name in names)
            {
                await using var file = await other.OpenAsync(
                    $"{directory}/{name}", SmbOpenOptions.Create(FileMode.Create, FileAccess.Write));
            }

            var seen = new List<string>();
            while (seen.Count < count)
            {
                var changes = await watcher.ReadAsync().WaitAsync(TestServer.Patience);
                if (changes.Overflow)
                {
                    break;
                }

                seen.AddRange(changes.Changes.Select(c => c.FileName));
            }

            Assert.Equal(names.Take(seen.Count), seen);
            var listed = await ToListAsync(tree.ListAsync(directory));
            Assert.Equal(names, listed.Select(e => e.FileName).Order(StringComparer.Ordinal));
            foreach (var name in names)
            {
                await tree.DeleteFileAsync($"{directory}/{name}");
            }
        }
    }

    /// <summary>Serves the first connection to a port.</summary>
    private sealed class OneConnection : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Task _served;

        public OneConnection(Func<Stream, Task> serve)
        {
            _listener.Start();
            _served = ServeAsync(serve);
        }

        public Task Finished => _served.WaitAsync(TestServer.Patience);

        public SmbClientOptions Redirect(SmbClientOptions options)
        {
            var address = (IPEndPoint)_listener.LocalEndpoint;
            return options with { Host = address.Address.ToString(), Port = address.Port };
        }

        public ValueTask DisposeAsync()
        {
            _listener.Dispose();
            return ValueTask.CompletedTask;
        }

        private async Task ServeAsync(Func<Stream, Task> serve)
        {
            using var client = await _listener.AcceptTcpClientAsync();
            await serve(client.GetStream());
        }
    }

    private static string Variable(string name) =>
        Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"{name} is not set");

    private static (string Server, SmbClientOptions Options, string Share, string User, string Password) Settings()
    {
        var server = Environment.GetEnvironmentVariable("IRONSMB_TEST_SERVER");
        Skip.If(string.IsNullOrEmpty(server), "IRONSMB_TEST_SERVER is not set");
        var address = UncPath.Parse($"//{server}");
        return (
            address.Server,
            new SmbClientOptions
            {
                Port = address.Port ?? SmbClientOptions.DefaultPort,
                RequestTimeout = TestServer.Patience,
            },
            Variable("IRONSMB_TEST_SHARE"),
            Variable("IRONSMB_TEST_USER"),
            Variable("IRONSMB_TEST_PASSWORD"));
    }

    private static async Task<SmbTree> ConnectAsync(Func<SmbClientOptions, SmbClientOptions> customize)
    {
        var (server, options, share, user, password) = Settings();
        var client = await SmbClient.ConnectAsync(server, customize(options));
        try
        {
            var session = await client.AuthenticateAsync(new SmbCredential(user, password));
            return await session.ConnectTreeAsync(share);
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task WithDirectoryAsync(
        Func<SmbClientOptions, SmbClientOptions> customize, Func<SmbTree, string, Task> action)
    {
        var tree = await ConnectAsync(customize);
        using var client = tree.Session.Client;
        var directory = $"ironsmb-{Guid.NewGuid():N}";
        await tree.CreateDirectoryAsync(directory);
        try
        {
            await action(tree, directory);
        }
        finally
        {
            await foreach (var entry in tree.ListAsync(directory))
            {
                await tree.DeleteFileAsync($"{directory}/{entry.FileName}");
            }

            await tree.DeleteDirectoryAsync(directory);
            await tree.Session.LogoffAsync();
        }
    }
}
