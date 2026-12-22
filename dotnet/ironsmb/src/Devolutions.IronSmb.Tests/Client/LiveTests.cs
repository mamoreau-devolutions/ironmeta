using System.Net;
using System.Net.Sockets;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Tests.Proxy;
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
            await using (var proxy = new OneConnection(async client =>
            {
                var connected = await SmbTcpConnector.Instance.ConnectAsync(server, options.Port);
                await SmbProxy.RelayAsync(client, connected.Stream, new SmbPolicy { Shares = [share] });
            }))
            {
                await using var tree = await ConnectAsync(proxy.Redirect);
                await tree.WriteAllBytesAsync(path, "relayed"u8.ToArray());
                Assert.Equal("relayed"u8.ToArray(), await tree.ReadAllBytesAsync(path));
                await tree.Session.LogoffAsync();
                tree.Session.Client.Dispose();
                await proxy.Finished;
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
                await session.LogoffAsync();
                inbound.Dispose();
                await proxy.Finished;
            }
        });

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
