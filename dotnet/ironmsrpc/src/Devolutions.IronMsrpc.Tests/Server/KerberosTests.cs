using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.NamedPipes;
using Devolutions.IronMsrpc.Tests.Proxy;

namespace Devolutions.IronMsrpc.Tests.Server;

/// <summary>Clients that authenticate to our server and proxies with tickets of a KDC on this machine.</summary>
public class KerberosTests
{
    private const string Principal = "alice@EXAMPLE.COM";

    /// <summary>The account of the client. Kerberos does not check this password.</summary>
    private static readonly NetworkCredential Account = new("alice", "unrelated", TestKdc.Realm);

    [Theory]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.Connect)]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketPrivacy)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketPrivacy)]
    public async Task Calls(SecurityPackage package, AuthLevel level)
    {
        foreach (var keyLength in new[] { 16, 32 })
        {
            await using var kdc = new TestKdc { ServiceKeyLength = keyLength };
            var server = new RpcServer([new EchoService(EchoService.First)], Options(kdc, Account));
            await using var rpc = await TestServer.ConnectAsync(server, Client(kdc, package, level));
            await CheckAsync(rpc, level);
        }
    }

    /// <summary>A valid ticket is not enough: the client needs an account.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ATicketWithoutAnAccount(SecurityPackage package)
    {
        await using var kdc = new TestKdc();
        foreach (var account in new NetworkCredential[] { new("bob", "x", TestKdc.Realm), new("alice", "x", "OTHER") })
        {
            await RefusesAsync(Options(kdc, account));
        }

        // Nor does a server without a key take Kerberos.
        await RefusesAsync(Options(kdc, Account) with { KerberosKey = null });

        async Task RefusesAsync(RpcServerOptions options)
        {
            var service = new EchoService(EchoService.First);
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using var rpc = await TestServer.ConnectAsync(
                    new RpcServer([service], options), Client(kdc, package, AuthLevel.PacketPrivacy));
                await rpc.CallAsync(EchoService.First, EchoService.WhoAmI, default).WaitAsync(EchoService.Limit);
            });
        }
    }

    [Theory]
    [InlineData("alice", "EXAMPLE.COM", true)]
    [InlineData("ALICE", "example.com", true)]
    [InlineData("alice", "EXAMPLE", true)]
    [InlineData("alice", "", true)]
    [InlineData(@"EXAMPLE\alice", "", true)]
    [InlineData("alice@example.com", "", true)]
    [InlineData("alice@other.com", "", false)]
    [InlineData("alice", "OTHER", false)]
    [InlineData("bob", "EXAMPLE.COM", false)]
    public void Accounts(string user, string domain, bool isAccepted)
    {
        NetworkCredential[] accounts = [new(user, "x", domain)];
        Assert.Equal(isAccepted, KerberosClients.HasAccount(Principal, "Example.com", accounts));

        // The same user of a realm that is trusted is someone else, unless the account names that realm.
        Assert.Equal(
            domain == "OTHER", KerberosClients.HasAccount("alice@other", "example.com", accounts));
        Assert.False(KerberosClients.HasAccount("alice", "example.com", accounts));
        Assert.False(KerberosClients.HasAccount("alice@", "example.com", accounts));
    }

    [Fact]
    public async Task TheKeyNeedsAccounts()
    {
        await using var kdc = new TestKdc();
        var options = Options(kdc, Account) with { Accounts = null };
        Assert.Throws<ArgumentException>(() => new RpcServer([], options));
        Assert.Throws<ArgumentException>(
            () => new HttpProxyChannels(new HttpProxyChannelsOptions { KerberosKey = kdc.Service }));
    }

    /// <summary>RPC authenticates with Kerberos in an SMB session of another account.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task OverANamedPipe(SecurityPackage package)
    {
        await using var kdc = new TestKdc();
        var server = new RpcServer([new EchoService(EchoService.First)], Options(kdc, Account));
        using var smb = new SmbPipes((pipe, token) => server.ServeAsync(pipe, token), SmbPipes.Account);
        var ipc = await smb.ConnectAsync(SmbPipes.Account);
        await using var smbClient = ipc.Session.Client;
        var options = new RpcConnectionOptions
        {
            Credential = TestKdc.Client,
            Package = package,
            TargetName = kdc.Service.ServicePrincipalName,
            KdcUrl = kdc.Url,
        };
        await using var rpc = await PipeConnection.BindAsync(ipc, SmbPipes.Name, EchoService.First, options);
        await CheckAsync(rpc, AuthLevel.PacketPrivacy);
    }

    /// <summary>The proxy takes the ticket, and goes on to the server with the NTLM credentials of its target.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ThroughTheTerminatingProxy(SecurityPackage package)
    {
        await using var kdc = new TestKdc();
        var proxy = new ProxyFixture { Options = Options(kdc, Account) };
        await using var rpc = await proxy.TerminateAsync(Client(kdc, package, AuthLevel.PacketPrivacy));
        Assert.Equal(
            @"EXAMPLE\alice",
            Encoding.UTF8.GetString(await rpc.CallAsync(EchoService.First, EchoService.WhoAmI, default)),
            ignoreCase: true);
        var stub = Bytes(20_000);
        Assert.Equal(stub, await rpc.CallAsync(EchoService.First, EchoService.Echo, stub));
        Assert.Equal(Principal, Assert.Single(proxy.Connections).Client?.Name);

        var closed = new ProxyFixture { Options = Options(kdc, new NetworkCredential("bob", "x", TestKdc.Realm)) };
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var refused = await closed.TerminateAsync(Client(kdc, package, AuthLevel.PacketPrivacy));
            await refused.CallAsync(EchoService.First, EchoService.Echo, default).WaitAsync(EchoService.Limit);
        });
        Assert.Empty(closed.Connections);
    }

    [Theory]
    [InlineData("alice", true)]
    [InlineData("bob", false)]
    public async Task OverHttp(string account, bool isAccepted)
    {
        await using var kdc = new TestKdc();
        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            Accounts = [new NetworkCredential(account, "x", TestKdc.Realm)],
            KerberosKey = kdc.Service,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });
        var connector = new HttpChannelsTests.ServerConnector<ProxiedConnection>(channels.OfferAsync);
        var connecting = HttpTransport.ConnectProxyAsync(new HttpProxyOptions
        {
            Proxy = new Uri("http://proxy.example.com"),
            Server = "server",
            Connector = connector,
            Credential = TestKdc.Client,
            Authentication = HttpProxyAuthentication.Negotiate,
            TargetName = kdc.Service.ServicePrincipalName,
            KdcUrl = kdc.Url,
        });
        if (!isAccepted)
        {
            var error = await Assert.ThrowsAsync<HttpRequestException>(() => connecting.WaitAsync(EchoService.Limit));
            Assert.Equal(HttpStatusCode.Unauthorized, error.StatusCode);
            return;
        }

        await using var client = await connecting.WaitAsync(EchoService.Limit);
        var connection = await connector.NextAsync();
        await using var server = connection.Transport;
        Assert.Equal(Principal, connection.User);
    }

    /// <summary>
    /// The Rust client <c>cargo build -p ironmsrpc-tokio --example echo</c>, whose program is in
    /// <c>IRONMSRPC_TEST_RUST_CLIENT</c>: the test is skipped without it.
    /// </summary>
    [SkippableTheory]
    [InlineData("tcp", "kerberos", "alice", true)]
    [InlineData("tcp", "negotiate", "alice", true)]
    [InlineData("pipe", "kerberos", "alice", true)]
    [InlineData("pipe", "negotiate", "alice", true)]
    [InlineData("proxy", "kerberos", "alice", true)]
    [InlineData("proxy", "negotiate", "alice", true)]
    [InlineData("tcp", "kerberos", "bob", false)]
    public async Task TheRustClient(string transport, string package, string account, bool isAccepted)
    {
        var program = Environment.GetEnvironmentVariable("IRONMSRPC_TEST_RUST_CLIENT");
        Skip.If(string.IsNullOrEmpty(program), "IRONMSRPC_TEST_RUST_CLIENT is not set");
        await using var kdc = new TestKdc();
        var failures = new ConcurrentQueue<Exception>();
        var options = Options(kdc, new NetworkCredential(account, "x", TestKdc.Realm)) with { OnFailure = failures.Enqueue };
        var server = new RpcServer([new EchoService(EchoService.First)], options);
        var proxy = new ProxyFixture { Options = options };
        using var stop = new CancellationTokenSource();
        using var smb = new SmbPipes((pipe, token) => server.ServeAsync(pipe, token), SmbPipes.Account);
        var port = transport switch
        {
            "pipe" => smb.Port,
            "tcp" => TestServer.Listen(listener => server.ListenAsync(listener, stop.Token)),
            _ => TestServer.Listen(async listener =>
            {
                while (true)
                {
                    var client = await listener.AcceptTcpClientAsync(stop.Token);
                    _ = proxy.TerminateAsync(new StreamTransport(client.GetStream()), stop.Token).ContinueWith(
                        t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
                }
            }),
        };

        var start = new ProcessStartInfo(program!,
        [
            transport == "pipe" ? "pipe" : "tcp", $"{port}", package, Principal, kdc.Service.ServicePrincipalName,
            kdc.Url.ToString().TrimEnd('/'),
        ])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["IRONMSRPC_PASSWORD"] = TestKdc.Client.Password;
        start.Environment["IRONMSRPC_SMB_USER"] = $@"{SmbPipes.Account.Domain}\{SmbPipes.Account.UserName}";
        start.Environment["IRONMSRPC_SMB_PASSWORD"] = SmbPipes.Account.Password;
        using var process = Process.Start(start)!;
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            Assert.True(isAccepted == (process.ExitCode == 0), $"{await error}{string.Join('\n', failures)}");
            var name = transport == "proxy" ? @"EXAMPLE\alice" : Principal;
            Assert.Equal(isAccepted ? [name, name] : [], (await output).Split('\n', StringSplitOptions.TrimEntries
                | StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
            }

            await stop.CancelAsync();
        }
    }

    private static RpcServerOptions Options(TestKdc kdc, NetworkCredential account) => new()
    {
        Accounts = [account],
        KerberosKey = kdc.Service,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    private static Binder Client(TestKdc kdc, SecurityPackage package, AuthLevel level) => new(
        new BindConfig(EchoService.First)
        {
            AuthLevel = level,

            // Calls span several fragments, each protected on its own.
            MaxTransmitFragment = Bind.MinMaxFragment,
            MaxReceiveFragment = Bind.MinMaxFragment,
        },
        SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = TestKdc.Client,
            TargetName = kdc.Service.ServicePrincipalName,
            KdcUrl = kdc.Url,
            DceStyle = true,
        }),
        BindConfig.AuthTypeOf(package));

    private static async Task CheckAsync(RpcClient rpc, AuthLevel level)
    {
        Assert.Equal(level, rpc.AuthLevel);
        Assert.Equal(Principal, Encoding.UTF8.GetString(await rpc.CallAsync(EchoService.First, EchoService.WhoAmI, default)));
        foreach (var length in new[] { 0, 1, 15, 16, 17, 50_001 })
        {
            Assert.Equal(Bytes(length), await rpc.CallAsync(EchoService.First, EchoService.Echo, Bytes(length)));
        }
    }

    private static byte[] Bytes(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i * 7))];
}
