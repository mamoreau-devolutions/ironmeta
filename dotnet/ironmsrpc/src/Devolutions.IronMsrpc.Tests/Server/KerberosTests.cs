using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
        foreach (var account in new NetworkCredential[]
        {
            new("bob", "x", TestKdc.Realm),
            new("alice", "x", "OTHER"),

            // The first label of a realm need not be the short name of its domain: it could be that of another one.
            new("alice", "x", "EXAMPLE"),
        })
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

    /// <summary>The user of a trusted realm is not the one of the same name here, for the server and for the HTTP proxy.</summary>
    [Theory]
    [InlineData(Principal, "alice", "", true)]
    [InlineData(Principal, "ALICE", "example.com", true)]
    [InlineData(Principal, "alice", "CORP", true)]
    [InlineData(Principal, @"CORP\alice", "", true)]
    [InlineData(Principal, "alice@example.com", "", true)]
    [InlineData(Principal, "bob", "", false)]
    [InlineData(Principal, "alice", "EXAMPLE", false)]
    [InlineData(Principal, "alice", "OTHER.COM", false)]
    [InlineData("alice@OTHER.COM", "alice", "", false)]
    [InlineData("alice@OTHER.COM", "alice", "CORP", false)]
    [InlineData("alice@OTHER.COM", "alice", "EXAMPLE.COM", false)]
    [InlineData("alice@OTHER.COM", "alice", "OTHER.COM", true)]
    [InlineData("alice@EXAMPLE.COM@OTHER.COM", "alice", "", false)]
    public async Task OtherRealms(string principal, string user, string domain, bool isAccepted)
    {
        await using var kdc = new TestKdc();
        var factory = new OfClient(principal);
        var options = Options(kdc, new NetworkCredential(user, "x", domain)) with
        {
            SecurityContextFactory = factory,
            NetBiosDomainName = "CORP",
            NetBiosComputerName = "SERVER",
            DnsDomainName = "corp.example.com",
            DnsComputerName = "server.corp.example.com",
        };
        var connection = new ServerConnection(options, [EchoService.First], 1);
        var bind = new RpcPdu(1, new Bind { Contexts = [new ContextElement(0, EchoService.First, SyntaxId.Ndr20)] })
        {
            Auth = new AuthVerifier
            {
                AuthType = AuthType.GssKerberos,
                AuthLevel = AuthLevel.Connect,
                ContextId = 1,
                Token = [1],
            },
        };
        _ = await connection.ReceiveAsync(bind.Encode());
        Assert.Equal(isAccepted ? principal : null, connection.ClientName);
        CheckNames(factory.Options!);

        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            Accounts = options.Accounts,
            KerberosKey = options.KerberosKey,
            SecurityContextFactory = factory,
            NetBiosDomainName = options.NetBiosDomainName,
            NetBiosComputerName = options.NetBiosComputerName,
            DnsDomainName = options.DnsDomainName,
            DnsComputerName = options.DnsComputerName,
        });
        var (client, server) = DuplexStream.Create();
        var offered = channels.OfferAsync(server);
        await client.WriteAsync(
            "RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1\r\nContent-Length: 4\r\nAuthorization: Negotiate AQ==\r\n\r\n1234"u8
                .ToArray());
        var answer = new byte[64];
        var length = await client.ReadAsync(answer).AsTask().WaitAsync(EchoService.Limit);
        Assert.StartsWith(isAccepted ? "HTTP/1.1 200" : "HTTP/1.1 401", Encoding.ASCII.GetString(answer, 0, length));
        CheckNames(factory.Options!);
        await client.DisposeAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => offered.WaitAsync(EchoService.Limit));

        static void CheckNames(ServerSecurityOptions options) => Assert.Equal(
            ("CORP", "SERVER", "corp.example.com", "server.corp.example.com"),
            (options.NetBiosDomainName, options.NetBiosComputerName, options.DnsDomainName, options.DnsComputerName));
    }

    /// <summary>
    /// Without a KDC, Negotiate goes on with NTLM, for which the server has another password: see
    /// <see cref="KerberosContextFactory"/>.
    /// </summary>
    [Fact]
    public async Task NegotiateWithoutAKdc()
    {
        await using var kdc = new TestKdc();
        var client = new ClientSecurityOptions
        {
            Package = SecurityPackage.Negotiate,
            Credential = TestKdc.Client,
            TargetName = kdc.Service.ServicePrincipalName,
            KdcUrl = new Uri("tcp://127.0.0.1:1"),
            DceStyle = true,
        };
        using (var first = SspiSecurityContextFactory.Instance.CreateClient(client))
        {
            Assert.True(KerberosContextFactory.IsNtlm((await first.StepAsync(default)).Token));
        }

        var binder = new Binder(
            new BindConfig(EchoService.First) { AuthLevel = AuthLevel.PacketPrivacy },
            SspiSecurityContextFactory.Instance.CreateClient(client),
            AuthType.GssNegotiate);
        var error = await Assert.ThrowsAnyAsync<RpcException>(async () =>
        {
            await using var rpc = await TestServer.ConnectAsync(
                new RpcServer([new EchoService(EchoService.First)], Options(kdc, Account)), binder);
            await rpc.CallAsync(EchoService.First, EchoService.WhoAmI, default).WaitAsync(EchoService.Limit);
        });
        Assert.Contains("ERROR_ACCESS_DENIED", error.Message, StringComparison.Ordinal);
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
        options = options with
        {
            SecurityContextFactory = target => KerberosContextFactory.Instance.CreateClient(new ClientSecurityOptions
            {
                Package = package,
                Credential = TestKdc.Client,
                TargetName = target,
                KdcUrl = kdc.Url,
                DceStyle = true,
            }),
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
            SecurityContextFactory = KerberosContextFactory.Instance,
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
    /// <c>IRONMSRPC_TEST_RUST_CLIENT</c>: the test is skipped without it. Over TCP, since it is another process.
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
            "pipe" => smb.Listen(),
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
        KerberosContextFactory.Instance.CreateClient(new ClientSecurityOptions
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

    /// <summary>With the certificate of its endpoint, the proxy refuses a login made for another server, unless told not to.</summary>
    [Theory]
    [InlineData(null, true)]
    [InlineData(HttpChannelBinding.None, false)]
    [InlineData(HttpChannelBinding.WhenSupported, true)]
    public async Task ChannelBindingOfTheHttpProxy(HttpChannelBinding? policy, bool isChecked)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=proxy.example.com", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var factory = new OfClient("alice@OTHER.COM");
        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            Accounts = [Account],
            SecurityContextFactory = factory,
            ServerCertificate = certificate.RawData,
            ChannelBinding = policy,
        });
        var (client, server) = DuplexStream.Create();
        var offered = channels.OfferAsync(server);
        await client.WriteAsync(
            "RPC_IN_DATA /rpc/rpcproxy.dll?server:593 HTTP/1.1\r\nContent-Length: 0\r\nAuthorization: NTLM AQ==\r\n\r\n"u8
                .ToArray());
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => offered.WaitAsync(EchoService.Limit));
        Assert.Equal(isChecked, factory.Options!.ChannelBinding is not null);
        await client.DisposeAsync();
    }

    /// <summary>Server contexts of a client with a ticket.</summary>
    private sealed class OfClient(string principal) : ISecurityContextFactory
    {
        public ServerSecurityOptions? Options { get; private set; }

        public ISecurityContext CreateClient(ClientSecurityOptions options) => throw new NotSupportedException();

        public ISecurityContext CreateServer(ServerSecurityOptions options)
        {
            Options = options;
            return new Context(principal);
        }

        private sealed class Context(string principal) : ISecurityContext
        {
            public bool IsComplete { get; private set; }

            public string PackageName => "Kerberos";

            public string? ClientName => IsComplete ? principal : null;

            public bool? IsChannelBound => null;

            public SecuritySizes Sizes => default;

            public ValueTask<SecurityStep> StepAsync(
                ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
            {
                IsComplete = true;
                return new(new SecurityStep(default, true));
            }

            public byte[] GetSessionKey() => throw new NotSupportedException();

            public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
                throw new NotSupportedException();

            public void Unseal(
                ReadOnlySpan<byte> signedPrefix,
                Span<byte> data,
                ReadOnlySpan<byte> signedSuffix,
                ReadOnlySpan<byte> token) => throw new NotSupportedException();

            public byte[] Sign(ReadOnlySpan<byte> data) => throw new NotSupportedException();

            public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
                throw new NotSupportedException();

            public byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

            public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

            public void Dispose()
            {
            }
        }
    }

    private static byte[] Bytes(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i * 7))];
}
