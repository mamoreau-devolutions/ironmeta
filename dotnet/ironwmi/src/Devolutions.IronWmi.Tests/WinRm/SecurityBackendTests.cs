using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Tests.Proxy;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

/// <summary><see cref="WinRmOptions.Backend"/>: the portable security library, or that of Windows.</summary>
public sealed class SecurityBackendTests : IDisposable
{
    /// <summary>That of <see cref="WindowsUserKind.LoggedOn"/>, whose session is open before the tests start.</summary>
    private static readonly NetworkCredential s_alice = new("alice", "password", "EXAMPLE");

    private readonly Certificates _certificates = new();

    static SecurityBackendTests() => TestAssemblies.Load();

    public static TheoryData<WinRmAuthentication, bool, bool> Ways
    {
        get
        {
            var ways = new TheoryData<WinRmAuthentication, bool, bool>();
            foreach (var authentication in new[] { WinRmAuthentication.Ntlm, WinRmAuthentication.Negotiate })
            {
                foreach (var useTls in new[] { false, true })
                {
                    ways.Add(authentication, useTls, false);
                    ways.Add(authentication, useTls, true);
                }
            }

            return ways;
        }
    }

    public void Dispose() => _certificates.Dispose();

    /// <summary>
    /// Windows logs in and encrypts the messages over HTTP, and binds the login to the certificate over HTTPS; also on the
    /// connection that takes the place of a lost one.
    /// </summary>
    [SkippableTheory]
    [MemberData(nameof(Ways))]
    public async Task Windows(WinRmAuthentication authentication, bool useTls, bool isCurrentUser)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        var service = new ScriptedService((envelope, _) => Task.FromResult(envelope));
        await using var server = new TestServer(service, ServerOptions(useTls));
        var network = LossyNetwork.Before(server);
        var factory = new RecordingFactory();
        var options = server.Client() with
        {
            Authentication = authentication,
            Credential = isCurrentUser ? null : s_alice,
            UseCurrentUser = isCurrentUser,
            Backend = SecurityBackend.System,
            SecurityContextFactory = factory,
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
            Connector = network,
            RobustConnections = true,
        };
        var envelope = WsMan.RobustTests.Envelope().Replace(
            "<s:Body/>", $"<s:Body>{new string('x', 2000)}</s:Body>", StringComparison.Ordinal);
        if (isCurrentUser)
        {
            await NetworkUser.RunAsync(s_alice, RunAsync);
        }
        else
        {
            await RunAsync();
        }

        Assert.Equal([SecurityBackend.System, SecurityBackend.System], factory.Backends);
        Assert.All(service.Clients, client => Assert.Equal(("alice", "EXAMPLE"), (client.User, client.Domain)));

        async Task RunAsync()
        {
            await using var transport = new WinRmTransport(options);
            for (var losses = 0; losses < 2; losses++)
            {
                network.Losses = losses;
                Assert.Contains("<s:Body>xxx", await transport.SendAsync(envelope), StringComparison.Ordinal);
            }
        }
    }

    /// <summary>The proxy to its server.</summary>
    [SkippableFact]
    public async Task OutOfTheProxy()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        await using var server = new TestServer(
            new ScriptedService((envelope, _) => Task.FromResult(envelope)), ServerOptions(useTls: false));
        var factory = new RecordingFactory();
        var proxy = new WinRmProxy(server.Client() with
        {
            Credential = s_alice,
            Backend = SecurityBackend.System,
            SecurityContextFactory = factory,
        });
        await using var front = new TestServer(proxy.Over(server));
        await using var transport = new WinRmTransport(front.Client());
        var envelope = WsMan.RobustTests.Envelope();
        Assert.Contains("Envelope", await transport.SendAsync(envelope), StringComparison.Ordinal);
        Assert.Equal([SecurityBackend.System], factory.Backends);
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task OverDcom(SecurityPackage package, bool isCurrentUser)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        await using var server = new DcomHost(account: s_alice);
        var options = server.Client with
        {
            Authentication = package,
            Credential = isCurrentUser ? null : s_alice,
            UseCurrentUser = isCurrentUser,
            Backend = SecurityBackend.System,
        };
        await (isCurrentUser ? NetworkUser.RunAsync(s_alice, RunAsync) : RunAsync());

        async Task RunAsync()
        {
            await using var client = await WmiClient.ConnectAsync(options);
            Assert.NotEmpty(await client.QueryAsync("SELECT * FROM Win32_Process").ToListAsync());
        }
    }

    /// <summary>What the chosen library cannot do never goes to the other one, over DCOM either.</summary>
    [Fact]
    public async Task RefusalsOverDcom()
    {
        await using var server = new DcomHost();
        var options = server.Client with { Backend = SecurityBackend.System, KdcUrl = new Uri("tcp://kdc.example.com") };
        var error = await Assert.ThrowsAnyAsync<Exception>(() => WmiClient.ConnectAsync(options));
        Assert.IsType(OperatingSystem.IsWindows() ? typeof(NotSupportedException) : typeof(PlatformNotSupportedException), error);
    }

    /// <summary>Another try over the other transport could lock the account.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ARefusedLoginIsNotTriedAgain(SecurityPackage package)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        await using var server = new TestServer(
            new ScriptedService((envelope, _) => Task.FromResult(envelope)), ServerOptions(useTls: false));
        await using var host = new DcomHost(account: s_alice);
        var wrong = new NetworkCredential("alice", "wrong", "EXAMPLE");
        var network = new Counting(host);
        var dcom = host.Client with { Credential = wrong, Authentication = package, Backend = SecurityBackend.System, Connector = network };
        var winRm = server.Client() with
        {
            Credential = wrong,
            Authentication = package == SecurityPackage.Ntlm ? WinRmAuthentication.Ntlm : WinRmAuthentication.Negotiate,
            Backend = SecurityBackend.System,
        };
        var error = await Assert.ThrowsAsync<WinRmException>(() => WmiQueryClient.ConnectAsync(winRm, dcom));
        Assert.Equal((WinRmError.AuthenticationFailed, 0), (error.Error, network.Connections));

        var refusal = await Assert.ThrowsAsync<SecurityContextException>(() => WmiClient.ConnectAsync(dcom));
        Assert.Equal(SecurityError.LogonDenied, refusal.Error);
        Assert.False(WmiQueryClient.IsUnavailable(refusal));
        Assert.Equal(1, network.Connections);
    }

    /// <summary>The caller has its thread back while the login over DCOM waits for a KDC that says nothing.</summary>
    [Fact]
    public async Task ASilentKdcDoesNotHoldTheCaller()
    {
        using var kdc = new TcpListener(IPAddress.Loopback, 0);
        kdc.Start();
        await using var host = new DcomHost();
        using var stop = new CancellationTokenSource();
        var connecting = WmiClient.ConnectAsync(
            host.Client with
            {
                Credential = new NetworkCredential("alice", "s3cret!", "EXAMPLE.COM"),
                Authentication = SecurityPackage.Kerberos,
                Backend = SecurityBackend.Portable,
                KdcUrl = new Uri($"tcp://127.0.0.1:{((IPEndPoint)kdc.LocalEndpoint).Port}"),
            },
            stop.Token);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using var question = await kdc.AcceptSocketAsync(limit.Token);
        Assert.False(connecting.IsCompleted);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connecting);
    }

    /// <summary>Nor while Windows looks for the KDC of a domain that does not exist.</summary>
    [SkippableFact]
    public async Task WindowsDoesNotHoldTheCaller()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        await using var host = new DcomHost();
        var network = new Watched();
        var options = host.Client with
        {
            Credential = new NetworkCredential("alice@nowhere.invalid", "s3cret!"),
            Authentication = SecurityPackage.Kerberos,
            Backend = SecurityBackend.System,
            Connector = network,
        };

        // The network does not wait, so all that ends on another thread was given to it by the login. The caller has a thread
        // of its own, which nothing else runs on.
        var (caller, connecting) = await Task.Factory.StartNew(
            () =>
            {
                var task = WmiClient.ConnectAsync(options);
                ((IAsyncResult)task).AsyncWaitHandle.WaitOne();
                return (Environment.CurrentManagedThreadId, task);
            },
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);
        Assert.NotNull(network.ClosedOn);
        Assert.NotEqual(caller, network.ClosedOn);
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => connecting);
        Assert.False(WmiQueryClient.IsUnavailable(error));
    }

    /// <summary>What Devolutions Gateway gives with a connection is not for Windows.</summary>
    [Fact]
    public async Task TheCredentialOfAConnectionIsForThePortableOne()
    {
        await using var server = new TestServer(new ScriptedService((envelope, _) => Task.FromResult(envelope)));
        var factory = new RecordingFactory();
        await using var transport = new WinRmTransport(server.Client() with
        {
            Credential = null,
            Backend = SecurityBackend.System,
            SecurityContextFactory = factory,
            Connector = new Giving(server),
        });
        Assert.Equal("a", await transport.SendAsync("a"));
        Assert.Equal([SecurityBackend.Portable], factory.Backends);
    }

    /// <summary>What the chosen library cannot do never goes to the other one.</summary>
    [SkippableFact]
    public async Task Refusals()
    {
        Assert.Throws<ArgumentException>(() => new WinRmTransport(Options() with
        {
            Authentication = WinRmAuthentication.CredSsp,
        }));
        await FailsAsync<NotSupportedException>(Options() with
        {
            Backend = SecurityBackend.Portable,
            Credential = null,
            UseCurrentUser = true,
        });
        if (!OperatingSystem.IsWindows())
        {
            await FailsAsync<PlatformNotSupportedException>(Options());
            return;
        }

        await FailsAsync<NotSupportedException>(Options() with { KdcUrl = new Uri("tcp://kdc.example.com") });

        static WinRmOptions Options() => new()
        {
            ServerName = "server.example.com",
            Connector = new Nowhere(),
            Credential = s_alice,
            Backend = SecurityBackend.System,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };

        static async Task FailsAsync<T>(WinRmOptions options)
            where T : Exception
        {
            await using var transport = new WinRmTransport(options);
            await Assert.ThrowsAsync<T>(() => transport.ConnectAsync());
        }
    }

    private WinRmServerOptions ServerOptions(bool useTls) => new()
    {
        Accounts = [s_alice],
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
        Certificate = useTls ? _certificates.IssueServer() : null,
        RequireChannelBinding = useTls,
        RobustConnections = true,
    };

    /// <summary>Remembers which libraries it used.</summary>
    private sealed class RecordingFactory : ISecurityContextFactory
    {
        public List<SecurityBackend> Backends { get; } = [];

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Backends.Add(options.ResolveBackend());
            return SspiSecurityContextFactory.Instance.CreateClient(options);
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    private sealed class Giving(TestServer server) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            new((await server.ConnectAsync(host, port, cancellationToken)).Stream)
            {
                Credential = new NetworkCredential("alice", TestServer.Password),
            };
    }

    private sealed class Counting(DcomHost server) : IStreamConnector
    {
        public int Connections { get; private set; }

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            Connections++;
            return server.ConnectAsync(host, port, cancellationToken);
        }
    }

    /// <summary>A connection that is there at once and has no data, and the thread that closes it.</summary>
    private sealed class Watched : IStreamConnector
    {
        public int? ClosedOn { get; private set; }

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            new(new ConnectedStream(new Stream(this)));

        private sealed class Stream(Watched owner) : MemoryStream
        {
            protected override void Dispose(bool disposing)
            {
                owner.ClosedOn ??= Environment.CurrentManagedThreadId;
                base.Dispose(disposing);
            }
        }
    }

    private sealed class Nowhere : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            new(new ConnectedStream(new MemoryStream()));
    }
}
