using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.DirectoryReplication;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Tests.Proxy;
using Devolutions.IronMsrpc.Tests.Server;
using Devolutions.IronSmb;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>The proxy in front of a Windows server.</summary>
public class ProxyLiveTests
{
    private const string NeedsTheAccount = "the proxy of the test needs the account itself";

    /// <summary>Less than what a relay gives a side that does nothing at the end of a connection.</summary>
    private static readonly TimeSpan AtOnce = TimeSpan.FromSeconds(3);

    /// <summary>The client authenticates to Windows through the relay, which sees the calls and may deny one.</summary>
    [SkippableTheory]
    [InlineData(AuthLevel.PacketIntegrity)]
    [InlineData(AuthLevel.PacketPrivacy)]
    public async Task RelaysToWindows(AuthLevel level)
    {
        var host = LiveServer.Host;
        var filter = new RecordingFilter { Wanted = [Epm.OpnumMap] };
        var (client, proxy) = DuplexStream.Create();
        var relaying = RpcProxy.RelayAsync(new StreamTransport(proxy), await ConnectAsync(host), new Relay(filter));
        await using (var rpc = await RpcClient.BindAsync(new StreamTransport(client), WindowsBinder(host, level, Epm.Interface)))
        {
            Assert.InRange(await RpcConnection.MapTcpAsync(rpc, SamrInterface), 1, 65535);
            var (request, stub) = Assert.Single(filter.Requests);
            Assert.Equal((Epm.Interface, Epm.OpnumMap), (request.Interface, request.Opnum));
            Assert.Equal(level == AuthLevel.PacketPrivacy, stub is null);

            // Opnum 4, ept_lookup_handle_free: denied here.
            var denied = await Assert.ThrowsAsync<RpcException>(
                () => rpc.CallAsync(Epm.Interface, RecordingFilter.Denied, new byte[24]));
            Assert.Equal(RpcStatus.ErrorAccessDenied, denied.Status);
        }

        await relaying.WaitAsync(AtOnce);
    }

    /// <summary>The client only knows the account of the proxy, which calls Windows with its own.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.Connect)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy)]
    public async Task InjectsCredentialsIntoWindows(SecurityPackage package, AuthLevel level)
    {
        TestGateway.SkipInjection(NeedsTheAccount);
        var host = LiveServer.Host;
        var filter = new RecordingFilter { Wanted = [Epm.OpnumMap] };
        var (client, proxy) = DuplexStream.Create();
        var serving = RpcProxy.TerminateAsync(
            new StreamTransport(proxy),
            async (_, interfaces, token) => await RpcClient.BindAsync(
                await ConnectAsync(host), WindowsBinder(host, AuthLevel.PacketPrivacy, [.. interfaces]), token),
            new()
            {
                Accounts = [ProxyFixture.Bob],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                MinimumAuthLevel = AuthLevel.Connect,
            },
            filter);
        var binder = TestServer.Authenticated(ProxyFixture.Config(level, Epm.Interface), package, ProxyFixture.Bob);
        await using (var rpc = await RpcClient.BindAsync(new StreamTransport(client), binder))
        {
            for (var i = 0; i < 3; i++)
            {
                Assert.InRange(await RpcConnection.MapTcpAsync(rpc, SamrInterface), 1, 65535);
            }
        }

        await serving.WaitAsync(AtOnce);
        Assert.Equal(3, filter.Requests.Count);
        Assert.All(filter.Requests, r => Assert.NotNull(r.Stub));
        Assert.Equal(level, Assert.Single(filter.Clients)?.AuthLevel);
    }

    /// <summary>
    /// Sealed end to end, with the lists of the operations that only read: the reads go through, and the proxy denies a write
    /// and a replication, which the server never sees.
    /// </summary>
    [SkippableFact]
    public async Task RelaysReadsOnly()
    {
        var policy = new RpcPolicy()
            .AllowOperations(SecurityAccountManager.Interface, SecurityAccountManager.ReadOnlyOpnums)
            .AllowOperations(DirectoryReplicationService.Interface, DirectoryReplicationService.ReadOnlyOpnums)
            .RequireAuthLevel(AuthLevel.PacketPrivacy);

        await using (var rpc = await ConnectAsync(SecurityAccountManager.Interface))
        {
            var sam = new SamClient(rpc);
            var server = await sam.OpenServerAsync();
            var name = (await sam.GetDomainsAsync(server)).First(d => d != "Builtin");
            var domain = await sam.OpenDomainAsync(
                server,
                await sam.LookupDomainAsync(server, name),
                DomainAccess.ListAccounts | DomainAccess.Lookup | DomainAccess.CreateAlias);
            Assert.NotEmpty(await sam.GetUsersAsync(domain));
            var denied = await Assert.ThrowsAsync<RpcException>(
                () => sam.CreateAliasAsync(domain, "ironmsrpc-read-only-test", AliasAccess.Delete));
            Assert.Equal(RpcStatus.ErrorAccessDenied, denied.Status);
        }

        await using (var rpc = await ConnectAsync(DirectoryReplicationService.Interface))
        {
            await using var directory = await new DirectoryReplicationClient(rpc).BindAsync();
            var found = await directory.TranslateNamesAsync(
                DirectoryNameFormat.AccountName, DirectoryNameFormat.DistinguishedName, [LiveServer.Credential.UserName]);
            Assert.Equal(DirectoryNameStatus.Success, Assert.Single(found).Status);

            // IDL_DRSGetNCChanges, whatever the stub.
            var denied = await Assert.ThrowsAsync<RpcException>(
                () => rpc.CallAsync(DirectoryReplicationService.Interface, 3, new byte[32]));
            Assert.Equal(RpcStatus.ErrorAccessDenied, denied.Status);
        }

        async Task<RpcClient> ConnectAsync(SyntaxId syntax)
        {
            var host = LiveServer.Host;
            var port = await RpcConnection.MapTcpAsync(host, syntax, TestGateway.Connector);
            var (client, proxy) = DuplexStream.Create();
            _ = RpcProxy.RelayAsync(
                new StreamTransport(proxy), await ProxyLiveTests.ConnectAsync(host, port), new Relay(policy.CreateFilter()));
            return await RpcClient.BindAsync(
                new StreamTransport(client), WindowsBinder(host, AuthLevel.PacketPrivacy, syntax));
        }
    }

    /// <summary>
    /// Clients on sockets, as those of a gateway: when they leave, each relay ends at once, and so does its connection to the
    /// server. DCOM has several.
    /// </summary>
    [SkippableTheory]
    [InlineData("TCP")]
    [InlineData("DCOM")]
    [InlineData("a named pipe")]
    [InlineData("an RPC proxy")]
    public async Task TheRelayEndsWithItsClient(string way)
    {
        TestGateway.SkipInjection(NeedsTheAccount);
        var host = LiveServer.Host;
        SmbClient? smb = null;
        var rpcProxy = way == "an RPC proxy" ? LiveServer.Require("IRONMSRPC_TEST_RPC_PROXY") : null;
        var relays = new Relays(way switch
        {
            "a named pipe" => async (_, _) => await OpenPipeAsync(),
            "an RPC proxy" => async (_, _) => await HttpTransport.ConnectProxyAsync(new HttpProxyOptions
            {
                Proxy = new Uri($"http://{rpcProxy}"),
                Server = host,
                Connector = TestGateway.Connector,
                Credential = LiveServer.Credential,
                Authentication = HttpProxyAuthentication.Ntlm,
            }),
            _ => ConnectAsync,
        });
        var options = LiveServer.Options with { Connector = relays };
        switch (way)
        {
            case "DCOM":
                await using (var dcom = new DcomClient(host, options, pingPeriod: TimeSpan.FromMilliseconds(500)))
                {
                    // WbemLevel1Login.
                    var login = await dcom.ActivateAsync(
                        new Guid("8bc3f05e-d86b-11d0-a075-00c04fb68820"), new Guid("f309ad18-d86a-11d0-a075-00c04fb68820"));
                    for (var i = 0; dcom.Pings < 2; i++)
                    {
                        Assert.True(i < 100, $"no two pings: {dcom.LastPingError}");
                        await Task.Delay(100);
                    }

                    await login.ReleaseAsync();
                }

                Assert.InRange(relays.Running.Count, 2, 4);
                break;
            case "a named pipe":
                await using (var rpc = await RpcConnection.ConnectAsync(
                    host, 135, LocalSessionManager.EnumerationInterface, options with
                    {
                        Bind = new BindConfig(LocalSessionManager.SessionInterface) { AuthLevel = AuthLevel.PacketPrivacy },
                    }))
                {
                    Assert.Contains(await new TerminalServicesClient(rpc).GetSessionsAsync(), session => session.Id == 0);
                }

                break;
            default:
                await using (var rpc = await RpcConnection.ConnectAsync(host, 135, Epm.Interface, options))
                {
                    for (var i = 0; i < 100; i++)
                    {
                        Assert.InRange(await RpcConnection.MapTcpAsync(rpc, SamrInterface), 1, 65535);
                    }
                }

                break;
        }

        await Task.WhenAll(relays.Running).WaitAsync(AtOnce);
        if (smb is not null)
        {
            await smb.DisposeAsync();
        }

        async Task<IRpcTransport> OpenPipeAsync()
        {
            smb = await SmbClient.ConnectAsync(host, new SmbClientOptions());
            var session = await smb.AuthenticateAsync(
                new SmbCredential(LiveServer.Credential) { Package = SecurityPackage.Ntlm });
            return await PipeTransport.OpenAsync(await session.ConnectTreeAsync("IPC$"), LocalSessionManager.Pipe);
        }
    }

    /// <summary>A relay for each connection of a client, on sockets.</summary>
    private sealed class Relays(Func<string, int, Task<IRpcTransport>> connect) : IStreamConnector
    {
        public ConcurrentQueue<Task> Running { get; } = [];

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var server = await connect(host, port);
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var client = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await client.ConnectAsync(listener.LocalEndpoint, cancellationToken);
            var accepted = await listener.AcceptSocketAsync(cancellationToken);
            Running.Enqueue(RpcProxy.RelayAsync(
                new StreamTransport(new NetworkStream(accepted, ownsSocket: true)), server, new Relay(new RpcFilter()), default));
            return new ConnectedStream(new NetworkStream(client, ownsSocket: true));
        }
    }

    private static SyntaxId SamrInterface => SecurityAccountManager.Interface;

    private static async Task<IRpcTransport> ConnectAsync(string host, int port = 135) =>
        new StreamTransport((await TestGateway.Connector.ConnectAsync(host, port)).Stream);

    private static Binder WindowsBinder(string host, AuthLevel level, params SyntaxId[] interfaces)
    {
        TestGateway.SkipInjection(NeedsTheAccount);
        return new(
            new BindConfig(interfaces) { AuthLevel = level, Ndr64 = false },
            SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
            {
                Package = SecurityPackage.Ntlm,
                Credential = LiveServer.Credential,
                TargetName = $"host/{host}",
                DceStyle = true,
                Sign = true,
                Encrypt = true,
            }),
            AuthType.WinNt);
    }
}
