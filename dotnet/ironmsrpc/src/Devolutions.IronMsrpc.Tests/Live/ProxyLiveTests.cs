using System.Net.Sockets;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Tests.Proxy;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>The proxy in front of a Windows server.</summary>
public class ProxyLiveTests
{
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

        await relaying.WaitAsync(EchoService.Limit);
    }

    /// <summary>The client only knows the account of the proxy, which calls Windows with its own.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.Connect)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy)]
    public async Task InjectsCredentialsIntoWindows(SecurityPackage package, AuthLevel level)
    {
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

        await serving.WaitAsync(EchoService.Limit);
        Assert.Equal(3, filter.Requests.Count);
        Assert.All(filter.Requests, r => Assert.NotNull(r.Stub));
        Assert.Equal(level, Assert.Single(filter.Clients)?.AuthLevel);
    }

    private static SyntaxId SamrInterface => SecurityAccountManager.Interface;

    private static async Task<IRpcTransport> ConnectAsync(string host)
    {
        var tcp = new TcpClient();
        await tcp.ConnectAsync(host, 135);
        return new StreamTransport(tcp.GetStream());
    }

    private static Binder WindowsBinder(string host, AuthLevel level, params SyntaxId[] interfaces) => new(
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
