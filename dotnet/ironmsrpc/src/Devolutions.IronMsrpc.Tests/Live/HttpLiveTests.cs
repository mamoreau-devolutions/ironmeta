using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// RPC over HTTP to the endpoint mapper of the server, on port 593, and through the RPC proxy (IIS) of
/// <c>IRONMSRPC_TEST_RPC_PROXY</c>: over HTTP, then over HTTPS if <c>IRONMSRPC_TEST_RPC_PROXY_HTTPS</c> is its port,
/// with the certificate, or that of its CA, in the file <c>IRONMSRPC_TEST_RPC_PROXY_CA</c>.
/// </summary>
public class HttpLiveTests
{
    private const string OverTcpOnly = "the gateway authenticates RPC over TCP, not over HTTP";

    private static readonly SyntaxId Drsuapi = new("e3514235-4b06-11d1-ab04-00c04fc2dcd2", 4, 0);

    /// <summary>Authenticated and sealed, with enough calls to need acknowledgments both ways.</summary>
    [SkippableFact]
    public async Task Direct()
    {
        TestGateway.SkipInjection(OverTcpOnly);
        var options = LiveServer.Options;
        await using var rpc = await RpcClient.BindAsync(
            await HttpTransport.ConnectDirectAsync(LiveServer.Host, 593, TestGateway.Connector),
            options.CreateBinder(LiveServer.Host, Epm.Interface));
        Assert.Equal(AuthLevel.PacketPrivacy, rpc.AuthLevel);
        await MapAsync(rpc, 1000);
    }

    [SkippableFact]
    public async Task Version1()
    {
        TestGateway.SkipInjection(OverTcpOnly);
        await using var rpc = await RpcClient.BindAsync(
            await HttpTransport.ConnectV1Async(LiveServer.Host, 593, TestGateway.Connector),
            new RpcConnectionOptions().CreateBinder(LiveServer.Host, Epm.Interface));
        await MapAsync(rpc, 1);
    }

    /// <summary>With IN channels of the smallest content length, which are recycled several times.</summary>
    [SkippableTheory]
    [InlineData(HttpProxyAuthentication.Ntlm)]
    [InlineData(HttpProxyAuthentication.Negotiate)]
    [InlineData(HttpProxyAuthentication.Kerberos)]
    public async Task ThroughAProxy(HttpProxyAuthentication authentication)
    {
        var proxy = new Uri($"http://{LiveServer.Require("IRONMSRPC_TEST_RPC_PROXY")}");
        await ThroughAsync(ProxyOptions(proxy, authentication));
    }

    /// <summary>The authentication is bound to the certificate of the proxy, as Extended Protection wants it.</summary>
    [SkippableTheory]
    [InlineData(HttpProxyAuthentication.Ntlm)]
    [InlineData(HttpProxyAuthentication.Kerberos)]
    public async Task ThroughAProxyOverHttps(HttpProxyAuthentication authentication)
    {
        var host = LiveServer.Require("IRONMSRPC_TEST_RPC_PROXY");
        var proxy = new Uri($"https://{host}:{LiveServer.Require("IRONMSRPC_TEST_RPC_PROXY_HTTPS")}");
        var options = ProxyOptions(proxy, authentication);
        if (Environment.GetEnvironmentVariable("IRONMSRPC_TEST_RPC_PROXY_CA") is { Length: > 0 } file)
        {
            var ca = new X509Certificate2Collection();
            ca.ImportFromPemFile(file);
            options = options with
            {
                CertificateValidationCallback = (_, certificate, chain, _) =>
                {
                    chain!.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    chain.ChainPolicy.CustomTrustStore.AddRange(ca);
                    var leaf = (X509Certificate2)certificate!;
                    return leaf.MatchesHostname(host) && chain.Build(leaf);
                },
            };
        }

        await ThroughAsync(options);
    }

    private static HttpProxyOptions ProxyOptions(Uri proxy, HttpProxyAuthentication authentication) => new()
    {
        Proxy = proxy,
        Server = LiveServer.Host,
        Connector = TestGateway.Connector,
        Credential = LiveServer.Credential,
        Backend = LiveServer.Backend,
        Authentication = authentication,
        KdcUrl = authentication == HttpProxyAuthentication.Ntlm || LiveServer.Backend == SecurityBackend.System
            ? null
            : LiveServer.Kdc,
        ChannelLifetime = 128 * 1024,
    };

    private static async Task ThroughAsync(HttpProxyOptions options)
    {
        TestGateway.SkipInjection(OverTcpOnly);
        var transport = await HttpTransport.ConnectProxyAsync(options);
        await using var rpc = await RpcClient.BindAsync(
            transport, LiveServer.OptionsFor(SecurityPackage.Ntlm).CreateBinder(LiveServer.Host, Epm.Interface));
        await MapAsync(rpc, 2000);
        Assert.InRange(transport.Recycled.In, 2, 100);
    }

    private static async Task MapAsync(RpcClient rpc, int calls)
    {
        var port = await RpcConnection.MapTcpAsync(rpc, Drsuapi);
        for (var i = 1; i < calls; i++)
        {
            Assert.Equal(port, await RpcConnection.MapTcpAsync(rpc, Drsuapi));
        }
    }
}
