using System.Collections.Concurrent;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>Connections to the server that the caller of the proxy opens, as a gateway does.</summary>
public class StreamTests
{
    private const string Query = ProxyHost.Query;

    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    /// <summary>A client of a proxy that serves one connection in memory.</summary>
    private static (WinRmClient Client, Task Serving) Connect(WinRmProxy proxy)
    {
        var (near, far) = Duplex.Create();
        var serving = new WinRmServer(TestServer.Options(), proxy).ServeAsync(far);
        var client = new WinRmClient(new WinRmOptions
        {
            ServerName = "proxy",
            Connector = new GivenStream(new ConnectedStream(near)),
            Credential = new("alice", TestServer.Password),
            Authentication = WinRmAuthentication.Ntlm,
        });
        return (client, serving);
    }

    private static void Cut(Stream connection) =>
        Assert.IsType<NetworkStream>(connection).Socket.Shutdown(SocketShutdown.Both);

    private static async Task QueryAndCloseAsync(WinRmProxy proxy)
    {
        var (client, serving) = Connect(proxy);
        await using (client)
        {
            Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
            Assert.Equal("System", (await client.GetAsync("Win32_Process", [("Handle", "4")])).Text("Name"));
        }

        await serving.WaitAsync(Limit);
    }

    [Fact]
    public async Task AnOpenConnection()
    {
        await using var host = new ProxyHost();
        var connection = new ConnectedStream(await host.Server.ConnectAsync());
        await QueryAndCloseAsync(new WinRmProxy(ProxyHost.Unreachable).Over(connection));
    }

    /// <summary>The proxy does not replace the caller's connection with one of its own.</summary>
    [Fact]
    public async Task ALostConnectionIsNotReplaced()
    {
        var failures = new ConcurrentQueue<Exception>();
        await using var host = new ProxyHost();
        var connection = await host.Server.ConnectAsync();
        var (client, _) = Connect(new WinRmProxy(ProxyHost.Unreachable)
        {
            OnFailure = (_, e) => failures.Enqueue(e),
        }.Over(new ConnectedStream(connection)));
        await using var _1 = client;
        Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
        Cut(connection);
        for (var i = 0; i < 2; i++)
        {
            await Assert.ThrowsAsync<WsManFaultException>(async () => await client.QueryAsync(Query).CountAsync());
        }

        Assert.Contains(failures, e => $"{e}".Contains("the connection to the server was used", StringComparison.Ordinal));
    }

    private sealed class Dialer(TestServer server) : IStreamConnector
    {
        public List<Stream> Connections { get; } = [];

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            Assert.Equal("winrm.invalid", host);
            Connections.Add(await server.ConnectAsync());
            return new ConnectedStream(Connections[^1]);
        }
    }

    [Fact]
    public async Task AConnectorIsUsedAgainForALostConnection()
    {
        await using var host = new ProxyHost();
        var dialer = new Dialer(host.Server);
        var (client, _) = Connect(new WinRmProxy(ProxyHost.Unreachable).Over(dialer));
        await using var _1 = client;
        await client.ConnectAsync();
        Assert.Empty(dialer.Connections);
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
        }

        Cut(Assert.Single(dialer.Connections));
        Assert.Equal(2, await client.QueryAsync(Query).CountAsync());
        Assert.Equal(2, dialer.Connections.Count);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TlsByTheProxyOrItsCaller(bool isProxys)
    {
        using var certificates = new Certificates();
        var certificate = certificates.IssueServer("winrm.test");
        await using var host = new ProxyHost(new WinRmServerOptions
        {
            Accounts = TestServer.Options(ProxyHost.ServerUser, ProxyHost.ServerPassword).Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Certificate = certificate,
            RequireChannelBinding = true,
        });
        var upstream = ProxyHost.Unreachable with
        {
            ServerName = "winrm.test",
            UseTls = isProxys,
            TlsOptions = new WinRmTlsOptions { CertificateAuthorities = [certificates.Authority], ExcludeSystemRoots = true },
        };
        var stream = await host.Server.ConnectAsync();
        if (!isProxys)
        {
            var tls = new SslStream(stream, false, (_, _, _, _) => true);
            await tls.AuthenticateAsClientAsync("winrm.test");
            stream = tls;
            upstream = upstream with { TlsServerEndPointHash = SHA256.HashData(certificate.TargetCertificate.RawData) };
        }

        await QueryAndCloseAsync(new WinRmProxy(upstream).Over(new ConnectedStream(stream, IsTlsTerminated: !isProxys)));
    }
}
