using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Client;

public class ConnectionOptionsTests
{
    private const string Secret = "token-in-the-url";

    private static readonly Uri Kdc = new($"https://gateway.example.com/KdcProxy/{Secret}");

    [Fact]
    public void WhatTheConnectorGivesWins()
    {
        var options = new RpcConnectionOptions
        {
            UseCurrentUser = true,
            SecurityContextFactory = _ => throw new InvalidOperationException(),
        };
        var same = options.For(new ConnectedStream(Stream.Null));
        Assert.True(same.UseCurrentUser);
        Assert.NotNull(same.SecurityContextFactory);
        Assert.Null(same.KdcUrl);

        var injected = options.For(new ConnectedStream(Stream.Null) { Credential = EchoService.Alice, KdcUrl = Kdc });
        Assert.Same(EchoService.Alice, injected.Credential);
        Assert.False(injected.UseCurrentUser);
        Assert.Null(injected.SecurityContextFactory);
        Assert.Same(Kdc, injected.KdcUrl);
        Assert.Null(options.Credential);
    }

    [Fact]
    public void TheOptionsDoNotShowSecrets()
    {
        var rpc = new RpcConnectionOptions { Credential = EchoService.Alice, KdcUrl = Kdc };
        var http = new HttpProxyOptions
        {
            Proxy = new Uri($"https://proxy.example.com/{Secret}/rpcproxy.dll"),
            Server = "server",
            Credential = EchoService.Alice,
            KdcUrl = Kdc,
        };
        Assert.DoesNotContain(Secret, rpc.ToString());
        Assert.DoesNotContain(Secret, http.ToString());
        Assert.Contains("proxy.example.com", http.ToString());
    }

    /// <summary>With the credential of each connection.</summary>
    [Fact]
    public async Task ACredentialForEachConnection()
    {
        var bob = new NetworkCredential("bob", "S3cret!", "EXAMPLE");
        var server = new RpcServer(
            [new EchoService(EchoService.First)], new RpcServerOptions
            {
                Accounts = [EchoService.Alice, bob],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            });
        var connector = new QueueConnector(MemoryConnector.To(server), [EchoService.Alice, bob]);
        var options = new RpcConnectionOptions { Package = SecurityPackage.Ntlm, Connector = connector };
        foreach (var name in new[] { @"EXAMPLE\alice", @"EXAMPLE\bob", "" })
        {
            await using var client = await RpcConnection
                .ConnectAsync("server", 49999, EchoService.First, options).WaitAsync(EchoService.Limit);
            var answer = await client.CallAsync(EchoService.First, EchoService.WhoAmI, default);
            Assert.Equal(name, Encoding.UTF8.GetString(answer.ToArray()), ignoreCase: true);
        }
    }

    /// <summary>
    /// A gateway that checks the account of each connection wants one from who asks the endpoint mapper too; another server
    /// is not told who asks.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheEndpointMapperGetsTheCredentialOfTheConnection(bool hasCredential)
    {
        var mapped = new IPEndPoint(IPAddress.Loopback, 49999);
        var mapper = MemoryConnector.To(new RpcServer(
            [new EndpointMapper().Add(EchoService.First, mapped)], new RpcServerOptions
            {
                Accounts = [EchoService.Alice],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                MinimumAuthLevel = hasCredential ? AuthLevel.Connect : AuthLevel.None,
            }));
        var ports = new List<int>();
        var connector = new RedirectingConnector(async (port, token) =>
        {
            ports.Add(port);
            return port == Epm.Port
                ? await mapper.ConnectAsync("server", port, token) with
                {
                    Credential = hasCredential ? EchoService.Alice : null,
                }
                : throw new IOException("mapped");
        });
        var options = new RpcConnectionOptions
        {
            Credential = new NetworkCredential("mallory", "wrong"),
            Package = SecurityPackage.Ntlm,
            Connector = connector,
        };
        await Assert.ThrowsAsync<IOException>(
            () => RpcConnection.ConnectAsync("server", EchoService.First, options).WaitAsync(EchoService.Limit));
        Assert.Equal([Epm.Port, mapped.Port], ports);
    }

    /// <summary>
    /// The endpoint mapper of this machine, as the user who runs the tests: over TCP, since it is a service of Windows.
    /// </summary>
    [SkippableFact]
    public async Task TheCurrentUser()
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        var options = new RpcConnectionOptions { UseCurrentUser = true, Package = SecurityPackage.Ntlm };
        await using var client = await RpcConnection
            .ConnectAsync("localhost", Epm.Port, Epm.Interface, options).WaitAsync(EchoService.Limit);
        Assert.Equal(AuthLevel.PacketPrivacy, client.AuthLevel);
        var unknown = await Assert.ThrowsAsync<RpcException>(() => RpcConnection.MapTcpAsync(client, EchoService.Unknown));
        Assert.Equal(RpcError.EndpointNotFound, unknown.Error);
    }

    private sealed class RedirectingConnector(Func<int, CancellationToken, Task<ConnectedStream>> connect) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            await connect(port, cancellationToken);
    }

    private sealed class QueueConnector(IStreamConnector inner, IEnumerable<NetworkCredential> credentials)
        : IStreamConnector
    {
        private readonly Queue<NetworkCredential> _credentials = new(credentials);

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            await inner.ConnectAsync(host, port, cancellationToken) with
            {
                Credential = _credentials.TryDequeue(out var credential) ? credential : null,
            };
    }
}
