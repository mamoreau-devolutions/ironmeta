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
            Proxy = new Uri("https://proxy.example.com"),
            Server = "server",
            Credential = EchoService.Alice,
            KdcUrl = Kdc,
        };
        Assert.DoesNotContain(Secret, rpc.ToString());
        Assert.DoesNotContain(Secret, http.ToString());
    }

    /// <summary>Over TCP, with the credential of each connection; the endpoint mapper is asked without one.</summary>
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
        var port = TestServer.Listen(listener => server.ListenAsync(listener));
        var connector = new QueueConnector([EchoService.Alice, bob]);
        var options = new RpcConnectionOptions { Package = SecurityPackage.Ntlm, Connector = connector };
        foreach (var name in new[] { @"EXAMPLE\alice", @"EXAMPLE\bob", "" })
        {
            await using var client = await RpcConnection
                .ConnectAsync("127.0.0.1", port, EchoService.First, options).WaitAsync(EchoService.Limit);
            var answer = await client.CallAsync(EchoService.First, EchoService.WhoAmI, default);
            Assert.Equal(name, Encoding.UTF8.GetString(answer.ToArray()), ignoreCase: true);
        }
    }

    /// <summary>The endpoint mapper of this machine, as the user who runs the tests.</summary>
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

    private sealed class QueueConnector(IEnumerable<NetworkCredential> credentials) : IStreamConnector
    {
        private readonly Queue<NetworkCredential> _credentials = new(credentials);

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            await TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken) with
            {
                Credential = _credentials.TryDequeue(out var credential) ? credential : null,
            };
    }
}
