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

    [Theory]
    [InlineData(SecurityBackend.System, false, false, false, SecurityBackend.System)]
    [InlineData(SecurityBackend.System, false, true, false, SecurityBackend.Portable)]
    [InlineData(SecurityBackend.System, false, false, true, SecurityBackend.Portable)]
    [InlineData(SecurityBackend.System, true, true, false, SecurityBackend.Portable)]
    [InlineData(SecurityBackend.System, true, false, true, SecurityBackend.System)]
    [InlineData(SecurityBackend.Auto, true, true, false, SecurityBackend.Auto)]
    [InlineData(SecurityBackend.Portable, false, false, false, SecurityBackend.Portable)]
    public void WhatTheConnectorGivesIsForThePortableLibrary(
        SecurityBackend backend, bool useCurrentUser, bool givesCredential, bool givesKdc, SecurityBackend expected)
    {
        var options = new RpcConnectionOptions
        {
            Backend = backend,
            UseCurrentUser = useCurrentUser,
            Credential = useCurrentUser ? null : EchoService.Alice,
        };
        var connection = new ConnectedStream(Stream.Null)
        {
            Credential = givesCredential ? EchoService.Alice : null,
            KdcUrl = givesKdc ? Kdc : null,
        };
        Assert.Equal(expected, options.For(connection).Backend);

        // As the shared options do.
        var shared = new ClientSecurityOptions
        {
            Backend = backend,
            UseCurrentUser = useCurrentUser,
            Credential = options.Credential,
            TargetName = "host/server",
        };
        Assert.Equal(expected, shared.For(connection).Backend);
    }

    /// <summary>That of a proxy, for the current user as for an account.</summary>
    [SkippableFact]
    public void TheLibraryOfWindowsTakesAKdcProxy()
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        var proxy = new Uri("https://gateway.example.com/KdcProxy");
        var account = new RpcConnectionOptions
        {
            Credential = EchoService.Alice,
            Backend = SecurityBackend.System,
            KdcUrl = proxy,
        };
        var currentUser = new RpcConnectionOptions { UseCurrentUser = true }
            .For(new ConnectedStream(Stream.Null) { KdcUrl = proxy });
        foreach (var options in new[] { account, currentUser, currentUser.WithCapturedUser() })
        {
            Assert.NotNull(options.CreateBinder("server", EchoService.First));
        }
    }

    /// <summary>The library of Windows takes no KDC, and other systems do not have it.</summary>
    [Fact]
    public void WhatTheLibraryCannotDoIsAnError()
    {
        var options = new RpcConnectionOptions
        {
            Credential = EchoService.Alice,
            Backend = SecurityBackend.System,
            KdcUrl = new Uri("tcp://kdc.example.com:88"),
        };
        var error = Record.Exception(() => options.CreateBinder("server", EchoService.First));
        Assert.IsType(
            OperatingSystem.IsWindows() ? typeof(NotSupportedException) : typeof(PlatformNotSupportedException), error);
    }

    /// <summary>An account with its password, by the SSPI of Windows, on a server that checks it.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy, true)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy, false)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketIntegrity, true)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketPrivacy, true)]
    public async Task AnAccountWithTheLibraryOfWindows(SecurityPackage package, AuthLevel level, bool headerSigning)
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        var server = new RpcServer(
            [new EchoService(EchoService.First)], new RpcServerOptions
            {
                Accounts = [EchoService.Alice],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            });
        var options = new RpcConnectionOptions
        {
            Credential = EchoService.Alice,
            Backend = SecurityBackend.System,
            Package = package,
            Connector = MemoryConnector.To(server),
            Bind = new BindConfig { AuthLevel = level, HeaderSigning = headerSigning },
        };
        await using var client = await RpcConnection
            .ConnectAsync("server", 49999, EchoService.First, options).WaitAsync(EchoService.Limit);
        for (var i = 0; i < 3; i++)
        {
            var answer = await client.CallAsync(EchoService.First, EchoService.WhoAmI, default);
            Assert.Equal(@"EXAMPLE\alice", Encoding.UTF8.GetString(answer.ToArray()), ignoreCase: true);
        }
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
