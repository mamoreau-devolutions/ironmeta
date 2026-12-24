using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Proxy;

/// <summary>
/// A server with the shares <c>data</c> and <c>other</c>, and a proxy to it for one connection.
/// </summary>
internal sealed class ProxyFixture : IAsyncDisposable
{
    public const string User = "bob";

    public const string Password = "Builder-2026";

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly TaskCompletionSource<Stream> _inMemory = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<SmbClient> _clients = [];

    private ProxyFixture(TestServer server) => Server = server;

    public TestServer Server { get; }

    /// <summary>The proxy, which ends with its client.</summary>
    public Task Proxying { get; private set; } = Task.CompletedTask;

    /// <summary>The proxy's end of the connection of its client, once there is one.</summary>
    public LeavingStream? Client { get; private set; }

    public IPEndPoint Address => (IPEndPoint)_listener.LocalEndpoint;

    /// <summary>An account of the proxy, not of the server.</summary>
    public static SmbCredential ProxyCredential { get; } = TestServer.CredentialOf(User, Password);

    /// <summary>What the proxy tells its clients.</summary>
    public static InboundOptions Inbound { get; } = new()
    {
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
        Accounts = [new NetworkCredential(User, Password)],
        LoginTimeout = TestServer.TimeToLogIn,
    };

    /// <summary>
    /// No request on a share is signed: SMB 3.1.1 signs TREE_CONNECT, which a relay cannot answer then.
    /// </summary>
    public static SmbClientOptions Unsigned(SmbClientOptions options) => options with
    {
        Dialects = [Dialect.Smb202, Dialect.Smb21, Dialect.Smb30, Dialect.Smb302],
        AlwaysSign = false,
    };

    /// <summary>A proxy that relays.</summary>
    public static ProxyFixture Relay(IRequestFilter filter, ServerSetup? setup = null)
    {
        var fixture = Start(setup);
        fixture.Proxying = fixture.AcceptAsync(async client =>
        {
            var server = await TestNetwork.Instance.ConnectAsync(fixture.Server.Address);
            await SmbProxy.RelayAsync(client, server, filter);
        });
        return fixture;
    }

    /// <summary>
    /// A proxy that terminates: clients authenticate as its user, and it as that of the server, encrypting unless
    /// <paramref name="customize"/> says otherwise.
    /// </summary>
    public static ProxyFixture Terminate(
        IRequestFilter filter,
        InboundOptions? inbound = null,
        TestServer? server = null,
        Func<IRequestSession, IRequestSession>? wrap = null,
        Func<SmbSession, IPipeInterceptor>? pipes = null,
        Func<SmbClientOptions, SmbClientOptions>? customize = null,
        CancellationToken cancellationToken = default)
    {
        var fixture = Start(null, server);
        fixture.Proxying = fixture.AcceptAsync(async client =>
        {
            var upstream = await fixture.Server.AuthenticateAsync(
                customize ?? (options => options with { Encryption = EncryptionMode.Required }));
            var session = wrap?.Invoke(upstream) ?? upstream;
            await (pipes is null
                ? SmbProxy.TerminateAsync(client, session, inbound ?? Inbound, filter, cancellationToken)
                : SmbProxy.TerminateAsync(
                    client, session, inbound ?? Inbound, filter, pipes(upstream), cancellationToken));
        });
        return fixture;
    }

    /// <summary>The path of a file of the share <c>data</c>.</summary>
    public string PathOf(string relative) => Server.PathOf(relative);

    /// <summary>A session through the proxy.</summary>
    public async Task<SmbSession> AuthenticateAsync(
        SmbCredential credential, Func<SmbClientOptions, SmbClientOptions>? customize = null)
    {
        var options = Server.Options with { Host = Address.Address.ToString(), Port = Address.Port };
        var client = await SmbClient.ConnectAsync("localhost", customize?.Invoke(options) ?? options);
        _clients.Add(client);
        return await client.AuthenticateAsync(credential);
    }

    public static async Task ReadsAsync(SmbTree tree, string path, string content) =>
        Assert.Equal(content, Encoding.UTF8.GetString(await tree.ReadAllBytesAsync(path)));

    /// <summary>Waits for the proxy to end, which it does with its client.</summary>
    public Task FinishAsync()
    {
        _clients.ForEach(client => client.Dispose());
        return Proxying.WaitAsync(TestServer.Patience);
    }

    public async ValueTask DisposeAsync()
    {
        _clients.ForEach(client => client.Dispose());
        TestNetwork.Close(Address);
        _listener.Dispose();
        await Server.DisposeAsync();
    }

    private static ProxyFixture Start(ServerSetup? setup, TestServer? server = null)
    {
        server ??= LocalServer.Start((setup ?? new ServerSetup()) with
        {
            Shares =
            [
                new ShareSetup(TestServer.Share) { Compress = true },
                new ShareSetup("other") { Subdirectory = "other" },
            ],
        });
        Directory.CreateDirectory(server.PathOf("docs"));
        File.WriteAllText(server.PathOf("docs/real.txt"), "the real file");
        File.WriteAllText(server.PathOf("secret.txt"), "secret");
        var fixture = new ProxyFixture(server);
        fixture._listener.Start();
        TestNetwork.Listen(fixture.Address, stream => fixture._inMemory.TrySetResult(stream));
        return fixture;
    }

    private async Task AcceptAsync(Func<Stream, Task> serve)
    {
        async Task<Stream> AcceptTcpAsync()
        {
            var client = await _listener.AcceptTcpClientAsync();
            client.NoDelay = true;
            return client.GetStream();
        }

        Client = new LeavingStream(await await Task.WhenAny(_inMemory.Task, AcceptTcpAsync()));
        await serve(Client);
    }
}
