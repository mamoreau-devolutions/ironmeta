using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronRdWeb.Pdu;
using Devolutions.IronRdWeb.Server;
using Xunit;

namespace Devolutions.IronRdWeb.Tests;

/// <summary>The client against the test server.</summary>
public class ClientTests
{
    private const string RdpPath = "/RDWeb/Pages/rdp/notes.rdp";
    private const string IconPath = "/RDWeb/img/notes.png";

    private static readonly FeedOptions s_http = new() { AllowHttp = true };

    [Fact]
    public async Task AFeedWithItsFiles()
    {
        await using var server = FeedTestServer.Start(Options());
        using var http = new FeedHttpClient(As("alice"));
        var client = new FeedClient(http, server.FeedUrl, s_http);
        var workspace = await client.GetFeedAsync();
        Assert.Equal(["Notes", "Secret notes"], Titles(workspace));
        Assert.Equal((SchemaVersion.V2_1, server.FeedUrl), (workspace.Feed.Version, workspace.Url));
        var login = $"{FeedTestServer.LoginPath}?ReturnUrl={FeedDiscovery.FeedPath}";
        Assert.Equal(
            [(302, FeedDiscovery.FeedPath), (401, login), (401, login), (200, login), (200, FeedDiscovery.FeedPath)],
            server.TakeRequests().Select(r => (r.Status, r.Target)));

        // The files come with the cookie, over the connection that is there.
        var notes = workspace.Feed.Resources.First();
        var file = await client.GetRdpFileAsync(workspace, notes.RdpFile!);
        Assert.Equal("rds.example.com", file.Settings.Host);
        Assert.Equal("icon"u8.ToArray(), await client.GetIconAsync(workspace, notes.Icon(32)!));
        var asked = server.TakeRequests();
        Assert.Equal("/RDWeb/img/notes.png?hash=1", asked[1].Target);
        Assert.All(asked, r => Assert.Equal((0, null), (r.Connection, r.Header("Authorization"))));

        // The next login, when the cookie is too old or the connection gone.
        server.ForgetCookies();
        await client.GetFeedAsync();
        server.Options = server.Options with { Close = true };
        await client.GetFeedAsync();
        await client.GetFeedAsync();

        // Another user has another feed; one with the cookie of a login needs no password.
        server.Options = server.Options with { Close = false };
        using var other = new FeedHttpClient(As("bob"));
        var bob = new FeedClient(other, server.FeedUrl, s_http);
        Assert.Equal(["Notes"], Titles(await bob.GetFeedAsync()));
        var session = new FeedSession(server.FeedUrl, s_http);
        session.SetCookie(".ASPXAUTH", bob.LoginCookie!);
        using var nobody = new FeedHttpClient();
        Assert.Equal(["Notes"], Titles(await new FeedClient(nobody, session).GetFeedAsync()));
    }

    /// <summary>A server may close a connection at any time while nothing goes on.</summary>
    [Fact]
    public async Task AConnectionThatIsGone()
    {
        await using var server = FeedTestServer.Start(Options() with { Login = FeedLogin.None });
        var connector = new KeepingConnector();
        using var http = new FeedHttpClient(new FeedHttpOptions { Connector = connector });
        var client = new FeedClient(http, server.FeedUrl, s_http);
        await client.GetFeedAsync();
        connector.Last!.Dispose();
        await client.GetFeedAsync();
        Assert.Equal([0, 1], server.TakeRequests().Select(r => r.Connection));
    }

    [Theory]
    [InlineData(FeedLogin.Windows)]
    [InlineData(FeedLogin.Cookie)]
    public async Task Logins(FeedLogin login)
    {
        await using var server = FeedTestServer.Start(Options() with { Login = login });
        foreach (var schemes in new string[][] { ["Negotiate", "NTLM"], ["Negotiate"], ["NTLM"] })
        {
            server.Options = server.Options with { Schemes = schemes };
            foreach (var package in new[] { SecurityPackage.Ntlm, SecurityPackage.Negotiate })
            {
                using var http = new FeedHttpClient(As("alice") with { Package = package });
                await new FeedClient(http, server.FeedUrl, s_http).GetFeedAsync();
            }
        }

        Assert.Equal(FeedError.Unauthorized, await EndAsync(As("alice") with { Credential = Account("alice", "wrong") }));
        Assert.Equal(FeedError.Unauthorized, await EndAsync(new FeedHttpOptions()));
        server.Options = server.Options with { Schemes = ["Basic"] };
        Assert.Equal(FeedError.Unauthorized, await EndAsync(As("alice")));

        // Version 1.1 for clients that want it.
        server.Options = server.Options with { Login = FeedLogin.None };
        using var nobody = new FeedHttpClient();
        var old = new FeedClient(nobody, server.FeedUrl, s_http with { Version = SchemaVersion.V1_1 });
        Assert.Equal(SchemaVersion.V1_1, (await old.GetFeedAsync()).Feed.Version);

        async Task<FeedError> EndAsync(FeedHttpOptions options)
        {
            using var http = new FeedHttpClient(options);
            var client = new FeedClient(http, server.FeedUrl, s_http);
            return (await Assert.ThrowsAsync<FeedException>(() => client.GetFeedAsync())).Error;
        }
    }

    /// <summary>What a connector gives wins, as Devolutions Gateway injects credentials.</summary>
    [Fact]
    public async Task TheConnectorGivesTheAccount()
    {
        await using var server = FeedTestServer.Start(Options());
        var connector = new KeepingConnector { Credential = Account("bob", "bob's password") };
        using var http = new FeedHttpClient(As("alice") with { Connector = connector });
        Assert.Equal(["Notes"], Titles(await new FeedClient(http, server.FeedUrl, s_http).GetFeedAsync()));
    }

    /// <summary>The login is bound to the TLS connection, and the certificate is checked.</summary>
    [Fact]
    public async Task OverTls()
    {
        using var certificates = new Certificates();
        var certificate = certificates.IssueServer();
        await using var server = FeedTestServer.Start(Options() with
        {
            Certificate = certificate,
            RequireChannelBinding = true,
        });
        foreach (var package in new[] { SecurityPackage.Ntlm, SecurityPackage.Negotiate })
        {
            using var http = new FeedHttpClient(As("alice") with
            {
                Package = package,
                Tls = new FeedTlsOptions
                {
                    CertificateAuthorities = [certificates.Authority],
                    ExcludeSystemRoots = true,
                },
            });
            Assert.Equal(2, (await new FeedClient(http, server.FeedUrl).GetFeedAsync()).Feed.Resources.Count());
        }

        server.TakeRequests();
        using var strict = new FeedHttpClient(As("alice"));
        await Assert.ThrowsAsync<AuthenticationException>(() => new FeedClient(strict, server.FeedUrl).GetFeedAsync());
        Assert.Empty(server.TakeRequests());
        using var any = new FeedHttpClient(As("alice") with
        {
            Tls = new FeedTlsOptions { TrustServerCertificate = true },
        });
        await new FeedClient(any, server.FeedUrl).GetFeedAsync();
        certificate.TargetCertificate.Dispose();
    }

    /// <summary>Another host asks for the credentials, and gets none.</summary>
    [Fact]
    public async Task OtherHostsGetNoCredentials()
    {
        await using var other = FeedTestServer.Start(Options() with { Login = FeedLogin.Windows });
        var elsewhere = other.Url(RdpPath);
        await using var server = FeedTestServer.Start(Options() with
        {
            Pages = new Dictionary<string, FeedResponse>
            {
                ["/away"] = new() { Status = 302, Headers = [("Location", elsewhere.AbsoluteUri)] },
            },
        });
        using var http = new FeedHttpClient(As("alice"));
        var client = new FeedClient(http, server.FeedUrl, s_http);
        var workspace = await client.GetFeedAsync();
        foreach (var link in new[] { elsewhere.AbsoluteUri, "/away" })
        {
            var error = await Assert.ThrowsAsync<FeedException>(
                () => client.GetRdpFileAsync(workspace, FeedFile.Rdp(link)));
            Assert.Equal((FeedError.OtherHost, elsewhere), (error.Error, error.Url));
            Assert.Empty(other.TakeRequests());
        }

        client = new FeedClient(http, server.FeedUrl, s_http with { OtherHosts = OtherHosts.WithoutCredentials });
        await client.GetFeedAsync();
        foreach (var link in new[] { elsewhere.AbsoluteUri, "/away" })
        {
            var error = await Assert.ThrowsAsync<FeedException>(
                () => client.GetRdpFileAsync(workspace, FeedFile.Rdp(link)));
            Assert.Equal(FeedError.Unauthorized, error.Error);
            var asked = Assert.Single(other.TakeRequests());
            Assert.Null(asked.Header("Authorization"));
            Assert.Null(asked.Header("Cookie"));
        }

        other.Options = other.Options with { Login = FeedLogin.None };
        await client.GetRdpFileAsync(workspace, FeedFile.Rdp("/away"));
        var program = await Assert.ThrowsAsync<FeedException>(
            () => client.GetRdpFileAsync(workspace, new FeedFile(".exe", RdpPath)));
        Assert.Equal(FeedError.UnsafeFile, program.Error);
    }

    [Fact]
    public async Task ServersThatDoNotEnd()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var feed = new Uri($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/");
        using var quick = new FeedHttpClient(new FeedHttpOptions { Timeout = TimeSpan.FromMilliseconds(300) });
        var silent = new FeedClient(quick, feed, s_http).GetFeedAsync();
        using (await listener.AcceptTcpClientAsync())
        {
            await Assert.ThrowsAsync<TimeoutException>(() => silent);
        }

        using var http = new FeedHttpClient();
        var workspace = new FeedWorkspace(new Feed { Version = SchemaVersion.V2_0 }, feed);
        var endless = new FeedClient(http, feed, s_http).GetRdpFileAsync(workspace, FeedFile.Rdp("/"));
        using var connection = await listener.AcceptTcpClientAsync();
        var stream = connection.GetStream();
        await stream.ReadExactlyAsync(new byte[16]);
        await stream.WriteAsync("HTTP/1.1 200 -\r\n\r\n"u8.ToArray());
        await Assert.ThrowsAnyAsync<IOException>(async () =>
        {
            while (true)
            {
                await stream.WriteAsync(new byte[65_536]);
            }
        });
        Assert.Equal(FeedError.TooLarge, (await Assert.ThrowsAsync<FeedException>(() => endless)).Error);
    }

    private static NetworkCredential Account(string name, string password) => new(name, password, "EXAMPLE");

    private static FeedHttpOptions As(string user) => new() { Credential = Account(user, $"{user}'s password") };

    private static IEnumerable<string> Titles(FeedWorkspace workspace) => workspace.Feed.Resources.Select(r => r.Name);

    private static FeedServerOptions Options()
    {
        static FeedResource Resource(string id, string title) => new()
        {
            Id = id,
            Title = title,
            Icons = [FeedIcon.Square(32, "Png", "../img/notes.png?hash=1")],
            Folders = ["/Office"],
            Hosts = [new FeedHost("farm", FeedFile.Rdp(RdpPath))],
        };

        var file = new RdpFile();
        file.Set("full address", "rds.example.com");
        return new FeedServerOptions
        {
            Accounts = [Account("alice", "alice's password"), Account("bob", "bob's password")],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Feed = new Feed
            {
                Version = SchemaVersion.V2_1,
                Publishers =
                [
                    new FeedPublisher
                    {
                        Id = "rds.example.com",
                        Name = "Example",
                        Resources = [Resource("1", "Notes"), Resource("2", "Secret notes")],
                    },
                ],
            },
            IsVisible = (user, resource) => user != "bob" || resource.Id != "2",
            Files = new Dictionary<string, byte[]> { [RdpPath] = file.ToArray(), [IconPath] = "icon"u8.ToArray() },
        };
    }

    private sealed class KeepingConnector : IStreamConnector
    {
        public NetworkCredential? Credential { get; init; }

        public Stream? Last { get; private set; }

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host,
            int port,
            CancellationToken cancellationToken = default)
        {
            var connected = await TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken);
            Last = connected.Stream;
            return connected with { Credential = Credential };
        }
    }
}
