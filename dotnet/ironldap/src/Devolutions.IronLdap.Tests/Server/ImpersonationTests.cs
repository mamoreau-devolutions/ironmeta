using System.Net.Security;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Principal;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Proxy;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>
/// An application that impersonates a Windows user, to whom Windows may refuse TLS: TLS is the process's, and the rest
/// the user's.
/// </summary>
public sealed class ImpersonationTests : IDisposable
{
    private readonly Certificates _certificates = new();

    /// <summary>
    /// Loads all assemblies first. The runtime loads them when code first needs them, as the user of the thread: the
    /// anonymous user may not read them, and the runtime keeps that failure for the rest of the process.
    /// </summary>
    static ImpersonationTests()
    {
        var names = new HashSet<string>();
        var assemblies = new Stack<Assembly>([typeof(ImpersonationTests).Assembly]);
        while (assemblies.TryPop(out var assembly))
        {
            foreach (var name in assembly.GetReferencedAssemblies())
            {
                if (names.Add(name.FullName))
                {
                    assemblies.Push(Assembly.Load(name));
                }
            }
        }
    }

    /// <summary>Who impersonates, whether other threads do too, and how TLS starts.</summary>
    public static TheoryData<WindowsUserKind, bool, LdapTlsMode> Connections
    {
        get
        {
            var connections = new TheoryData<WindowsUserKind, bool, LdapTlsMode>();
            foreach (var tls in new[] { LdapTlsMode.StartTls, LdapTlsMode.Ldaps })
            {
                connections.Add(WindowsUserKind.Identified, false, tls);
                connections.Add(WindowsUserKind.Identified, true, tls);
                connections.Add(WindowsUserKind.Anonymous, false, tls);
                connections.Add(WindowsUserKind.LoggedOn, false, tls);
                connections.Add(WindowsUserKind.LoggedOn, true, tls);
            }

            return connections;
        }
    }

    public void Dispose() => _certificates.Dispose();

    [SkippableTheory]
    [MemberData(nameof(Connections))]
    public async Task Connects(WindowsUserKind kind, bool flows, LdapTlsMode tls)
    {
        RequireWindows();
        await using var server = StartServer();
        var stream = await OpenAsync(server, tls);
        var process = Current();
        (string?, TokenImpersonationLevel) caller = default;
        var asked = new List<(string?, TokenImpersonationLevel)>();
        var options = Options(tls, TestServer.Simple);
        options = options with
        {
            TlsOptions = options.TlsOptions with
            {
                CertificateValidationCallback = (_, _, _, errors) =>
                {
                    asked.Add(Current());
                    return errors == SslPolicyErrors.None;
                },
            },
        };
        await using var client = await RunAsync(kind, flows, () =>
        {
            caller = Current();
            return LdapClient.ConnectAsync(new ConnectedStream(stream), options);
        });
        Assert.Equal($"dn:{TestServer.Admin}", await client.WhoAmIAsync());
        Assert.Equal(process, stream.FirstWriterOfTls);

        // Nothing passes the user of a thread on to the others.
        var user = Assert.Single(asked);
        Assert.True(user == caller || (!flows && user == process), $"{user} was asked");
    }

    /// <summary>TLS is the process's, but the bind after it is that of the current user, who is the caller.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, false)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task BindsAsTheCaller(WindowsUserKind kind, bool flows)
    {
        RequireWindows();
        await using var server = StartServer();
        var stream = await OpenAsync(server, LdapTlsMode.Ldaps);
        var factory = new Users();
        (string?, TokenImpersonationLevel) caller = default;
        await using var client = await RunAsync(kind, flows, () =>
        {
            caller = Current();
            return LdapClient.ConnectAsync(
                new ConnectedStream(stream),
                Options(LdapTlsMode.Ldaps, LdapAuthentication.Sasl(new LdapCredentials
                {
                    Package = SecurityPackage.Ntlm,
                    Credential = null,
                    UseCurrentUser = true,
                    SecurityContextFactory = factory,
                })));
        });
        Assert.Equal($"dn:{TestServer.Admin}", await client.WhoAmIAsync());
        Assert.Equal([caller], factory.Seen);
    }

    /// <summary>
    /// Only the user may have the key of a certificate that authenticates them. Whether Windows lets them run TLS is not
    /// for this test to say.
    /// </summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified)]
    [InlineData(WindowsUserKind.LoggedOn)]
    public async Task ClientCertificatesAreOfTheCaller(WindowsUserKind kind)
    {
        RequireWindows();
        using var certificate = _certificates.Issue("client");
        await using var server = StartServer();
        var stream = await OpenAsync(server, LdapTlsMode.Ldaps);
        var options = Options(LdapTlsMode.Ldaps, null);
        (string?, TokenImpersonationLevel) caller = default;
        var error = await RunAsync(kind, true, () =>
        {
            caller = Current();
            return Record.ExceptionAsync(async () =>
            {
                await using var client = await LdapClient.ConnectAsync(
                    new ConnectedStream(stream),
                    options with { TlsOptions = options.TlsOptions with { ClientCertificate = certificate } });
            });
        });
        Assert.True(
            error is null or AuthenticationException or System.Security.Cryptography.CryptographicException,
            error?.ToString());
        Assert.Equal(error is null ? caller : null, stream.FirstWriterOfTls);
    }

    [SkippableTheory]
    [MemberData(nameof(Connections))]
    public async Task Serves(WindowsUserKind kind, bool flows, LdapTlsMode tls)
    {
        RequireWindows();
        var server = new LdapServer(TestServer.Directory(), new LdapServerOptions
        {
            Certificate = _certificates.IssueServer(),
        });
        var (near, far) = Duplex.Create();
        var stream = new Watched(far, tls);
        var serving = RunAsync(kind, flows, async () =>
        {
            await server.ServeAsync(stream, tls == LdapTlsMode.Ldaps);
            return true;
        });
        await CheckAsync(near, tls);
        await serving.WaitAsync(ScriptedServer.Patience);
        Assert.Equal(Current(), stream.FirstWriterOfTls);
    }

    /// <summary>TLS on both sides.</summary>
    [SkippableTheory]
    [MemberData(nameof(Connections))]
    public async Task Relays(WindowsUserKind kind, bool flows, LdapTlsMode tls)
    {
        RequireWindows();
        await using var server = StartServer();
        var proxy = new LdapProxy(new LdapProxyOptions
        {
            Upstream = Options(tls, null),
            Certificate = _certificates.IssueServer(),
        });
        var upstream = await OpenAsync(server, tls);
        var (near, far) = Duplex.Create();
        var stream = new Watched(far, tls);
        var serving = RunAsync(kind, flows, async () =>
        {
            await proxy.RelayAsync(stream, new ConnectedStream(upstream), null, tls == LdapTlsMode.Ldaps);
            return true;
        });
        await CheckAsync(near, tls);
        await serving.WaitAsync(ScriptedServer.Patience);
        Assert.Equal(Current(), stream.FirstWriterOfTls);
        Assert.Equal(Current(), upstream.FirstWriterOfTls);
    }

    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task ServesAKdcProxy(WindowsUserKind kind, bool flows)
    {
        RequireWindows();
        var proxy = new KdcProxy("127.0.0.1", 1, _certificates.IssueServer());
        var (near, far) = Duplex.Create();
        var stream = new Watched(far, LdapTlsMode.Ldaps);
        var serving = RunAsync(kind, flows, async () =>
        {
            await proxy.ServeAsync(stream, default);
            return true;
        });
        await using var tls = new SslStream(near, false, (_, _, _, _) => true);
        await tls.AuthenticateAsClientAsync("localhost").WaitAsync(ScriptedServer.Patience);
        await tls.WriteAsync("POST /KdcProxy HTTP/1.1\r\nContent-Length: 1\r\n\r\nx"u8.ToArray());
        using var reader = new StreamReader(tls);
        Assert.Equal("HTTP/1.1 400 BadRequest", await reader.ReadLineAsync().WaitAsync(ScriptedServer.Patience));
        await serving.WaitAsync(ScriptedServer.Patience);
        Assert.Equal(Current(), stream.FirstWriterOfTls);
    }

    private TestServer StartServer() => TestServer.Start(new LdapServerOptions
    {
        Certificate = _certificates.IssueServer(),
    });

    private LdapClientOptions Options(LdapTlsMode tls, LdapAuthentication? authentication) => new()
    {
        ServerName = "localhost",
        Tls = tls,
        TlsOptions = new LdapTlsOptions { CertificateAuthorities = [_certificates.Authority] },
        Authentication = authentication,
        ConnectTimeout = ScriptedServer.Patience,
    };

    /// <summary>A connection whose server is not impersonated by the thread that connects.</summary>
    private static async Task<Watched> OpenAsync(TestServer server, LdapTlsMode tls) => new(
        await TestListener.OpenAsync(tls == LdapTlsMode.Ldaps ? server.Listen(isLdaps: true) : server.Port),
        tls);

    private async Task CheckAsync(Stream stream, LdapTlsMode tls)
    {
        await using var client = await LdapClient.ConnectAsync(
            new ConnectedStream(stream), Options(tls, TestServer.Simple));
        Assert.Equal($"dn:{TestServer.Admin}", await client.WhoAmIAsync());
    }

    private static (string? User, TokenImpersonationLevel Level) Current() =>
        OperatingSystem.IsWindows() ? WindowsUser.Current : throw WindowsOnly();

    private static Task<T> RunAsync<T>(WindowsUserKind kind, bool flows, Func<Task<T>> work) =>
        OperatingSystem.IsWindows() ? WindowsUser.RunAsync(kind, flows, work) : throw WindowsOnly();

    private static void RequireWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }
    }

    private static SkipException WindowsOnly() => new("only Windows has users to impersonate");

    /// <summary>Remembers who asks for the credentials of the current user, and authenticates as the administrator.</summary>
    private sealed class Users : ISecurityContextFactory
    {
        public List<(string?, TokenImpersonationLevel)> Seen { get; } = [];

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Assert.True(options.UseCurrentUser);
            Seen.Add(Current());
            using var process = ProcessUser.Enter();
            return SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
            {
                Package = SecurityPackage.Ntlm,
                Credential = TestServer.Credentials().Credential,
                TargetName = options.TargetName,
                ChannelBinding = options.ChannelBinding,
            });
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    /// <summary>Tells whose TLS runs over a stream: who writes the first message of the handshake.</summary>
    private sealed class Watched(Stream inner, LdapTlsMode tls) : Stream
    {
        private const byte Handshake = 22;

        public (string?, TokenImpersonationLevel)? FirstWriterOfTls { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Assert.True(tls != LdapTlsMode.Ldaps || FirstWriterOfTls is not null || buffer.Span[0] == Handshake);
            if (FirstWriterOfTls is null && buffer.Span[0] == Handshake)
            {
                FirstWriterOfTls = Current();
            }

            return inner.WriteAsync(buffer, cancellationToken);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override async ValueTask DisposeAsync()
        {
            await inner.DisposeAsync();
            await base.DisposeAsync();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
