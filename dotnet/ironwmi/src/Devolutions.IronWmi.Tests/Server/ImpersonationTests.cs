using System.Net.Security;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>
/// An application that impersonates a Windows user, to whom Windows may refuse TLS: TLS is the process's, and the rest
/// the user's.
/// </summary>
public sealed class ImpersonationTests : IDisposable
{
    private readonly Certificates _certificates = new();

    static ImpersonationTests() => TestAssemblies.Load();

    /// <summary>Who impersonates, and whether other threads do too.</summary>
    public static TheoryData<WindowsUserKind, bool> Users => new()
    {
        { WindowsUserKind.Identified, false },
        { WindowsUserKind.Identified, true },
        { WindowsUserKind.Anonymous, false },
        { WindowsUserKind.LoggedOn, false },
        { WindowsUserKind.LoggedOn, true },
    };

    public void Dispose() => _certificates.Dispose();

    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task Connects(WindowsUserKind kind, bool flows)
    {
        var process = Current();
        await using var server = new TestServer(Service(), ServerOptions());
        var connected = await server.ConnectAsync("127.0.0.1", server.Port);
        var stream = new Watched(connected.Stream);
        (string?, TokenImpersonationLevel) caller = default;
        var asked = new List<(string?, TokenImpersonationLevel)>();
        var tls = Trusting() with
        {
            CertificateValidationCallback = (_, _, _, errors) =>
            {
                asked.Add(Current());
                return errors == SslPolicyErrors.None;
            },
        };
        await using var client = new WinRmClient(server.Client() with
        {
            TlsOptions = tls,
            Connector = new GivenStream(new ConnectedStream(stream)),
        });
        await RunAsync(kind, flows, () =>
        {
            caller = Current();
            return client.ConnectAsync();
        });
        Assert.Equal(2, await client.QueryAsync("SELECT * FROM Win32_Process").CountAsync());
        Assert.Equal(process, stream.FirstWriter);

        // Nothing passes the user of a thread on to the others.
        var user = Assert.Single(asked);
        Assert.True(user == caller || (!flows && user == process), $"{user} was asked");
    }

    /// <summary>TLS is the process's, but the login after it is that of the current user, who is the caller.</summary>
    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task LogsInAsTheCaller(WindowsUserKind kind, bool flows)
    {
        var process = Current();
        await using var server = new TestServer(Service(), ServerOptions());
        var connected = await server.ConnectAsync("127.0.0.1", server.Port);
        var stream = new Watched(connected.Stream);
        var factory = new CurrentUsers();
        (string?, TokenImpersonationLevel) caller = default;
        await RunAsync(kind, flows, async () =>
        {
            caller = Current();
            await using var client = new WinRmClient(server.Client() with
            {
                TlsOptions = Trusting(),
                Connector = new GivenStream(new ConnectedStream(stream)),
                Credential = null,
                UseCurrentUser = true,
                SecurityContextFactory = factory,
            });
            await client.ConnectAsync();
        });
        Assert.Equal(process, stream.FirstWriter);
        Assert.Equal([caller], factory.Seen);
    }

    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task Serves(WindowsUserKind kind, bool flows)
    {
        var process = Current();
        var server = new WinRmServer(ServerOptions(), Service());
        var (near, far) = Duplex.Create();
        var stream = new Watched(far);
        Task serving;
        await using (var client = new WinRmClient(new WinRmOptions
        {
            ServerName = "localhost",
            UseTls = true,
            TlsOptions = Trusting(),
            Connector = new GivenStream(new ConnectedStream(near)),
            Credential = new("alice", TestServer.Password),
            Authentication = WinRmAuthentication.Ntlm,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        }))
        {
            // The first message of the client is there: the thread that impersonates does not wait for it.
            var connecting = client.ConnectAsync();
            serving = RunAsync(kind, flows, () => server.ServeAsync(stream, WinRmServerTls.Accept));
            await connecting;
            Assert.Equal(2, await client.QueryAsync("SELECT * FROM Win32_Process").CountAsync());
        }

        await serving.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(process, stream.FirstWriter);
    }

    private static WmiService Service() => new(TestRepository.CreateSmall());

    private WinRmServerOptions ServerOptions() => new()
    {
        Accounts = TestServer.Options().Accounts,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
        Certificate = _certificates.IssueServer(),
    };

    private WinRmTlsOptions Trusting() => new()
    {
        CertificateAuthorities = [_certificates.Authority],
        ExcludeSystemRoots = true,
    };

    private static (string? User, TokenImpersonationLevel Level) Current() =>
        OperatingSystem.IsWindows() ? WindowsUser.Current : throw WindowsOnly();

    private static Task RunAsync(WindowsUserKind kind, bool flows, Func<Task> work) => OperatingSystem.IsWindows()
        ? WindowsUser.RunAsync(kind, flows, async () =>
        {
            await work();
            return true;
        })
        : throw WindowsOnly();

    private static SkipException WindowsOnly() => new("only Windows has users to impersonate");

    /// <summary>Remembers who asks for the credentials of the current user, and authenticates as an account of the server.</summary>
    private sealed class CurrentUsers : ISecurityContextFactory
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
                Credential = new("alice", TestServer.Password),
                TargetName = options.TargetName,
                ChannelBinding = options.ChannelBinding,
            });
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    /// <summary>Tells who writes first, which is the handshake of TLS.</summary>
    private sealed class Watched(Stream inner) : Stream
    {
        public (string?, TokenImpersonationLevel)? FirstWriter { get; private set; }

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            FirstWriter ??= Current();
            return inner.WriteAsync(buffer, cancellationToken);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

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
