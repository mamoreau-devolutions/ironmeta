using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Client;

/// <summary>
/// An application that impersonates a Windows user, whom Windows may refuse TLS: that with an RPC proxy is the process's, and the
/// rest the user's.
/// </summary>
public sealed class ImpersonationTests
{
    static ImpersonationTests()
    {
        if (OperatingSystem.IsWindows())
        {
            CapturedUserTests.LoadAssemblies();
        }
    }

    /// <summary>Who impersonates, and whether other threads do too.</summary>
    public static TheoryData<WindowsUserKind, bool> Users => new()
    {
        { WindowsUserKind.Identified, false },
        { WindowsUserKind.Anonymous, false },
        { WindowsUserKind.LoggedOn, false },
        { WindowsUserKind.Identified, true },
        { WindowsUserKind.Anonymous, true },
        { WindowsUserKind.LoggedOn, true },
    };

    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task ReachesAnRpcProxyOverTls(WindowsUserKind kind, bool flows)
    {
        RequireWindows();
        await using var proxy = new TlsProxy();
        var process = Current();
        (string?, TokenImpersonationLevel)? caller = null;
        (string?, TokenImpersonationLevel)? asked = null;
        var options = proxy.Options with
        {
            CertificateValidationCallback = (_, _, chain, errors) =>
            {
                asked = Current();
                return chain is not null && errors == SslPolicyErrors.RemoteCertificateChainErrors;
            },
        };
        await RunAsync(kind, flows, async () =>
        {
            caller = Current();
            await using var channel = (await options.OpenAsync("RPC_IN_DATA", default)).Stream;
            await channel.WriteAsync(new byte[] { 5 });
            Assert.Equal(5, channel.ReadByte());
            return true;
        });

        // Nothing passes the user of a thread on to the others.
        Assert.Equal(flows ? caller : process, asked);
    }

    /// <summary>TLS is the process's, but the login after it is that of the current user, who is the caller.</summary>
    [SkippableTheory]
    [MemberData(nameof(Users))]
    public async Task LogsInToAnRpcProxyAsTheCallerOverTls(WindowsUserKind kind, bool flows)
    {
        RequireWindows();
        await using var proxy = new TlsProxy();
        (string?, TokenImpersonationLevel)? caller = null;
        var users = new Factory();
        var options = proxy.Options with
        {
            UseCurrentUser = true,
            SecurityContextFactory = users,
            CertificateValidationCallback = (_, _, _, _) => true,
        };
        await RunAsync(kind, flows, async () =>
        {
            caller = Current();
            await Assert.ThrowsAsync<NotSupportedException>(
                () => options.WithCapturedUser().OpenAsync("RPC_IN_DATA", default));
            return true;
        });
        Assert.Equal(caller, Assert.Single(users.Seen));
    }

    private static void RequireWindows() => Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");

    private static (string? User, TokenImpersonationLevel Level) Current() =>
        OperatingSystem.IsWindows() ? WindowsUser.Current : throw new PlatformNotSupportedException();

    private static async Task RunAsync(WindowsUserKind kind, bool flows, Func<Task<bool>> work)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException();
        }

        if (kind == WindowsUserKind.Anonymous && flows)
        {
            using var anonymous = CapturedUserTests.GetAnonymousToken();
            await WindowsIdentity.RunImpersonatedAsync(anonymous, work).WaitAsync(EchoService.Limit);
        }
        else
        {
            await WindowsUser.RunAsync(kind, flows, work).WaitAsync(EchoService.Limit);
        }
    }

    /// <summary>Remembers who asks for a context, and gives none.</summary>
    private sealed class Factory : ISecurityContextFactory
    {
        public List<(string?, TokenImpersonationLevel)> Seen { get; } = [];

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Assert.True(options.UseCurrentUser);
            Assert.NotNull(options.ChannelBinding);
            Seen.Add(Current());
            throw new NotSupportedException();
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    /// <summary>The TLS of a proxy, as the process from the start; what comes over it goes back.</summary>
    private sealed class TlsProxy : IStreamConnector, IAsyncDisposable
    {
        private readonly Stream _server;
        private readonly Task _serving;
        private Stream? _client;

        public TlsProxy()
        {
            (_client, _server) = DuplexStream.Create();
            _serving = Task.Run(ServeAsync);
        }

        public HttpProxyOptions Options =>
            new() { Proxy = new Uri("https://proxy.example.com"), Server = "server", Connector = this };

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            new(new ConnectedStream(Interlocked.Exchange(ref _client, null)!));

        public async ValueTask DisposeAsync()
        {
            await Record.ExceptionAsync(() => _serving.WaitAsync(EchoService.Limit));
            await _server.DisposeAsync();
        }

        private async Task ServeAsync()
        {
            await using var tls = await TestTls.AcceptAsync(_server);
            var buffer = new byte[16];
            while (await tls.ReadAsync(buffer) is var count and not 0)
            {
                await tls.WriteAsync(buffer.AsMemory(0, count));
            }
        }
    }
}
