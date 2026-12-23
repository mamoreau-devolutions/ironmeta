using System.Collections.Concurrent;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Tests.Proxy;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary><see cref="SmbCredential.Backend"/>: which security library authenticates, everywhere a session does.</summary>
public class SecurityBackendTests
{
    private static readonly NetworkCredential s_account = new(TestServer.User, TestServer.Password);

    /// <summary>The session, a reauthentication, a channel and what takes its place all keep the library.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.System)]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.System)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.Portable)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.Auto)]
    public async Task ASessionKeepsItsLibrary(SecurityPackage package, SecurityBackend backend)
    {
        SkipWithoutWindows(backend);
        await using var server = LocalServer.Start();
        var asked = new Asked();
        var client = await server.ConnectAsync(asked.Record);
        var session = await client.AuthenticateAsync(Account(backend) with { Package = package });
        Assert.Equal("NTLM", session.Info.PackageName);
        await session.ReauthenticateAsync();
        await session.AddChannelAsync(server.Address);
        await WritesAsync(session);
        await server.ExpireSessionsAsync();
        await WritesAsync(session);
        await WritesAsync(await session.ReestablishAsync(await server.ConnectAsync(asked.Record)));
        Assert.Equal(5, asked.Backends.Count);
        Assert.All(asked.Backends, used => Assert.Equal(backend, used));
    }

    /// <summary>The current user has another account for the network, which the server knows.</summary>
    [SkippableTheory]
    [InlineData(SecurityBackend.System)]
    [InlineData(SecurityBackend.Auto)]
    public async Task TheCurrentUserHasThatOfWindows(SecurityBackend backend)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has a current user");
        }

        await using var server = LocalServer.Start();
        var asked = new Asked();
        var client = await server.ConnectAsync(asked.Record);
        var credential = SmbCredential.CurrentUser with { Backend = backend };
        var session = await RunAsAsync(s_account, () => client.AuthenticateAsync(credential));
        await session.ReauthenticateAsync();
        await session.AddChannelAsync(server.Address);
        await WritesAsync(session);
        Assert.Equal([backend, backend, backend], asked.Backends);
    }

    [SkippableFact]
    public async Task AWrongPasswordIsALogonFailure()
    {
        SkipWithoutWindows(SecurityBackend.System);
        await using var server = LocalServer.Start();
        var client = await server.ConnectAsync();
        var error = await Assert.ThrowsAsync<SmbStatusException>(() => client.AuthenticateAsync(
            new SmbCredential(TestServer.User, "other") { Backend = SecurityBackend.System }));
        Assert.True(error.IsLogonFailure);
    }

    [SkippableFact]
    public async Task AResolverKeepsTheLibrary()
    {
        SkipWithoutWindows(SecurityBackend.System);
        await using var server = LocalServer.Start(new ServerSetup
        {
            Shares =
            [
                new ShareSetup(TestServer.Share),
                new ShareSetup("ns") { DfsRoot = true, Links = [("docs", [$@"\target\{TestServer.Share}"])] },
            ],
        });
        await File.WriteAllTextAsync(server.PathOf("a.txt"), "a");
        var asked = new Asked();
        await using var resolver = new DfsResolver(
            Account(SecurityBackend.System),
            asked.Record(server.Options with { Host = null, Connector = new Everywhere(server.Address) }));
        var found = await resolver.ResolveAsync(@"\\localhost\ns\docs\a.txt");
        Assert.Equal($@"\\target\{TestServer.Share}\a.txt", found.Unc);
        Assert.Equal([SecurityBackend.System, SecurityBackend.System], asked.Backends);
    }

    /// <summary>The session that a proxy makes the requests of its client on.</summary>
    [SkippableFact]
    public async Task AProxyHasThatOfItsSession()
    {
        SkipWithoutWindows(SecurityBackend.System);
        await using var server = LocalServer.Start();
        await File.WriteAllTextAsync(server.PathOf("a.txt"), "a");
        var asked = new Asked();
        var upstream = await server.ConnectAsync(asked.Record);
        var session = await upstream.AuthenticateAsync(Account(SecurityBackend.System));
        var (near, far) = DuplexStream.CreatePair();
        var proxying = SmbProxy.TerminateAsync(
            far, session, ProxyFixture.Inbound, new SmbPolicy { Shares = [TestServer.Share] });
        await using (var client = await SmbClient.ConnectAsync(near, "localhost", server.Options))
        {
            var tree = await (await client.AuthenticateAsync(ProxyFixture.ProxyCredential))
                .ConnectTreeAsync(TestServer.Share);
            await ProxyFixture.ReadsAsync(tree, "a.txt", "a");
            await server.ExpireSessionsAsync();
            await ProxyFixture.ReadsAsync(tree, "a.txt", "a");
        }

        await proxying.WaitAsync(TestServer.Patience);
        Assert.Equal([SecurityBackend.System, SecurityBackend.System], asked.Backends);
    }

    /// <summary>What comes with a connection is for the portable library, whatever the client chose.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheAccountOfAConnectionIsForThePortableOne(bool anonymous)
    {
        await using var server = LocalServer.Start();
        var asked = new Asked();
        var client = await server.ConnectAsync(options => asked.Record(
            options with { Connector = new Everywhere(server.Address) { Credential = s_account } }));
        var credential = (anonymous ? SmbCredential.Anonymous : new SmbCredential("nobody", "nothing")) with
        {
            Backend = SecurityBackend.System,
        };
        var session = await client.AuthenticateAsync(credential);
        await session.ReauthenticateAsync();
        await session.AddChannelAsync(server.Address);
        Assert.All(asked.Resolved, used => Assert.Equal(SecurityBackend.Portable, used));
        Assert.Equal(3, asked.Resolved.Count);
    }

    /// <summary>The other library never takes over.</summary>
    [SkippableFact]
    public async Task WhatALibraryCannotDoIsAnError()
    {
        await using var server = LocalServer.Start();
        var client = await server.ConnectAsync();
        await Assert.ThrowsAsync<NotSupportedException>(() => client.AuthenticateAsync(
            SmbCredential.CurrentUser with { Backend = SecurityBackend.Portable }));
        var withKdc = Account(SecurityBackend.System) with { KdcUrl = new Uri("tcp://dc.example.com:88") };
        if (OperatingSystem.IsWindows())
        {
            await Assert.ThrowsAsync<NotSupportedException>(() => client.AuthenticateAsync(withKdc));
        }
        else
        {
            await Assert.ThrowsAsync<PlatformNotSupportedException>(
                () => client.AuthenticateAsync(Account(SecurityBackend.System)));
        }

        // The connection is still good.
        await client.AuthenticateAsync(TestServer.Credential);
    }

    /// <summary>
    /// Runs something as the user of the process with <paramref name="account"/> for the network, which Windows only lets
    /// some processes do. With <c>IRONSMB_TEST_CURRENT_USER=1</c>, the process has that account already
    /// (<c>runas /netonly</c>).
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static async Task<T> RunAsAsync<T>(NetworkCredential account, Func<Task<T>> run)
    {
        if (Environment.GetEnvironmentVariable("IRONSMB_TEST_CURRENT_USER") == "1")
        {
            return await run();
        }

        using var token = WindowsUser.LogOn(account);
        return await WindowsIdentity.RunImpersonatedAsync(token, async () =>
        {
            using var identity = WindowsIdentity.GetCurrent();
            Skip.If(
                identity.ImpersonationLevel < TokenImpersonationLevel.Impersonation,
                "Windows does not let this process act as another logon session");
            return await run();
        });
    }

    /// <summary>Before any test makes a key: see <see cref="WindowsUser.LogOn"/>.</summary>
    [ModuleInitializer]
    internal static void Prepare()
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsUser.Prepare((new NetworkCredential(TestServer.User, TestServer.Password), 0));
        }
    }

    private static SmbCredential Account(SecurityBackend backend) =>
        TestServer.Credential with { Backend = backend };

    private static void SkipWithoutWindows(SecurityBackend backend) =>
        Skip.If(backend == SecurityBackend.System && !OperatingSystem.IsWindows(), "only Windows has its SSPI");

    private static async Task WritesAsync(SmbSession session)
    {
        await using var tree = await session.ConnectTreeAsync(TestServer.Share);
        await tree.WriteAllBytesAsync("written.txt", "written"u8.ToArray());
    }

    /// <summary>Remembers the library that each authentication asks for.</summary>
    private sealed class Asked : ISecurityContextFactory
    {
        private readonly ConcurrentQueue<(SecurityBackend Asked, SecurityBackend Resolved)> _seen = new();

        public IReadOnlyList<SecurityBackend> Backends => [.. _seen.Select(seen => seen.Asked)];

        public IReadOnlyList<SecurityBackend> Resolved => [.. _seen.Select(seen => seen.Resolved)];

        public SmbClientOptions Record(SmbClientOptions options) => options with { SecurityContextFactory = this };

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            _seen.Enqueue((options.Backend, options.ResolveBackend()));
            return SspiSecurityContextFactory.Instance.CreateClient(options);
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    /// <summary>One server that has every name.</summary>
    private sealed class Everywhere(IPEndPoint address) : IStreamConnector
    {
        public NetworkCredential? Credential { get; init; }

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            await TestNetwork.Instance.ConnectAsync(address.Address.ToString(), address.Port, cancellationToken)
                with
            { Credential = Credential };
    }
}
