using System.Net;
using System.Net.Security;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Proxy;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary><see cref="WinRmOptions.Backend"/> of a session: the portable security library, or that of Windows.</summary>
public class SecurityBackendTests
{
    /// <summary>The user of the tests who has a session of Windows.</summary>
    private static readonly NetworkCredential s_alice = new("alice", "password", "EXAMPLE");

    /// <summary>
    /// Windows logs in and encrypts the messages over HTTP, and binds the login to the certificate over HTTPS, on all connections
    /// of the session, and on those that take the place of lost ones.
    /// </summary>
    [SkippableTheory]
    [InlineData(WinRmAuthentication.Ntlm, false, false)]
    [InlineData(WinRmAuthentication.Ntlm, false, true)]
    [InlineData(WinRmAuthentication.Ntlm, true, false)]
    [InlineData(WinRmAuthentication.Ntlm, true, true)]
    [InlineData(WinRmAuthentication.Negotiate, false, false)]
    [InlineData(WinRmAuthentication.Negotiate, false, true)]
    [InlineData(WinRmAuthentication.Negotiate, true, false)]
    [InlineData(WinRmAuthentication.Negotiate, true, true)]
    public async Task Windows_logs_in_on_all_connections(WinRmAuthentication authentication, bool isTls, bool isCurrentUser)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        using var certificate = isTls ? TestShellServer.NewCertificate() : null;
        var users = new List<string>();
        await using var server = new TestShellServer(Service(users), s_alice)
        {
            Certificate = certificate is null ? null : SslStreamCertificateContext.Create(certificate, null, offline: true),
            RequireChannelBinding = isTls,
            AllowUnencrypted = false,
            RobustConnections = true,
        };
        var backends = new SecurityBackends();
        var options = server.Options(connections: 5, authentication);
        options = options with
        {
            Connection = options.Connection with
            {
                Credential = isCurrentUser ? null : s_alice,
                UseCurrentUser = isCurrentUser,
                Backend = SecurityBackend.System,
                SecurityContextFactory = backends,
                TlsOptions = new() { TrustServerCertificate = true },
            },
            RobustConnections = true,
        };
        if (isCurrentUser)
        {
            await NetworkUser.RunAsync(s_alice, UseAsync);
        }
        else
        {
            await UseAsync();
        }

        Assert.All(backends.Used, b => Assert.Equal(SecurityBackend.System, b));
        Assert.Equal(["EXAMPLE\\alice"], users);

        async Task UseAsync()
        {
            var host = new Exercise.Host();
            await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(options), new() { Host = host, MaxRunspaces = 3 });
            await Exercise.CheckAsync(pool, host);
            var before = backends.Used.Count;
            Assert.InRange(before, 2, 5);
            server.Cut();
            Assert.Equal("text", (await pool.InvokeAsync(Exercise.Command("echo", "text"))).Output[0].AsString());
            Assert.True(backends.Used.Count > before);
        }
    }

    /// <summary>A proxy signs in to its server with either, whatever its client does.</summary>
    [SkippableTheory]
    [InlineData(SecurityBackend.Auto, SecurityBackend.Portable)]
    [InlineData(SecurityBackend.Portable, SecurityBackend.Portable)]
    [InlineData(SecurityBackend.System, SecurityBackend.System)]
    public async Task Proxy_signs_in_with_the_chosen_one(SecurityBackend chosen, SecurityBackend expected)
    {
        Skip.If(expected == SecurityBackend.System && !OperatingSystem.IsWindows(), "only Windows has its SSPI");
        var (users, backends) = (new List<string>(), new SecurityBackends());
        await using var server = new TestShellServer(Service(users), s_alice);
        var target = server.Options(authentication: WinRmAuthentication.Ntlm);
        target = target with
        {
            Connection = target.Connection with { Credential = s_alice, Backend = chosen, SecurityContextFactory = backends },
        };
        await using var proxy = new TestShellServer(new WinRmShellService((request, _) => ValueTask.FromResult<IPsrpTransport?>(
            new FilteredTransport(
                new WinRmShellTransport(target with { ConfigurationName = request.ConfigurationName }),
                new AllowedCommandsPolicy("echo")))));
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(proxy.Options(authentication: WinRmAuthentication.Ntlm)));
        Assert.Equal("text", (await pool.InvokeAsync(Exercise.Command("echo", "text"))).Output[0].AsString());
        Assert.NotEmpty(backends.Used);
        Assert.All(backends.Used, b => Assert.Equal(expected, b));
        Assert.Equal(["EXAMPLE\\alice"], users);
    }

    /// <summary>The other library never takes over.</summary>
    [SkippableFact]
    public async Task What_the_chosen_one_cannot_do_is_an_error()
    {
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        var options = server.Options(authentication: WinRmAuthentication.Ntlm);
        var system = options.Connection with { Backend = SecurityBackend.System };
        var error = Assert.Throws<ArgumentException>(() => Transport(system with { Authentication = WinRmAuthentication.CredSsp }));
        Assert.Contains("CredSSP works with the portable security library only", error.Message, StringComparison.Ordinal);
        await FailsAsync<NotSupportedException>(
            system with { Backend = SecurityBackend.Portable, Credential = null, UseCurrentUser = true });
        if (OperatingSystem.IsWindows())
        {
            await FailsAsync<NotSupportedException>(system with { KdcUrl = new Uri("tcp://kdc.example.com") });
        }
        else
        {
            await FailsAsync<PlatformNotSupportedException>(system);
        }

        WinRmShellTransport Transport(WinRmOptions connection) => new(options with { Connection = connection });

        async Task FailsAsync<T>(WinRmOptions connection)
            where T : Exception =>
            await Assert.ThrowsAsync<T>(() => RunspacePool.OpenAsync(Transport(connection)));
    }

    /// <summary>Notes who opens a session.</summary>
    private static WinRmShellService Service(List<string> users) => new((request, _) =>
    {
        users.Add(request.Client.Name);
        return ValueTask.FromResult<IPsrpTransport?>(new SimulatedPowerShell(Exercise.RunAsync));
    });
}
