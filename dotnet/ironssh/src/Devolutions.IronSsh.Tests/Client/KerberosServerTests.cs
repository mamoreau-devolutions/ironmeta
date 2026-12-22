using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Tests.Proxy;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>Kerberos logins to our server and proxy, with the tickets of a KDC on this machine.</summary>
public class KerberosServerTests
{
    /// <summary>The KDC also gives tickets to the users of the realms it trusts, who may have the same names.</summary>
    [Theory]
    [InlineData("alice@EXAMPLE.COM", true)]
    [InlineData("Alice@example.com", true)]
    [InlineData("alice@OTHER.COM", false)]
    [InlineData("alice@EXAMPLE", false)]
    [InlineData("alice@", false)]
    [InlineData("alice", false)]
    [InlineData("bob@EXAMPLE.COM", false)]
    public async Task TheServerComparesTheRealm(string allowed, bool isAccepted)
    {
        await using var kdc = new TestKdc();
        var config = ClientFixture.ServerConfig() with
        {
            AcceptGssapi = true,
            KerberosPrincipals = [new UserSecret("user", allowed)],
        };
        var (stream, end) = DuplexStream.Create();
        _ = Task.Run(() => new SshServer(config) { KerberosAcceptor = () => Accept(kdc) }.ServeAsync(end));
        await CheckAsync(ConnectAsync(stream, "user", kdc), isAccepted);
    }

    /// <summary>The filter gets the realm, and refuses before anything is opened to the server with its credentials.</summary>
    [Theory]
    [InlineData("EXAMPLE.COM", true)]
    [InlineData("OTHER.COM", false)]
    public async Task TheFilterOfTheProxyGetsTheRealm(string realm, bool isAccepted)
    {
        await using var kdc = new TestKdc();
        var filter = new Filter(realm);
        var (stream, end) = DuplexStream.Create();
        var proxy = new SshProxy(new ProxyFixture().Config with { AcceptGssapi = true }) { KerberosAcceptor = () => Accept(kdc) };
        _ = Task.Run(() => proxy.ServeAsync(end, filter));
        await CheckAsync(ConnectAsync(stream, "alice", kdc), isAccepted);
        Assert.Equal("alice@EXAMPLE.COM", filter.Principal, ignoreCase: true);
        Assert.Equal(isAccepted, filter.IsOpened);
    }

    private static async Task CheckAsync(Task<SshClient> connecting, bool isAccepted)
    {
        if (isAccepted)
        {
            await using var client = await connecting;
            Assert.Equal(("kerberos\n", 0u), await client.RunAsync("echo kerberos"));
        }
        else
        {
            Assert.Equal(SshError.AuthenticationFailed, (await Assert.ThrowsAsync<SshException>(() => connecting)).Error);
        }
    }

    private static ISecurityContext Accept(TestKdc kdc) => SecurityContext.CreateServer(
        new ServerSecurityOptions { Package = SecurityPackage.Kerberos, Accounts = [], KerberosKey = kdc.Service });

    private static Task<SshClient> ConnectAsync(Stream stream, string userName, TestKdc kdc)
    {
        var config = ClientFixture.Options(null).Config with
        {
            Credentials = new ClientCredentials(userName),
            AuthMethods = [AuthMethodKind.GssapiWithMic],
        };
        var host = kdc.Service.ServicePrincipalName.Split('/')[1];
        return SshClient.ConnectAsync(stream, new SshClientOptions(config)
        {
            Kerberos = new SshKerberosOptions(TestKdc.Client, host) { KdcUrl = kdc.Url },
        }).WaitAsync(ClientFixture.Limit);
    }

    /// <summary>Lets in the user of that name in one realm.</summary>
    private sealed class Filter(string realm) : ProxyFilter
    {
        public string? Principal { get; private set; }

        public bool IsOpened { get; private set; }

        public override ValueTask<ProxyUpstream?> AuthenticateAsync(
            string userName, AuthAttempt attempt, CancellationToken cancellationToken)
        {
            Principal = ((AuthAttempt.GssapiWithMic)attempt).Principal;
            IsOpened = Principal.Equals($"{userName}@{realm}", StringComparison.OrdinalIgnoreCase);
            return ValueTask.FromResult(IsOpened ? ProxyFixture.Inject(ClientFixture.Serve()) : null);
        }
    }
}
