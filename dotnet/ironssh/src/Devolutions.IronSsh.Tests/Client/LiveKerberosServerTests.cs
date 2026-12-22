using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Tests.Proxy;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// Kerberos logins to our server and through our proxy, in memory, with the tickets of a real KDC. <c>IRONSSH_TEST_SERVICE</c>
/// is the principal name of their service (<c>host/NAME</c>), and <c>IRONSSH_TEST_SERVICE_USER</c> (as in the directory) and
/// <c>IRONSSH_TEST_SERVICE_PASSWORD</c> its account, which must allow AES.
/// </summary>
public class LiveKerberosServerTests
{
    private static string Realm => Live.Require("IRONSSH_TEST_KERBEROS_REALM").ToUpperInvariant();

    private static string Account => Live.Require("RDP_USERNAME").Split('\\')[^1];

    private static string Principal => $"{Account}@{Realm}";

    [SkippableFact]
    public async Task LogsIn()
    {
        await using var client = await ConnectAsync(Serve(Service(), Principal));
        Assert.Equal(("kerberos\n", 0u), await client.RunAsync("echo kerberos"));
    }

    /// <summary>A good ticket of an account that may not log in, and one that the server cannot decrypt.</summary>
    [SkippableFact]
    public async Task Refuses()
    {
        foreach (var (key, principal) in new[]
        {
            (Service(), $"somebody.else@{Realm}"), (Service(), $"{Account}@OTHER.{Realm}"),
            (Service("another password"), Principal),
        })
        {
            var error = await Assert.ThrowsAsync<SshException>(() => ConnectAsync(Serve(key, principal)));
            Assert.Equal(SshError.AuthenticationFailed, error.Error);
        }
    }

    /// <summary>The proxy takes the ticket of the client, and logs in to the target with one of its own.</summary>
    [SkippableFact]
    public async Task OnBothSidesOfTheProxy()
    {
        var service = Service();
        var filter = new Filter(service);
        var (stream, end) = DuplexStream.Create();
        var proxy = new SshProxy(new ProxyFixture().Config with { AcceptGssapi = true })
        {
            KerberosAcceptor = () => Accept(service),
        };
        _ = Task.Run(() => proxy.ServeAsync(end, filter));
        await using var client = await ConnectAsync(stream);
        Assert.Equal(("kerberos\n", 0u), await client.RunAsync("echo kerberos"));
        Assert.Equal(Principal, filter.Principal, ignoreCase: true);
    }

    private static KerberosServiceKey Service(string? password = null) => new()
    {
        ServicePrincipalName = Live.Require("IRONSSH_TEST_SERVICE"),
        Realm = Realm,
        Account = new NetworkCredential(
            Live.Require("IRONSSH_TEST_SERVICE_USER"), password ?? Live.Require("IRONSSH_TEST_SERVICE_PASSWORD")),
    };

    private static ISecurityContext Accept(KerberosServiceKey key) => SecurityContext.CreateServer(
        new ServerSecurityOptions { Package = SecurityPackage.Kerberos, Accounts = [], KerberosKey = key });

    private static Stream Serve(KerberosServiceKey key, string principal)
    {
        var (stream, end) = DuplexStream.Create();
        var config = ClientFixture.ServerConfig() with
        {
            AcceptGssapi = true,
            KerberosPrincipals = [new UserSecret("user", principal)],
        };
        _ = Task.Run(() => new SshServer(config) { KerberosAcceptor = () => Accept(key) }.ServeAsync(end));
        return stream;
    }

    private static SshKerberosOptions Kerberos() => new(
        new NetworkCredential(Principal, Live.Require("RDP_PASSWORD")), Live.Require("IRONSSH_TEST_SERVICE").Split('/')[1])
    {
        KdcUrl = new Uri(Live.Require("IRONSSH_TEST_KDC")),
    };

    private static ClientConfig Config() =>
        ClientFixture.Options(null).Config with { AuthMethods = [AuthMethodKind.GssapiWithMic] };

    private static Task<SshClient> ConnectAsync(Stream stream) => SshClient.ConnectAsync(
        stream, new SshClientOptions(Config()) { Kerberos = Kerberos() }).WaitAsync(ClientFixture.Limit);

    private sealed class Filter(KerberosServiceKey service) : ProxyFilter
    {
        public string? Principal { get; private set; }

        public override ValueTask<ProxyUpstream?> AuthenticateAsync(
            string userName, AuthAttempt attempt, CancellationToken cancellationToken)
        {
            Principal = ((AuthAttempt.GssapiWithMic)attempt).Principal;
            if (!Principal.Equals(LiveKerberosServerTests.Principal, StringComparison.OrdinalIgnoreCase))
            {
                return ValueTask.FromResult<ProxyUpstream?>(null);
            }

            var stream = Serve(service, LiveKerberosServerTests.Principal);
            return ValueTask.FromResult<ProxyUpstream?>(new ProxyUpstream(stream, Config())
            {
                Kerberos = Kerberos().CreateContext,
            });
        }
    }
}
