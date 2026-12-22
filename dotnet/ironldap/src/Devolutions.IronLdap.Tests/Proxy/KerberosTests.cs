using System.Net;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Connector;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Proxy;

/// <summary>What the server and the proxy do with a Kerberos key; tickets need a KDC, in <c>LiveTests</c>.</summary>
public class KerberosTests
{
    private static readonly KerberosServiceKey Key = new()
    {
        ServicePrincipalName = "ldap/dc.example.com",
        Realm = "EXAMPLE.COM",
        Account = new NetworkCredential("svc", "svc-secret"),
    };

    [Fact]
    public async Task ServerAccepts()
    {
        var factory = new ScriptedFactory();
        await using var server = TestServer.Start(new LdapServerOptions
        {
            SecurityContextFactory = factory,
            KerberosKey = Key,
            NetBiosDomainName = "EXAMPLE",
            NetBiosComputerName = "DC",
            DnsDomainName = "example.com",
            DnsComputerName = "dc.example.com",
        });
        await using var client = await LdapClient.ConnectAsync(
            server.Options(Kerberos("admin", TestServer.Password)) with { SaslMechanism = SaslMechanism.Gssapi });
        Assert.Equal($"dn:{TestServer.Admin}", await client.WhoAmIAsync());
        Assert.Contains("GSSAPI", (await client.ReadRootDseAsync()).SupportedSaslMechanisms);
        AssertPassedOn(factory);
    }

    [Fact]
    public async Task ProxyInjectsCredentials()
    {
        await using var server = TestServer.Start(directory: TestProxy.Directory());
        var factory = new ScriptedFactory();
        var authenticator = new Authenticator();
        await using var proxy = TestProxy.Terminate(
            new LdapProxyOptions
            {
                Upstream = server.Options(TestServer.Ntlm()),
                ClientAccounts = [new NetworkCredential("viewer", "viewer-secret")],
                SecurityContextFactory = factory,
                KerberosKey = Key,
                NetBiosDomainName = "EXAMPLE",
                NetBiosComputerName = "DC",
                DnsDomainName = "example.com",
                DnsComputerName = "dc.example.com",
            },
            authenticator: authenticator);
        await using var client = await LdapClient.ConnectAsync(
            server.Options(Kerberos("viewer", "viewer-secret", "GATEWAY")) with
            {
                Port = proxy.Port,
                SaslMechanism = SaslMechanism.Gssapi,
            });
        Assert.Equal($"dn:{TestProxy.Reader}", await client.WhoAmIAsync());
        var identity = Assert.Single(authenticator.Identities);
        Assert.Equal(new ClientIdentity(ClientAuthenticationMethod.Kerberos, "viewer", "GATEWAY"), identity);
        AssertPassedOn(factory);
    }

    [Fact]
    public async Task NoGssapiWithoutKey()
    {
        await using var server = TestServer.Start(new LdapServerOptions { SecurityContextFactory = new ScriptedFactory() });
        await LdapClient.ConnectAsync(
                server.Options(Kerberos("admin", TestServer.Password)) with { SaslMechanism = SaslMechanism.Gssapi })
            .AssertFailsAsync(ResultCode.AuthMethodNotSupported);
        Assert.Throws<ArgumentException>(
            () => new LdapProxy(new LdapProxyOptions { Upstream = server.Options(), KerberosKey = Key }));
    }

    /// <summary>A GSS-SPNEGO bind may carry the messages of one mechanism, without SPNEGO.</summary>
    [Theory]
    [InlineData("600D06092A864886F71201020201000A", true, SecurityPackage.Kerberos)]
    [InlineData("600D06092A864886F71201020201000A", false, SecurityPackage.Negotiate)]
    [InlineData("600806062B0601050502", true, SecurityPackage.Negotiate)]
    [InlineData("60", true, SecurityPackage.Negotiate)]
    [InlineData("4E544C4D535350000100", true, SecurityPackage.Ntlm)]
    public async Task MechanismOfTheFirstToken(string token, bool hasKey, SecurityPackage expected)
    {
        var factory = new ScriptedFactory();
        using var acceptor = Acceptor.Spnego(
            new ServerSecurityOptions
            {
                Package = SecurityPackage.Negotiate,
                Accounts = [],
                KerberosKey = hasKey ? Key : null,
            },
            factory);

        // It is no token of the scripted context.
        await Assert.ThrowsAnyAsync<Exception>(() => acceptor.StepAsync(Convert.FromHexString(token)).AsTask());
        Assert.Equal(expected, factory.Accepting!.Package);
    }

    private static LdapAuthentication Kerberos(string user, string password, string domain = "EXAMPLE") =>
        LdapAuthentication.Sasl(new LdapCredentials
        {
            Credential = new NetworkCredential(user, password, domain),
            Package = SecurityPackage.Kerberos,
            SecurityContextFactory = ScriptedFactory.Instance,
        });

    private static void AssertPassedOn(ScriptedFactory factory)
    {
        var options = factory.Accepting!;
        Assert.Same(Key, options.KerberosKey);
        Assert.Equal(("EXAMPLE", "DC"), (options.NetBiosDomainName, options.NetBiosComputerName));
        Assert.Equal(("example.com", "dc.example.com"), (options.DnsDomainName, options.DnsComputerName));
    }
}
