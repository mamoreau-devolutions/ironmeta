using System.Net;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Connector;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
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
            server.Options(Kerberos("viewer", "viewer-secret")) with
            {
                Port = proxy.Port,
                SaslMechanism = SaslMechanism.Gssapi,
            });
        Assert.Equal($"dn:{TestProxy.Reader}", await client.WhoAmIAsync());
        var identity = Assert.Single(authenticator.Identities);
        Assert.Equal(new ClientIdentity(ClientAuthenticationMethod.Kerberos, "viewer", "EXAMPLE.COM"), identity);
        AssertPassedOn(factory);
    }

    /// <summary>The user of a trusted realm is not the entry of that name.</summary>
    [Theory]
    [InlineData("admin", "EXAMPLE.COM", true)]
    [InlineData("ADMIN", "example.com", true)]
    [InlineData("admin", "OTHER.COM", false)]
    [InlineData("admin", "EXAMPLE", false)]
    [InlineData("admin", "EXAMPLE.COM.OTHER.COM", false)]
    [InlineData("admin@EXAMPLE.COM", "OTHER.COM", false)]
    [InlineData("nobody", "EXAMPLE.COM", false)]
    public async Task RealmsAtTheServer(string user, string realm, bool isAccepted)
    {
        await using var server = TestServer.Start(new LdapServerOptions
        {
            SecurityContextFactory = new TicketFactory($"{user}@{realm}"),
            KerberosKey = Key,
            NetBiosDomainName = "EXAMPLE",
        });
        var connecting = LdapClient.ConnectAsync(
            server.Options(Kerberos("any", "ticket")) with { SaslMechanism = SaslMechanism.Gssapi });
        if (isAccepted)
        {
            await using var client = await connecting;
            Assert.Equal($"dn:{TestServer.Admin}", await client.WhoAmIAsync());
        }
        else
        {
            await connecting.AssertFailsAsync(ResultCode.InvalidCredentials);
        }
    }

    /// <summary>
    /// Nor is it the account of that name at the proxy, which then neither asks the authenticator nor reaches the
    /// server.
    /// </summary>
    [Theory]
    [InlineData("alice@EXAMPLE.COM", "alice", "", true)]
    [InlineData("alice@EXAMPLE.COM", "alice", "EXAMPLE", true)]
    [InlineData("alice@EXAMPLE.COM", "ALICE@example.com", "", true)]
    [InlineData("alice@OTHER.COM", "alice", "OTHER.COM", true)]
    [InlineData("alice@OTHER.COM", "alice", "", false)]
    [InlineData("alice@OTHER.COM", "alice", "EXAMPLE", false)]
    [InlineData("alice@OTHER.COM", "alice", "EXAMPLE.COM", false)]
    [InlineData("alice@EXAMPLE.COM", "alice", "OTHER.COM", false)]
    [InlineData("alice@EXAMPLE.COM@OTHER.COM", "alice", "", false)]
    [InlineData("EXAMPLE.COM\\alice@OTHER.COM", "alice", "", false)]
    [InlineData("alice", "alice", "", false)]
    [InlineData("bob@EXAMPLE.COM", "alice", "", false)]
    public async Task RealmsAtTheProxy(string principal, string user, string domain, bool isAccepted)
    {
        await using var server = TestServer.Start();
        var connector = new CuttingConnector(server);
        var authenticator = new Anyone();
        var proxy = new LdapProxy(new LdapProxyOptions
        {
            Upstream = server.Options(TestServer.Simple) with { Connector = connector },
            ClientAccounts = [new NetworkCredential(user, "unrelated", domain)],
            SecurityContextFactory = new TicketFactory(principal),
            KerberosKey = Key,
            NetBiosDomainName = "EXAMPLE",
        });
        var (stream, end) = Duplex.Create();
        _ = proxy.TerminateAsync(end, authenticator);
        var connecting = LdapClient.ConnectAsync(
            new ConnectedStream(stream),
            server.Options(Kerberos("any", "ticket")) with { SaslMechanism = SaslMechanism.Gssapi });
        if (isAccepted)
        {
            await using var client = await connecting;
            Assert.Equal($"dn:{TestServer.Admin}", await client.WhoAmIAsync());
            Assert.Equal(principal, $"{authenticator.Client!.Name}@{authenticator.Client.Domain}");
        }
        else
        {
            await connecting.AssertFailsAsync(ResultCode.InvalidCredentials);
            Assert.Null(authenticator.Client);
            Assert.Equal(0, connector.Connections);
        }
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
        Assert.Throws<ArgumentException>(() => new LdapProxy(new LdapProxyOptions
        {
            Upstream = server.Options(),
            KerberosKey = Key,
            SecurityContextFactory = new ScriptedFactory(),
        }));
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

    private static LdapAuthentication Kerberos(string user, string password, string domain = "EXAMPLE.COM") =>
        LdapAuthentication.Sasl(new LdapCredentials
        {
            Credential = new NetworkCredential(user, password, domain),
            Package = SecurityPackage.Kerberos,
            ServicePrincipalName = Key.ServicePrincipalName,
            SecurityContextFactory = ScriptedFactory.Instance,
        });

    private static void AssertPassedOn(ScriptedFactory factory)
    {
        var options = factory.Accepting!;
        Assert.Same(Key, options.KerberosKey);
        Assert.Equal(("EXAMPLE", "DC"), (options.NetBiosDomainName, options.NetBiosComputerName));
        Assert.Equal(("example.com", "dc.example.com"), (options.DnsDomainName, options.DnsComputerName));
    }

    /// <summary>Accepts whoever the proxy does, as the default does.</summary>
    private sealed class Anyone : LdapProxyAuthenticator
    {
        public ClientIdentity? Client { get; private set; }

        public override ValueTask AuthenticateAsync(
            string name,
            ReadOnlyMemory<byte> password,
            CancellationToken cancellationToken) => throw Refuse(ResultCode.InvalidCredentials, "Kerberos only");

        public override ValueTask AuthenticateAccountAsync(
            ClientIdentity identity,
            CancellationToken cancellationToken)
        {
            Client = identity;
            return default;
        }
    }

    /// <summary>Accepts the client "any", whose ticket names this principal.</summary>
    private sealed class TicketFactory(string principal) : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) => throw new NotSupportedException();

        public ISecurityContext CreateServer(ServerSecurityOptions options) => ScriptedSecurityContext.Server(
            new ServerSecurityOptions { Package = options.Package, Accounts = [new NetworkCredential("any", "ticket")] },
            principal);
    }
}
