using System.Net;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Proxy;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <content>Clients that only use Kerberos, with tickets of the domain controller for our own server and proxy.</content>
public partial class LiveTests
{
    private static readonly (SaslMechanism Mechanism, SecurityLayer Layer)[] KerberosBinds =
    [
        (SaslMechanism.GssSpnego, SecurityLayer.Seal),
        (SaslMechanism.Gssapi, SecurityLayer.Seal),
        (SaslMechanism.Gssapi, SecurityLayer.None),
    ];

    /// <summary>
    /// Creates an account with a service principal name, whose key the server and then the proxy have, and deletes it.
    /// </summary>
    [SkippableFact]
    public async Task AcceptingKerberos()
    {
        await using var directory = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        var rootDse = await directory.ReadRootDseAsync();
        var realm = rootDse.KerberosRealm!;
        var account = $"ilks{DateTime.UtcNow.Ticks % 1_000_000_000}";
        var dn = $"CN={account},CN=Users,{rootDse.DefaultNamingContext}";
        var password = $"Ir0n-{Guid.NewGuid():N}!";
        var service = $"ldap/{account}.{rootDse.DnsDomain}";
        await directory.AddAsync(new AddRequest(
            dn,
            [
                new PartialAttribute("objectClass", "user"),
                new PartialAttribute("sAMAccountName", account),
                new PartialAttribute("userAccountControl", "514"),
                new PartialAttribute("servicePrincipalName", service),
                new PartialAttribute("msDS-SupportedEncryptionTypes", "24"),
            ]));
        try
        {
            await directory.ResetPasswordAsync(dn, password);
            await directory.ModifyAsync(new ModifyRequest(
                dn,
                [new Change(ModifyOperation.Replace, new PartialAttribute("userAccountControl", "512"))]));
            var client = Options with
            {
                Authentication = LdapAuthentication.Sasl(new LdapCredentials
                {
                    Credential = new NetworkCredential(Account, Password, realm),
                    Package = SecurityPackage.Kerberos,
                    KdcUrl = new Uri($"tcp://{Host}:88"),
                    ServicePrincipalName = service,
                }),
            };
            KerberosServiceKey Key(string secret) => new()
            {
                ServicePrincipalName = service,
                Realm = realm,
                Account = new NetworkCredential(account, secret),
            };
            await ServerAcceptsAsync(client, Key(password), Key("not-the-password"));
            await ProxyAcceptsAsync(client, Key(password), realm);
        }
        finally
        {
            await directory.DeleteAsync(dn);
        }
    }

    private static LdapClientOptions To(LdapClientOptions client, int port) =>
        client with { ServerName = "127.0.0.1", Port = port };

    private static async Task ServerAcceptsAsync(
        LdapClientOptions client,
        KerberosServiceKey key,
        KerberosServiceKey wrongKey)
    {
        var user = $"CN=Test User,{TestServer.Base}";
        LdapDirectory Directory() => TestServer.Directory()
            .Put(user, new("objectClass", "user"), new("sAMAccountName", Account), new("userPassword", "Local-pa55"));
        await using (var wrong = TestServer.Start(new LdapServerOptions { KerberosKey = wrongKey }, Directory()))
        {
            await LdapClient.ConnectAsync(To(client, wrong.Port)).AssertFailsAsync(ResultCode.InvalidCredentials);
        }

        await using var server = TestServer.Start(new LdapServerOptions { KerberosKey = key }, Directory());
        foreach (var (mechanism, layer) in KerberosBinds)
        {
            await using var bound = await LdapClient.ConnectAsync(
                To(client, server.Port) with { SaslMechanism = mechanism, SecurityLayer = layer });
            Assert.Equal(layer == SecurityLayer.Seal, bound.HasSaslLayer);
            Assert.Equal($"dn:{user}", await bound.WhoAmIAsync());
            var found = await bound.FindAsync(TestServer.Base, SearchScope.WholeSubtree, "(objectClass=user)");
            Assert.Equal(9, found.Entries.Count);
        }

        // NTLM still works next to it.
        await using var ntlm = await server.ConnectAsync(TestServer.Ntlm());
        Assert.Equal($"dn:{TestServer.Admin}", await ntlm.WhoAmIAsync());
    }

    /// <summary>The proxy binds to the domain controller with NTLM, whatever the client did.</summary>
    private static async Task ProxyAcceptsAsync(LdapClientOptions client, KerberosServiceKey key, string realm)
    {
        using var certificates = new Certificates();
        using var other = certificates.Issue("other");
        var options = new LdapProxyOptions
        {
            Upstream = Options with { Authentication = Ntlm() },
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            ClientAccounts = [new NetworkCredential(Account, "not the domain's")],
            KerberosKey = key,
            Certificate = certificates.IssueServer(),
            ClientChannelBinding = ChannelBindingCheck.Always,
        };
        var authenticator = new KerberosOnly();
        await using var proxy = TestProxy.Terminate(options, authenticator: authenticator);
        foreach (var (mechanism, layer) in KerberosBinds)
        {
            await using var bound = await LdapClient.ConnectAsync(
                To(client, proxy.Port) with { SaslMechanism = mechanism, SecurityLayer = layer });
            Assert.Equal(layer == SecurityLayer.Seal, bound.HasSaslLayer);
            await AssertIdentityAsync(bound);
        }

        await LdapClient.ConnectAsync(To(client, proxy.Port) with { Authentication = Ntlm() })
            .AssertFailsAsync(ResultCode.InvalidCredentials);

        // On TLS, bound to the proxy's certificate; not without a binding, nor with one for another certificate.
        await using var elsewhere = TestProxy.Terminate(
            options with { ClientTlsCertificate = other, ClientChannelBinding = ChannelBindingCheck.WhenSupported },
            authenticator: authenticator);
        foreach (var mechanism in new[] { SaslMechanism.GssSpnego, SaslMechanism.Gssapi })
        {
            LdapClientOptions OnTls(int port, bool binding) => To(client, port) with
            {
                ServerName = "localhost",
                Host = "127.0.0.1",
                Tls = LdapTlsMode.StartTls,
                TlsOptions = new LdapTlsOptions { CertificateAuthorities = [certificates.Authority] },
                SaslMechanism = mechanism,
                ChannelBinding = binding,
            };
            await using (var bound = await LdapClient.ConnectAsync(OnTls(proxy.Port, true)))
            {
                await AssertIdentityAsync(bound);
            }

            await LdapClient.ConnectAsync(OnTls(proxy.Port, false)).AssertFailsAsync(ResultCode.InvalidCredentials);
            await LdapClient.ConnectAsync(OnTls(elsewhere.Port, true)).AssertFailsAsync(ResultCode.InvalidCredentials);
        }

        Assert.Equal(5, authenticator.Identities.Count);
        Assert.All(authenticator.Identities, identity =>
        {
            Assert.Equal(ClientAuthenticationMethod.Kerberos, identity.Method);
            Assert.True(Account.Equals(identity.Name, StringComparison.OrdinalIgnoreCase), "another account");
            Assert.True(realm.Equals(identity.Domain, StringComparison.OrdinalIgnoreCase), "another realm");
        });
    }

    private sealed class KerberosOnly : LdapProxyAuthenticator
    {
        public List<ClientIdentity> Identities { get; } = [];

        public override ValueTask AuthenticateAsync(
            string name,
            ReadOnlyMemory<byte> password,
            CancellationToken cancellationToken) => throw Refuse(ResultCode.InvalidCredentials, "Kerberos only");

        public override ValueTask AuthenticateAccountAsync(
            ClientIdentity identity,
            CancellationToken cancellationToken)
        {
            lock (Identities)
            {
                Identities.Add(identity);
            }

            return default;
        }
    }
}
