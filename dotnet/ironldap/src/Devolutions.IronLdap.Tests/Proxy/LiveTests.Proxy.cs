using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Tests.Proxy;
using Devolutions.IronLdap.Tests.Server;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <content>The proxy in front of the domain controller.</content>
public partial class LiveTests
{
    /// <summary>
    /// A simple bind relayed over LDAPS; StartTLS forwarded, the proxy with a certificate of its own; and binds whose
    /// sealing layer the proxy passes on.
    /// </summary>
    [SkippableFact]
    public async Task RelayingProxy()
    {
        var filter = new RecordingFilter();
        await using (var proxy = TestProxy.Relay(new LdapProxyOptions { Upstream = Ldaps }, filter))
        await using (var client = await LdapClient.ConnectAsync(Through(proxy, Simple)))
        {
            await AssertIdentityAsync(client);
            await client.DeleteAsync($"CN=ironldap-proxy-test,{await BaseAsync(client)}")
                .AssertFailsAsync(ResultCode.InsufficientAccessRights);
            Assert.Contains("BindRequest", filter.Seen);
        }

        using var certificates = new Certificates();
        var options = new LdapProxyOptions
        {
            Upstream = Options with { TlsOptions = new LdapTlsOptions { TrustServerCertificate = true } },
            Certificate = certificates.IssueServer(),
        };
        filter = new RecordingFilter();
        await using var relay = TestProxy.Relay(options, filter);
        foreach (var authentication in new[]
        {
            Ntlm(),
            LdapAuthentication.Sicily(Credentials(User, Password)),
            await KerberosAsync($"tcp://{Host}:88"),
        })
        {
            await using var sealedClient = await LdapClient.ConnectAsync(Through(relay, authentication));
            Assert.True(sealedClient.HasSaslLayer);
            await AssertIdentityAsync(sealedClient);
        }

        // The filter saw no sealed request.
        Assert.DoesNotContain("ExtendedRequest", filter.Seen);
        var overTls = Through(relay, Simple) with
        {
            ServerName = "localhost",
            Host = "127.0.0.1",
            Tls = LdapTlsMode.StartTls,
            TlsOptions = new LdapTlsOptions { CertificateAuthorities = [certificates.Authority] },
        };
        await using (var client = await LdapClient.ConnectAsync(overTls))
        {
            Assert.True(client.IsTls);
            await AssertIdentityAsync(client);
        }

        // A binding to the proxy's certificate is not one to the domain controller's.
        foreach (var authentication in new[] { Ntlm(), LdapAuthentication.Sicily(Credentials(User, Password)) })
        {
            var error = await Assert.ThrowsAsync<LdapResultException>(
                () => LdapClient.ConnectAsync(overTls with { Authentication = authentication }));
            Assert.Contains("80090346", error.Message, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// The client binds with a token, and the proxy with Kerberos or NTLM and a sealing layer: the filter sees every
    /// message, and the domain controller the test user.
    /// </summary>
    [SkippableFact]
    public async Task CredentialInjection()
    {
        foreach (var authentication in new[] { await KerberosAsync($"tcp://{Host}:88"), Ntlm() })
        {
            var filter = new RecordingFilter();
            await using var proxy = TestProxy.Terminate(
                new LdapProxyOptions { Upstream = Options with { Authentication = authentication } },
                filter);

            // The rootDSE first, on a connection that the proxy binds once the client does.
            await using var client = await LdapClient.ConnectAsync(Through(proxy, null));
            var dn = await BaseAsync(client);
            await client.BindAsync(TestProxy.Token());
            await AssertIdentityAsync(client);
            var found = await client.FindAsync(dn, SearchScope.WholeSubtree, $"(sAMAccountName={Account})");
            Assert.Single(found.Entries);
            Assert.All(
                new[] { "ExtendedRequest", "ExtendedResponse", "SearchResultEntry" },
                name => Assert.Contains(name, filter.Seen));
            await LdapClient.ConnectAsync(Through(proxy, TestProxy.Token("wrong")))
                .AssertFailsAsync(ResultCode.InvalidCredentials);
        }
    }

    /// <summary>Large searches of the schema, by this client and that of Windows.</summary>
    [SkippableTheory]
    [MemberData(nameof(ProxyEndsTests.Cases), MemberType = typeof(ProxyEndsTests))]
    public async Task ProxyEnds(bool terminates, Way way, bool isWindows)
    {
        Skip.If(isWindows && !OperatingSystem.IsWindows(), "only Windows has this client");
        string schema;
        await using (var client = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() }))
        {
            schema = $"CN=Schema,CN=Configuration,{await BaseAsync(client)}";
        }

        var ends = new ProxyEnds(
            Options, Ldaps.PortOrDefault, Credentials(User, Password).Credential!, User, schema, sealsTogether: true);
        await ends.CheckAsync(terminates, way, isWindows);
    }

    /// <summary>
    /// The rules hold inside batches, and the hidden attribute cannot be reached by its OID, through ambiguous name
    /// resolution or as a sort key.
    /// </summary>
    [SkippableFact]
    public async Task ProxyPolicy()
    {
        await using var direct = await LdapClient.ConnectAsync(Options with { Authentication = Ntlm() });
        var root = await BaseAsync(direct);
        var users = $"CN=Users,{root}";
        var administrator = $"CN=Administrator,{users}";

        // The second one does not exist: the domain controller's best match for it lies outside.
        var missing = $"OU=ildmissing,{root}";
        var policy = new Policy { Subtrees = [users, missing], HiddenAttributes = ["description", "member"] };
        await using var proxy = TestProxy.Relay(new LdapProxyOptions { Upstream = Ldaps }, policy);
        await using var client = await LdapClient.ConnectAsync(Through(proxy, Simple));

        var search = new SearchRequest(
            administrator,
            SearchScope.BaseObject,
            Filter.MatchAll,
            "cn",
            "description",
            "memberOf",
            "distinguishedName",
            "objectCategory");
        Assert.True((await direct.SearchAsync(search)).Entries[0].Has("description"));
        var batch = await client.BatchAsync([search]);
        foreach (var entry in new[]
        {
            Assert.Single(batch.Messages.Select(m => m.ProtocolOp).OfType<SearchResultEntry>()),
            Assert.Single((await client.SearchAsync(search)).Entries),
        })
        {
            // memberOf holds the links that member holds. DN values in the subtrees stay, and so does the schema class.
            Assert.Equal(
                ["cn", "distinguishedName", "objectCategory"],
                entry.Attributes.Select(a => a.AttributeType).Order(StringComparer.Ordinal));
        }

        foreach (var filter in new[] { "(2.5.4.13=*)", "(OID.2.5.4.13=Built-in*)", "(anr=Administrator)" })
        {
            await client.FindAsync(users, SearchScope.SingleLevel, filter)
                .AssertFailsAsync(ResultCode.InsufficientAccessRights);
        }

        var sort = Control.Create(new SortRequest(new SortKey("description")), true);
        await client.FindAsync(users, SearchScope.SingleLevel, "(objectClass=*)", ["1.1"], sort)
            .AssertFailsAsync(ResultCode.InsufficientAccessRights);

        // An error names no DN outside the subtrees.
        var error = await Assert.ThrowsAnyAsync<LdapResultException>(
            () => client.FindAsync($"CN=nothing,{missing}", SearchScope.BaseObject, "(objectClass=*)"));
        Assert.Equal(ResultCode.NoSuchObject, error.ResultCode);
        Assert.Equal("", error.Result.MatchedDn);
        Assert.DoesNotContain("dc=", error.Result.DiagnosticMessage, StringComparison.OrdinalIgnoreCase);

        // A batched add outside CN=Users never reaches the domain controller.
        var name = $"ildsmuggle{Guid.NewGuid():N}"[..20];
        var refused = await client.BatchAsync(
            [new AddRequest($"CN={name},{root}", [new PartialAttribute("objectClass", "contact")])]).CodeAsync();
        var found = await direct.FindAsync(root, SearchScope.SingleLevel, $"(cn={name})", ["1.1"]);
        foreach (var entry in found.Entries)
        {
            await direct.DeleteAsync(entry.ObjectName);
        }

        Assert.Equal(ResultCode.InsufficientAccessRights, refused);
        Assert.Empty(found.Entries);
    }

    /// <summary>
    /// The options of a client of the proxy. By an address: for Kerberos, the rootDSE then gives the server's name.
    /// </summary>
    private static LdapClientOptions Through(TestProxy proxy, LdapAuthentication? authentication) => new()
    {
        ServerName = "127.0.0.1",
        Port = proxy.Port,
        Authentication = authentication,
        AllowCleartextPassword = true,
    };
}
