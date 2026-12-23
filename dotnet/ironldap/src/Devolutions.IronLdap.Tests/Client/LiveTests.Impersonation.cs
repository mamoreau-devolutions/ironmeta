using System.Net;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Common.Tests;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <content>With passwords, while the caller impersonates a Windows user who may do next to nothing.</content>
public partial class LiveTests
{
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.LoggedOn, false)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task WhileImpersonating(WindowsUserKind kind, bool flows)
    {
        var address = await PrepareAsync();
        var plain = Options with { Host = address };
        var kerberos = await KerberosAsync($"tcp://{Host}:88");
        var connections = new List<(string Name, LdapClientOptions Options)>
        {
            ("NTLM", plain with { Authentication = Ntlm() }),
            ("Sicily", plain with { Authentication = LdapAuthentication.Sicily(Credentials(User, Password)) }),
            ("Kerberos", plain with { Authentication = kerberos }),
            ("GSSAPI", plain with { Authentication = kerberos, SaslMechanism = SaslMechanism.Gssapi }),
        };
        if (Variable("IRONLDAP_TEST_KDC_PROXY") is { } proxy)
        {
            connections.Add(("KDC proxy", plain with { Authentication = await KerberosAsync(proxy) }));
        }

        // It finds the KDC by name.
        using var certificates = new Certificates();
        var forwarder = new KdcProxy(Host, 88, certificates.IssueServer("127.0.0.1"));
        await using var kdc = await RunAsync(kind, flows, () => Task.FromResult(
            new TestListener(forwarder.ListenAsync, (_, _) => Task.CompletedTask)));
        var credentials = await KerberosAsync(
            $"https://127.0.0.1:{kdc.Port}/KdcProxy", [certificates.Authority]);
        connections.Add(("its own KDC proxy", plain with { Authentication = credentials }));

        var startTls = StartTls with { Host = address };
        foreach (var (name, options) in new[]
        {
            ("StartTLS", startTls), ("LDAPS", Ldaps with { Host = address }),
        })
        {
            connections.Add(($"{name}, simple", options with { Authentication = Simple }));
            connections.Add(($"{name}, NTLM", options with { Authentication = Ntlm() }));
            connections.Add(($"{name}, Kerberos", options with { Authentication = kerberos }));
        }

        var errors = new List<string>();
        foreach (var (name, options) in connections)
        {
            var error = await Record.ExceptionAsync(() => RunAsync(kind, flows, async () =>
            {
                await using var client = await LdapClient.ConnectAsync(options);
                await AssertIdentityAsync(client);
                return true;
            }));
            if (error is not null)
            {
                errors.Add($"{name}: {error.GetType().Name} {error.Message}");
            }
        }

        await using var direct = await LdapClient.ConnectAsync(plain with { Authentication = Ntlm() });
        var request = new SearchRequest(
            await BaseAsync(direct), SearchScope.WholeSubtree, Filter.Parse("(objectClass=dnsZone)"), "name");
        var followers = new[] { plain with { Authentication = Ntlm() }, startTls with { Authentication = Simple } };
        foreach (var options in followers)
        {
            await using var follower = new ReferralFollower(options)
            {
                AddressMap = (_, _) => (address, options.PortOrDefault),
            };
            var followed = await RunAsync(kind, flows, () => follower.SearchAsync(direct, request));
            errors.AddRange(followed.Failed.Select(failed => $"{failed.Uris[0]}: {failed.Error}"));
            Assert.NotEqual(0, followed.Followed.Count + followed.Failed.Count);
        }

        Assert.True(errors.Count == 0, string.Join('\n', errors));
        Assert.True(forwarder.Requests > 0);
        var domain = (await direct.PingAsync())!.DnsDomainName;
        var locator = await LocatorAsync();
        Assert.NotEmpty(await RunAsync(kind, flows, () => locator.FindAsync(domain)));

        // The servers that the system knows, whatever they answer.
        var system = new DnsSrvResolver();
        const string Name = "_ldap._tcp.ironldap.invalid";
        Assert.Empty(await RunAsync(kind, flows, () => system.ResolveAsync(Name).AsTask()));
    }

    /// <summary>Windows itself finds no name for a user who is only identified.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, true)]
    [InlineData(WindowsUserKind.LoggedOn, true)]
    public async Task ByNameWhileImpersonating(WindowsUserKind kind, bool flows)
    {
        await PrepareAsync();
        var options = Options with { Authentication = Ntlm() };
        await using var client = await RunAsync(kind, flows, () => LdapClient.ConnectAsync(options));
        await AssertIdentityAsync(client);
    }

    /// <summary>The address of the server, once all that a user who may read no file needs is loaded.</summary>
    private static async Task<string> PrepareAsync()
    {
        var host = Host;
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");
        ImpersonationTests.LoadAssemblies();
        return (await Dns.GetHostAddressesAsync(host))[0].ToString();
    }

    private static Task<T> RunAsync<T>(WindowsUserKind kind, bool flows, Func<Task<T>> work) =>
        OperatingSystem.IsWindows()
            ? WindowsUser.RunAsync(kind, flows, work)
            : throw new PlatformNotSupportedException();
}
