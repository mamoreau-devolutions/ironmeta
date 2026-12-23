using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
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
        var plain = Options;
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has users to impersonate");
        ImpersonationTests.LoadAssemblies();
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

        foreach (var (name, options) in new[] { ("StartTLS", StartTls), ("LDAPS", Ldaps) })
        {
            connections.Add(($"{name}, simple", options with { Authentication = Simple }));
            connections.Add(($"{name}, NTLM", options with { Authentication = Ntlm() }));
            connections.Add(($"{name}, Kerberos", options with { Authentication = kerberos }));
        }

        var errors = new List<string>();
        foreach (var (name, options) in connections)
        {
            var error = await Record.ExceptionAsync(() => RunAsync(async () =>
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
        var followers = new[] { plain with { Authentication = Ntlm() }, StartTls with { Authentication = Simple } };
        foreach (var options in followers)
        {
            await using var follower = new ReferralFollower(options)
            {
                AddressMap = (_, _) => (options.ServerName, options.PortOrDefault),
            };
            var followed = await RunAsync(() => follower.SearchAsync(direct, request));
            errors.AddRange(followed.Failed.Select(failed => $"{failed.Uris[0]}: {failed.Error}"));
            Assert.NotEqual(0, followed.Followed.Count + followed.Failed.Count);
        }

        Assert.True(errors.Count == 0, string.Join('\n', errors));

        Task<T> RunAsync<T>(Func<Task<T>> work) => OperatingSystem.IsWindows()
            ? WindowsUser.RunAsync(kind, flows, work)
            : throw new PlatformNotSupportedException();
    }
}
