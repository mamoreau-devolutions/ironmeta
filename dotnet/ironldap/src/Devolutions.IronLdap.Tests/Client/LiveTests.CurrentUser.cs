using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Tests.Connector;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <content>
/// Binds as the current Windows user, through Windows' own security packages. Windows may refuse to let the tests act
/// as the account: then start them as it (<c>runas /netonly</c>) and say so with <c>IRONLDAP_TEST_CURRENT_USER=1</c>.
/// </content>
public partial class LiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, SaslMechanism.GssSpnego)]
    [InlineData(SecurityPackage.Negotiate, SaslMechanism.GssSpnego)]
    [InlineData(SecurityPackage.Kerberos, SaslMechanism.GssSpnego)]
    [InlineData(SecurityPackage.Kerberos, SaslMechanism.Gssapi)]
    public async Task CurrentUser(SecurityPackage package, SaslMechanism mechanism)
    {
        var options = Options;
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        var account = NetworkAccount.Get();
        if (account is null)
        {
            await using var anonymous = await LdapClient.ConnectAsync(options);
            account = new NetworkCredential(Account, Password, (await anonymous.ReadRootDseAsync()).KerberosRealm);
        }

        var credentials = new LdapCredentials
        {
            Package = package,
            Credential = null,
            UseCurrentUser = true,
            SecurityContextFactory = new ScriptedFactory(
                asked => CreateAs(account, asked)),
        };
        foreach (var connection in new[] { options, Ldaps })
        {
            await using var client = await LdapClient.ConnectAsync(connection with
            {
                Authentication = LdapAuthentication.Sasl(credentials),
                SaslMechanism = mechanism,
            });
            Assert.Equal(!client.IsTls, client.HasSaslLayer);
            await AssertIdentityAsync(client);
            await client.ReadRootDseAsync();
        }
    }

    /// <summary>An account with its password, through Windows' own security packages.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, SaslMechanism.GssSpnego)]
    [InlineData(SecurityPackage.Negotiate, SaslMechanism.GssSpnego)]
    [InlineData(SecurityPackage.Kerberos, SaslMechanism.GssSpnego)]
    [InlineData(SecurityPackage.Kerberos, SaslMechanism.Gssapi)]
    public async Task AccountWithTheLibraryOfWindows(SecurityPackage package, SaslMechanism mechanism)
    {
        var options = Options;
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its library");
        var credentials = new LdapCredentials
        {
            Package = package,
            Backend = SecurityBackend.System,
            Credential = NetworkAccount.Get() ?? new NetworkCredential(Account, Password, Domain),
            SecurityContextFactory = new ScriptedFactory(asked =>
            {
                Assert.Equal(SecurityBackend.System, asked.ResolveBackend());
                return SecurityContext.CreateClient(asked);
            }),
        };
        foreach (var connection in new[] { options, StartTls, Ldaps })
        {
            await using var client = await LdapClient.ConnectAsync(connection with
            {
                Authentication = LdapAuthentication.Sasl(credentials),
                SaslMechanism = mechanism,
            });
            Assert.Equal(!client.IsTls, client.HasSaslLayer);
            await AssertIdentityAsync(client);
            await client.ReadRootDseAsync();
        }
    }

    /// <summary>
    /// Creates a context as another user, whom Windows only knows on the network. The context keeps the credentials, so
    /// nothing after that is impersonated.
    /// </summary>
    private static ISecurityContext CreateAs(NetworkCredential account, ClientSecurityOptions options)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException();
        }

        if (Variable("IRONLDAP_TEST_CURRENT_USER") is not null)
        {
            return SecurityContext.CreateClient(options);
        }

        using var token = WindowsUser.LogOn(account);
        return CreateAs(token, options);
    }

    [SupportedOSPlatform("windows")]
    private static ISecurityContext CreateAs(SafeAccessTokenHandle token, ClientSecurityOptions options) =>
        WindowsIdentity.RunImpersonated(token, () =>
        {
            using var identity = WindowsIdentity.GetCurrent();
            Skip.If(
                identity.ImpersonationLevel < TokenImpersonationLevel.Impersonation,
                "Windows does not let this process act as another logon session");
            return SecurityContext.CreateClient(options);
        });

    /// <summary>The account of <see cref="CurrentUser"/>, which logs on before any test makes a key.</summary>
    internal static class NetworkAccount
    {
        [ModuleInitializer]
        internal static void Prepare()
        {
            if (OperatingSystem.IsWindows()
                && Variable("IRONLDAP_TEST_SERVER") is not null
                && Variable("IRONLDAP_TEST_USER") is not null
                && Variable("IRONLDAP_TEST_PASSWORD") is not null
                && Variable("IRONLDAP_TEST_CURRENT_USER") is null
                && Get() is { } account)
            {
                WindowsUser.Prepare((account, 0));
            }
        }

        /// <summary>
        /// With the domain from the full name of the server: a machine of another domain does not find the KDC from the short
        /// name. Null when the server has no such name.
        /// </summary>
        public static NetworkCredential? Get() =>
            !IPAddress.TryParse(Host, out _) && Host.Split('.', 2) is [_, var domain]
                ? new NetworkCredential(Account, Password, domain)
                : null;
    }
}
