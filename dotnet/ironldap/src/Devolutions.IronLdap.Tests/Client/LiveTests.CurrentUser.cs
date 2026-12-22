using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Tests.Connector;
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
        string? realm;
        await using (var anonymous = await LdapClient.ConnectAsync(options))
        {
            // A machine of another domain does not find the KDC from the short name of the domain.
            realm = (await anonymous.ReadRootDseAsync()).KerberosRealm;
        }

        var credentials = new LdapCredentials
        {
            Package = package,
            Credential = null,
            UseCurrentUser = true,
            SecurityContextFactory = new ScriptedFactory(
                asked => CreateAs(new NetworkCredential(Account, Password, realm), asked)),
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

    /// <summary>
    /// Creates a context as another user, whom Windows only knows on the network. The context keeps the credentials, so
    /// nothing after that is impersonated.
    /// </summary>
    private static ISecurityContext CreateAs(NetworkCredential account, ClientSecurityOptions options)
    {
        const int newCredentials = 9;
        const int winNt50 = 3;
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException();
        }

        if (Variable("IRONLDAP_TEST_CURRENT_USER") is not null)
        {
            return SecurityContext.CreateClient(options);
        }

        if (!LogonUserW(account.UserName, account.Domain, account.Password, newCredentials, winNt50, out var token))
        {
            throw new Win32Exception();
        }

        using (token)
        {
            return CreateAs(token, options);
        }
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

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool LogonUserW(
        string user,
        string domain,
        string password,
        int type,
        int provider,
        out SafeAccessTokenHandle token);
}
