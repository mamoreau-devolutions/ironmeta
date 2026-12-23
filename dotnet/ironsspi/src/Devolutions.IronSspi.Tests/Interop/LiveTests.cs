using System.Net;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>
/// Our client against a Windows domain controller: see <see cref="LiveServer"/> for what enables these.
/// </summary>
public sealed class LiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, "Kerberos")]
    [InlineData(SecurityPackage.Negotiate, "NTLM")]
    [InlineData(SecurityPackage.Ntlm, "NTLM")]
    public async Task ProtectsLdap(SecurityPackage package, string expected)
    {
        var server = LiveServer.Get();
        using var context = Create(server, package, await GetTargetAsync(server, "ldap", expected));
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        Assert.Equal(0, await ldap.BindAsync(context));
        Assert.Equal(expected, context.PackageName);
        for (var round = 0; round < 3; round++)
        {
            await IsUserAsync(ldap, context, server);
        }
    }

    /// <summary>The GSSAPI mechanism, where the server starts with a message that it only signs.</summary>
    [SkippableFact]
    public async Task ProtectsLdapWithKerberosAlone()
    {
        var server = LiveServer.Get();
        using var context = Create(server, SecurityPackage.Kerberos, $"ldap/{server.Host}");
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        await ldap.BindGssApiAsync(context);
        await IsUserAsync(ldap, context, server);
        await IsUserAsync(ldap, context, server);
    }

    /// <summary>The forms of a user name, with the realm of <c>IRONMETA_TEST_REALM</c>.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, "{0}@{1}", "")]
    [InlineData(SecurityPackage.Ntlm, @"{1}\{0}", "")]
    [InlineData(SecurityPackage.Ntlm, "{0}", "{1}")]
    [InlineData(SecurityPackage.Ntlm, "{0}", "")]
    [InlineData(SecurityPackage.Kerberos, "{0}@{1}", "")]
    [InlineData(SecurityPackage.Kerberos, @"{1}\{0}", "")]
    [InlineData(SecurityPackage.Kerberos, "{0}", "{1}")]
    [InlineData(SecurityPackage.Negotiate, "{0}@{1}", "")]
    [InlineData(SecurityPackage.Negotiate, "{0}", "")]
    public async Task TakesTheFormsOfAUserName(SecurityPackage package, string user, string domain)
    {
        var server = LiveServer.Get();
        var realm = LiveServer.Variable("IRONMETA_TEST_REALM");
        var credential = new NetworkCredential(
            string.Format(null, user, server.Credential.UserName, realm),
            server.Credential.Password,
            string.Format(null, domain, server.Credential.UserName, realm));
        using var context = Create(server, package, $"ldap/{server.Host}", credential);
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        Assert.Equal(0, await ldap.BindAsync(context));
        await IsUserAsync(ldap, context, server);
    }

    /// <summary>The server refuses another binding, unless its policy is to ignore them.</summary>
    [SkippableTheory]
    [InlineData("Kerberos")]
    [InlineData("NTLM")]
    public async Task BindsToTheChannelOfLdaps(string expected)
    {
        const int invalidCredentials = 49;
        var server = LiveServer.Get();
        var target = await GetTargetAsync(server, "ldap", expected);
        Assert.Equal(0, await BindAsync(alter: false));
        Assert.Equal(invalidCredentials, await BindAsync(alter: true));

        async Task<int> BindAsync(bool alter)
        {
            var (ldap, binding) = await LiveLdap.ConnectTlsAsync(server.Host);
            using (ldap)
            {
                binding[^1] ^= (byte)(alter ? 1 : 0);
                using var context = IronSspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
                {
                    Credential = server.Credential,
                    TargetName = target,
                    KdcUrl = server.KdcUrl,
                    ChannelBinding = binding,
                    Sign = false,
                    Encrypt = false,
                });
                return await ldap.BindAsync(context);
            }
        }
    }

    /// <summary>
    /// Through the KDC proxy of <c>IRONMETA_TEST_KDC_PROXY</c>, over UDP, and at the address that DNS has.
    /// </summary>
    [SkippableTheory]
    [InlineData("https")]
    [InlineData("udp")]
    [InlineData("dns")]
    public async Task ReachesTheKdcOtherwise(string way)
    {
        var server = LiveServer.Get();
        var account = server.Credential;
        using var context = IronSspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Kerberos,
            Credential = way == "dns"
                ? new NetworkCredential(account.UserName, account.Password, LiveServer.Variable("IRONMETA_TEST_REALM"))
                : account,
            TargetName = $"ldap/{server.Host}",
            KdcUrl = way switch
            {
                "https" => new Uri(LiveServer.Variable("IRONMETA_TEST_KDC_PROXY")),
                "udp" => new Uri($"udp://{server.Host}"),
                _ => null,
            },
            KdcCertificateAuthorities = LiveServer.KdcProxyAuthorities(),
        });
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        await ldap.BindGssApiAsync(context);
        await IsUserAsync(ldap, context, server);
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false, "NTLM")]
    [InlineData(SecurityPackage.Ntlm, true, "NTLM")]
    [InlineData(SecurityPackage.Kerberos, false, "Kerberos")]
    [InlineData(SecurityPackage.Kerberos, true, "Kerberos")]
    [InlineData(SecurityPackage.Negotiate, false, "Kerberos")]
    [InlineData(SecurityPackage.Negotiate, true, "Kerberos")]
    [InlineData(SecurityPackage.Negotiate, false, "NTLM")]
    [InlineData(SecurityPackage.Negotiate, true, "NTLM")]
    public async Task ProtectsRpc(SecurityPackage package, bool encrypt, string expected)
    {
        var server = LiveServer.Get();
        using var context = Create(
            server, package, await GetTargetAsync(server, "host", expected), encrypt: encrypt, dceStyle: true);
        using var rpc = await LiveRpc.ConnectAsync(server.Host, context, GetAuthType(package), encrypt);
        await rpc.BindAsync();
        Assert.Equal(expected, context.PackageName);
        for (var round = 0; round < 3; round++)
        {
            Assert.Equal(0u, await rpc.LookupAsync());
        }
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesReplayedMessages(bool encrypt)
    {
        var server = LiveServer.Get();
        using var context = Create(server, SecurityPackage.Kerberos, $"host/{server.Host}", encrypt: encrypt, dceStyle: true);
        using var rpc = await LiveRpc.ConnectAsync(server.Host, context, LiveRpc.Kerberos, encrypt);
        await rpc.BindAsync();
        byte[] first = [];
        Assert.Equal(0u, await rpc.LookupAsync(reply => first = [.. reply]));
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => rpc.LookupAsync(reply => first.CopyTo(reply, 0)));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
    }

    [SkippableFact]
    public async Task ReportsWhatTheKdcRefuses()
    {
        var server = LiveServer.Get();
        var target = $"ldap/{server.Host}";
        await FailsAsync(
            SecurityError.LogonDenied, target, new(server.Credential.UserName, "wrong", server.Credential.Domain));
        await FailsAsync(SecurityError.LogonDenied, target, new("no-such-user-here", "wrong", server.Credential.Domain));
        await FailsAsync(SecurityError.UnknownTarget, $"no-such-service/{server.Host}", server.Credential);

        async Task FailsAsync(SecurityError expected, string target, NetworkCredential credential)
        {
            using var context = Create(server, SecurityPackage.Kerberos, target, credential);
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await context.StepAsync(default));
            Assert.Equal(expected, error.Error);
        }
    }

    private static async Task IsUserAsync(LiveLdap ldap, ISecurityContext context, LiveServer server) =>
        Assert.True(
            (await ldap.WhoAmIAsync(context)).EndsWith($@"\{server.Credential.UserName}", StringComparison.OrdinalIgnoreCase),
            "the server took the client for someone else");

    /// <summary>An address has no service principal name, so SPNEGO goes to NTLM.</summary>
    private static async Task<string> GetTargetAsync(LiveServer server, string service, string package) =>
        $"{service}/{(package == "NTLM" ? (await Dns.GetHostAddressesAsync(server.Host))[0] : server.Host)}";

    private static byte GetAuthType(SecurityPackage package) => package switch
    {
        SecurityPackage.Ntlm => LiveRpc.Ntlm,
        SecurityPackage.Kerberos => LiveRpc.Kerberos,
        _ => LiveRpc.Negotiate,
    };

    private static ISecurityContext Create(
        LiveServer server,
        SecurityPackage package,
        string target,
        NetworkCredential? credential = null,
        bool encrypt = true,
        bool dceStyle = false) =>
        IronSspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = credential ?? server.Credential,
            TargetName = target,
            KdcUrl = server.KdcUrl,
            Encrypt = encrypt,
            DceStyle = dceStyle,
        });
}
