using System.Net;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>Our client against a Windows domain controller: see <see cref="LiveServer"/> for what enables these.</summary>
[Collection(NativeHttpTests.Name)]
public sealed class LiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, "Kerberos")]
    [InlineData(SecurityPackage.Negotiate, "NTLM")]
    [InlineData(SecurityPackage.Ntlm, "NTLM")]
    public async Task ProtectsLdap(SecurityPackage package, string expected)
    {
        var server = LiveServer.Get();

        var target = expected == "NTLM" ? await NtlmTargetAsync(server, "ldap") : $"ldap/{server.Host}";
        using var context = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = server.Credential,
            TargetName = target,
            KdcUrl = server.KdcUrl,
        });
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        Assert.Equal(0, await ldap.BindAsync(context));

        Assert.Equal(expected, context.PackageName);
        for (var round = 0; round < 3; round++)
        {
            Assert.EndsWith(
                $@"\{server.Credential.UserName}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// The forms of a user name that people type, with the realm of the account from <c>IRONMETA_TEST_REALM</c>. Without a
    /// domain at all, NTLM leaves it to the server, and Kerberos has no realm.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, "{0}@{1}", "")]
    [InlineData(SecurityPackage.Ntlm, @"{1}\{0}", "")]
    [InlineData(SecurityPackage.Ntlm, "{0}", "{1}")]
    [InlineData(SecurityPackage.Ntlm, "{0}", "")]
    [InlineData(SecurityPackage.Kerberos, "{0}@{1}", "")]
    [InlineData(SecurityPackage.Kerberos, @"{1}\{0}", "")]
    [InlineData(SecurityPackage.Kerberos, "{0}", "{1}")]
    [InlineData(SecurityPackage.Negotiate, "{0}@{1}", "")]
    [InlineData(SecurityPackage.Negotiate, @"{1}\{0}", "")]
    [InlineData(SecurityPackage.Negotiate, "{0}", "{1}")]
    [InlineData(SecurityPackage.Negotiate, "{0}", "")]
    public async Task TakesTheFormsOfAUserName(SecurityPackage package, string user, string domain)
    {
        var server = LiveServer.Get();
        var realm = LiveServer.Variable("IRONMETA_TEST_REALM");
        using var context = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = new NetworkCredential(
                string.Format(null, user, server.Credential.UserName, realm),
                server.Credential.Password,
                string.Format(null, domain, server.Credential.UserName, realm)),
            TargetName = $"ldap/{server.Host}",
            KdcUrl = server.KdcUrl,
        });
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        Assert.Equal(0, await ldap.BindAsync(context));
        Assert.EndsWith(
            $@"\{server.Credential.UserName}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Names have no case, but the key of the account comes from its name as the directory has it: Kerberos takes the salt that
    /// the KDC gives.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, SecurityBackend.Portable)]
    [InlineData(SecurityPackage.Kerberos, SecurityBackend.System)]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.Portable)]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.System)]
    public async Task TakesANameInOtherCapitals(SecurityPackage package, SecurityBackend backend)
    {
        Skip.If(backend == SecurityBackend.System && !OperatingSystem.IsWindows(), "only Windows has its SSPI");
        var server = LiveServer.Get();
        var realm = LiveServer.Variable("IRONMETA_TEST_REALM");
        var name = server.Credential.UserName;
        foreach (var user in new[] { name.ToUpperInvariant(), name.ToLowerInvariant() })
        {
            using var context = SecurityContext.CreateClient(new ClientSecurityOptions
            {
                Package = package,
                Backend = backend,
                Credential = new NetworkCredential(user, server.Credential.Password, realm),
                TargetName = $"ldap/{server.Host}",
                KdcUrl = backend == SecurityBackend.Portable ? server.KdcUrl : null,
            });
            using var ldap = await LiveLdap.ConnectAsync(server.Host);
            if (package == SecurityPackage.Kerberos)
            {
                await ldap.BindGssApiAsync(context);
            }
            else
            {
                Assert.Equal(0, await ldap.BindAsync(context));
            }

            Assert.EndsWith($@"\{name}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// TLS protects the messages, so the context is only for authentication: Windows then ends SPNEGO with NTLM without its
    /// signature. The server refuses a wrong binding unless its policy is to ignore them.
    /// </summary>
    [SkippableTheory]
    [InlineData("Kerberos")]
    [InlineData("NTLM")]
    public async Task BindsToTheChannelOfLdaps(string expected)
    {
        const int invalidCredentials = 49;
        var server = LiveServer.Get();
        Assert.Equal(0, await BindAsync(alter: false));
        Assert.Equal(invalidCredentials, await BindAsync(alter: true));

        async Task<int> BindAsync(bool alter)
        {
            var (ldap, binding) = await LiveLdap.ConnectTlsAsync(server.Host);
            using (ldap)
            {
                binding[^1] ^= (byte)(alter ? 1 : 0);
                using var context = SecurityContext.CreateClient(new ClientSecurityOptions
                {
                    Credential = server.Credential,
                    TargetName = expected == "NTLM" ? await NtlmTargetAsync(server, "ldap") : $"ldap/{server.Host}",
                    KdcUrl = server.KdcUrl,
                    ChannelBinding = binding,
                    Sign = false,
                    Encrypt = false,
                });
                var code = await ldap.BindAsync(context);
                if (code == 0)
                {
                    Assert.Equal(expected, context.PackageName);
                }

                return code;
            }
        }
    }

    [SkippableFact]
    public async Task ProtectsLdapWithKerberosAlone()
    {
        var server = LiveServer.Get();
        using var context = CreateKerberos(server, "ldap");
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        await ldap.BindGssApiAsync(context);
        Assert.EndsWith(
            $@"\{server.Credential.UserName}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
        _ = await ldap.WhoAmIAsync(context);
    }

    /// <summary>
    /// Through the MS-KKDCP proxy at <c>IRONMETA_TEST_KDC_PROXY</c> (see <see cref="LiveServer.KdcProxyAuthorities"/>), then
    /// at the address that DNS gives for the realm, when <c>IRONMETA_TEST_REALM</c> tells which.
    /// </summary>
    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReachesTheKdcOtherwise(bool proxy)
    {
        var server = LiveServer.Get();
        var account = server.Credential;
        using var context = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Kerberos,
            Credential = proxy
                ? account
                : new NetworkCredential(account.UserName, account.Password, LiveServer.Variable("IRONMETA_TEST_REALM")),
            TargetName = $"ldap/{server.Host}",
            KdcUrl = proxy ? new Uri(LiveServer.Variable("IRONMETA_TEST_KDC_PROXY")) : null,
            KdcCertificateAuthorities = LiveServer.KdcProxyAuthorities(),
        });
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        await ldap.BindGssApiAsync(context);
        _ = await ldap.WhoAmIAsync(context);
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false, true)]
    [InlineData(SecurityPackage.Negotiate, true, true)]
    public async Task ProtectsRpc(SecurityPackage package, bool encrypt, bool fallBack = false)
    {
        var server = LiveServer.Get();
        var target = fallBack ? await NtlmTargetAsync(server, "host") : $"host/{server.Host}";
        using var context = CreateRpcContext(server, package, encrypt, target);
        using var rpc = await LiveRpc.ConnectAsync(server.Host, context, AuthType(package), encrypt);
        await rpc.BindAsync();
        Assert.Equal(package == SecurityPackage.Ntlm || fallBack ? "NTLM" : "Kerberos", context.PackageName);
        for (var round = 0; round < 3; round++)
        {
            Assert.Equal(0u, await rpc.LookupAsync());
        }
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesAlteredKerberosMessages(bool encrypt)
    {
        var server = LiveServer.Get();

        // The header, the data, the trailer, then the token: its flags, its number and its checksum.
        foreach (var fromEnd in (int[])[0, 1, 2, 3, 4, 5])
        {
            using var context = CreateRpcContext(server, SecurityPackage.Kerberos, encrypt);
            using var rpc = await LiveRpc.ConnectAsync(server.Host, context, LiveRpc.Kerberos, encrypt);
            await rpc.BindAsync();
            Assert.Equal(0u, await rpc.LookupAsync());
            var tokenLength = encrypt ? context.Sizes.SecurityTrailer : context.Sizes.MaxSignature;
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => rpc.LookupAsync(reply =>
                reply[fromEnd switch
                {
                    0 => 12,
                    1 => 24,
                    2 => reply.Length - tokenLength - 1,
                    3 => reply.Length - tokenLength + 2,
                    4 => reply.Length - tokenLength + 15,
                    _ => reply.Length - 1,
                }] ^= 1));
            Assert.Equal(SecurityError.MessageAltered, error.Error);
            Assert.Throws<InvalidOperationException>(() => context.Sign("more"u8));
        }
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesReplayedKerberosMessages(bool encrypt)
    {
        var server = LiveServer.Get();
        using var context = CreateRpcContext(server, SecurityPackage.Kerberos, encrypt);
        using var rpc = await LiveRpc.ConnectAsync(server.Host, context, LiveRpc.Kerberos, encrypt);
        await rpc.BindAsync();
        byte[] first = [];
        Assert.Equal(0u, await rpc.LookupAsync(reply => first = [.. reply]));
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => rpc.LookupAsync(reply => first.CopyTo(reply, 0)));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
    }

    /// <summary>
    /// A server, or someone in between, that moves the client from Kerberos to NTLM must sign the list of mechanisms.
    /// </summary>
    [SkippableFact]
    public async Task RefusesAnUnprotectedDowngrade()
    {
        var live = LiveServer.Get();
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Credential = live.Credential,
            TargetName = $"ldap/{live.Host}",
            KdcUrl = live.KdcUrl,
        });
        using var server = SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Accounts = [live.Credential],
        });

        _ = await client.StepAsync(default);
        var step = await client.StepAsync(
            new NegotiationResponse(NegotiationState.RequestMic, NegotiationToken.NtlmOid, null, null).Encode());
        var challenge = await server.StepAsync(NegotiationResponse.Parse(step.Token).ResponseToken);
        step = await client.StepAsync(
            new NegotiationResponse(NegotiationState.AcceptIncomplete, null, challenge.Token.ToArray(), null).Encode());
        _ = await server.StepAsync(NegotiationResponse.Parse(step.Token).ResponseToken);
        Assert.True(server.IsComplete);
        Assert.False(client.IsComplete);

        var error = await Assert.ThrowsAsync<SecurityContextException>(() => client.StepAsync(
            new NegotiationResponse(NegotiationState.AcceptCompleted, null, null, null).Encode()).AsTask());
        Assert.Equal(SecurityError.InvalidToken, error.Error);
        Assert.False(client.IsComplete);
    }

    [SkippableFact]
    public async Task ReportsWhatTheKdcRefuses()
    {
        var server = LiveServer.Get();
        var wrong = new NetworkCredential(server.Credential.UserName, "wrong", server.Credential.Domain);
        await AssertFailsAsync(SecurityError.LogonDenied, wrong, $"ldap/{server.Host}", server.KdcUrl);
        var unknown = new NetworkCredential("no-such-user-here", "wrong", server.Credential.Domain);
        await AssertFailsAsync(SecurityError.UnknownTarget, unknown, $"ldap/{server.Host}", server.KdcUrl);
        await AssertFailsAsync(
            SecurityError.UnknownTarget, server.Credential, $"no-such-service/{server.Host}", server.KdcUrl);
        await AssertFailsAsync(
            SecurityError.NoAuthority, server.Credential, $"ldap/{server.Host}", new Uri("tcp://127.0.0.1:9"));

        static async Task AssertFailsAsync(SecurityError expected, NetworkCredential credential, string target, Uri kdcUrl)
        {
            using var context = SecurityContext.CreateClient(new ClientSecurityOptions
            {
                Package = SecurityPackage.Kerberos,
                Credential = credential,
                TargetName = target,
                KdcUrl = kdcUrl,
            });
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => context.StepAsync(default).AsTask());
            Assert.Equal(expected, error.Error);
        }
    }

    private static byte AuthType(SecurityPackage package) => package switch
    {
        SecurityPackage.Ntlm => LiveRpc.Ntlm,
        SecurityPackage.Kerberos => LiveRpc.Kerberos,
        _ => LiveRpc.Negotiate,
    };

    /// <summary>An address has no service principal name, so SPNEGO goes to NTLM.</summary>
    private static async Task<string> NtlmTargetAsync(LiveServer server, string service) =>
        $"{service}/{(await Dns.GetHostAddressesAsync(server.Host))[0]}";

    private static ISecurityContext CreateRpcContext(
        LiveServer server, SecurityPackage package, bool encrypt, string? target = null) =>
        SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = server.Credential,
            TargetName = target ?? $"host/{server.Host}",
            KdcUrl = server.KdcUrl,
            Encrypt = encrypt,
            DceStyle = true,
        });

    private static ISecurityContext CreateKerberos(LiveServer server, string service) =>
        SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Kerberos,
            Credential = server.Credential,
            TargetName = $"{service}/{server.Host}",
            KdcUrl = server.KdcUrl,
        });
}
