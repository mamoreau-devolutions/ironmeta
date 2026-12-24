using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// The current user of Linux and macOS. The live ones need a ticket in the default cache, as from <c>kinit</c>: then
/// <c>IRONMETA_TEST_TICKET</c> is the name of its user, and <c>IRONMETA_TEST_SERVER</c> as in <see cref="LiveServer"/>.
/// </summary>
[Collection(NativeHttpTests.Name)]
public sealed class GssapiTests
{
    [SkippableFact]
    public void WhatItCannotDoIsAnError()
    {
        Skip.If(OperatingSystem.IsWindows(), "Windows has its SSPI");
        Assert.Equal(SecurityBackend.System, Options().ResolveBackend());
        Assert.Contains("NTLM", Refuse(Options(package: SecurityPackage.Ntlm)));
        Assert.Contains("krb5.conf", Refuse(Options(kdcUrl: new Uri("https://gateway.example.com/KdcProxy"))));
        Refuse(Options(backend: SecurityBackend.Portable));

        static string Refuse(ClientSecurityOptions options) =>
            Assert.Throws<NotSupportedException>(() => SecurityContext.CreateClient(options)).Message;
    }

    [SkippableFact]
    public async Task WithoutATicketTheErrorSaysSo()
    {
        Skip.If(OperatingSystem.IsWindows(), "Windows has its SSPI");
        Skip.If(Environment.GetEnvironmentVariable("IRONMETA_TEST_TICKET") is { Length: > 0 }, "there is a ticket");
        using var context = SecurityContext.CreateClient(Options());
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => context.StepAsync(default).AsTask());
        Assert.Equal(SecurityError.LogonDenied, error.Error);
        Assert.Contains("kinit", error.Message);

        // A failure is final.
        await Assert.ThrowsAnyAsync<Exception>(() => context.StepAsync(default).AsTask());
        Assert.False(context.IsComplete);
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task ProtectsLdapWithATicket(SecurityPackage package, bool alter)
    {
        var (host, user) = Live();
        using var context = SecurityContext.CreateClient(Options($"ldap/{host}", package: package));
        using var ldap = await LiveLdap.ConnectAsync(host);
        if (package == SecurityPackage.Kerberos)
        {
            await ldap.BindGssApiAsync(context);
        }
        else
        {
            Assert.Equal(0, await ldap.BindAsync(context));
        }

        Assert.Equal("Kerberos", context.PackageName);
        Assert.Contains(context.GetSessionKey().Length, new[] { 16, 32 });
        for (var round = 0; round < 3; round++)
        {
            Assert.EndsWith($@"\{user}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
        }

        // Again an authentic message, or an altered one, and then nothing more.
        var token = ldap.LastReply;
        token[^1] ^= (byte)(alter ? 1 : 0);
        var error = Assert.Throws<SecurityContextException>(() => context.Unwrap(token, out _));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
        Assert.Contains(alter ? "altered" : "out of order", error.Message);
        Assert.ThrowsAny<Exception>(() => context.Wrap("more"u8));
    }

    /// <summary>The server refuses a wrong binding unless its policy is to ignore them.</summary>
    [SkippableFact]
    public async Task BindsToTheChannelOfLdapsWithATicket()
    {
        const int invalidCredentials = 49;
        var (host, _) = Live();
        Assert.Equal(0, await BindAsync(alter: false));
        Assert.Equal(invalidCredentials, await BindAsync(alter: true));

        async Task<int> BindAsync(bool alter)
        {
            var (ldap, binding) = await LiveLdap.ConnectTlsAsync(host);
            using (ldap)
            {
                binding[^1] ^= (byte)(alter ? 1 : 0);
                using var context = SecurityContext.CreateClient(
                    Options($"ldap/{host}", channelBinding: binding, encrypt: false));
                return await ldap.BindAsync(context);
            }
        }
    }

    [SkippableFact]
    public async Task AnUnknownServiceIsAnError()
    {
        var (host, _) = Live();
        using var context = SecurityContext.CreateClient(Options($"nothing/{host}"));
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => context.StepAsync(default).AsTask());
        Assert.Equal(SecurityError.UnknownTarget, error.Error);
        Assert.Contains($"nothing/{host}", error.Message);
    }

    private static ClientSecurityOptions Options(
        string target = "host/server.example.com",
        SecurityPackage package = SecurityPackage.Kerberos,
        SecurityBackend backend = SecurityBackend.Auto,
        bool encrypt = true,
        Uri? kdcUrl = null,
        byte[]? channelBinding = null) => new()
        {
            Credential = null,
            UseCurrentUser = true,
            TargetName = target,
            Package = package,
            Backend = backend,
            Encrypt = encrypt,
            Sign = encrypt,
            KdcUrl = kdcUrl,
            ChannelBinding = channelBinding,
        };

    private static (string Host, string User) Live()
    {
        Skip.If(OperatingSystem.IsWindows(), "Windows has its SSPI");
        return (LiveServer.Variable("IRONMETA_TEST_SERVER"), LiveServer.Variable("IRONMETA_TEST_TICKET"));
    }
}
