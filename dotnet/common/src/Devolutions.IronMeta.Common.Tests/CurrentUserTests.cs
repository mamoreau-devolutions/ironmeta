using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// The client as the current Windows user. The user is a logon session that keeps other credentials for the network, as
/// <c>runas /netonly</c> makes, so that the account is known and nothing depends on who runs the tests.
/// </summary>
/// <remarks>
/// Windows does not let every process act as another logon session: an elevated one may, and elsewhere these are skipped.
/// They also run in a process that <c>runas /netonly</c> started, when <c>IRONMETA_TEST_CURRENT_USER</c> has the name that
/// was given to it (<c>DOMAIN\user</c>): that of the live account, or <c>EXAMPLE\alice</c> with the password below.
/// </remarks>
public sealed class CurrentUserTests
{
    private const string Password = "Correct horse 9 battery é";
    private static readonly byte[] s_binding = Encoding.ASCII.GetBytes("tls-server-end-point:0123456789abcdef");
    private static readonly NetworkCredential s_alice = new("alice", Password, "EXAMPLE");
    private static readonly NetworkCredential s_bob = new("bob", "Another horse 7 staple", "EXAMPLE");

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AuthenticatesAndProtectsMessagesBothWays(SecurityPackage package, bool bound)
    {
        using var server = Server(package, bound);
        using var client = CreateAs(s_alice, Options(package, binding: bound ? s_binding : null));
        await AuthenticateAsync(client, server);

        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Assert.Equal(bound, server.IsChannelBound);
        Assert.Equal("NTLM", client.PackageName);
        Assert.Equal(server.GetSessionKey(), client.GetSessionKey());
        Assert.Equal(16, client.Sizes.MaxSignature);
        for (var round = 0; round < 3; round++)
        {
            foreach (var (sender, receiver) in new[] { (client, server), (server, client) })
            {
                var body = "a secret body"u8.ToArray();
                var token = sender.Seal("header"u8, body, "trailer"u8);
                Assert.NotEqual("a secret body"u8.ToArray(), body);
                receiver.Unseal("header"u8, body, "trailer"u8, token);
                Assert.Equal("a secret body"u8.ToArray(), body);

                receiver.VerifySignature("signed"u8, sender.Sign("signed"u8));
                Assert.Equal("wrapped"u8.ToArray(), receiver.Unwrap(sender.Wrap("wrapped"u8), out var encrypted));
                Assert.True(encrypted);
            }
        }

        var signature = server.Sign("one"u8);
        var error = Assert.Throws<SecurityContextException>(() => client.VerifySignature("two"u8, signature));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
        Assert.Throws<InvalidOperationException>(() => client.Sign("three"u8));
    }

    [SkippableFact]
    public async Task IsRefusedWithAnotherPassword()
    {
        using var server = Server(SecurityPackage.Ntlm, bound: false, new NetworkCredential("alice", "other", "EXAMPLE"));
        using var client = CreateAs(s_alice, Options(SecurityPackage.Ntlm));
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(client, server));
        Assert.Equal(SecurityError.LogonDenied, error.Error);
    }

    [SkippableFact]
    public async Task SignsOnlyWhenEncryptionIsNotAskedFor()
    {
        using var server = Server(SecurityPackage.Ntlm, bound: false);
        using var client = CreateAs(s_alice, Options(SecurityPackage.Ntlm, encrypt: false));
        await AuthenticateAsync(client, server);

        server.VerifySignature("one"u8, client.Sign("one"u8));
        Assert.Throws<InvalidOperationException>(() => client.Wrap([1]));
        byte[] wrapped = [.. server.Sign("two"u8), .. "two"u8];
        Assert.Equal("two"u8.ToArray(), client.Unwrap(wrapped, out var encrypted));
        Assert.False(encrypted);
    }

    /// <summary>Nothing but the option means the current user, on any platform.</summary>
    [Fact]
    public void IsOnlyEverAnExplicitChoice()
    {
        Assert.Throws<ArgumentException>(() => Create(null, useCurrentUser: false));
        Assert.Throws<ArgumentException>(() => Create(new NetworkCredential(), useCurrentUser: false));
        Assert.Throws<ArgumentException>(() => Create(new NetworkCredential("", "", "EXAMPLE"), useCurrentUser: false));
        Assert.Throws<ArgumentException>(() => Create(CredentialCache.DefaultNetworkCredentials, useCurrentUser: false));
        Assert.Throws<ArgumentException>(() => Create(s_alice, useCurrentUser: true));
        Assert.Throws<ArgumentException>(() => Create(new NetworkCredential(), useCurrentUser: true));
        if (OperatingSystem.IsWindows())
        {
            Create(null, useCurrentUser: true).Dispose();
            Assert.Throws<NotSupportedException>(() => Create(null, true, new Uri("tcp://kdc.example.com:88")));
        }
        else
        {
            Assert.Throws<PlatformNotSupportedException>(() => Create(null, useCurrentUser: true));
        }

        static ISecurityContext Create(NetworkCredential? credential, bool useCurrentUser, Uri? kdcUrl = null) =>
            SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
            {
                Credential = credential,
                UseCurrentUser = useCurrentUser,
                TargetName = "host/server.example.com",
                KdcUrl = kdcUrl,
            });
    }

    /// <summary>Asking for delegation is no obstacle where there is none, nor does it ask for protection.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task AsksForDelegation(SecurityPackage package)
    {
        using var server = Server(package, bound: false);
        using var client = CreateAs(s_alice, Options(package, sign: false, encrypt: false, delegates: true));
        await AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Assert.False(server.IsSigningRequested);
        Assert.False(server.IsEncryptionRequested);
    }

    [Fact]
    public void DelegatesOnlyTheCurrentUser()
    {
        var options = new ClientSecurityOptions
        {
            Credential = s_alice,
            TargetName = "host/server.example.com",
            Delegate = true,
        };
        Assert.Throws<NotSupportedException>(() => SecurityContext.CreateClient(options));

        var current = Options(SecurityPackage.Negotiate, delegates: true);
        Assert.True(current.For(new ConnectedStream(Stream.Null)).Delegate);
        Assert.False(current.For(new ConnectedStream(Stream.Null) { Credential = s_alice }).Delegate);
    }

    /// <summary>With a real KDC, in both cases the name is what decides.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    public async Task DelegationKeepsTheErrorOfAnUnknownTarget(SecurityPackage package, bool delegates)
    {
        var live = LiveServer.Get();
        using var good = CreateAs(
            Account(live), Options(package, $"ldap/{live.Host}", sign: false, encrypt: false, delegates: delegates));
        Assert.False((await good.StepAsync(default)).Token.IsEmpty);

        using var wrong = CreateAs(
            Account(live), Options(package, $"nothing/{live.Host}", sign: false, encrypt: false, delegates: delegates));
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await wrong.StepAsync(default));
        Assert.Equal(SecurityError.UnknownTarget, error.Error);
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, "Kerberos")]
    [InlineData(SecurityPackage.Kerberos, "Kerberos")]
    [InlineData(SecurityPackage.Ntlm, "NTLM")]
    public async Task ProtectsLdap(SecurityPackage package, string expected)
    {
        var live = LiveServer.Get();
        using var context = CreateAs(Account(live), Options(package, $"ldap/{live.Host}"));
        using var ldap = await LiveLdap.ConnectAsync(live.Host);
        if (package == SecurityPackage.Kerberos)
        {
            await ldap.BindGssApiAsync(context);
        }
        else
        {
            Assert.Equal(0, await ldap.BindAsync(context));
        }

        Assert.Equal(expected, context.PackageName);
        for (var round = 0; round < 3; round++)
        {
            Assert.EndsWith(
                $@"\{live.Credential.UserName}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
        }
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, "Kerberos")]
    [InlineData(SecurityPackage.Ntlm, "NTLM")]
    public async Task BindsToTheChannelOfLdaps(SecurityPackage package, string expected)
    {
        const int invalidCredentials = 49;
        var live = LiveServer.Get();
        foreach (var alter in new[] { false, true })
        {
            var (ldap, binding) = await LiveLdap.ConnectTlsAsync(live.Host);
            using (ldap)
            {
                binding[^1] ^= (byte)(alter ? 1 : 0);
                using var context = CreateAs(
                    Account(live), Options(package, $"ldap/{live.Host}", binding, sign: false, encrypt: false));
                Assert.Equal(alter ? invalidCredentials : 0, await ldap.BindAsync(context));
                if (!alter)
                {
                    Assert.Equal(expected, context.PackageName);
                }
            }
        }
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task ProtectsRpc(SecurityPackage package, bool encrypt)
    {
        var live = LiveServer.Get();
        using var context = CreateAs(
            Account(live), Options(package, $"host/{live.Host}", encrypt: encrypt, dceStyle: true));
        var type = package switch
        {
            SecurityPackage.Ntlm => LiveRpc.Ntlm,
            SecurityPackage.Kerberos => LiveRpc.Kerberos,
            _ => LiveRpc.Negotiate,
        };
        using var rpc = await LiveRpc.ConnectAsync(live.Host, context, type, encrypt);
        await rpc.BindAsync();
        Assert.Equal(package == SecurityPackage.Ntlm ? "NTLM" : "Kerberos", context.PackageName);
        for (var round = 0; round < 3; round++)
        {
            Assert.Equal(0u, await rpc.LookupAsync());
        }

        // Altered, then out of order.
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => rpc.LookupAsync(reply => reply[30] ^= 1));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesReplayedKerberosMessages(bool encrypt)
    {
        var live = LiveServer.Get();
        using var context = CreateAs(
            Account(live), Options(SecurityPackage.Kerberos, $"host/{live.Host}", encrypt: encrypt, dceStyle: true));
        using var rpc = await LiveRpc.ConnectAsync(live.Host, context, LiveRpc.Kerberos, encrypt);
        await rpc.BindAsync();
        byte[] first = [];
        Assert.Equal(0u, await rpc.LookupAsync(reply => first = [.. reply]));
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => rpc.LookupAsync(reply => first.CopyTo(reply, 0)));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
    }

    /// <summary>Windows' own Kerberos client against our server: see <see cref="LiveServer.GetService"/>.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AuthenticatesToOurKerberosServer(SecurityPackage package, bool dceStyle)
    {
        var live = LiveServer.Get();
        var service = LiveServer.GetService();
        using var client = CreateAs(
            Account(live),
            Options(package, service.ServicePrincipalName, KerberosServerTests.s_binding, dceStyle: dceStyle));
        await KerberosServerTests.AuthenticatesAsync(client, service, package, dceStyle, live.Credential.UserName);
    }

    /// <summary>The user is the one of the thread that creates the context, whoever the threads of the steps are.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, StepUser.Process)]
    [InlineData(SecurityPackage.Ntlm, StepUser.Other)]
    [InlineData(SecurityPackage.Ntlm, StepUser.OtherOnThisThread)]
    [InlineData(SecurityPackage.Negotiate, StepUser.Process)]
    [InlineData(SecurityPackage.Negotiate, StepUser.Other)]
    [InlineData(SecurityPackage.Negotiate, StepUser.OtherOnThisThread)]
    public async Task SignsInAsTheUserWhoCreatedTheContext(SecurityPackage package, StepUser user)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var alice = LogOn(s_alice);
        using var bob = LogOn(s_bob);
        using var client = CreateAs(alice, Options(package));
        using var server = SecurityContext.CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [s_alice, s_bob] });

        await AuthenticateAsync(client, server, step => StepAsAsync(user, bob, step));
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
    }

    /// <summary>The same with Kerberos, whose first step gets a ticket on another thread.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, StepUser.Process)]
    [InlineData(SecurityPackage.Kerberos, StepUser.Other)]
    [InlineData(SecurityPackage.Kerberos, StepUser.OtherOnThisThread)]
    [InlineData(SecurityPackage.Negotiate, StepUser.Process)]
    [InlineData(SecurityPackage.Negotiate, StepUser.Other)]
    [InlineData(SecurityPackage.Negotiate, StepUser.OtherOnThisThread)]
    public async Task GetsTheTicketOfTheUserWhoCreatedTheContext(SecurityPackage package, StepUser user)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var live = LiveServer.Get();
        var service = LiveServer.GetService();
        using var account = LogOn(Account(live));
        using var bob = LogOn(s_bob);
        using var client = CreateAs(account, Options(package, service.ServicePrincipalName));
        using var server = SecurityContext.CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [], KerberosKey = service });

        await AuthenticateAsync(client, server, step => StepAsAsync(user, bob, step));
        Assert.Equal("Kerberos", server.PackageName);
        Assert.Equal($"{live.Credential.UserName}@{service.Realm}", server.ClientName, ignoreCase: true);
    }

    /// <summary>A context created later, on a thread of the process's user or of another one, is of the captured user.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task SignsInLaterAsTheCapturedUser(SecurityPackage package, bool asAnother)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        CapturedUser captured;
        using (var alice = LogOn(s_alice))
        {
            captured = RunAs(alice, CapturedUser.Capture);
        }

        using var bob = LogOn(s_bob);
        ISecurityContext Create() => captured.CreateClient(SspiSecurityContextFactory.Instance, Options(package));
        using var client = asAnother ? RunAs(bob, Create) : Create();
        captured.Dispose();

        // The disposed one takes nothing from the context.
        using var server = SecurityContext.CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [s_alice, s_bob] });
        await AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
    }

    /// <summary>Whom a step runs as.</summary>
    public enum StepUser
    {
        Process,

        /// <summary>Another user, whom asynchronous calls keep.</summary>
        Other,

        /// <summary>Another user, on the calling thread only.</summary>
        OtherOnThisThread,
    }

    private static async Task<SecurityStep> StepAsAsync(
        StepUser user, SafeAccessTokenHandle other, Func<ValueTask<SecurityStep>> step)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        switch (user)
        {
            case StepUser.Other:
                return await WindowsIdentity.RunImpersonatedAsync(other, () => step().AsTask());
            case StepUser.OtherOnThisThread:
                Assert.True(ImpersonateLoggedOnUser(other));
                Task<SecurityStep> running;
                try
                {
                    running = step().AsTask();
                }
                finally
                {
                    Assert.True(RevertToSelf());
                }

                return await running;
            default:
                return await step();
        }
    }

    private static ClientSecurityOptions Options(
        SecurityPackage package,
        string target = "host/server.example.com",
        byte[]? binding = null,
        bool sign = true,
        bool encrypt = true,
        bool dceStyle = false,
        bool delegates = false) =>
        new()
        {
            Package = package,
            Credential = null,
            UseCurrentUser = true,
            Delegate = delegates,
            TargetName = target,
            ChannelBinding = binding,
            Sign = sign,
            Encrypt = encrypt,
            DceStyle = dceStyle,
        };

    private static ISecurityContext Server(
        SecurityPackage package, bool bound, NetworkCredential? account = null) =>
        SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [account ?? s_alice],
            ChannelBinding = bound ? s_binding : null,
            RequireChannelBinding = bound,
        });

    private static async Task AuthenticateAsync(
        ISecurityContext client,
        ISecurityContext server,
        Func<Func<ValueTask<SecurityStep>>, Task<SecurityStep>>? runClient = null)
    {
        runClient ??= async run => await run();
        var step = await runClient(() => client.StepAsync(default));
        while (!step.Token.IsEmpty)
        {
            step = await server.StepAsync(step.Token);
            if (step.Token.IsEmpty)
            {
                break;
            }

            var token = step.Token;
            step = await runClient(() => client.StepAsync(token));
        }

        Assert.True(client.IsComplete);
        Assert.True(server.IsComplete);
    }

    /// <summary>
    /// The live account, in its realm when <c>IRONMETA_TEST_REALM</c> tells which: a machine of another domain does not find
    /// the KDC from the short name of the domain.
    /// </summary>
    private static NetworkCredential Account(LiveServer live) =>
        Environment.GetEnvironmentVariable("IRONMETA_TEST_REALM") is { Length: > 0 } realm
            ? new NetworkCredential(live.Credential.UserName, live.Credential.Password, realm)
            : live.Credential;

    /// <summary>
    /// Creates a context as this user. The context keeps the user's credentials, so nothing after that is impersonated.
    /// </summary>
    private static ISecurityContext CreateAs(NetworkCredential account, ClientSecurityOptions options)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        if (string.Equals(
            Environment.GetEnvironmentVariable("IRONMETA_TEST_CURRENT_USER"),
            $@"{account.Domain}\{account.UserName}",
            StringComparison.OrdinalIgnoreCase))
        {
            return SecurityContext.CreateClient(options);
        }

        using var token = LogOn(account);
        return CreateAs(token, options);
    }

    private static SkipException WindowsOnly() => new("only Windows has a current user");

    /// <summary>A logon session of the process's user, with this account for the network.</summary>
    private static SafeAccessTokenHandle LogOn(NetworkCredential account)
    {
        const int newCredentials = 9;
        const int winNt50 = 3;
        return LogonUserW(account.UserName, account.Domain, account.Password, newCredentials, winNt50, out var token)
            ? token
            : throw new Win32Exception();
    }

    [SupportedOSPlatform("windows")]
    private static ISecurityContext CreateAs(SafeAccessTokenHandle token, ClientSecurityOptions options) =>
        RunAs(token, () => SecurityContext.CreateClient(options));

    [SupportedOSPlatform("windows")]
    private static T RunAs<T>(SafeAccessTokenHandle token, Func<T> run) =>
        WindowsIdentity.RunImpersonated(token, () =>
        {
            using var identity = WindowsIdentity.GetCurrent();
            Skip.If(
                identity.ImpersonationLevel < TokenImpersonationLevel.Impersonation,
                "Windows does not let this process act as another logon session");
            return run();
        });

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool LogonUserW(
        string user, string domain, string password, int type, int provider, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ImpersonateLoggedOnUser(SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool RevertToSelf();
}
