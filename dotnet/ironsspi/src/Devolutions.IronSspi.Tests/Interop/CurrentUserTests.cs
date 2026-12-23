using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Tests.Kerberos;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>
/// The client as the current Windows user, against our server and a domain controller. The user is a logon session with
/// another account for the network, as <c>runas /netonly</c> makes, so that nothing depends on who runs the tests.
/// Windows does not let every process act as one: an elevated one may, and elsewhere these are skipped.
/// </summary>
/// <remarks>
/// They also run in a process that <c>runas /netonly</c> started, when <c>IRONMETA_TEST_CURRENT_USER</c> has the name
/// that was given to it: <c>EXAMPLE\alice</c>, with the password below, or the live account with its realm as the
/// domain.
/// </remarks>
public sealed class CurrentUserTests
{
    private static readonly byte[] s_binding = Encoding.ASCII.GetBytes("tls-server-end-point:0123456789abcdef");
    private static readonly NetworkCredential s_alice = new("alice", "Correct horse 9 battery é", "EXAMPLE");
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
        await Peers.AuthenticateAsync(client, server);

        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Assert.Equal(bound, server.IsChannelBound);
        Assert.Equal("NTLM", client.PackageName);
        Assert.Equal(server.GetSessionKey(), client.GetSessionKey());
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

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ClearsWhatWasAltered(bool cutsTheToken)
    {
        using var server = Server(SecurityPackage.Ntlm, bound: false);
        using var client = CreateAs(s_alice, Options(SecurityPackage.Ntlm));
        await Peers.AuthenticateAsync(client, server);
        var body = "a secret body"u8.ToArray();
        var token = server.Seal(default, body, default);
        token[4] ^= 1;
        var error = Assert.Throws<SecurityContextException>(
            () => client.Unseal(default, body, default, cutsTheToken ? token.AsSpan(1) : token));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
        Assert.Equal(new byte[body.Length], body);
    }

    [SkippableFact]
    public async Task SignsOnlyWhenEncryptionIsNotAskedFor()
    {
        using var server = Server(SecurityPackage.Ntlm, bound: false);
        using var client = CreateAs(s_alice, Options(SecurityPackage.Ntlm, encrypt: false));
        await Peers.AuthenticateAsync(client, server);
        server.VerifySignature("one"u8, client.Sign("one"u8));
        Assert.Throws<InvalidOperationException>(() => client.Wrap([1]));
        byte[] wrapped = [.. server.Sign("two"u8), .. "two"u8];
        Assert.Equal("two"u8.ToArray(), client.Unwrap(wrapped, out var encrypted));
        Assert.False(encrypted);
    }

    /// <summary>Asking for delegation is no obstacle where there is none, nor does it ask for protection.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task AsksForDelegation(SecurityPackage package)
    {
        using var server = Server(package, bound: false);
        using var client = CreateAs(s_alice, Options(package, sign: false, encrypt: false, delegates: true));
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Assert.False(server.IsSigningRequested);
        Assert.False(server.IsEncryptionRequested);
    }

    /// <summary>Nothing but the option means the current user, on any system.</summary>
    [Fact]
    public void IsOnlyEverAnExplicitChoice()
    {
        Assert.Throws<ArgumentException>(() => Create(null, useCurrentUser: false));
        Assert.Throws<ArgumentException>(() => Create(new NetworkCredential(), useCurrentUser: false));
        Assert.Throws<ArgumentException>(() => Create(CredentialCache.DefaultNetworkCredentials, useCurrentUser: false));
        Assert.Throws<ArgumentException>(() => Create(s_alice, useCurrentUser: true));
        Assert.Throws<ArgumentException>(() => Create(null, useCurrentUser: true, target: "host/a\0b"));
        if (OperatingSystem.IsWindows())
        {
            Create(null, useCurrentUser: true).Dispose();
            Assert.Throws<NotSupportedException>(() => Create(null, true, new Uri("tcp://kdc.example.com:88")));
        }
        else
        {
            Assert.Throws<PlatformNotSupportedException>(() => Create(null, useCurrentUser: true));
        }

        static ISecurityContext Create(
            NetworkCredential? credential,
            bool useCurrentUser,
            Uri? kdcUrl = null,
            string target = "host/server.example.com") =>
            IronSspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
            {
                Credential = credential,
                UseCurrentUser = useCurrentUser,
                TargetName = target,
                KdcUrl = kdcUrl,
            });
    }

    /// <summary>Windows needs more than to know who they are: it is an error, and never somebody else.</summary>
    [SkippableTheory]
    [InlineData(WindowsUserKind.Identified, false)]
    [InlineData(WindowsUserKind.Anonymous, false)]
    [InlineData(WindowsUserKind.Identified, true)]
    public async Task AUserWhoIsOnlyIdentifiedCannotLogIn(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var options = Options(SecurityPackage.Negotiate);

        // Loads what is needed, which that user may not be able to do.
        IronSspiSecurityContextFactory.Instance.CreateClient(options).Dispose();
        Assert.IsType<InvalidDataException>(
            await Record.ExceptionAsync(static () => Task.FromException(new InvalidDataException())));
        var error = await WindowsUser.RunAsync(kind, flows, () => Task.FromResult(
            Record.Exception(() => IronSspiSecurityContextFactory.Instance.CreateClient(options).Dispose())));
        var refused = Assert.IsType<SecurityContextException>(error);
        Assert.Equal(SecurityError.LogonDenied, refused.Error);
        Assert.Contains("impersonat", refused.Message, StringComparison.Ordinal);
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
            Account(live), Options(package, service.ServicePrincipalName, s_binding, dceStyle: dceStyle));
        await KerberosServerTests.AuthenticatesAsync(client, service, package, dceStyle, live.Credential.UserName);
    }

    /// <summary>The user is the one of the thread that creates the context, whoever calls the steps.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task SignsInAsTheUserWhoCreatedTheContext(SecurityPackage package)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var bob = WindowsUser.LogOn(s_bob);
        _ = RunAs(bob, static () => 0);
        using var client = CreateAs(s_alice, Options(package));
        using var server = ManagedSecurityContext.CreateServer(
            new ServerSecurityOptions { Package = package, Accounts = [s_alice, s_bob] });
        await WindowsIdentity.RunImpersonatedAsync(bob, () => Peers.AuthenticateAsync(client, server));
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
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
            Assert.True(
                (await ldap.WhoAmIAsync(context)).EndsWith(
                    $@"\{live.Credential.UserName}", StringComparison.OrdinalIgnoreCase),
                "the server took the client for someone else");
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
        byte[] first = [];
        Assert.Equal(0u, await rpc.LookupAsync(reply => first = [.. reply]));
        Assert.Equal(0u, await rpc.LookupAsync());
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => rpc.LookupAsync(reply => first.CopyTo(reply, 0)));
        Assert.Equal(SecurityError.MessageAltered, error.Error);
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate)]
    [InlineData(SecurityPackage.Ntlm)]
    public async Task BindsToTheChannelOfLdaps(SecurityPackage package)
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
            }
        }
    }

    [SkippableFact]
    public async Task ReportsAnUnknownTarget()
    {
        var live = LiveServer.Get();
        using var context = CreateAs(Account(live), Options(SecurityPackage.Kerberos, $"nothing/{live.Host}"));
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await context.StepAsync(default));
        Assert.Equal(SecurityError.UnknownTarget, error.Error);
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

    private static ISecurityContext Server(SecurityPackage package, bool bound) =>
        ManagedSecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [s_alice],
            ChannelBinding = bound ? s_binding : null,
            RequireChannelBinding = bound,
        });

    /// <summary>
    /// The live account, in its realm when <c>IRONMETA_TEST_REALM</c> tells which: a machine of another domain does not
    /// find the KDC from the short name of the domain.
    /// </summary>
    internal static NetworkCredential Account(LiveServer live) =>
        Environment.GetEnvironmentVariable("IRONMETA_TEST_REALM") is { Length: > 0 } realm
            ? new NetworkCredential(live.Credential.UserName, live.Credential.Password, realm)
            : live.Credential;

    /// <summary>
    /// Creates a context as this user, whose credentials it keeps: nothing after that is impersonated.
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
            return IronSspiSecurityContextFactory.Instance.CreateClient(options);
        }

        using var token = WindowsUser.LogOn(account);
        return RunAs(token, () => IronSspiSecurityContextFactory.Instance.CreateClient(options));
    }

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

    private static SkipException WindowsOnly() => new("only Windows has a current user");

    /// <summary>Before any test makes a key: see <see cref="WindowsUser.LogOn"/>.</summary>
    [ModuleInitializer]
    internal static void Prepare()
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsUser.Prepare((s_alice, 0), (s_bob, 0));
        }
    }
}
