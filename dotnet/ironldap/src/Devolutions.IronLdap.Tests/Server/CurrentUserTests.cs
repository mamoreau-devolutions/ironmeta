using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>
/// Whom the current user's credentials stand for: the user of the thread that made the call, although the bind comes later,
/// on a thread that impersonates nobody.
/// </summary>
public sealed class CurrentUserTests
{
    private const string RemoteUrl = "ldap://remote.example.com/OU=Remote,DC=example,DC=com";

    /// <summary>With NTLM: nobody has to be asked for a ticket.</summary>
    private static readonly LdapAuthentication s_currentUser = LdapAuthentication.Sasl(new LdapCredentials
    {
        Package = SecurityPackage.Ntlm,
        Credential = null,
        UseCurrentUser = true,
    });

    [SkippableFact]
    public async Task BindsAsTheUserWhoAskedForIt()
    {
        using var alice = LogOn(Users.Alice);
        using var bob = LogOn(Users.Bob);
        await using var server = Start();
        var options = Options(server);
        await using var client = await BeginAs(alice, () => LdapClient.ConnectAsync(options));
        await AssertIsAsync(client, "alice");

        // One bind at a time: the second waits for the first.
        var first = client.BindAsync(TestServer.Ntlm(user: "alice"));
        var second = BeginAs(bob, async () =>
        {
            await client.BindAsync(s_currentUser);
            return true;
        });
        await first;
        await second;
        await AssertIsAsync(client, "bob");

        var locator = new DomainControllerLocator();
        await using var located = await BeginAs(alice, () => locator.ConnectAsync(options, ["127.0.0.1"]));
        await AssertIsAsync(located, "alice");
    }

    [SkippableFact]
    public async Task FollowsReferencesAsTheUserWhoSearched()
    {
        using var alice = LogOn(Users.Alice);
        using var bob = LogOn(Users.Bob);
        await using var server = Start();
        await using var follower = new ReferralFollower(Options(server) with { Authentication = null })
        {
            AddressMap = (_, _) => ("127.0.0.1", server.Port),

            // This can also be what gives the credentials.
            Configure = async (_, options, _) =>
            {
                await Task.Yield();
                return options with { Authentication = s_currentUser };
            },
        };
        await using var client = await server.ConnectAsync(TestServer.Simple);
        var request = new SearchRequest(TestServer.Base, SearchScope.WholeSubtree, Filter.Parse("(objectClass=user)"));
        await BeginAs(alice, () => follower.SearchAsync(client, request));

        // The connection that the search opened.
        var url = LdapUrl.Parse(RemoteUrl);
        var connecting = BeginAs(alice, () => follower.ConnectAsync(url));
        Assert.True(connecting.IsCompleted);
        var opened = await connecting;
        await AssertIsAsync(opened, "alice");
        await AssertIsAsync(await BeginAs(bob, () => follower.ConnectAsync(url)), "bob");
        await AssertIsAsync(opened, "alice");
    }

    [SkippableFact]
    public async Task ProxyBindsAsTheUserWhoStartedIt()
    {
        using var alice = LogOn(Users.Alice);
        await using var server = Start();
        var proxy = new LdapProxy(new LdapProxyOptions { Upstream = Options(server) });
        var (near, far) = Client.Duplex.Create();
        var serving = BeginAs(alice, async () =>
        {
            await proxy.TerminateAsync(far, new Everyone());
            return true;
        });
        await using (var client = await LdapClient.ConnectAsync(
            new ConnectedStream(near),
            new LdapClientOptions
            {
                ServerName = "127.0.0.1",
                Authentication = LdapAuthentication.Simple("CN=Gateway", "token"),
                AllowCleartextPassword = true,
            }))
        {
            await AssertIsAsync(client, "alice");
        }

        await serving;
    }

    private static TestServer Start()
    {
        var directory = TestServer.Directory().Put(
            $"OU=Far,{TestServer.Base}",
            new PartialAttribute("objectClass", "referral", "extensibleObject"),
            new PartialAttribute("ref", RemoteUrl));
        foreach (var name in new[] { "alice", "bob" })
        {
            directory.Put(
                $"CN={name},{TestServer.Users}",
                new("objectClass", "user"),
                new("sAMAccountName", name),
                new("userPassword", TestServer.Password));
        }

        return TestServer.Start(directory: directory);
    }

    private static LdapClientOptions Options(TestServer server) => server.Options(s_currentUser) with
    {
        Connector = new Waiting(TestListener.Connector),
    };

    private static async Task AssertIsAsync(LdapClient client, string name) =>
        Assert.Contains(name, await client.WhoAmIAsync(), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Starts an operation on a thread that impersonates a user, which .NET knows nothing of: what goes on later is of the
    /// process's user.
    /// </summary>
    internal static Task<T> BeginAs<T>(SafeAccessTokenHandle user, Func<Task<T>> begin)
    {
        Assert.True(ImpersonateLoggedOnUser(user));
        try
        {
            return begin();
        }
        finally
        {
            Assert.True(RevertToSelf());
        }
    }

    /// <summary>A session with other credentials for the network, which nobody checks before they go to a server.</summary>
    internal static SafeAccessTokenHandle LogOn(NetworkCredential user)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has a current user");
        }

        var token = WindowsUser.LogOn(user);
        CheckLevel(token);
        return token;
    }

    /// <summary>The users of these tests, apart from them: they log on before any test makes a key.</summary>
    internal static class Users
    {
        public static readonly NetworkCredential Alice = new("alice", TestServer.Password, "EXAMPLE");
        public static readonly NetworkCredential Bob = new("bob", TestServer.Password, "EXAMPLE");

        [ModuleInitializer]
        internal static void Prepare()
        {
            if (OperatingSystem.IsWindows())
            {
                WindowsUser.Prepare((Alice, 0), (Bob, 0));
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void CheckLevel(SafeAccessTokenHandle token) => WindowsIdentity.RunImpersonated(token, () =>
    {
        using var identity = WindowsIdentity.GetCurrent();
        Skip.If(
            identity.ImpersonationLevel < TokenImpersonationLevel.Impersonation,
            "Windows does not let this process act as another logon session");
    });

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ImpersonateLoggedOnUser(SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool RevertToSelf();

    /// <summary>Connects on another thread.</summary>
    private sealed class Waiting(IStreamConnector inner) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken)
        {
            await Task.Yield();
            return await inner.ConnectAsync(host, port, cancellationToken);
        }
    }

    private sealed class Everyone : LdapProxyAuthenticator
    {
        public override ValueTask AuthenticateAsync(
            string name, ReadOnlyMemory<byte> password, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }
}
