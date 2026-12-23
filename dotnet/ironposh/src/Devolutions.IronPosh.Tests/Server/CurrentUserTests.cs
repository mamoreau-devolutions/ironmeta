using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>
/// A session of the current Windows user opens connections as it needs them, and the application may impersonate another one
/// by then: here the anonymous user, whom any process may impersonate.
/// </summary>
[SupportedOSPlatform("windows")]
public class CurrentUserTests
{
    [SkippableFact]
    public async Task Later_connections_are_of_the_user_who_opened_the_session()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        var users = new Users();
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        var options = server.Options(connections: 5, WinRmAuthentication.Ntlm);
        options = options with
        {
            Connection = options.Connection with { Credential = null, UseCurrentUser = true, SecurityContextFactory = users },
        };
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(options), new() { MaxRunspaces = 3 });
        Assert.All(users.AreAnonymous, Assert.False);
        users.AreAnonymous.Clear();
        users.AreRefused = true;
        using var anonymous = GetAnonymousToken();
        await WindowsIdentity.RunImpersonatedAsync(anonymous, async () =>
        {
            // More at once than there are connections.
            await Assert.ThrowsAsync<RefusedException>(() =>
                Task.WhenAll(Enumerable.Range(0, 6).Select(_ => pool.InvokeAsync(Exercise.Command("nap", 200)))));
            Assert.NotEmpty(users.AreAnonymous);
            Assert.All(users.AreAnonymous, Assert.False);

            // A session that is opened now is of the other user.
            users.AreAnonymous.Clear();
            await Assert.ThrowsAsync<RefusedException>(() => RunspacePool.OpenAsync(new WinRmShellTransport(options)));
            Assert.Equal([true], users.AreAnonymous);
        });
    }

    private sealed class RefusedException : Exception;

    /// <summary>Notes who asks for a context, and signs in with an account of the server.</summary>
    private sealed class Users : ISecurityContextFactory
    {
        /// <summary>From now on it only notes who asks: the anonymous user cannot sign in.</summary>
        public volatile bool AreRefused;

        public ConcurrentQueue<bool> AreAnonymous { get; } = new();

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Assert.True(options.UseCurrentUser);
            using (var identity = WindowsIdentity.GetCurrent())
            {
                AreAnonymous.Enqueue(identity.IsAnonymous);
            }

            if (AreRefused)
            {
                throw new RefusedException();
            }

            return SspiSecurityContextFactory.Instance.CreateClient(new()
            {
                Package = options.Package,
                Credential = new NetworkCredential(TestShellServer.User, TestShellServer.Password),
                TargetName = options.TargetName,
                Sign = options.Sign,
                Encrypt = options.Encrypt,
            });
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    private static SafeAccessTokenHandle GetAnonymousToken()
    {
        // On a thread of its own, which ends with the impersonation.
        SafeAccessTokenHandle? token = null;
        var thread = new Thread(() =>
        {
            if (ImpersonateAnonymousToken(GetCurrentThread())
                && OpenThreadToken(GetCurrentThread(), MaximumAllowed, true, out var opened))
            {
                token = opened;
            }
        });
        thread.Start();
        thread.Join();
        return token ?? throw new InvalidOperationException("could not impersonate the anonymous user");
    }

    private const uint MaximumAllowed = 0x0200_0000;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetCurrentThread();

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ImpersonateAnonymousToken(nint thread);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool OpenThreadToken(nint thread, uint access, bool asSelf, out SafeAccessTokenHandle token);
}
