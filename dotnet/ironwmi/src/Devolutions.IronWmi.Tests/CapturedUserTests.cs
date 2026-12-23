using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WinRm;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronWmi.Tests;

/// <summary>
/// Connections of the current Windows user that are opened later, when the application impersonates another one: here the
/// anonymous user, whom any process may impersonate. They end where the context is created; what counts is who asks for it.
/// </summary>
[SupportedOSPlatform("windows")]
public class CapturedUserTests
{
    /// <summary>
    /// Loads all assemblies first. The runtime loads them when code first needs them, as the user of the thread: the
    /// anonymous user may not read them, and the runtime keeps that failure for the rest of the process.
    /// </summary>
    static CapturedUserTests()
    {
        var names = new HashSet<string>();
        var assemblies = new Stack<Assembly>([typeof(CapturedUserTests).Assembly]);
        while (assemblies.TryPop(out var assembly))
        {
            foreach (var name in assembly.GetReferencedAssemblies())
            {
                if (names.Add(name.FullName))
                {
                    assemblies.Push(Assembly.Load(name));
                }
            }
        }
    }

    [SkippableFact]
    public async Task AWinRmTransportIsOfTheUserWhoMadeIt()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        var users = new Users();
        var options = new WinRmOptions
        {
            ServerName = "server",
            UseCurrentUser = true,
            Connector = new MemoryConnector(),
            SecurityContextFactory = users,
        };
        await using var transport = new WinRmTransport(options);
        using var anonymous = GetAnonymousToken();
        await WindowsIdentity.RunImpersonatedAsync(anonymous, async () =>
        {
            await Assert.ThrowsAsync<ContextException>(() => transport.SendAsync("<a/>"));
            await Assert.ThrowsAsync<ContextException>(() => transport.ConnectAsync());
            await using var other = new WinRmTransport(options);
            await Assert.ThrowsAsync<ContextException>(() => other.ConnectAsync());
        });
        Assert.Equal([false, false, true], users.AreAnonymous);
    }

    [SkippableFact]
    public void ADcomClientMadeLaterIsOfTheCapturedUser()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        var options = new WmiClientOptions { ServerName = "server", UseCurrentUser = true };
        var captured = options.WithCapturedUser();
        var own = options.ToRpcOptions().WithCapturedUser().CapturedUser;
        using var anonymous = GetAnonymousToken();
        WindowsIdentity.RunImpersonated(anonymous, () =>
        {
            var later = captured with { Namespace = @"root\other" };
            Assert.Equal(own, later.ToRpcOptions().WithCapturedUser().CapturedUser);
            Assert.NotEqual(own, options.ToRpcOptions().WithCapturedUser().CapturedUser);
        });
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

    private sealed class ContextException : Exception;

    /// <summary>Remembers who asks for a context, and gives none.</summary>
    private sealed class Users : ISecurityContextFactory
    {
        public List<bool> AreAnonymous { get; } = [];

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Assert.True(options.UseCurrentUser);
            using var identity = WindowsIdentity.GetCurrent();
            AreAnonymous.Add(identity.IsAnonymous);
            throw new ContextException();
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    private sealed class MemoryConnector : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            new(new ConnectedStream(Stream.Null));
    }
}
