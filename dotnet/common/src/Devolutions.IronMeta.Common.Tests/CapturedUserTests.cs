using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// Who the factory runs as. Any process may ask that of another logon session, but not always authenticate as it: see
/// <see cref="CurrentUserTests"/> for that.
/// </summary>
public sealed class CapturedUserTests
{
    private static readonly NetworkCredential s_alice = new("alice", "password", "EXAMPLE");

    [SkippableFact]
    public void OnlyWindowsHasOne()
    {
        Skip.If(OperatingSystem.IsWindows(), "Windows has a current user");
        Assert.Throws<PlatformNotSupportedException>(CapturedUser.Capture);
    }

    [SkippableFact]
    public void CreatesContextsAsTheCapturedUser()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var process = CapturedUser.Capture();
        using var token = LogOn();
        using var other = WindowsIdentity.RunImpersonated(token, CapturedUser.Capture);
        var factory = new RecordingFactory();

        // As the process's user, then as the other one.
        Create(other, other);
        Create(process, process);
        WindowsIdentity.RunImpersonated(token, () => Create(process, process));
        WindowsIdentity.RunImpersonated(token, () => Create(other, other));

        // On a thread that did not get the impersonation.
        WindowsIdentity.RunImpersonated(token, () =>
        {
            Exception? failure = null;
            var thread = new Thread(() => failure = Record.Exception(() =>
            {
                using var current = CapturedUser.Capture();
                Assert.Equal(process, current);
                Create(other, other);
            }));
            thread.UnsafeStart();
            thread.Join();
            Assert.Null(failure);
        });
        Assert.Equal(5, factory.Calls);

        // Nothing is left of it on this thread.
        using var after = CapturedUser.Capture();
        Assert.Equal(process, after);

        void Create(CapturedUser user, CapturedUser expected)
        {
            var options = Options(useCurrentUser: true);
            Assert.Null(user.CreateClient(factory, options));
            Assert.Same(options, factory.Options);
            Assert.Equal(expected, factory.User);
        }
    }

    [SkippableFact]
    public void LeavesOtherOptionsToTheThread()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var process = CapturedUser.Capture();
        using var token = LogOn();
        using var other = WindowsIdentity.RunImpersonated(token, CapturedUser.Capture);
        var factory = new RecordingFactory();
        _ = other.CreateClient(factory, Options(useCurrentUser: false));
        Assert.Equal(process, factory.User);
    }

    [SkippableFact]
    public void ComparesLogonSessions()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var process = CapturedUser.Capture();
        var again = CapturedUser.Capture();
        using var token = LogOn();
        using var other = WindowsIdentity.RunImpersonated(token, CapturedUser.Capture);
        using var token2 = LogOn(1);
        using var third = WindowsIdentity.RunImpersonated(token2, CapturedUser.Capture);

        // All are of one account, and the last two even have the same credentials for the network.
        Assert.NotEqual(process, other);
        Assert.NotEqual(other, third);
        using var otherAgain = LogOn();
        using var same = WindowsIdentity.RunImpersonated(otherAgain, CapturedUser.Capture);
        Assert.Equal(other, same);
        Assert.False(process.Equals(null));
        Assert.Equal(process, again);
        Assert.Equal(process.GetHashCode(), again.GetHashCode());

        again.Dispose();
        Assert.Equal(process, again);
        Assert.Equal(process.GetHashCode(), again.GetHashCode());
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public void ADisposedOneCreatesNothing(bool useCurrentUser)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var user = CapturedUser.Capture();
        user.Dispose();
        user.Dispose();
        var factory = new RecordingFactory();
        Assert.Throws<ObjectDisposedException>(() => user.CreateClient(factory, Options(useCurrentUser)));
        Assert.Equal(0, factory.Calls);
    }

    private static SkipException WindowsOnly() => new("only Windows has a current user");

    private static ClientSecurityOptions Options(bool useCurrentUser) => new()
    {
        Credential = useCurrentUser ? null : new NetworkCredential("alice", "password", "EXAMPLE"),
        UseCurrentUser = useCurrentUser,
        TargetName = "host/server.example.com",
    };

    /// <summary>Before any test makes a key: see <see cref="WindowsUser.LogOn"/>.</summary>
    [ModuleInitializer]
    internal static void Prepare()
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsUser.Prepare((s_alice, 0), (s_alice, 1));
        }
    }

    /// <summary>A logon session of the process's user, with other credentials for the network.</summary>
    [SupportedOSPlatform("windows")]
    private static SafeAccessTokenHandle LogOn(int number = 0) => WindowsUser.LogOn(s_alice, number);

    /// <summary>Keeps who it was called as, and creates nothing.</summary>
    private sealed class RecordingFactory : ISecurityContextFactory
    {
        public int Calls { get; private set; }

        public CapturedUser? User { get; private set; }

        public ClientSecurityOptions? Options { get; private set; }

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Calls++;
            Options = options;

            // Compared only, which a disposed one can be.
            User = CapturedUser.Capture();
            User.Dispose();
            return null!;
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }
}
