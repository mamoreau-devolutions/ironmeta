using System.Net;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>A current user of Windows who has an account for the network.</summary>
internal static class NetworkUser
{
    /// <summary>
    /// Runs something as that user. Windows does not let every process act as one: with <c>IRONPOSH_TEST_CURRENT_USER=1</c> the
    /// process has that account already (<c>runas /netonly</c>), and otherwise the test is skipped.
    /// </summary>
    public static async Task RunAsync(NetworkCredential account, Func<Task> work)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has a current user");
        }

        if (Environment.GetEnvironmentVariable("IRONPOSH_TEST_CURRENT_USER") == "1")
        {
            await work();
            return;
        }

        await ActAsync(account, work);
    }

    [SupportedOSPlatform("windows")]
    private static async Task ActAsync(NetworkCredential account, Func<Task> work)
    {
        using var token = WindowsUser.LogOn(account);
        var isAllowed = WindowsIdentity.RunImpersonated(
            token, () => WindowsUser.Current.Level >= TokenImpersonationLevel.Impersonation);
        Skip.IfNot(isAllowed, "Windows does not let this process act as another user");
        await WindowsIdentity.RunImpersonatedAsync(token, work);
    }
}
