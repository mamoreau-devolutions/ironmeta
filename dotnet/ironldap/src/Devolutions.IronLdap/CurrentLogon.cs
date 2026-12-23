using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Devolutions.IronLdap;

/// <summary>The Windows logon session: an application may impersonate one user after another.</summary>
internal static class CurrentLogon
{
    private const int TokenStatistics = 10;

    /// <summary>
    /// The logon session that the caller runs in; 0 where nobody impersonates. Two sessions of one user can have different
    /// credentials for the network, as with <c>runas /netonly</c>.
    /// </summary>
    public static long Id()
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        // TOKEN_STATISTICS: 56 bytes, the identifier of the session behind that of the token.
        using var identity = WindowsIdentity.GetCurrent();
        var statistics = new long[7];
        return GetTokenInformation(
            identity.AccessToken, TokenStatistics, statistics, statistics.Length * sizeof(long), out _)
            ? statistics[1]
            : throw new Win32Exception();
    }

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool GetTokenInformation(
        SafeHandle token, int kind, [Out] long[] data, int size, out int needed);
}
