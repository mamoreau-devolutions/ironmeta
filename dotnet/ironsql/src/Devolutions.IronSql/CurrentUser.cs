using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronSql;

/// <summary>Who the current Windows user is: an application may impersonate one user after another.</summary>
internal static partial class CurrentUser
{
    private const int TokenStatistics = 10;
    private const uint NewCredentials = 9;

    /// <summary>
    /// The current user when <paramref name="credentials"/> stand for them, and null otherwise. A connection must not go from
    /// one to another.
    /// </summary>
    public static string? Find(SqlCredentials credentials)
    {
        if (!OperatingSystem.IsWindows() || credentials is not SqlCredentials.Integrated { Options.UseCurrentUser: true })
        {
            return null;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return Name(identity);
    }

    /// <summary>
    /// Notes who the current user is, for the logins of a connection that starts, unless it was done. Later, another thread may
    /// go on with it, or the application may impersonate another user.
    /// </summary>
    public static SqlConfig Keep(SqlConfig config)
    {
        if (!OperatingSystem.IsWindows()
            || config.Credentials is not SqlCredentials.Integrated { Options: { UseCurrentUser: true, UserToken: null } options })
        {
            return config;
        }

        // Not disposed of: the token is used for as long as the connection.
        var token = WindowsIdentity.GetCurrent(ifImpersonating: true)?.AccessToken ?? SafeAccessTokenHandle.InvalidHandle;
        return config with { Credentials = new SqlCredentials.Integrated(options with { UserToken = token }) };
    }

    /// <summary>Runs <paramref name="action"/> as the user that <see cref="Keep"/> noted, if it did.</summary>
    public static T Run<T>(SqlCredentials credentials, Func<T> action)
    {
        if (!OperatingSystem.IsWindows()
            || credentials is not SqlCredentials.Integrated { Options: { UseCurrentUser: true, UserToken: { } token } })
        {
            return action();
        }

        // RunImpersonated forgets a user whom the thread impersonates by Windows' own functions, and the application would go on
        // as the process. This gives the thread its user back, and the context keeps nothing of either.
        using var process = ProcessUser.Enter();
        if (ExecutionContext.Capture() is not { } context)
        {
            return WindowsIdentity.RunImpersonated(token, action);
        }

        T result = default!;
        ExecutionContext.Run(
            context,
            _ => result = OperatingSystem.IsWindows() ? WindowsIdentity.RunImpersonated(token, action) : action(),
            null);
        return result;
    }

    /// <summary>
    /// What tells <paramref name="identity"/> from those that log in to servers as others, or cannot: a user whom the thread may
    /// only identify gets no connection that the same user opened with more rights.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static string Name(WindowsIdentity identity)
    {
        var limit = identity.ImpersonationLevel == TokenImpersonationLevel.Identification ? "/identified" : "";
        return $"{identity.User?.Value}{limit}{FindNetworkLogon(identity)}";
    }

    /// <summary>
    /// The logon session, when its credentials for the network may not be those of the user: <c>runas /netonly</c> keeps the
    /// name of the user, and logs in to servers as another.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static unsafe string? FindNetworkLogon(WindowsIdentity identity)
    {
        TokenStatisticsData statistics;
        if (!GetTokenInformation(identity.Token, TokenStatistics, &statistics, sizeof(TokenStatisticsData), out _))
        {
            throw new InvalidOperationException(
                $"could not tell the logon session of the current user: {Marshal.GetLastPInvokeErrorMessage()}");
        }

        // Only the user and administrators may ask. When unsure, sessions are kept apart.
        if (LsaGetLogonSessionData(statistics.LogonId, out var data) == 0)
        {
            var type = data->LogonType;
            _ = LsaFreeReturnBuffer(data);
            if (type != NewCredentials)
            {
                return null;
            }
        }

        return $"/{statistics.LogonId:x}";
    }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetTokenInformation(nint token, int kind, void* data, int size, out int needed);

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int LsaGetLogonSessionData(in ulong logonId, out LogonSessionData* data);

    [LibraryImport("secur32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int LsaFreeReturnBuffer(void* data);

    /// <summary>TOKEN_STATISTICS: its fields are 4 bytes each, or pairs of 4.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 4, Size = 56)]
    private struct TokenStatisticsData
    {
        public ulong TokenId;
        public ulong LogonId;
    }

    /// <summary>The start of SECURITY_LOGON_SESSION_DATA.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct LogonSessionData
    {
        public uint Size;
        public uint LogonIdLow;
        public int LogonIdHigh;
        public UnicodeString UserName;
        public UnicodeString LogonDomain;
        public UnicodeString AuthenticationPackage;
        public uint LogonType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }
}
