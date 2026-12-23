using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronSsh.Tests;

/// <summary>Whom a thread of a test impersonates.</summary>
public enum WindowsUserKind
{
    /// <summary>
    /// The process's user, but only to know who it is: what Windows makes of any user in a process that may not impersonate them.
    /// </summary>
    Identified,
    Anonymous,

    /// <summary>
    /// A new logon session of the process's user, with other credentials for the network. In a process without the privilege to
    /// impersonate, it may be only identified as well.
    /// </summary>
    LoggedOn,
}

/// <summary>Impersonates by the functions of Windows, which nothing passes on to other threads.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsUser
{
    private const uint AllAccess = 0xf01ff;

    /// <summary>The token of a user; null for the anonymous one, which has none to give.</summary>
    public static SafeAccessTokenHandle? GetToken(WindowsUserKind kind)
    {
        const int newCredentials = 9;
        const int winNt50 = 3;
        const int identification = 1;
        const int impersonationToken = 2;
        switch (kind)
        {
            case WindowsUserKind.LoggedOn:
                Check(LogonUserW("alice", "EXAMPLE", "password", newCredentials, winNt50, out var user));
                return user;
            case WindowsUserKind.Identified:
                using (var process = WindowsIdentity.GetCurrent(TokenAccessLevels.Duplicate | TokenAccessLevels.Query))
                {
                    Check(DuplicateTokenEx(
                        process.AccessToken, AllAccess, 0, identification, impersonationToken, out var identified));
                    return identified;
                }

            default:
                return null;
        }
    }

    /// <summary>A token for <c>RunImpersonated</c>, of the anonymous user too: that of a thread which is it.</summary>
    public static SafeAccessTokenHandle GetFlowingToken(WindowsUserKind kind)
    {
        var token = GetToken(kind);
        if (token is null)
        {
            Run(kind, () =>
            {
                Check(OpenThreadToken(GetCurrentThread(), 0xe, true, out token));
            });
        }

        return token!;
    }

    /// <summary>Has the thread run as a user, for the rest of its life.</summary>
    public static void Impersonate(WindowsUserKind kind)
    {
        using var token = GetToken(kind);
        Check(token is null ? ImpersonateAnonymousToken(GetCurrentThread()) : ImpersonateLoggedOnUser(token));
    }

    /// <summary>Who this thread is.</summary>
    public static (string? User, TokenImpersonationLevel Level) Current
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
            return (identity.User?.Value, identity.ImpersonationLevel);
        }
    }

    /// <summary>Runs something on a thread of its own that impersonates a user, and is over with it.</summary>
    public static void Run(WindowsUserKind kind, Action action)
    {
        Exception? error = null;
        var thread = new Thread(() =>
        {
            try
            {
                Impersonate(kind);
                action();
            }
            catch (Exception e)
            {
                error = e;
            }
        });
        thread.Start();
        thread.Join();

        // Not on that thread, which may not even load what a message needs.
        Assert.True(error is null, error?.ToString());
    }

    private static void Check(bool isDone)
    {
        if (!isDone)
        {
            throw new Win32Exception();
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool LogonUserW(
        string user, string domain, string password, int type, int provider, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool DuplicateTokenEx(
        SafeAccessTokenHandle token, uint access, nint attributes, int level, int type, out SafeAccessTokenHandle copy);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ImpersonateLoggedOnUser(SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ImpersonateAnonymousToken(nint thread);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool OpenThreadToken(nint thread, uint access, bool openAsSelf, out SafeAccessTokenHandle token);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetCurrentThread();
}
