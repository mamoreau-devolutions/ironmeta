using System.ComponentModel;
using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>Whom a thread of a test impersonates.</summary>
public enum WindowsUserKind
{
    /// <summary>
    /// The process's user, but only to know who it is: what Windows makes of any user in a process that may not impersonate them.
    /// </summary>
    Identified,
    Anonymous,

    /// <summary>
    /// Another logon session of the process's user, with other credentials for the network. In a process without the privilege to
    /// impersonate, it may be only identified as well.
    /// </summary>
    LoggedOn,
}

/// <summary>Impersonates by the functions of Windows, which nothing passes on to other threads.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsUser
{
    private const uint AllAccess = 0xf01ff;
    private static readonly NetworkCredential s_alice = new("alice", "password", "EXAMPLE");
    private static readonly Dictionary<(string User, string Domain, string Password, int Number), SafeAccessTokenHandle>
        s_sessions = [];

    /// <summary>
    /// Opens a logon session of the process's user, with an account for the network, or gives the one that is open: another
    /// <paramref name="number"/> is another session. It stays open until the process ends.
    /// </summary>
    /// <remarks>
    /// Windows protects the user's private keys with what they log on with, and starts again with another account. A key
    /// that is imported meanwhile, by any thread, may be lost: a server then fails with "The credentials supplied to the
    /// package were not recognized". So open the sessions in a <see cref="ModuleInitializerAttribute"/>, before any key is
    /// made (<see cref="Prepare"/>).
    /// </remarks>
    public static SafeAccessTokenHandle LogOn(NetworkCredential account, int number = 0)
    {
        const int newCredentials = 9;
        const int winNt50 = 3;
        const int primaryToken = 1;
        lock (s_sessions)
        {
            var key = (account.UserName, account.Domain, account.Password, number);
            if (!s_sessions.TryGetValue(key, out var session))
            {
                Check(LogonUserW(
                    account.UserName, account.Domain, account.Password, newCredentials, winNt50, out session));
                s_sessions.Add(key, session);
            }

            Check(DuplicateTokenEx(session, AllAccess, 0, 0, primaryToken, out var token));
            return token;
        }
    }

    /// <summary>Logs on as an account that this machine or its domain knows, who is another user than that of the process.</summary>
    public static SafeAccessTokenHandle LogOnHere(NetworkCredential account)
    {
        const int networkClearText = 8;
        Check(LogonUserW(account.UserName, account.Domain, account.Password, networkClearText, 0, out var token));
        return token;
    }

    /// <summary>Opens sessions before the tests start. A test that needs one that cannot be opened tells why.</summary>
    public static void Prepare(params ReadOnlySpan<(NetworkCredential Account, int Number)> sessions)
    {
        foreach (var (account, number) in sessions)
        {
            try
            {
                LogOn(account, number).Dispose();
            }
            catch (Win32Exception)
            {
            }
        }
    }

    [ModuleInitializer]
    internal static void Prepare()
    {
        if (OperatingSystem.IsWindows())
        {
            Prepare((s_alice, 0));
        }
    }

    /// <summary>The token of a user; null for the anonymous one, which has none to give.</summary>
    public static SafeAccessTokenHandle? GetToken(WindowsUserKind kind)
    {
        const int identification = 1;
        const int impersonationToken = 2;
        switch (kind)
        {
            case WindowsUserKind.LoggedOn:
                return LogOn(s_alice);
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

    /// <summary>
    /// Starts something as a user, who has to be the one afterwards too: of this thread only, or also of what it goes on with
    /// (<c>RunImpersonated</c>).
    /// </summary>
    public static async Task<T> RunAsync<T>(WindowsUserKind kind, bool flows, Func<Task<T>> work)
    {
        var (before, after) = (default((string?, TokenImpersonationLevel)), default((string?, TokenImpersonationLevel)));
        T result = default!;
        if (flows)
        {
            using var token = GetToken(kind);
            await WindowsIdentity.RunImpersonatedAsync(token!, async () =>
            {
                before = Current;
                try
                {
                    result = await work();
                }
                finally
                {
                    after = Current;
                }
            });
        }
        else
        {
            Task<T>? running = null;
            Run(kind, () =>
            {
                before = Current;
                running = work();
                after = Current;
            });
            result = await running!;
        }

        Assert.Equal(before, after);
        Assert.NotEqual(TokenImpersonationLevel.None, after.Item2);
        return result;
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

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetCurrentThread();
}
