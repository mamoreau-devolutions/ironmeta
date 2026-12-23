using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// Runs something as the user of the process, when the caller impersonates another Windows user. Services of Windows refuse a
/// user whom the thread may only identify, as it is in a process without the privilege to impersonate, and the anonymous one:
/// TLS handshakes, the chains of certificates, elliptic curve keys and the name of the computer all need them. Elsewhere than on
/// Windows, it only runs it.
/// </summary>
/// <remarks>
/// Never for what logs in as the current user, or opens something with their rights: that would be the wrong user. So not for
/// TLS with a client certificate either, whose key may be one that only they can use. The application's callbacks go through
/// <see cref="RunAsCaller"/>.
/// </remarks>
/// <example>
/// <code>
/// await ProcessUser.RunAsync(() => tls.AuthenticateAsClientAsync(options, cancellationToken)).ConfigureAwait(false);
///
/// // In the options, around the callback of the application:
/// (sender, certificate, chain, errors) => ProcessUser.RunAsCaller(() => callback(sender, certificate, chain, errors))
/// </code>
/// </example>
public static partial class ProcessUser
{
    private const uint Query = 0x8;
    private const uint Impersonate = 0x4;
    private const int NoToken = 1008;

    private static readonly AsyncLocal<Caller?> s_caller = new();

    /// <summary>
    /// The thread runs as the process until the result is disposed of. Nothing can be awaited meanwhile, and what starts on
    /// other threads does not run as the process: that is for <see cref="RunAsync"/>.
    /// </summary>
    public static Scope Enter() => OperatingSystem.IsWindows() ? new Scope(Leave()) : default;

    /// <summary>
    /// Runs something as the process, on whatever threads it goes on. The caller's thread has its user back when this returns, and
    /// so does what follows an <see langword="await"/> of the result, however it ends.
    /// </summary>
    public static Task RunAsync(Func<Task> work)
    {
        ArgumentNullException.ThrowIfNull(work);
        return RunAsync(async () =>
        {
            await work().ConfigureAwait(false);
            return true;
        });
    }

    /// <inheritdoc cref="RunAsync"/>
    public static Task<T> RunAsync<T>(Func<Task<T>> work)
    {
        ArgumentNullException.ThrowIfNull(work);
        if (!OperatingSystem.IsWindows())
        {
            return StartAsync(work);
        }

        using var process = Enter();
        if (process.User is null && s_caller.Value is not null)
        {
            // Within another one already: the caller is still that one's.
            return StartAsync(work);
        }

        var caller = new Caller(process.User);
        try
        {
            return RunApart(context =>
            {
                caller.Context = context;
                s_caller.Value = caller;

                return StartAsProcess(() => StartAsync(work));
            });
        }
        finally
        {
            // From here on, this thread is the caller's again.
            caller.Thread = null;
        }
    }

    /// <summary>
    /// Runs something, such as a callback of the application, as the caller of the <see cref="RunAsync"/> that this is part of,
    /// and with their other <see cref="AsyncLocal{T}"/> values. Outside of one, it only runs it.
    /// </summary>
    public static T RunAsCaller<T>(Func<T> callback)
    {
        ArgumentNullException.ThrowIfNull(callback);
        if (!OperatingSystem.IsWindows() || s_caller.Value is not { Context: { } context } caller)
        {
            return callback();
        }

        T result = default!;
        ExecutionContext.Run(
            context,
            _ =>
            {
                // A user that is only the thread's is not in the context.
                if (caller.User is not { } user || caller.Thread != Thread.CurrentThread)
                {
                    result = callback();
                    return;
                }

                SetUser(user);
                try
                {
                    result = callback();
                }
                finally
                {
                    using var left = Leave();
                }
            },
            null);
        return result;
    }

    /// <summary>
    /// Runs something whose changes to the execution context end with it. <c>RunImpersonated</c> would otherwise leave a user that
    /// the thread impersonates by other means in that of its caller, to come back after the caller is done with them.
    /// </summary>
    internal static T RunApart<T>(Func<ExecutionContext, T> run)
    {
        // Without the flow there is no context to run in, and awaiting would lose the user.
        var isSuppressed = ExecutionContext.IsFlowSuppressed();
        if (isSuppressed)
        {
            ExecutionContext.RestoreFlow();
        }

        try
        {
            var context = ExecutionContext.Capture()!;
            T result = default!;
            ExecutionContext.Run(context, _ => result = run(context), null);
            return result;
        }
        finally
        {
            if (isSuppressed)
            {
                _ = ExecutionContext.SuppressFlow();
            }
        }
    }

    /// <summary>An invalid token stands for the process, also on the threads that the work goes on.</summary>
    private static Task<T> StartAsProcess<T>(Func<Task<T>> work) => OperatingSystem.IsWindows()
        ? WindowsIdentity.RunImpersonated(SafeAccessTokenHandle.InvalidHandle, work)
        : work();

    /// <summary>Any failure is that of the task.</summary>
    private static async Task<T> StartAsync<T>(Func<Task<T>> work) => await work().ConfigureAwait(false);

    /// <summary>Has the thread run as the process, and returns its own user, if it had one.</summary>
    private static SafeAccessTokenHandle? Leave()
    {
        if (!OpenThreadToken(GetCurrentThread(), Query | Impersonate, true, out var user))
        {
            var error = Marshal.GetLastPInvokeError();
            user.Dispose();
            return error == NoToken ? null : throw new Win32Exception(error);
        }

        if (!RevertToSelf())
        {
            var error = Marshal.GetLastPInvokeError();
            user.Dispose();
            throw new Win32Exception(error);
        }

        return user;
    }

    private static void SetUser(SafeAccessTokenHandle user)
    {
        if (!SetThreadToken(0, user))
        {
            // To go on as the process could give the caller more rights than they meant to have.
            Environment.FailFast($"cannot go back to the user of the thread: {Marshal.GetLastPInvokeErrorMessage()}");
        }
    }

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetCurrentThread();

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenThreadToken(
        nint thread, uint access, [MarshalAs(UnmanagedType.Bool)] bool openAsSelf, out SafeAccessTokenHandle token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RevertToSelf();

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetThreadToken(nint thread, SafeAccessTokenHandle token);

    /// <summary>The user of the thread, if it has one of its own, to go back to.</summary>
    public readonly ref struct Scope
    {
        internal Scope(SafeAccessTokenHandle? user) => User = user;

        internal SafeAccessTokenHandle? User { get; }

        /// <summary>Gives the thread its user back.</summary>
        public void Dispose()
        {
            if (User is not null && OperatingSystem.IsWindows())
            {
                using (User)
                {
                    SetUser(User);
                }
            }
        }
    }

    /// <summary>Who called <see cref="RunAsync"/>.</summary>
    private sealed class Caller(SafeAccessTokenHandle? user)
    {
        /// <summary>The user of <see cref="Thread"/>, as long as it is set.</summary>
        internal SafeAccessTokenHandle? User { get; } = user;

        /// <summary>The caller's thread, until it goes on with something else.</summary>
        internal volatile Thread? Thread = Thread.CurrentThread;

        internal ExecutionContext? Context { get; set; }
    }
}
