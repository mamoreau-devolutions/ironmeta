using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// Makes this thread run as the process while an elliptic curve key is used, when it impersonates another Windows user. Such
/// keys, even temporary ones, are held by a service of Windows, which refuses a user whom the thread may only identify, as it is
/// for a process without the privilege to impersonate, and the anonymous one. (RSA, ML-KEM, ciphers and hashes don't need it.)
/// </summary>
/// <remarks>
/// Not <c>WindowsIdentity.RunImpersonated</c>: it would leave a user that the thread impersonates by other means in the
/// execution context of the caller, to come back after the caller is done with them.
/// </remarks>
internal static partial class ProcessUser
{
    private const uint Query = 0x8;
    private const uint Impersonate = 0x4;
    private const int NoToken = 1008;

    /// <summary>Until the result is disposed of, on the same thread: nothing may be awaited meanwhile.</summary>
    public static Scope Enter() => OperatingSystem.IsWindows() ? new Scope(Leave()) : default;

    [SupportedOSPlatform("windows")]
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
    internal readonly ref struct Scope(SafeAccessTokenHandle? user)
    {
        public void Dispose()
        {
            if (user is null || !OperatingSystem.IsWindows())
            {
                return;
            }

            using (user)
            {
                if (!SetThreadToken(0, user))
                {
                    // To go on as the process could give the caller more rights than they meant to have.
                    Environment.FailFast($"cannot go back to the user of the thread: {Marshal.GetLastPInvokeErrorMessage()}");
                }
            }
        }
    }
}
