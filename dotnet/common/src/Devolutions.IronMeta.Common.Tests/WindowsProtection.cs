using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>DPAPI-NG blobs that Windows makes, as the user of the thread.</summary>
[SupportedOSPlatform("windows")]
internal static class WindowsProtection
{
    /// <param name="descriptor">Who may decrypt it, such as <c>SID=S-1-5-21-...-513</c> or <c>LOCAL=user</c>.</param>
    /// <param name="secret">The secret, not empty.</param>
    public static byte[] Protect(string descriptor, byte[] secret)
    {
        const uint silent = 0x40;
        const uint encryptionFailure = 0x80090034;
        Assert.Equal(0u, NCryptCreateProtectionDescriptor(descriptor, 0, out var handle));
        try
        {
            var status = NCryptProtectSecret(
                handle, silent, secret, (uint)secret.Length, 0, 0, out var blob, out var length);
            Skip.If(status == encryptionFailure, "Windows has no key for this user, as in a remote logon");
            Assert.Equal(0u, status);
            var copy = new byte[length];
            Marshal.Copy(blob, copy, 0, copy.Length);
            Marshal.FreeHGlobal(blob);
            return copy;
        }
        finally
        {
            _ = NCryptCloseProtectionDescriptor(handle);
        }
    }

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint NCryptCreateProtectionDescriptor(string descriptor, uint flags, out nint handle);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint NCryptProtectSecret(
        nint descriptor, uint flags, byte[] data, uint length, nint memory, nint window, out nint blob, out uint blobLength);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint NCryptCloseProtectionDescriptor(nint handle);
}
