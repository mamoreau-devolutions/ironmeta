using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Devolutions.IronMeta.Security.Native;

/// <summary>DPAPI-NG by Windows itself, as the user of a thread. Its call blocks while it asks a domain controller.</summary>
[SupportedOSPlatform("windows")]
internal static unsafe partial class WindowsDpapi
{
    private const uint Silent = 0x40;
    private const uint DecryptionFailure = 0x8009002C;
    private const uint AuthenticationTagMismatch = 0xC000A002;

    /// <param name="blob">The blob.</param>
    /// <param name="user">Whom the caller impersonated, or null for the user of the process.</param>
    internal static byte[] Unprotect(byte[] blob, WindowsIdentity? user) => user is null
        ? Unprotect(blob)
        : WindowsIdentity.RunImpersonated(user.AccessToken, () => Unprotect(blob));

    internal static DpapiNgException Failure(uint status) => status switch
    {
        DecryptionFailure => new DpapiNgException(
            DpapiNgError.AccessDenied,
            $"Windows did not decrypt this secret: it is not for the current user, or no domain controller gave the key (0x{status:X8})",
            status),
        AuthenticationTagMismatch => new DpapiNgException(
            DpapiNgError.Other, $"the blob is damaged (0x{status:X8})", status),
        _ => new DpapiNgException(DpapiNgError.Other, $"Windows could not decrypt this secret (0x{status:X8})", status),
    };

    private static byte[] Unprotect(byte[] blob)
    {
        byte* output = null;
        uint length = 0;
        fixed (byte* input = blob)
        {
            var status = NCryptUnprotectSecret(null, Silent, input, (uint)blob.Length, null, 0, &output, &length);
            if (status != 0)
            {
                throw Failure(status);
            }
        }

        try
        {
            var secret = new Span<byte>(output, checked((int)length));
            var copy = secret.ToArray();
            CryptographicOperations.ZeroMemory(secret);
            return copy;
        }
        finally
        {
            _ = LocalFree(output);
        }
    }

    [LibraryImport("ncrypt.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint NCryptUnprotectSecret(
        nint* descriptor,
        uint flags,
        byte* blob,
        uint blobLength,
        void* memory,
        nint window,
        byte** data,
        uint* dataLength);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LocalFree(void* memory);
}
