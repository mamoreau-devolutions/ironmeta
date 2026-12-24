using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Devolutions.IronSspi.Windows;

/// <summary>The security packages of Windows (<c>secur32.dll</c>), and the structures that they take.</summary>
[SupportedOSPlatform("windows")]
internal static unsafe partial class Secur32
{
    private const string Library = "secur32.dll";

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint AcquireCredentialsHandleW(
        char* principal,
        char* package,
        uint use,
        void* logonId,
        AuthIdentity* identity,
        void* getKey,
        void* getKeyArgument,
        SecHandle* credentials,
        long* expiry);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint FreeCredentialsHandle(SecHandle* credentials);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint SetCredentialsAttributesW(
        SecHandle* credentials, uint attribute, void* buffer, uint length);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint InitializeSecurityContextW(
        SecHandle* credentials,
        SecHandle* oldContext,
        char* targetName,
        uint requirements,
        uint reserved,
        uint dataRepresentation,
        SecBufferDescription* input,
        uint reserved2,
        SecHandle* newContext,
        SecBufferDescription* output,
        uint* attributes,
        long* expiry);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint CompleteAuthToken(SecHandle* context, SecBufferDescription* token);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint DeleteSecurityContext(SecHandle* context);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint QueryContextAttributesW(SecHandle* context, uint attribute, void* buffer);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint FreeContextBuffer(void* buffer);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint EncryptMessage(
        SecHandle* context, uint quality, SecBufferDescription* message, uint sequenceNumber);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint DecryptMessage(
        SecHandle* context, SecBufferDescription* message, uint sequenceNumber, uint* quality);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint MakeSignature(
        SecHandle* context, uint quality, SecBufferDescription* message, uint sequenceNumber);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint VerifySignature(
        SecHandle* context, SecBufferDescription* message, uint sequenceNumber, uint* quality);
}

/// <summary><c>SecHandle</c>: credentials or a context of a package.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct SecHandle
{
    internal nuint Lower;
    internal nuint Upper;

    internal readonly bool IsSet => Lower != 0 || Upper != 0;
}

/// <summary><c>SecBuffer</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SecBuffer
{
    internal uint Length;
    internal uint Type;
    internal void* Data;
}

/// <summary><c>SecBufferDesc</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SecBufferDescription
{
    internal uint Version;
    internal uint Count;
    internal SecBuffer* Buffers;
}

/// <summary><c>SEC_WINNT_AUTH_IDENTITY_EXW</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct AuthIdentity
{
    internal const uint CurrentVersion = 0x200;
    internal const uint Unicode = 2;

    internal uint Version;
    internal uint Length;
    internal char* User;
    internal uint UserLength;
    internal char* Domain;
    internal uint DomainLength;
    internal char* Password;
    internal uint PasswordLength;
    internal uint Flags;
    internal char* PackageList;
    internal uint PackageListLength;
}

/// <summary><c>SecPkgCredentials_KdcProxySettingsW</c>, which the name of the proxy follows.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct KdcProxySettings
{
    internal const uint CurrentVersion = 1;

    /// <summary>
    /// <c>KDC_PROXY_SETTINGS_FLAGS_FORCEPROXY</c>. Without it, Windows only does what it would do otherwise.
    /// </summary>
    internal const uint Force = 1;

    internal uint Version;
    internal uint Flags;
    internal ushort ProxyOffset;
    internal ushort ProxyLength;
    internal ushort ClientTlsOffset;
    internal ushort ClientTlsLength;
}

/// <summary><c>SecPkgContext_Sizes</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct ContextSizes
{
    internal uint MaxToken;
    internal uint MaxSignature;
    internal uint BlockSize;
    internal uint SecurityTrailer;
}

/// <summary><c>SecPkgContext_SessionKey</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ContextSessionKey
{
    internal uint Length;
    internal byte* Key;
}

/// <summary><c>SecPkgContext_NegotiationInfoW</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ContextNegotiationInfo
{
    internal PackageInfo* Package;
    internal uint State;
}

/// <summary><c>SecPkgInfoW</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PackageInfo
{
    internal uint Capabilities;
    internal ushort Version;
    internal ushort RpcId;
    internal uint MaxToken;
    internal char* Name;
    internal char* Comment;
}
