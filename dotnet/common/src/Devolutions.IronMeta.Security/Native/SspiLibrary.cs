using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Devolutions.Sspi;
using NativeSspi = Devolutions.Sspi.Sspi;

namespace Devolutions.IronMeta.Security.Native;

/// <summary>The SSPI functions, which sspi-rs and Windows both have. A handle only goes to the library that made it.</summary>
internal abstract unsafe class SspiLibrary
{
    /// <summary>sspi-rs, for accounts with their passwords, on every platform.</summary>
    internal static SspiLibrary SspiRs { get; } = new SspiRsLibrary();

    /// <summary>Windows' own packages, which alone can use the credentials of the current user.</summary>
    [SupportedOSPlatform("windows")]
    internal static SspiLibrary Windows { get; } = new WindowsLibrary();

    /// <summary>
    /// Whether the first step takes the context that it creates, and an empty token, instead of nulls. sspi-rs leaks a
    /// context otherwise, and its Kerberos looks for the channel bindings on the first step.
    /// </summary>
    internal abstract bool TakesEmptyContext { get; }

    /// <summary>What credentials of an account are for (<c>SECPKG_CRED_</c>), which sspi-rs does not ask.</summary>
    internal abstract uint AccountUse { get; }

    internal abstract uint AcquireCredentials(ushort* package, uint use, void* identity, SecHandle* credentials);

    internal abstract uint SetCredentialsAttributes(SecHandle* credentials, uint attribute, void* buffer, uint length);

    internal abstract uint FreeCredentials(SecHandle* credentials);

    internal abstract uint Initialize(
        SecHandle* credentials,
        SecHandle* oldContext,
        ushort* targetName,
        uint requirements,
        uint dataRepresentation,
        SecBufferDesc* input,
        SecHandle* newContext,
        SecBufferDesc* output,
        uint* attributes);

    internal abstract uint Accept(
        SecHandle* credentials,
        SecHandle* oldContext,
        SecBufferDesc* input,
        uint requirements,
        uint dataRepresentation,
        SecHandle* newContext,
        SecBufferDesc* output,
        uint* attributes);

    internal abstract uint CompleteAuthToken(SecHandle* context, SecBufferDesc* token);

    internal abstract uint DeleteContext(SecHandle* context);

    internal abstract uint QueryContextAttributes(SecHandle* context, uint attribute, void* buffer);

    internal abstract uint FreeContextBuffer(void* buffer);

    internal abstract uint Encrypt(SecHandle* context, SecBufferDesc* message);

    internal abstract uint Decrypt(SecHandle* context, SecBufferDesc* message, uint* quality);

    internal abstract uint MakeSignature(SecHandle* context, SecBufferDesc* message);

    internal abstract uint VerifySignature(SecHandle* context, SecBufferDesc* message, uint* quality);

    private sealed class SspiRsLibrary : SspiLibrary
    {
        internal override bool TakesEmptyContext => true;

        internal override uint AccountUse => 0;

        internal override uint AcquireCredentials(ushort* package, uint use, void* identity, SecHandle* credentials) =>
            NativeSspi.AcquireCredentialsHandleW(null, package, use, null, identity, null, null, credentials, null);

        internal override uint SetCredentialsAttributes(
            SecHandle* credentials, uint attribute, void* buffer, uint length) =>
            NativeSspi.SetCredentialsAttributesW(credentials, attribute, buffer, length);

        internal override uint FreeCredentials(SecHandle* credentials) =>
            credentials->dw_lower == 0 ? SspiStatus.Ok : NativeSspi.FreeCredentialsHandle(credentials);

        internal override uint Initialize(
            SecHandle* credentials,
            SecHandle* oldContext,
            ushort* targetName,
            uint requirements,
            uint dataRepresentation,
            SecBufferDesc* input,
            SecHandle* newContext,
            SecBufferDesc* output,
            uint* attributes) =>
            NativeSspi.InitializeSecurityContextW(
                credentials,
                oldContext,
                targetName,
                requirements,
                0,
                dataRepresentation,
                input,
                0,
                newContext,
                output,
                attributes,
                null);

        internal override uint Accept(
            SecHandle* credentials,
            SecHandle* oldContext,
            SecBufferDesc* input,
            uint requirements,
            uint dataRepresentation,
            SecHandle* newContext,
            SecBufferDesc* output,
            uint* attributes) =>
            NativeSspi.AcceptSecurityContext(
                credentials, oldContext, input, requirements, dataRepresentation, newContext, output, attributes, null);

        internal override uint CompleteAuthToken(SecHandle* context, SecBufferDesc* token) =>
            NativeSspi.CompleteAuthToken(context, token);

        internal override uint DeleteContext(SecHandle* context) =>
            context->dw_upper == 0 ? SspiStatus.Ok : NativeSspi.DeleteSecurityContext(context);

        internal override uint QueryContextAttributes(SecHandle* context, uint attribute, void* buffer) =>
            NativeSspi.QueryContextAttributesW(context, attribute, buffer);

        internal override uint FreeContextBuffer(void* buffer) => NativeSspi.FreeContextBuffer(buffer);

        internal override uint Encrypt(SecHandle* context, SecBufferDesc* message) =>
            NativeSspi.EncryptMessage(context, 0, message, 0);

        internal override uint Decrypt(SecHandle* context, SecBufferDesc* message, uint* quality) =>
            NativeSspi.DecryptMessage(context, message, 0, quality);

        internal override uint MakeSignature(SecHandle* context, SecBufferDesc* message) =>
            NativeSspi.MakeSignature(context, 0, message, 0);

        internal override uint VerifySignature(SecHandle* context, SecBufferDesc* message, uint* quality) =>
            NativeSspi.VerifySignature(context, message, 0, quality);
    }

    [SupportedOSPlatform("windows")]
    private sealed class WindowsLibrary : SspiLibrary
    {
        internal override bool TakesEmptyContext => false;

        internal override uint AccountUse => SspiCalls.OutboundCredentials;

        internal override uint AcquireCredentials(ushort* package, uint use, void* identity, SecHandle* credentials) =>
            Secur32.AcquireCredentialsHandleW(null, package, use, null, identity, null, null, credentials, null);

        internal override uint SetCredentialsAttributes(
            SecHandle* credentials, uint attribute, void* buffer, uint length) =>
            Secur32.SetCredentialsAttributesW(credentials, attribute, buffer, length);

        internal override uint FreeCredentials(SecHandle* credentials) =>
            IsSet(credentials) ? Secur32.FreeCredentialsHandle(credentials) : SspiStatus.Ok;

        internal override uint Initialize(
            SecHandle* credentials,
            SecHandle* oldContext,
            ushort* targetName,
            uint requirements,
            uint dataRepresentation,
            SecBufferDesc* input,
            SecHandle* newContext,
            SecBufferDesc* output,
            uint* attributes) =>
            Secur32.InitializeSecurityContextW(
                credentials,
                oldContext,
                targetName,
                requirements,
                0,
                dataRepresentation,
                input,
                0,
                newContext,
                output,
                attributes,
                null);

        internal override uint Accept(
            SecHandle* credentials,
            SecHandle* oldContext,
            SecBufferDesc* input,
            uint requirements,
            uint dataRepresentation,
            SecHandle* newContext,
            SecBufferDesc* output,
            uint* attributes) =>
            throw new NotSupportedException("servers use sspi-rs");

        internal override uint CompleteAuthToken(SecHandle* context, SecBufferDesc* token) =>
            Secur32.CompleteAuthToken(context, token);

        internal override uint DeleteContext(SecHandle* context) =>
            IsSet(context) ? Secur32.DeleteSecurityContext(context) : SspiStatus.Ok;

        internal override uint QueryContextAttributes(SecHandle* context, uint attribute, void* buffer) =>
            Secur32.QueryContextAttributesW(context, attribute, buffer);

        internal override uint FreeContextBuffer(void* buffer) => Secur32.FreeContextBuffer(buffer);

        internal override uint Encrypt(SecHandle* context, SecBufferDesc* message) =>
            Secur32.EncryptMessage(context, 0, message, 0);

        internal override uint Decrypt(SecHandle* context, SecBufferDesc* message, uint* quality) =>
            Secur32.DecryptMessage(context, message, 0, quality);

        internal override uint MakeSignature(SecHandle* context, SecBufferDesc* message) =>
            Secur32.MakeSignature(context, 0, message, 0);

        internal override uint VerifySignature(SecHandle* context, SecBufferDesc* message, uint* quality) =>
            Secur32.VerifySignature(context, message, 0, quality);

        private static bool IsSet(SecHandle* handle) => handle->dw_lower != 0 || handle->dw_upper != 0;
    }
}

/// <summary>Windows' <c>secur32.dll</c>.</summary>
[SupportedOSPlatform("windows")]
internal static unsafe partial class Secur32
{
    private const string Library = "secur32.dll";

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint AcquireCredentialsHandleW(
        ushort* principal,
        ushort* package,
        uint use,
        void* logonId,
        void* identity,
        void* getKey,
        void* getKeyArgument,
        SecHandle* credentials,
        long* expiry);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint SetCredentialsAttributesW(
        SecHandle* credentials, uint attribute, void* buffer, uint length);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint FreeCredentialsHandle(SecHandle* credentials);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint InitializeSecurityContextW(
        SecHandle* credentials,
        SecHandle* oldContext,
        ushort* targetName,
        uint requirements,
        uint reserved,
        uint dataRepresentation,
        SecBufferDesc* input,
        uint reserved2,
        SecHandle* newContext,
        SecBufferDesc* output,
        uint* attributes,
        long* expiry);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint CompleteAuthToken(SecHandle* context, SecBufferDesc* token);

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
        SecHandle* context, uint quality, SecBufferDesc* message, uint sequenceNumber);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint DecryptMessage(
        SecHandle* context, SecBufferDesc* message, uint sequenceNumber, uint* quality);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint MakeSignature(
        SecHandle* context, uint quality, SecBufferDesc* message, uint sequenceNumber);

    [LibraryImport(Library)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint VerifySignature(
        SecHandle* context, SecBufferDesc* message, uint sequenceNumber, uint* quality);
}
