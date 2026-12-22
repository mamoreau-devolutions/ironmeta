using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Devolutions.Sspi;
using NativeSspi = Devolutions.Sspi.Sspi;

namespace Devolutions.IronMeta.Security.Native;

/// <summary>A piece of a message to protect or to check: one <c>SecBuffer</c>.</summary>
/// <param name="Type"><see cref="SspiCalls.DataBuffer"/> or another <c>SECBUFFER_</c> type, with its flags.</param>
/// <param name="Length">Its length, in the storage where it follows the previous one.</param>
internal readonly record struct BufferPart(uint Type, int Length);

/// <summary>The calls of the native library, without a policy of their own.</summary>
internal static unsafe class SspiCalls
{
    internal const uint DataBuffer = 1;
    internal const uint TokenBuffer = 2;
    internal const uint StreamBuffer = 10;

    /// <summary>
    /// Data that is authenticated but not encrypted (<c>SECBUFFER_READONLY_WITH_CHECKSUM</c>). Kerberos leaves data
    /// flagged as plain <c>SECBUFFER_READONLY</c> out of its checksum, so never use that one.
    /// </summary>
    internal const uint SignedDataBuffer = DataBuffer | 0x10000000;

    private const uint ChannelBindingsBuffer = 14;
    private const uint AuthIdentityVersion = 0x200;
    private const uint AuthIdentityUnicode = 2;
    private const uint NativeDataRepresentation = 0x10;
    private const uint KdcUrlAttribute = 501;
    private const uint SizesAttribute = 0;
    private const uint SessionKeyAttribute = 9;
    private const uint NegotiationPackageAttribute = 0x80000081;

    /// <summary>Registers an account. The native library copies it, and our copy is cleared.</summary>
    internal static SafeCredentialsHandle AcquireCredentials(
        string package,
        string user,
        string domain,
        string password,
        string? packageList,
        Uri? kdcUrl)
    {
        var secret = password.ToCharArray();
        var handle = new SafeCredentialsHandle();
        try
        {
            // An empty array pins to a null pointer, which the library takes as an empty string.
            fixed (char* packagePointer = package, userPointer = user, domainPointer = domain, listPointer = packageList)
            fixed (char* passwordPointer = secret)
            {
                var identity = new AuthIdentityEx
                {
                    Version = AuthIdentityVersion,
                    Length = (uint)sizeof(AuthIdentityEx),
                    User = userPointer,
                    UserLength = (uint)user.Length,
                    Domain = domainPointer,
                    DomainLength = (uint)domain.Length,
                    Password = passwordPointer,
                    PasswordLength = (uint)secret.Length,
                    Flags = AuthIdentityUnicode,
                    PackageList = listPointer,
                    PackageListLength = (uint)(packageList?.Length ?? 0),
                };
                Check(
                    "AcquireCredentialsHandle",
                    NativeSspi.AcquireCredentialsHandleW(
                        null, (ushort*)packagePointer, 0, null, &identity, null, null, handle.Pointer, null));
            }

            if (kdcUrl is not null)
            {
                fixed (char* url = kdcUrl.AbsoluteUri)
                {
                    var attribute = (ushort*)url;
                    Check(
                        "SetCredentialsAttributes",
                        NativeSspi.SetCredentialsAttributesW(
                            handle.Pointer, KdcUrlAttribute, &attribute, (uint)sizeof(ushort*)));
                }
            }

            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(secret.AsSpan()));
        }
    }

    /// <summary>One step of the client. Returns the status with the token, which a failed step may also produce.</summary>
    internal static uint Initialize(
        SafeCredentialsHandle credentials,
        SafeContextHandle context,
        string? targetName,
        uint requirements,
        ReadOnlySpan<byte> token,
        byte[]? channelBindings,
        out byte[] output) =>
        Step(isServer: false, credentials, context, targetName, requirements, token, channelBindings, out output);

    /// <summary>One step of the server.</summary>
    internal static uint Accept(
        SafeCredentialsHandle credentials,
        SafeContextHandle context,
        uint requirements,
        ReadOnlySpan<byte> token,
        byte[]? channelBindings,
        out byte[] output) =>
        Step(isServer: true, credentials, context, null, requirements, token, channelBindings, out output);

    /// <summary>Verifies the client's answer, after <see cref="Accept"/> returned that this is needed.</summary>
    internal static uint CompleteAuthToken(SafeContextHandle context)
    {
        using var lease = context.Use();
        byte dummy = 0;
        var buffer = new SecBuffer { cb_buffer = 0, buffer_type = TokenBuffer, pv_buffer = &dummy };
        var description = new SecBufferDesc { ul_version = 0, c_buffers = 1, p_buffers = &buffer };
        return NativeSspi.CompleteAuthToken(lease.Pointer, &description);
    }

    /// <summary>
    /// <c>EncryptMessage</c> over consecutive parts of <paramref name="storage"/>, in place. <paramref name="tokenLength"/>
    /// receives the length of the token part, which may be shorter than the room it was given.
    /// </summary>
    internal static uint Encrypt(
        SafeContextHandle context, Span<byte> storage, ReadOnlySpan<BufferPart> parts, out int tokenLength)
    {
        using var lease = context.Use();
        var buffers = stackalloc SecBuffer[parts.Length];
        byte dummy = 0;
        fixed (byte* start = storage)
        {
            Lay(storage, start, &dummy, parts, buffers);
            var description = new SecBufferDesc { ul_version = 0, c_buffers = (uint)parts.Length, p_buffers = buffers };
            var status = NativeSspi.EncryptMessage(lease.Pointer, 0, &description, 0);
            tokenLength = 0;
            for (var i = 0; i < parts.Length; i++)
            {
                if (parts[i].Type == TokenBuffer)
                {
                    tokenLength = checked((int)buffers[i].cb_buffer);
                }
            }

            return status;
        }
    }

    /// <summary>
    /// <c>DecryptMessage</c> over consecutive parts of <paramref name="storage"/>, in place. The writable data part may
    /// move within the storage: <paramref name="data"/> tells where it is afterwards.
    /// </summary>
    internal static uint Decrypt(
        SafeContextHandle context, Span<byte> storage, ReadOnlySpan<BufferPart> parts, out Range data)
    {
        using var lease = context.Use();
        var buffers = stackalloc SecBuffer[parts.Length];
        byte dummy = 0;
        uint quality = 0;
        data = default;
        fixed (byte* start = storage)
        {
            Lay(storage, start, &dummy, parts, buffers);
            var description = new SecBufferDesc { ul_version = 0, c_buffers = (uint)parts.Length, p_buffers = buffers };
            var status = NativeSspi.DecryptMessage(lease.Pointer, &description, 0, &quality);
            for (var i = 0; status == SspiStatus.Ok && i < parts.Length; i++)
            {
                if (parts[i].Type == DataBuffer && buffers[i].cb_buffer != 0)
                {
                    var offset = buffers[i].pv_buffer - start;
                    var length = (long)buffers[i].cb_buffer;
                    if (offset < 0 || offset + length > storage.Length)
                    {
                        throw new InvalidOperationException("the security package returned data out of the message");
                    }

                    data = new Range((int)offset, (int)(offset + length));
                }
            }

            return status;
        }
    }

    internal static SecuritySizes QuerySizes(SafeContextHandle context)
    {
        using var lease = context.Use();
        ContextSizes sizes = default;
        Check("QueryContextAttributes", NativeSspi.QueryContextAttributesW(lease.Pointer, SizesAttribute, &sizes));
        return new SecuritySizes(
            checked((int)sizes.MaxSignature), checked((int)sizes.SecurityTrailer), checked((int)sizes.BlockSize));
    }

    internal static byte[] QuerySessionKey(SafeContextHandle context)
    {
        using var lease = context.Use();
        ContextSessionKey key = default;
        Check("QueryContextAttributes", NativeSspi.QueryContextAttributesW(lease.Pointer, SessionKeyAttribute, &key));
        var native = new Span<byte>(key.Key, checked((int)key.Length));
        var copy = native.ToArray();
        CryptographicOperations.ZeroMemory(native);
        _ = NativeSspi.FreeContextBuffer(key.Key);
        return copy;
    }

    /// <summary>The name of the mechanism that SPNEGO chose.</summary>
    internal static string QueryNegotiatedPackage(SafeContextHandle context)
    {
        using var lease = context.Use();
        SecPkgInfoW* info = null;
        Check(
            "QueryContextAttributes",
            NativeSspi.QueryContextAttributesW(lease.Pointer, NegotiationPackageAttribute, &info));
        var name = new string((char*)info->name);
        _ = NativeSspi.FreeContextBuffer(info);
        return name;
    }

    private static uint Step(
        bool isServer,
        SafeCredentialsHandle credentials,
        SafeContextHandle context,
        string? targetName,
        uint requirements,
        ReadOnlySpan<byte> token,
        byte[]? channelBindings,
        out byte[] output)
    {
        using var credentialsLease = credentials.Use();
        using var contextLease = context.Use();
        byte dummy = 0;
        var input = stackalloc SecBuffer[2];
        SecBuffer result = new() { buffer_type = TokenBuffer };
        var outputDescription = new SecBufferDesc { ul_version = 0, c_buffers = 1, p_buffers = &result };
        uint attributes = 0;
        fixed (byte* tokenPointer = token, bindingsPointer = channelBindings)
        fixed (char* targetPointer = targetName)
        {
            input[0] = new SecBuffer
            {
                cb_buffer = (uint)token.Length,
                buffer_type = TokenBuffer,
                pv_buffer = token.IsEmpty ? &dummy : tokenPointer,
            };
            input[1] = new SecBuffer
            {
                cb_buffer = (uint)(channelBindings?.Length ?? 0),
                buffer_type = ChannelBindingsBuffer,
                pv_buffer = bindingsPointer,
            };

            // Kerberos looks for the channel bindings on its first step, so the input is never null.
            var inputDescription = new SecBufferDesc
            {
                ul_version = 0,
                c_buffers = channelBindings is null ? 1u : 2u,
                p_buffers = input,
            };

            // The same handle as the old and the new context: the library leaks one when the old one is null.
            var status = isServer
                ? NativeSspi.AcceptSecurityContext(
                    credentialsLease.Pointer,
                    contextLease.Pointer,
                    &inputDescription,
                    requirements,
                    NativeDataRepresentation,
                    contextLease.Pointer,
                    &outputDescription,
                    &attributes,
                    null)
                : NativeSspi.InitializeSecurityContextW(
                    credentialsLease.Pointer,
                    contextLease.Pointer,
                    (ushort*)targetPointer,
                    requirements,
                    0,
                    NativeDataRepresentation,
                    &inputDescription,
                    0,
                    contextLease.Pointer,
                    &outputDescription,
                    &attributes,
                    null);

            // The library allocates the output, also when the step fails.
            output = [];
            if (result.pv_buffer != null)
            {
                output = new ReadOnlySpan<byte>(result.pv_buffer, checked((int)result.cb_buffer)).ToArray();
                _ = NativeSspi.FreeContextBuffer(result.pv_buffer);
            }

            return status;
        }
    }

    private static void Lay(
        Span<byte> storage, byte* start, byte* dummy, ReadOnlySpan<BufferPart> parts, SecBuffer* buffers)
    {
        var offset = 0;
        for (var i = 0; i < parts.Length; i++)
        {
            var length = parts[i].Length;
            if (length < 0 || length > storage.Length - offset)
            {
                throw new ArgumentException("the parts are longer than their storage", nameof(parts));
            }

            buffers[i] = new SecBuffer
            {
                cb_buffer = (uint)length,
                buffer_type = parts[i].Type,
                pv_buffer = length == 0 ? dummy : start + offset,
            };
            offset += length;
        }
    }

    private static void Check(string call, uint status)
    {
        if (status != SspiStatus.Ok)
        {
            throw SspiStatus.CallFailed(call, status);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AuthIdentityEx
    {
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

    [StructLayout(LayoutKind.Sequential)]
    private struct ContextSizes
    {
        internal uint MaxToken;
        internal uint MaxSignature;
        internal uint BlockSize;
        internal uint SecurityTrailer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ContextSessionKey
    {
        internal uint Length;
        internal byte* Key;
    }
}
