using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Windows;

/// <summary>A piece of a message to protect or to check, in the storage where it follows the previous one.</summary>
internal readonly record struct BufferPart(uint Type, int Length);

/// <summary>The calls of <see cref="Secur32"/> with managed arguments, without a policy of their own.</summary>
[SupportedOSPlatform("windows")]
internal static unsafe class SecurityPackages
{
    internal const uint DataBuffer = 1;
    internal const uint TokenBuffer = 2;
    internal const uint PaddingBuffer = 9;
    internal const uint StreamBuffer = 10;

    /// <summary>
    /// Data that is authenticated but not encrypted (<c>SECBUFFER_READONLY_WITH_CHECKSUM</c>). Kerberos leaves plain
    /// <c>SECBUFFER_READONLY</c> out of its checksum, so never use that one.
    /// </summary>
    internal const uint SignedDataBuffer = DataBuffer | 0x10000000;

    /// <summary><c>SECQOP_WRAP_NO_ENCRYPT</c>: the message was only signed.</summary>
    internal const uint NotEncrypted = 0x80000001;

    private const uint ChannelBindingsBuffer = 14;
    private const uint OutboundCredentials = 2;
    private const uint NativeDataRepresentation = 0x10;
    private const uint KdcProxyAttribute = 3;
    private const uint SizesAttribute = 0;
    private const uint SessionKeyAttribute = 9;
    private const uint NegotiationInfoAttribute = 12;

    /// <summary>The credentials that Windows keeps for the user of this thread.</summary>
    /// <param name="packageList">What SPNEGO may choose from; null for another package.</param>
    /// <param name="kdcProxy">Its name for Windows, or null: see <see cref="WindowsKdcProxy"/>.</param>
    internal static SafeCredentialsHandle AcquireCurrentUser(string package, string? packageList, string? kdcProxy)
    {
        using (var user = WindowsIdentity.GetCurrent(TokenAccessLevels.Query))
        {
            // Not left to Windows, which gives credentials to the anonymous user of a thread of a service.
            if (user.IsAnonymous || user.ImpersonationLevel
                is TokenImpersonationLevel.Anonymous or TokenImpersonationLevel.Identification)
            {
                throw NoCurrentUser("the thread impersonates a user who is anonymous, or whom it may only identify");
            }
        }

        return Acquire(package, null, packageList, null, kdcProxy);
    }

    /// <summary>The credentials of an account, which Windows does not check yet.</summary>
    internal static SafeCredentialsHandle AcquireAccount(
        string package, string? packageList, AccountName name, string password, string? kdcProxy) =>
        Acquire(package, name, packageList, password, kdcProxy);

    /// <param name="name">Null for the current user.</param>
    /// <param name="password">
    /// Empty when the account has none. Null means that Windows is to take the current user's.
    /// </param>
    private static SafeCredentialsHandle Acquire(
        string package, AccountName? name, string? packageList, string? password, string? kdcProxy)
    {
        var handle = new SafeCredentialsHandle();
        try
        {
            using var lease = handle.Use();
            fixed (char* packagePointer = package, listPointer = packageList)
            fixed (char* user = name?.User, domain = name?.Domain, passwordPointer = password)
            {
                // Of the current user, only the list counts.
                var identity = new AuthIdentity
                {
                    Version = AuthIdentity.CurrentVersion,
                    Length = (uint)sizeof(AuthIdentity),
                    User = user,
                    UserLength = (uint)(name?.User.Length ?? 0),
                    Domain = domain,
                    DomainLength = (uint)(name?.Domain.Length ?? 0),
                    Password = passwordPointer,
                    PasswordLength = (uint)(password?.Length ?? 0),
                    Flags = AuthIdentity.Unicode,
                    PackageList = listPointer,
                    PackageListLength = (uint)(packageList?.Length ?? 0),
                };
                var status = Secur32.AcquireCredentialsHandleW(
                    null,
                    packagePointer,
                    OutboundCredentials,
                    null,
                    name is null && packageList is null ? null : &identity,
                    null,
                    null,
                    lease.Pointer,
                    null);
                if (name is null && status == WindowsStatus.NoCredentials)
                {
                    throw NoCurrentUser("Windows has none for this logon, as when it came over the network");
                }

                Check("AcquireCredentialsHandle", status);
                if (kdcProxy is not null)
                {
                    SetKdcProxy(lease.Pointer, kdcProxy);
                }
            }

            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>Windows asks this KDC proxy for the tickets of the credentials, and no KDC itself.</summary>
    private static void SetKdcProxy(SecHandle* credentials, string proxy)
    {
        // The name follows the structure.
        var length = checked((ushort)(proxy.Length * sizeof(char)));
        var buffer = new byte[sizeof(KdcProxySettings) + length];
        proxy.CopyTo(MemoryMarshal.Cast<byte, char>(buffer.AsSpan(sizeof(KdcProxySettings))));
        MemoryMarshal.Write(
            buffer,
            new KdcProxySettings
            {
                Version = KdcProxySettings.CurrentVersion,
                Flags = KdcProxySettings.Force,
                ProxyOffset = (ushort)sizeof(KdcProxySettings),
                ProxyLength = length,
            });
        fixed (byte* pointer = buffer)
        {
            Check(
                "SetCredentialsAttributes",
                Secur32.SetCredentialsAttributesW(credentials, KdcProxyAttribute, pointer, (uint)buffer.Length));
        }
    }

    /// <summary>One step of the client.</summary>
    /// <param name="token">Empty in the first step only.</param>
    /// <param name="channelBindings">A <c>SEC_CHANNEL_BINDINGS</c>.</param>
    internal static uint Initialize(
        SafeCredentialsHandle credentials,
        SafeContextHandle context,
        string targetName,
        uint requirements,
        ReadOnlySpan<byte> token,
        byte[]? channelBindings,
        out byte[] output,
        out uint attributes)
    {
        using var credentialsLease = credentials.Use();
        using var contextLease = context.Use();
        var input = stackalloc SecBuffer[2];
        var inputCount = 0u;
        var result = new SecBuffer { Type = TokenBuffer };
        var outputDescription = new SecBufferDescription { Count = 1, Buffers = &result };
        uint granted = 0;
        fixed (byte* tokenPointer = token, bindingsPointer = channelBindings)
        fixed (char* targetPointer = targetName)
        {
            if (!token.IsEmpty)
            {
                input[inputCount++] =
                    new SecBuffer { Length = (uint)token.Length, Type = TokenBuffer, Data = tokenPointer };
            }

            if (channelBindings is not null)
            {
                input[inputCount++] = new SecBuffer
                {
                    Length = (uint)channelBindings.Length,
                    Type = ChannelBindingsBuffer,
                    Data = bindingsPointer,
                };
            }

            var inputDescription = new SecBufferDescription { Count = inputCount, Buffers = input };
            var status = Secur32.InitializeSecurityContextW(
                credentialsLease.Pointer,
                token.IsEmpty ? null : contextLease.Pointer,
                targetPointer,
                requirements,
                0,
                NativeDataRepresentation,
                inputCount == 0 ? null : &inputDescription,
                0,
                contextLease.Pointer,
                &outputDescription,
                &granted,
                null);
            attributes = granted;

            // Windows allocates the output, and may have some when the step fails.
            output = [];
            if (result.Data != null)
            {
                output = new ReadOnlySpan<byte>(result.Data, checked((int)result.Length)).ToArray();
                _ = Secur32.FreeContextBuffer(result.Data);
            }

            return status;
        }
    }

    /// <summary>What a step asks for with <see cref="WindowsStatus.CompleteNeeded"/>.</summary>
    internal static uint CompleteAuthToken(SafeContextHandle context)
    {
        using var lease = context.Use();
        byte dummy = 0;
        var buffer = new SecBuffer { Type = TokenBuffer, Data = &dummy };
        var description = new SecBufferDescription { Count = 1, Buffers = &buffer };
        return Secur32.CompleteAuthToken(lease.Pointer, &description);
    }

    /// <summary>Encrypts the data parts in place, and fills the parts for the token and the padding.</summary>
    internal static uint Encrypt(
        SafeContextHandle context,
        Span<byte> storage,
        ReadOnlySpan<BufferPart> parts,
        out int tokenLength,
        out int paddingLength)
    {
        using var lease = context.Use();
        var buffers = stackalloc SecBuffer[parts.Length];
        byte dummy = 0;
        tokenLength = 0;
        paddingLength = 0;
        fixed (byte* start = storage)
        {
            Lay(storage, start, &dummy, parts, buffers);
            var description = new SecBufferDescription { Count = (uint)parts.Length, Buffers = buffers };
            var status = Secur32.EncryptMessage(lease.Pointer, 0, &description, 0);
            for (var i = 0; i < parts.Length; i++)
            {
                if (parts[i].Type == TokenBuffer)
                {
                    tokenLength = checked((int)buffers[i].Length);
                }
                else if (parts[i].Type == PaddingBuffer)
                {
                    paddingLength = checked((int)buffers[i].Length);
                }
            }

            return status;
        }
    }

    /// <summary>Decrypts in place, and tells where in the storage the data is.</summary>
    internal static uint Decrypt(
        SafeContextHandle context, Span<byte> storage, ReadOnlySpan<BufferPart> parts, out Range data, out uint quality)
    {
        using var lease = context.Use();
        var buffers = stackalloc SecBuffer[parts.Length];
        byte dummy = 0;
        uint protection = 0;
        data = default;
        fixed (byte* start = storage)
        {
            Lay(storage, start, &dummy, parts, buffers);
            var description = new SecBufferDescription { Count = (uint)parts.Length, Buffers = buffers };
            var status = Secur32.DecryptMessage(lease.Pointer, &description, 0, &protection);
            quality = protection;
            for (var i = 0; status == WindowsStatus.Ok && i < parts.Length; i++)
            {
                if (parts[i].Type == DataBuffer && buffers[i].Length != 0)
                {
                    var offset = (byte*)buffers[i].Data - start;
                    var length = (long)buffers[i].Length;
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

    /// <summary>Signs the start of the storage. The token goes after it.</summary>
    internal static uint MakeSignature(
        SafeContextHandle context, Span<byte> storage, int dataLength, out int tokenLength)
    {
        using var lease = context.Use();
        var buffers = stackalloc SecBuffer[2];
        byte dummy = 0;
        fixed (byte* start = storage)
        {
            Lay(storage, start, &dummy, SignatureParts(storage, dataLength), buffers);
            var description = new SecBufferDescription { Count = 2, Buffers = buffers };
            var status = Secur32.MakeSignature(lease.Pointer, 0, &description, 0);
            tokenLength = checked((int)buffers[1].Length);
            return status;
        }
    }

    /// <summary>Checks the token after the data in the storage.</summary>
    internal static uint VerifySignature(SafeContextHandle context, Span<byte> storage, int dataLength)
    {
        using var lease = context.Use();
        var buffers = stackalloc SecBuffer[2];
        byte dummy = 0;
        uint quality = 0;
        fixed (byte* start = storage)
        {
            Lay(storage, start, &dummy, SignatureParts(storage, dataLength), buffers);
            var description = new SecBufferDescription { Count = 2, Buffers = buffers };
            return Secur32.VerifySignature(lease.Pointer, &description, 0, &quality);
        }
    }

    internal static SecuritySizes QuerySizes(SafeContextHandle context)
    {
        using var lease = context.Use();
        ContextSizes sizes = default;
        Check("QueryContextAttributes", Secur32.QueryContextAttributesW(lease.Pointer, SizesAttribute, &sizes));
        return new SecuritySizes(
            checked((int)sizes.MaxSignature), checked((int)sizes.SecurityTrailer), checked((int)sizes.BlockSize));
    }

    internal static byte[] QuerySessionKey(SafeContextHandle context)
    {
        using var lease = context.Use();
        ContextSessionKey key = default;
        Check("QueryContextAttributes", Secur32.QueryContextAttributesW(lease.Pointer, SessionKeyAttribute, &key));
        var native = new Span<byte>(key.Key, checked((int)key.Length));
        var copy = native.ToArray();
        CryptographicOperations.ZeroMemory(native);
        _ = Secur32.FreeContextBuffer(key.Key);
        return copy;
    }

    /// <summary>The name of the package that SPNEGO chose.</summary>
    internal static string QueryNegotiatedPackage(SafeContextHandle context)
    {
        using var lease = context.Use();
        ContextNegotiationInfo info = default;
        Check(
            "QueryContextAttributes",
            Secur32.QueryContextAttributesW(lease.Pointer, NegotiationInfoAttribute, &info));
        var name = new string(info.Package->Name);
        _ = Secur32.FreeContextBuffer(info.Package);
        return name;
    }

    private static BufferPart[] SignatureParts(ReadOnlySpan<byte> storage, int dataLength) =>
        [new(DataBuffer, dataLength), new(TokenBuffer, storage.Length - dataLength)];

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
                Length = (uint)length,
                Type = parts[i].Type,
                Data = length == 0 ? dummy : start + offset,
            };
            offset += length;
        }
    }

    private static void Check(string call, uint status)
    {
        if (status != WindowsStatus.Ok)
        {
            throw WindowsStatus.CallFailed(call, status);
        }
    }

    private static SecurityContextException NoCurrentUser(string reason) => new(
        SecurityError.LogonDenied,
        $"the current user has no credentials to use: {reason} (0x{WindowsStatus.NoCredentials:X8})",
        WindowsStatus.NoCredentials);
}
