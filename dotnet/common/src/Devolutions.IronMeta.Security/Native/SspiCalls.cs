using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using Devolutions.Sspi;

namespace Devolutions.IronMeta.Security.Native;

/// <summary>A piece of a message to protect or to check: one <c>SecBuffer</c>.</summary>
/// <param name="Type"><see cref="SspiCalls.DataBuffer"/> or another <c>SECBUFFER_</c> type, with its flags.</param>
/// <param name="Length">Its length, in the storage where it follows the previous one.</param>
internal readonly record struct BufferPart(uint Type, int Length);

/// <summary>The names for the NTLM messages, each null to leave it out.</summary>
/// <param name="Workstation">That of the client. The others are those of the server.</param>
internal readonly record struct NtlmNames(
    string? Workstation,
    string? NetBiosDomainName,
    string? NetBiosComputerName,
    string? DnsDomainName,
    string? DnsComputerName);

/// <summary>What the client of a Kerberos server asked for.</summary>
/// <param name="HasChannelBinding">Whether it sent a channel binding, checked only if the server gave its own.</param>
internal readonly record struct KerberosRequest(bool Integrity, bool Confidentiality, bool HasChannelBinding);

/// <summary>The calls of a native library, without a policy of their own.</summary>
internal static unsafe class SspiCalls
{
    internal const uint DataBuffer = 1;
    internal const uint TokenBuffer = 2;
    internal const uint PaddingBuffer = 9;
    internal const uint StreamBuffer = 10;

    /// <summary>
    /// Data that is authenticated but not encrypted (<c>SECBUFFER_READONLY_WITH_CHECKSUM</c>). Kerberos leaves data
    /// flagged as plain <c>SECBUFFER_READONLY</c> out of its checksum, so never use that one.
    /// </summary>
    internal const uint SignedDataBuffer = DataBuffer | 0x10000000;

    /// <summary><c>SECQOP_WRAP_NO_ENCRYPT</c>: the message was only signed.</summary>
    internal const uint NotEncrypted = 0x80000001;

    private const uint ChannelBindingsBuffer = 14;
    private const uint AuthIdentityVersion = 0x200;
    private const uint AuthIdentityUnicode = 2;
    private const uint NativeDataRepresentation = 0x10;
    private const uint KdcProxyAttribute = 3;
    private const uint KdcUrlAttribute = 501;
    private const uint KerberosServiceKeyAttribute = 502;
    private const uint NtlmNamesAttribute = 503;

    /// <summary><c>KDC_PROXY_SETTINGS_FLAGS_FORCEPROXY</c>. Without it, Windows only does what it would do otherwise.</summary>
    private const uint ForceKdcProxy = 1;
    private const uint SizesAttribute = 0;
    private const uint SessionKeyAttribute = 9;
    private const uint NegotiationInfoAttribute = 12;
    private const uint ClientPrincipalAttribute = 501;
    private const uint InitiatorRequestAttribute = 502;
    private const uint ClientPacAttribute = 503;
    private const uint NegotiationPackageAttribute = 0x80000081;
    internal const uint OutboundCredentials = 2;

    /// <summary>Registers an account. The native library copies it, and our copy is cleared.</summary>
    internal static SafeCredentialsHandle AcquireCredentials(
        SspiLibrary library,
        string package,
        string user,
        string domain,
        string password,
        string? packageList,
        Uri? kdcUrl)
    {
        // With a null at the end, so that the pointer to an empty one is not null, which is no password to Windows.
        var secret = new char[password.Length + 1];
        password.CopyTo(secret);
        var handle = new SafeCredentialsHandle(library);
        try
        {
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
                    PasswordLength = (uint)password.Length,
                    Flags = AuthIdentityUnicode,
                    PackageList = listPointer,
                    PackageListLength = (uint)(packageList?.Length ?? 0),
                };
                Check(
                    "AcquireCredentialsHandle",
                    handle.Library.AcquireCredentials(
                        (ushort*)packagePointer, library.AccountUse, &identity, handle.Pointer));
            }

            if (kdcUrl is not null)
            {
                fixed (char* url = kdcUrl.AbsoluteUri)
                {
                    var attribute = (ushort*)url;
                    Check(
                        "SetCredentialsAttributes",
                        handle.Library.SetCredentialsAttributes(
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

    /// <summary>Adds a key of the service to the credentials of a Kerberos server. The library copies it.</summary>
    internal static void AddKerberosServiceKey(
        SafeCredentialsHandle credentials, string servicePrincipalName, ReadOnlySpan<byte> key)
    {
        using var lease = credentials.Use();
        fixed (char* name = servicePrincipalName)
        fixed (byte* keyPointer = key)
        {
            var attribute = new ServiceKey { Name = name, Key = keyPointer, KeyLength = (uint)key.Length };
            Check(
                "SetCredentialsAttributes",
                credentials.Library.SetCredentialsAttributes(
                    lease.Pointer, KerberosServiceKeyAttribute, &attribute, (uint)sizeof(ServiceKey)));
        }
    }

    internal static void SetNtlmNames(SafeCredentialsHandle credentials, NtlmNames names)
    {
        if (names == default)
        {
            return;
        }

        ReadOnlySpan<string?> all =
        [
            names.Workstation,
            names.NetBiosDomainName,
            names.NetBiosComputerName,
            names.DnsDomainName,
            names.DnsComputerName,
        ];
        foreach (var name in all)
        {
            if (name is not null && name.Contains('\0', StringComparison.Ordinal))
            {
                throw new ArgumentException("a name has a null character", nameof(names));
            }
        }

        using var lease = credentials.Use();
        fixed (char* workstation = names.Workstation,
            netBiosDomain = names.NetBiosDomainName,
            netBiosComputer = names.NetBiosComputerName,
            dnsDomain = names.DnsDomainName,
            dnsComputer = names.DnsComputerName)
        {
            var attribute = new NativeNtlmNames
            {
                Workstation = workstation,
                NetBiosDomainName = netBiosDomain,
                NetBiosComputerName = netBiosComputer,
                DnsDomainName = dnsDomain,
                DnsComputerName = dnsComputer,
            };
            Check(
                "SetCredentialsAttributes",
                credentials.Library.SetCredentialsAttributes(
                    lease.Pointer, NtlmNamesAttribute, &attribute, (uint)sizeof(NativeNtlmNames)));
        }
    }

    /// <summary>
    /// Windows asks this KDC proxy, named <c>host:port:path</c>, for the tickets of the credentials, and no KDC itself.
    /// </summary>
    internal static void SetKdcProxy(SafeCredentialsHandle credentials, string proxy)
    {
        // The name follows the structure.
        var length = checked((ushort)(proxy.Length * sizeof(char)));
        var buffer = new byte[sizeof(KdcProxySettings) + length];
        proxy.CopyTo(MemoryMarshal.Cast<byte, char>(buffer.AsSpan(sizeof(KdcProxySettings))));
        MemoryMarshal.Write(
            buffer,
            new KdcProxySettings
            {
                Version = 1,
                Flags = ForceKdcProxy,
                ProxyOffset = (ushort)sizeof(KdcProxySettings),
                ProxyLength = length,
            });
        using var lease = credentials.Use();
        fixed (byte* pointer = buffer)
        {
            Check(
                "SetCredentialsAttributes",
                credentials.Library.SetCredentialsAttributes(
                    lease.Pointer, KdcProxyAttribute, pointer, (uint)buffer.Length));
        }
    }

    private static SecurityContextException NoCurrentUser(string reason) => new(
        SecurityError.LogonDenied,
        $"the current user has no credentials to use: {reason} (0x{SspiStatus.NoCredentials:X8})",
        SspiStatus.NoCredentials);

    /// <summary>The credentials that Windows keeps for the user of this thread.</summary>
    [SupportedOSPlatform("windows")]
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

        var handle = new SafeCredentialsHandle(SspiLibrary.Windows);
        try
        {
            fixed (char* packagePointer = package, listPointer = packageList)
            {
                // Without a user: only the list counts.
                var identity = new AuthIdentityEx
                {
                    Version = AuthIdentityVersion,
                    Length = (uint)sizeof(AuthIdentityEx),
                    Flags = AuthIdentityUnicode,
                    PackageList = listPointer,
                    PackageListLength = (uint)(packageList?.Length ?? 0),
                };
                var status = handle.Library.AcquireCredentials(
                    (ushort*)packagePointer,
                    OutboundCredentials,
                    packageList is null ? null : &identity,
                    handle.Pointer);
                if (status == SspiStatus.NoCredentials)
                {
                    throw NoCurrentUser("Windows has none for this logon, as when it came over the network");
                }

                Check("AcquireCredentialsHandle", status);
            }

            if (kdcProxy is not null)
            {
                SetKdcProxy(handle, kdcProxy);
            }

            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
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
        out byte[] output,
        out uint attributes) =>
        Step(
            isServer: false,
            credentials,
            context,
            targetName,
            requirements,
            token,
            channelBindings,
            out output,
            out attributes);

    /// <summary>One step of the server.</summary>
    internal static uint Accept(
        SafeCredentialsHandle credentials,
        SafeContextHandle context,
        uint requirements,
        ReadOnlySpan<byte> token,
        byte[]? channelBindings,
        out byte[] output) =>
        Step(isServer: true, credentials, context, null, requirements, token, channelBindings, out output, out _);

    /// <summary>Verifies the client's answer, after <see cref="Accept"/> returned that this is needed.</summary>
    internal static uint CompleteAuthToken(SafeContextHandle context)
    {
        using var lease = context.Use();
        byte dummy = 0;
        var buffer = new SecBuffer { cb_buffer = 0, buffer_type = TokenBuffer, pv_buffer = &dummy };
        var description = new SecBufferDesc { ul_version = 0, c_buffers = 1, p_buffers = &buffer };
        return context.Library.CompleteAuthToken(lease.Pointer, &description);
    }

    /// <summary>
    /// <c>EncryptMessage</c> over consecutive parts of <paramref name="storage"/>, in place. <paramref name="tokenLength"/>
    /// receives the length of the token part, which may be shorter than the room it was given.
    /// </summary>
    internal static uint Encrypt(
        SafeContextHandle context, Span<byte> storage, ReadOnlySpan<BufferPart> parts, out int tokenLength) =>
        Encrypt(context, storage, parts, out tokenLength, out _);

    /// <summary>The same, also with the length of the padding part.</summary>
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
        fixed (byte* start = storage)
        {
            Lay(storage, start, &dummy, parts, buffers);
            var description = new SecBufferDesc { ul_version = 0, c_buffers = (uint)parts.Length, p_buffers = buffers };
            var status = context.Library.Encrypt(lease.Pointer, &description);
            tokenLength = 0;
            paddingLength = 0;
            for (var i = 0; i < parts.Length; i++)
            {
                if (parts[i].Type == TokenBuffer)
                {
                    tokenLength = checked((int)buffers[i].cb_buffer);
                }
                else if (parts[i].Type == PaddingBuffer)
                {
                    paddingLength = checked((int)buffers[i].cb_buffer);
                }
            }

            return status;
        }
    }

    /// <summary>
    /// <c>DecryptMessage</c> over consecutive parts of <paramref name="storage"/>, in place. The writable data part may
    /// move within the storage: <paramref name="data"/> tells where it is afterwards. <paramref name="quality"/> may be
    /// <see cref="NotEncrypted"/>.
    /// </summary>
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
            var description = new SecBufferDesc { ul_version = 0, c_buffers = (uint)parts.Length, p_buffers = buffers };
            var status = context.Library.Decrypt(lease.Pointer, &description, &protection);
            quality = protection;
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

    /// <summary><c>MakeSignature</c> of the data part, into the token part.</summary>
    internal static uint MakeSignature(
        SafeContextHandle context, Span<byte> storage, int dataLength, out int tokenLength)
    {
        using var lease = context.Use();
        var buffers = stackalloc SecBuffer[2];
        byte dummy = 0;
        fixed (byte* start = storage)
        {
            Lay(
                storage,
                start,
                &dummy,
                [new(DataBuffer, dataLength), new(TokenBuffer, storage.Length - dataLength)],
                buffers);
            var description = new SecBufferDesc { ul_version = 0, c_buffers = 2, p_buffers = buffers };
            var status = context.Library.MakeSignature(lease.Pointer, &description);
            tokenLength = checked((int)buffers[1].cb_buffer);
            return status;
        }
    }

    /// <summary><c>VerifySignature</c> of data followed by its token.</summary>
    internal static uint VerifySignature(SafeContextHandle context, Span<byte> storage, int dataLength)
    {
        using var lease = context.Use();
        var buffers = stackalloc SecBuffer[2];
        byte dummy = 0;
        uint quality = 0;
        fixed (byte* start = storage)
        {
            Lay(
                storage,
                start,
                &dummy,
                [new(DataBuffer, dataLength), new(TokenBuffer, storage.Length - dataLength)],
                buffers);
            var description = new SecBufferDesc { ul_version = 0, c_buffers = 2, p_buffers = buffers };
            return context.Library.VerifySignature(lease.Pointer, &description, &quality);
        }
    }

    internal static SecuritySizes QuerySizes(SafeContextHandle context)
    {
        using var lease = context.Use();
        ContextSizes sizes = default;
        Check("QueryContextAttributes", context.Library.QueryContextAttributes(lease.Pointer, SizesAttribute, &sizes));
        return new SecuritySizes(
            checked((int)sizes.MaxSignature), checked((int)sizes.SecurityTrailer), checked((int)sizes.BlockSize));
    }

    internal static byte[] QuerySessionKey(SafeContextHandle context)
    {
        using var lease = context.Use();
        ContextSessionKey key = default;
        Check("QueryContextAttributes", context.Library.QueryContextAttributes(lease.Pointer, SessionKeyAttribute, &key));
        var native = new Span<byte>(key.Key, checked((int)key.Length));
        var copy = native.ToArray();
        CryptographicOperations.ZeroMemory(native);
        _ = context.Library.FreeContextBuffer(key.Key);
        return copy;
    }

    /// <summary>The client of a Kerberos server, as its ticket names it.</summary>
    internal static string QueryClientPrincipal(SafeContextHandle context)
    {
        using var lease = context.Use();
        char* name = null;
        Check(
            "QueryContextAttributes",
            context.Library.QueryContextAttributes(lease.Pointer, ClientPrincipalAttribute, &name));
        var copy = new string(name);
        _ = context.Library.FreeContextBuffer(name);
        return copy;
    }

    /// <summary>The PAC of the client's ticket, which the library has checked; null when the ticket has none.</summary>
    /// <exception cref="SecurityContextException">The PAC failed a check.</exception>
    internal static byte[]? QueryClientPac(SafeContextHandle context)
    {
        using var lease = context.Use();

        // The layout is the same.
        ContextSessionKey pac = default;
        var status = context.Library.QueryContextAttributes(lease.Pointer, ClientPacAttribute, &pac);
        if (status == SspiStatus.InvalidToken)
        {
            throw new SecurityContextException(
                SecurityError.InvalidToken, "the PAC of the client's ticket failed a check", status);
        }

        Check("QueryContextAttributes", status);
        if (pac.Key is null)
        {
            return null;
        }

        try
        {
            return new ReadOnlySpan<byte>(pac.Key, checked((int)pac.Length)).ToArray();
        }
        finally
        {
            _ = context.Library.FreeContextBuffer(pac.Key);
        }
    }

    /// <summary>What the client of a Kerberos server asked for; null when it did not tell.</summary>
    internal static KerberosRequest? QueryKerberosRequest(SafeContextHandle context)
    {
        using var lease = context.Use();
        InitiatorRequest request = default;
        var status = context.Library.QueryContextAttributes(lease.Pointer, InitiatorRequestAttribute, &request);
        if (status == SspiStatus.UnsupportedFunction)
        {
            return null;
        }

        Check("QueryContextAttributes", status);
        return new KerberosRequest(request.Integrity != 0, request.Confidentiality != 0, request.ChannelBindings != 0);
    }

    /// <summary>The name of the mechanism that SPNEGO chose.</summary>
    internal static string QueryNegotiatedPackage(SafeContextHandle context)
    {
        using var lease = context.Use();
        SecPkgInfoW* info = null;
        Check(
            "QueryContextAttributes",
            context.Library.QueryContextAttributes(lease.Pointer, NegotiationPackageAttribute, &info));
        var name = new string((char*)info->name);
        _ = context.Library.FreeContextBuffer(info);
        return name;
    }

    /// <summary>The same, from Windows, which has another attribute for it.</summary>
    internal static string QueryNegotiationInfo(SafeContextHandle context)
    {
        using var lease = context.Use();
        NegotiationInfo info = default;
        Check(
            "QueryContextAttributes",
            context.Library.QueryContextAttributes(lease.Pointer, NegotiationInfoAttribute, &info));
        var name = new string((char*)info.Package->name);
        _ = context.Library.FreeContextBuffer(info.Package);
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
        out byte[] output,
        out uint attributes)
    {
        var library = context.Library;
        using var credentialsLease = credentials.Use();
        using var contextLease = context.Use();
        byte dummy = 0;
        var input = stackalloc SecBuffer[2];
        var inputCount = 0u;
        SecBuffer result = new() { buffer_type = TokenBuffer };
        var outputDescription = new SecBufferDesc { ul_version = 0, c_buffers = 1, p_buffers = &result };
        uint granted = 0;
        fixed (byte* tokenPointer = token, bindingsPointer = channelBindings)
        fixed (char* targetPointer = targetName)
        {
            if (!token.IsEmpty || library.TakesEmptyContext)
            {
                input[inputCount++] = new SecBuffer
                {
                    cb_buffer = (uint)token.Length,
                    buffer_type = TokenBuffer,
                    pv_buffer = token.IsEmpty ? &dummy : tokenPointer,
                };
            }

            if (channelBindings is not null)
            {
                input[inputCount++] = new SecBuffer
                {
                    cb_buffer = (uint)channelBindings.Length,
                    buffer_type = ChannelBindingsBuffer,
                    pv_buffer = bindingsPointer,
                };
            }

            var inputDescription = new SecBufferDesc { ul_version = 0, c_buffers = inputCount, p_buffers = input };
            var oldContext = token.IsEmpty && !library.TakesEmptyContext ? null : contextLease.Pointer;
            var status = isServer
                ? library.Accept(
                    credentialsLease.Pointer,
                    oldContext,
                    &inputDescription,
                    requirements,
                    NativeDataRepresentation,
                    contextLease.Pointer,
                    &outputDescription,
                    &granted)
                : library.Initialize(
                    credentialsLease.Pointer,
                    oldContext,
                    (ushort*)targetPointer,
                    requirements,
                    NativeDataRepresentation,
                    inputCount == 0 ? null : &inputDescription,
                    contextLease.Pointer,
                    &outputDescription,
                    &granted);
            attributes = granted;

            // The library allocates the output, also when the step fails.
            output = [];
            if (result.pv_buffer != null)
            {
                output = new ReadOnlySpan<byte>(result.pv_buffer, checked((int)result.cb_buffer)).ToArray();
                _ = context.Library.FreeContextBuffer(result.pv_buffer);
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
    private struct KdcProxySettings
    {
        internal uint Version;
        internal uint Flags;
        internal ushort ProxyOffset;
        internal ushort ProxyLength;
        internal ushort ClientCertificateOffset;
        internal ushort ClientCertificateLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceKey
    {
        internal char* Name;
        internal byte* Key;
        internal uint KeyLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeNtlmNames
    {
        internal char* Workstation;
        internal char* NetBiosDomainName;
        internal char* NetBiosComputerName;
        internal char* DnsDomainName;
        internal char* DnsComputerName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct InitiatorRequest
    {
        internal uint Integrity;
        internal uint Confidentiality;
        internal uint ChannelBindings;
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
    private struct NegotiationInfo
    {
        internal SecPkgInfoW* Package;
        internal uint State;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ContextSessionKey
    {
        internal uint Length;
        internal byte* Key;
    }
}
