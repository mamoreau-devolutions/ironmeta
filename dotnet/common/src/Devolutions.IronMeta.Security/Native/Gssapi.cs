using System.Runtime.InteropServices;
using System.Text;

namespace Devolutions.IronMeta.Security.Native;

/// <summary>
/// The GSSAPI of the system (RFC 2744), with the extensions that MIT Kerberos and Heimdal share: looked for when it is first
/// needed, as it need not be installed.
/// </summary>
internal static unsafe class Gssapi
{
    internal const uint Complete = 0;
    internal const uint ContinueNeeded = 1;

    internal const uint BadBindings = 4 << 16;
    internal const uint BadSignature = 6 << 16;
    internal const uint NoCredentials = 7 << 16;
    internal const uint DefectiveToken = 9 << 16;
    internal const uint DefectiveCredentials = 10 << 16;
    internal const uint CredentialsExpired = 11 << 16;

    internal const uint Delegate = 0x1;
    internal const uint Mutual = 0x2;
    internal const uint Replay = 0x4;
    internal const uint Sequence = 0x8;
    internal const uint Confidentiality = 0x10;
    internal const uint Integrity = 0x20;
    internal const uint DceStyle = 0x1000;

    private const uint ErrorMask = 0xFFFF0000;

    /// <summary>1.2.840.113554.1.2.2</summary>
    private static ReadOnlySpan<byte> KerberosOid => [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];

    /// <summary>1.3.6.1.5.5.2</summary>
    private static ReadOnlySpan<byte> SpnegoOid => [0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];

    /// <summary>1.2.840.113554.1.2.1.4: <c>service@host</c>, whose realm comes from the host.</summary>
    private static ReadOnlySpan<byte> HostBasedServiceOid => [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x01, 0x04];

    /// <summary>1.2.840.113554.1.2.2.1: a Kerberos name as it is.</summary>
    private static ReadOnlySpan<byte> PrincipalOid => [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x01];

    /// <summary>1.2.840.113554.1.2.2.5.5, <c>GSS_C_INQ_SSPI_SESSION_KEY</c></summary>
    private static ReadOnlySpan<byte> SessionKeyOid => [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x05, 0x05];

    /// <summary>1.2.752.43.13.29, <c>GSS_KRB5_CRED_NO_CI_FLAGS_X</c></summary>
    private static ReadOnlySpan<byte> NoProtectionFlagsOid => [0x2A, 0x85, 0x70, 0x2B, 0x0D, 0x1D];

    private static readonly Lazy<Library> s_library = new(() => new Library());

    /// <summary>Loads the library, or throws <see cref="PlatformNotSupportedException"/>.</summary>
    internal static void Load() => _ = s_library.Value;

    /// <summary>The default ticket, for Kerberos alone also with Negotiate, and the name of the service.</summary>
    internal static uint Prepare(GssapiHandle handle, bool negotiate, bool isProtected, string targetName, out uint minor)
    {
        using var use = handle.Use();
        var library = s_library.Value;
        fixed (byte* kerberosBytes = KerberosOid, spnegoBytes = SpnegoOid, flagsBytes = NoProtectionFlagsOid)
        {
            var kerberos = new Oid(kerberosBytes, KerberosOid.Length);
            var spnego = new Oid(spnegoBytes, SpnegoOid.Length);
            var mechanisms = new OidSet { Count = 1, Elements = negotiate ? &spnego : &kerberos };
            uint code;
            var major = library.AcquireCredential(
                &code, 0, 0, &mechanisms, Initiate, &use.State->Credential, null, null);
            if (IsError(major))
            {
                minor = code;
                return major;
            }

            if (negotiate)
            {
                var offered = new OidSet { Count = 1, Elements = &kerberos };
                major = library.SetNegotiatedMechanisms(&code, use.State->Credential, &offered);
                if (IsError(major))
                {
                    minor = code;
                    return major;
                }
            }

            if (!isProtected && library.SetCredentialOption is not null)
            {
                // Otherwise the login says that it wants signing and encryption, which Windows refuses inside of TLS. A library
                // without this option does not.
                var option = new Oid(flagsBytes, NoProtectionFlagsOid.Length);
                var empty = default(GssBuffer);
                library.SetCredentialOption(&code, &use.State->Credential, &option, &empty);
            }

            major = ImportName(library, use.State, targetName, &code);
            minor = code;
            return major;
        }
    }

    private static uint ImportName(Library library, GssapiHandle.Pointers* state, string targetName, uint* minor)
    {
        // With only a service and a host, the library may find the realm of the host.
        var slash = targetName.IndexOf('/');
        var isHostBased = slash > 0 && targetName.IndexOfAny(['/', '@'], slash + 1) < 0;
        var name = Encoding.UTF8.GetBytes(
            isHostBased ? $"{targetName.AsSpan(0, slash)}@{targetName.AsSpan(slash + 1)}" : targetName);
        var type = isHostBased ? HostBasedServiceOid : PrincipalOid;
        fixed (byte* nameBytes = name, typeBytes = type)
        {
            var buffer = new GssBuffer(nameBytes, name.Length);
            var oid = new Oid(typeBytes, type.Length);
            return library.ImportName(minor, &buffer, &oid, &state->Name);
        }
    }

    internal static uint Step(
        GssapiHandle handle,
        bool negotiate,
        uint flags,
        ReadOnlySpan<byte> channelBinding,
        ReadOnlySpan<byte> token,
        out byte[] output,
        out uint grantedFlags,
        out uint minor)
    {
        using var use = handle.Use();
        var library = s_library.Value;
        var mechanism = negotiate ? SpnegoOid : KerberosOid;
        fixed (byte* mechanismBytes = mechanism, tokenBytes = token, bindingBytes = channelBinding)
        {
            var oid = new Oid(mechanismBytes, mechanism.Length);
            var input = new GssBuffer(tokenBytes, token.Length);
            var bindings = new GssChannelBindings { ApplicationData = new GssBuffer(bindingBytes, channelBinding.Length) };
            var result = default(GssBuffer);
            uint code, granted = 0;
            var major = library.InitializeSecurityContext(
                &code,
                use.State->Credential,
                &use.State->Context,
                use.State->Name,
                &oid,
                flags,
                0,
                channelBinding.IsEmpty ? null : &bindings,
                &input,
                null,
                &result,
                &granted,
                null);
            output = Take(library, ref result);
            grantedFlags = granted;
            minor = code;
            return major;
        }
    }

    internal static uint Wrap(GssapiHandle handle, ReadOnlySpan<byte> data, out byte[] token, out bool encrypted, out uint minor)
    {
        using var use = handle.Use();
        var library = s_library.Value;
        fixed (byte* bytes = data)
        {
            var input = new GssBuffer(bytes, data.Length);
            var result = default(GssBuffer);
            uint code;
            int confidential = 0;
            var major = library.Wrap(&code, use.State->Context, 1, 0, &input, &confidential, &result);
            token = Take(library, ref result);
            encrypted = confidential != 0;
            minor = code;
            return major;
        }
    }

    internal static uint Unwrap(GssapiHandle handle, ReadOnlySpan<byte> token, out byte[] data, out bool encrypted, out uint minor)
    {
        using var use = handle.Use();
        var library = s_library.Value;
        fixed (byte* bytes = token)
        {
            var input = new GssBuffer(bytes, token.Length);
            var result = default(GssBuffer);
            uint code;
            int confidential = 0;
            var major = library.Unwrap(&code, use.State->Context, &input, &result, &confidential, null);
            data = Take(library, ref result);
            encrypted = confidential != 0;
            minor = code;
            return major;
        }
    }

    internal static uint Sign(GssapiHandle handle, ReadOnlySpan<byte> data, out byte[] token, out uint minor)
    {
        using var use = handle.Use();
        var library = s_library.Value;
        fixed (byte* bytes = data)
        {
            var input = new GssBuffer(bytes, data.Length);
            var result = default(GssBuffer);
            uint code;
            var major = library.GetMic(&code, use.State->Context, 0, &input, &result);
            token = Take(library, ref result);
            minor = code;
            return major;
        }
    }

    internal static uint Verify(GssapiHandle handle, ReadOnlySpan<byte> data, ReadOnlySpan<byte> token, out uint minor)
    {
        using var use = handle.Use();
        fixed (byte* bytes = data, tokenBytes = token)
        {
            var input = new GssBuffer(bytes, data.Length);
            var signature = new GssBuffer(tokenBytes, token.Length);
            uint code;
            var major = s_library.Value.VerifyMic(&code, use.State->Context, &input, &signature, null);
            minor = code;
            return major;
        }
    }

    /// <summary>The length of the token of <see cref="Seal"/>.</summary>
    internal static uint GetSealLength(GssapiHandle handle, out int length, out uint minor)
    {
        using var use = handle.Use();
        var library = s_library.Value;
        length = 0;
        minor = 0;
        if (library.WrapIovLength is null)
        {
            return Complete;
        }

        var buffers = stackalloc GssIov[2];
        buffers[0].Type = GssIov.Header;
        buffers[1].Type = GssIov.Data;
        uint code;
        var major = library.WrapIovLength(&code, use.State->Context, 1, 0, null, buffers, 2);
        length = (int)buffers[0].Buffer.Length;
        minor = code;
        return major;
    }

    /// <summary>Encrypts the data in place. The token, which then precedes it, also covers what is around it.</summary>
    internal static uint Seal(
        GssapiHandle handle,
        ReadOnlySpan<byte> prefix,
        Span<byte> data,
        ReadOnlySpan<byte> suffix,
        Span<byte> token,
        out bool encrypted,
        out uint minor)
    {
        using var use = handle.Use();
        fixed (byte* prefixBytes = prefix, dataBytes = data, suffixBytes = suffix, tokenBytes = token)
        {
            var buffers = stackalloc GssIov[4];
            Describe(buffers, tokenBytes, token.Length, prefixBytes, prefix.Length, dataBytes, data.Length, suffixBytes, suffix.Length);
            uint code;
            int confidential = 0;
            var major = s_library.Value.WrapIov(&code, use.State->Context, 1, 0, &confidential, buffers, 4);
            encrypted = confidential != 0;
            minor = code;
            return major;
        }
    }

    /// <summary>The opposite of <see cref="Seal"/>.</summary>
    internal static uint Unseal(
        GssapiHandle handle,
        ReadOnlySpan<byte> prefix,
        Span<byte> data,
        ReadOnlySpan<byte> suffix,
        Span<byte> token,
        out bool encrypted,
        out uint minor)
    {
        using var use = handle.Use();
        fixed (byte* prefixBytes = prefix, dataBytes = data, suffixBytes = suffix, tokenBytes = token)
        {
            var buffers = stackalloc GssIov[4];
            Describe(buffers, tokenBytes, token.Length, prefixBytes, prefix.Length, dataBytes, data.Length, suffixBytes, suffix.Length);
            uint code;
            int confidential = 0;
            var major = s_library.Value.UnwrapIov(&code, use.State->Context, &confidential, null, buffers, 4);
            encrypted = confidential != 0;
            minor = code;
            return major;
        }
    }

    internal static bool CanSeal => s_library.Value is { WrapIov: not null, UnwrapIov: not null, WrapIovLength: not null };

    internal static uint GetSessionKey(GssapiHandle handle, out byte[] key, out uint minor)
    {
        using var use = handle.Use();
        var library = s_library.Value;
        fixed (byte* oidBytes = SessionKeyOid)
        {
            var oid = new Oid(oidBytes, SessionKeyOid.Length);
            GssBufferSet* set = null;
            uint code, ignored;
            var major = library.InquireSecurityContextByOid(&code, use.State->Context, &oid, &set);
            key = IsError(major) || set is null || set->Count == 0 ? [] : set->Elements[0].AsSpan().ToArray();
            if (set is not null)
            {
                for (nuint index = 0; index < set->Count; index++)
                {
                    set->Elements[index].AsSpan().Clear();
                }

                library.ReleaseBufferSet(&ignored, &set);
            }

            minor = code;
            return major;
        }
    }

    internal static bool IsError(uint major) => (major & ErrorMask) != 0;

    /// <summary>What the library says of a failure.</summary>
    internal static string Describe(uint major, uint minor)
    {
        var library = s_library.Value;
        var text = minor == 0 ? "" : Get(minor, MechanismCode);
        return text.Length > 0 ? text : Get(major, GssCode);

        string Get(uint code, int type)
        {
            fixed (byte* oidBytes = KerberosOid)
            {
                var oid = new Oid(oidBytes, KerberosOid.Length);
                var result = default(GssBuffer);
                uint ignored, more = 0;
                var status = library.DisplayStatus(&ignored, code, type, type == MechanismCode ? &oid : null, &more, &result);
                var bytes = Take(library, ref result);
                return IsError(status) ? "" : Encoding.UTF8.GetString(bytes);
            }
        }
    }

    internal static void Free(GssapiHandle.Pointers* state)
    {
        var library = s_library.Value;
        uint ignored;
        if (state->Context != 0)
        {
            library.DeleteSecurityContext(&ignored, &state->Context, null);
        }

        if (state->Name != 0)
        {
            library.ReleaseName(&ignored, &state->Name);
        }

        if (state->Credential != 0)
        {
            library.ReleaseCredential(&ignored, &state->Credential);
        }
    }

    private static void Describe(
        GssIov* buffers, byte* token, int tokenLength, byte* prefix, int prefixLength, byte* data, int dataLength, byte* suffix, int suffixLength)
    {
        buffers[0] = new GssIov { Type = GssIov.Header, Buffer = new GssBuffer(token, tokenLength) };
        buffers[1] = new GssIov { Type = GssIov.SignOnly, Buffer = new GssBuffer(prefix, prefixLength) };
        buffers[2] = new GssIov { Type = GssIov.Data, Buffer = new GssBuffer(data, dataLength) };
        buffers[3] = new GssIov { Type = GssIov.SignOnly, Buffer = new GssBuffer(suffix, suffixLength) };
    }

    /// <summary>A copy of what the library allocated, which is cleared and freed.</summary>
    private static byte[] Take(Library library, ref GssBuffer buffer)
    {
        var bytes = buffer.AsSpan().ToArray();
        buffer.AsSpan().Clear();
        fixed (GssBuffer* pointer = &buffer)
        {
            uint ignored;
            library.ReleaseBuffer(&ignored, pointer);
        }

        return bytes;
    }

    private const int Initiate = 1;
    private const int GssCode = 1;
    private const int MechanismCode = 2;

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct Oid(byte* elements, int length)
    {
        private readonly uint _length = (uint)length;
        private readonly byte* _elements = elements;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct OidSet
    {
        internal nuint Count;
        internal Oid* Elements;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct GssBuffer(byte* value, int length)
    {
        internal readonly nuint Length = (nuint)length;
        private readonly byte* _value = value;

        internal Span<byte> AsSpan() => new(_value, checked((int)Length));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct GssBufferSet
    {
        internal nuint Count;
        internal GssBuffer* Elements;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct GssChannelBindings
    {
        internal uint InitiatorType;
        internal GssBuffer Initiator;
        internal uint AcceptorType;
        internal GssBuffer Acceptor;
        internal GssBuffer ApplicationData;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct GssIov
    {
        internal const uint Data = 1;
        internal const uint Header = 2;
        internal const uint SignOnly = 11;

        internal uint Type;
        internal GssBuffer Buffer;
    }

    private sealed class Library
    {
        internal readonly delegate* unmanaged<uint*, nint, uint, OidSet*, int, nint*, OidSet**, uint*, uint> AcquireCredential;
        internal readonly delegate* unmanaged<uint*, nint, OidSet*, uint> SetNegotiatedMechanisms;
        internal readonly delegate* unmanaged<uint*, nint*, Oid*, GssBuffer*, uint> SetCredentialOption;
        internal readonly delegate* unmanaged<uint*, GssBuffer*, Oid*, nint*, uint> ImportName;
        internal readonly delegate* unmanaged<
            uint*, nint, nint*, nint, Oid*, uint, uint, GssChannelBindings*, GssBuffer*, Oid**, GssBuffer*, uint*, uint*, uint>
            InitializeSecurityContext;
        internal readonly delegate* unmanaged<uint*, nint, int, uint, GssBuffer*, int*, GssBuffer*, uint> Wrap;
        internal readonly delegate* unmanaged<uint*, nint, GssBuffer*, GssBuffer*, int*, uint*, uint> Unwrap;
        internal readonly delegate* unmanaged<uint*, nint, uint, GssBuffer*, GssBuffer*, uint> GetMic;
        internal readonly delegate* unmanaged<uint*, nint, GssBuffer*, GssBuffer*, uint*, uint> VerifyMic;
        internal readonly delegate* unmanaged<uint*, nint, int, uint, int*, GssIov*, int, uint> WrapIov;
        internal readonly delegate* unmanaged<uint*, nint, int, uint, int*, GssIov*, int, uint> WrapIovLength;
        internal readonly delegate* unmanaged<uint*, nint, int*, uint*, GssIov*, int, uint> UnwrapIov;
        internal readonly delegate* unmanaged<uint*, nint, Oid*, GssBufferSet**, uint> InquireSecurityContextByOid;
        internal readonly delegate* unmanaged<uint*, uint, int, Oid*, uint*, GssBuffer*, uint> DisplayStatus;
        internal readonly delegate* unmanaged<uint*, GssBuffer*, uint> ReleaseBuffer;
        internal readonly delegate* unmanaged<uint*, GssBufferSet**, uint> ReleaseBufferSet;
        internal readonly delegate* unmanaged<uint*, nint*, uint> ReleaseCredential;
        internal readonly delegate* unmanaged<uint*, nint*, uint> ReleaseName;
        internal readonly delegate* unmanaged<uint*, nint*, GssBuffer*, uint> DeleteSecurityContext;

        internal Library()
        {
            var name = OperatingSystem.IsMacOS() ? "/System/Library/Frameworks/GSS.framework/GSS" : "libgssapi_krb5.so.2";
            if (!NativeLibrary.TryLoad(name, out var library))
            {
                throw new PlatformNotSupportedException(
                    $"authenticating as the current user needs the Kerberos library of the system, {name}: install it");
            }

            nint Find(string function) => NativeLibrary.GetExport(library, function);
            nint FindOptional(string function) => NativeLibrary.TryGetExport(library, function, out var address) ? address : 0;

            AcquireCredential = (delegate* unmanaged<uint*, nint, uint, OidSet*, int, nint*, OidSet**, uint*, uint>)
                Find("gss_acquire_cred");
            SetNegotiatedMechanisms = (delegate* unmanaged<uint*, nint, OidSet*, uint>)Find("gss_set_neg_mechs");
            SetCredentialOption = (delegate* unmanaged<uint*, nint*, Oid*, GssBuffer*, uint>)FindOptional("gss_set_cred_option");
            ImportName = (delegate* unmanaged<uint*, GssBuffer*, Oid*, nint*, uint>)Find("gss_import_name");
            InitializeSecurityContext = (delegate* unmanaged<
                uint*, nint, nint*, nint, Oid*, uint, uint, GssChannelBindings*, GssBuffer*, Oid**, GssBuffer*, uint*, uint*, uint>)
                Find("gss_init_sec_context");
            Wrap = (delegate* unmanaged<uint*, nint, int, uint, GssBuffer*, int*, GssBuffer*, uint>)Find("gss_wrap");
            Unwrap = (delegate* unmanaged<uint*, nint, GssBuffer*, GssBuffer*, int*, uint*, uint>)Find("gss_unwrap");
            GetMic = (delegate* unmanaged<uint*, nint, uint, GssBuffer*, GssBuffer*, uint>)Find("gss_get_mic");
            VerifyMic = (delegate* unmanaged<uint*, nint, GssBuffer*, GssBuffer*, uint*, uint>)Find("gss_verify_mic");
            WrapIov = (delegate* unmanaged<uint*, nint, int, uint, int*, GssIov*, int, uint>)FindOptional("gss_wrap_iov");
            WrapIovLength =
                (delegate* unmanaged<uint*, nint, int, uint, int*, GssIov*, int, uint>)FindOptional("gss_wrap_iov_length");
            UnwrapIov = (delegate* unmanaged<uint*, nint, int*, uint*, GssIov*, int, uint>)FindOptional("gss_unwrap_iov");
            InquireSecurityContextByOid =
                (delegate* unmanaged<uint*, nint, Oid*, GssBufferSet**, uint>)Find("gss_inquire_sec_context_by_oid");
            DisplayStatus = (delegate* unmanaged<uint*, uint, int, Oid*, uint*, GssBuffer*, uint>)Find("gss_display_status");
            ReleaseBuffer = (delegate* unmanaged<uint*, GssBuffer*, uint>)Find("gss_release_buffer");
            ReleaseBufferSet = (delegate* unmanaged<uint*, GssBufferSet**, uint>)Find("gss_release_buffer_set");
            ReleaseCredential = (delegate* unmanaged<uint*, nint*, uint>)Find("gss_release_cred");
            ReleaseName = (delegate* unmanaged<uint*, nint*, uint>)Find("gss_release_name");
            DeleteSecurityContext = (delegate* unmanaged<uint*, nint*, GssBuffer*, uint>)Find("gss_delete_sec_context");
        }
    }
}

/// <summary>What the library holds for one exchange, freed after the last call that uses it.</summary>
internal sealed unsafe class GssapiHandle : SafeHandle
{
    internal GssapiHandle()
        : base(0, ownsHandle: true)
    {
        Gssapi.Load();
        SetHandle((nint)NativeMemory.AllocZeroed((nuint)sizeof(Pointers)));
    }

    public override bool IsInvalid => handle == 0;

    internal Usage Use() => new(this);

    protected override bool ReleaseHandle()
    {
        Gssapi.Free((Pointers*)handle);
        NativeMemory.Free((void*)handle);
        return true;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Pointers
    {
        internal nint Credential;
        internal nint Name;
        internal nint Context;
    }

    /// <summary>Keeps it from being freed.</summary>
    internal readonly ref struct Usage
    {
        private readonly GssapiHandle _handle;

        internal Usage(GssapiHandle handle)
        {
            var added = false;
            handle.DangerousAddRef(ref added);
            _handle = handle;
            State = (Pointers*)handle.handle;
        }

        internal readonly Pointers* State;

        public void Dispose() => _handle.DangerousRelease();
    }
}
