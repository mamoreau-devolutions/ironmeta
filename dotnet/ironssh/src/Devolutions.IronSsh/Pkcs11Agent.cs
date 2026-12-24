using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronSsh.Connector;

namespace Devolutions.IronSsh;

/// <summary>
/// Logs in with the RSA and ECDSA keys of a smart card or another token, through the PKCS#11 library of its maker. Use it as
/// <see cref="SshClientOptions.Agent"/>.
/// </summary>
public sealed unsafe class Pkcs11Agent : ISshAgent, IDisposable
{
    private const uint AlreadyLoggedIn = 0x100;
    private const uint AlreadyInitialized = 0x191;
    private const uint SerialSession = 4;
    private const uint LoginRequired = 4;
    private const uint ProtectedAuthenticationPath = 0x100;
    private const uint TokenInitialized = 0x400;
    private const uint User = 1;
    private const uint ContextSpecific = 2;
    private const uint PublicKeyClass = 2;
    private const uint PrivateKeyClass = 3;
    private const uint RsaKey = 0;
    private const uint EcKey = 3;
    private const uint Class = 0;
    private const uint Label = 3;
    private const uint KeyType = 0x100;
    private const uint Id = 0x102;
    private const uint CanSign = 0x108;
    private const uint Modulus = 0x120;
    private const uint PublicExponent = 0x122;
    private const uint EcParameters = 0x180;
    private const uint EcPoint = 0x181;
    private const uint AlwaysAuthenticate = 0x202;
    private const uint RsaPkcs = 1;
    private const uint Ecdsa = 0x1041;

    /// <summary>More than any attribute that is read here.</summary>
    private const int MaxAttribute = 64 * 1024;

    private const int MaxKeys = 1000;

    /// <summary>One operation at a time in a session.</summary>
    private readonly object _turn = new();

    private readonly byte* _functions;
    private readonly byte[]? _pin;
    private readonly List<Key> _keys = [];
    private readonly CULong _session;
    private bool _isClosed;

    /// <param name="functions">The function list of the library, which must stay loaded.</param>
    /// <param name="token">As for <see cref="OpenAsync"/>.</param>
    /// <param name="pin">As for <see cref="OpenAsync"/>.</param>
    internal Pkcs11Agent(byte* functions, string? token, string? pin)
    {
        // The version comes first, and only on Windows is there no space after it.
        _functions = functions + (OperatingSystem.IsWindows() ? 2 : sizeof(nint));
        var arguments = new InitializeArguments { Flags = new CULong(2) };
        var code = ((delegate* unmanaged[Cdecl]<InitializeArguments*, CULong>)Function(0))(&arguments);
        if (code.Value != AlreadyInitialized)
        {
            // Otherwise by another part of the process. For its sake, nothing here ends the use of the library either.
            Check("C_Initialize", code);
        }

        var (slot, flags) = FindToken(token);
        CULong session;
        Check("C_OpenSession", ((delegate* unmanaged[Cdecl]<CULong, CULong, void*, void*, CULong*, CULong>)Function(12))(
            slot, new CULong(SerialSession), null, null, &session));
        _session = session;
        _pin = pin == null ? null : Encoding.UTF8.GetBytes(pin);
        try
        {
            if ((flags & LoginRequired) != 0)
            {
                if (pin == null && (flags & ProtectedAuthenticationPath) == 0)
                {
                    throw Error("the token needs a PIN");
                }

                code = Login(User);
                if (code.Value != AlreadyLoggedIn)
                {
                    Check("C_Login", code);
                }
            }

            foreach (var handle in Find(PrivateKeyClass, null))
            {
                if (Describe(handle) is { } key)
                {
                    _keys.Add(key);
                }
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    /// <summary>
    /// Logs in to a token of <paramref name="library"/>, which stays loaded until the process ends. It runs in this process with
    /// all its rights: others must not be able to write to its path.
    /// </summary>
    /// <param name="library">The absolute path of the library.</param>
    /// <param name="token">The label of the token, required when there are several: the PIN never goes to another one.</param>
    /// <param name="pin">Without it, only a token that has its own way to ask for it works.</param>
    /// <param name="cancellationToken">Ends the wait, not the work of the library.</param>
    /// <exception cref="SshException">
    /// The library or the token cannot be used, or the PIN is wrong (<see cref="SshError.Agent"/>).
    /// </exception>
    public static Task<Pkcs11Agent> OpenAsync(
        string library, string? token = null, string? pin = null, CancellationToken cancellationToken = default)
    {
        if (!Path.IsPathFullyQualified(library))
        {
            // The search for it could find another one.
            throw new ArgumentException("The path of a PKCS#11 library must be absolute.", nameof(library));
        }

        return Task.Run(() => new Pkcs11Agent(Load(library), token, pin), CancellationToken.None).WaitAsync(cancellationToken);
    }

    public Task<IReadOnlyList<SshAgentIdentity>> GetIdentitiesAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<SshAgentIdentity>>([.. _keys.Select(key => key.Identity)]);

    /// <inheritdoc/>
    public Task<byte[]> SignAsync(
        byte[] publicKey, byte[] data, string algorithm, CancellationToken cancellationToken = default)
    {
        var key = _keys.Find(key => key.Identity.PublicKey.AsSpan().SequenceEqual(publicKey)) ?? throw Error("no such key");
        var hashName = KeyBlobs.GetHash(algorithm);
        var hash = KeyBlobs.HashData(hashName, data);
        if (key.IsRsa)
        {
            // The mechanism pads, but does not say which hash it is.
            byte last = hashName == HashAlgorithmName.SHA512 ? (byte)3 : (byte)1;
            var length = (byte)hash.Length;
            hash = [0x30, (byte)(17 + length), 0x30, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, last, 5, 0, 4, length, .. hash];
        }

        return Task.Run(() => KeyBlobs.Signature(algorithm, Sign(key, hash)), CancellationToken.None).WaitAsync(cancellationToken);
    }

    /// <summary>Closes the session: with the last one, the token forgets the login.</summary>
    public void Dispose()
    {
        lock (_turn)
        {
            if (!_isClosed)
            {
                _isClosed = true;
                ((delegate* unmanaged[Cdecl]<CULong, CULong>)Function(13))(_session);
                CryptographicOperations.ZeroMemory(_pin);
            }
        }
    }

    internal static byte* Load(string library)
    {
        try
        {
            var get = (delegate* unmanaged[Cdecl]<byte**, CULong>)NativeLibrary.GetExport(
                NativeLibrary.Load(library), "C_GetFunctionList");
            byte* list = null;
            Check("C_GetFunctionList", get(&list));
            return list != null ? list : throw Error("no PKCS#11 functions");
        }
        catch (Exception e) when (e is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException)
        {
            throw Error(e.Message, e);
        }
    }

    internal static void Check(string function, CULong code)
    {
        if (code.Value == 0)
        {
            return;
        }

        var reason = (ulong)code.Value switch
        {
            0xA0 => ", wrong PIN",
            0xA4 => ", the PIN is locked",
            0x32 or 0xE0 => ", the token was removed",
            _ => "",
        };
        throw Error($"PKCS#11: {function} failed with 0x{(ulong)code.Value:x}{reason}");
    }

    private static SshException Error(string message, Exception? inner = null) => new(SshError.Agent, message, inner);

    private static CULong Number(int value) => new((uint)value);

    private void* Function(int index)
    {
        var function = (void*)Marshal.ReadIntPtr((nint)_functions, index * sizeof(nint));
        return function != null ? function : throw Error($"the library lacks PKCS#11 function {index}");
    }

    private (CULong Slot, ulong Flags) FindToken(string? wanted)
    {
        var slots = stackalloc CULong[64];
        var count = Number(64);
        Check("C_GetSlotList", ((delegate* unmanaged[Cdecl]<byte, CULong*, CULong*, CULong>)Function(4))(1, slots, &count));
        var tokens = new List<(CULong Slot, ulong Flags, string Label)>();

        // More than the structure, and aligned for it. The label comes first, the flags after 96 bytes.
        var info = (byte*)NativeMemory.AlignedAlloc(512, 16);
        try
        {
            for (var i = 0; i < (int)Math.Min(count.Value, 64); i++)
            {
                NativeMemory.Clear(info, 512);
                if (((delegate* unmanaged[Cdecl]<CULong, void*, CULong>)Function(6))(slots[i], info).Value != 0)
                {
                    continue;
                }

                var label = Encoding.UTF8.GetString(info, 32).TrimEnd(' ', '\0');
                ulong flags = (*(CULong*)(info + 96)).Value;
                if ((flags & TokenInitialized) != 0 && (wanted == null || wanted == label))
                {
                    tokens.Add((slots[i], flags, label));
                }
            }
        }
        finally
        {
            NativeMemory.AlignedFree(info);
        }

        return tokens.Count switch
        {
            0 => throw Error("no such PKCS#11 token"),
            1 => (tokens[0].Slot, tokens[0].Flags),
            _ => throw Error($"several PKCS#11 tokens, choose one: {string.Join(", ", tokens.Select(token => token.Label))}"),
        };
    }

    private CULong Login(uint user)
    {
        // Null lets the token ask for it.
        fixed (byte* pin = _pin)
        {
            return ((delegate* unmanaged[Cdecl]<CULong, CULong, byte*, CULong, CULong>)Function(18))(
                _session, new CULong(user), pin, Number(_pin?.Length ?? 0));
        }
    }

    private List<CULong> Find(uint objectClass, byte[]? id)
    {
        var value = new CULong(objectClass);
        fixed (byte* idValue = id)
        {
            var template = stackalloc Attribute[2];
            template[0] = new Attribute { Kind = new CULong(Class), Value = &value, Length = Number(sizeof(CULong)) };
            template[1] = new Attribute { Kind = new CULong(Id), Value = idValue, Length = Number(id?.Length ?? 0) };
            Check("C_FindObjectsInit", ((delegate* unmanaged[Cdecl]<CULong, Attribute*, CULong, CULong>)Function(26))(
                _session, template, Number(id == null ? 1 : 2)));
        }

        var objects = new List<CULong>();
        try
        {
            var found = stackalloc CULong[16];
            while (objects.Count < MaxKeys)
            {
                CULong count;
                Check("C_FindObjects", ((delegate* unmanaged[Cdecl]<CULong, CULong*, CULong, CULong*, CULong>)Function(27))(
                    _session, found, Number(16), &count));
                if (count.Value == 0)
                {
                    break;
                }

                objects.AddRange(new ReadOnlySpan<CULong>(found, (int)Math.Min(count.Value, 16)));
            }
        }
        finally
        {
            ((delegate* unmanaged[Cdecl]<CULong, CULong>)Function(28))(_session);
        }

        return objects;
    }

    /// <summary>Null when the object does not have it, or does not give it.</summary>
    private byte[]? GetAttribute(CULong handle, uint kind)
    {
        var get = (delegate* unmanaged[Cdecl]<CULong, CULong, Attribute*, CULong, CULong>)Function(24);
        var attribute = new Attribute { Kind = new CULong(kind) };

        // The length is the highest number for an attribute that there is not.
        if (get(_session, handle, &attribute, Number(1)).Value != 0 || attribute.Length.Value > MaxAttribute)
        {
            return null;
        }

        var value = new byte[(int)attribute.Length.Value];
        fixed (byte* pointer = value)
        {
            attribute.Value = pointer;
            return get(_session, handle, &attribute, Number(1)).Value == 0 && (int)attribute.Length.Value <= value.Length
                ? value[..(int)attribute.Length.Value]
                : null;
        }
    }

    /// <summary>Null for a key that is of no use here.</summary>
    private Key? Describe(CULong handle)
    {
        if (GetAttribute(handle, CanSign) is [0] || GetAttribute(handle, KeyType) is not { } type || type.Length != sizeof(CULong))
        {
            return null;
        }

        // What the private key does not tell, the public key with the same identifier does.
        var publicKeys = GetAttribute(handle, Id) is { Length: > 0 } id ? Find(PublicKeyClass, id) : [];
        byte[]? Get(uint kind) => GetAttribute(handle, kind) is { Length: > 0 } value ? value
            : publicKeys.Count > 0 ? GetAttribute(publicKeys[0], kind)
            : null;
        var keyType = (ulong)MemoryMarshal.Read<CULong>(type).Value;
        byte[]? blob = null;
        if (keyType == RsaKey && Get(PublicExponent) is { } exponent && Get(Modulus) is { } modulus)
        {
            blob = KeyBlobs.Rsa(exponent, modulus);
        }
        else if (keyType == EcKey && Get(EcParameters) is { } curve && Get(EcPoint) is { } point)
        {
            blob = KeyBlobs.Ecdsa(ReadCurve(curve), ReadPoint(point));
        }

        var comment = Encoding.UTF8.GetString(GetAttribute(handle, Label) ?? []);
        return blob == null
            ? null
            : new Key(
                new SshAgentIdentity(blob, comment), handle, keyType == RsaKey, GetAttribute(handle, AlwaysAuthenticate) is [1]);
    }

    private static string? ReadCurve(byte[] value) =>
        AsnDecoder.TryReadEncodedValue(value, AsnEncodingRules.BER, out var tag, out _, out _, out _)
            && tag == Asn1Tag.ObjectIdentifier
            ? AsnDecoder.ReadObjectIdentifier(value, AsnEncodingRules.BER, out _)
            : null;

    /// <summary>The contents of an <c>OCTET STRING</c>, which some libraries leave out around the point.</summary>
    private static byte[] ReadPoint(byte[] value) =>
        AsnDecoder.TryReadPrimitiveOctetString(value, AsnEncodingRules.BER, out var contents, out var consumed)
            && consumed == value.Length
            ? contents.ToArray()
            : value;

    private byte[] Sign(Key key, byte[] hash)
    {
        lock (_turn)
        {
            ObjectDisposedException.ThrowIf(_isClosed, this);
            var mechanism = new Attribute { Kind = new CULong(key.IsRsa ? RsaPkcs : Ecdsa) };
            Check("C_SignInit", ((delegate* unmanaged[Cdecl]<CULong, Attribute*, CULong, CULong>)Function(42))(
                _session, &mechanism, key.Handle));
            var login = key.AlwaysAuthenticate ? Login(ContextSpecific) : default;

            // Enough for RSA with 16384 bits.
            var signature = new byte[2048];
            var length = Number(signature.Length);
            fixed (byte* data = hash, pointer = signature)
            {
                // Also after a failed login: it ends the operation, for the next one.
                var code = ((delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong*, CULong>)Function(43))(
                    _session, data, Number(hash.Length), pointer, &length);
                Check("C_Login", login);
                Check("C_Sign", code);
            }

            return signature[..(int)length.Value];
        }
    }

    private sealed record Key(SshAgentIdentity Identity, CULong Handle, bool IsRsa, bool AlwaysAuthenticate);

    /// <summary>
    /// <c>CK_ATTRIBUTE</c>, and <c>CK_MECHANISM</c>, which has the same fields. Without space between the fields on Windows, and
    /// elsewhere none is needed.
    /// </summary>
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct Attribute
    {
        public CULong Kind;
        public void* Value;
        public CULong Length;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct InitializeArguments
    {
        public void* CreateMutex;
        public void* DestroyMutex;
        public void* LockMutex;
        public void* UnlockMutex;
        public CULong Flags;
        public void* Reserved;
    }
}
