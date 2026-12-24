using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Xunit;
using Attribute = Devolutions.IronSsh.Pkcs11Agent.Attribute;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>Logins with the keys of certificates and of PKCS#11 tokens.</summary>
public sealed class TokenKeyTests
{
    private const string Pin = "1234";

    private static readonly byte[] P256 = [6, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7];
    private static readonly byte[] P384 = [6, 5, 0x2B, 0x81, 4, 0, 0x22];

    public static TheoryData<string> KeyKinds => ["RSA", "nistP256", "nistP384", "nistP521"];

    [Theory]
    [MemberData(nameof(KeyKinds))]
    public async Task Certificates(string kind)
    {
        // Only in memory, never in a store.
        using var rsa = kind == "RSA" ? RSA.Create(2048) : null;
        using var ecdsa = kind == "RSA" ? null : ECDsa.Create(ECCurve.CreateFromFriendlyName(kind));
        var request = rsa != null
            ? new CertificateRequest("CN=test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=test", ecdsa!, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        using var withoutKey = X509CertificateLoader.LoadCertificate(certificate.RawData);

        using var agent = new X509KeyAgent([withoutKey, certificate]);
        var identity = Assert.Single(await agent.GetIdentitiesAsync());
        Assert.Equal("test", identity.Comment);
        await LoginAsync(agent, identity.PublicKey);

        var error = await Assert.ThrowsAsync<SshException>(() => agent.SignAsync([1], [], "rsa-sha2-256"));
        Assert.Equal(SshError.Agent, error.Error);
        await Assert.ThrowsAsync<SshException>(() => agent.SignAsync(identity.PublicKey, [], "ssh-rsa"));
    }

    [SkippableFact]
    public async Task UserStore()
    {
        Skip.IfNot(OperatingSystem.IsWindows());

        // Whatever this user has there; nothing signs.
        using var all = X509KeyAgent.FromUserStore();
        using var none = X509KeyAgent.FromUserStore(new string('0', 40));
        Assert.Empty(await none.GetIdentitiesAsync());
        Assert.Throws<ArgumentException>(() => X509KeyAgent.FromUserStore(pin: Pin));
    }

    [Fact]
    public async Task Pkcs11()
    {
        Assert.EndsWith("choose one: first, other", OpenError(null, Pin));
        Assert.Contains("no such", OpenError("third", Pin));
        Assert.Contains("needs a PIN", OpenError("other", null));
        Assert.Contains("wrong PIN", OpenError("other", "1235"));
        await Assert.ThrowsAsync<ArgumentException>(() => Pkcs11Agent.OpenAsync("library.dll"));

        var agent = FakeLibrary.Open("other", Pin);
        var identity = Assert.Single(await agent.GetIdentitiesAsync());
        Assert.Equal("key", identity.Comment);
        await LoginAsync(agent, identity.PublicKey);
        await LoginAsync(agent, identity.PublicKey);
        agent.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(
            () => agent.SignAsync(identity.PublicKey, [], "ecdsa-sha2-nistp256"));

        static string OpenError(string? token, string? pin) =>
            Assert.Throws<SshException>(() => FakeLibrary.Open(token, pin)).Message;
    }

    /// <summary>With the software token of NSS, whose path is in <c>IRONSSH_TEST_SOFTOKN</c>.</summary>
    [SkippableFact]
    public async Task Pkcs11WithRealLibrary()
    {
        var library = Environment.GetEnvironmentVariable("IRONSSH_TEST_SOFTOKN");
        Skip.If(string.IsNullOrEmpty(library) || OperatingSystem.IsWindows());
        var folder = Directory.CreateTempSubdirectory("ironssh-pkcs11-");
        try
        {
            FillToken(library!, folder.FullName);
            var error = await Assert.ThrowsAsync<SshException>(() => Pkcs11Agent.OpenAsync(library!, "test token", "0000"));
            Assert.Contains("wrong PIN", error.Message);

            using var agent = await Pkcs11Agent.OpenAsync(library!, "test token", Pin);
            var identities = await agent.GetIdentitiesAsync();
            Assert.Equal(3, identities.Count);
            foreach (var identity in identities)
            {
                Assert.Equal("a key", identity.Comment);
                await LoginAsync(agent, identity.PublicKey);
            }

            // The other hash.
            var rsa = HostKey.Parse(identities.Single(identity => identity.PublicKey.Length > 200).PublicKey);
            foreach (var algorithm in new[] { "rsa-sha2-256", "rsa-sha2-512" })
            {
                var signature = await agent.SignAsync(rsa.Blob, [1, 2], algorithm);
                rsa.Verify(algorithm, [1, 2], signature);
            }
        }
        finally
        {
            folder.Delete(true);
        }
    }

    /// <summary>Logs in to a server that takes only this key.</summary>
    private static async Task LoginAsync(ISshAgent agent, byte[] publicKey)
    {
        var config = ClientFixture.ServerConfig() with { AuthorizedKeys = [("user", publicKey)] };
        await using var client = await ClientFixture.ConnectAsync(config, ClientFixture.Options(null) with { Agent = agent });
        Assert.Equal(("token\n", 0u), await client.RunAsync("echo token"));
    }

    /// <summary>Makes an RSA key and two ECDSA keys in a new token.</summary>
    private static unsafe void FillToken(string library, string folder)
    {
        var list = Pkcs11Agent.Load(library);
        void* Function(int index) => (void*)Marshal.ReadIntPtr((nint)list, (index + 1) * sizeof(nint));
        CULong Number(int value) => new((uint)value);
        var open = (delegate* unmanaged[Cdecl]<CULong, CULong, void*, void*, CULong*, CULong>)Function(12);
        var close = (delegate* unmanaged[Cdecl]<CULong, CULong>)Function(13);
        var login = (delegate* unmanaged[Cdecl]<CULong, CULong, byte*, CULong, CULong>)Function(18);

        // The arguments of NSS have one more field in front of the last: where its files are.
        var parameters = Marshal.StringToHGlobalAnsi(
            $"configdir='sql:{folder}' certPrefix='' keyPrefix='' secmod='' flags= dbTokenDescription='test token'");
        var arguments = stackalloc nint[7];
        new Span<nint>(arguments, 7).Clear();
        (arguments[4], arguments[5]) = (2, parameters);
        Pkcs11Agent.Check("C_Initialize", ((delegate* unmanaged[Cdecl]<void*, CULong>)Function(0))(arguments));
        Marshal.FreeHGlobal(parameters);

        var slots = stackalloc CULong[64];
        var count = Number(64);
        Pkcs11Agent.Check(
            "C_GetSlotList", ((delegate* unmanaged[Cdecl]<byte, CULong*, CULong*, CULong>)Function(4))(1, slots, &count));
        CULong session;
        var pinBytes = Encoding.ASCII.GetBytes(Pin);
        fixed (byte* pin = pinBytes)
        {
            // As the officer, whose PIN is empty at first; then as the user.
            Pkcs11Agent.Check("C_OpenSession", open(slots[1], Number(6), null, null, &session));
            Pkcs11Agent.Check("C_Login", login(session, Number(0), pin, Number(0)));
            Pkcs11Agent.Check(
                "C_InitPIN", ((delegate* unmanaged[Cdecl]<CULong, byte*, CULong, CULong>)Function(10))(session, pin, Number(4)));
            Pkcs11Agent.Check("C_CloseSession", close(session));
            Pkcs11Agent.Check("C_OpenSession", open(slots[1], Number(6), null, null, &session));
            Pkcs11Agent.Check("C_Login", login(session, Number(1), pin, Number(4)));
        }

        var bits = BitConverter.GetBytes(2048L);
        var writable = session;
        Generate(0, 1, (0x121, bits), (0x122, [1, 0, 1]));
        Generate(0x1040, 2, (0x180, P256));
        Generate(0x1040, 3, (0x180, P384));
        Pkcs11Agent.Check("C_CloseSession", close(writable));

        void Generate(int mechanism, byte id, params (int Kind, byte[] Value)[] parameters)
        {
            // Kept, private, sensitive, for signatures.
            (int, byte[])[] secret = [(1, [1]), (2, [1]), (0x103, [1]), (0x108, [1]), (0x102, [id]), (3, "a key"u8.ToArray())];
            var pins = new List<GCHandle>();
            Attribute[] Template((int Kind, byte[] Value)[] attributes) => [.. attributes.Select(attribute =>
            {
                pins.Add(GCHandle.Alloc(attribute.Value, GCHandleType.Pinned));
                return new Attribute
                {
                    Kind = Number(attribute.Kind),
                    Value = (void*)pins[^1].AddrOfPinnedObject(),
                    Length = Number(attribute.Value.Length),
                };
            })];
            var publicTemplate = Template([.. parameters, (1, [1]), (0x102, [id])]);
            var privateTemplate = Template(secret);
            var how = new Attribute { Kind = Number(mechanism) };
            CULong publicKey, privateKey;
            fixed (Attribute* first = publicTemplate, second = privateTemplate)
            {
                Pkcs11Agent.Check(
                    "C_GenerateKeyPair",
                    ((delegate* unmanaged[Cdecl]<
                        CULong, Attribute*, Attribute*, CULong, Attribute*, CULong, CULong*, CULong*, CULong>)Function(59))(
                        writable, &how, first, Number(publicTemplate.Length), second, Number(privateTemplate.Length),
                        &publicKey, &privateKey));
            }

            pins.ForEach(pin => pin.Free());
        }
    }

    /// <summary>
    /// A PKCS#11 library with two tokens, the second with one key whose PIN is needed for each signature. The layout of what it
    /// reads and writes is that of this system.
    /// </summary>
    private static unsafe class FakeLibrary
    {
        private static readonly ECDsa SigningKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private static readonly byte* List = Make();
        private static readonly Stack<uint> Found = new();
        private static bool _isLoggedIn;

        public static Pkcs11Agent Open(string? token, string? pin) => new(List, token, pin);

        private static byte* Make()
        {
            var start = OperatingSystem.IsWindows() ? 2 : sizeof(nint);
            var list = (byte*)NativeMemory.AllocZeroed((nuint)(start + (68 * sizeof(nint))));
            void Set(int index, void* function) => Marshal.WriteIntPtr((nint)list, start + (index * sizeof(nint)), (nint)function);
            Set(0, (delegate* unmanaged[Cdecl]<Pkcs11Agent.InitializeArguments*, CULong>)&Initialize);
            Set(4, (delegate* unmanaged[Cdecl]<byte, CULong*, CULong*, CULong>)&GetSlots);
            Set(6, (delegate* unmanaged[Cdecl]<CULong, byte*, CULong>)&GetToken);
            Set(12, (delegate* unmanaged[Cdecl]<CULong, CULong, void*, void*, CULong*, CULong>)&OpenSession);
            Set(13, (delegate* unmanaged[Cdecl]<CULong, CULong>)&Close);
            Set(18, (delegate* unmanaged[Cdecl]<CULong, CULong, byte*, CULong, CULong>)&Login);
            Set(24, (delegate* unmanaged[Cdecl]<CULong, CULong, Attribute*, CULong, CULong>)&GetAttribute);
            Set(26, (delegate* unmanaged[Cdecl]<CULong, Attribute*, CULong, CULong>)&StartSearch);
            Set(27, (delegate* unmanaged[Cdecl]<CULong, CULong*, CULong, CULong*, CULong>)&Search);
            Set(28, (delegate* unmanaged[Cdecl]<CULong, CULong>)&Close);
            Set(42, (delegate* unmanaged[Cdecl]<CULong, Attribute*, CULong, CULong>)&StartSignature);
            Set(43, (delegate* unmanaged[Cdecl]<CULong, byte*, CULong, byte*, CULong*, CULong>)&Sign);
            return list;
        }

        private static CULong Result(uint code) => new(code);

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong Initialize(Pkcs11Agent.InitializeArguments* arguments) => Result(arguments->Flags.Value == 2 ? 0u : 7);

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong GetSlots(byte isPresent, CULong* slots, CULong* count)
        {
            (slots[0], slots[1], slots[2], *count) = (new CULong(5), new CULong(7), new CULong(9), new CULong(3));
            return Result(0);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong GetToken(CULong slot, byte* info)
        {
            new Span<byte>(info, 96).Fill((byte)' ');
            (slot.Value == 5 ? "first"u8 : "other"u8).CopyTo(new Span<byte>(info, 32));

            // The one of the last slot has not been set up.
            *(CULong*)(info + 96) = new CULong(slot.Value == 9 ? 4u : 0x40C);
            return Result(0);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong OpenSession(CULong slot, CULong flags, void* application, void* callback, CULong* session)
        {
            *session = new CULong(70);
            return Result(slot.Value == 7 && flags.Value == 4 ? 0u : 7);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong Close(CULong session) => Result(session.Value == 70 ? 0u : 7);

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong Login(CULong session, CULong user, byte* pin, CULong length)
        {
            if (Encoding.UTF8.GetString(pin, (int)length.Value) != Pin)
            {
                return Result(0xA0);
            }

            _isLoggedIn = user.Value == 2;
            return Result(0);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong GetAttribute(CULong session, CULong handle, Attribute* attribute, CULong count)
        {
            var point = SigningKey.ExportParameters(false).Q;
            byte[]? value = ((int)handle.Value, (int)attribute->Kind.Value) switch
            {
                (_, 0x102) => [9],
                (1, 3) => "key"u8.ToArray(),
                (1, 0x100) => BitConverter.GetBytes(3L)[..sizeof(CULong)],
                (1, 0x108 or 0x202) => [1],
                (_, 0x180) => P256,
                (2, 0x181) => [4, 65, 4, .. point.X!, .. point.Y!],
                _ => null,
            };
            var room = attribute->Length.Value;
            attribute->Length = value == null ? new CULong(uint.MaxValue) : new CULong((uint)value.Length);
            if (value == null)
            {
                return Result(0x12);
            }

            if (attribute->Value != null)
            {
                if (room != attribute->Length.Value)
                {
                    return Result(0x150);
                }

                value.CopyTo(new Span<byte>(attribute->Value, value.Length));
            }

            return Result(0);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong StartSearch(CULong session, Attribute* template, CULong count)
        {
            if (template[0].Kind.Value != 0
                || (count.Value == 2 && (template[1].Kind.Value != 0x102 || *(byte*)template[1].Value != 9)))
            {
                return Result(7);
            }

            Found.Push(((CULong*)template[0].Value)->Value == 3 ? 1u : 2);
            return Result(0);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong Search(CULong session, CULong* objects, CULong room, CULong* count)
        {
            var isFound = Found.TryPop(out var handle);
            (*objects, *count) = (new CULong(handle), new CULong(isFound ? 1u : 0));
            return Result(0);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong StartSignature(CULong session, Attribute* mechanism, CULong key)
        {
            _isLoggedIn = false;
            return Result(mechanism->Kind.Value == 0x1041 && key.Value == 1 ? 0u : 0x70);
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
        private static CULong Sign(CULong session, byte* data, CULong length, byte* signature, CULong* signatureLength)
        {
            if (!_isLoggedIn)
            {
                return Result(0x101);
            }

            var bytes = SigningKey.SignHash(new ReadOnlySpan<byte>(data, (int)length.Value));
            bytes.CopyTo(new Span<byte>(signature, (int)signatureLength->Value));
            *signatureLength = new CULong((uint)bytes.Length);
            return Result(0);
        }
    }
}
