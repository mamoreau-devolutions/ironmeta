using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.Netlogon;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The secure channel of Netlogon and the logins over it, as the tests of the Rust crate <c>ironmsrpc-nrpc</c>: the values
/// of MS-NRPC 4.2 and 4.3, and a domain controller in memory.
/// </summary>
public class SecureChannelTests
{
    private const string Password = "The secret of WEB1";
    private const uint NoSuchUser = 0xC000_0064;
    private const uint WrongPassword = 0xC000_006A;

    private const string SpecificationPassword =
        "./,nL>OLZ6st^XKeM%.I-tE`WVjC[06?]:Qv_TnUo::Bw,g`v#JM6MqSPuU(nq4>yj[d\\+VpR_yxuc!g"
        + "0T65vzWAB_B\"i<<S+4'^:!,;%Gs-(\": m>!CLfnN";

    private const string Message = """
        30 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 30 00 00 00 00 00 00 00 5c 00 5c 00 57 00 49 00
        4e 00 2d 00 45 00 55 00 34 00 55 00 47 00 38 00 37 00 48 00 32 00 49 00 56 00 2e 00 32 00 33 00
        30 00 36 00 66 00 65 00 76 00 32 00 2e 00 6e 00 74 00 74 00 65 00 73 00 74 00 2e 00 6d 00 69 00
        63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 2e 00 63 00 6f 00 6d 00 00 00 00 00 02 00 00 00 00 00
        10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00 57 00 49 00 4e 00 2d 00
        44 00 31 00 49 00 54 00 42 00 46 00 4d 00 34 00 41 00 38 00 55 00 00 00 85 bb 15 11 fd 09 78 6d
        3b 61 b0 64 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
        """;

    private const string Sealed = """
        c9 30 c9 a0 79 d9 5c 78 be a6 a3 15 09 08 c1 1f 4b 68 e4 12 19 bc b9 16 80 ea d2 87 da 21 1e ec
        66 bc 27 df 2b c9 a0 f4 ec f2 5c 88 62 4e 49 3c 59 cd ec 6b c7 b0 8b ed 84 b9 7c 33 13 8a e3 c8
        37 7c b3 27 f3 ea 60 76 da 91 c5 d2 3d bf 1b 2f 40 66 a4 55 33 27 16 b7 b6 4f 2e c9 a9 44 70 2d
        20 a8 50 35 de 3b 23 1a 52 16 b7 a6 c9 10 2b d1 7c 7d 6a b1 b3 79 44 5e b5 a5 27 6e 36 0d 3b ce
        f9 3b 53 59 d3 6b 00 06 b0 c1 0b c2 fe c7 37 77 81 6a 38 3a 46 14 49 4b 7b 18 bc 34 cd 54 47 68
        1e b4 8f 81 32 a0 a0 8a 50 d7 52 82 6c ff 06 8c 76 95 9d 49 76 75 57 e5 03 d5 09 fa 3c 18 b0 86
        0a 22 a7 e2 ba e5 0e 81 2c 5d 71 c3 1f 9f 1d fd 14 33 33 b3 04 3f 6b f9 06 e5 d9 12 07 f1 d9 88
        """;

    private static readonly byte[] Header = Hex("05 00 00 03 10 00 00 00 38 01 38 00 0c 00 00 00 d4 00 00 00 01 00 15 00");
    private static readonly byte[] Trailer = Hex("44 06 0c 00 03 00 00 00");
    private static readonly byte[] Challenge = [1, 2, 3, 4, 5, 6, 7, 8];
    private static readonly byte[] TestKey = LegacyEncryptedPassword.HashOf("test");

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Fact]
    public void SessionKey()
    {
        var hash = LegacyEncryptedPassword.HashOf(SpecificationPassword);
        Assert.Equal(Hex("31 a5 90 17 0a 35 1f d5 11 48 b2 a1 0a f2 c3 05"), hash);

        // The key in 4.2 is the one of MD5, which is not here. This one was computed with another library.
        Assert.Equal(
            Hex("fd c7 81 5f db db b1 a6 a0 8d 0f da 74 9e db 18"),
            NetlogonCryptography.SessionKey(hash, Hex("3a 03 90 a4 6d 0c 3d 4f"), Hex("0c 4c 13 d1 60 41 c8 60")));
    }

    [Theory]
    [InlineData(false, "b3 7c 1f 0e c8 64 68 f0 86 76 1f 2f 86 f4 f4 c1")]
    [InlineData(true, "5d 69 95 0d fd e4 5a e9 f0 92 ae 5c 3c 55 aa cd")]
    public void Signature(bool signsHeader, string sequenceAndChecksum)
    {
        using var client = Client();
        using var server = Server();
        var (header, trailer) = signsHeader ? (Header, Trailer) : ([], []);
        var body = Hex(Message);
        var token = client.Seal(header, body, trailer, Hex("71 7f 50 76 c5 90 2b cd"));
        Assert.Equal(Hex(Sealed), body);
        Assert.Equal(
            [.. Hex("13 00 1a 00 ff ff 00 00"), .. Hex(sequenceAndChecksum), .. Hex("63 2d 1f 54 7d 2c f6 ff"), .. new byte[24]],
            token);
        server.Unseal(header, body, trailer, token);
        Assert.Equal(Hex(Message), body);
    }

    /// <summary>
    /// Each side has one sequence number, for what it sends and what it receives (3.3.4.2.1 to 3.3.4.2.4).
    /// </summary>
    [Fact]
    public void SequenceNumbers()
    {
        using var client = Client();
        using var server = Server();
        for (byte number = 0; number < 6; number++)
        {
            var isFromClient = number % 2 == 0;
            var (sender, receiver) = isFromClient ? (client, server) : (server, client);
            var body = Hex(Message);
            var token = sender.Seal(Header, body, Trailer);
            var sequence = token[8..16];
            NetlogonCryptography.Decrypt(TestKey, [.. token[16..24], .. token[16..24]], sequence);
            Assert.Equal([0, 0, 0, number, (byte)(isFromClient ? 0x80 : 0), 0, 0, 0], sequence);
            receiver.Unseal(Header, body, Trailer, token);
        }
    }

    /// <summary>A changed, repeated or reflected message, and the forms without AES or sealing.</summary>
    [Fact]
    public void RefusedMessages()
    {
        Action<byte[], byte[], byte[], byte[]>[] changes =
        [
            (header, _, _, _) => header[12] ^= 1,
            (_, body, _, _) => body[100] ^= 1,
            (_, _, trailer, _) => trailer[2] ^= 1,
            (_, _, _, token) => token[0] = 0x77,
            (_, _, _, token) => token[2] = 0x7A,
            (_, _, _, token) => token.AsSpan(2, 2).Fill(0xFF),
            (_, _, _, token) => token[9] ^= 1,
            (_, _, _, token) => token[17] ^= 1,
        ];
        foreach (var change in changes)
        {
            using var sender = Client();
            using var receiver = Server();
            byte[] header = [.. Header], body = Hex(Message), trailer = [.. Trailer];
            var token = sender.Seal(header, body, trailer);
            change(header, body, trailer, token);
            Assert.Throws<SecurityContextException>(() => receiver.Unseal(header, body, trailer, token));
        }

        using var client = Client();
        using var server = Server();
        var data = Hex(Message);
        var signature = client.Seal(Header, data, Trailer);
        Assert.Throws<SecurityContextException>(() => server.Unseal(Header, [.. data], Trailer, signature.AsSpan(0, 31)));
        server.Unseal(Header, (byte[])[.. data], Trailer, signature);
        Assert.Throws<SecurityContextException>(() => server.Unseal(Header, (byte[])[.. data], Trailer, signature));
        Assert.Throws<SecurityContextException>(() => client.Unseal(Header, (byte[])[.. data], Trailer, signature));
        Assert.Throws<SecurityContextException>(() => client.Sign(data));
        Assert.Throws<SecurityContextException>(() => server.VerifySignature(data, signature));
    }

    [Fact]
    public void Authenticators()
    {
        // Near the end of the first 4 bytes, which do not carry into the others.
        byte[] start = [0xFF, 0xFF, 0xFF, 0xFF, .. NetlogonCryptography.Credential(TestKey, Challenge)[4..]];
        var client = new CredentialChain(TestKey, start);
        var server = new CredentialChain(TestKey, start);
        const uint Time = 0x6000_0000;
        var first = client.Next(Time);
        Assert.Equal(
            NetlogonCryptography.Credential(TestKey, [0xFF, 0xFF, 0xFF, 0x5F, .. start[4..]]), first.Credential);
        Assert.True(client.IsAnswer(server.Accept(first)!));

        // A repeated one, and one of someone who does not have the key, change nothing.
        Assert.Null(server.Accept(first));
        Assert.Null(server.Accept(new()));
        var answer = server.Accept(client.Next(Time + 1))!;
        Assert.True(client.IsAnswer(answer));
        client.Next(Time + 2);
        Assert.False(client.IsAnswer(answer));
    }

    [Fact]
    public void FirstTokens()
    {
        var token = NetlogonSecurityContext.NegotiateMessage("CONTOSO", "contoso.example", "web1");
        Assert.Equal("\0\0\0\0\u0017\0\0\0CONTOSO\0web1\0\acontoso\aexample\0\u0004web1\0"u8.ToArray(), token);
        Assert.Equal("WEB1", NetlogonSecurityContext.ReadNegotiateMessage(token));
        Assert.Equal("WEB1", NetlogonSecurityContext.ReadNegotiateMessage(
            NetlogonSecurityContext.NegotiateMessage("CONTOSO", null, "WEB1")));
        for (var length = 0; length < token.Length; length++)
        {
            Assert.Null(NetlogonSecurityContext.ReadNegotiateMessage(token.AsSpan(0, length)));
        }

        Assert.Throws<ArgumentException>(() => NetlogonSecurityContext.NegotiateMessage("CONTOSO", null, "WEB\0"));
        Assert.Throws<ArgumentException>(() => NetlogonSecurityContext.NegotiateMessage("CONTOSO", "a..b", "WEB1"));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Stubs(NdrSyntax syntax)
    {
        Same("LogOnRequest", SecureChannelService.LogOn.Request.Encode(syntax, (
            "DC1",
            "WEB1",
            6,
            new LogonLevel.NetworkTransitive(new NetworkLogonInfo
            {
                Domain = "CONTOSO",
                Options = NetworkLogonOptions.NoGuest,
                User = "alice",
                Workstation = "PC",
                Challenge = Challenge,
                NtResponse = CountedBytes.Of([.. Enumerable.Repeat((byte)0x5A, 27)]),
                LmResponse = CountedBytes.Of([]),
            }),
            LogonValidation.Level,
            0u)));
        Same("LogOnResponse", SecureChannelService.LogOn.Response.Encode(
            syntax, (new LogonValidationBuffer.Sam4(Alice()), 1, 0u, 0u)));
        Same("CapabilitiesRequest", SecureChannelService.GetCapabilities.Request.Encode(
            syntax, ("DC1", "WEB1", new() { Credential = Challenge, Timestamp = 9 }, new(), 2u)));
        Same("CapabilitiesResponse", SecureChannelService.GetCapabilities.Response.Encode(
            syntax, (new() { Credential = Challenge }, new NetlogonCapabilities.Requested(NegotiateFlags.Offered), 0u)));
        Same("AuthenticateRequest", SecureChannelService.Authenticate.Request.Encode(
            syntax, ("DC1", "WEB1$", 2, "WEB1", Challenge, 0x0A0B_0C0Du)));

        // With all that is skipped.
        var (validation, authoritative, _, _) = SecureChannelService.LogOn.Response.Decode(
            syntax, SecureChannelVectors.Get("LogOnResponseFull", syntax));
        var user = Assert.IsType<LogonValidationBuffer.Sam4>(validation).Value!;
        Assert.Equal((1, 513u), (authoritative, user.PrimaryGroupId));
        Check(user.ToResult());

        void Same(string name, byte[] stub) => Assert.Equal(
            Convert.ToHexString(SecureChannelVectors.Get(name, syntax)), Convert.ToHexString(stub));
    }

    /// <summary>What a domain controller could send that is not a login.</summary>
    [Fact]
    public void WrongValidations()
    {
        Action<LogonValidation>[] changes =
        [
            i => i.GroupCount++,
            i => i.SidCount = 0,
            i => i.DomainSid = null,
            i => i.EffectiveName = null,
            i => i.DomainName = null,
            i => (i.UserId, i.SidCount, i.ExtraSids) = (0, 0, null),
        ];
        foreach (var change in changes)
        {
            var info = Alice();
            change(info);
            Assert.Throws<WireFormatException>(info.ToResult);
        }

        // The user is the first of the other SIDs, and no group.
        var other = Alice();
        other.UserId = 0;
        var result = other.ToResult();
        Assert.Equal("S-1-5-21-7-8-9-512", result.Account.Sid.ToString());
        Assert.DoesNotContain(result.Account.Sid, result.Account.GroupSids);
    }

    /// <summary>With the transitive trusts, and without them, where another kind of logon is sent.</summary>
    [Theory]
    [InlineData((uint)NegotiateFlags.Offered)]
    [InlineData((uint)NegotiateFlags.Required)]
    public async Task NetworkLogons(uint flags)
    {
        var controller = new DomainController { Flags = (NegotiateFlags)flags };
        using var account = new ComputerAccount("CONTOSO", "web1", Password) { DnsDomain = "contoso.example" };
        await using var client = await SecureNetlogonClient.ConnectAsync("DC1", account, controller.ConnectAsync);
        Check(await client.LogOnAsync(Logon("alice")));

        var guest = await client.LogOnAsync(Logon("guest"));
        Assert.True(guest.IsGuest);
        Assert.DoesNotContain(new RpcSid(5, 11), guest.Account.GroupSids);

        // At the same time: they take turns.
        await Task.WhenAll(Enumerable.Range(0, 8).Select(async _ => Check(await client.LogOnAsync(Logon("alice")))));

        await FailsAsync(NoSuchUser, () => client.LogOnAsync(Logon("nobody")));
        await FailsAsync(WrongPassword, () => client.LogOnAsync(Logon("alice", challenge: [8, 8, 8, 8, 8, 8, 8, 8])));
        await Assert.ThrowsAsync<ArgumentException>(() => client.LogOnAsync(Logon("alice", responseSize: 24)));
        await Assert.ThrowsAsync<ArgumentException>(() => client.LogOnAsync(Logon("alice", challenge: [1])));
    }

    [Fact]
    public async Task RefusedChannels()
    {
        var controller = new DomainController();
        using var wrong = new ComputerAccount("CONTOSO", "WEB1", "another");
        await FailsAsync(SecureChannelService.AccessDenied, () => ConnectAsync(controller, wrong));
        using var unknown = new ComputerAccount("CONTOSO", "WEB2", Password);
        await FailsAsync(SecureChannelService.NoTrustAccount, () => ConnectAsync(controller, unknown));

        using var account = new ComputerAccount("CONTOSO", "WEB1", Password);
        var old = new DomainController { Flags = NegotiateFlags.Offered & ~NegotiateFlags.Aes };
        await Assert.ThrowsAsync<WireFormatException>(() => ConnectAsync(old, account));

        // Someone changed what the client asked for, on the connection that is not protected.
        var changed = new DomainController { Requested = NegotiateFlags.Required };
        await Assert.ThrowsAsync<WireFormatException>(() => ConnectAsync(changed, account));

        // The server has another key: it forgot the one that was negotiated.
        var forgetful = new DomainController { Forgets = true };
        await Assert.ThrowsAnyAsync<Exception>(() => ConnectAsync(forgetful, account));
    }

    /// <summary>
    /// A domain controller that only tells what was negotiated: Windows then sends a fault of its RPC layer (3.5.4.4.11, note
    /// 207).
    /// </summary>
    [Fact]
    public async Task WithoutTheSecondLevel()
    {
        using var account = new ComputerAccount("CONTOSO", "WEB1", Password);
        await using var client = await ConnectAsync(new DomainController { IsOlder = true }, account);
        Check(await client.LogOnAsync(Logon("alice")));
    }

    /// <summary>
    /// Its secret is then zeros, which anyone knows: someone in the place of the domain controller could prove to have it.
    /// </summary>
    [Fact]
    public async Task DisposedAccount()
    {
        var account = new ComputerAccount("CONTOSO", "WEB1", Password);
        account.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => ConnectAsync(new DomainController(), account));
    }

    /// <summary>What an attacker without the secret would send.</summary>
    [Fact]
    public async Task WeakRequests()
    {
        var controller = new DomainController();
        await using var rpc = await RpcClient.BindAsync(
            await controller.ConnectAsync(default), new Binder(new BindConfig(NetlogonService.Interface)));
        Assert.Equal(SecureChannelService.AccessDenied, await RequestAsync(new byte[8]));
        Assert.Equal(SecureChannelService.AccessDenied, await AuthenticateAsync(NegotiateFlags.Offered));
        Assert.Equal(0u, await RequestAsync(Challenge));
        Assert.Equal(
            SecureChannelService.DowngradeDetected, await AuthenticateAsync(NegotiateFlags.Offered & ~NegotiateFlags.Aes));
        for (var i = 0; i < 300; i++)
        {
            await RequestAsync(Challenge);
            Assert.Equal(SecureChannelService.AccessDenied, await AuthenticateAsync(NegotiateFlags.Offered));
        }

        // The calls of the channel without its protection.
        await FailsAsync(RpcStatus.ErrorAccessDenied, () => rpc.CallAsync(
            SecureChannelService.GetCapabilities, ("DC1", "WEB1", new NetlogonAuthenticator(), new NetlogonAuthenticator(), 1u)));
        await FailsAsync(RpcStatus.ErrorAccessDenied, () => rpc.CallAsync(
            SecureChannelService.LogOn, ("DC1", "WEB1", (ushort)2, (LogonLevel)new LogonLevel.Network(null), LogonValidation.Level, 0u)));

        async Task<uint> RequestAsync(byte[] challenge) =>
            (await rpc.CallAsync(SecureChannelService.RequestChallenge, (null, "WEB1", challenge))).Status;

        async Task<uint> AuthenticateAsync(NegotiateFlags flags) => (await rpc.CallAsync(
            SecureChannelService.Authenticate, (null, "WEB1$", 2, "WEB1", new byte[8], (uint)flags))).Status;
    }

    /// <summary>Someone who has the place of the domain controller, without the secret.</summary>
    [Theory]
    [InlineData(new byte[] { 0, 0, 0, 0, 0, 0, 0, 0 }, "weak")]
    [InlineData(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, "does not know the secret")]
    public async Task Impostors(byte[] challenge, string expected)
    {
        var server = new RpcServer([new RpcService(NetlogonService.Interface)
            .Serve(SecureChannelService.RequestChallenge, (_, _) => (challenge, 0u))

            // Its own credential, sent back.
            .Serve(SecureChannelService.Authenticate, (_, r) => (r.Credential, r.Flags, 1500u, 0u))]);
        using var account = new ComputerAccount("CONTOSO", "WEB1", Password);
        var error = await Assert.ThrowsAsync<WireFormatException>(
            () => SecureNetlogonClient.ConnectAsync("DC1", account, _ => Open(server)));
        Assert.Contains(expected, error.Message, StringComparison.Ordinal);
    }

    private static byte[] Hex(string text) =>
        Convert.FromHexString(string.Concat(text.Where(c => !char.IsWhiteSpace(c))));

    private static NetlogonSecurityContext Client() => new(TestKey, []);

    private static NetlogonSecurityContext Server()
    {
        var server = new NetlogonSecurityContext(_ => TestKey);
        Assert.True(server.StepAsync(NetlogonSecurityContext.NegotiateMessage("D", null, "C")).Result.IsComplete);
        return server;
    }

    private static Task<SecureNetlogonClient> ConnectAsync(DomainController controller, ComputerAccount account) =>
        SecureNetlogonClient.ConnectAsync("DC1", account, controller.ConnectAsync);

    private static Task<IRpcTransport> Open(RpcServer server)
    {
        var (client, other) = DuplexStream.Create();
        _ = TestServer.ServeAsync(server, new StreamTransport(other));
        return Task.FromResult<IRpcTransport>(new StreamTransport(client));
    }

    private static async Task FailsAsync(uint status, Func<Task> call) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<RpcException>(call)).Status);

    private static NetworkLogon Logon(string user, byte[]? challenge = null, int responseSize = 60) => new()
    {
        Domain = "CONTOSO",
        User = user,
        Workstation = "PC",
        Challenge = challenge ?? Challenge,
        NtResponse = [.. Enumerable.Repeat((byte)0x5A, responseSize)],
        Options = NetworkLogonOptions.AllowComputers,
    };

    private static LogonValidation Alice() => new()
    {
        EffectiveName = "alice",
        UserId = 1104,
        PrimaryGroupId = 513,
        GroupCount = 3,

        // The last one only denies.
        Groups =
        [
            new() { Rid = 513, Attributes = (GroupAttributes)7 },
            new() { Rid = 1200, Attributes = (GroupAttributes)7 },
            new() { Rid = 1201, Attributes = (GroupAttributes)0x10 },
        ],
        SessionKey = [.. Enumerable.Repeat((byte)9, 16)],
        DomainName = "CONTOSO",
        DomainSid = new RpcSid(5, 21, 1, 2, 3),
        SidCount = 1,
        ExtraSids = [new() { Sid = new RpcSid(5, 21, 7, 8, 9, 512), Attributes = (GroupAttributes)7 }],
    };

    private static void Check(NetworkLogonResult result)
    {
        Assert.Equal(
            ("CONTOSO", "alice", "S-1-5-21-1-2-3-1104", false),
            (result.Account.Domain, result.Account.Name, result.Account.Sid.ToString(), result.IsGuest));
        Assert.Equal(Enumerable.Repeat((byte)9, 16), result.SessionKey);
        Assert.Equal(
            ["S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1200", "S-1-5-21-7-8-9-512", "S-1-1-0", "S-1-5-11", "S-1-5-15"],
            result.Account.GroupSids.Select(sid => sid.ToString()));
    }

    /// <summary>A domain controller with the account of one computer, <c>WEB1$</c>.</summary>
    private sealed class DomainController
    {
        private readonly byte[] _hash = LegacyEncryptedPassword.HashOf(Password);
        private readonly RpcServer _server;
        private (string Computer, byte[] Client, byte[] Server)? _challenges;
        private byte[]? _key;
        private CredentialChain? _chain;
        private uint _negotiated;
        private uint _requested;

        public DomainController() => _server = new RpcServer(
            [new RpcService(NetlogonService.Interface)
                .Serve(SecureChannelService.RequestChallenge, (_, r) => RequestChallenge(r.Computer, r.Challenge))
                .Serve(SecureChannelService.Authenticate, (_, r) =>
                    Authenticate(r.Account, r.Type, r.Computer, r.Credential, r.Flags))
                .Serve(SecureChannelService.GetCapabilities, (call, r) =>
                {
                    CheckCaller(call, r.Computer);
                    if (IsOlder && r.Level == 2)
                    {
                        throw RpcException.Fault("NetrLogonGetCapabilities", 0x1C00_0006);
                    }

                    return _chain!.Accept(r.Authenticator) is { } answer
                        ? (answer, r.Level == 1
                            ? new NetlogonCapabilities.Negotiated((NegotiateFlags)_negotiated)
                            : new NetlogonCapabilities.Requested(Requested ?? (NegotiateFlags)_requested), 0u)
                        : (new(), new NetlogonCapabilities.Negotiated(0), SecureChannelService.AccessDenied);
                })
                .Serve(SecureChannelService.LogOn, (call, r) =>
                {
                    CheckCaller(call, r.Computer);
                    Assert.Equal(Flags.HasFlag(NegotiateFlags.TransitiveTrusts) ? 6 : 2, (int)r.Level);
                    var (user, status) = LogOn(r.Logon.Info!);
                    return ((LogonValidationBuffer)new LogonValidationBuffer.Sam4(user), (byte)1, 0u, status);
                })],
            new RpcServerOptions
            {
                NetlogonContextFactory = () => new NetlogonSecurityContext(
                    name => name == "WEB1" ? Forgets ? new byte[16] : _key : null),
            });

        public NegotiateFlags Flags { get; init; } = NegotiateFlags.Offered;

        public NegotiateFlags? Requested { get; init; }

        public bool Forgets { get; init; }

        public bool IsOlder { get; init; }

        public Task<IRpcTransport> ConnectAsync(CancellationToken cancellationToken) => Open(_server);

        private static void CheckCaller(RpcCall call, string? computer)
        {
            if (call.AuthType != AuthType.Netlogon
                || call.AuthLevel != AuthLevel.PacketPrivacy
                || !string.Equals(call.Client, computer, StringComparison.OrdinalIgnoreCase))
            {
                throw RpcException.Fault("a call without the secure channel", RpcStatus.ErrorAccessDenied);
            }
        }

        private static (LogonValidation? User, uint Status) LogOn(NetworkLogonInfo info)
        {
            var isGuest = info.User == "guest";
            if (info.Domain != "CONTOSO" || !(isGuest || info.User == "alice"))
            {
                return (null, NoSuchUser);
            }

            if (info.Workstation != "PC"
                || info.Options != NetworkLogonOptions.AllowComputers
                || !info.Challenge.AsSpan().SequenceEqual(Challenge)
                || info.NtResponse.Bytes is not { Length: 60 }
                || info.LmResponse.Bytes is not [])
            {
                return (null, WrongPassword);
            }

            var user = Alice();
            user.UserFlags = isGuest ? 1u : 0;
            return (user, 0);
        }

        private (byte[] Challenge, uint Status) RequestChallenge(string computer, byte[] client)
        {
            if (NetlogonCryptography.IsWeak(client))
            {
                return (new byte[8], SecureChannelService.AccessDenied);
            }

            var server = NetlogonCryptography.CreateChallenge();
            _challenges = (computer.ToUpperInvariant(), client, server);
            return (server, 0);
        }

        private (byte[] Credential, uint Flags, uint AccountRid, uint Status) Authenticate(
            string account, ushort type, string computer, byte[] credential, uint flags)
        {
            // A challenge is for one try, a wrong one included.
            var challenges = _challenges;
            _challenges = null;
            if (challenges is not var (name, client, server) || name != computer.ToUpperInvariant())
            {
                return Refused(SecureChannelService.AccessDenied);
            }

            if (!((NegotiateFlags)flags).HasFlag(NegotiateFlags.Required))
            {
                return Refused(SecureChannelService.DowngradeDetected);
            }

            if (!account.Equals("WEB1$", StringComparison.OrdinalIgnoreCase) || name != "WEB1" || type != 2)
            {
                return Refused(SecureChannelService.NoTrustAccount);
            }

            var key = NetlogonCryptography.SessionKey(_hash, client, server);
            if (NetlogonCryptography.IsWeak(credential)
                || !NetlogonCryptography.Credential(key, client).AsSpan().SequenceEqual(credential))
            {
                return Refused(SecureChannelService.AccessDenied);
            }

            (_key, _chain) = (key, new CredentialChain(key, credential));
            (_requested, _negotiated) = (flags, flags & (uint)Flags);
            return (NetlogonCryptography.Credential(key, server), _negotiated, 1500, 0);

            static (byte[], uint, uint, uint) Refused(uint status) => (new byte[8], 0, 0, status);
        }
    }
}
