using System.Formats.Asn1;
using System.Net;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Negotiate;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>The server with the clients of the port and of sspi-rs, and with requests that no client makes.</summary>
public sealed class KerberosServerTests
{
    private static NetworkCredential Account => new("alice", Peers.Password, TestKdc.Realm);

    public static TheoryData<SecurityPackage, bool, int, bool> Exchanges
    {
        get
        {
            var data = new TheoryData<SecurityPackage, bool, int, bool>();
            foreach (var package in new[] { SecurityPackage.Kerberos, SecurityPackage.Negotiate })
            {
                foreach (var dceStyle in new[] { false, true })
                {
                    foreach (var type in new[] { 17, 18, 19, 20 })
                    {
                        data.Add(package, dceStyle, type, true);
                    }

                    data.Add(package, dceStyle, 17, false);
                    data.Add(package, dceStyle, 18, false);
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Exchanges))]
    public async Task AuthenticatesAndProtectsMessagesBothWays(
        SecurityPackage package, bool dceStyle, int type, bool isClientOurs)
    {
        await using var peer = new Peer(isClientOurs, EncryptionType.Find(type)!);
        using var client = peer.CreateClient(package, dceStyle: dceStyle);
        using var server = Server(package, dceStyle: dceStyle);
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("Kerberos", client.PackageName);
        Assert.Equal("Kerberos", server.PackageName);
        Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
        Assert.False(server.IsChannelBound);
        Assert.True(server.IsSigningRequested);
        Assert.True(server.IsEncryptionRequested);
        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        Assert.Equal(client.Sizes, server.Sizes);
        Assert.Equal((dceStyle ? 64 : 48) + EncryptionType.Find(type)!.MacLength, server.Sizes.SecurityTrailer);
        ExchangeMessages(client, server, dceStyle);
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    public async Task ChecksTheChannelBinding(SecurityPackage package, bool isClientOurs)
    {
        byte[] other = [.. Peers.Binding, 1];
        await using var peer = new Peer(isClientOurs);
        Assert.True(await RunAsync(Peers.Binding, Peers.Binding, true));
        Assert.True(await RunAsync(Peers.Binding, Peers.Binding, false));
        Assert.Null(await RunAsync(Peers.Binding, null, false));
        Assert.False(await RunAsync(null, Peers.Binding, false));
        Assert.False(await RunAsync(null, null, false));
        await RefusesAsync(null, true);
        await RefusesAsync(other, true);
        await RefusesAsync(other, false);

        async Task RefusesAsync(byte[]? clientBinding, bool require)
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(
                () => RunAsync(clientBinding, Peers.Binding, require));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
        }

        async Task<bool?> RunAsync(byte[]? clientBinding, byte[]? serverBinding, bool require)
        {
            using var client = peer.CreateClient(package, binding: clientBinding);
            using var server = Server(package, serverBinding, require);
            await Peers.AuthenticateAsync(client, server);
            return server.IsChannelBound;
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    public async Task TellsWhatTheClientAskedFor(SecurityPackage package, bool isClientOurs)
    {
        await using var peer = new Peer(isClientOurs);
        foreach (var (sign, encrypt) in new[] { (false, false), (true, false), (true, true) })
        {
            using var client = peer.CreateClient(package, sign: sign, encrypt: encrypt);
            using var server = Server(package);
            await Peers.AuthenticateAsync(client, server);
            Assert.Equal(sign, server.IsSigningRequested);
            Assert.Equal(encrypt, server.IsEncryptionRequested);
            server.VerifySignature("one"u8, client.Sign("one"u8));
            if (!encrypt)
            {
                Assert.Throws<InvalidOperationException>(() => server.Wrap([1]));
            }
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesOtherKeysNamesAndReplays(SecurityPackage package)
    {
        await RefusesAsync(Key(password: "wrong"), SecurityError.Other);
        await RefusesAsync(Key(salt: "EXAMPLE.COMformer-name"), SecurityError.Other);
        await RefusesAsync(Key(name: "host/other.example.com"), SecurityError.InvalidToken);

        await using var peer = new Peer(true);
        var token = await TicketAsync(peer, package);
        using (var server = Server(package))
        {
            Assert.True((await server.StepAsync(token)).IsComplete);
        }

        // Also by a server that has the same key by another object, and under another name.
        foreach (var key in new[] { TestKdc.Service, Key(), Key(name: "HOST/server.example.com") })
        {
            using var again = Create(package, key);
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await again.StepAsync(token));
            Assert.Equal(SecurityError.InvalidToken, error.Error);
            Assert.False(again.IsComplete);
        }

        static KerberosServiceKey Key(string? password = null, string? name = null, string? salt = null) => new()
        {
            ServicePrincipalName = name ?? TestKdc.ServiceName,
            Realm = TestKdc.Realm,
            Account = new NetworkCredential("svc-server", password ?? TestKdc.Service.Account.Password),
            Salt = salt,
        };

        async Task RefusesAsync(KerberosServiceKey key, SecurityError expected)
        {
            await using var peer = new Peer(true);
            using var server = Create(package, key);
            var token = await TicketAsync(peer, package);
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(token));
            Assert.Equal(expected, error.Error);
            Assert.Throws<InvalidOperationException>(() => server.ClientName);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ANegotiateServerStillTakesNtlm(bool isClientOurs)
    {
        foreach (var package in new[] { SecurityPackage.Ntlm, SecurityPackage.Negotiate })
        {
            // Without a service ticket for an address, Negotiate offers NTLM alone.
            var options = Peers.ClientOptions(package);
            using var client = isClientOurs ? Peers.Client(options) : SspiSecurityContextFactory.Instance.CreateClient(options);
            using var server = Server(SecurityPackage.Negotiate);
            await Peers.AuthenticateAsync(client, server);
            Assert.Equal("NTLM", server.PackageName);
            Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        }
    }

    [Fact]
    public async Task AcceptsBothMechanisms()
    {
        Assert.Equal("Kerberos", await RunAsync(SecurityPackage.Negotiate, TestKdc.Service, [Account]));
        Assert.Equal("NTLM", await RunAsync(SecurityPackage.Ntlm, TestKdc.Service, [Account]));

        // Without the key, the same client uses NTLM, and nothing tells.
        Assert.Equal("NTLM", await RunAsync(SecurityPackage.Negotiate, null, [Account]));

        // Without accounts, Kerberos only.
        Assert.Equal("Kerberos", await RunAsync(SecurityPackage.Negotiate, TestKdc.Service, []));
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => RunAsync(SecurityPackage.Ntlm, TestKdc.Service, []));
        Assert.Equal(SecurityError.LogonDenied, error.Error);

        static async Task<string> RunAsync(
            SecurityPackage ofClient, KerberosServiceKey? key, IReadOnlyList<NetworkCredential> accounts)
        {
            await using var peer = new Peer(true);
            using var client = peer.CreateClient(ofClient);
            using var server = ManagedSecurityContext.CreateServer(
                new ServerSecurityOptions { Accounts = accounts, KerberosKey = key });
            await Peers.AuthenticateAsync(client, server);
            return server.PackageName;
        }
    }

    /// <summary>
    /// A client that prefers something else, whose token goes to waste. Both sides then sign the list of what was
    /// offered.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TakesKerberosAsTheSecondChoice(bool dceStyle)
    {
        using var kdc = new TestKdc();
        var options = Options(SecurityPackage.Kerberos, dceStyle: dceStyle);
        var others = new SpnegoMechanism("1.3.6.1.4.1.311.2.2.30", new OtherMechanism());
        using var client = new SecurityExchangeContext(
            new SpnegoClient([others, new(KerberosFraming.Oid, new KerberosClient(options, new(), kdc))]), isClient: true);
        using var server = Server(SecurityPackage.Negotiate, dceStyle: dceStyle);
        var token = (await client.StepAsync(default)).Token.ToArray();
        while (!server.IsComplete)
        {
            token = (await server.StepAsync(token)).Token.ToArray();
            token = client.IsComplete ? token : (await client.StepAsync(token)).Token.ToArray();
        }

        Assert.Empty(token);
        Assert.Equal("Kerberos", server.PackageName);
        ExchangeMessages(client, server, dceStyle);
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task RefusesAnyAlteredToken(SecurityPackage package, bool dceStyle)
    {
        await using var peer = new Peer(true);
        using var client = peer.CreateClient(package, dceStyle: dceStyle);
        var token = (await client.StepAsync(default)).Token.ToArray();
        var accepted = 0;
        for (var at = 0; at < token.Length; at++)
        {
            token[at] ^= 1;
            using var server = Server(package, dceStyle: dceStyle);
            try
            {
                var step = await server.StepAsync(token);

                // Without a token of Kerberos, there is a question back.
                accepted += step.IsComplete || (dceStyle && step.Token.Length > 100) ? 1 : 0;
            }
            catch (SecurityContextException)
            {
            }

            token[at] ^= 1;
        }

        // Some fields are not protected, such as the version of the key. The first of these uses up the authenticator.
        Assert.InRange(accepted, 0, 1);
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesTokensThatAreCut(SecurityPackage package)
    {
        await using var peer = new Peer(true);
        var token = await TicketAsync(peer, package);
        for (var length = 0; length < token.Length; length++)
        {
            using var server = Server(package);
            var error = await Assert.ThrowsAsync<SecurityContextException>(
                async () => await server.StepAsync(token[..length]));
            Assert.Equal(SecurityError.InvalidToken, error.Error);
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesGarbage(SecurityPackage package)
    {
        var random = new Random(20261223);
        for (var round = 0; round < 400; round++)
        {
            using var server = Server(package, dceStyle: round % 2 == 0);
            var token = new byte[random.Next(0, 200)];
            random.NextBytes(token);
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(token));
            Assert.Equal(SecurityError.InvalidToken, error.Error);
        }
    }

    /// <summary>The third leg of the DCE style: anything but the client's own answer is refused.</summary>
    [Fact]
    public async Task ChecksTheThirdLeg()
    {
        await using var peer = new Peer(true);
        for (var index = 0; ; index += 5)
        {
            using var client = peer.CreateClient(SecurityPackage.Kerberos, dceStyle: true);
            using var server = Server(dceStyle: true);
            var reply = (await server.StepAsync((await client.StepAsync(default)).Token)).Token;
            Assert.False(server.IsComplete);
            var answer = (await client.StepAsync(reply)).Token.ToArray();
            if (index >= answer.Length)
            {
                Assert.True((await server.StepAsync(answer)).IsComplete);
                break;
            }

            answer[index] ^= 1;
            await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(index == 0 ? reply : answer));
        }

        using var one = peer.CreateClient(SecurityPackage.Kerberos, dceStyle: true);
        using var two = Server(dceStyle: true);
        using var other = Server(dceStyle: true);
        var first = (await two.StepAsync((await one.StepAsync(default)).Token)).Token;
        _ = await one.StepAsync(first);
        using var another = peer.CreateClient(SecurityPackage.Kerberos, dceStyle: true);
        var second = (await another.StepAsync((await other.StepAsync((await another.StepAsync(default)).Token)).Token)).Token;
        await Assert.ThrowsAsync<SecurityContextException>(async () => await two.StepAsync(second));
    }

    /// <summary>What is wrong with a request, each with the error that it ends in.</summary>
    public static TheoryData<string, SecurityError?> Requests => new()
    {
        { "", null },
        { "no-start-time", null },
        { "later", SecurityError.InvalidToken },
        { "later-within-skew", null },
        { "authenticated-later", SecurityError.InvalidToken },
        { "expired", SecurityError.InvalidToken },
        { "expired-within-skew", null },
        { "forever", null },
        { "invalid", SecurityError.InvalidToken },
        { "slow-clock", SecurityError.TimeSkew },
        { "fast-clock", SecurityError.TimeSkew },
        { "clock-within-skew", null },
        { "other-client", SecurityError.InvalidToken },
        { "other-client-case", SecurityError.InvalidToken },
        { "other-realm", SecurityError.InvalidToken },
        { "other-name-type", null },
        { "other-service-case", null },
        { "other-key", SecurityError.Other },
        { "other-session-key", SecurityError.MessageAltered },
        { "session-key-usage", SecurityError.Other },
        { "old-type", SecurityError.Other },
        { "unknown-option", SecurityError.InvalidToken },
        { "session-key-option", null },
        { "short-checksum", SecurityError.InvalidToken },
        { "checksum-length", SecurityError.InvalidToken },
        { "no-checksum", null },
        { "other-checksum", null },
        { "delegation", null },
    };

    [Theory]
    [MemberData(nameof(Requests))]
    public async Task ChecksARequest(string what, SecurityError? expected)
    {
        using var server = Server();
        var token = Forge(what);
        if (expected is null)
        {
            Assert.True((await server.StepAsync(token)).IsComplete);
            Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
            Assert.Equal(what is "no-checksum" or "other-checksum" ? null : true, server.IsEncryptionRequested);
            return;
        }

        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(token));
        Assert.Equal(expected, error.Error);
    }

    /// <summary>
    /// Without a proof of the server's, the messages have the client's key or that of the ticket, and the client's
    /// number.
    /// </summary>
    [Theory]
    [InlineData(false, 18)]
    [InlineData(true, 17)]
    [InlineData(true, 18)]
    [InlineData(true, 20)]
    public async Task AnswersOnlyWhenAsked(bool hasSubkey, int type)
    {
        using var session = KerberosKey.Generate(EncryptionType.Aes256Sha1);
        using var subkey = hasSubkey ? KerberosKey.Generate(EncryptionType.Find(type)!) : null;
        using var server = Server();
        var step = await server.StepAsync(Forge("one-way", session, subkey));
        Assert.True(step.IsComplete);
        Assert.Equal(0, step.Token.Length);
        var key = subkey ?? session;
        Assert.Equal(key.Value.ToArray(), server.GetSessionKey());
        using var client = new KerberosProtection(new KerberosKey(key.Type, key.Value.ToArray()), true, false, 7, 7, false);
        Assert.Equal("one"u8.ToArray(), server.Unwrap(client.Wrap("one"u8), out _));
        client.VerifySignature("two"u8, server.Sign("two"u8));
    }

    /// <summary>A key of the client that nothing needs may be of any type.</summary>
    [Theory]
    [InlineData("", true)]
    [InlineData("one-way", false)]
    public async Task NeedsTheKeyOfTheClientOnlyWithoutItsOwn(string what, bool isAccepted)
    {
        using var server = Server();
        var token = Forge(what + "+old-subkey");
        if (isAccepted)
        {
            Assert.True((await server.StepAsync(token)).IsComplete);
            return;
        }

        await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(token));
    }

    /// <summary>A client that says that it knows of channel bindings has to send one (MS-KILE 3.4.5).</summary>
    [Theory]
    [InlineData("4000", 0, true)]
    [InlineData("00400000", 0, true)]
    [InlineData("00400000", 1, true)]
    [InlineData("00000000", 1, false)]
    [InlineData("0040000000", 1, true)]
    [InlineData("00", 1, false)]
    public async Task AnAnnouncedChannelBindingMustBeThere(string value, int depth, bool isRefused)
    {
        var data = AuthorizationData(143, Convert.FromHexString(value));
        for (; depth > 0; depth--)
        {
            data = AuthorizationData(1, data);
        }

        var token = Forge("", authorizationData: data);
        using (var other = Server())
        {
            Assert.True((await other.StepAsync(token)).IsComplete);
        }

        using var server = Server(binding: Peers.Binding);
        token = Forge("", authorizationData: data);
        if (isRefused)
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(token));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
            return;
        }

        Assert.True((await server.StepAsync(token)).IsComplete);
        Assert.False(server.IsChannelBound);
    }

    [Fact]
    public async Task DoesNotFollowEndlessAuthorizationData()
    {
        var data = AuthorizationData(143, [0, 0x40, 0, 0]);
        for (var depth = 0; depth < 2000; depth++)
        {
            data = AuthorizationData(1, data);
        }

        using var server = Server(binding: Peers.Binding);
        Assert.True((await server.StepAsync(Forge("", authorizationData: data))).IsComplete);
    }

    [Theory]
    [InlineData("alice@EXAMPLE.COM", "alice")]
    [InlineData("alice/admin@EXAMPLE.COM", "alice", "admin")]
    [InlineData(@"alice\@corp\/x\\y@EXAMPLE.COM", @"alice@corp/x\y")]
    public async Task NamesTheClient(string expected, params string[] components)
    {
        using var server = Server();
        Assert.True((await server.StepAsync(Forge("", client: components))).IsComplete);
        Assert.Equal(expected, server.ClientName);
    }

    [Fact]
    public void ForgetsWhatIsTooOldToBeReplayed()
    {
        var start = DateTimeOffset.UnixEpoch.AddDays(1);
        var skew = TimeSpan.FromMinutes(5);
        var cache = new ReplayCache();
        for (var minute = 0; minute < 60; minute++)
        {
            var now = start.AddMinutes(minute);
            cache.Add(Cipher(minute), now, skew, new FixedClock(now));
        }

        Assert.Equal(6, cache.Count);
        var end = new FixedClock(start.AddMinutes(59));
        Assert.Throws<SecurityContextException>(() => cache.Add(Cipher(59), start.AddMinutes(59), skew, end));
        Assert.Throws<SecurityContextException>(() => cache.Add(Cipher(53), start.AddMinutes(53), skew, end));
        Assert.Throws<SecurityContextException>(() => cache.Add(Cipher(99), start.AddMinutes(65), skew, end));

        // One that allows more remembers more, for all.
        cache.Add(Cipher(100), start.AddMinutes(40), TimeSpan.FromMinutes(30), end);
        cache.Add(Cipher(101), start.AddMinutes(60), skew, new FixedClock(start.AddMinutes(60)));
        Assert.Throws<SecurityContextException>(
            () => cache.Add(Cipher(100), start.AddMinutes(40), TimeSpan.FromMinutes(30), end));

        static byte[] Cipher(int value) => [.. new byte[20], (byte)value];
    }

    [Fact]
    public void ReportsMisuse()
    {
        Assert.Throws<NotSupportedException>(
            () => ManagedSecurityContext.CreateServer(new() { Package = SecurityPackage.Kerberos, Accounts = [] }));
        foreach (var account in new NetworkCredential[]
        {
            new("svc-server", ""), new("", "x"), new("svc@example.com", "x"),
            new("svc-server", "$NTLM$:0123456789abcdef0123456789abcdef"),
        })
        {
            Assert.Throws<ArgumentException>(() => CreateWith("host/server.example.com", TestKdc.Realm, account));
        }

        foreach (var name in new[] { "", "host/", "host/server@EXAMPLE.COM", "host/server\0" })
        {
            Assert.Throws<ArgumentException>(() => CreateWith(name, TestKdc.Realm, TestKdc.Service.Account));
        }

        Assert.Throws<ArgumentException>(() => CreateWith(TestKdc.ServiceName, "", TestKdc.Service.Account));

        static ISecurityContext CreateWith(string name, string realm, NetworkCredential account) => Create(
            SecurityPackage.Negotiate,
            new KerberosServiceKey { ServicePrincipalName = name, Realm = realm, Account = account });
    }

    /// <summary>What Active Directory salts the keys with, for a user and for a computer (MS-KILE 3.1.1.2).</summary>
    [Theory]
    [InlineData("Service", "EXAMPLE.COMService")]
    [InlineData("SERVER$", "EXAMPLE.COMhostserver.example.com")]
    [InlineData("Élise", "ÉXAMPLE.\u0264COMÉlise", "éxample.\u0264com")]
    public void SaltsAsActiveDirectoryDoes(string user, string expected, string realm = "example.com") =>
        Assert.Equal(expected, ServiceKeys.GetDefaultSalt(new KerberosServiceKey
        {
            ServicePrincipalName = "host/server.example.com",
            Realm = realm,
            Account = new NetworkCredential(user, "x"),
        }));

    /// <summary>
    /// With the tickets of a Windows KDC, which has the groups of the client in them, for the client of the port, of
    /// sspi-rs and of Windows' own.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, false, true)]
    [InlineData(SecurityPackage.Kerberos, true, true)]
    [InlineData(SecurityPackage.Negotiate, false, true)]
    [InlineData(SecurityPackage.Negotiate, true, true)]
    [InlineData(SecurityPackage.Kerberos, false, false)]
    [InlineData(SecurityPackage.Negotiate, true, false)]
    public async Task AuthenticatesWithTheTicketsOfWindows(SecurityPackage package, bool dceStyle, bool isClientOurs)
    {
        var live = LiveServer.Get();
        var service = LiveServer.GetService();
        var options = new ClientSecurityOptions
        {
            Package = package,
            Credential = live.Credential,
            TargetName = service.ServicePrincipalName,
            KdcUrl = live.KdcUrl,
            DceStyle = dceStyle,
            ChannelBinding = Peers.Binding,
        };
        using var client = isClientOurs
            ? IronSspiSecurityContextFactory.Instance.CreateClient(options)
            : SspiSecurityContextFactory.Instance.CreateClient(options);
        await AuthenticatesAsync(client, service, package, dceStyle, live.Credential.UserName);
    }

    internal static async Task AuthenticatesAsync(
        ISecurityContext client, KerberosServiceKey service, SecurityPackage package, bool dceStyle, string user)
    {
        using var server = ManagedSecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [],
            KerberosKey = service,
            DceStyle = dceStyle,
            ChannelBinding = Peers.Binding,
            RequireChannelBinding = true,
        });
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("Kerberos", client.PackageName);
        Assert.Equal("Kerberos", server.PackageName);
        Assert.Equal($"{user}@{service.Realm}", server.ClientName, ignoreCase: true);
        Assert.True(server.IsChannelBound);
        Assert.True(server.IsEncryptionRequested);
        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        ExchangeAsProtocolsDo(client, server, dceStyle);
    }

    private static void ExchangeMessages(ISecurityContext client, ISecurityContext server, bool dceStyle)
    {
        ExchangeAsProtocolsDo(client, server, dceStyle);
        if (!dceStyle)
        {
            Peers.ExchangeMessages(client, server);
        }
    }

    /// <summary>RPC signs a trailer after whole blocks of encrypted data, and the others wrap messages.</summary>
    private static void ExchangeAsProtocolsDo(ISecurityContext client, ISecurityContext server, bool dceStyle)
    {
        for (var round = 0; round < 3; round++)
        {
            foreach (var (sender, receiver) in new[] { (client, server), (server, client) })
            {
                var data = "a secret of 16 b"u8.ToArray();
                var suffix = dceStyle ? "trailer"u8 : default;
                var token = sender.Seal("header"u8, data, suffix);
                receiver.Unseal("header"u8, data, suffix, token);
                Assert.Equal("a secret of 16 b"u8.ToArray(), data);
                receiver.VerifySignature("signed"u8, sender.Sign("signed"u8));
                if (!dceStyle)
                {
                    Assert.Equal("wrapped"u8.ToArray(), receiver.Unwrap(sender.Wrap("wrapped"u8), out var encrypted));
                    Assert.True(encrypted);
                }
            }
        }
    }

    /// <summary>The first token of a client that has a ticket, with something wrong or unusual.</summary>
    private static byte[] Forge(
        string what,
        KerberosKey? session = null,
        KerberosKey? subkey = null,
        byte[]? authorizationData = null,
        string[]? client = null)
    {
        var now = DateTimeOffset.UtcNow;
        var name = new PrincipalName(PrincipalName.Principal, client ?? ["alice"]);
        using var ownSession = KerberosKey.Generate(EncryptionType.Aes256Sha1);
        session ??= ownSession;
        var ticketPart = new TicketPart
        {
            Flags = what == "invalid" ? TicketPart.Invalid : 0,
            SessionKey = session,
            ClientRealm = TestKdc.Realm,
            Client = name,
            AuthenticationTime = what == "authenticated-later" ? now.AddHours(1) : now.AddHours(-1),
            StartTime = what switch
            {
                "no-start-time" or "authenticated-later" => null,
                "later" => now.AddMinutes(6),
                "later-within-skew" => now.AddMinutes(4),
                _ => now.AddHours(-1),
            },
            EndTime = what switch
            {
                "expired" => now.AddMinutes(-6),
                "expired-within-skew" => now.AddMinutes(-4),
                "forever" => DateTimeOffset.MaxValue,
                _ => now.AddHours(1),
            },
        };
        var password = what == "other-key" ? "wrong" : TestKdc.Service.Account.Password;
        using var serviceKey = EncryptionType.Aes256Sha1.DeriveKey(password, TestKdc.Realm + "svc-server", default);
        var part = EncryptedData.Encrypt(serviceKey, what == "session-key-usage" ? 3 : KeyUsage.Ticket, ticketPart.Encode());
        var ticket = Ticket.Create(
            TestKdc.Realm,
            new PrincipalName(1, (what == "other-service-case" ? "HOST/Server.example.com" : TestKdc.ServiceName).Split('/')),
            what == "old-type" ? part with { EncryptionType = 23 } : part);

        var checksum = new byte[what == "delegation" ? 200 : 24];
        checksum[0] = (byte)(what == "checksum-length" ? 15 : 16);
        checksum[20] = (byte)(0x32 | (what == "delegation" ? 1 : 0));
        var authenticator = new Authenticator
        {
            ClientRealm = what == "other-realm" ? "OTHER.EXAMPLE" : TestKdc.Realm,
            Client = what switch
            {
                "other-client" => new PrincipalName(PrincipalName.Principal, ["bob"]),
                "other-client-case" => new PrincipalName(PrincipalName.Principal, ["Alice"]),
                "other-name-type" => new PrincipalName(PrincipalName.Enterprise, ["alice"]),
                _ => name,
            },
            Checksum = what switch
            {
                "no-checksum" => null,
                "other-checksum" => new Checksum(16, new byte[12]),
                "short-checksum" => new Checksum(0x8003, checksum[..23]),
                _ => new Checksum(0x8003, checksum),
            },
            Time = what switch
            {
                "slow-clock" => now.AddMinutes(-6),
                "fast-clock" => now.AddMinutes(6),
                "clock-within-skew" => now.AddMinutes(-4),
                _ => now,
            },
            Subkey = subkey,
            SequenceNumber = 7,
        };
        var clear = authenticator.Encode();
        if (authorizationData is not null)
        {
            clear = Extend(clear, writer => writer.WriteField(8, () => writer.WriteEncodedValue(authorizationData)));
        }
        else if (what.EndsWith("+old-subkey", StringComparison.Ordinal))
        {
            clear = Extend(clear, null, writer => writer.WriteField(6, () =>
            {
                using (writer.PushSequence())
                {
                    writer.WriteInteger(0, 23);
                    writer.WriteOctets(1, new byte[16]);
                }
            }));
        }

        using var otherSession = KerberosKey.Generate(EncryptionType.Aes256Sha1);
        uint options = what switch
        {
            "unknown-option" => 0x30000000,
            "session-key-option" => 0x60000000,
            _ when what.StartsWith("one-way", StringComparison.Ordinal) => 0,
            _ => ApplicationRequest.MutualRequired,
        };
        return KerberosFraming.Encode(KerberosFraming.ApplicationRequest, ApplicationRequest.Encode(
            options,
            ticket,
            EncryptedData.Encrypt(what == "other-session-key" ? otherSession : session, KeyUsage.Authenticator, clear)));
    }

    /// <summary>Adds fields to an authenticator, in the end or before the number.</summary>
    private static byte[] Extend(byte[] authenticator, Action<AsnWriter>? atEnd, Action<AsnWriter>? beforeNumber = null)
    {
        var fields = KerberosAsn.ReadMessage(authenticator, 2);
        return KerberosAsn.Write(2, writer =>
        {
            while (fields.HasData)
            {
                if (fields.PeekTag().TagValue == 7)
                {
                    beforeNumber?.Invoke(writer);
                }

                writer.WriteEncodedValue(fields.ReadEncodedValue().Span);
            }

            atEnd?.Invoke(writer);
        });
    }

    private static byte[] AuthorizationData(int type, byte[] value) => KerberosAsn.Write(writer =>
    {
        using (writer.PushSequence())
        {
            writer.WriteInteger(0, type);
            writer.WriteOctets(1, value);
        }
    });

    /// <summary>The first token of a client, with a ticket.</summary>
    private static async Task<ReadOnlyMemory<byte>> TicketAsync(Peer peer, SecurityPackage package)
    {
        using var client = peer.CreateClient(package);
        return (await client.StepAsync(default)).Token;
    }

    private static ISecurityContext Create(SecurityPackage package, KerberosServiceKey key) =>
        ManagedSecurityContext.CreateServer(new ServerSecurityOptions { Package = package, Accounts = [], KerberosKey = key });

    private static ISecurityContext Server(
        SecurityPackage package = SecurityPackage.Kerberos,
        byte[]? binding = null,
        bool requireBinding = false,
        bool dceStyle = false) =>
        ManagedSecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [Peers.Account],
            KerberosKey = TestKdc.Service,
            ChannelBinding = binding,
            RequireChannelBinding = requireBinding,
            DceStyle = dceStyle,
        });

    private static ClientSecurityOptions Options(
        SecurityPackage package,
        byte[]? binding = null,
        bool dceStyle = false,
        bool sign = true,
        bool encrypt = true,
        Uri? kdcUrl = null) => new()
        {
            Package = package,
            Credential = Account,
            TargetName = TestKdc.ServiceName,
            KdcUrl = kdcUrl,
            ChannelBinding = binding,
            DceStyle = dceStyle,
            Sign = sign,
            Encrypt = encrypt,
        };

    /// <summary>The clients of the port, or of sspi-rs with a KDC that it can reach.</summary>
    private sealed class Peer(bool isOurs, EncryptionType? keyType = null) : IAsyncDisposable
    {
        private readonly TestKdc _kdc = new(keyType)
        {
            SessionKeyType = keyType ?? EncryptionType.Aes256Sha1,
            IsForAnyClient = !isOurs,
        };

        private KdcListener? _listener;

        internal ISecurityContext CreateClient(
            SecurityPackage package,
            byte[]? binding = null,
            bool dceStyle = false,
            bool sign = true,
            bool encrypt = true)
        {
            if (isOurs)
            {
                return ManagedSecurityContext.CreateClient(Options(package, binding, dceStyle, sign, encrypt), () => _kdc);
            }

            _listener ??= new KdcListener(_kdc);
            return SspiSecurityContextFactory.Instance.CreateClient(
                Options(package, binding, dceStyle, sign, encrypt, _listener.GetSharedUrl()));
        }

        public ValueTask DisposeAsync() => _listener?.DisposeAsync() ?? default;
    }

    /// <summary>A mechanism that no server knows.</summary>
    private sealed class OtherMechanism : Mechanism
    {
        internal override string PackageName => "Other";

        internal override SecuritySizes Sizes => throw new NotSupportedException();

        internal override bool IsConfidential => false;

        internal override ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken) =>
            new(new SecurityStep(new byte[] { 1, 2, 3 }, false));

        public override void Dispose()
        {
        }

        internal override byte[] GetSessionKey() => throw new NotSupportedException();

        internal override byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix) =>
            throw new NotSupportedException();

        internal override void Unseal(
            ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token) =>
            throw new NotSupportedException();

        internal override byte[] Sign(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        internal override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
            throw new NotSupportedException();

        internal override byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        internal override byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

        internal override byte[] SignMechanismList(ReadOnlySpan<byte> list) => throw new NotSupportedException();

        internal override void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature) =>
            throw new NotSupportedException();
    }
}
