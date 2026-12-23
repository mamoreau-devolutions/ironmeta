using System.Formats.Asn1;
using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>The client against a KDC in memory, and against the server of sspi-rs.</summary>
public sealed class KerberosClientTests
{
    private const uint NoAuthorityStatus = 0x80090311;

    public static TheoryData<SecurityPackage, bool, int> Exchanges
    {
        get
        {
            var data = new TheoryData<SecurityPackage, bool, int>();
            foreach (var package in new[] { SecurityPackage.Kerberos, SecurityPackage.Negotiate })
            {
                foreach (var type in new[] { 17, 18, 19, 20 })
                {
                    data.Add(package, false, type);
                    data.Add(package, true, type);
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Exchanges))]
    public async Task AuthenticatesAndProtectsMessagesBothWays(SecurityPackage package, bool dceStyle, int type)
    {
        var keyType = EncryptionType.Find(type)!;

        // sspi-rs has the older types alone.
        var olderType = keyType.KeyLength == 16 ? EncryptionType.Aes128Sha1 : EncryptionType.Aes256Sha1;
        var kdc = new TestKdc(olderType) { AccountKeyType = keyType, SessionKeyType = olderType };
        using var client = Client(kdc, package, dceStyle: dceStyle);
        using var server = Server(package, dceStyle: dceStyle);
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("Kerberos", client.PackageName);
        Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
        Assert.True(server.IsSigningRequested);
        Assert.True(server.IsEncryptionRequested);
        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        Assert.Equal([("EXAMPLE.COM", true, "krbtgt/EXAMPLE.COM"), ("EXAMPLE.COM", true, "krbtgt/EXAMPLE.COM"),
            ("EXAMPLE.COM", true, TestKdc.ServiceName)], kdc.Requests);
        Assert.Equal(server.Sizes, client.Sizes);
        if (dceStyle)
        {
            ExchangeRpc(client, server);
        }
        else
        {
            Peers.ExchangeMessages(client, server);
        }
    }

    private static void ExchangeRpc(ISecurityContext client, ISecurityContext server)
    {
        for (var round = 0; round < 3; round++)
        {
            foreach (var (sender, receiver) in new[] { (client, server), (server, client) })
            {
                var data = "a secret of 16 b"u8.ToArray();
                var token = sender.Seal("header"u8, data, "trailer"u8);
                Assert.Equal(sender.Sizes.SecurityTrailer, token.Length);
                receiver.Unseal("header"u8, data, "trailer"u8, token);
                Assert.Equal("a secret of 16 b"u8.ToArray(), data);
                receiver.VerifySignature("signed"u8, sender.Sign("signed"u8));
            }
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task BindsToTheChannel(SecurityPackage package)
    {
        Assert.True(await RunAsync(Peers.Binding, Peers.Binding));
        Assert.Null(await RunAsync(Peers.Binding, null));
        foreach (var other in new byte[]?[] { null, [1, 2, 3] })
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => RunAsync(other, Peers.Binding));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
        }

        async Task<bool?> RunAsync(byte[]? clientBinding, byte[]? serverBinding)
        {
            using var client = Client(new TestKdc(), package, binding: clientBinding);
            using var server = Server(package, serverBinding);
            await Peers.AuthenticateAsync(client, server);
            return server.IsChannelBound;
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task SignsOnlyWhenEncryptionIsNotAskedFor(SecurityPackage package, bool sign)
    {
        using var client = Create(new TestKdc(), Options(package, sign: sign, encrypt: false));
        using var server = Server(package);
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal(sign, server.IsSigningRequested);
        Assert.False(server.IsEncryptionRequested);
        server.VerifySignature("one"u8, client.Sign("one"u8));
        client.VerifySignature("two"u8, server.Sign("two"u8));
        Assert.Throws<InvalidOperationException>(() => client.Wrap([1]));
    }

    [Theory]
    [InlineData("alice", "EXAMPLE")]
    [InlineData("alice", "example.com")]
    [InlineData(@"EXAMPLE\alice", "")]
    [InlineData("alice@example.com", "")]
    [InlineData("alice@other.suffix", "EXAMPLE")]
    public async Task FindsTheRealmOfTheAccount(string user, string domain)
    {
        var kdc = new TestKdc { HidesSalt = user == "alice" };
        var credential = new NetworkCredential(user, Peers.Password, domain);
        using var client = Create(kdc, Options(SecurityPackage.Kerberos, credential, workstation: "PC-1"));
        using var server = Server(SecurityPackage.Kerberos);
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("PC-1", kdc.Workstation);
    }

    [Fact]
    public async Task TakesATicketWithoutPreAuthentication()
    {
        var kdc = new TestKdc { RequiresPreAuthentication = false };
        using var client = Client(kdc);
        using var server = Server();
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal(1, kdc.Authentications);

        using var other = Create(
            new TestKdc { RequiresPreAuthentication = false },
            Options(SecurityPackage.Kerberos, new NetworkCredential("alice", "wrong", "EXAMPLE")));
        await RefusesAsync(other, SecurityError.LogonDenied);
    }

    [Fact]
    public async Task PassesOverTheTypesThatItDoesNotKnow()
    {
        using var client = Client(new TestKdc { OtherTypes = [23, 24, -128] });
        using var server = Server();
        await Peers.AuthenticateAsync(client, server);
    }

    /// <summary>The clock of the KDC counts, for the authenticators too.</summary>
    [Fact]
    public async Task FollowsTheClockOfTheKdc()
    {
        var kdc = new TestKdc { ClockOffset = TimeSpan.FromHours(-3) };
        using var client = Client(kdc);
        Assert.NotEqual(0, (await client.StepAsync(default)).Token.Length);
        Assert.Equal(3, kdc.Authentications);
        Assert.Equal(4, kdc.Requests.Count);

        using var stubborn = Client(new TestKdc
        {
            Refuse = static type => type == KdcRequest.Authentication ? KerberosErrorCode.TimeSkew : null,
        });
        await RefusesAsync(stubborn, SecurityError.TimeSkew);
    }

    [Fact]
    public async Task FollowsReferrals()
    {
        var kdc = new TestKdc
        {
            Referrals = new() { ["EXAMPLE.COM"] = "PARENT.EXAMPLE", ["PARENT.EXAMPLE"] = "CHILD.EXAMPLE" },
        };
        using var client = Client(kdc);
        using var server = Server();
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal(
            [("EXAMPLE.COM", true), ("PARENT.EXAMPLE", false), ("CHILD.EXAMPLE", false)],
            kdc.Requests.Skip(2).Select(static request => (request.Realm, request.IsHome)));
    }

    [Fact]
    public async Task EndsEndlessReferrals()
    {
        using var client = Client(new TestKdc { Referrals = new() { ["EXAMPLE.COM"] = "example.com" } });
        await RefusesAsync(client, SecurityError.NoAuthority);

        var kdc = new TestKdc { Referrals = new() { ["EXAMPLE.COM"] = "A.EXAMPLE", ["A.EXAMPLE"] = "EXAMPLE.COM" } };
        using var other = Client(kdc);
        await RefusesAsync(other, SecurityError.NoAuthority);
        Assert.InRange(kdc.Requests.Count, 10, 15);
    }

    [Theory]
    [InlineData(KdcRequest.Authentication, KerberosErrorCode.ClientUnknown, SecurityError.LogonDenied)]
    [InlineData(KdcRequest.Authentication, KerberosErrorCode.ClientRevoked, SecurityError.LogonDenied)]
    [InlineData(KdcRequest.Authentication, KerberosErrorCode.KeyExpired, SecurityError.LogonDenied)]
    [InlineData(KdcRequest.Authentication, KerberosErrorCode.WrongRealm, SecurityError.NoAuthority)]
    [InlineData(KdcRequest.Authentication, KerberosErrorCode.EncryptionTypeUnsupported, SecurityError.Other)]
    [InlineData(KdcRequest.TicketGranting, KerberosErrorCode.ServiceUnknown, SecurityError.UnknownTarget)]
    [InlineData(KdcRequest.TicketGranting, KerberosErrorCode.PreAuthenticationRequired, SecurityError.LogonDenied)]
    [InlineData(KdcRequest.TicketGranting, 60, SecurityError.Other)]
    [InlineData(KdcRequest.TicketGranting, -5, SecurityError.Other)]
    public async Task ReportsTheErrorsOfTheKdc(int type, int code, SecurityError expected)
    {
        using var client = Client(new TestKdc { Refuse = asked => asked == type ? code : null });
        var error = await RefusesAsync(client, expected);
        Assert.Contains($"(Kerberos error {code})", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RefusesAWrongPassword()
    {
        foreach (var package in new[] { SecurityPackage.Kerberos, SecurityPackage.Negotiate })
        {
            var kdc = new TestKdc();
            using var client = Create(
                kdc, Options(package, new NetworkCredential("alice", "wrong", "EXAMPLE")));
            await RefusesAsync(client, SecurityError.LogonDenied);

            // Once, so that the account is not locked out.
            Assert.Equal(2, kdc.Authentications);
            Assert.True(kdc.IsDisposed);
        }
    }

    [Fact]
    public async Task RefusesAnAccountWithoutAnAesKey()
    {
        // An ETYPE-INFO2 with RC4 alone.
        var methods = Convert.FromHexString("30143012A103020113A20B040930073005A003020117");
        using var client = Client(new TestKdc
        {
            Alter = (_, reply) => KerberosAsn.GetMessageType(reply) == 30
                ? TestKdc.WriteError(25, DateTimeOffset.UtcNow, methods)
                : reply,
        });
        await RefusesAsync(client, SecurityError.Other);
    }

    [Fact]
    public async Task RefusesRepliesThatDoNotFit()
    {
        using var nonce = Client(new TestKdc { NonceOffset = 1 });
        await RefusesAsync(nonce, SecurityError.MessageAltered);
        using var service = Client(new TestKdc { OtherService = "host/other.example.com" });
        await RefusesAsync(service, SecurityError.MessageAltered);
    }

    /// <summary>Whatever comes instead of a reply is refused, not a crash.</summary>
    [Theory]
    [InlineData(KdcRequest.Authentication)]
    [InlineData(KdcRequest.TicketGranting)]
    public async Task RefusesAlteredReplies(int type)
    {
        var random = new Random(20261223);
        for (var round = 0; round < 300; round++)
        {
            var kdc = new TestKdc
            {
                RequiresPreAuthentication = round % 2 == 0,
                Alter = (asked, reply) =>
                {
                    if (asked != type)
                    {
                        return reply;
                    }

                    switch (round % 5)
                    {
                        case 0:
                            return reply[..random.Next(reply.Length)];
                        case 1:
                            return [.. reply, 0];
                        case 2:
                            random.NextBytes(reply);
                            return reply;
                        default:
                            var limit = round < 150 ? 60 : reply.Length;
                            reply[random.Next(Math.Min(reply.Length, limit))] ^= (byte)random.Next(1, 256);
                            return reply;
                    }
                },
            };
            using var client = Client(kdc);
            var error = await Record.ExceptionAsync(async () => await client.StepAsync(default));

            // What nothing protects, such as the text of an error, may be anything.
            Assert.True(error is null or SecurityContextException, error?.ToString());
            Assert.Equal(error is not null, kdc.IsDisposed);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesAnAlteredAnswerOfTheServer(bool dceStyle)
    {
        for (var index = 0; ; index += 3)
        {
            using var client = Client(new TestKdc(), dceStyle: dceStyle);
            using var server = Server(dceStyle: dceStyle);
            var token = (await server.StepAsync((await client.StepAsync(default)).Token)).Token.ToArray();
            if (index >= token.Length)
            {
                break;
            }

            token[index] ^= 1;
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(token));
            Assert.NotNull(error.Message);
            Assert.False(client.IsComplete);
        }
    }

    /// <summary>The answer to another authentication of the same client, with the same ticket or not.</summary>
    [Fact]
    public async Task RefusesTheAnswerToAnotherRequest()
    {
        using var client = Client(new TestKdc());
        using var other = Client(new TestKdc());
        using var server = Server();
        _ = await client.StepAsync(default);
        var answer = await server.StepAsync((await other.StepAsync(default)).Token);
        await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(answer.Token));
    }

    /// <summary>A server proves itself with the time in the authenticator, and not only with the key.</summary>
    [Theory]
    [InlineData(0, 0, true, true, 18)]
    [InlineData(1, 0, true, false, 18)]
    [InlineData(0, 1, true, false, 18)]
    [InlineData(0, 0, false, false, 18)]
    [InlineData(0, 0, true, true, 19)]
    [InlineData(0, 0, true, true, 20)]
    public async Task ChecksTheProofOfTheServer(
        int seconds, int microseconds, bool hasNumber, bool isAccepted, int sessionKeyType)
    {
        using var kdc = new TestKdc { SessionKeyType = EncryptionType.Find(sessionKeyType)! };
        using var client = Client(kdc);
        var request = KerberosFraming.Decode((await client.StepAsync(default)).Token);
        Assert.Equal(KerberosFraming.ApplicationRequest, request.Type);

        var (session, authenticator) = kdc.ReadRequest(request.Message);
        using (session)
        {
            var part = new ApplicationReplyPart(
                authenticator.Time.AddSeconds(seconds), authenticator.Microseconds + microseconds, null, hasNumber ? 5u : null);
            var reply = KerberosFraming.Encode(
                KerberosFraming.ApplicationReply, ApplicationReply.Encode(EncryptedData.Encrypt(session, 12, part.Encode())));
            if (!isAccepted)
            {
                await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(reply));
                return;
            }

            // Without a key of the server's, that of the client is for the messages.
            Assert.True((await client.StepAsync(reply)).IsComplete);
            Assert.Equal(authenticator.Subkey, client.GetSessionKey());
            using var server = new KerberosProtection(
                new KerberosKey(session.Type, authenticator.Subkey), false, false, 5, authenticator.SequenceNumber, false);
            server.VerifySignature("one"u8, client.Sign("one"u8));
            Assert.Equal("two"u8.ToArray(), client.Unwrap(server.Wrap("two"u8), out _));
        }
    }

    /// <summary>A server that ends without its AP-REP did not prove that it has the key of the service.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    public async Task TheServerHasToProveItself(SecurityPackage package, bool protects)
    {
        using var client = Create(new TestKdc(), Options(package, sign: protects, encrypt: protects));
        Assert.False((await client.StepAsync(default)).IsComplete);

        // Either nothing, or SPNEGO's accept-completed without a token.
        var end = package == SecurityPackage.Kerberos ? Array.Empty<byte>() : [0xA1, 7, 0x30, 5, 0xA0, 3, 0x0A, 1, 0];
        await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(end));
        Assert.False(client.IsComplete);
    }

    /// <summary>
    /// A name in another encoding than UTF-8 is refused, but a text that nobody reads hides no error.
    /// </summary>
    [Fact]
    public void ReadsOnlyUtf8ButTheErrorInAnyCase()
    {
        var error = new KerberosError(KerberosErrorCode.TimeSkew, DateTimeOffset.UtcNow, [1])
            .Encode(TestKdc.Realm, PrincipalName.OfTicketGranting(TestKdc.Realm), "Cl? inconnue");
        error[error.AsSpan().IndexOf((byte)'?')] = 0xE9;
        var decoded = KerberosError.Decode(error);
        Assert.Equal((KerberosErrorCode.TimeSkew, 1), (decoded.Code, decoded.Data!.Length));

        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteText("?lise");
        var name = writer.Encode();
        name[2] = 0xE9;
        Assert.Throws<WireFormatException>(() => new AsnReader(name, AsnEncodingRules.DER).ReadText());
    }

    [Fact]
    public async Task ReportsTheErrorOfTheServer()
    {
        var error = TestKdc.WriteError(KerberosErrorCode.NoKey, DateTimeOffset.UtcNow);
        foreach (var token in new[] { error, KerberosFraming.Encode(KerberosFraming.Error, error) })
        {
            using var client = Client(new TestKdc());
            _ = await client.StepAsync(default);
            var refusal = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(token));
            Assert.Equal(SecurityError.UnknownTarget, refusal.Error);
        }
    }

    /// <summary>What stops Kerberos before it starts, and leaves NTLM.</summary>
    [Theory]
    [InlineData(KerberosErrorCode.ClientUnknown)]
    [InlineData(KerberosErrorCode.ServiceUnknown)]
    [InlineData(KerberosErrorCode.WrongRealm)]
    [InlineData(KerberosErrorCode.TimeSkew)]
    [InlineData(null)]
    public async Task GoesOnWithNtlm(int? code)
    {
        IKdcClient kdc = code is null ? new NoKdc() : new TestKdc { Refuse = _ => code };
        using var client = Create(kdc, Options(SecurityPackage.Negotiate, binding: Peers.Binding));
        using var server = Peers.Server(SecurityPackage.Negotiate, Peers.Binding, requireBinding: true);
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("NTLM", client.PackageName);
        Peers.ExchangeMessages(client, server);
    }

    /// <summary>The server that takes NTLM instead of Kerberos has to sign the list of what was offered.</summary>
    [Fact]
    public async Task LetsTheServerChooseNtlm()
    {
        using var client = Client(new TestKdc(), SecurityPackage.Negotiate);
        using var server = Peers.Server(SecurityPackage.Negotiate);
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("NTLM", client.PackageName);
        Peers.ExchangeMessages(client, server);
    }

    [Theory]
    [InlineData("host/192.0.2.1")]
    [InlineData("host/2001:db8::1")]
    [InlineData("host/[2001:db8::1]:443")]
    public async Task DoesNotAskAKdcAboutAddresses(string target)
    {
        using var client = ManagedSecurityContext.CreateClient(
            Options(SecurityPackage.Negotiate, target: target),
            static () => throw new InvalidOperationException("no KDC is needed"));
        using var server = Peers.Server(SecurityPackage.Negotiate);
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal("NTLM", client.PackageName);
    }

    [Fact]
    public async Task NeedsARealm()
    {
        using var client = Create(
            new TestKdc(), Options(SecurityPackage.Kerberos, new NetworkCredential("alice", Peers.Password)));
        var error = await RefusesAsync(client, SecurityError.NoAuthority);
        Assert.Equal(NoAuthorityStatus, error.Status);
    }

    [Theory]
    [InlineData("server.example.com")]
    [InlineData("/server.example.com")]
    [InlineData("host/")]
    [InlineData("host//server")]
    public void RefusesANameThatIsNoServicePrincipalName(string target) => Assert.Throws<ArgumentException>(
        () => Create(new TestKdc(), Options(SecurityPackage.Kerberos, target: target)));

    [Fact]
    public void RefusesAnNtHash()
    {
        var hash = new NetworkCredential("alice", "$NTLM$:0123456789abcdef0123456789abcdef", "EXAMPLE");
        Assert.Throws<ArgumentException>(() => Create(new TestKdc(), Options(SecurityPackage.Kerberos, hash)));
    }

    /// <summary>Whoever gives up does not wait for a KDC that does not answer.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StopsWhileTheKdcIsSilent(bool dispose)
    {
        var kdc = new SilentKdc();
        using var cancellation = new CancellationTokenSource();
        using var client = Create(kdc, Options(SecurityPackage.Negotiate));
        var step = client.StepAsync(default, cancellation.Token).AsTask();
        await kdc.Asked.WaitAsync(TimeSpan.FromSeconds(30));
        if (dispose)
        {
            client.Dispose();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => step.WaitAsync(TimeSpan.FromSeconds(30)));
        }
        else
        {
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => step.WaitAsync(TimeSpan.FromSeconds(30)));
        }
    }

    [Fact]
    public async Task KeepsSecretsOutOfItsTexts()
    {
        using var key = KerberosKey.Generate(EncryptionType.Aes256Sha1);
        Assert.DoesNotContain(Convert.ToHexString(key.Value), key.ToString(), StringComparison.OrdinalIgnoreCase);
        using var client = Create(
            new TestKdc(), Options(SecurityPackage.Kerberos, new NetworkCredential("alice", "wr0ng", "EXAMPLE")));
        var error = await RefusesAsync(client, SecurityError.LogonDenied);
        Assert.DoesNotContain("wr0ng", error.ToString(), StringComparison.Ordinal);
    }

    private static ClientSecurityOptions Options(
        SecurityPackage package,
        NetworkCredential? credential = null,
        string target = TestKdc.ServiceName,
        byte[]? binding = null,
        bool dceStyle = false,
        bool sign = true,
        bool encrypt = true,
        string? workstation = null) => new()
        {
            Package = package,
            Credential = credential ?? Peers.Account,
            TargetName = target,
            ChannelBinding = binding,
            DceStyle = dceStyle,
            Sign = sign,
            Encrypt = encrypt,
            Workstation = workstation,
        };

    private static ISecurityContext Create(IKdcClient kdc, ClientSecurityOptions options) =>
        ManagedSecurityContext.CreateClient(options, () => kdc);

    private static ISecurityContext Client(
        TestKdc kdc, SecurityPackage package = SecurityPackage.Kerberos, byte[]? binding = null, bool dceStyle = false) =>
        Create(kdc, Options(package, binding: binding, dceStyle: dceStyle));

    private static ISecurityContext Server(
        SecurityPackage package = SecurityPackage.Kerberos, byte[]? binding = null, bool dceStyle = false) =>
        SspiSecurityContextFactory.Instance.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [],
            KerberosKey = TestKdc.Service,
            ChannelBinding = binding,
            RequireChannelBinding = binding is not null,
            DceStyle = dceStyle,
        });

    private static async Task<SecurityContextException> RefusesAsync(ISecurityContext client, SecurityError expected)
    {
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(default));
        Assert.Equal(expected, error.Error);
        return error;
    }

    private sealed class SilentKdc : IKdcClient
    {
        private readonly TaskCompletionSource _asked = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal Task Asked => _asked.Task;

        public string GetRealm(string domain) => TestKdc.Realm;

        public async ValueTask<ReadOnlyMemory<byte>> SendAsync(
            string realm, bool isHome, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
        {
            _asked.SetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return default;
        }

        public void Dispose()
        {
        }
    }
}
