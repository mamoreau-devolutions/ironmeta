using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Connector;

/// <summary>
/// <see cref="ClientConnector"/> against <see cref="ServerConnector"/>: real key exchanges and packet protection on both
/// sides, in memory.
/// </summary>
public class ServerPairTests
{
    private const string Agent = ChannelRequestKind.AuthAgentName;
    private static readonly SshAlgorithms Algorithms = NativeAlgorithms.Default;
    private static readonly UserKey HostKey1 = UserKey.Generate(NativeAlgorithms.Ed25519);
    private static readonly UserKey RsaKey = new(KeyType.Rsa.Generate());

    [Fact]
    public void PasswordLoginAndExec()
    {
        using var pair = Pair.LoggedIn();
        Assert.Equal("ssh-ed25519", pair.Client.HostKey!.KeyType.Name);
        Assert.Equal(pair.Client.SessionId, pair.Server.SessionId);
        Assert.Equal(("hello\n", 0u), pair.ExecText("echo hello"));
        Assert.Equal(127u, pair.Exec("nope").Status);
    }

    /// <summary>Each old algorithm, with an RSA host key and an RSA login, both signed with SHA-1.</summary>
    [Theory]
    [InlineData("aes128-cbc", "hmac-sha1")]
    [InlineData("aes192-cbc", "hmac-sha2-256")]
    [InlineData("aes256-cbc", "hmac-sha1-etm@openssh.com")]
    [InlineData("3des-cbc", "hmac-sha1")]
    [InlineData("3des-cbc", "hmac-sha2-512-etm@openssh.com")]
    [InlineData("aes192-ctr", "hmac-sha1")]
    [InlineData("aes128-cbc", "hmac-sha1", "diffie-hellman-group1-sha1")]
    [InlineData("aes128-cbc", "hmac-sha1", "diffie-hellman-group14-sha1")]
    [InlineData("aes128-cbc", "hmac-sha1", "diffie-hellman-group-exchange-sha1")]
    [InlineData("aes128-cbc", "hmac-sha1", "diffie-hellman-group-exchange-sha256")]
    [InlineData("aes128-cbc", "hmac-sha1", "diffie-hellman-group14-sha256")]
    public void LegacyAlgorithms(string cipher, string mac, string kex = "ecdh-sha2-nistp256")
    {
        var legacy = Algorithms.WithLegacy();
        var old = legacy with
        {
            KexMethods = [legacy.FindKexMethod(kex)!],
            Ciphers = [legacy.FindCipher(cipher)!],
            Macs = [legacy.FindMac(mac)!],
        };
        ClientConfig Client(ClientConfig config) => config with
        {
            Credentials = new ClientCredentials("user") { PrivateKeys = [RsaKey] },
            AuthMethods = [AuthMethodKind.PublicKey],
        };
        ServerConfig Server(ServerConfig config) => new ServerConfig(RsaKey)
        {
            Algorithms = old,
            HostKeyAlgorithms = ["ssh-rsa"],
            AuthorizedKeys = [("user", RsaKey.PublicKeyBlob)],
        };
        using var pair = Pair.LoggedIn(config => Client(config) with { Algorithms = legacy }, Server);
        Assert.Equal(("hello\n", 0u), pair.ExecText("echo hello"));
        pair.Client.Rekey();
        Assert.Equal(("again\n", 0u), pair.ExecText("echo again"));

        // Nobody gets them without asking.
        using var modern = new Pair(Client, Server);
        Assert.Equal(
            SshConnectionError.NoCommonAlgorithm, Assert.Throws<SshConnectionException>(() => modern.Pump()).Error);
    }

    /// <summary>
    /// Data without a byte, and the end of the data or of the command said again and again, take no window: a server could make
    /// any number of them wait for an application that does not read.
    /// </summary>
    [Fact]
    public void MessagesThatTakeNoWindow()
    {
        using var pair = Pair.LoggedIn();
        var channel = pair.Client.OpenChannel(new ChannelType.Session());
        pair.Pump();
        for (var i = 0; i < 3; i++)
        {
            pair.Server.SendRaw(new ChannelData(channel.Number, Array.Empty<byte>()).ToArray());
            pair.Server.SendRaw(new ChannelExtendedData(channel.Number, ChannelExtendedData.Stderr, Array.Empty<byte>()).ToArray());
            pair.Server.SendRaw(new ChannelEof(channel.Number).ToArray());
            pair.Server.SendRaw(
                new ChannelRequest(channel.Number, false, new ChannelRequestKind.ExitStatus((uint)i)).ToArray());
            pair.Server.SendRaw(new ChannelRequest(
                channel.Number, false, new ChannelRequestKind.ExitSignal("TERM", false, new string('x', 1000), "")).ToArray());
        }

        Assert.Equal([new ClientEvent.ChannelEof(channel), new ClientEvent.ExitStatus(channel, 0)], pair.Pump());
    }

    /// <summary>A server that sends banners without end filled the memory of the client.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(10_000)]
    public void BannersAreBounded(int length)
    {
        // The login waits for the password.
        using var pair = new Pair(client: c => c with
        {
            Credentials = new ClientCredentials("user"),
            AuthMethods = [AuthMethodKind.Password],
            AskUser = true,
        });
        pair.Pump();
        Assert.False(pair.Client.IsAuthenticated);
        var banner = new UserauthBanner(new string('b', length)).ToArray();
        for (var i = 0; i < 20_000; i++)
        {
            pair.Server.SendRaw(banner);
        }

        var received = pair.Pump().OfType<ClientEvent.Banner>().ToList();
        Assert.InRange(received.Count, 100, 17_000);
        Assert.InRange(received.Sum(b => b.Text.Length), 0, 1 << 20);
        pair.Client.ProvidePassword("secret");
        pair.Pump();
        Assert.True(pair.Client.IsAuthenticated);

        // There are none after the login.
        pair.Server.SendRaw(new UserauthBanner("late").ToArray());
        Assert.Empty(pair.Pump());
    }

    [Fact]
    public void WrongPasswordIsRefused()
    {
        using var pair = new Pair(password: "wrong");
        var error = Assert.Throws<SshConnectionException>(() => pair.Pump());
        Assert.Equal(SshConnectionError.AuthenticationFailed, error.Error);
        Assert.Equal(["publickey", "password"], error.AuthenticationMethods!);
    }

    /// <summary>A key of each type, after another key the server does not know.</summary>
    [Theory]
    [InlineData("ssh-ed25519")]
    [InlineData("ecdsa-sha2-nistp256")]
    [InlineData("ecdsa-sha2-nistp384")]
    [InlineData("ecdsa-sha2-nistp521")]
    [InlineData("ssh-rsa")]
    public void PublicKeyLogin(string type)
    {
        using var key = UserKey.Generate(Algorithms.FindKeyType(type));
        using var other = UserKey.Generate();
        using var pair = new Pair(
            client: c => c with
            {
                Credentials = new ClientCredentials("user") { PrivateKeys = [other, key] },
                AuthMethods = [AuthMethodKind.PublicKey],
            },
            server: s => s with { AuthorizedKeys = [("user", key.PublicKeyBlob)] });
        Assert.Contains(new ClientEvent.Authenticated(), pair.Pump());
        Assert.Contains(new ServerEvent.Authenticated("user", "publickey"), pair.ServerEvents);
    }

    /// <summary>A certificate from a trusted authority logs in as its principal only.</summary>
    [Theory]
    [InlineData("user", true)]
    [InlineData("other", false)]
    public void CertificateLogin(string principal, bool accepted)
    {
        using var authority = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var key = UserKey.Generate();
        var options = UserCertificateOptions.Create("id", [principal], TimeSpan.FromMinutes(10));
        var line = authority.SignUserCertificate(HostKey.Parse(key.PublicKeyBlob, Algorithms), options);
        using var certified = key.WithCertificate(line, Algorithms);
        using var pair = new Pair(
            client: c => c with
            {
                Credentials = new ClientCredentials("user") { PrivateKeys = [certified] },
                AuthMethods = [AuthMethodKind.PublicKey],
            },
            server: s => s with { TrustedUserAuthorities = [authority.PublicKeyBlob] });
        if (accepted)
        {
            pair.Pump();
            Assert.True(pair.Client.IsAuthenticated);
        }
        else
        {
            Assert.Throws<SshConnectionException>(() => pair.Pump());
        }
    }

    /// <summary>
    /// A certificate without <c>permit-pty</c> and the like logged in to a server that let it do everything. When its key is
    /// listed as well, the certificate says nothing.
    /// </summary>
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public void ACertificateLoginDoesWhatTheCertificatePermits(bool permitsAll, bool isListed)
    {
        using var authority = UserKey.Generate();
        using var key = UserKey.Generate();
        var options = UserCertificateOptions.Create("id", ["user"], TimeSpan.FromMinutes(10)) with { PermitAll = permitsAll };
        using var certified = key.WithCertificate(
            authority.SignUserCertificate(HostKey.Parse(key.PublicKeyBlob, Algorithms), options), Algorithms);
        using var pair = Pair.LoggedIn(
            client: c => c with
            {
                Credentials = new ClientCredentials("user") { PrivateKeys = [certified] },
                AuthMethods = [AuthMethodKind.PublicKey],
            },
            server: s => s with
            {
                AuthorizedKeys = isListed ? [("user", certified.AuthenticationBlob)] : [],
                TrustedUserAuthorities = [authority.PublicKeyBlob],
                AllowTcpipForward = true,
                AllowStreamlocalForward = true,
                AllowAgentForwarding = true,
                AllowX11Forwarding = true,
                DirectTcpipTargets = [("echo", 7)],
                DirectStreamlocalTargets = ["/run/echo"],
            });
        var isPermitted = permitsAll || isListed;
        var channel = pair.OpenSession();
        Assert.Equal(isPermitted, pair.Ask(channel, new ChannelRequestKind.Pty("xterm", 80, 24, 0, 0, TerminalModes.Empty)));
        Assert.Equal(isPermitted, pair.Ask(channel, new ChannelRequestKind.Other(Agent, [])));
        Assert.Equal(isPermitted, pair.Ask(channel, new ChannelRequestKind.X11(false, "MIT-MAGIC-COOKIE-1", "00", 0)));
        Assert.True(pair.Ask(channel, new ChannelRequestKind.Shell()));

        pair.Forward("localhost", 8080);
        pair.Client.SendGlobalRequest(new GlobalRequestKind.StreamlocalForward("/run/forwarded"), true);
        Assert.Equal([isPermitted, isPermitted], pair.GlobalResults());
        foreach (var type in new ChannelType[]
            { new ChannelType.DirectTcpip("echo", 7, "h", 1), new ChannelType.DirectStreamlocal("/run/echo") })
        {
            pair.Client.OpenChannel(type);
            Assert.Equal(isPermitted, pair.Pump().OfType<ClientEvent.ChannelOpened>().Any());
        }
    }

    /// <summary>
    /// While the application decides on a login, no more than a few further requests are kept, however many tries there are.
    /// </summary>
    [Fact]
    public void LoginRequestsThatWaitAreFew()
    {
        using var pair = Pair.BeforeLogin(s => s with { Delegate = true, MaxAuthTries = int.MaxValue });
        for (var i = 0; i < 17; i++)
        {
            pair.SendAuth(new AuthMethod.Password("x"));
        }

        Assert.Throws<SshConnectionException>(() => pair.SendAuth(new AuthMethod.Password("x")));
    }

    [Fact]
    public void KeyboardInteractiveLogin()
    {
        using var pair = new Pair(
            client: c => c with { AuthMethods = [AuthMethodKind.KeyboardInteractive] },
            server: s => s with { KeyboardInteractive = [new Prompt("User: ", true), new Prompt("Password: ", false)] });
        pair.Pump();
        Assert.Contains(new ServerEvent.Authenticated("user", "keyboard-interactive"), pair.ServerEvents);
    }

    [Fact]
    public void LargeTransfersAndRekeysBothWays()
    {
        using var pair = Pair.LoggedIn();
        LargeTransfers(pair, 3 << 20);
    }

    /// <summary>
    /// <c>zlib</c> (from the first <c>NEWKEYS</c>) and <c>zlib@openssh.com</c> (from the login), through large transfers and
    /// rekeys both ways, which restart the streams.
    /// </summary>
    [Theory]
    [InlineData(new[] { Compression.ZlibOpenSsh, Compression.None }, new[] { Compression.None, Compression.ZlibOpenSsh }, Compression.ZlibOpenSsh)]
    [InlineData(new[] { Compression.Zlib, Compression.None }, new[] { Compression.None, Compression.Zlib }, Compression.Zlib)]
    [InlineData(new[] { Compression.Zlib, Compression.None }, new[] { Compression.None, Compression.ZlibOpenSsh }, Compression.None)]
    public void CompressionThroughTransfersAndRekeys(Compression[] client, Compression[] server, Compression expected)
    {
        using var pair = new Pair(c => c with { Compression = client }, s => s with { Compression = server });
        pair.Pump();
        Assert.Equal(expected, pair.Client.Negotiated!.ClientToServer.Compression);
        Assert.Equal(expected, pair.Client.Negotiated.ServerToClient.Compression);
        LargeTransfers(pair, 1 << 20);
    }

    /// <summary>Every cipher, and the MACs with a cipher that needs one.</summary>
    [Fact]
    public void EveryCipherAndMac()
    {
        foreach (var cipher in Algorithms.Ciphers)
        {
            foreach (var mac in cipher.IsAead ? Algorithms.Macs.Take(1) : Algorithms.Macs)
            {
                using var pair = new Pair(c => c with { Algorithms = Algorithms with { Ciphers = [cipher], Macs = [mac] } });
                pair.Pump();
                Assert.Equal(cipher, pair.Client.Negotiated!.ClientToServer.Cipher);
                Assert.Equal(cipher.IsAead ? null : mac, pair.Client.Negotiated.ServerToClient.Mac);
                LargeTransfers(pair, 100_000);
            }
        }
    }

    [Fact]
    public void EveryKeyExchangeAndHostKeyAlgorithm()
    {
        var keys = Algorithms.KeyTypes.Where(type => type != KeyType.Rsa).Select(type => UserKey.Generate(type)).ToList();
        foreach (var method in Algorithms.KexMethods)
        {
            Login(method, "ssh-ed25519");
        }

        foreach (var algorithm in Algorithms.SignatureAlgorithms)
        {
            Login(Algorithms.FindKexMethod("curve25519-sha256")!, algorithm);
        }

        keys.ForEach(key => key.Dispose());

        void Login(KexMethod method, string hostKey)
        {
            using var pair = new Pair(
                c => c with { Algorithms = Algorithms with { KexMethods = [method] }, HostKeyAlgorithms = [hostKey] },
                s => s with { ExtraHostKeys = [RsaKey, .. keys] });
            pair.Pump();
            Assert.Equal((method.Name, hostKey), (pair.Client.Negotiated!.Kex.Name, pair.Client.Negotiated.HostKeyAlgorithm));
            Assert.Equal(("ok\n", 0u), pair.ExecText("echo ok"));
        }
    }

    /// <summary>
    /// Both sides take a post-quantum method by default, whichever one the peer has; with a peer that has none, the best
    /// classical one.
    /// </summary>
    [Fact]
    public void PostQuantumKeyExchangeByDefault()
    {
        var all = Algorithms.KexMethods;
        var quantum = all.Where(method => method.Name.StartsWith("mlkem", StringComparison.Ordinal)).ToList();
        var classical = all.Except(quantum).ToList();
        Assert.Equal(all, quantum.Concat(classical));
        Assert.Equal(all[0].Name, Negotiated(all, all));
        foreach (var method in quantum)
        {
            // The peer prefers the classical methods.
            Assert.Equal(method.Name, Negotiated(all, [.. classical, method]));
            Assert.Equal(method.Name, Negotiated([method, classical[0]], all));
        }

        Assert.Equal(classical[0].Name, Negotiated(all, classical));
        Assert.Equal(classical[0].Name, Negotiated(classical, all));

        static string Negotiated(IReadOnlyList<KexMethod> client, IReadOnlyList<KexMethod> server)
        {
            using var pair = new Pair(
                c => c with { Algorithms = Algorithms with { KexMethods = client } },
                s => s with { Algorithms = Algorithms with { KexMethods = server } });
            pair.Pump();
            return pair.Client.Negotiated!.Kex.Name;
        }
    }

    /// <summary>
    /// The server lists its keys after the login; the client has it prove the ones that the key exchange did not, and
    /// reports them all.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void HostKeysAreRotated(bool update)
    {
        using var extra = UserKey.Generate();
        using var pair = new Pair(
            c => c with { UpdateHostKeys = update },
            s => s with { ExtraHostKeys = [RsaKey, extra] });
        var reported = pair.Pump().OfType<ClientEvent.HostKeys>().SelectMany(e => e.Keys).ToList();
        Assert.True(pair.Client.IsAuthenticated);
        Assert.Equal(
            update ? new[] { HostKey1.PublicKeyBlob, RsaKey.PublicKeyBlob, extra.PublicKeyBlob } : [], reported);
    }

    [Fact]
    public void HostCertificates()
    {
        using var authority = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var stranger = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var ecdsa = UserKey.Generate();
        var certificates = new[] { HostKey1, RsaKey, ecdsa }
            .Select(key => TestCertificate.Create(key, authority, TestCertificate.Host, ["server.test"])).ToList();
        var trusted = KnownHosts.FormatAuthorityLine("server.test", Parse(authority));
        foreach (var algorithm in new[] { "ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256" })
        {
            var name = algorithm + KeyType.CertificateSuffix;
            using var pair = Create(trusted, name);
            pair.Pump();
            Assert.True(pair.Client.IsAuthenticated);
            Assert.Equal(name, pair.Client.Negotiated!.HostKeyAlgorithm);
            Assert.True(pair.Client.HostKey!.Certificate!.IsHost);
        }

        // By default the client prefers certificates when an authority covers the host.
        using (var pair = Create(trusted))
        {
            pair.Pump();
            Assert.EndsWith(KeyType.CertificateSuffix, pair.Client.Negotiated!.HostKeyAlgorithm);
        }

        using (var pair = Create(KnownHosts.FormatAuthorityLine("server.test", Parse(stranger))))
        {
            var error = Assert.Throws<SshConnectionException>(() => pair.Pump());
            Assert.Equal(SshConnectionError.HostKeyRejected, error.Error);
            Assert.Equal(KnownHostStatus.Unknown, error.HostKeyStatus);
            Assert.NotNull(error.HostKey);
        }

        // A plain known key still works.
        using (var pair = Create(KnownHosts.FormatLine("server.test", Parse(HostKey1))))
        {
            pair.Pump();
            Assert.Equal("ssh-ed25519", pair.Client.Negotiated!.HostKeyAlgorithm);
        }

        // A certificate of a key that the server does not hold.
        var wrong = TestCertificate.Create(stranger, authority, TestCertificate.Host, ["server.test"]);
        Assert.Throws<ArgumentException>(
            () => new ServerConnector(new ServerConfig(HostKey1) { Algorithms = Algorithms, HostCertificates = [wrong] }));

        Pair Create(string knownHosts, string? algorithm = null) => new(
            c => c with
            {
                HostKeyPolicy = new HostKeyPolicy.Known(KnownHosts.Parse(knownHosts, Algorithms), "server.test", 22),
                HostKeyAlgorithms = algorithm is null ? null : [algorithm],
            },
            s => s with { ExtraHostKeys = [RsaKey, ecdsa], HostCertificates = certificates });
    }

    /// <summary>The application decides on the host key: until then nothing more leaves, above all no credential.</summary>
    [Fact]
    public void TheApplicationDecidesOnTheHostKey()
    {
        var policy = new HostKeyPolicy.Ask(new KnownHosts(), "server.test", 22);
        using var pair = new Pair(c => c with { HostKeyPolicy = policy });
        var question = Assert.IsType<ClientEvent.HostKeyReceived>(Assert.Single(pair.Pump()));
        Assert.Equal(KnownHostStatus.Unknown, question.Status);
        Assert.Equal(HostKey1.PublicKeyBlob, question.Key.Blob);
        Assert.Null(pair.Client.HostKey);
        Assert.Throws<InvalidOperationException>(pair.Client.Rekey);
        pair.Client.AcceptHostKey();
        Assert.Contains(new ClientEvent.Authenticated(), pair.Pump());
        Assert.Throws<InvalidOperationException>(pair.Client.AcceptHostKey);

        // Not asked again by a later key exchange.
        pair.Client.Rekey();
        Assert.Equal([new ClientEvent.KeyExchangeDone()], pair.Pump());

        using var refused = new Pair(c => c with { HostKeyPolicy = policy });
        refused.Pump();
        var error = refused.Client.RejectHostKey();
        Assert.Equal(SshConnectionError.HostKeyRejected, error.Error);
        Assert.Equal(question.Key.Blob, error.HostKey!.Blob);
        Assert.Equal(
            DisconnectReason.HostKeyNotVerifiable,
            Assert.Throws<SshConnectionException>(() => refused.Server.Receive(refused.Client.TakeOutput())).DisconnectReason);
    }

    /// <summary>With <see cref="ClientConfig.AskUser"/>, the missing or refused password comes from the application.</summary>
    [Fact]
    public void TheApplicationIsAskedForThePassword()
    {
        using var pair = new Pair(c => c with { AskUser = true }, password: "wrong");
        Assert.Contains(new ClientEvent.PasswordRequest(2), pair.Pump());
        pair.Client.ProvidePassword("still wrong");
        Assert.Equal([new ClientEvent.PasswordRequest(3)], pair.Pump());
        pair.Client.ProvidePassword("secret");
        Assert.Equal([new ClientEvent.Authenticated()], pair.Pump());
        Assert.Throws<InvalidOperationException>(() => pair.Client.ProvidePassword("secret"));

        using var limited = new Pair(c => c with { AskUser = true, MaxPasswordAttempts = 1 }, password: null);
        Assert.Contains(new ClientEvent.PasswordRequest(1), limited.Pump());
        limited.Client.ProvidePassword("wrong");
        Assert.Throws<SshConnectionException>(() => limited.Pump());

        using var declined = new Pair(c => c with { AskUser = true }, password: null);
        declined.Pump();
        var error = Assert.Throws<SshConnectionException>(() => declined.Client.ProvidePassword(null));
        Assert.Equal(SshConnectionError.AuthenticationFailed, error.Error);
    }

    [Fact]
    public void TheApplicationAnswersThePrompts()
    {
        IReadOnlyList<Prompt> prompts = [new Prompt("Name: ", true), new Prompt("Code: ", false)];
        using var pair = new Pair(
            c => c with { AskUser = true, AuthMethods = [AuthMethodKind.KeyboardInteractive, AuthMethodKind.Password] },
            s => s with { KeyboardInteractive = prompts },
            password: "wrong");
        Assert.Equal(prompts, pair.Pump().OfType<ClientEvent.PromptRequest>().Single().Prompts);
        Assert.Throws<ArgumentException>(() => pair.Client.AnswerPrompts(["one"]));
        pair.Client.AnswerPrompts(["", "wrong"]);
        Assert.IsType<ClientEvent.PromptRequest>(Assert.Single(pair.Pump()));

        // Declined: the next method.
        pair.Client.AnswerPrompts(null);
        Assert.Equal([new ClientEvent.PasswordRequest(2)], pair.Pump());
        pair.Client.ProvidePassword("secret");
        Assert.Equal([new ClientEvent.Authenticated()], pair.Pump());

        // An answer that comes too late is ignored.
        pair.Client.AnswerPrompts(["", ""]);
    }

    /// <summary>Kerberos on both sides, whose contexts the applications run.</summary>
    [Theory]
    [InlineData("user@EXAMPLE.TEST", "sig", "gssapi-with-mic")]
    [InlineData("other@EXAMPLE.TEST", "sig", "password")]
    [InlineData("user@OTHER.TEST", "sig", "password")]
    [InlineData("user", "sig", "password")]
    [InlineData("user@EXAMPLE.TEST", "bad", "password")]
    public void GssapiWithMic(string principal, string mic, string method)
    {
        using var pair = new Pair(
            c => c with { AuthMethods = [AuthMethodKind.GssapiWithMic, AuthMethodKind.Password] },
            s => s with { AcceptGssapi = true, KerberosPrincipals = [new UserSecret("user", "User@example.test")] });
        pair.OnServer = (server, e) =>
        {
            switch (e)
            {
                case ServerEvent.GssapiStep step when step.Token.AsSpan().SequenceEqual("one"u8):
                    Assert.True(step.IsFirst);
                    server.GssapiStep("reply"u8.ToArray(), false);
                    break;
                case ServerEvent.GssapiStep step:
                    Assert.Equal("two"u8.ToArray(), step.Token);
                    Assert.False(step.IsFirst);
                    Assert.Throws<InvalidOperationException>(() => server.GssapiVerified(principal));
                    server.GssapiStep([], true);
                    break;
                case ServerEvent.GssapiMic request when request.Mic.AsSpan().SequenceEqual("sig"u8):
                    Assert.Equal(pair.Client.GetGssapiMicData(), request.Data);
                    server.GssapiVerified(principal);
                    break;
                case ServerEvent.GssapiMic request:
                    server.GssapiFailed();
                    break;
            }
        };
        Assert.Empty(pair.Pump().OfType<ClientEvent.GssapiStep>().Single().ServerToken);
        pair.Client.GssapiStep("one"u8.ToArray(), null);
        Assert.Equal("reply"u8.ToArray(), pair.Pump().OfType<ClientEvent.GssapiStep>().Single().ServerToken);
        pair.Client.GssapiStep("two"u8.ToArray(), System.Text.Encoding.ASCII.GetBytes(mic));
        pair.Pump();
        Assert.Contains(new ServerEvent.Authenticated("user", method), pair.ServerEvents);
    }

    /// <summary>A Kerberos context that fails on the server fails the method, and the client goes on to the next one.</summary>
    [Fact]
    public void ABadKerberosTokenFailsGssapiWithMic()
    {
        using var pair = new Pair(
            c => c with { AuthMethods = [AuthMethodKind.GssapiWithMic, AuthMethodKind.Password] },
            s => s with { AcceptGssapi = true });
        pair.OnServer = (server, e) =>
        {
            if (e is ServerEvent.GssapiStep)
            {
                server.GssapiFailed();
            }
        };
        pair.Pump();
        pair.Client.GssapiStep([0x60, 0x0b, 0x06], null);
        Assert.Equal([new ClientEvent.Authenticated()], pair.Pump());
    }

    /// <summary>Channels past the limit of either side are refused, and the connection goes on.</summary>
    [Fact]
    public void ChannelLimits()
    {
        using var pair = Pair.LoggedIn(
            c => c with { MaxChannels = 3 }, s => s with { MaxChannels = 4, AllowTcpipForward = true });
        pair.Client.OpenChannel(new ChannelType.Session());
        pair.Client.OpenChannel(new ChannelType.Session());
        pair.Pump();

        // The client holds two channels, and one forwarded connection fills it.
        pair.Forward("localhost", 7000);
        pair.Pump();
        var first = pair.Server.OpenForwarded("localhost", 7000, "127.0.0.1", 1);
        var second = pair.Server.OpenForwarded("localhost", 7000, "127.0.0.1", 2);
        pair.ServerEvents.Clear();
        pair.Pump();
        Assert.Equal(
            [new ServerEvent.ChannelConfirmed(first), new ServerEvent.ChannelRefused(second)], pair.ServerEvents);

        // The server has three, and the client's next one fills it.
        var channels = Enumerable.Range(0, 2).Select(_ => pair.Client.OpenChannel(new ChannelType.Session())).ToList();
        var events = pair.Pump();
        Assert.Contains(new ClientEvent.ChannelOpened(channels[0]), events);
        Assert.Contains(events, e => e is ClientEvent.ChannelOpenFailed f
            && f.Channel == channels[1] && f.Reason == ChannelOpenFailureReason.ResourceShortage);
    }

    /// <summary>The server disconnects after too many failures; the client's <c>none</c> is not one.</summary>
    [Theory]
    [InlineData(1, true)]
    [InlineData(2, false)]
    public void TooManyAuthenticationFailures(int max, bool disconnected)
    {
        using var pair = new Pair(server: s => s with { MaxAuthTries = max }, password: "wrong");
        SshConnectionException? serverError = null, clientError = null;
        while (clientError is null)
        {
            var output = pair.Client.TakeOutput();
            serverError ??= Record.Exception(() => pair.Server.Receive(output)) as SshConnectionException;
            clientError = Record.Exception(() => pair.Client.Receive(pair.Server.TakeOutput())) as SshConnectionException;
        }

        Assert.Equal(disconnected, serverError is not null);
        Assert.Equal(
            disconnected ? SshConnectionError.Disconnected : SshConnectionError.AuthenticationFailed, clientError.Error);
        if (disconnected)
        {
            Assert.Equal(DisconnectReason.NoMoreAuthMethodsAvailable, clientError.DisconnectReason);
        }
    }

    [Fact]
    public void ForwardLimit()
    {
        using var pair = Pair.LoggedIn(server: s => s with { AllowTcpipForward = true, MaxForwards = 1 });
        pair.Forward("localhost", 7000);
        pair.Forward("localhost", 7001);
        Assert.Equal([true, false], pair.GlobalResults());
        pair.Client.SendGlobalRequest(new GlobalRequestKind.CancelTcpipForward("localhost", 7000), true);
        pair.Forward("localhost", 7001);
        Assert.Equal([true, true], pair.GlobalResults());
    }

    /// <summary>
    /// Strict key exchange (CVE-2023-48795): on both sides, an <c>SSH_MSG_IGNORE</c> before the peer's <c>KEXINIT</c>, or
    /// between it and the first <c>NEWKEYS</c>, ends the connection.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void StrictKeyExchangeRefusesInjectedPackets(bool beforeKexInit)
    {
        using (var pair = new Pair())
        {
            Fails(() => pair.Server.Receive(Splice(pair.Client.TakeOutput())));
        }

        using (var pair = new Pair())
        {
            pair.Server.Receive(pair.Client.TakeOutput());
            Fails(() => pair.Client.Receive(Splice(pair.Server.TakeOutput())));
        }

        static void Fails(Action action) =>
            Assert.Contains("strict key exchange", Assert.Throws<SshConnectionException>(action).Message);

        byte[] Splice(byte[] stream)
        {
            var packets = stream.AsSpan().IndexOf("\r\n"u8) + 2;
            var at = beforeKexInit
                ? packets
                : packets + 4 + BinaryPrimitives.ReadInt32BigEndian(stream.AsSpan(packets));
            return [.. stream.AsSpan(0, at), .. PlainPacket([2, 0, 0, 0, 0]), .. stream.AsSpan(at)];
        }
    }

    /// <summary>
    /// A client that sends more than it was granted is cut off, so that a proxy, which opens the window only as the other
    /// side takes the data, never buffers past it.
    /// </summary>
    [Fact]
    public void TheServerEnforcesTheChannelWindow()
    {
        using var pair = Pair.LoggedIn(server: s => s with { AutoWindowAdjust = false });
        pair.OpenSession();
        var data = new ChannelData(0, new byte[32 * 1024]).ToArray();
        for (var i = 0; i < 32; i++)
        {
            pair.Client.SendRaw(data);
            pair.Server.Receive(pair.Client.TakeOutput());
        }

        pair.Client.SendRaw(data);
        Assert.Contains(
            "window",
            Assert.Throws<SshConnectionException>(() => pair.Server.Receive(pair.Client.TakeOutput())).Message);
    }

    /// <summary>
    /// Round 1 bug: a peer that advertises a huge window and maximum packet got everything queued in one message.
    /// </summary>
    [Fact]
    public void ChannelDataIsCutToASanePacketSize()
    {
        using var pair = Pair.LoggedIn(server: s => s with { AllowTcpipForward = true });
        var session = pair.OpenSession();
        pair.Forward("localhost", 7000);
        pair.Pump();

        // A confirmation that claims a 4 GiB maximum maps the server's channel onto the client's session.
        var opened = pair.Server.OpenForwarded("localhost", 7000, "127.0.0.1", 1);
        pair.Client.SendRaw(
            new ChannelOpenConfirmation(opened.Number, session.Number, 2 << 20, uint.MaxValue, []).ToArray());
        pair.Server.Receive(pair.Client.TakeOutput());
        pair.Server.SendData(opened, new byte[200_000]);
        pair.Client.Receive(pair.Server.TakeOutput());
        var data = pair.Drain().OfType<ClientEvent.ChannelData>().ToList();
        Assert.Equal(200_000, data.Sum(e => e.Data.Length));
        Assert.All(data, e => Assert.InRange(e.Data.Length, 1, 32 * 1024));
    }

    /// <summary>
    /// Round 1 bugs: <c>tcpip-forward</c> for port 0 counted up past 65535, an explicit port above it was accepted, and the
    /// same address and port could be bound twice.
    /// </summary>
    [Fact]
    public void ForwardedPortsStayValidAndUnique()
    {
        using var pair = Pair.LoggedIn(server: s => s with { AllowTcpipForward = true, MaxForwards = 2 });
        pair.Forward("localhost", 70_000);
        pair.Forward("localhost", 7000);
        pair.Forward("localhost", 7000);
        Assert.Equal([false, true, false], pair.GlobalResults());
        for (var i = 0; i < 26_000; i++)
        {
            pair.Forward("any", 0);
            var result = Assert.IsType<ClientEvent.GlobalRequestResult>(Assert.Single(pair.Pump()));
            Assert.True(result.Success);
            var port = new RequestSuccess(result.Data).ReadBoundPort();
            Assert.InRange(port, 40000u, 65535u);
            pair.Client.SendGlobalRequest(new GlobalRequestKind.CancelTcpipForward("any", port), true);
            pair.Pump();
            pair.ServerEvents.Clear();
        }
    }

    /// <summary>
    /// Round 5 bug: RSA host keys proved themselves with <c>rsa-sha2-512</c> whatever the key exchange used, while OpenSSH's
    /// client wants the same algorithm.
    /// </summary>
    [Theory]
    [InlineData("rsa-sha2-256")]
    [InlineData("rsa-sha2-512")]
    public void RsaHostKeysProveWithTheAlgorithmOfTheKeyExchange(string algorithm)
    {
        using var pair = Pair.LoggedIn(
            c => c with { HostKeyAlgorithms = [algorithm] }, s => s with { ExtraHostKeys = [RsaKey] });
        var request = HostKeyRotation.EncodeStrings([RsaKey.PublicKeyBlob]);
        pair.Client.SendGlobalRequest(new GlobalRequestKind.Other(HostKeyRotation.ProveRequest, request), true);
        var result = Assert.IsType<ClientEvent.GlobalRequestResult>(Assert.Single(pair.Pump()));
        var signature = HostKeyRotation.DecodeStrings(result.Data).Single();
        Assert.Equal(System.Text.Encoding.ASCII.GetBytes(algorithm), signature[4..16]);
    }

    /// <summary>Round 4 bug: the same socket could be forwarded twice, so cancelling it once left it forwarded.</summary>
    [Fact]
    public void ASocketIsForwardedOnce()
    {
        using var pair = Pair.LoggedIn(server: s => s with { AllowStreamlocalForward = true });
        pair.Client.SendGlobalRequest(new GlobalRequestKind.StreamlocalForward("/run/a.sock"), true);
        pair.Client.SendGlobalRequest(new GlobalRequestKind.StreamlocalForward("/run/a.sock"), true);
        Assert.Equal([true, false], pair.GlobalResults());
    }

    /// <summary>Round 1 bug: a maximum packet of 0 stalled every write of the client for good.</summary>
    [Fact]
    public void AZeroMaximumPacketDoesNotStallTheClient()
    {
        using var pair = Pair.LoggedIn();

        // The open never reaches the server, which confirms it by hand.
        var channel = pair.Client.OpenChannel(new ChannelType.DirectTcpip("example", 80, "127.0.0.1", 1));
        pair.Client.TakeOutput();
        pair.Server.SendRaw(new ChannelOpenConfirmation(channel.Number, 99, 1024, 0, []).ToArray());
        pair.Client.Receive(pair.Server.TakeOutput());
        pair.Client.SendData(channel, "hello"u8);
        Assert.Equal(0, pair.Client.GetPendingLength(channel));
        Assert.True(pair.Client.HasOutput);
    }

    /// <summary>
    /// Round 1 bug: a request on a channel that the client had not confirmed yet went to its channel 0; and one after the
    /// server's CLOSE still went out.
    /// </summary>
    [Fact]
    public void ChannelRequestsNeedAConfirmedOpenChannel()
    {
        using var pair = Pair.LoggedIn(server: s => s with { AllowTcpipForward = true });
        pair.OpenSession();
        pair.Forward("localhost", 7000);
        pair.Pump();
        var exit = new ChannelRequestKind.ExitStatus(0);
        var opened = pair.Server.OpenForwarded("localhost", 7000, "127.0.0.1", 1);
        Assert.Throws<InvalidOperationException>(() => pair.Server.SendChannelRequest(opened, exit));
        pair.Pump();
        pair.Server.SendChannelRequest(opened, exit);
        pair.Server.CloseChannel(opened);
        Assert.Throws<InvalidOperationException>(() => pair.Server.SendChannelRequest(opened, exit));
    }

    /// <summary>
    /// Round 2 and 14 bugs: a wrongly guessed key exchange packet must be skipped, also when the guess is what both settle
    /// on although the server prefers another.
    /// </summary>
    [Theory]
    [InlineData("guess@example.com")]
    [InlineData("ecdh-sha2-nistp256")]
    public void AWronglyGuessedKexPacketIsIgnored(string guess)
    {
        var kexInit = ModuleTests.KexInit(
            guess + ",curve25519-sha256", "ssh-ed25519", "aes256-ctr", "hmac-sha2-256", true);
        var guessed = PlainPacket([30, 0xde, 0xad]);
        using var server = new ServerConnector(new ServerConfig(HostKey1) { Algorithms = Algorithms });
        server.Receive([.. "SSH-2.0-guesser\r\n"u8, .. PlainPacket(kexInit.ToArray()), .. guessed]);

        // The next one is read for real, and does not decode.
        Assert.ThrowsAny<WireFormatException>(() => server.Receive(guessed));
    }

    /// <summary>
    /// Round 2 bugs: both sides answered a channel request after they had sent their CLOSE (RFC 4254 section 5.3).
    /// </summary>
    [Fact]
    public void NothingFollowsAClose()
    {
        using var pair = Pair.LoggedIn();
        var channel = pair.OpenSession();
        pair.Client.CloseChannel(channel);
        pair.Client.TakeOutput();
        pair.Server.SendChannelRequest(new ChannelId(0), new ChannelRequestKind.Other("keepalive@openssh.com", []), true);
        pair.Client.Receive(pair.Server.TakeOutput());
        Assert.False(pair.Client.HasOutput);

        using var other = Pair.LoggedIn();
        channel = other.OpenSession();
        other.Server.CloseChannel(new ChannelId(0));
        other.Server.TakeOutput();
        other.Client.SendChannelRequest(channel, new ChannelRequestKind.Shell(), true);
        other.Server.Receive(other.Client.TakeOutput());
        Assert.False(other.Server.HasOutput);
    }

    /// <summary>Round 3 bug: a command that is not UTF-8 ended the connection. It is refused, and the next one runs.</summary>
    [Fact]
    public void ACommandThatIsNotUtf8IsOnlyRefused()
    {
        using var pair = Pair.LoggedIn();
        var channel = pair.OpenSession();
        pair.Client.SendChannelRequest(
            channel, new ChannelRequestKind.Other("exec", [0, 0, 0, 4, .. "caf"u8, 0xe9]), true);
        Assert.Equal([new ClientEvent.ChannelRequestResult(channel, false)], pair.Pump());
        pair.Client.SendChannelRequest(channel, new ChannelRequestKind.Shell(), true);
        Assert.Equal([new ClientEvent.ChannelRequestResult(channel, true)], pair.Pump());
    }

    /// <summary>Round 3 bug: without <c>server-sig-algs</c>, OpenSSH does not offer its RSA keys.</summary>
    [Fact]
    public void TheServerAnnouncesItsSignatureAlgorithms()
    {
        using var pair = Pair.LoggedIn();
        Assert.Equal(Algorithms.SignatureAlgorithms, pair.Client.ServerSignatureAlgorithms!);
        Assert.Contains("rsa-sha2-512", pair.Client.ServerSignatureAlgorithms!);
        Assert.DoesNotContain("ssh-rsa", pair.Client.ServerSignatureAlgorithms!);
    }

    /// <summary>Round 3 bug: a session number freed by a close kept its X11 permission for the next session.</summary>
    [Fact]
    public void X11PermissionEndsWithItsSession()
    {
        using var pair = Pair.LoggedIn(server: s => s with { AllowX11Forwarding = true });
        var first = pair.OpenSession();
        var x11 = new ChannelRequestKind.X11(false, X11Cookie.MitMagicCookie, new string('0', 32), 0);
        pair.Client.SendChannelRequest(first, x11, true);
        pair.Pump();
        pair.Server.OpenX11(new ChannelId(0), "127.0.0.1", 6000);
        Assert.IsType<ChannelType.X11>(pair.Pump().OfType<ClientEvent.ServerChannelOpened>().Single().Type);
        pair.Client.CloseChannel(first);
        pair.Pump();
        pair.OpenSession();
        Assert.Throws<InvalidOperationException>(() => pair.Server.OpenX11(new ChannelId(0), "127.0.0.1", 6000));
    }

    /// <summary>Round 6 bug: an open or a global request with a path that is not UTF-8 ended the connection.</summary>
    [Fact]
    public void MalformedOpensAndGlobalRequestsAreRefused()
    {
        using var pair = Pair.LoggedIn();
        byte[] path = [0, 0, 0, 5, .. "/caf"u8, 0xe9];
        var channel = pair.Client.OpenChannel(
            new ChannelType.Other("direct-streamlocal@openssh.com", [.. path, .. new byte[8]]));
        pair.Client.SendGlobalRequest(new GlobalRequestKind.Other("streamlocal-forward@openssh.com", path), true);
        var events = pair.Pump();
        Assert.Equal(2, events.Count);
        Assert.Equal(channel, Assert.IsType<ClientEvent.ChannelOpenFailed>(events[0]).Channel);
        Assert.False(Assert.IsType<ClientEvent.GlobalRequestResult>(events[1]).Success);
        pair.OpenSession();
    }

    /// <summary>
    /// Round 7 bug: the number of a closed channel went to the next one, so a late write or close reached that one.
    /// </summary>
    [Fact]
    public void ChannelNumbersAreNotReused()
    {
        using var pair = Pair.LoggedIn();
        var first = pair.OpenSession();
        pair.Client.CloseChannel(first);
        pair.Pump();
        Assert.NotEqual(first, pair.OpenSession());
        var (client, server) = (pair.Client, pair.Server);
        var zero = new ChannelId(0);
        foreach (var late in new Action[]
        {
            () => client.SendData(first, "late"u8),
            () => client.CloseChannel(first),
            () => server.SendData(zero, "late"u8),
            () => server.SendStderr(zero, "late"u8),
            () => server.SendChannelRequest(zero, new ChannelRequestKind.ExitStatus(0)),
            () => server.SendEof(zero),
            () => server.CloseChannel(zero),
        })
        {
            Assert.Throws<InvalidOperationException>(late);
        }
    }

    /// <summary>
    /// Round 7 bug: a channel that the server opened took the number reserved for one of the client's that waited for the
    /// application's answer.
    /// </summary>
    [Fact]
    public void AChannelOfTheServersBesideAPendingOpen()
    {
        using var pair = Pair.LoggedIn(server: s => s with { Delegate = true });
        var session = pair.Client.OpenChannel(new ChannelType.Session());
        pair.Pump();
        var pending = pair.ServerEvents.OfType<ServerEvent.ChannelOpenRequest>().Single().Channel;
        pair.Server.AddForward("127.0.0.1", 80);
        Assert.NotEqual(pending, pair.Server.OpenForwarded("127.0.0.1", 80, "198.51.100.7", 5555));
        pair.Server.AcceptChannel(pending);
        Assert.Contains(new ClientEvent.ChannelOpened(session), pair.Pump());
        Assert.Throws<InvalidOperationException>(() => pair.Server.AcceptChannel(pending));
    }

    /// <summary>
    /// Round 7 bug: the server granted window on a channel after its close, when the client may have forgotten it.
    /// </summary>
    [Fact]
    public void NoWindowAfterTheServersClose()
    {
        using var pair = Pair.LoggedIn();
        var channel = pair.OpenSession();
        pair.Server.CloseChannel(new ChannelId(0));

        // On its way when the server closes.
        pair.Client.SendData(channel, new byte[1_500_000]);
        pair.Server.Receive(pair.Client.TakeOutput());
        pair.Client.Receive(pair.Server.TakeOutput());
    }

    /// <summary>Round 9 bug: closing a channel dropped the data that waited for the server's window.</summary>
    [Fact]
    public void ACloseWaitsForTheQueuedData()
    {
        using var pair = Pair.LoggedIn(
            server: s => s with { DirectTcpipTargets = [("echo", 7)], AutoWindowAdjust = false });
        var received = 0;
        pair.OnServer = (server, e) =>
        {
            if (e is ServerEvent.ChannelData data)
            {
                received += data.Data.Length;
                server.Consume(data.Channel, data.Data.Length);
            }
        };
        var channel = pair.Client.OpenChannel(new ChannelType.DirectTcpip("echo", 7, "127.0.0.1", 1));
        pair.Pump();
        pair.Client.SendData(channel, new byte[5 << 20]);
        pair.Client.CloseChannel(channel);
        Assert.Throws<InvalidOperationException>(() => pair.Client.SendData(channel, "more"u8));
        Assert.Contains(new ClientEvent.ChannelClosed(channel), pair.Pump());
        Assert.Equal(5 << 20, received);
        Assert.False(pair.Server.IsOpen(new ChannelId(0)));
    }

    /// <summary>Round 9 bug: with a client that never rekeys, the keys lasted for good.</summary>
    [Fact]
    public void TheServerRekeysByItself()
    {
        using var pair = Pair.LoggedIn(
            c => c with { RekeyAfterBytes = null }, s => s with { RekeyAfterBytes = 1 << 20 });
        var channel = pair.OpenSession();
        pair.ServerEvents.Clear();
        pair.Server.SendData(new ChannelId(0), new byte[3 << 20]);
        Assert.Equal(3 << 20, pair.Pump().OfType<ClientEvent.ChannelData>().Sum(e => e.Data.Length));
        Assert.InRange(pair.ServerEvents.OfType<ServerEvent.KeyExchangeDone>().Count(), 2, 3);
        pair.Client.CloseChannel(channel);
    }

    /// <summary>
    /// Round 11 bug: a forwarding cancelled before the server's answer counted as active once the answer came.
    /// </summary>
    [Theory]
    [InlineData(false, 2)]
    [InlineData(true, 0)]
    public void AForwardCancelledBeforeItsAnswerOpensNothing(bool cancelled, int expected)
    {
        using var pair = Pair.LoggedIn(
            server: s => s with { AllowTcpipForward = true, AllowStreamlocalForward = true });
        pair.Forward("localhost", 7000);
        pair.Client.SendGlobalRequest(new GlobalRequestKind.StreamlocalForward("/run/socket"), true);
        pair.Server.Receive(pair.Client.TakeOutput());
        pair.Server.OpenForwarded("localhost", 7000, "peer", 1);
        pair.Server.OpenForwardedStreamlocal("/run/socket");

        // Both answers and both channels are on their way when the client changes its mind.
        if (cancelled)
        {
            pair.Client.SendGlobalRequest(new GlobalRequestKind.CancelTcpipForward("localhost", 7000), true);
            pair.Client.SendGlobalRequest(new GlobalRequestKind.CancelStreamlocalForward("/run/socket"), true);
        }

        Assert.Equal(expected, pair.Pump().OfType<ClientEvent.ServerChannelOpened>().Count());
    }

    /// <summary>
    /// Round 13 bug: a request to change the password logged in with the old one, and told the client that it was changed.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void APasswordChangeIsRefused(bool isDelegate)
    {
        using var pair = Pair.BeforeLogin(s => s with { Delegate = isDelegate });
        pair.SendAuth(new AuthMethod.Password("secret", "new"));
        Assert.False(pair.Server.IsAuthenticated);
        Assert.Empty(pair.ServerEvents.OfType<ServerEvent.AuthRequest>());
        pair.SendAuth(new AuthMethod.Password("secret"));
        Assert.Equal(!isDelegate, pair.Server.IsAuthenticated);
    }

    /// <summary>
    /// Round 13 bugs: a request sent before the answer to the last one ended the connection in proxy mode, and one after the
    /// success did in every mode (RFC 4252 sections 5.1 and 5.3).
    /// </summary>
    [Fact]
    public void AuthenticationRequestsSentAhead()
    {
        using var pair = Pair.BeforeLogin(s => s with { Delegate = true });
        pair.AnswerAuth = false;
        foreach (var password in new[] { "one", "two", "three" })
        {
            pair.SendAuth(new AuthMethod.Password(password));
        }

        Assert.Equal("one", Next());
        pair.Server.RejectAuth();
        Assert.Equal("two", Next());
        pair.Server.AcceptAuth();
        Assert.Null(Next());

        using var direct = Pair.BeforeLogin();
        direct.SendAuth(new AuthMethod.Password("secret"));
        direct.SendAuth(new AuthMethod.Password("secret"));
        Assert.True(direct.Server.IsAuthenticated);

        string? Next()
        {
            pair.DrainServer();
            var requests = pair.ServerEvents.OfType<ServerEvent.AuthRequest>().ToList();
            pair.ServerEvents.Clear();
            return (requests.SingleOrDefault()?.Attempt as AuthAttempt.Password)?.Value;
        }
    }

    /// <summary>
    /// Round 13 bug: messages that the server does not know, and answers to an exchange that is over, ended the connection
    /// (RFC 4253 section 11.4).
    /// </summary>
    [Fact]
    public void UnknownMessagesAreUnimplemented()
    {
        using var pair = Pair.BeforeLogin();

        // A vendor's message, and SSH_MSG_USERAUTH_INFO_RESPONSE without prompts.
        foreach (var payload in new byte[][] { [192, 1, 2], [61, 0, 0, 0, 0] })
        {
            pair.Client.SendRaw(payload);
            pair.Server.Receive(pair.Client.TakeOutput());
            Assert.True(pair.Server.HasOutput);
            pair.Client.Receive(pair.Server.TakeOutput());
        }

        pair.SendAuth(new AuthMethod.Password("secret"));
        pair.Client.SendRaw([192]);
        pair.Server.Receive(pair.Client.TakeOutput());
        Assert.True(pair.Server.IsAuthenticated);
    }

    /// <summary>
    /// Round 13 bug: a key was accepted for signing with an algorithm that the server does not check, or not the key's.
    /// </summary>
    [Theory]
    [InlineData("ssh-ed25519", true)]
    [InlineData("sk-ssh-ed25519@openssh.com", false)]
    [InlineData("rsa-sha2-256", false)]
    [InlineData("ssh-ed25519-cert-v01@openssh.com", false)]
    public void KeyQueriesWithAlgorithmsTheServerCannotCheck(string algorithm, bool accepted)
    {
        foreach (var isDelegate in new[] { false, true })
        {
            using var pair = Pair.BeforeLogin(
                s => s with { Delegate = isDelegate, AuthorizedKeys = [("user", HostKey1.PublicKeyBlob)] });
            pair.SendAuth(new AuthMethod.PublicKey(algorithm, HostKey1.PublicKeyBlob));

            // The client made no query of its own: it takes a refusal for the end, and an acceptance for an error.
            var error = Assert.Throws<SshConnectionException>(() => pair.Client.Receive(pair.Server.TakeOutput()));
            Assert.Equal(accepted ? SshConnectionError.Protocol : SshConnectionError.AuthenticationFailed, error.Error);
        }
    }

    /// <summary>
    /// Round 13 bug: when the login's success itself made a rekey due, delayed compression never started on the server.
    /// </summary>
    [Fact]
    public void CompressionStartsBeforeARekeyRightAfterTheLogin()
    {
        using var pair = new Pair(
            c => c with { Compression = CompressionExtensions.Preferred }, s => s with { RekeyAfterBytes = 1 });

        // It rekeys all the time: a few rounds are enough.
        for (var i = 0; i < 30; i++)
        {
            pair.Server.Receive(pair.Client.TakeOutput());
            pair.Client.Receive(pair.Server.TakeOutput());
        }

        Assert.True(pair.Client.IsAuthenticated);
    }

    /// <summary>
    /// Round 15 bug: what a client sent on a channel that it had not confirmed was answered on its channel 0.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MessagesOnAnUnconfirmedChannelAreAnError(bool isDelegate)
    {
        foreach (var create in new Func<uint, Message>[]
        {
            id => new ChannelClose(id),
            id => new ChannelEof(id),
            id => new ChannelData(id, "early"u8.ToArray()),
            id => new ChannelWindowAdjust(id, 1),
            id => new ChannelRequest(id, true, new ChannelRequestKind.Shell()),
        })
        {
            using var pair = Pair.LoggedIn(server: s => s with { Delegate = isDelegate });
            pair.Server.AddForward("localhost", 80);
            var channel = pair.Server.OpenForwarded("localhost", 80, "h", 1);
            pair.Server.TakeOutput();
            pair.Client.SendRaw(create(channel.Number).ToArray());
            Assert.Throws<SshConnectionException>(() => pair.Server.Receive(pair.Client.TakeOutput()));
            Assert.False(pair.Server.HasOutput);
        }
    }

    /// <summary>Round 15 bug: a second program on a channel was accepted (RFC 4254 section 6.5).</summary>
    [Fact]
    public void OneProgramPerChannel()
    {
        using var pair = Pair.LoggedIn();
        ChannelRequestKind[] programs =
            [new ChannelRequestKind.Shell(), new ChannelRequestKind.Exec("id"), new ChannelRequestKind.Subsystem("sftp")];
        foreach (var program in programs)
        {
            var channel = pair.OpenSession();
            Assert.True(pair.Ask(channel, new ChannelRequestKind.Env("A", "b")));
            Assert.True(pair.Ask(channel, program));
            Assert.All(programs, second => Assert.False(pair.Ask(channel, second)));
        }
    }

    /// <summary>Round 15 bug: requests for a session were accepted on the channel of a forwarded connection.</summary>
    [Fact]
    public void SessionRequestsNeedASession()
    {
        using var pair = Pair.LoggedIn(
            server: s => s with { DirectTcpipTargets = [("echo", 7)], AllowAgentForwarding = true });
        var channel = pair.Client.OpenChannel(new ChannelType.DirectTcpip("echo", 7, "h", 1));
        pair.Pump();
        Assert.False(pair.Ask(channel, new ChannelRequestKind.Shell()));
        Assert.False(pair.Ask(channel, new ChannelRequestKind.Other(Agent, [])));
        Assert.True(pair.Ask(pair.OpenSession(), new ChannelRequestKind.Other(Agent, [])));
    }

    /// <summary>
    /// Round 15 bug: a client could send lines before its identification without end (RFC 4253 section 4.2).
    /// </summary>
    [Fact]
    public void AClientIdentifiesItselfFirst()
    {
        using var server = new ServerConnector(new ServerConfig(HostKey1) { Algorithms = Algorithms });
        Assert.Throws<SshConnectionException>(() => server.Receive("GET / HTTP/1.1\r\n"u8));
    }

    /// <summary>Nothing changes when the bytes come one by one, or damaged ones are refused on both sides.</summary>
    [Fact]
    public void BytesOneByOneAndDamaged()
    {
        using var pair = new Pair();
        while (pair.Client.HasOutput || pair.Server.HasOutput)
        {
            foreach (var value in pair.Client.TakeOutput())
            {
                pair.Server.Receive([value]);
            }

            foreach (var value in pair.Server.TakeOutput())
            {
                pair.Client.Receive([value]);
            }
        }

        Assert.True(pair.Client.IsAuthenticated);
        pair.Client.SendKeepalive();
        var output = pair.Client.TakeOutput();
        output[^1] ^= 1;
        Assert.Throws<SshCryptoException>(() => pair.Server.Receive(output));
    }

    /// <summary>
    /// Whatever a peer sends, in the clear or once authenticated, only the documented exception may come out.
    /// </summary>
    [Fact]
    public void RandomMessages()
    {
        var random = new Random(7);
        for (var i = 0; i < 3000; i++)
        {
            using var pair = i % 10 == 0 ? Pair.LoggedIn(server: s => s with { Delegate = i % 20 == 0 }) : Shared();
            var payload = new byte[random.Next(1, 40)];
            random.NextBytes(payload);
            payload[0] = (byte)random.Next(1, 101);
            if (payload.Length > 5)
            {
                payload.AsSpan(1, 3).Clear();
                payload[4] %= 8;
            }

            var toServer = random.Next(2) == 0;
            var error = Record.Exception(() =>
            {
                if (toServer)
                {
                    pair.Client.SendRaw(payload);
                    pair.Server.Receive(pair.Client.TakeOutput());
                }
                else
                {
                    pair.Server.SendRaw(payload);
                    pair.Client.Receive(pair.Server.TakeOutput());
                }
            });
            Assert.True(error is null or WireFormatException, $"{Convert.ToHexString(payload)}: {error}");
        }

        static Pair Shared() => new();
    }

    private static HostKey Parse(UserKey key) => HostKey.Parse(key.PublicKeyBlob, Algorithms);

    private static byte[] PlainPacket(byte[] payload)
    {
        using var packets = new PacketLayer();
        var output = new ByteQueue();
        packets.Send(payload, output);
        return output.Take(output.Length);
    }

    /// <summary>
    /// The channels that the server opens count too: a client that never answers them, and asks for more, made them pile up.
    /// </summary>
    [Fact]
    public void ChannelsOfTheServerAreBounded()
    {
        using var pair = Pair.LoggedIn(server: config => config with { AllowTcpipForward = true, MaxChannels = 2 });
        pair.Client.SendGlobalRequest(new GlobalRequestKind.TcpipForward("localhost", 8080), true);
        pair.Pump();
        pair.Server.OpenForwarded("localhost", 8080, "198.51.100.7", 5555);
        pair.Server.OpenForwarded("localhost", 8080, "198.51.100.7", 5555);
        Assert.Throws<InvalidOperationException>(
            () => pair.Server.OpenForwarded("localhost", 8080, "198.51.100.7", 5555));
    }

    /// <summary>
    /// <c>none</c> did not count as a failure, so that a client went on for ever with it; only the first is free. Nor did the
    /// requests that never end, such as the prompts that nobody answers.
    /// </summary>
    [Fact]
    public void EndlessLoginsAreBounded()
    {
        Assert.InRange(Ask(new AuthMethod.None()), 2, 7);
        Assert.InRange(Ask(new AuthMethod.KeyboardInteractive()), 1000, 1025);

        static int Ask(AuthMethod method)
        {
            using var pair = Pair.BeforeLogin(
                config => config with { KeyboardInteractive = [new Prompt("Password: ", false)] });
            var request = new UserauthRequest("user", "ssh-connection", method).ToArray();
            var sent = 0;
            Assert.Throws<SshConnectionException>(() =>
            {
                for (; sent < 5000; sent++)
                {
                    pair.Client.SendRaw(request);
                    pair.Server.Receive(pair.Client.TakeOutput());
                    pair.Server.TakeOutput();
                }
            });
            return sent;
        }
    }

    private static readonly GlobalRequestKind.Other KeepaliveRequest = new("keepalive@openssh.com", []);

    /// <summary>
    /// A disconnect during a key exchange waited for the end of it, which nobody waits for: the client never heard why
    /// (RFC 4253 section 7.1 allows the message then).
    /// </summary>
    [Fact]
    public void ADisconnectDoesNotWaitForTheKeyExchange()
    {
        // Before the first one.
        using (var pair = new Pair())
        {
            pair.Server.Disconnect(DisconnectReason.ByApplication, "too late");
            AssertDisconnected(pair, "too late");
        }

        // In a later one.
        using (var pair = Pair.LoggedIn())
        {
            pair.Server.Rekey();
            pair.Server.Disconnect(DisconnectReason.ByApplication, "going down");
            AssertDisconnected(pair, "going down");
        }

        static void AssertDisconnected(Pair pair, string reason)
        {
            var error = Assert.Throws<SshConnectionException>(() => pair.Client.Receive(pair.Server.TakeOutput()));
            Assert.Equal(SshConnectionError.Disconnected, error.Error);
            Assert.Contains(reason, error.Message, StringComparison.Ordinal);
        }
    }

    /// <summary>The client's answers to the server's channel requests ended the connection.</summary>
    [Fact]
    public void TheClientAnswersTheServersRequests()
    {
        using var pair = Pair.LoggedIn();
        pair.OpenSession();
        var channel = Assert.IsType<ServerEvent.ChannelOpened>(pair.ServerEvents[^1]).Channel;
        pair.ServerEvents.Clear();
        pair.Server.SendChannelRequest(channel, new ChannelRequestKind.Other("keepalive@openssh.com", []), wantReply: true);
        pair.Pump();
        Assert.Equal([new ServerEvent.ChannelRequestResult(channel, false)], pair.ServerEvents);

        // One answer per request.
        pair.Client.SendRaw(new ChannelSuccess(channel.Number).ToArray());
        Assert.Throws<SshConnectionException>(() => pair.Server.Receive(pair.Client.TakeOutput()));
    }

    /// <summary>
    /// The answers to requests that come during a key exchange wait for its end: a peer that starts one, or never answers ours,
    /// and goes on asking, made them pile up without bound.
    /// </summary>
    [Fact]
    public void AnswersHeldByAKeyExchangeAreBounded()
    {
        using (var pair = Pair.LoggedIn())
        {
            // The client does not see it, and goes on.
            pair.Server.Rekey();
            Assert.Throws<SshConnectionException>(() => Ask(
                () => pair.Client.SendGlobalRequest(KeepaliveRequest, true),
                () => pair.Server.Receive(pair.Client.TakeOutput())));
        }

        using (var pair = Pair.LoggedIn())
        {
            pair.Client.Rekey();
            var request = new GlobalRequest(true, KeepaliveRequest).ToArray();
            Assert.Throws<SshConnectionException>(() => Ask(
                () => pair.Server.SendRaw(request), () => pair.Client.Receive(pair.Server.TakeOutput())));
        }

        static void Ask(Action request, Action exchange)
        {
            for (var i = 0; i < 1000; i++)
            {
                for (var j = 0; j < 100; j++)
                {
                    request();
                }

                exchange();
            }
        }
    }

    /// <summary>
    /// Some servers answer a request that they do not know with <c>SSH_MSG_UNIMPLEMENTED</c>: it is an answer, or those that
    /// follow go to the wrong requests.
    /// </summary>
    [Fact]
    public void AnUnimplementedRequestIsRefused()
    {
        using var pair = Pair.LoggedIn(server: config => config with { Delegate = true });
        pair.Client.SendGlobalRequest(KeepaliveRequest, true);
        pair.Client.SendGlobalRequest(new GlobalRequestKind.TcpipForward("localhost", 0), true);
        pair.Server.Receive(pair.Client.TakeOutput());

        // About something else: no answer. A strict key exchange starts the numbers again at 0: the service request, the
        // `none` request, the login.
        pair.Server.SendRaw(new Unimplemented(77).ToArray());
        pair.Server.SendRaw(new Unimplemented(3).ToArray());
        byte[] port = [0, 0, 0x9c, 0x56];
        pair.Server.ReplyToGlobalRequest(port);
        pair.Client.Receive(pair.Server.TakeOutput());
        var results = pair.Drain().OfType<ClientEvent.GlobalRequestResult>().ToArray();
        Assert.Equal([false, true], results.Select(result => result.Success));
        Assert.Equal(port, results[1].Data);
    }

    /// <summary>
    /// Many channels that echo, while both sides start key exchanges all the time and the bytes arrive in slices of any size.
    /// </summary>
    [Fact]
    public void ManyChannelsThroughConstantRekeys()
    {
        const int Channels = 40;
        const int Length = 300_000;
        using var pair = new Pair(
            config => config with { RekeyAfterBytes = 150_000 }, config => config with { RekeyAfterBytes = 200_000 });
        var (client, server) = (pair.Client, pair.Server);
        var random = new Random(5);
        var (toServer, toClient) = (new ByteQueue(), new ByteQueue());
        var (sent, received) = (new Dictionary<ChannelId, int>(), new Dictionary<ChannelId, int>());
        var (closed, rekeys) = (0, 0);
        for (var step = 0; closed < Channels; step++)
        {
            Assert.True(step < 1_000_000, $"stuck: {closed} closed");
            toServer.Append(client.TakeOutput());
            toClient.Append(server.TakeOutput());
            server.Receive(toServer.Take(Math.Min(random.Next(60_000), toServer.Length)));
            while (server.TryGetEvent(out var value))
            {
                switch (value)
                {
                    case ServerEvent.ChannelData data:
                        server.SendData(data.Channel, data.Data.Span);
                        break;
                    case ServerEvent.ChannelEof eof:
                        server.CloseChannel(eof.Channel);
                        break;
                    case ServerEvent.KeyExchangeDone:
                        rekeys++;
                        break;
                }
            }

            client.Receive(toClient.Take(Math.Min(random.Next(60_000), toClient.Length)));
            while (client.TryGetEvent(out var value))
            {
                switch (value)
                {
                    case ClientEvent.Authenticated:
                        for (var i = 0; i < Channels; i++)
                        {
                            client.OpenChannel(new ChannelType.Session());
                        }

                        break;
                    case ClientEvent.ChannelOpened opened:
                        (sent[opened.Channel], received[opened.Channel]) = (0, 0);
                        break;
                    case ClientEvent.ChannelData data:
                        var at = received[data.Channel];
                        Assert.True(data.Data.Span.SequenceEqual(Data(data.Channel, at, data.Data.Length)), $"{data.Channel}");
                        received[data.Channel] = at + data.Data.Length;
                        break;
                    case ClientEvent.ChannelClosed end:
                        Assert.Equal(Length, received[end.Channel]);
                        closed++;
                        break;
                }
            }

            foreach (var (channel, at) in sent.Where(pair => pair.Value < Length).ToArray())
            {
                if (random.Next(4) == 0)
                {
                    var count = Math.Min(1 + random.Next(20_000), Length - at);
                    client.SendData(channel, Data(channel, at, count));
                    sent[channel] = at + count;
                    if (at + count == Length)
                    {
                        client.SendEof(channel);
                    }
                }
            }
        }

        Assert.True(rekeys > 20, $"{rekeys} key exchanges");

        static byte[] Data(ChannelId channel, int start, int count) =>
            [.. Enumerable.Range(start, count).Select(at => (byte)((at * 7L + channel.Number * 13) % 251))];
    }

    private static void LargeTransfers(Pair pair, int length)
    {
        // Down, with a rekey of the server's queued first.
        pair.Server.Rekey();
        var (output, status) = pair.Exec($"flood {length}");
        Assert.Equal((length, 0u), (output.Length, status));

        // Up and echoed back, with a rekey of the client's in the middle.
        var input = new byte[length];
        new Random(length).NextBytes(input);
        pair.Client.Rekey();
        (output, status) = pair.Exec("cat", input);
        Assert.True(output.AsSpan().SequenceEqual(input), $"echoed {output.Length} of {length} bytes");
        Assert.Equal(0u, status);
    }

    /// <summary>
    /// Both sides. The server runs <c>echo X</c>, <c>cat</c> and <c>flood N</c>, unless <see cref="OnServer"/> is set.
    /// </summary>
    private sealed class Pair : IDisposable
    {
        private readonly HashSet<ChannelId> _cats = [];

        public Pair(
            Func<ClientConfig, ClientConfig>? client = null,
            Func<ServerConfig, ServerConfig>? server = null,
            string? password = "secret")
        {
            var clientConfig = new ClientConfig(
                new ClientCredentials("user") { Password = password }, new HostKeyPolicy.AcceptAny())
            {
                Algorithms = Algorithms,
                AuthMethods = [AuthMethodKind.Password],
            };
            var serverConfig = new ServerConfig(HostKey1)
            {
                Algorithms = Algorithms,
                Passwords = [new UserSecret("user", "secret")],
            };
            Client = new ClientConnector(client?.Invoke(clientConfig) ?? clientConfig);
            Server = new ServerConnector(server?.Invoke(serverConfig) ?? serverConfig);
        }

        public ClientConnector Client { get; }

        public ServerConnector Server { get; }

        public List<ServerEvent> ServerEvents { get; } = [];

        public Action<ServerConnector, ServerEvent>? OnServer { get; set; }

        /// <summary>Whether logins are accepted in proxy mode.</summary>
        public bool AnswerAuth { get; set; } = true;

        public static Pair LoggedIn(
            Func<ClientConfig, ClientConfig>? client = null, Func<ServerConfig, ServerConfig>? server = null)
        {
            var pair = new Pair(client, server);
            pair.Pump();
            Assert.True(pair.Client.IsAuthenticated && pair.Server.IsAuthenticated);
            return pair;
        }

        /// <summary>A client past the key exchange without a method to try, to send requests of its own.</summary>
        public static Pair BeforeLogin(Func<ServerConfig, ServerConfig>? server = null)
        {
            var pair = new Pair(c => c with { AuthMethods = [] }, server);
            var error = Assert.Throws<SshConnectionException>(() => pair.Pump());
            Assert.Equal(SshConnectionError.AuthenticationFailed, error.Error);
            pair.AnswerAuth = false;
            return pair;
        }

        /// <summary>Exchanges bytes until both sides are quiet; returns the client's events.</summary>
        public List<ClientEvent> Pump()
        {
            var events = Drain();
            while (Client.HasOutput || Server.HasOutput)
            {
                var (toServer, toClient) = (Client.TakeOutput(), Server.TakeOutput());
                Server.Receive(toServer);
                DrainServer();
                Client.Receive(toClient);
                events.AddRange(Drain());
            }

            return events;
        }

        public List<ClientEvent> Drain()
        {
            var events = new List<ClientEvent>();
            while (Client.TryGetEvent(out var value))
            {
                events.Add(value);
            }

            return events;
        }

        public void DrainServer()
        {
            while (Server.TryGetEvent(out var value))
            {
                ServerEvents.Add(value);
                (OnServer ?? RunPrograms)(Server, value);
            }
        }

        public ChannelId OpenSession()
        {
            var channel = Client.OpenChannel(new ChannelType.Session());
            Assert.Equal([new ClientEvent.ChannelOpened(channel)], Pump());
            return channel;
        }

        public void Forward(string address, uint port) =>
            Client.SendGlobalRequest(new GlobalRequestKind.TcpipForward(address, port), true);

        public IEnumerable<bool> GlobalResults() =>
            Pump().OfType<ClientEvent.GlobalRequestResult>().Select(result => result.Success);

        public bool Ask(ChannelId channel, ChannelRequestKind request)
        {
            // Without running the program.
            Client.SendChannelRequest(channel, request, true);
            Server.Receive(Client.TakeOutput());
            var accepted = false;
            while (Server.TryGetEvent(out var value))
            {
                accepted |= value is ServerEvent.ChannelRequest;
            }

            var success = Pump().OfType<ClientEvent.ChannelRequestResult>().Single().Success;
            Assert.Equal(accepted, success);
            return success;
        }

        public void SendAuth(AuthMethod method)
        {
            Client.SendRaw(new UserauthRequest("user", ServiceName.Connection, method).ToArray());
            Server.Receive(Client.TakeOutput());
            if (AnswerAuth)
            {
                DrainServer();
            }
        }

        /// <summary>Runs a command, writing its input; returns its output and exit status.</summary>
        public (byte[] Output, uint? Status) Exec(string command, byte[]? input = null)
        {
            var channel = Client.OpenChannel(new ChannelType.Session());
            Pump();
            Client.SendChannelRequest(channel, new ChannelRequestKind.Exec(command), true);
            Client.SendData(channel, input);
            Client.SendEof(channel);
            var output = new MemoryStream();
            uint? status = null;
            foreach (var value in Pump())
            {
                switch (value)
                {
                    case ClientEvent.ChannelData data when data.Channel == channel:
                        output.Write(data.Data.Span);
                        break;
                    case ClientEvent.ExitStatus exit when exit.Channel == channel:
                        status = exit.Status;
                        break;
                }
            }

            return (output.ToArray(), status);
        }

        public (string Output, uint? Status) ExecText(string command)
        {
            var (output, status) = Exec(command);
            return (System.Text.Encoding.UTF8.GetString(output), status);
        }

        public void Dispose()
        {
            Client.Dispose();
            Server.Dispose();
        }

        private void RunPrograms(ServerConnector server, ServerEvent value)
        {
            switch (value)
            {
                case ServerEvent.AuthRequest when AnswerAuth:
                    server.AcceptAuth();
                    break;
                case ServerEvent.ChannelRequest { Request: ChannelRequestKind.Exec { Command: "cat" } } request:
                    _cats.Add(request.Channel);
                    break;
                case ServerEvent.ChannelRequest { Request: ChannelRequestKind.Exec exec } request:
                    byte[]? output = exec.Command.Split(' ') switch
                    {
                        ["echo", var text] => System.Text.Encoding.UTF8.GetBytes(text + "\n"),
                        ["flood", var length] => new byte[int.Parse(length)],
                        _ => null,
                    };
                    server.SendData(request.Channel, output);
                    Finish(request.Channel, output is null ? 127u : 0);
                    break;
                case ServerEvent.ChannelData data when server.IsOpen(data.Channel):
                    server.SendData(data.Channel, data.Data.Span);
                    break;
                case ServerEvent.ChannelEof eof when _cats.Contains(eof.Channel):
                    Finish(eof.Channel, 0);
                    break;
            }

            void Finish(ChannelId channel, uint status)
            {
                server.SendChannelRequest(channel, new ChannelRequestKind.ExitStatus(status));
                server.SendEof(channel);
            }
        }
    }
}
