using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Connector;

/// <summary>
/// The client against a scripted server, for what <see cref="ServerConnector"/> never does: tiny windows, refusals, prompts
/// without end, an expired password.
/// </summary>
public class MockServerTests
{
    private const string UserName = "alice";
    private const string Password = "correct horse";
    private static readonly SshAlgorithms Algorithms = NativeAlgorithms.Default;

    [Fact]
    public void KeyboardInteractiveExecAndFlowControl()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.KeyboardInteractive], out var events);
        Assert.Equal([new ClientEvent.KeyExchangeDone(), new ClientEvent.Authenticated()], events);
        Assert.Equal(["ssh-ed25519"], client.ServerSignatureAlgorithms!);

        var channel = OpenSession(client, server);
        client.SendChannelRequest(channel, new ChannelRequestKind.Exec("cat"), true);
        var message = "twenty-six bytes of input!"u8.ToArray();
        client.SendData(channel, message);

        // Only the first window's worth leaves before the server grants more.
        Assert.Equal(message.Length - (int)MockServer.Window, client.GetPendingLength(channel));
        client.SendEof(channel);
        events = Pump(client, server);
        Assert.Equal(message, server.Received.ToArray());
        Assert.Equal(new ClientEvent.ChannelRequestResult(channel, true), events[0]);
        Assert.Equal(message, Assert.IsType<ClientEvent.ChannelData>(events[1]).Data.ToArray());
        Assert.Equal(
            [
                new ClientEvent.ExitStatus(channel, 0),
                new ClientEvent.ChannelEof(channel),
                new ClientEvent.ChannelClosed(channel),
            ],
            events[2..]);
    }

    [Fact]
    public void RekeyKeepsTheSession()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.Password], out _);
        var sessionId = client.SessionId;

        // The server starts, and a channel opened while it runs waits for the new keys.
        server.SendKexInit();
        client.Receive(server.TakeOutput());
        var channel = client.OpenChannel(new ChannelType.Session());
        Assert.Equal([new ClientEvent.KeyExchangeDone(), new ClientEvent.ChannelOpened(channel)], Pump(client, server));
        Assert.Equal(2, server.KexCount);
        Assert.Equal(sessionId, client.SessionId);

        client.Rekey();
        Assert.Equal([new ClientEvent.KeyExchangeDone()], Pump(client, server));
        Assert.Equal(3, server.KexCount);
    }

    /// <summary>A later key exchange must not change the server's identity.</summary>
    [Fact]
    public void AnotherHostKeyInARekeyIsRefused()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.Password], out _);
        using var other = UserKey.Generate(NativeAlgorithms.Ed25519);
        server.HostKey = other;
        client.Rekey();
        var error = Assert.Throws<SshConnectionException>(() => Pump(client, server));
        Assert.Equal(SshConnectionError.HostKeyRejected, error.Error);
    }

    [Fact]
    public void WrongPasswordFailsOverEveryMethod()
    {
        using var server = new MockServer();
        using var client = Create(server, [AuthMethodKind.Password], c => c with
        {
            Credentials = new ClientCredentials(UserName) { Password = "wrong" },
        });
        var error = Assert.Throws<SshConnectionException>(() => Pump(client, server));
        Assert.Equal(SshConnectionError.AuthenticationFailed, error.Error);
        Assert.Equal(["publickey", "gssapi-with-mic", "password", "keyboard-interactive"], error.AuthenticationMethods!);
    }

    [Fact]
    public void AnUnknownHostKeyIsRejected()
    {
        using var server = new MockServer();
        using var client = Create(server, [AuthMethodKind.Password], c => c with
        {
            HostKeyPolicy = new HostKeyPolicy.Fingerprints(["SHA256:AAAA"]),
        });
        var error = Assert.Throws<SshConnectionException>(() => Pump(client, server));
        Assert.Equal(SshConnectionError.HostKeyRejected, error.Error);
        Assert.Equal(server.HostKey.Fingerprint, error.HostKey!.Fingerprint);
        Assert.DoesNotContain("password", server.Tried);
    }

    [Fact]
    public void WindowFollowsConsumption()
    {
        const int Window = (int)ClientConnector.LocalWindow;
        using var server = new MockServer();
        using var client = Connect(
            server, [AuthMethodKind.Password], out _, c => c with { AutoWindowAdjust = false });
        var channel = OpenSession(client, server);
        client.SendChannelRequest(channel, new ChannelRequestKind.Exec($"flood {3 * Window}"), true);

        // The server stops once the window is used up, and gets none back until the data is consumed.
        Assert.Equal(Window, Received());
        Assert.Equal(0, server.WindowAdjusts);

        // Less than half a window consumed: still nothing.
        client.Consume(channel, Window / 4);
        Assert.Equal(0, Received());
        var total = Window;
        for (var i = 0; i < 16 && total < 3 * Window; i++)
        {
            client.Consume(channel, Window);
            total += Received();
        }

        Assert.Equal(3 * Window, total);
        Assert.True(server.WindowAdjusts >= 2);

        int Received() => Pump(client, server).OfType<ClientEvent.ChannelData>().Sum(e => e.Data.Length);
    }

    [Fact]
    public void PublicKeyTriesEachKey()
    {
        using var rsa = UserKey.Generate(KeyType.Rsa);
        using var ed25519 = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var server = new MockServer { AuthorizedKey = ed25519.PublicKeyBlob };
        using var client = Connect(server, [AuthMethodKind.PublicKey], out var events, c => c with
        {
            Credentials = new ClientCredentials(UserName) { PrivateKeys = [rsa, ed25519] },
        });
        Assert.Equal([new ClientEvent.KeyExchangeDone(), new ClientEvent.Authenticated()], events);

        // The server did not announce the RSA algorithms with SHA-2, so the key signs with SHA-256.
        Assert.Equal(["rsa-sha2-256", "ssh-ed25519"], server.CheckedSignatures);
    }

    [Fact]
    public void ExternalKeysSignThroughTheApplication()
    {
        // The private halves stay with the "agent".
        using var skipped = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var rsa = UserKey.Generate(KeyType.Rsa);
        using var ed25519 = UserKey.Generate(NativeAlgorithms.Ed25519);
        UserKey[] agent = [skipped, rsa, ed25519];
        using var server = new MockServer { AuthorizedKey = ed25519.PublicKeyBlob };
        using var client = Create(server, [AuthMethodKind.PublicKey], c => c with
        {
            Credentials = new ClientCredentials(UserName) { ExternalKeys = [.. agent.Select(key => key.PublicKeyBlob)] },
        });
        Assert.Throws<InvalidOperationException>(() => client.ProvideSignature([]));

        var events = Pump(client, server);
        var asked = new List<string>();
        while (events[^1] is ClientEvent.SignRequest request)
        {
            asked.Add(request.Algorithm);
            var key = agent.Single(k => k.PublicKeyBlob.AsSpan().SequenceEqual(request.PublicKey));
            if (key == skipped)
            {
                // The agent refuses this one: the client goes on without sending a request.
                client.SignatureFailed();
            }
            else
            {
                client.ProvideSignature(key.Sign(request.Algorithm, request.Data));
            }

            events = Pump(client, server);
        }

        Assert.Equal([new ClientEvent.Authenticated()], events);
        Assert.Equal(["ssh-ed25519", "rsa-sha2-256", "ssh-ed25519"], asked);
        Assert.Equal(["rsa-sha2-256", "ssh-ed25519"], server.CheckedSignatures);
    }

    /// <summary>
    /// Round 6 bug: the certificate of a security key was taken for one of <c>sk-ssh-ed25519</c>, which does not exist.
    /// </summary>
    [Fact]
    public void ASecurityKeyCertificate()
    {
        const string Certificate = "sk-ssh-ed25519-cert-v01@openssh.com";
        var blob = Crypto.KeyTests.Write(w =>
        {
            w.WriteSshString(Certificate);
            w.WriteSshString("the rest does not matter here");
        });
        using var server = new MockServer();
        using var client = Create(server, [AuthMethodKind.PublicKey], c => c with
        {
            Credentials = new ClientCredentials(UserName) { ExternalKeys = [blob] },
        });
        var request = Assert.IsType<ClientEvent.SignRequest>(Pump(client, server)[^1]);
        Assert.Equal("sk-ssh-ed25519@openssh.com", request.Algorithm);
        var expected = new UserauthRequest(
            UserName, ServiceName.Connection, new AuthMethod.PublicKey(Certificate, blob)).SignedData(client.SessionId);
        Assert.Equal(expected, request.Data);
    }

    [Fact]
    public void GssapiWithMicRunsTheApplicationsContext()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.GssapiWithMic], out var events);
        Assert.Empty(Assert.IsType<ClientEvent.GssapiStep>(events[^1]).ServerToken);
        client.GssapiStep("client-1"u8.ToArray(), null);
        var step = Assert.IsType<ClientEvent.GssapiStep>(Assert.Single(Pump(client, server)));
        Assert.Equal("server-1"u8.ToArray(), step.ServerToken);

        // The fake signature is the data itself.
        client.GssapiStep("client-2"u8.ToArray(), client.GetGssapiMicData());
        Assert.Equal([new ClientEvent.Authenticated()], Pump(client, server));
    }

    [Fact]
    public void AFailedGssapiContextFallsBackToThePassword()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.GssapiWithMic, AuthMethodKind.Password], out _);
        client.GssapiFailed();
        Assert.Equal([new ClientEvent.Authenticated()], Pump(client, server));

        // An answer that comes too late sends nothing.
        client.GssapiStep("late"u8.ToArray(), null);
        client.GssapiFailed();
        Assert.False(client.HasOutput);
    }

    [Fact]
    public void AWrongMicFallsBackToThePassword()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.GssapiWithMic, AuthMethodKind.Password], out _);
        client.GssapiStep("client-1"u8.ToArray(), null);
        Pump(client, server);
        client.GssapiStep("client-2"u8.ToArray(), "bad"u8.ToArray());
        Assert.Equal([new ClientEvent.Authenticated()], Pump(client, server));
    }

    [Fact]
    public void DirectTcpipChannels()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.Password], out _);
        var forwarded = client.OpenChannel(new ChannelType.DirectTcpip("db.internal", 5432, "127.0.0.1", 50000));
        var refused = client.OpenChannel(new ChannelType.DirectTcpip("db.internal", 1, "127.0.0.1", 50001));
        Assert.Equal(
            [
                new ClientEvent.ChannelOpened(forwarded),
                new ClientEvent.ChannelOpenFailed(refused, ChannelOpenFailureReason.ConnectFailed, "Connection refused"),
            ],
            Pump(client, server));

        // Numbers are not reused: a late call on the refused channel must not reach a newer one.
        Assert.NotEqual(refused, client.OpenChannel(new ChannelType.Session()));
    }

    [Fact]
    public void RemoteForwardingAcceptsOnlyRequestedPorts()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.Password], out _);

        // Port 0 is bound to 4022; port 1 is refused.
        client.SendGlobalRequest(new GlobalRequestKind.TcpipForward("127.0.0.1", 0), true);
        client.SendGlobalRequest(new GlobalRequestKind.TcpipForward("127.0.0.1", 1), true);
        Assert.Equal(
            [true, false],
            Pump(client, server).OfType<ClientEvent.GlobalRequestResult>().Select(result => result.Success));
        foreach (var (number, port) in new[] { (5u, 4022u), (6u, 1u) })
        {
            server.Send(new ChannelOpen(
                new ChannelType.ForwardedTcpip("127.0.0.1", port, "127.0.0.1", 60000), number, 1024, 1024));
        }

        var opened = Assert.IsType<ClientEvent.ServerChannelOpened>(Assert.Single(Pump(client, server)));
        Assert.Equal(4022u, Assert.IsType<ChannelType.ForwardedTcpip>(opened.Type).ConnectedPort);
        Assert.Equal(server.ClientChannel, opened.Channel.Number);
        Assert.Equal([6u], server.RefusedOpens);
    }

    [Fact]
    public void AgentChannelsNeedAnAgentForwardingRequest()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.Password], out _);
        server.Send(new ChannelOpen(new ChannelType.Other(ClientConnector.AgentChannel, []), 7, 1024, 1024));
        Assert.Empty(Pump(client, server));
        Assert.Equal([7u], server.RefusedOpens);

        var session = OpenSession(client, server);
        client.SendChannelRequest(session, new ChannelRequestKind.Other(ChannelRequestKind.AuthAgentName, []), false);
        server.Send(new ChannelOpen(new ChannelType.Other(ClientConnector.AgentChannel, []), 8, 1024, 1024));
        var opened = Assert.IsType<ClientEvent.ServerChannelOpened>(Assert.Single(Pump(client, server)));
        Assert.NotEqual(session, opened.Channel);
        Assert.Equal([7u], server.RefusedOpens);
    }

    [Fact]
    public void RekeysAfterTheByteLimit()
    {
        using var server = new MockServer();

        // The authentication alone passes the limit: a rekey may already run during the login.
        using var client = Connect(server, [AuthMethodKind.Password], out var events, c => c with { RekeyAfterBytes = 100 });
        Assert.Contains(new ClientEvent.Authenticated(), events);
        var before = server.KexCount;
        var channel = OpenSession(client, server);
        client.SendChannelRequest(channel, new ChannelRequestKind.Exec("cat"), true);

        // More than the limit, through the server's small window.
        client.SendData(channel, new byte[150]);
        client.SendEof(channel);
        Assert.Contains(new ClientEvent.KeyExchangeDone(), Pump(client, server));
        Assert.Equal(new byte[150], server.Received.ToArray());
        Assert.True(server.KexCount > before);
        Assert.InRange(client.BytesSinceKex, 0, 131);
    }

    /// <summary>Data written during a key exchange stays queued, for the backpressure, and goes out before the EOF.</summary>
    [Fact]
    public void DataWrittenDuringARekeyWaitsForNewKeys()
    {
        using var server = new MockServer();
        using var client = Connect(server, [AuthMethodKind.Password], out _);
        var channel = OpenSession(client, server);
        client.SendChannelRequest(channel, new ChannelRequestKind.Exec("cat"), true);
        Pump(client, server);
        client.Rekey();
        client.SendData(channel, "hello"u8);
        client.SendEof(channel);

        // Within the window, but held back.
        Assert.Equal(5, client.GetPendingLength(channel));
        Assert.Contains(new ClientEvent.KeyExchangeDone(), Pump(client, server));
        Assert.Equal(2, server.KexCount);
        Assert.Equal("hello"u8.ToArray(), server.Received.ToArray());
    }

    /// <summary>Round 3 bug: a server that kept prompting ended the login, not only the method.</summary>
    [Fact]
    public void EndlessPromptsFallBackToThePassword()
    {
        using var server = new MockServer { EndlessPrompts = true };
        using var client = Connect(server, [AuthMethodKind.KeyboardInteractive, AuthMethodKind.Password], out var events);
        Assert.Contains(new ClientEvent.Authenticated(), events);
    }

    /// <summary>A server that asks for nothing, for a client that has nothing.</summary>
    [Fact]
    public void ALoginWithoutCredentials()
    {
        using var server = new MockServer { TakesEveryone = true };
        using var client = Create(server, [AuthMethodKind.PublicKey, AuthMethodKind.Password]);
        Pump(client, server);
        Assert.True(client.IsAuthenticated);
        Assert.Equal(["none"], server.Tried);
    }

    /// <summary>Round 3 bug: after a request to change the password, the client tried methods that were not listed.</summary>
    [Fact]
    public void AnExpiredPasswordLeavesOnlyTheListedMethods()
    {
        using var server = new MockServer { PasswordExpired = true };
        using var client = Create(server, [AuthMethodKind.Password, AuthMethodKind.GssapiWithMic]);
        var error = Assert.Throws<SshConnectionException>(() => Pump(client, server));
        Assert.Equal(SshConnectionError.AuthenticationFailed, error.Error);
        Assert.Equal(["none", "password"], server.Tried);
    }

    /// <summary>
    /// A server that wants several methods: after a partial success, what it refused before is tried again, as OpenSSH does,
    /// but no key that it took.
    /// </summary>
    [Fact]
    public void PartialSuccessesStartOver()
    {
        using var first = UserKey.Generate();
        using var second = UserKey.Generate();
        (string, byte[]) password = ("password", []);
        (string, byte[]) one = ("publickey", first.PublicKeyBlob);
        (string, byte[]) two = ("publickey", second.PublicKeyBlob);
        const string Keys = "publickey publickey";
        foreach (var (stages, tried) in new ((string, byte[])[], string)[]
            {
                // The keys count only once the password does.
                ([password, one], $"none {Keys} password publickey"),
                ([two, one], $"none {Keys} password publickey"),
                ([one, password], "none publickey password"),
                ([password, password], $"none {Keys} password {Keys} password"),
            })
        {
            using var server = new MockServer { Stages = new(stages) };
            using var client = new ClientConnector(new ClientConfig(
                new ClientCredentials(UserName) { Password = Password, PrivateKeys = [first, second] },
                new HostKeyPolicy.AcceptAny())
            {
                Algorithms = Algorithms,
                AuthMethods = [AuthMethodKind.PublicKey, AuthMethodKind.Password],
            });
            Pump(client, server);
            Assert.True(client.IsAuthenticated);
            Assert.Equal(tried, string.Join(' ', server.Tried));
        }

        // One that is never satisfied does not keep the client for ever.
        using var greedy = new MockServer { Stages = new(Enumerable.Repeat(password, 100)) };
        using var patient = Create(greedy, [AuthMethodKind.Password]);
        Assert.Throws<SshConnectionException>(() => Pump(patient, greedy));
    }

    /// <summary>Round 6 bug: texts that are not UTF-8, such as a Latin-1 banner, ended the connection.</summary>
    [Fact]
    public void TextThatIsNotUtf8DoesNotEndTheConnection()
    {
        byte[] text = [0, 0, 0, 4, .. "caf"u8, 0xe9, 0, 0, 0, 0];
        using var server = new MockServer();
        // The login waits for the password: a banner after it is not shown.
        using var client = Create(server, [AuthMethodKind.Password], c => c with
        {
            Credentials = new ClientCredentials(UserName),
            AskUser = true,
        });
        Pump(client, server);
        server.SendPayload([4, 1, .. text]);
        server.SendPayload([53, .. text]);
        Assert.Equal([new ClientEvent.Banner("caf\ufffd")], Pump(client, server));
        server.SendPayload([1, 0, 0, 0, 11, .. text]);
        var error = Assert.Throws<SshConnectionException>(() => Pump(client, server));
        Assert.Equal(DisconnectReason.ByApplication, error.DisconnectReason);
        Assert.Contains("caf\ufffd", error.Message);
    }

    private static ClientConnector Create(
        MockServer server, AuthMethodKind[] methods, Func<ClientConfig, ClientConfig>? configure = null)
    {
        var config = new ClientConfig(
            new ClientCredentials(UserName) { Password = Password },
            new HostKeyPolicy.Fingerprints([server.HostKey.Fingerprint]))
        {
            Algorithms = Algorithms,
            AuthMethods = methods,
        };
        return new ClientConnector(configure?.Invoke(config) ?? config);
    }

    private static ClientConnector Connect(
        MockServer server,
        AuthMethodKind[] methods,
        out List<ClientEvent> events,
        Func<ClientConfig, ClientConfig>? configure = null)
    {
        var client = Create(server, methods, configure);
        events = Pump(client, server);
        return client;
    }

    private static ChannelId OpenSession(ClientConnector client, MockServer server)
    {
        var channel = client.OpenChannel(new ChannelType.Session());
        Assert.Contains(new ClientEvent.ChannelOpened(channel), Pump(client, server));
        return channel;
    }

    private static List<ClientEvent> Pump(ClientConnector client, MockServer server)
    {
        while (client.HasOutput || server.HasOutput)
        {
            var (toServer, toClient) = (client.TakeOutput(), server.TakeOutput());
            server.Receive(toServer);
            client.Receive(toClient);
        }

        var events = new List<ClientEvent>();
        while (client.TryGetEvent(out var value))
        {
            events.Add(value);
        }

        return events;
    }

    private sealed class MockServer : IDisposable
    {
        public const uint Window = 10;
        private const uint MaxPacket = 4;
        private const uint Channel = 77;

        private readonly Identification _identification = new("MockSSH_1.0");
        private readonly PacketLayer _packets = new();
        private readonly ByteQueue _input = new();
        private readonly ByteQueue _output = new();
        private readonly KexMethod _kex = Algorithms.FindKexMethod("curve25519-sha256")!;
        private readonly CipherAlgorithm _cipher = Algorithms.FindCipher("aes256-gcm@openssh.com")!;
        private byte[]? _clientLine;
        private byte[] _ours = [];
        private byte[] _theirs = [];
        private byte[]? _sessionId;
        private PacketCipher? _incoming;
        private bool _isKexInitSent;
        private bool _isGssapi;
        private int _round;
        private uint _clientWindow;
        private int _flood;

        public MockServer()
        {
            _output.Append(_identification.ToArray());
            SendKexInit();
        }

        public UserKey HostKey { get; set; } = UserKey.Generate(NativeAlgorithms.Ed25519);

        public bool HasOutput => _output.Length != 0;

        public int KexCount { get; private set; }

        public uint? ClientChannel { get; private set; }

        public MemoryStream Received { get; } = new();

        public int WindowAdjusts { get; private set; }

        public byte[]? AuthorizedKey { get; init; }

        public List<string> CheckedSignatures { get; } = [];

        public List<uint> RefusedOpens { get; } = [];

        /// <summary>Asks for an answer again and again.</summary>
        public bool EndlessPrompts { get; init; }

        /// <summary>Answers a password with a request to change it, and offers no other method.</summary>
        public bool PasswordExpired { get; init; }

        /// <summary>The methods to take, in this order, each with the key for <c>publickey</c>.</summary>
        public Queue<(string Method, byte[] Key)> Stages { get; init; } = [];

        public bool TakesEveryone { get; init; }

        /// <summary>The methods the client tried.</summary>
        public List<string> Tried { get; } = [];

        public byte[] TakeOutput() => _output.Take(_output.Length);

        public void Send(Message message) => SendPayload(message.ToArray());

        public void SendPayload(byte[] payload) => _packets.Send(payload, _output);

        public void SendKexInit()
        {
            var kexInit = ModuleTests.KexInit(
                $"{_kex.Name},{KexPseudoAlgorithm.ExtInfoServer},{KexPseudoAlgorithm.StrictServer}",
                "ssh-ed25519",
                _cipher.Name,
                "hmac-sha2-256-etm@openssh.com");
            _ours = kexInit.ToArray();
            SendPayload(_ours);
            _isKexInitSent = true;
        }

        public void Receive(byte[] data)
        {
            _input.Append(data);
            if (_clientLine is null)
            {
                Assert.True(Identification.TryReadLine(_input.Span, out var identification, out var consumed));
                _clientLine = System.Text.Encoding.ASCII.GetBytes(identification!.ToLine());
                _input.Consume(consumed);
            }

            while (_packets.TryReceive(_input, out _, out var payload))
            {
                Handle(payload);
            }
        }

        public void Dispose()
        {
            _packets.Dispose();
            _incoming?.Dispose();
        }

        private void Handle(byte[] payload)
        {
            switch (Message.Decode(payload))
            {
                case KexInit:
                    if (!_isKexInitSent)
                    {
                        SendKexInit();
                    }

                    _isKexInitSent = false;
                    _theirs = payload;
                    break;
                case RawMessage { IsKexMethod: true }:
                    ReplyToKex(KexEcdhInit.Decode(payload));
                    break;
                case NewKeys:
                    _packets.SetIncoming(_incoming!, Compression.None, true);
                    _incoming = null;
                    KexCount++;
                    break;
                case ServiceRequest request:
                    Assert.Equal(ServiceName.Userauth, request.Name);
                    Send(new ServiceAccept(request.Name));
                    break;
                case UserauthRequest request:
                    Assert.Equal(UserName, request.UserName);
                    Tried.Add(request.Method.Name);
                    HandleAuth(request);
                    break;
                case RawMessage { IsUserauthMethod: true } raw when _isGssapi:
                    HandleGssapi(raw.Number, payload);
                    break;
                case RawMessage { IsUserauthMethod: true } when EndlessPrompts:
                    Send(new UserauthInfoRequest("", "", []));
                    break;
                case RawMessage { IsUserauthMethod: true } when _round == 1:
                    Assert.Equal([UserName, Password], UserauthInfoResponse.Decode(payload).Responses);

                    // A second round without prompts, as some servers send.
                    _round = 2;
                    Send(new UserauthInfoRequest("", "", []));
                    break;
                case RawMessage { IsUserauthMethod: true }:
                    Assert.Empty(UserauthInfoResponse.Decode(payload).Responses);
                    Send(new UserauthSuccess());
                    break;
                case GlobalRequest { Request: GlobalRequestKind.TcpipForward forward }:
                    Send(forward.Port == 1 ? new RequestFailure() : RequestSuccess.WithBoundPort(4022));
                    break;
                case ChannelOpenConfirmation confirmation:
                    ClientChannel = confirmation.SenderChannel;
                    break;
                case ChannelOpenFailure failure:
                    RefusedOpens.Add(failure.RecipientChannel);
                    break;
                case ChannelOpen { Type: ChannelType.DirectTcpip { Port: 1 } } open:
                    Send(new ChannelOpenFailure(
                        open.SenderChannel, ChannelOpenFailureReason.ConnectFailed, "Connection refused"));
                    break;
                case ChannelOpen open:
                    (ClientChannel, _clientWindow) = (open.SenderChannel, open.InitialWindowSize);
                    Send(new ChannelOpenConfirmation(open.SenderChannel, Channel, Window, MaxPacket, []));
                    break;
                case ChannelRequest { Request: ChannelRequestKind.Exec exec } request:
                    Assert.Equal(Channel, request.RecipientChannel);
                    Send(new ChannelSuccess(ClientChannel!.Value));
                    if (exec.Command != "cat")
                    {
                        _flood = int.Parse(exec.Command.Split(' ')[1]);
                        Flood();
                        break;
                    }

                    // One that the client must refuse.
                    Send(new ChannelRequest(
                        ClientChannel.Value, true, new ChannelRequestKind.Other("keepalive@openssh.com", [])));
                    break;
                case ChannelData data:
                    Assert.InRange(data.Data.Length, 1, (int)MaxPacket);
                    Received.Write(data.Data.Span);
                    Send(new ChannelWindowAdjust(ClientChannel!.Value, (uint)data.Data.Length));
                    break;
                case ChannelEof:
                    var client = ClientChannel!.Value;
                    Send(new ChannelData(client, Received.ToArray()));
                    Send(new ChannelRequest(client, false, new ChannelRequestKind.ExitStatus(0)));
                    Send(new ChannelEof(client));
                    Send(new ChannelClose(client));
                    break;
                case ChannelWindowAdjust adjust:
                    WindowAdjusts++;
                    _clientWindow += adjust.BytesToAdd;
                    Flood();
                    break;
                case ChannelRequest { WantReply: false } or ChannelFailure or ChannelClose:
                    break;
                case var other:
                    Assert.Fail($"unexpected {other}");
                    break;
            }
        }

        private void ReplyToKex(KexEcdhInit init)
        {
            var transcript = new KexTranscript(
                _clientLine!, System.Text.Encoding.ASCII.GetBytes(_identification.ToLine()), _theirs, _ours);
            var (reply, output) = _kex.Respond(
                transcript, init, HostKey.PublicKeyBlob, hash => HostKey.Sign("ssh-ed25519", hash));
            using (output)
            {
                _sessionId ??= output.ExchangeHash;
                var sizes = _cipher.GetKeySizes(null);
                using var receive = SessionKeys.ClientToServer(output, _sessionId, sizes);
                using var send = SessionKeys.ServerToClient(output, _sessionId, sizes);
                _incoming = _cipher.Create(receive, null);
                Send(reply);
                Send(new NewKeys());
                _packets.SetOutgoing(_cipher.Create(send, null), Compression.None, true);
            }

            if (KexCount == 0)
            {
                Send(new ExtInfo([Extension.WithNameList(Extension.ServerSigAlgs, ["ssh-ed25519"])]));
            }
        }

        private void HandleAuth(UserauthRequest request)
        {
            switch (request.Method)
            {
                case var method when Stages.TryPeek(out var stage):
                    var isTaken = method.Name == stage.Method
                        && ((method as AuthMethod.PublicKey)?.Key ?? []).AsSpan().SequenceEqual(stage.Key);
                    if (isTaken)
                    {
                        Stages.Dequeue();
                    }

                    Send(Stages.Count == 0
                        ? new UserauthSuccess()
                        : new UserauthFailure(["publickey", "password"], isTaken));
                    break;
                case AuthMethod.None when TakesEveryone:
                    Send(new UserauthSuccess());
                    break;
                case AuthMethod.Password when PasswordExpired:
                    // SSH_MSG_USERAUTH_PASSWD_CHANGEREQ: a prompt and a language tag.
                    SendPayload([60, 0, 0, 0, 7, .. "expired"u8, 0, 0, 0, 0]);
                    break;
                case var _ when PasswordExpired:
                    Send(new UserauthFailure(["password"]));
                    break;
                case AuthMethod.KeyboardInteractive:
                    _round = 1;
                    Send(new UserauthInfoRequest(
                        "Login", "", [new Prompt("User: ", true), new Prompt("Password: ", false)]));
                    break;
                case AuthMethod.PublicKey { Signature: { } signature } method:
                    Devolutions.IronSsh.Crypto.HostKey.Parse(method.Key, Algorithms)
                        .Verify(method.Algorithm, request.SignedData(_sessionId!), signature);
                    CheckedSignatures.Add(method.Algorithm);
                    Send(AuthorizedKey.AsSpan().SequenceEqual(method.Key)
                        ? new UserauthSuccess()
                        : new UserauthFailure(["publickey", "password"]));
                    break;
                case AuthMethod.GssapiWithMic method:
                    Assert.Equal(AuthMethod.Krb5MechanismOid.ToArray(), Assert.Single(method.Mechanisms));
                    _isGssapi = true;
                    Send(new UserauthGssapiResponse(method.Mechanisms[0]));
                    break;
                case AuthMethod.Password { Value: Password }:
                    Send(new UserauthSuccess());
                    break;
                default:
                    Send(new UserauthFailure(["publickey", "gssapi-with-mic", "password", "keyboard-interactive"]));
                    break;
            }
        }

        private void HandleGssapi(byte number, byte[] payload)
        {
            if (number == MessageNumber.UserauthGssapiToken)
            {
                // The client's first token gets one back; its second needs no answer.
                var token = System.Text.Encoding.ASCII.GetString(UserauthGssapiToken.Decode(payload).Token);
                if (token == "client-1")
                {
                    Send(new UserauthGssapiToken("server-1"u8.ToArray()));
                }
                else
                {
                    Assert.Equal("client-2", token);
                }

                return;
            }

            _isGssapi = false;
            var expected = UserauthGssapiMic.DataToSign(_sessionId!, UserName, ServiceName.Connection);
            Send(UserauthGssapiMic.Decode(payload).Mic.AsSpan().SequenceEqual(expected)
                ? new UserauthSuccess()
                : new UserauthFailure(["gssapi-with-mic", "password"]));
        }

        private void Flood()
        {
            while (_flood > 0 && _clientWindow > 0)
            {
                var length = Math.Min(Math.Min(_flood, 32 * 1024), (int)_clientWindow);
                Send(new ChannelData(ClientChannel!.Value, new byte[length]));
                _flood -= length;
                _clientWindow -= (uint)length;
            }
        }
    }
}
