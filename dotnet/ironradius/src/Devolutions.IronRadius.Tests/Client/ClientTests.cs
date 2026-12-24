using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronRadius.Pdu;
using Devolutions.IronRadius.Proxy;
using Devolutions.IronRadius.Server;
using Xunit;

namespace Devolutions.IronRadius.Tests.Client;

/// <summary>
/// The client, the listener and the proxy against each other, and a client against servers that misbehave.
/// </summary>
public sealed class ClientTests : IAsyncDisposable
{
    private const string Host = "127.0.0.1";
    private const string Shared = "a shared secret";
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(20);
    private static readonly RadiusCredential s_pap = RadiusCredential.Password("pässword");

    private readonly CancellationTokenSource _ending = new();
    private readonly List<Task> _tasks = [];
    private readonly List<IAsyncDisposable> _clients = [];

    public async ValueTask DisposeAsync()
    {
        foreach (var client in _clients)
        {
            await client.DisposeAsync();
        }

        await _ending.CancelAsync();
        await Task.WhenAll(_tasks).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Assert.All(_tasks, task => Assert.True(task.IsCanceled, task.Exception?.ToString()));
        _ending.Dispose();
    }

    [Fact]
    public async Task OverUdp()
    {
        var server = Users();
        var client = Patient(Udp(Start(server)));
        await LogInsAsync(client);
        Assert.Equal(RadiusCode.AccessAccept, (await client.GetStatusAsync()).Code);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.GetStatusAsync(1));
        await client.AccountAsync(
            AccountingStatus.Stop, "session 1", [new RadiusAttribute(AttributeKind.AcctSessionTime, 60)]);
        var last = server.Requests[^1].Attributes;
        Assert.Equal(2u, last.UInt32(AttributeKind.AcctStatusType));
        Assert.Equal("session 1", last.Text(AttributeKind.AcctSessionId));
        Assert.Equal("ironradius", last.Text(AttributeKind.NasIdentifier));
    }

    [Fact]
    public async Task OverTcp()
    {
        var listener = new RadiusListener(Peers(Shared), Users());
        using var first = new CancellationTokenSource();
        var tcp = Listen();
        var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
        var serving = listener.ServeTcpAsync(tcp, RadiusService.Both, first.Token);
        var client = Patient(RadiusServer.OverTcp(Host, Shared).WithPort(port));
        await LogInsAsync(client);
        var all = await Task.WhenAll(Enumerable.Range(0, 20).Select(
            _ => client.AuthenticateAsync("alice", RadiusCredential.Chap("pässword"))));
        Assert.All(all, outcome => Assert.IsType<RadiusOutcome.Accepted>(outcome));

        // The server starts again: the connections that the client kept are of no use.
        await first.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => serving);
        Keep(listener.ServeTcpAsync(Listen(port), RadiusService.Both, _ending.Token));
        await LogInsAsync(client);
    }

    [Fact]
    public async Task OverTls()
    {
        using var certificates = new Certificates();
        using var clientCertificate = certificates.Issue("client");
        using var otherCertificates = new Certificates();
        using var strange = otherCertificates.Issue("client");
        var tcp = Listen();
        var port = ((IPEndPoint)tcp.LocalEndpoint).Port;

        // The secret of the options does not count.
        Keep(new RadiusListener(Peers("another secret"), Users()).ServeTlsAsync(
            tcp, certificates.IssueServer(), [certificates.Authority], RadiusService.Both, _ending.Token));
        var good = new RadiusTlsOptions
        {
            CertificateAuthorities = [certificates.Authority],
            ExcludeSystemRoots = true,
            ServerName = "localhost",
            ClientCertificate = clientCertificate,
        };
        RadiusServer Server(RadiusTlsOptions options) => RadiusServer.OverTls(Host, options).WithPort(port);
        var client = Patient(Server(good));
        await LogInsAsync(client);
        await client.AccountAsync(AccountingStatus.Start, "1");
        await client.GetStatusAsync();

        foreach (var wrong in (RadiusTlsOptions[])
        [
            good with { ClientCertificate = null },
            good with { ClientCertificate = strange },
            good with { CertificateAuthorities = [otherCertificates.Authority] },
            good with { CertificateAuthorities = null, ExcludeSystemRoots = false },
            good with { ServerName = "example.com" },
        ])
        {
            await Assert.ThrowsAsync<RadiusNoAnswerException>(() => Impatient(Server(wrong)).GetStatusAsync());
        }
    }

    /// <summary>
    /// Two ports of a process with the same certificate, of which one asks for the client's: Windows would resume the TLS session
    /// of one with the other.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TlsPortsOfOneProcess(bool isStrictFirst)
    {
        using var certificates = new Certificates();
        using var clientCertificate = certificates.Issue("client");
        var server = certificates.IssueServer();
        var log = new System.Collections.Concurrent.ConcurrentQueue<string>();
        foreach (var isStrict in (bool[])[isStrictFirst, !isStrictFirst, isStrictFirst])
        {
            var tcp = Listen();
            var listener = new RadiusListener(Peers(Shared), Users()) { Log = log.Enqueue };
            Keep(listener.ServeTlsAsync(
                tcp, server, isStrict ? [certificates.Authority] : null, RadiusService.Both, _ending.Token));
            var options = new RadiusTlsOptions
            {
                CertificateAuthorities = [certificates.Authority],
                ExcludeSystemRoots = true,
                ServerName = "localhost",
                ClientCertificate = clientCertificate,
            };
            var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
            for (var i = 0; i < 2; i++)
            {
                var exception = await Record.ExceptionAsync(
                    () => Impatient(RadiusServer.OverTls(Host, options).WithPort(port)).GetStatusAsync());
                Assert.True(exception is null, $"{isStrict} {i} {exception?.Message}: {string.Join("; ", log)}");
            }
        }
    }

    /// <summary>A lost request is sent again, and a slow answer is made once.</summary>
    [Fact]
    public async Task Retransmissions()
    {
        var server = Users();
        server.IgnoreNext(2);
        var client = Patient(Udp(Start(server)));
        await client.GetStatusAsync();
        Assert.IsType<RadiusOutcome.Accepted>(await client.AuthenticateAsync("alice", s_pap));
        Assert.Equal(3, server.Requests.Count);
        Assert.All(server.Requests, request => Assert.Equal(server.Requests[0].Attributes, request.Attributes));

        var slow = Users(TimeSpan.FromSeconds(1));
        client = Patient(Udp(Start(slow)));
        Assert.IsType<RadiusOutcome.Accepted>(await client.AuthenticateAsync("alice", s_pap));
        Assert.Single(slow.Requests);
    }

    /// <summary>The same packet gets the same answer again, for a while.</summary>
    [Fact]
    public async Task RepeatedPackets()
    {
        var server = Users();
        var listener = new RadiusListener(
            Peers(Shared), server, new RadiusLimits { DuplicateTime = TimeSpan.FromMilliseconds(500) });
        using var socket = Connect(Start(listener));
        var request = new RadiusRequest(RadiusCode.AccessRequest)
        {
            Attributes = [new(AttributeKind.UserName, "bob")],
            Password = "secret",
        }.Seal(1, Shared);
        var answers = new List<byte[]>();
        foreach (var wait in (int[])[0, 0, 1000])
        {
            await Task.Delay(wait);
            await socket.SendAsync(request.Bytes);
            answers.Add(await ReceiveAsync(socket));
        }

        Assert.Equal(answers[0], answers[1]);
        Assert.NotEqual(answers[0], answers[2]);
        Assert.Equal(2, server.Requests.Count);
    }

    [Fact]
    public async Task SeveralServers()
    {
        // Its port is taken, and nobody answers.
        using var silent = Bind();
        var other = Udp(Start(Users(), "another secret"));
        var last = Users();
        var port = Start(last);
        var client = Impatient(Udp(PortOf(silent)), other, Udp(port));
        var password = RadiusCredential.Password("secret");
        var challenge = Assert.IsType<RadiusOutcome.Challenged>(await client.AuthenticateAsync("bob", password));

        // The next one goes to the server that answered, without a wait.
        var time = Stopwatch.StartNew();
        Assert.IsType<RadiusOutcome.Challenged>(
            await client.AnswerAsync(challenge, RadiusCredential.Password("123456")));
        await client.AccountAsync(AccountingStatus.Start, "1");
        Assert.True(time.ElapsedMilliseconds < 700, $"{time.Elapsed}");
        Assert.Equal(3, last.Requests.Count);

        // Accounting says how late it is.
        await Create(new RetryPolicy { MaxDuration = TimeSpan.FromMilliseconds(1100) }, Udp(PortOf(silent)), Udp(port))
            .AccountAsync(AccountingStatus.Stop, "1");
        Assert.True(last.Requests[^1].Attributes.UInt32(AttributeKind.AcctDelayTime) >= 1);

        var error = await Assert.ThrowsAsync<RadiusNoAnswerException>(
            () => Impatient(Udp(PortOf(silent)), other).AuthenticateAsync("bob", password));
        Assert.Equal(2, error.Attempts.Count);
        Assert.Throws<ArgumentException>(() => new RadiusClient(new RadiusClientOptions { Servers = [] }));
        Assert.Throws<ArgumentException>(
            () => new RadiusClient(new RadiusClientOptions { Servers = [RadiusServer.OverUdp(Host, "")] }));
    }

    [Fact]
    public async Task ForgedAnswers()
    {
        var password = RadiusCredential.Password("x");
        var accepted = new RadiusResponse(RadiusCode.AccessAccept);
        var rejected = new RadiusResponse(RadiusCode.AccessReject);

        // None of them ends the wait, and the right one at the end counts.
        var port = StartHostile(received =>
        {
            var accept = received.Seal(accepted, Shared);
            var otherIdentifier = accept.ToArray();
            otherIdentifier[1] ^= 1;
            var changed = received.Seal(rejected, Shared);
            changed[0] = 2;
            return
            [
                (received.Seal(accepted, "guessed"), false),
                (otherIdentifier, false),
                (changed, false),
                (received.SealWithoutMessageAuthenticator(accepted, Shared), false),
                (accept[..25], false),
                ([], false),
                (Enumerable.Repeat((byte)0xff, 5000).ToArray(), false),
                (accept, true),
                (received.Seal(new RadiusResponse(RadiusCode.AccountingResponse), Shared), false),
                (received.Seal(rejected, Shared), false),
            ];
        });
        Assert.IsType<RadiusOutcome.Rejected>(await Patient(Udp(port)).AuthenticateAsync("x", password));

        // From another address only: no answer at all.
        port = StartHostile(received => [(received.Seal(accepted, Shared), true)]);
        await Assert.ThrowsAsync<RadiusNoAnswerException>(
            () => Impatient(Udp(port)).AuthenticateAsync("x", password));

        // An old server, and what the option is for.
        port = StartHostile(received => [(received.SealWithoutMessageAuthenticator(accepted, Shared), false)]);
        var error = await Assert.ThrowsAsync<RadiusNoAnswerException>(
            () => Impatient(Udp(port)).AuthenticateAsync("x", password));
        Assert.Contains("no Message-Authenticator", error.Message, StringComparison.Ordinal);
        var client = Patient(Udp(port) with { MessageAuthenticator = MessageAuthenticatorPolicy.Optional });
        Assert.IsType<RadiusOutcome.Accepted>(await client.AuthenticateAsync("x", password));

        // It did not prove that it knows the password.
        var refused = await Assert.ThrowsAsync<RadiusException>(
            () => client.AuthenticateAsync("x", RadiusCredential.MsChap2("x")));
        Assert.Equal(RadiusError.ServerNotAuthenticated, refused.Error);
    }

    [Fact]
    public async Task Proxies()
    {
        var server = Users();
        var policy = new RadiusPolicy
        {
            Users = ["ALICE", "bob", "mallory"],
            Methods = [RadiusMethod.Password, RadiusMethod.Chap, RadiusMethod.MsChap],
            RemoveFromRequests = [AttributeKind.NasIdentifier],
            RemoveFromResponses = [AttributeKind.FilterId],
        };

        // A server that is down comes first: the proxy has to find the one that asked.
        using var silent = Bind();
        var upstream = Impatient(Udp(PortOf(silent)), Udp(Start(server)));
        var port = Start(new RadiusProxy(upstream, policy), "the client's secret");
        var client = Patient(Udp(port) with { Secret = "the client's secret" });
        await LogInsAsync(client);
        await client.GetStatusAsync();
        await client.AccountAsync(AccountingStatus.Start, "1");
        Assert.All(server.Requests, request => Assert.Null(request.Attributes.Find(AttributeKind.NasIdentifier)));

        var before = server.Requests.Count;
        foreach (var (user, credential) in ((string, RadiusCredential)[])
            [("eve", s_pap), ("alice", RadiusCredential.None), ("alice", RadiusCredential.Eap(new byte[] { 1 }))])
        {
            Assert.IsType<RadiusOutcome.Rejected>(await client.AuthenticateAsync(user, credential));
        }

        Assert.Equal(before, server.Requests.Count);
    }

    /// <summary>
    /// A client that sends a Proxy-State gets it back, and the server never sees it. CHAP works when its challenge is only the
    /// authenticator of the client's packet, which the proxy replaces.
    /// </summary>
    [Fact]
    public async Task ProxyStateAndChapChallenge()
    {
        var server = Users();
        var proxy = new RadiusProxy(Patient(Udp(Start(server))));
        var request = new RadiusRequest(RadiusCode.AccountingRequest)
        {
            Attributes = [new(AttributeKind.ProxyState, "one"), new(AttributeKind.ProxyState, "two")],
        };
        using (var socket = Connect(Start(proxy)))
        {
            await socket.SendAsync(request.Seal(7, Shared).Bytes);
            Assert.Equal("\x21\x05one\x21\x05two"u8.ToArray(), (await ReceiveAsync(socket))[20..]);
        }

        Assert.Empty(server.Requests[0].Attributes);

        // The example of RFC 2865, section 7.2, from an old client.
        server = new TestServer(new TestUser("flopsy", "arctangent"));
        proxy = new RadiusProxy(Patient(Udp(Start(server))));
        var old = Peers("xyzzy5461")[0] with { MessageAuthenticator = MessageAuthenticatorPolicy.Optional };
        using var last = Connect(Start(new RadiusListener([old], proxy)));
        await last.SendAsync(new RadiusPacket
        {
            Code = RadiusCode.AccessRequest,
            Identifier = 1,
            Authenticator = Convert.FromHexString("2aee86f08d0d55969ca5978e0d3367a2"),
            Attributes =
            [
                new(AttributeKind.UserName, "flopsy"),
                new(AttributeKind.ChapPassword, Convert.FromHexString("16e97557c316185895f293ff6344077275")),
            ],
        }.Encode());
        Assert.Equal(2, (await ReceiveAsync(last))[0]);
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task EapPassesThrough()
    {
        var proxy = new RadiusProxy(Patient(Udp(Start(new EapHandler()))));
        var client = Patient(Udp(Start(proxy)));
        var challenge = Assert.IsType<RadiusOutcome.Challenged>(
            await client.AuthenticateAsync("x", RadiusCredential.Eap(new byte[600])));
        var answer = challenge.Response.Attributes.EapMessage()!;
        Assert.Equal(601, answer.Length);
        Assert.IsType<RadiusOutcome.Challenged>(await client.AnswerAsync(challenge, RadiusCredential.Eap(answer)));
    }

    /// <summary>
    /// Wrong secrets, unknown addresses, the wrong port, and garbage: nothing comes back, and the server goes on.
    /// </summary>
    [Fact]
    public async Task HostileClients()
    {
        var far = new RadiusPeerOptions("far", RadiusPeerOptions.ParseNetwork("192.0.2.0/24"), Shared);
        await Assert.ThrowsAsync<RadiusNoAnswerException>(
            () => Impatient(Udp(Start(new RadiusListener([far], Users())))).GetStatusAsync());

        var server = Users();
        await Assert.ThrowsAsync<RadiusNoAnswerException>(
            () => Impatient(Udp(Start(server, "another secret"))).AuthenticateAsync("alice", s_pap));
        Assert.Empty(server.Requests);

        var port = Start(new RadiusListener(Peers(Shared), server), RadiusService.Accounting);
        using (var attacker = Connect(port))
        {
            foreach (var length in (int[])[0, 1, 19, 20, 4096, 6000])
            {
                await attacker.SendAsync(Enumerable.Repeat((byte)1, length).ToArray());
            }

            // Windows reports each answer that reached nobody. That does not end the server.
            for (var i = 0; i < 150; i++)
            {
                await attacker.SendAsync(new RadiusRequest(RadiusCode.StatusServer).Seal((byte)i, Shared).Bytes);
            }
        }

        var client = Impatient(Udp(port));
        await client.AccountAsync(AccountingStatus.Start, "1");
        await Assert.ThrowsAsync<RadiusNoAnswerException>(() => client.AuthenticateAsync("alice", s_pap));
        Assert.Equal(RadiusCode.AccountingResponse, (await client.GetStatusAsync()).Code);
        Assert.Single(server.Requests);
    }

    /// <summary>A handler that fails answers nothing, and the next request goes on.</summary>
    [Fact]
    public async Task FailingHandler()
    {
        var client = Impatient(Udp(Start(new FailingHandlerOf())));
        await Assert.ThrowsAsync<RadiusNoAnswerException>(() => client.AuthenticateAsync("alice", s_pap));
        await client.GetStatusAsync();
    }

    /// <summary>Half packets, wrong ones, and silence, on connections.</summary>
    [Fact]
    public async Task HostileConnections()
    {
        var tcp = Listen();
        var port = ((IPEndPoint)tcp.LocalEndpoint).Port;
        var limits = new RadiusLimits { IdleTimeout = TimeSpan.FromSeconds(1), MaxConnections = 3 };
        Keep(new RadiusListener(Peers(Shared), Users(), limits).ServeTcpAsync(tcp, RadiusService.Both, _ending.Token));
        var status = new RadiusRequest(RadiusCode.StatusServer);
        foreach (var bytes in (byte[][])
            [[], [1], [1, 0, 0, 19], [1, 0, 0xff, 0xff], [1, 0, 0, 20, 1], status.Seal(1, "wrong").Bytes.ToArray()])
        {
            using var attacker = new TcpClient();
            await attacker.ConnectAsync(Host, port);
            await attacker.GetStream().WriteAsync(bytes);
            Assert.Equal(0, await ReadOrResetAsync(attacker.GetStream()));
        }

        // The client may close its side and still wait for the answers.
        using var last = new TcpClient();
        await last.ConnectAsync(Host, port);
        var request = status.Seal(1, Shared);
        var stream = last.GetStream();
        await stream.WriteAsync(request.Bytes);
        last.Client.Shutdown(SocketShutdown.Send);
        var buffer = new byte[38];
        await stream.ReadExactlyAsync(buffer).AsTask().WaitAsync(s_patience);
        Assert.Equal(
            RadiusCode.AccessAccept, request.Open(buffer, Shared, MessageAuthenticatorPolicy.Required).Code);
        Assert.Equal(0, await ReadOrResetAsync(stream));

        static async Task<int> ReadOrResetAsync(NetworkStream stream)
        {
            try
            {
                return await stream.ReadAsync(new byte[1]).AsTask().WaitAsync(s_patience);
            }
            catch (IOException)
            {
                return 0;
            }
        }
    }

    [Fact]
    public async Task Cancellation()
    {
        using var silent = Bind();
        using var cancellation = new CancellationTokenSource(200);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Patient(Udp(PortOf(silent))).GetStatusAsync(0, cancellation.Token));
    }

    [Theory]
    [InlineData("10.1.0.0/16", "10.1.255.1", "10.2.0.0")]
    [InlineData("10.1.2.3/16", "10.1.255.1", "10.2.0.0")]
    [InlineData("10.1.2.3", "10.1.2.3", "10.1.2.4")]
    [InlineData("fd12::/8", "fdff::1", "fe00::")]
    [InlineData("::1", "::1", "::2")]
    [InlineData("0.0.0.0/0", "255.1.2.3", "::1")]
    public void Networks(string network, string inside, string outside)
    {
        Assert.True(RadiusPeerOptions.ParseNetwork(network).Contains(IPAddress.Parse(inside)));
        Assert.False(RadiusPeerOptions.ParseNetwork(network).Contains(IPAddress.Parse(outside)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("10.0.0.0/33")]
    [InlineData("::/129")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("host")]
    [InlineData("10.0.0.0/")]
    public void WrongNetworks(string text) =>
        Assert.Throws<FormatException>(() => RadiusPeerOptions.ParseNetwork(text));

    /// <summary>Every way to log in, right and wrong, and a login with two more questions.</summary>
    private static async Task LogInsAsync(RadiusClient client)
    {
        foreach (var make in (Func<Secret, RadiusCredential>[])
            [RadiusCredential.Password, RadiusCredential.Chap, RadiusCredential.MsChap2])
        {
            var response = Assert.IsType<RadiusOutcome.Accepted>(
                await client.AuthenticateAsync("alice", make("pässword"))).Response;
            Assert.Equal("staff", response.Attributes.Text(AttributeKind.Class));
            Assert.Equal(new ProtectedValue(ProtectedKind.MppeRecvKey, new Secret(new byte[32])), response.Protected[1]);
            Assert.IsType<RadiusOutcome.Rejected>(await client.AuthenticateAsync("alice", make("wrong")));
            Assert.IsType<RadiusOutcome.Rejected>(await client.AuthenticateAsync("mallory", make("pässword")));
        }

        var first = Assert.IsType<RadiusOutcome.Challenged>(
            await client.AuthenticateAsync("bob", RadiusCredential.Password("secret")));
        Assert.Equal("Code?", first.Response.ReplyMessage);
        var second = Assert.IsType<RadiusOutcome.Challenged>(
            await client.AnswerAsync(first, RadiusCredential.Password("123456")));
        Assert.Equal("And the next?", second.Response.ReplyMessage);
        Assert.IsType<RadiusOutcome.Accepted>(
            await client.AnswerAsync(second, RadiusCredential.Password("654321")));

        // A State counts once.
        Assert.IsType<RadiusOutcome.Rejected>(
            await client.AnswerAsync(first, RadiusCredential.Password("123456")));
    }

    private static TestServer Users(TimeSpan delay = default) => new(
        new TestUser("alice", "pässword")
        {
            Attributes = [new(AttributeKind.Class, "staff")],
            Protected =
            [
                new(ProtectedKind.MppeSendKey, new Secret([1, 2, 3])),
                new(ProtectedKind.MppeRecvKey, new Secret(new byte[32])),
            ],
        },
        new TestUser("bob", "secret")
        {
            Questions = [new("Code?", "123456"), new("And the next?", "654321")],
        })
    {
        Delay = delay,
    };

    private static RadiusPeerOptions[] Peers(string secret) =>
        [new("test", RadiusPeerOptions.ParseNetwork(Host), secret)];

    private static RadiusServer Udp(int port) => RadiusServer.OverUdp(Host, Shared).WithPort(port);

    private static Socket Bind()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return socket;
    }

    private static Socket Connect(int port)
    {
        var socket = Bind();
        socket.Connect(Host, port);
        return socket;
    }

    private static TcpListener Listen(int port = 0)
    {
        var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
        return listener;
    }

    private static int PortOf(Socket socket) => ((IPEndPoint)socket.LocalEndPoint!).Port;

    private static async Task<byte[]> ReceiveAsync(Socket socket)
    {
        using var patience = new CancellationTokenSource(s_patience);
        var buffer = new byte[4096];
        return buffer[..await socket.ReceiveAsync(buffer, patience.Token)];
    }

    private void Keep(Task task) => _tasks.Add(task);

    private int Start(IRadiusHandler handler, string secret = Shared) => Start(new RadiusListener(Peers(secret), handler));

    /// <summary>A UDP port, which it returns.</summary>
    private int Start(RadiusListener listener, RadiusService service = RadiusService.Both)
    {
        var socket = Bind();
        var port = PortOf(socket);
        Keep(listener.ServeUdpAsync(socket, service, _ending.Token));
        return port;
    }

    /// <summary>Answers each request with what this makes of it, each from this socket or, with true, from another.</summary>
    private int StartHostile(Func<ReceivedRequest, (byte[] Bytes, bool IsFromOther)[]> answers)
    {
        var socket = Bind();
        Keep(ServeAsync());
        return PortOf(socket);

        async Task ServeAsync()
        {
            using var owned = socket;
            using var other = Bind();
            var buffer = new byte[4096];
            while (true)
            {
                SocketReceiveFromResult result;
                try
                {
                    result = await socket.ReceiveFromAsync(
                        buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), _ending.Token);
                }
                catch (SocketException)
                {
                    // Windows tells of clients that are gone.
                    continue;
                }

                var received = ReceivedRequest.Open(
                    buffer.AsSpan(0, result.ReceivedBytes), Shared, MessageAuthenticatorPolicy.Required);
                foreach (var (bytes, isFromOther) in answers(received))
                {
                    await (isFromOther ? other : socket).SendToAsync(bytes, result.RemoteEndPoint, _ending.Token);
                }
            }
        }
    }

    private RadiusClient Create(RetryPolicy retry, params RadiusServer[] servers)
    {
        var client = new RadiusClient(new RadiusClientOptions { Servers = servers, Retry = retry });
        _clients.Add(client);
        return client;
    }

    /// <summary>Quick retransmissions, for servers that lose packets.</summary>
    private RadiusClient Patient(params RadiusServer[] servers) => Create(
        new RetryPolicy
        {
            Initial = TimeSpan.FromMilliseconds(100),
            MaxInterval = TimeSpan.FromMilliseconds(200),
            MaxTransmissions = 50,
            MaxDuration = s_patience,
        },
        servers);

    private RadiusClient Impatient(params RadiusServer[] servers) => Create(
        new RetryPolicy { Initial = TimeSpan.FromMilliseconds(100), MaxDuration = TimeSpan.FromMilliseconds(700) },
        servers);

    private sealed class FailingHandlerOf : IRadiusHandler
    {
        public Task<RadiusResponse?> HandleAsync(RadiusPeer peer, RadiusRequest request, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("broken");
    }

    /// <summary>Answers each EAP message with itself and one more byte.</summary>
    private sealed class EapHandler : IRadiusHandler
    {
        public Task<RadiusResponse?> HandleAsync(RadiusPeer peer, RadiusRequest request, CancellationToken cancellationToken)
        {
            byte[] message = [.. request.Attributes.EapMessage()!, 0];
            return Task.FromResult<RadiusResponse?>(new RadiusResponse(RadiusCode.AccessChallenge)
            {
                Attributes = [.. RadiusAttributes.SplitEap(message), new(AttributeKind.State, [1])],
            });
        }
    }
}
