using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Tests.Client;
using Xunit;

namespace Devolutions.IronSsh.Tests.Proxy;

/// <summary>The client through <see cref="SshProxy"/> to the test server: the port of <c>tests/proxy.rs</c>.</summary>
public class ProxyTests
{
    private static async Task<SshException> FailsAsync(SshError error, Func<Task> action)
    {
        var failure = await Assert.ThrowsAsync<SshException>(action).WaitAsync(ClientFixture.Limit);
        Assert.Equal(error, failure.Error);
        return failure;
    }

    // ---- Logins ----

    [Fact]
    public async Task CredentialInjectionCommandsAndFiltering()
    {
        var proxy = new ProxyFixture();
        await using var client = await proxy.ConnectAsync();
        Assert.Equal(("hello\n", 0u), await client.RunAsync("echo hello"));
        Assert.Equal(3u, (await client.RunAsync("exit 3")).Status);

        // The server never sees it.
        await FailsAsync(SshError.RequestRefused, () => client.StartAsync("forbidden"));
        await proxy.ExpectAsync("login password");
        await proxy.ExpectAsync("exec Exec { Name = exec, IsMalformed = False, Command = echo hello }");
        await proxy.ExpectAsync("refused exec");
        await proxy.ExpectAsync("closed", 3);
        Assert.Equal(6, proxy.ToClient);
    }

    [Fact]
    public async Task TheProxyJudgesTheLogin()
    {
        var proxy = new ProxyFixture();
        await FailsAsync(SshError.AuthenticationFailed, () => proxy.ConnectAsync(ProxyFixture.Alice("wrong")));
        Assert.Empty(proxy.Journal);

        // A server that refuses the injected credentials refuses the client, who does not learn why.
        proxy = new ProxyFixture { Upstream = () => ProxyFixture.Inject(ClientFixture.Serve(), ClientFixture.Options("no").Config) };
        await FailsAsync(SshError.AuthenticationFailed, () => proxy.ConnectAsync());
        await proxy.ExpectAsync("upstream ");
        Assert.Contains("authentication", proxy.Journal.Last());
    }

    /// <summary>The client proves who it is in each way, and the proxy logs in with a password or a key.</summary>
    [Theory]
    [InlineData(AuthMethodKind.Password, "password")]
    [InlineData(AuthMethodKind.PublicKey, "publickey")]
    [InlineData(AuthMethodKind.KeyboardInteractive, "keyboard-interactive")]
    public async Task CredentialInjectionMatrix(AuthMethodKind method, string name)
    {
        var alice = UserKey.Generate(NativeAlgorithms.Ed25519);
        var injected = UserKey.Generate(NativeAlgorithms.Ed25519);
        foreach (var isKeyInjected in new[] { false, true })
        {
            var proxy = new ProxyFixture
            {
                AliceKey = alice.PublicKeyBlob,
                Upstream = () => isKeyInjected
                    ? ProxyFixture.Inject(
                        ClientFixture.Serve(ClientFixture.ServerConfig(injected) with { Passwords = [] }),
                        ClientFixture.Options(null, injected).Config)
                    : ProxyFixture.Inject(ClientFixture.Serve()),
            };
            await using var client = await proxy.ConnectAsync(
                method == AuthMethodKind.PublicKey ? ProxyFixture.Alice(alice) : ProxyFixture.Alice(methods: method));
            Assert.Equal(("injected\n", 0u), await client.RunAsync("echo injected"));
            await proxy.ExpectAsync($"login {name}");
        }
    }

    /// <summary>
    /// For each login, the proxy makes a key for one session, and certifies it for the user of the server with its authority.
    /// </summary>
    [Fact]
    public async Task ACertificateIssuedForTheServer()
    {
        var authority = UserKey.Generate(NativeAlgorithms.Ed25519);
        var proxy = new ProxyFixture
        {
            Upstream = () =>
            {
                var key = UserKey.Generate(NativeAlgorithms.Ed25519);
                var certificate = authority.SignUserCertificate(
                    HostKey.Parse(key.PublicKeyBlob, NativeAlgorithms.Default),
                    UserCertificateOptions.Create("proxy session", ["user"], TimeSpan.FromMinutes(5)));
                return ProxyFixture.Inject(
                    ClientFixture.Serve(ClientFixture.ServerConfig() with
                    {
                        Passwords = [],
                        TrustedUserAuthorities = [authority.PublicKeyBlob],
                    }),
                    ClientFixture.Options(null, key.WithCertificate(certificate, NativeAlgorithms.Default)).Config);
            },
        };
        await using var client = await proxy.ConnectAsync();
        Assert.Equal(("certified\n", 0u), await client.RunAsync("echo certified"));
    }

    [Fact]
    public async Task ACertificateForTheProxy()
    {
        var key = UserKey.Generate(NativeAlgorithms.Ed25519);
        await FailsAsync(SshError.AuthenticationFailed, () => new ProxyFixture().ConnectAsync(ProxyFixture.Alice(key)));
        await using var client = await new ProxyFixture().ConnectAsync(ProxyFixture.Alice(Certify("alice")));
        Assert.Equal(("hi\n", 0u), await client.RunAsync("echo hi"));
        await FailsAsync(
            SshError.AuthenticationFailed, () => new ProxyFixture().ConnectAsync(ProxyFixture.Alice(Certify("mallory"))));

        UserKey Certify(string principal) => key.WithCertificate(
            ProxyFixture.Authority.SignUserCertificate(
                HostKey.Parse(key.PublicKeyBlob, NativeAlgorithms.Default),
                UserCertificateOptions.Create("alice", [principal], TimeSpan.FromMinutes(5))),
            NativeAlgorithms.Default);
    }

    /// <summary>The proxy offers <c>publickey</c> only: a password never reaches its filter.</summary>
    [Fact]
    public async Task TheProxyChoosesTheMethods()
    {
        var key = UserKey.Generate(NativeAlgorithms.Ed25519);
        var config = new ProxyFixture().Config with { AuthMethods = ["publickey"] };
        var proxy = new ProxyFixture { Config = config, AliceKey = key.PublicKeyBlob };
        var error = await FailsAsync(SshError.AuthenticationFailed, () => proxy.ConnectAsync());
        Assert.Contains("publickey", error.Message);
        Assert.Empty(proxy.Journal);

        var options = ProxyFixture.Alice(methods: [AuthMethodKind.Password, AuthMethodKind.PublicKey]);
        await using var client = await proxy.ConnectAsync(new SshClientOptions(options.Config with
        {
            Credentials = options.Config.Credentials with { PrivateKeys = [key] },
        }));
        await proxy.ExpectAsync("login publickey");
    }

    /// <summary>The proxy never sees the private key of the login to the server.</summary>
    [Fact]
    public async Task AnAgentForTheServer()
    {
        var key = UserKey.Generate(NativeAlgorithms.Ed25519);
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(
                ClientFixture.Serve(ClientFixture.ServerConfig(key)), ClientFixture.Options(null).Config) with
            {
                Agent = new SshAgent(AgentTests.Serve((key, AgentTests.Behaviour.Sign))),
            },
        };
        await using var client = await proxy.ConnectAsync();
        Assert.Equal(("agent\n", 0u), await client.RunAsync("echo agent"));
    }

    /// <summary>
    /// Rust, round 5: an agent for the login to the server that did not answer ended the client's connection. Like any other
    /// failure of that login, it only refuses this one.
    /// </summary>
    [Fact]
    public async Task ABrokenAgentRefusesTheLogin()
    {
        var proxy = new ProxyFixture
        {
            Upstream = () =>
            {
                var (agent, other) = DuplexStream.Create();
                other.Dispose();
                return ProxyFixture.Inject(ClientFixture.Serve()) with { Agent = new SshAgent(agent) };
            },
        };
        await FailsAsync(SshError.AuthenticationFailed, () => proxy.ConnectAsync());
        await proxy.ExpectAsync("upstream ");
    }

    /// <summary>
    /// Kerberos on both sides, with contexts that only play the exchange. The user of another realm is not the user of that
    /// name in this one.
    /// </summary>
    [Theory]
    [InlineData("alice@REALM", true, false)]
    [InlineData("alice@REALM", true, true)]
    [InlineData("alice@OTHER", false, true)]
    public async Task KerberosOnBothSides(string principal, bool isAccepted, bool isDelegated)
    {
        var principals = new List<string>();
        var logins = new List<bool>();
        var filter = new PolicyFilter(ProxyPolicy.AllowAll, new KerberosFilter(principals, logins, isDelegated));
        var (stream, end) = DuplexStream.Create();
        var proxy = new SshProxy(new ProxyFixture().Config with { AcceptGssapi = true })
        {
            KerberosAcceptor = () => new PlayedContext(principal, isServer: true),
        };
        _ = Task.Run(() => proxy.ServeAsync(end, filter));
        var config = ProxyFixture.Alice(methods: AuthMethodKind.GssapiWithMic).Config;
        var connecting = SshClient.ConnectAsync(stream, new SshClientOptions(config)
        {
            Kerberos = new SshKerberosOptions(new NetworkCredential("alice", "x"), "host")
            {
                ContextFactory = new PlayedContexts(isDelegated),
            },
        }).WaitAsync(ClientFixture.Limit);
        if (isAccepted)
        {
            await using var client = await connecting;
            Assert.Equal(isDelegated, client.IsDelegated);
            Assert.Equal(("kerberos\n", 0u), await client.RunAsync("echo kerberos"));
        }
        else
        {
            Assert.Equal(SshError.AuthenticationFailed, (await Assert.ThrowsAsync<SshException>(() => connecting)).Error);
        }

        Assert.Equal([principal], principals);
        Assert.Equal(isAccepted ? [isDelegated] : [], logins);
    }

    private sealed class KerberosFilter(List<string> principals, List<bool> logins, bool isDelegated) : ProxyFilter
    {
        public override void OnUpstreamLoggedIn(bool isDelegated) => logins.Add(isDelegated);

        public override ValueTask<ProxyUpstream?> AuthenticateAsync(
            string userName, AuthAttempt attempt, CancellationToken cancellationToken)
        {
            var principal = ((AuthAttempt.GssapiWithMic)attempt).Principal;
            principals.Add(principal);
            if (!principal.Equals($"{userName}@REALM", StringComparison.OrdinalIgnoreCase))
            {
                return ValueTask.FromResult<ProxyUpstream?>(null);
            }

            var (stream, end) = DuplexStream.Create();
            var config = ClientFixture.ServerConfig() with
            {
                AcceptGssapi = true,
                KerberosPrincipals = [new UserSecret("user", "proxy@REALM")],
            };
            _ = Task.Run(() => new SshServer(config)
            {
                KerberosAcceptor = () => new PlayedContext("proxy@REALM", isServer: true),
            }.ServeAsync(end));
            return ValueTask.FromResult<ProxyUpstream?>(new ProxyUpstream(
                stream, ClientFixture.Options(null).Config with { AuthMethods = [AuthMethodKind.GssapiWithMic] })
            {
                Kerberos = () => new PlayedContext(null, isServer: false, isDelegated),
            });
        }
    }

    private sealed class PlayedContexts(bool isDelegated) : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) =>
            new PlayedContext(null, isServer: false, isDelegated);

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    /// <summary>One token each way; a signature is the data itself.</summary>
    private sealed class PlayedContext(string? clientName, bool isServer, bool isDelegated = false) : ISecurityContext
    {
        public bool IsDelegated => isDelegated;

        private int _steps;

        public bool IsComplete { get; private set; }

        public string PackageName => "Kerberos";

        public string? ClientName => clientName;

        public bool? IsChannelBound => null;

        public SecuritySizes Sizes => default;

        public ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            IsComplete = isServer || _steps++ > 0;
            byte[] output = isServer ? [2] : IsComplete ? [] : [1];
            return ValueTask.FromResult(new SecurityStep(output, IsComplete));
        }

        public byte[] Sign(ReadOnlySpan<byte> data) => data.ToArray();

        public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
        {
            if (!data.SequenceEqual(token))
            {
                throw new SecurityContextException(SecurityError.MessageAltered, "the signature is wrong");
            }
        }

        public byte[] GetSessionKey() => throw new NotSupportedException();

        public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
            throw new NotSupportedException();

        public void Unseal(
            ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token) =>
            throw new NotSupportedException();

        public byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

        public void Dispose()
        {
        }
    }

    /// <summary>Both sides prefer post-quantum methods without being told to.</summary>
    [Fact]
    public async Task BothSidesArePostQuantumByDefault()
    {
        var preferred = NativeAlgorithms.Default.KexMethods[0].Name;
        string? used = null;
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(ScriptedServer.Start((server, received) =>
            {
                used ??= received is ServerEvent.KeyExchangeDone ? server.Negotiated!.Kex.Name : null;
                return Task.FromResult(true);
            }).Client),
        };
        await using var client = await proxy.ConnectAsync();
        Assert.Equal(preferred, client.Algorithms.Kex.Name);
        Assert.Equal(preferred, used);
        if (System.Security.Cryptography.MLKem.IsSupported)
        {
            Assert.StartsWith("mlkem", preferred);
        }
    }

    // ---- Channels ----

    [Fact]
    public async Task LargeStreamsBothWaysWithBackpressure()
    {
        var proxy = new ProxyFixture();
        await using var client = await proxy.ConnectAsync();
        using var flood = await client.StartAsync("flood 6291456");
        await Task.Delay(200);
        Assert.Equal(6 << 20, (await flood.StandardOutput.ReadToEndAsync()).Length);

        var input = Enumerable.Range(0, 3 << 20).Select(i => (byte)(i % 251)).ToArray();
        using var cat = await client.StartAsync("cat");
        var writing = Task.Run(async () =>
        {
            await cat.StandardInput.WriteAsync(input);
            cat.EndInput();
        });
        Assert.Equal(input, await cat.StandardOutput.ReadBytesAsync(input.Length));
        await writing;
        Assert.Equal(0u, (await cat.WaitForExitAsync().WaitAsync(ClientFixture.Limit)).Status);
        Assert.Equal(3 << 20, proxy.ToServer);
        Assert.Equal((6 << 20) + (3 << 20), proxy.ToClient);
    }

    /// <summary>
    /// A server that takes no more on a channel holds the client back, instead of filling the memory of the proxy.
    /// </summary>
    [Fact]
    public async Task AStalledServerHoldsTheClientBack()
    {
        var proxy = new ProxyFixture
        {
            Upstream = () => ProxyFixture.Inject(
                ClientFixture.Serve(ClientFixture.ServerConfig() with { AutoWindowAdjust = false })),
        };
        await using var client = await proxy.ConnectAsync();
        using var channel = await client.StartAsync("cat");
        var accepted = 0;
        var writing = Task.Run(async () =>
        {
            for (var i = 0; i < 256; i++)
            {
                await channel.StandardInput.WriteAsync(new byte[64 * 1024]);
                Interlocked.Add(ref accepted, 64 * 1024);
            }
        });
        for (var before = -1; before < 1 << 20 || before != Volatile.Read(ref accepted);)
        {
            before = Volatile.Read(ref accepted);
            await Task.Delay(500);
        }

        // The window of the server, the queue of the proxy, and the window of the client.
        Assert.InRange(accepted, 1 << 20, 8 << 20);
        channel.Dispose();
        await Assert.ThrowsAnyAsync<Exception>(() => writing.WaitAsync(ClientFixture.Limit));
    }

    [Fact]
    public async Task PortForwarding()
    {
        var proxy = new ProxyFixture();
        await using var client = await proxy.ConnectAsync();
        var refused = await FailsAsync(SshError.ChannelRefused, () => client.OpenDirectTcpAsync("blocked", 7));
        Assert.Equal(ChannelOpenFailureReason.AdministrativelyProhibited, refused.ChannelOpenFailureReason);
        using (var echo = await client.OpenDirectTcpAsync("echo", 7))
        {
            var data = new byte[300_000];
            Random.Shared.NextBytes(data);
            var writing = echo.StandardInput.WriteAsync(data).AsTask();
            Assert.Equal(data, await echo.StandardOutput.ReadBytesAsync(data.Length));
            await writing;
        }

        using var listener = await client.ListenAsync("127.0.0.1", 0);
        var connection = (await listener.AcceptAsync().WaitAsync(ClientFixture.Limit))!;
        Assert.Equal(("198.51.100.7", 5555u), (connection.OriginatorAddress, connection.OriginatorPort));
        Assert.Equal(
            $"forwarded to 127.0.0.1:{listener.Port}\n", await connection.Channel.StandardOutput.ReadToEndAsync());
        await FailsAsync(SshError.RequestRefused, () => client.ListenAsync("127.0.0.1", 7777));

        using var socket = await client.ListenOnSocketAsync("/tmp/app.sock");
        connection = (await socket.AcceptAsync().WaitAsync(ClientFixture.Limit))!;
        Assert.Equal("forwarded to /tmp/app.sock\n", await connection.Channel.StandardOutput.ReadToEndAsync());
        await proxy.ExpectAsync("opened forwarded-tcpip");
        await proxy.ExpectAsync("opened forwarded-streamlocal@openssh.com");
        await proxy.ExpectAsync("refused channel");
        await proxy.ExpectAsync("refused global");
    }

    /// <summary>
    /// Rust, round 3: the proxy answered a request it refused at once, ahead of the answer to an earlier request that was still
    /// on its way, so the client took each answer for the other one.
    /// </summary>
    [Fact]
    public async Task RefusalsWaitTheirTurn()
    {
        await using var client = await new ProxyFixture().ConnectAsync();
        for (var i = 0; i < 5; i++)
        {
            var allowed = client.ListenAsync("127.0.0.1", 0);
            var refused = client.ListenAsync("127.0.0.1", 7777);
            using var listener = await allowed.WaitAsync(ClientFixture.Limit);
            await FailsAsync(SshError.RequestRefused, () => refused);
        }

        using var channel = await client.OpenSessionAsync();
        var environment = channel.SetEnvironmentAsync("A", "b");
        var forbidden = channel.RequestAsync(new ChannelRequestKind.Exec("forbidden"));
        Assert.True(await environment.WaitAsync(ClientFixture.Limit));
        Assert.False(await forbidden.WaitAsync(ClientFixture.Limit));
    }

    [Fact]
    public async Task AgentForwarding()
    {
        var key = UserKey.Generate(NativeAlgorithms.Ed25519);
        var proxy = new ProxyFixture();
        await using var client = await proxy.ConnectAsync();
        client.ForwardAgent(_ => ValueTask.FromResult<Stream>(AgentTests.Serve((key, AgentTests.Behaviour.Sign))));
        using var channel = await client.OpenSessionAsync();
        await channel.RequestAgentForwardingAsync();
        await channel.ExecuteAsync("ssh-add -l");
        Assert.Equal("mock ssh-ed25519\n", await channel.StandardOutput.ReadToEndAsync());
        await proxy.ExpectAsync("opened auth-agent@openssh.com");
    }

    [Fact]
    public async Task X11Forwarding()
    {
        var real = new X11Cookie(X11Cookie.MitMagicCookie, [.. Enumerable.Repeat((byte)0x33, 16)]);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var display = new X11Display("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port, null, 0);
        var serving = Task.Run(async () =>
        {
            using var socket = await listener.AcceptTcpClientAsync().WaitAsync(ClientFixture.Limit);
            using var received = new MemoryStream();
            await socket.GetStream().CopyToAsync(received).WaitAsync(ClientFixture.Limit);
            Assert.Equal([.. real.CreateSetup(), .. "hello X"u8], received.ToArray());
            await socket.GetStream().WriteAsync("welcome\n"u8.ToArray());
        });
        var proxy = new ProxyFixture();
        await using (var client = await proxy.ConnectAsync())
        {
            using var channel = await client.OpenSessionAsync();
            await channel.RequestX11ForwardingAsync(client.ForwardX11(display, real));
            await channel.ExecuteAsync("xclient");
            Assert.Equal("welcome\n", await channel.StandardOutput.ReadToEndAsync());
            await serving.WaitAsync(ClientFixture.Limit);
            await proxy.ExpectAsync("opened x11");
        }

        proxy = new ProxyFixture { Policy = ProxyPolicy.AllowAll with { X11Forwarding = false } };
        await using (var client = await proxy.ConnectAsync())
        {
            using var channel = await client.OpenSessionAsync();
            await FailsAsync(
                SshError.RequestRefused, () => channel.RequestX11ForwardingAsync(client.ForwardX11(display, real)));
            await proxy.ExpectAsync("policy request x11-req");
        }
    }

    // ---- Recordings ----

    [Fact]
    public async Task AShellAndItsRecording()
    {
        var proxy = new ProxyFixture();
        await using var client = await proxy.ConnectAsync();
        using (var channel = await client.OpenSessionAsync())
        {
            Assert.True(await channel.SetEnvironmentAsync("GREETING", "salut"));
            await channel.RequestTerminalAsync(new SshTerminal("vt100", 100, 30));
            await channel.StartShellAsync();
            channel.Resize(120, 40);
            await channel.StandardInput.WriteAsync("env GREETING\npty\nexit 2\n"u8.ToArray());
            Assert.Equal("$ salut\n$ vt100 120x40\n$ ", await channel.StandardOutput.ReadToEndAsync());
            Assert.Equal(2u, (await channel.WaitForExitAsync()).Status);
        }

        await proxy.ExpectAsync("closed");
        using (var channel = await client.StartShellAsync())
        {
            channel.SendSignal("INT");
            Assert.Equal(130u, (await channel.WaitForExitAsync().WaitAsync(ClientFixture.Limit)).Status);
        }

        await proxy.ExpectAsync("closed", 2);
        await proxy.ExpectAsync("exit ExitStatus", 2);
        Assert.All(
            ["env ", "pty-req ", "shell ", "window-change ", "signal "],
            request => Assert.NotEqual(0, proxy.Count(request)));

        // What the user types is not in it.
        var lines = proxy.Recordings.First().TrimEnd('\n').Split('\n');
        Assert.StartsWith("""{"version":2,"width":100,"height":30,""", lines[0]);
        Assert.EndsWith("""
            "env":{"TERM":"vt100"}}
            """, lines[0]);
        Assert.Contains(lines, line => line.EndsWith(""","r","120x40"]""", StringComparison.Ordinal));
        Assert.Equal(
            @"$ salut\n$ vt100 120x40\n$ ",
            string.Concat(lines.Select(line => line.Split(",\"o\",\"")).Where(parts => parts.Length == 2)
                .Select(parts => parts[1][..^2])));
        Assert.DoesNotContain("env GREETING", proxy.Recordings.First());
        Assert.Contains("\"o\",\"$ \"", proxy.Recordings.Last());
    }

    /// <summary>A client that leaves with a session open: the filter still hears that the channel is closed.</summary>
    [Fact]
    public async Task ASessionOpenWhenTheClientLeavesIsRecorded()
    {
        var proxy = new ProxyFixture();
        await using (var client = await proxy.ConnectAsync())
        {
            var channel = await client.StartShellAsync(new SshTerminal("vt100"));
            await channel.StandardInput.WriteAsync("pty\n"u8.ToArray());
            Assert.Equal("$ vt100 80x24\n"u8.ToArray(), await channel.StandardOutput.ReadBytesAsync(14));
        }

        await proxy.Ended.WaitAsync(ClientFixture.Limit);
        Assert.Contains("vt100 80x24", Assert.Single(proxy.Recordings));
        await proxy.ExpectAsync("closed");
    }

    // ---- The connection ----

    [Fact]
    public async Task TheLoginGraceTime()
    {
        var proxy = new ProxyFixture { GraceTime = TimeSpan.FromMilliseconds(500) };
        await using (var idle = proxy.Serve())
        {
            await idle.WriteAsync("SSH-2.0-idle\r\n"u8.ToArray());
            Assert.StartsWith("SSH-2.0-", await idle.ReadToEndAsync());
            await Assert.ThrowsAsync<TimeoutException>(() => proxy.Ended);
        }

        // It does not count once the client is logged in.
        proxy = new ProxyFixture { GraceTime = TimeSpan.FromSeconds(5) };
        await using var client = await proxy.ConnectAsync();
        await Task.Delay(5500);
        Assert.Equal(("later\n", 0u), await client.RunAsync("echo later"));
    }

    /// <summary>The time to log in also ends a login to a server that accepts the connection and says nothing.</summary>
    [Fact]
    public async Task ASilentServer()
    {
        var (server, silent) = DuplexStream.Create();
        await using var end = silent;
        var proxy = new ProxyFixture
        {
            GraceTime = TimeSpan.FromMilliseconds(500),
            Upstream = () => ProxyFixture.Inject(server, ClientFixture.Options().Config),
        };
        var error = await FailsAsync(SshError.Disconnected, () => proxy.ConnectAsync().WaitAsync(ClientFixture.Limit));
        Assert.Contains("took too long", error.Message);
        await Assert.ThrowsAsync<TimeoutException>(() => proxy.Ended);
    }

    /// <summary>
    /// The proxy asks a silent server for signs of life, as the configuration of its login says; the client sees nothing of it.
    /// Without an answer, the connection ends.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Keepalives(bool isSlow)
    {
        var clock = new ManualClock();
        var interval = TimeSpan.FromSeconds(10);
        var stream = ClientFixture.Serve();
        using var server = new CutStream(isSlow ? new LateFailureStream(stream, () => false) : stream);
        var proxy = new ProxyFixture
        {
            Clock = clock,
            Upstream = () => ProxyFixture.Inject(
                server, ClientFixture.Options().Config with { KeepaliveInterval = interval, KeepaliveCountMax = 3 }),
        };
        await using var client = await proxy.ConnectAsync();
        await server.KeepAliveAsync(clock, isSlow ? 5 : 20);
        Assert.Equal(("alive\n", 0u), await client.RunAsync("echo alive"));
        server.IsCut = true;
        var running = client.RunAsync("echo never");
        await clock.AdvanceUntilAsync(proxy.Ended, interval);
        await Assert.ThrowsAsync<SshException>(() => running);
        var error = await Assert.ThrowsAsync<IOException>(() => proxy.Ended);
        Assert.Contains("keepalives", error.Message);
    }

    /// <summary>Rust, round 5: the proxy left without the message that says why.</summary>
    [Fact]
    public async Task TheProxySaysWhyItDisconnects()
    {
        var proxy = new ProxyFixture { Config = new ProxyFixture().Config with { MaxAuthTries = 1 } };
        var error = await FailsAsync(SshError.Disconnected, () => proxy.ConnectAsync(ProxyFixture.Alice("wrong")));
        Assert.Contains("too many authentication failures", error.Message);
        await Assert.ThrowsAsync<SshConnectionException>(() => proxy.Ended);
    }

    /// <summary>The caller may end a connection, whatever goes on.</summary>
    [Fact]
    public async Task Cancellation()
    {
        using var source = new CancellationTokenSource();
        var (stream, end) = DuplexStream.Create();
        var serving = Task.Run(
            () => new SshProxy(new ProxyFixture().Config).ServeAsync(end, new Undecided(), source.Token));
        var login = SshClient.ConnectAsync(stream, ProxyFixture.Alice());
        await Task.Delay(300);
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => serving.WaitAsync(ClientFixture.Limit));
        await FailsAsync(SshError.Disconnected, () => login);
    }

    /// <summary>Rust, round 8: the time to log in was not counted while the filter decided.</summary>
    [Fact]
    public async Task TheLoginGraceTimeBoundsTheFilter()
    {
        var (stream, end) = DuplexStream.Create();
        var proxy = new SshProxy(new ProxyFixture().Config) { LoginGraceTime = TimeSpan.FromSeconds(1) };
        var serving = Task.Run(() => proxy.ServeAsync(end, new Undecided()));
        await FailsAsync(SshError.Disconnected, () => SshClient.ConnectAsync(stream, ProxyFixture.Alice()));
        await Assert.ThrowsAsync<TimeoutException>(() => serving.WaitAsync(ClientFixture.Limit));
    }

    /// <summary>A filter that never decides, and takes no notice of the cancellation.</summary>
    private sealed class Undecided : ProxyFilter
    {
        public override async ValueTask<ProxyUpstream?> AuthenticateAsync(
            string userName, AuthAttempt attempt, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.Infinite, CancellationToken.None);
            return null;
        }
    }
}
