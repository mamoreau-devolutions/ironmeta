using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The client against the test server in memory: what the live tests check against real ones.</summary>
public class ClientTests
{
    private static readonly IPEndPoint AnyPort = new(IPAddress.Loopback, 0);

    [Fact]
    public async Task OutputAndExitStatus()
    {
        await using var client = await ClientFixture.ConnectAsync();
        Assert.StartsWith("SSH-2.0-", client.ServerIdentification);
        Assert.Equal(ClientFixture.HostKey.PublicKeyBlob, client.HostKey.Blob);
        Assert.Equal(("hello\n", 0u), await client.RunAsync("echo hello"));
        Assert.Equal(3u, (await client.RunAsync("exit 3")).Status);
        Assert.Equal(127u, (await client.RunAsync("nope")).Status);
        Assert.False(client.Closed.IsCompleted);
        await client.DisconnectAsync().WaitAsync(ClientFixture.Limit);
        Assert.Null(await client.Closed);
        var error = await Assert.ThrowsAsync<SshException>(() => client.RunAsync("echo late"));
        Assert.Equal(SshError.Closed, error.Error);
    }

    [Fact]
    public async Task WrongPasswordAndKeys()
    {
        var error = await Assert.ThrowsAsync<SshException>(
            () => ClientFixture.ConnectAsync(options: ClientFixture.Options("wrong")));
        Assert.Equal(SshError.AuthenticationFailed, error.Error);
        Assert.Contains("password", error.Details!.AuthenticationMethods!);

        using var other = UserKey.Generate();
        using var key = UserKey.Generate(NativeAlgorithms.Ed25519);
        await using var client = await ClientFixture.ConnectAsync(
            ClientFixture.ServerConfig(key), ClientFixture.Options(null, other, key));
        Assert.Equal(("key\n", 0u), await client.RunAsync("echo key"));
    }

    [Fact]
    public async Task LargeStreamsBothWaysWithRekeys()
    {
        var options = ClientFixture.Options();
        options = options with { Config = options.Config with { RekeyAfterBytes = 1 << 20 } };
        await using var client = await ClientFixture.ConnectAsync(options: options);
        using (var channel = await client.StartAsync("flood 8388608"))
        {
            // The window fills meanwhile.
            await Task.Delay(100);
            Assert.Equal(8 << 20, (await channel.StandardOutput.ReadToEndAsync()).Length);
        }

        var input = Enumerable.Range(0, 3 << 20).Select(i => (byte)(i % 251)).ToArray();
        var result = await client.ExecuteAsync("cat", input).WaitAsync(ClientFixture.Limit);
        Assert.Equal(input, result.Output);
        Assert.Equal(0u, result.Exit.Status);
        client.Rekey();
        Assert.Equal(("after\n", 0u), await client.RunAsync("echo after"));
    }

    [Fact]
    public async Task ConcurrentChannels()
    {
        await using var client = await ClientFixture.ConnectAsync();
        var results = await Task.WhenAll(Enumerable.Range(0, 32).Select(i => Task.Run(() => client.RunAsync($"echo {i}"))));
        Assert.Equal(Enumerable.Range(0, 32).Select(i => ($"{i}\n", (uint?)0)), results);
    }

    /// <summary>Blocking reads and writes of the streams on threads of their own, as synchronous callers do.</summary>
    [Fact]
    public async Task BlockingStreams()
    {
        await using var client = await ClientFixture.ConnectAsync();
        using var channel = await client.StartAsync("cat");
        var input = new byte[1_000_000];
        Random.Shared.NextBytes(input);
        var writing = Task.Run(() =>
        {
            channel.StandardInput.Write(input);
            channel.StandardInput.Dispose();
        });
        var errors = Task.Run(() => channel.StandardError.Read(new byte[10], 0, 10));
        var output = Task.Run(() =>
        {
            using var copy = new MemoryStream();
            channel.StandardOutput.CopyTo(copy);
            return copy.ToArray();
        });
        Assert.Equal(input, await output.WaitAsync(ClientFixture.Limit));
        Assert.Equal(0, await errors.WaitAsync(ClientFixture.Limit));
        await writing.WaitAsync(ClientFixture.Limit);
        Assert.Equal(new SshExit(0), await channel.WaitForExitAsync());
    }

    /// <summary>Disposing of a channel, or of the client, from another thread ends the blocked reads.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisposingEndsBlockedReads(bool wholeClient)
    {
        await using var client = await ClientFixture.ConnectAsync();
        using var channel = await client.StartAsync("cat");
        var reading = Task.Run(() => channel.StandardOutput.Read(new byte[10], 0, 10));
        var exit = channel.WaitForExitAsync();
        await Task.Delay(50);
        Assert.False(reading.IsCompleted);
        if (wholeClient)
        {
            client.Dispose();
            await Assert.ThrowsAsync<SshException>(() => reading.WaitAsync(ClientFixture.Limit));
            await Assert.ThrowsAsync<SshException>(() => exit.WaitAsync(ClientFixture.Limit));
        }
        else
        {
            channel.Dispose();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => reading.WaitAsync(ClientFixture.Limit));
            await Assert.ThrowsAsync<ObjectDisposedException>(() => exit.WaitAsync(ClientFixture.Limit));
            Assert.Equal(("still\n", 0u), await client.RunAsync("echo still"));
        }
    }

    [Fact]
    public async Task CancelledReadsLoseNothing()
    {
        await using var client = await ClientFixture.ConnectAsync();
        using var channel = await client.StartAsync("cat");
        using var source = new CancellationTokenSource(50);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => channel.StandardOutput.ReadAsync(new byte[10], source.Token).AsTask());
        await channel.StandardInput.WriteAsync("kept"u8.ToArray());
        channel.EndInput();
        Assert.Equal("kept", await channel.StandardOutput.ReadToEndAsync());
    }

    /// <summary>When it <paramref name="isSlow"/>, the answer is there before the write of the question is over.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Keepalives(bool isSlow)
    {
        var clock = new ManualClock();
        var interval = TimeSpan.FromSeconds(10);
        var options = ClientFixture.Options() with { Clock = clock };
        options = options with { Config = options.Config with { KeepaliveInterval = interval, KeepaliveCountMax = 3 } };
        var serving = ClientFixture.Serve();
        var server = new CutStream(isSlow ? new LateFailureStream(serving, () => false) : serving);
        await using (var client = await SshClient.ConnectAsync(server, options).WaitAsync(ClientFixture.Limit))
        {
            // For more of them than may stay without an answer.
            await server.KeepAliveAsync(clock, isSlow ? 5 : 20);
            Assert.Equal(("alive\n", 0u), await client.RunAsync("echo alive"));
            await client.SendKeepaliveAsync().WaitAsync(ClientFixture.Limit);
        }

        // A server that stops answering.
        var silent = new TaskCompletionSource();
        var (stream, _) = ScriptedServer.Start(async (_, received) =>
        {
            if (received is ServerEvent.ChannelRequest)
            {
                await silent.Task;
            }

            return true;
        });
        await using var lost = await SshClient.ConnectAsync(stream, options);
        var starting = lost.StartAsync("hang");
        await clock.AdvanceUntilAsync(lost.Closed, interval);
        var error = await Assert.ThrowsAsync<SshException>(() => starting.WaitAsync(ClientFixture.Limit));
        Assert.Equal(SshError.Timeout, error.Error);
        Assert.Equal(SshError.Timeout, (await lost.Closed)!.Error);
        silent.SetResult();
    }

    [Fact]
    public async Task LocalPortForwarding()
    {
        await using var client = await ClientFixture.ConnectAsync();
        var refused = await Assert.ThrowsAsync<SshException>(() => client.OpenDirectTcpAsync("elsewhere", 7));
        Assert.Equal((SshError.ChannelRefused, ChannelOpenFailureReason.ConnectFailed), (refused.Error, refused.ChannelOpenFailureReason));

        using var forward = client.ForwardLocal(AnyPort, "echo", 7);
        var sockets = new List<(Stream Stream, Socket Socket, byte[] Data)>();
        for (byte i = 0; i < 4; i++)
        {
            var data = Enumerable.Repeat(i, 200_000).ToArray();
            var (stream, socket) = await ConnectAsync(forward.LocalEndPoint!);
            await stream.WriteAsync(data);
            sockets.Add((stream, socket, data));
        }

        foreach (var (stream, socket, data) in sockets)
        {
            Assert.Equal(data, await stream.ReadBytesAsync(data.Length));

            // The end goes through the channel, and comes back.
            socket.Shutdown(SocketShutdown.Send);
            Assert.Equal("", await stream.ReadToEndAsync());
            await stream.DisposeAsync();
        }

        forward.Dispose();
        await forward.Completion.WaitAsync(ClientFixture.Limit);
        await Assert.ThrowsAnyAsync<SocketException>(() => ConnectAsync(forward.LocalEndPoint!));
    }

    [Fact]
    public async Task DynamicPortForwarding()
    {
        await using var client = await ClientFixture.ConnectAsync();
        using var forward = client.ForwardDynamic(AnyPort);

        // SOCKS5 to echo:7.
        var (stream, socket) = await ConnectAsync(forward.LocalEndPoint!);
        await stream.WriteAsync(new byte[] { 5, 1, 0 });
        Assert.Equal([5, 0], await stream.ReadBytesAsync(2));
        await stream.WriteAsync("\u0005\u0001\0\u0003\u0004echo\0\u0007"u8.ToArray());
        Assert.Equal([5, 0], (await stream.ReadBytesAsync(10))[..2]);
        var data = Enumerable.Repeat((byte)9, 100_000).ToArray();
        await stream.WriteAsync(data);
        Assert.Equal(data, await stream.ReadBytesAsync(data.Length));
        socket.Shutdown(SocketShutdown.Send);
        Assert.Equal("", await stream.ReadToEndAsync());

        // SOCKS4a to echo:7.
        (stream, _) = await ConnectAsync(forward.LocalEndPoint!);
        await stream.WriteAsync("\u0004\u0001\0\u0007\0\0\0\u0001me\0echo\0"u8.ToArray());
        Assert.Equal(0x5a, (await stream.ReadBytesAsync(8))[1]);
        await stream.WriteAsync("ping"u8.ToArray());
        Assert.Equal("ping"u8.ToArray(), await stream.ReadBytesAsync(4));

        // Destinations that the server refuses.
        (stream, _) = await ConnectAsync(forward.LocalEndPoint!);
        await stream.WriteAsync("\u0005\u0001\0\u0005\u0001\0\u0003\u0009elsewhere\0\u0007"u8.ToArray());
        Assert.Equal([5, 5], (await stream.ReadBytesAsync(12))[2..4]);
        (stream, _) = await ConnectAsync(forward.LocalEndPoint!);
        await stream.WriteAsync(new byte[] { 4, 1, 0, 7, 192, 0, 2, 1, 0 });
        Assert.Equal(0x5b, (await stream.ReadBytesAsync(8))[1]);
    }

    [Fact]
    public async Task HostKeysAfterLogin()
    {
        using var extra = UserKey.Generate();
        var options = ClientFixture.Options();
        options = options with { Config = options.Config with { UpdateHostKeys = true } };
        await using var client = await ClientFixture.ConnectAsync(
            ClientFixture.ServerConfig() with { ExtraHostKeys = [extra] }, options);
        var keys = await client.GetHostKeysAsync().WaitAsync(ClientFixture.Limit);
        Assert.Equal([ClientFixture.HostKey.PublicKeyBlob, extra.PublicKeyBlob], keys!);
    }

    /// <summary>An X client of the server reaches an X server of this side, which sees the real cookie.</summary>
    [Fact]
    public async Task X11ForwardingReplacesTheCookie()
    {
        var real = new X11Cookie(X11Cookie.MitMagicCookie, [.. Enumerable.Repeat((byte)0x5a, 16)]);
        using var listener = new TcpListener(AnyPort);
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

        await using var client = await ClientFixture.ConnectAsync();
        Assert.Equal(("no display\n", 2u), await client.RunAsync("xclient"));
        var forwarding = client.ForwardX11(display, real);
        Assert.NotEqual(real.Data, forwarding.Cookie.Data);
        using var channel = await client.OpenSessionAsync();
        await channel.RequestX11ForwardingAsync(forwarding);
        await channel.ExecuteAsync("xclient");
        Assert.Equal("welcome\n", await channel.StandardOutput.ReadToEndAsync());
        Assert.Equal(0u, (await channel.WaitForExitAsync()).Status);
        await serving.WaitAsync(ClientFixture.Limit);
    }

    [Fact]
    public async Task UnixSocketForwarding()
    {
        await using var client = await ClientFixture.ConnectAsync();
        var refused = await Assert.ThrowsAsync<SshException>(() => client.OpenDirectSocketAsync("/var/run/docker.sock"));
        Assert.Equal(SshError.ChannelRefused, refused.Error);
        using var forward = client.ForwardLocal(AnyPort, "/run/echo.sock");
        var (stream, _) = await ConnectAsync(forward.LocalEndPoint!);
        await stream.WriteAsync("ping"u8.ToArray());
        Assert.Equal("ping"u8.ToArray(), await stream.ReadBytesAsync(4));
    }

    [Fact]
    public async Task RemotePortForwarding()
    {
        await using var client = await ClientFixture.ConnectAsync();
        using (var listener = await client.ListenAsync("127.0.0.1", 0))
        {
            Assert.True(listener.Port > 40000, $"port {listener.Port}");
            var accepted = await listener.AcceptAsync().WaitAsync(ClientFixture.Limit);
            Assert.Equal(("198.51.100.7", 5555u), (accepted!.OriginatorAddress, accepted.OriginatorPort));
            Assert.Equal($"forwarded to 127.0.0.1:{listener.Port}\n", await accepted.Channel.AsStream().ReadToEndAsync());
        }

        using var target = new TcpListener(AnyPort);
        target.Start();
        using (var forward = await client.ForwardRemoteAsync(
            "127.0.0.1", 2222, "127.0.0.1", ((IPEndPoint)target.LocalEndpoint).Port))
        {
            Assert.Equal(2222u, forward.RemotePort);
            using var socket = await target.AcceptTcpClientAsync().WaitAsync(ClientFixture.Limit);
            Assert.Equal("forwarded to 127.0.0.1:2222\n", await socket.GetStream().ReadToEndAsync());
        }

        using (var listener = await client.ListenOnSocketAsync("/tmp/app.sock"))
        {
            var accepted = await listener.AcceptAsync().WaitAsync(ClientFixture.Limit);
            Assert.Equal("forwarded to /tmp/app.sock\n", await accepted!.Channel.AsStream().ReadToEndAsync());
            listener.Dispose();
            Assert.Null(await listener.AcceptAsync().WaitAsync(ClientFixture.Limit));
        }

        Assert.Equal(("still\n", 0u), await client.RunAsync("echo still"));
    }

    [Fact]
    public async Task ShellWithTerminalEnvironmentAndSignal()
    {
        await using var client = await ClientFixture.ConnectAsync();
        using (var channel = await client.OpenSessionAsync())
        {
            Assert.True(await channel.SetEnvironmentAsync("GREETING", "bonjour"));
            await channel.RequestTerminalAsync(new SshTerminal());
            await channel.StartShellAsync();
            channel.Resize(132, 43);
            await channel.StandardInput.WriteAsync("echo hi\nenv GREETING\npty\nnope\nexit 4\n"u8.ToArray());
            Assert.Equal(
                "$ hi\n$ bonjour\n$ xterm-256color 132x43\n$ nope: not found\n$ ",
                await channel.StandardOutput.ReadToEndAsync());
            Assert.Equal(4u, (await channel.WaitForExitAsync()).Status);
        }

        using var second = await client.StartShellAsync();
        second.SendSignal("INT");
        Assert.Equal("$ signal INT\n", await second.StandardOutput.ReadToEndAsync());
        Assert.Equal(130u, (await second.WaitForExitAsync()).Status);
    }

    [Fact]
    public async Task ExpectHelper()
    {
        await using var client = await ClientFixture.ConnectAsync();
        using var channel = await client.StartShellAsync();
        var expect = new SshExpect(channel.AsStream());
        Assert.Equal("$ ", await expect.ExpectAsync("$ ", ClientFixture.Limit));
        Assert.Null(await expect.ExpectAsync("password:", TimeSpan.FromMilliseconds(50)));
        await expect.SendAsync("echo één 1\necho two 22\n");
        Assert.Equal("één 1", await expect.ExpectAsync(new System.Text.RegularExpressions.Regex(@"\d+"), ClientFixture.Limit));
        Assert.Equal("\n$ two 22\n", await expect.ExpectAsync("22\n", ClientFixture.Limit));
        await expect.SendAsync("exit 0\n");
        Assert.Null(await expect.ExpectAsync("never", ClientFixture.Limit));
        Assert.True(expect.IsEnded);
        Assert.Equal("$ ", expect.PendingText);
    }

    // ---- Callbacks ----

    [Fact]
    public async Task KeyboardInteractive()
    {
        var server = ClientFixture.ServerConfig() with
        {
            KeyboardInteractive = [new Prompt("Login: ", true), new Prompt("Password: ", false)],
        };
        SshClientOptions Login(string password)
        {
            var options = ClientFixture.Options(password);
            return options with { Config = options.Config with { AuthMethods = [AuthMethodKind.KeyboardInteractive] } };
        }

        await using (var client = await ClientFixture.ConnectAsync(server, Login("secret")))
        {
            Assert.Equal(("ki\n", 0u), await client.RunAsync("echo ki"));
        }

        var error = await Assert.ThrowsAsync<SshException>(() => ClientFixture.ConnectAsync(server, Login("wrong")));
        Assert.Equal(SshError.AuthenticationFailed, error.Error);

        // Answered by the application.
        var asked = new List<PromptQuestion>();
        await using var answered = await ClientFixture.ConnectAsync(server, Login("wrong") with
        {
            PromptCallback = async (question, _) =>
            {
                await Task.Yield();
                asked.Add(question);
                return [.. question.Prompts.Select(prompt => prompt.Echo ? "user" : "secret")];
            },
        });
        Assert.Equal(server.KeyboardInteractive, Assert.Single(asked).Prompts);

        // With a callback for the password alone, the prompts are still answered by themselves.
        await using var mixed = await ClientFixture.ConnectAsync(
            server, Login("secret") with { PasswordCallback = (_, _) => throw new InvalidOperationException() });
        error = await Assert.ThrowsAsync<SshException>(() => ClientFixture.ConnectAsync(
            server, Login("wrong") with { PasswordCallback = (_, _) => throw new InvalidOperationException() }));
        Assert.Equal(SshError.AuthenticationFailed, error.Error);
    }

    /// <summary>The time that the user takes does not count.</summary>
    [Fact]
    public async Task CallbacksStopTheClock()
    {
        var asked = new List<string>();
        var options = new SshClientOptions(
            new ClientCredentials("user"), new HostKeyPolicy.Ask(new KnownHosts(), "server.example", 2222))
        {
            ConnectTimeout = TimeSpan.FromSeconds(5),
            HostKeyCallback = async (question, _) =>
            {
                asked.Add($"{question.Host}:{question.Port} {question.Status}");
                Assert.Matches("^SHA256:[A-Za-z0-9+/]{43}$", question.Key.Fingerprint);
                Assert.Matches("^MD5:([0-9a-f]{2}:){15}[0-9a-f]{2}$", question.Key.Md5Fingerprint);
                Assert.Equal(256, question.Key.Bits);
                await Task.Delay(5500, CancellationToken.None);
                return true;
            },
            PasswordCallback = (attempt, _) =>
            {
                asked.Add($"password {attempt}");
                return ValueTask.FromResult(attempt == 1 ? "wrong" : "secret")!;
            },
        };
        await using var client = await ClientFixture.ConnectAsync(options: options);
        Assert.Equal(["server.example:2222 Unknown", "password 1", "password 2"], asked);
        Assert.Equal(("ok\n", 0u), await client.RunAsync("echo ok"));
    }

    [Fact]
    public async Task ARefusedHostKeyGetsNoCredential()
    {
        var attempts = 0;
        var (stream, ended) = ScriptedServer.Start((_, received) =>
        {
            attempts += received is ServerEvent.Authenticated or ServerEvent.AuthRequest ? 1 : 0;
            return Task.FromResult(true);
        });
        var options = ClientFixture.Options();
        options = options with
        {
            Config = options.Config with { HostKeyPolicy = new HostKeyPolicy.Ask(new KnownHosts(), "server", 22) },
            HostKeyCallback = (_, _) => ValueTask.FromResult(false),
        };
        var error = await Assert.ThrowsAsync<SshException>(() => SshClient.ConnectAsync(stream, options));
        Assert.Equal(SshError.HostKeyRejected, error.Error);
        Assert.Equal(ClientFixture.HostKey.PublicKeyBlob, error.Details!.HostKey!.Blob);
        await ended.WaitAsync(ClientFixture.Limit);
        Assert.Equal(0, attempts);

        await Assert.ThrowsAsync<ArgumentException>(
            () => SshClient.ConnectAsync(Stream.Null, options with { HostKeyCallback = null }));
    }

    // ---- Connecting ----

    [Fact]
    public async Task UnreachableAndSilentServers()
    {
        using var listener = new TcpListener(AnyPort);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var options = ClientFixture.Options() with { ConnectTimeout = TimeSpan.FromMilliseconds(300) };
        var error = await Assert.ThrowsAsync<SshException>(
            () => SshClient.ConnectAsync("127.0.0.1", port, options).WaitAsync(ClientFixture.Limit));
        Assert.Equal(SshError.Timeout, error.Error);
        listener.Stop();
        error = await Assert.ThrowsAsync<SshException>(() => SshClient.ConnectAsync("127.0.0.1", port, ClientFixture.Options()));
        Assert.Equal(SshError.Unreachable, error.Error);
        Assert.IsType<SocketException>(error.InnerException);
    }

    /// <summary>A second connection through the first one, as <c>ssh -J</c>.</summary>
    [Fact]
    public async Task ConnectThroughAnotherServer()
    {
        // The first server hands the channel to the second.
        var (stream, server) = DuplexStream.Create();
        _ = new SshServer(ClientFixture.ServerConfig() with { DirectTcpipTargets = [("inner", 22)] }, (name, channel) =>
        {
            _ = Task.Run(() => new SshServer(ClientFixture.ServerConfig()).ServeAsync(channel));
            return name == "direct-tcpip inner:22";
        }).ServeAsync(server);
        await using var outer = await SshClient.ConnectAsync(stream, ClientFixture.Options());
        await using var client = await SshClient.ConnectAsync(
            "inner", 22, ClientFixture.Options() with { StreamConnector = outer.StreamConnector }).WaitAsync(ClientFixture.Limit);
        Assert.Equal(("through\n", 0u), await client.RunAsync("echo through"));
    }

    /// <summary>The account that comes with a connection replaces everything the client logs in with, for that one only.</summary>
    [Fact]
    public async Task TheAccountOfTheConnection()
    {
        using var key = UserKey.Generate();
        var tried = new List<string>();
        var connections = new Queue<ConnectedStream>(
        [
            new(ClientFixture.Serve()) { Credential = new NetworkCredential("user", "secret") },
            new(ClientFixture.Serve(ClientFixture.ServerConfig() with { Passwords = [new UserSecret(@"CORP\user", "secret")] }))
            {
                Credential = new NetworkCredential("user", "secret", "CORP"),
            },
            new(ClientFixture.Serve(ClientFixture.ServerConfig(key))),
            new(ClientFixture.Serve(ClientFixture.ServerConfig(key))) { Credential = new NetworkCredential("user", "wrong") },
            new(ClientFixture.Serve(ClientFixture.ServerConfig(key))) { Credential = new NetworkCredential("", "secret") },
        ]);
        var last = connections.Last().Stream;
        var options = ClientFixture.Options("other", key) with
        {
            StreamConnector = new Connector(connections),
            Agent = new RefusingAgent(),
            PasswordCallback = (_, _) => throw new InvalidOperationException("nobody is to be asked"),
            PromptCallback = (_, _) => throw new InvalidOperationException("nobody is to be asked"),
        };
        for (var i = 0; i < 2; i++)
        {
            await using var client = await SshClient.ConnectAsync("server", 22, options).WaitAsync(ClientFixture.Limit);
            Assert.Equal(("hi\n", 0u), await client.RunAsync("echo hi"));
        }

        // The next one has none: the client's own again.
        await using (var client = await SshClient.ConnectAsync("server", 22, options with { Agent = null })
            .WaitAsync(ClientFixture.Limit))
        {
            Assert.Equal(("hi\n", 0u), await client.RunAsync("echo hi"));
        }

        // The key would have been accepted.
        var error = await Assert.ThrowsAsync<SshException>(() => SshClient.ConnectAsync("server", 22, options));
        Assert.Equal(SshError.AuthenticationFailed, error.Error);
        await Assert.ThrowsAsync<ArgumentException>(() => SshClient.ConnectAsync("server", 22, options));
        await Assert.ThrowsAnyAsync<Exception>(() => last.WriteAsync(new byte[1]).AsTask());
    }

    /// <summary>What Kerberos gets, from the options and from the connection.</summary>
    [Fact]
    public async Task TheKerberosAccountOfTheConnection()
    {
        var factory = new RecordingFactory();
        var kerberos = new SshKerberosOptions(null, "server.example.com")
        {
            UseCurrentUser = true,
            ContextFactory = factory,
            KdcCertificateAuthorities = [],
        };
        var options = ClientFixture.Options() with { Kerberos = kerberos };
        options = options with { Config = options.Config with { AuthMethods = [AuthMethodKind.GssapiWithMic] } };
        var account = new NetworkCredential("user", "secret", "EXAMPLE");
        var url = new Uri("https://gateway.example.com/jet/KdcProxy/a-token");
        foreach (var connection in new ConnectedStream[]
        {
            new(null!),
            new(null!) { Credential = account },
            new(null!) { Credential = account, KdcUrl = url },
        })
        {
            var stream = ClientFixture.Serve(ClientFixture.ServerConfig() with { AcceptGssapi = true });
            await Assert.ThrowsAsync<SshException>(
                () => SshClient.ConnectAsync(connection with { Stream = stream }, options).WaitAsync(ClientFixture.Limit));
            var used = factory.Last!;
            Assert.Equal("host/server.example.com", used.TargetName);
            Assert.Same(connection.Credential, used.Credential);
            Assert.Equal(connection.Credential is null, used.UseCurrentUser);
            Assert.Equal(connection.KdcUrl, used.KdcUrl);
            Assert.Same(kerberos.KdcCertificateAuthorities, used.KdcCertificateAuthorities);
        }

        Assert.DoesNotContain("a-token", (kerberos with { KdcUrl = url }).ToString());
    }

    /// <summary>
    /// The context gets the library of the options, but for what the connection gave: that is for the portable one, except the
    /// KDC of the current user, whom only Windows knows.
    /// </summary>
    [Fact]
    public async Task TheSecurityLibraryOfTheConnection()
    {
        var factory = new RecordingFactory();
        var own = new NetworkCredential("own", "secret", "EXAMPLE");
        var given = new NetworkCredential("user", "secret", "EXAMPLE");
        var url = new Uri("tcp://kdc.example.com:88");
        var (auto, portable, system) = (SecurityBackend.Auto, SecurityBackend.Portable, SecurityBackend.System);
        foreach (var (isCurrentUser, backend, account, kdc, expected) in new (bool, SecurityBackend, NetworkCredential?, Uri?,
            SecurityBackend)[]
        {
            (false, auto, null, null, auto),
            (false, portable, null, null, portable),
            (false, system, null, null, system),
            (true, system, null, null, system),
            (false, system, given, null, portable),
            (true, system, given, null, portable),
            (false, system, null, url, portable),
            (true, system, null, url, system),
            (true, auto, given, url, auto),
        })
        {
            var options = ClientFixture.Options() with
            {
                Kerberos = new SshKerberosOptions(isCurrentUser ? null : own, "server.example.com")
                {
                    UseCurrentUser = isCurrentUser,
                    Backend = backend,
                    Delegate = true,
                    ContextFactory = factory,
                },
            };
            options = options with { Config = options.Config with { AuthMethods = [AuthMethodKind.GssapiWithMic] } };
            var stream = ClientFixture.Serve(ClientFixture.ServerConfig() with { AcceptGssapi = true });
            var connection = new ConnectedStream(stream) { Credential = account, KdcUrl = kdc };
            await Assert.ThrowsAsync<SshException>(
                () => SshClient.ConnectAsync(connection, options).WaitAsync(ClientFixture.Limit));
            Assert.Equal(expected, factory.Last!.Backend);

            // The same as dotnet/common does.
            var common = new ClientSecurityOptions
            {
                Credential = options.Kerberos.Credential,
                UseCurrentUser = isCurrentUser,
                Backend = backend,
                Delegate = true,
                TargetName = "",
            }.For(connection);
            Assert.Equal((expected, common.Delegate), (common.Backend, factory.Last.Delegate));
            Assert.Equal(account is null && (kdc is null || isCurrentUser), factory.Last.Delegate);
        }
    }

    /// <summary>What the library cannot do is why the login failed.</summary>
    [SkippableTheory]
    [InlineData(SecurityBackend.Portable, true, null, false, "only the SSPI of Windows")]
    [InlineData(SecurityBackend.System, false, "tcp://127.0.0.1:1", false, "finds the KDC itself")]
    [InlineData(SecurityBackend.Portable, false, null, true, "only the SSPI of Windows can delegate")]
    [InlineData(SecurityBackend.Auto, false, null, true, "only the SSPI of Windows can delegate")]
    public async Task ASecurityLibraryThatCannot(
        SecurityBackend backend, bool isCurrentUser, string? kdc, bool delegates, string reason)
    {
        Skip.If(!OperatingSystem.IsWindows(), "the reason is another one elsewhere");
        var options = ClientFixture.Options() with
        {
            Kerberos = new SshKerberosOptions(isCurrentUser ? null : new NetworkCredential("user", "secret"), "server.example.com")
            {
                UseCurrentUser = isCurrentUser,
                Backend = backend,
                Delegate = delegates,
                KdcUrl = kdc is null ? null : new Uri(kdc),
            },
        };
        options = options with { Config = options.Config with { AuthMethods = [AuthMethodKind.GssapiWithMic] } };
        var error = await Assert.ThrowsAsync<SshException>(
            () => ClientFixture.ConnectAsync(ClientFixture.ServerConfig() with { AcceptGssapi = true }, options));
        Assert.Equal(SshError.AuthenticationFailed, error.Error);
        Assert.Contains(reason, error.Message, StringComparison.Ordinal);
    }

    private sealed class Connector(Queue<ConnectedStream> connections) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            new(connections.Dequeue());
    }

    private sealed class RefusingAgent : ISshAgent
    {
        public Task<IReadOnlyList<SshAgentIdentity>> GetIdentitiesAsync(CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("the agent is the client's own");

        public Task<byte[]> SignAsync(
            byte[] publicKey, byte[] data, string algorithm, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("the agent is the client's own");
    }

    private sealed class RecordingFactory : ISecurityContextFactory
    {
        public ClientSecurityOptions? Last { get; private set; }

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Last = options;
            throw new NotSupportedException("only the options matter");
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    private static async Task<(Stream Stream, Socket Socket)> ConnectAsync(EndPoint endPoint)
    {
        var stream = await LocalSocket.ConnectAsync(endPoint, CancellationToken.None);
        return (stream, ((NetworkStream)stream).Socket);
    }
}
