using System.Diagnostics;
using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The test server with clients that mean harm: nothing they do makes it fail, wait or grow without bound.</summary>
public class HostileServerTests
{
    /// <summary>
    /// Whatever arrives together with the close of its channel, or the end of its forwarding, is about something that is gone by
    /// the time the server looks: its calls failed, and the connection with them.
    /// </summary>
    [Fact]
    public async Task RequestsFollowedByAClose()
    {
        using var client = await RawClient.LogInAsync();
        string[] commands = ["flood 10", "echo x", "cat", "ssh-add -l", "xclient", "exit 3"];
        foreach (var command in commands)
        {
            var channel = await client.OpenSessionAsync();
            client.Connector.SendChannelRequest(
                channel, new ChannelRequestKind.X11(false, "MIT-MAGIC-COOKIE-1", new string('0', 32), 0), false);
            client.Connector.SendChannelRequest(
                channel, new ChannelRequestKind.Other(ChannelRequestKind.AuthAgentName, []), false);
            client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec(command), false);
            client.Connector.SendData(channel, "data"u8);
            client.Connector.CloseChannel(channel);
            await client.SendAsync();
        }

        client.Connector.SendGlobalRequest(new GlobalRequestKind.TcpipForward("localhost", 8080), false);
        client.Connector.SendGlobalRequest(new GlobalRequestKind.CancelTcpipForward("localhost", 8080), false);
        await client.SendAsync();
        await client.AssertAliveAsync();
    }

    /// <summary>
    /// The echo to a client that reads nothing, or gives no window for it, piled up: the server took all it sent.
    /// </summary>
    [Fact]
    public async Task EchoThatNobodyReadsIsBounded()
    {
        using var client = await RawClient.LogInAsync(consumes: false);
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("cat"), false);
        client.Connector.SendData(channel, new byte[32 << 20]);
        Assert.InRange(await client.PumpUntilIdleAsync(() => client.Connector.GetPendingLength(channel)), 20 << 20, 31 << 20);
        await client.AssertAliveAsync();
    }

    /// <summary>The same for the output of a subsystem, which went on being read.</summary>
    [Fact]
    public async Task SubsystemOutputThatNobodyReadsIsBounded()
    {
        long written = 0;
        using var client = await RawClient.LogInAsync(consumes: false, subsystems: (name, stream) =>
        {
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    await stream.WriteAsync(new byte[64 * 1024]);
                    Interlocked.Add(ref written, 64 * 1024);
                }
            });
            return true;
        });
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Subsystem("flood"), false);
        await client.PumpUntilIdleAsync(() => Interlocked.Read(ref written));
        Assert.InRange(Interlocked.Read(ref written), 1 << 20, 16 << 20);
        await client.AssertAliveAsync();
    }

    /// <summary>What a session keeps of its variables, and of a line without an end, has a limit.</summary>
    [Fact]
    public async Task ShellsKeepLittle()
    {
        using var client = await RawClient.LogInAsync();
        var channel = await client.OpenSessionAsync();
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Env("SMALL", "kept"), false);
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Env("LARGE", new string('x', 100_000)), false);
        client.Connector.SendChannelRequest(channel, new ChannelRequestKind.Shell(), false);
        client.Connector.SendData(channel, "env SMALL\nenv LARGE\n"u8);
        Assert.Equal("$ kept\n$ \n$ ", await client.ReadAsync(channel, 12));
        client.Connector.SendData(channel, new byte[200_000]);
        await client.WaitAsync<ClientEvent.ChannelClosed>(closed => closed.Channel == channel);
        await client.AssertAliveAsync();
    }

    /// <summary>A client that connects and does not log in kept its connection for good.</summary>
    [Fact]
    public async Task TheLoginGraceTime()
    {
        var (near, far) = DuplexStream.Create();
        await using var client = near;
        var server = new SshServer(ClientFixture.ServerConfig()) { LoginGraceTime = TimeSpan.FromMilliseconds(300) };
        await server.ServeAsync(far).WaitAsync(ClientFixture.Limit);

        // It ends with the login.
        var stream = ClientFixture.Serve(server: config => new SshServer(config) { LoginGraceTime = TimeSpan.FromSeconds(3) });
        await using var loggedIn = await SshClient.ConnectAsync(stream, ClientFixture.Options()).WaitAsync(ClientFixture.Limit);
        await Task.Delay(TimeSpan.FromSeconds(4));
        Assert.Equal(("alive\n", 0u), await loggedIn.RunAsync("echo alive"));
    }

    /// <summary>The connections that are not logged in yet are counted together; the others are not.</summary>
    [Fact]
    public async Task ConnectionsBeforeTheLoginAreBounded()
    {
        var config = ClientFixture.ServerConfig() with { LoginSlots = new LoginSlots(2) };
        await using var first = ClientFixture.Serve(config);
        await using var loggedIn = await ClientFixture.ConnectAsync(config);
        await using var second = ClientFixture.Serve(config);
        await ReadAsync(first);
        await ReadAsync(second);

        // The third is closed at once.
        await using (var third = ClientFixture.Serve(config))
        {
            Assert.Equal(0, await ReadAsync(third));
        }

        await first.DisposeAsync();
        var watch = Stopwatch.StartNew();
        while (config.LoginSlots.Used != 1 && watch.Elapsed < ClientFixture.Limit)
        {
            await Task.Delay(10);
        }

        await using var another = await ClientFixture.ConnectAsync(config);
        Assert.Equal(("alive\n", 0u), await loggedIn.RunAsync("echo alive"));

        static Task<int> ReadAsync(Stream stream) => stream.ReadAsync(new byte[1024]).AsTask().WaitAsync(ClientFixture.Limit);
    }

    /// <summary>A client by hand, which can leave out what a real one does.</summary>
    private sealed class RawClient(Stream stream, ClientConfig config, bool consumes) : IDisposable
    {
        private readonly byte[] _buffer = new byte[64 * 1024];
        private readonly Dictionary<ChannelId, StringBuilder> _output = [];
        private Task<int>? _reading;
        private Task _writing = Task.CompletedTask;

        public ClientConnector Connector { get; } = new(config with { AutoWindowAdjust = consumes, RekeyAfterBytes = null });

        public static async Task<RawClient> LogInAsync(
            Func<ServerConfig, ServerConfig>? server = null,
            bool consumes = true,
            Func<string, Stream, bool>? subsystems = null)
        {
            var serverConfig = ClientFixture.ServerConfig();
            serverConfig = server?.Invoke(serverConfig) ?? serverConfig;
            var client = new RawClient(
                ClientFixture.Serve(serverConfig, subsystems), ClientFixture.Options().Config, consumes);
            await client.WaitAsync<ClientEvent.Authenticated>();
            return client;
        }

        public async Task SendAsync()
        {
            await _writing.WaitAsync(ClientFixture.Limit);
            await stream.WriteAsync(Connector.TakeOutput()).AsTask().WaitAsync(ClientFixture.Limit);
        }

        public async Task<T> WaitAsync<T>(Func<T, bool>? fits = null)
            where T : ClientEvent
        {
            while (true)
            {
                while (Connector.TryGetEvent(out var received))
                {
                    if (received is ClientEvent.ChannelData data)
                    {
                        Append(data);
                    }

                    if (received is T fitting && fits?.Invoke(fitting) != false)
                    {
                        return fitting;
                    }
                }

                Assert.True(await StepAsync(ClientFixture.Limit), "no answer");
            }
        }

        /// <summary>Goes on until nothing moves for a second, and gives the last measure.</summary>
        public async Task<long> PumpUntilIdleAsync(Func<long> measure)
        {
            while (true)
            {
                var before = measure();
                var moved = await StepAsync(TimeSpan.FromSeconds(1));
                while (Connector.TryGetEvent(out _))
                {
                }

                if (!moved && measure() == before)
                {
                    return before;
                }
            }
        }

        public async Task<ChannelId> OpenSessionAsync()
        {
            var channel = Connector.OpenChannel(new ChannelType.Session());
            await WaitAsync<ClientEvent.ChannelOpened>(opened => opened.Channel == channel);
            return channel;
        }

        public async Task<string> ReadAsync(ChannelId channel, int length)
        {
            while (!_output.TryGetValue(channel, out var output) || output.Length < length)
            {
                await WaitAsync<ClientEvent.ChannelData>();
            }

            return _output[channel].ToString();
        }

        /// <summary>The connection still serves.</summary>
        public async Task AssertAliveAsync()
        {
            var channel = await OpenSessionAsync();
            Connector.SendChannelRequest(channel, new ChannelRequestKind.Exec("echo alive"), false);
            Assert.Equal("alive\n", await ReadAsync(channel, 6));
        }

        public void Dispose()
        {
            Connector.Dispose();
            stream.Dispose();
        }

        private void Append(ClientEvent.ChannelData data)
        {
            if (!_output.TryGetValue(data.Channel, out var output))
            {
                _output.Add(data.Channel, output = new StringBuilder());
            }

            output.Append(Encoding.UTF8.GetString(data.Data.Span));
        }

        /// <summary>Writes, and reads once: false when nothing came in time.</summary>
        private async Task<bool> StepAsync(TimeSpan patience)
        {
            _reading ??= stream.ReadAsync(_buffer).AsTask();
            var timeout = Task.Delay(patience);
            Task ended;
            do
            {
                // Apart: the server may write before it reads.
                if (_writing.IsCompleted)
                {
                    await _writing;
                    _writing = stream.WriteAsync(Connector.TakeOutput()).AsTask();
                }

                // An answer can come before the write that it answers is seen to end: what waits for that write goes out then,
                // or the server would wait for it, and this client for the server.
                ended = Connector.HasOutput
                    ? await Task.WhenAny(_reading, timeout, _writing)
                    : await Task.WhenAny(_reading, timeout);
            }
            while (ended == _writing);

            if (ended != _reading)
            {
                return false;
            }

            var count = await _reading;
            _reading = null;
            Assert.True(count != 0, "the server ended the connection");
            Connector.Receive(_buffer.AsSpan(0, count));
            return true;
        }
    }
}
