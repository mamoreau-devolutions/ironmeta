using System.Diagnostics;
using Devolutions.IronMeta.Core;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Ssh;
using Devolutions.IronSsh;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>Sessions over a channel of ironssh's client, to its server, whose <c>powershell</c> subsystem is ours.</summary>
public class SshShellTests
{
    private const string Host = "server.example.com";
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);
    private static readonly UserKey HostKey = UserKey.Generate(NativeAlgorithms.Ed25519);
    private static readonly UserKey Key = UserKey.Generate(NativeAlgorithms.Ed25519);

    /// <summary>The connections to a server in memory.</summary>
    private sealed class Connector : IStreamConnector
    {
        /// <summary>What each connection starts with, before the first byte of SSH.</summary>
        public byte[] Preface { get; init; } = [];

        /// <summary>The server's end of each connection.</summary>
        public List<Stream> Ends { get; } = [];

        /// <summary>The sessions that the server has ended.</summary>
        public int Ended => Volatile.Read(ref _ended);

        private int _ended;

        /// <summary>The client may have its answer before the server is done.</summary>
        public async Task WaitForEndsAsync(int count)
        {
            for (var watch = Stopwatch.StartNew(); Ended < count && watch.Elapsed < Limit; await Task.Delay(10))
            {
            }

            Assert.Equal(count, Ended);
        }

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            Assert.Equal((Host, 22), (host, port));
            var (client, end) = DuplexStream.Pair();
            Ends.Add(end);
            _ = Task.Run(() => ServeAsync(end), CancellationToken.None);
            await client.WriteAsync(Preface, cancellationToken);
            return new ConnectedStream(client);
        }

        private async Task ServeAsync(Stream end)
        {
            var preface = new byte[Preface.Length];
            await end.ReadExactlyAsync(preface);
            Assert.Equal(Preface, preface);
            var config = new ServerConfig(HostKey)
            {
                Algorithms = NativeAlgorithms.Default,
                Passwords = [new UserSecret("user", "secret")],
                AuthorizedKeys = [("user", Key.PublicKeyBlob)],
            };
            await new SshServer(config, (name, stream) =>
            {
                if (name == "powershell")
                {
                    _ = Task.Run(() => ServeShellAsync(stream));
                }
                else if (name == "silent")
                {
                    return true;
                }
                else if (name == "wrong")
                {
                    _ = Task.Run(async () =>
                    {
                        await stream.WriteAsync("this is no PowerShell\n"u8.ToArray());
                        await stream.DisposeAsync();
                    });
                }

                return name is "powershell" or "wrong";
            }).ServeAsync(end);
        }

        private async Task ServeShellAsync(Stream stream)
        {
            await using (stream)
            {
                await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
                try
                {
                    await OutOfProcessServer.RunAsync(stream, shell);
                }
                catch (IOException)
                {
                }
            }

            Interlocked.Increment(ref _ended);
        }
    }

    private static SshClientOptions Options(
        Connector connector, HostKeyPolicy? hostKeys = null, string? password = "secret", params UserKey[] keys)
    {
        var credentials = new ClientCredentials("user") { Password = password, PrivateKeys = keys };
        return new SshClientOptions(credentials, hostKeys ?? Known(HostKey)) { StreamConnector = connector };
    }

    private static KnownHosts Hosts(UserKey key) => KnownHosts.Parse(
        KnownHosts.FormatLine(Host, Devolutions.IronSsh.Crypto.HostKey.Parse(key.PublicKeyBlob, NativeAlgorithms.Default)),
        NativeAlgorithms.Default);

    private static HostKeyPolicy.Known Known(UserKey key) => new(Hosts(key), Host, 22);

    private static Task<RunspacePool> OpenAsync(
        SshClientOptions options, SshShellOptions? shell = null, RunspacePoolOptions? pool = null) =>
        RunspacePool.OpenAsync(new SshShellTransport(Host, 22, options, shell), pool).WaitAsync(Limit);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Everything_passes(bool useKey)
    {
        var connector = new Connector();
        var host = new Exercise.Host();
        var options = useKey ? Options(connector, null, null, Key) : Options(connector);
        await using var pool = await OpenAsync(options, null, new() { Host = host, MaxRunspaces = 3 });
        await Exercise.CheckAsync(pool, host).WaitAsync(Limit);
        await pool.CloseAsync().WaitAsync(Limit);
        Assert.Single(connector.Ends);
        await connector.WaitForEndsAsync(1);
    }

    /// <summary>As a gateway wants it.</summary>
    [Fact]
    public async Task Connection_may_start_with_something_else()
    {
        await using var pool = await OpenAsync(Options(new Connector { Preface = [1, 2, 3, 4] }));
        Assert.Equal("text", (await pool.InvokeAsync(Exercise.Command("echo", "text"))).Output[0].AsString());
    }

    [Fact]
    public async Task Sessions_share_a_client_that_goes_on()
    {
        var connector = new Connector();
        await using var client = await SshClient.ConnectAsync(Host, 22, Options(connector)).WaitAsync(Limit);
        await using var first = await RunspacePool.OpenAsync(new SshShellTransport(client)).WaitAsync(Limit);
        await using (var second = await RunspacePool.OpenAsync(new SshShellTransport(client)).WaitAsync(Limit))
        {
            Assert.Equal("b", (await second.InvokeAsync(Exercise.Command("echo", "b"))).Output[0].AsString());
        }

        Assert.Equal("a", (await first.InvokeAsync(Exercise.Command("echo", "a"))).Output[0].AsString());
        await first.CloseAsync();
        Assert.Equal("hi\n", System.Text.Encoding.UTF8.GetString((await client.ExecuteAsync("echo hi").WaitAsync(Limit)).Output));
        Assert.Single(connector.Ends);
    }

    [Fact]
    public async Task Host_key_is_known_or_asked_about()
    {
        using var other = UserKey.Generate(NativeAlgorithms.Ed25519);
        Assert.Equal(SshError.HostKeyRejected, await FailAsync(Options(new Connector(), Known(other))));

        var questions = new List<KnownHostStatus>();
        SshClientOptions Asking(KnownHosts known, bool answer) => Options(new Connector(), new HostKeyPolicy.Ask(known, Host, 22)) with
        {
            HostKeyCallback = (question, _) =>
            {
                questions.Add(question.Status);
                return new(answer);
            },
        };
        Assert.Equal(SshError.HostKeyRejected, await FailAsync(Asking(Hosts(other), false)));
        await using var pool = await OpenAsync(Asking(new KnownHosts(), true));
        Assert.Equal(2, questions.Count);
        Assert.NotEqual(questions[0], questions[1]);
    }

    [Fact]
    public async Task Failures_say_why()
    {
        Assert.Equal(SshError.AuthenticationFailed, await FailAsync(Options(new Connector(), password: "wrong")));

        // This server starts what it does not have, and ends it.
        foreach (var shell in new SshShellOptions[] { new() { Subsystem = "none" }, new() { Command = SshShellOptions.PowerShellCommand } })
        {
            var ended = await Assert.ThrowsAsync<RunspacePoolException>(() => OpenAsync(Options(new Connector()), shell));
            Assert.Matches("pwsh|code 127", ended.Message);
        }

        var wrong = await Assert.ThrowsAsync<RunspacePoolException>(
            () => OpenAsync(Options(new Connector()), new() { Subsystem = "wrong" }));
        Assert.Contains("this is no PowerShell", wrong.Message, StringComparison.Ordinal);
    }

    private static async Task<SshError> FailAsync(SshClientOptions options)
    {
        var error = await Assert.ThrowsAsync<RunspacePoolException>(() => OpenAsync(options));
        return Assert.IsType<SshException>(error.InnerException).Error;
    }

    [Fact]
    public async Task Lost_connection_is_noticed()
    {
        var connector = new Connector();
        await using var pool = await OpenAsync(Options(connector));
        await using var running = await pool.StartAsync(Exercise.Command("sleep"));
        await using var records = running.ReadAllAsync().GetAsyncEnumerator();
        Assert.True(await records.MoveNextAsync());
        await connector.Ends[0].DisposeAsync();
        await Assert.ThrowsAsync<RunspacePoolException>(() => records.MoveNextAsync().AsTask().WaitAsync(Limit));
    }

    /// <summary>A client that comes when nobody waits for it any more is not left behind.</summary>
    [Fact]
    public async Task Opening_can_be_given_up()
    {
        var connector = new Connector();
        var (started, late) = (new TaskCompletionSource(), new TaskCompletionSource());
        SshClient? client = null;
        var transport = new SshShellTransport(async _ =>
        {
            started.SetResult();
            await late.Task;
            return client = await SshClient.ConnectAsync(Host, 22, Options(connector), CancellationToken.None);
        });
        var opening = transport.OpenAsync(Guid.NewGuid(), new byte[1], CancellationToken.None);
        await started.Task;
        var disposing = transport.DisposeAsync().AsTask();
        late.SetResult();
        await disposing.WaitAsync(Limit);
        await Assert.ThrowsAnyAsync<Exception>(() => opening.WaitAsync(Limit));
        await client!.Closed.WaitAsync(Limit);

        using var limit = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => RunspacePool.OpenAsync(
            new SshShellTransport(Host, 22, Options(connector), new() { Subsystem = "silent" }), null, limit.Token).WaitAsync(Limit));
    }
}
