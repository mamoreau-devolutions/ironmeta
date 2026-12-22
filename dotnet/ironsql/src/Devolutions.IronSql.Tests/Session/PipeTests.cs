using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Sockets;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>Named pipes in front of the test server: this is how SQL Server Express is reached by default.</summary>
public class PipeTests
{
    private static readonly ClientOptions TrustAny = new() { CertificateValidation = (_, _, _, _) => true };

    [SkippableTheory]
    [InlineData("Encrypt=Optional", true)]
    [InlineData("Encrypt=Mandatory", true)]
    [InlineData("Encrypt=Mandatory", false)]
    [InlineData("Encrypt=Strict", true)]
    [InlineData("Encrypt=Strict", false)]
    [InlineData("Encrypt=Mandatory;MultipleActiveResultSets=True", true)]
    [InlineData("Encrypt=Mandatory;MultipleActiveResultSets=True", false)]
    public async Task Works_as_a_socket_does(string settings, bool async)
    {
        await using var server = new PipeServer($@"ironsql-{Guid.NewGuid():N}\sql\query");
        for (var i = 0; i < 2; i++)
        {
            var client = await Client.Connect(
                async, Config($@"np:\\.\pipe\{server.Name}", settings), TrustAny, CancellationToken.None);
            await UseAsync(client, async);

            // Closing one is silent.
            if (async)
            {
                await client.CloseAsync();
            }
            else
            {
                client.Dispose();
            }
        }
    }

    /// <summary>A server of this computer without a port, however it is called: its pipe, and not SQL Browser.</summary>
    [SkippableTheory]
    [InlineData("(local)")]
    [InlineData(".")]
    [InlineData("localhost")]
    [InlineData("%COMPUTERNAME%")]
    [InlineData("lpc:.")]
    [InlineData("np:.")]
    public async Task Finds_the_pipe_of_a_local_instance(string host)
    {
        var instance = $"I{Guid.NewGuid():N}"[..14].ToUpperInvariant();
        await using var server = new PipeServer($@"MSSQL${instance}\sql\query");
        var name = $@"{host.Replace("%COMPUTERNAME%", Environment.MachineName, StringComparison.Ordinal)}\{instance}";
        await using var client = await Client.ConnectAsync(Config(name, "Encrypt=Mandatory"), TrustAny);
        await UseAsync(client, async: true);
    }

    /// <summary>Every instance of the pipe is busy: the client waits for its turn, as long as it may.</summary>
    [SkippableFact]
    public async Task Waits_while_the_pipe_is_busy()
    {
        await using var server = new PipeServer($@"ironsql-{Guid.NewGuid():N}", instances: 1);
        var config = Config($@"np:\\.\pipe\{server.Name}", "Encrypt=Mandatory");
        var first = await Client.ConnectAsync(config, TrustAny);
        var watch = Stopwatch.StartNew();
        await Assert.ThrowsAsync<SqlException>(
            () => Client.ConnectAsync(config with { ConnectTimeout = TimeSpan.FromSeconds(1) }, TrustAny));
        Assert.InRange(watch.Elapsed.TotalSeconds, 0.9, 15);

        var second = Client.ConnectAsync(config, TrustAny);
        await Task.Delay(300);
        Assert.False(second.IsCompleted);
        await first.CloseAsync();
        await using var client = await second.WaitAsync(ProxyFixture.Limit);
        await UseAsync(client, async: true);
    }

    [SkippableFact]
    public async Task Says_when_there_is_no_pipe()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "named pipes need Windows");
        var error = await Assert.ThrowsAsync<SqlException>(() => Client.ConnectAsync(
            Config($@"np:\\.\pipe\ironsql-{Guid.NewGuid():N}", "Connect Timeout=1")));
        Assert.Equal(2, error.Number);
        Assert.Contains("Named Pipes Provider", error.Message);
    }

    private static async Task UseAsync(Client client, bool async)
    {
        Assert.True(client.IsAlive());
        foreach (var length in new[] { 10, 8_000, 100_000 })
        {
            await client.SendBatch(async, new string('x', length), CancellationToken.None);
            Assert.Equal(length, (await LastAsync(client, async)).AsInt());
        }

        // An interrupted request, while a read of the pipe waits.
        await client.SendBatch(async, "WAIT", CancellationToken.None);
        using var timer = new Timer(_ => client.Cancel(), null, 200, Timeout.Infinite);
        await Assert.ThrowsAsync<SqlException>(() => LastAsync(client, async));
        await client.SendBatch(async, "after", CancellationToken.None);
        Assert.Equal(5, (await LastAsync(client, async)).AsInt());
    }

    private static async Task<SqlValue> LastAsync(Client client, bool async)
    {
        SqlValue value = default;
        while (await client.Next(async, CancellationToken.None) is { } item)
        {
            value = item is QueryItem.Row row ? row.Value[0] : value;
        }

        return value;
    }

    private static SqlConfig Config(string server, string settings) => SqlConfig.FromConnectionString(
        $"Server={server};User Id=sa;Password=secret;TrustServerCertificate=True;{settings}");

    /// <summary>A pipe that leads to the test server.</summary>
    private sealed class PipeServer : IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly SqlServer _server;
        private readonly Task[] _serving;
        private readonly int _instances;

        public PipeServer(string name, int instances = 4)
        {
            Skip.IfNot(OperatingSystem.IsWindows(), "named pipes need Windows");
            Name = name;
            _instances = instances;
            _server = SqlServer.Start(ClientTests.Lengths(), new SqlServerOptions
            {
                Certificate = TestTdsClient.Certificate,
                Acceptor = new AcceptorOptions { Mars = true },
            });

            // The pipes exist once this returns: a client looks for them.
            _serving = [.. Enumerable.Range(0, instances).Select(_ => ServeAsync(Open()))];
        }

        public string Name { get; }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await Task.WhenAll(_serving);
            await _server.DisposeAsync();
            _stop.Dispose();
        }

        private NamedPipeServerStream Open() => new(
            Name, PipeDirection.InOut, _instances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 65_536, 65_536);

        private async Task ServeAsync(NamedPipeServerStream pipe)
        {
            await using (pipe)
            {
                while (!_stop.IsCancellationRequested)
                {
                    try
                    {
                        await pipe.WaitForConnectionAsync(_stop.Token);
                        using var tcp = new TcpClient { NoDelay = true };
                        await tcp.ConnectAsync(_server.LocalEndPoint, _stop.Token);
                        using var end = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                        var up = pipe.CopyToAsync(tcp.GetStream(), end.Token);
                        var down = tcp.GetStream().CopyToAsync(pipe, end.Token);
                        await Task.WhenAny(up, down);
                        await end.CancelAsync();
                        await Task.WhenAll(up, down);
                    }
                    catch (Exception e) when (e is IOException or OperationCanceledException)
                    {
                        // One side left.
                    }

                    if (pipe.IsConnected || !_stop.IsCancellationRequested)
                    {
                        pipe.Disconnect();
                    }
                }
            }
        }
    }
}
