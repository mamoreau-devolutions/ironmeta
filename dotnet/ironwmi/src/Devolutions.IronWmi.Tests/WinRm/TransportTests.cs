using System.IO.Pipelines;
using System.Net;
using System.Text;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.Tests.WinRm;

/// <summary>How the transport shares its connections, with a server in memory that the tests answer for.</summary>
public partial class TransportTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    private static WinRmOptions Options(ScriptedServer server, int maxConnections = 1) => new()
    {
        ServerName = "server",
        Connector = server,
        Authentication = WinRmAuthentication.Basic,
        AllowCleartextPassword = true,
        Credential = new NetworkCredential("user", "password"),
        MaxConnections = maxConnections,
    };

    [Fact]
    public async Task ASilentRequestHoldsOneConnection()
    {
        var server = new ScriptedServer();
        await using var transport = new WinRmTransport(Options(server, 2) with { RequestTimeout = TimeSpan.FromMilliseconds(200) });
        var receive = transport.SendAsync("receive", Timeout.InfiniteTimeSpan);
        var held = await server.NextAsync();
        for (var i = 0; i < 5; i++)
        {
            var send = transport.SendAsync($"send {i}", Limit);
            var request = await server.NextAsync();
            Assert.Equal((2, $"send {i}"), (request.Connection, request.Envelope));
            await request.AnswerAsync("sent");
            Assert.Equal("sent", await send.WaitAsync(Limit));
        }

        // Longer than the timeout of the options, which its own replaces.
        await Task.Delay(400);
        Assert.False(receive.IsCompleted);
        await held.AnswerAsync("output");
        Assert.Equal("output", await receive.WaitAsync(Limit));
    }

    [Fact]
    public async Task RequestsWaitForTheirTurn()
    {
        var server = new ScriptedServer();
        await using var transport = new WinRmTransport(Options(server));
        using var cancellation = new CancellationTokenSource();
        var requests = Enumerable.Range(0, 6)
            .Select(i => transport.SendAsync($"{i}", Limit, i == 2 ? cancellation.Token : default))
            .ToArray();
        var first = await server.NextAsync();

        // One that waits gives its place up, and no connection is lost.
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => requests[2].WaitAsync(Limit));
        Assert.Equal("0", first.Envelope);
        await first.AnswerAsync("0");
        foreach (var expected in new[] { "1", "3", "4", "5" })
        {
            var request = await server.NextAsync();
            Assert.Equal((1, expected), (request.Connection, request.Envelope));
            await request.AnswerAsync(expected);
        }

        Assert.Equal("5", await requests[5].WaitAsync(Limit));
    }

    [Fact]
    public async Task ACanceledRequestLosesOnlyItsConnection()
    {
        var server = new ScriptedServer();
        await using var transport = new WinRmTransport(Options(server, 2));
        using var cancellation = new CancellationTokenSource();
        var canceled = transport.SendAsync("a", Limit, cancellation.Token);
        await server.NextAsync();
        var other = transport.SendAsync("b", Limit);
        var second = await server.NextAsync();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled.WaitAsync(Limit));
        await second.AnswerAsync("b");
        Assert.Equal("b", await other.WaitAsync(Limit));

        // The next two get the connection that is left, and a new one.
        var next = new[] { transport.SendAsync("c", Limit), transport.SendAsync("d", Limit) };
        var requests = new[] { await server.NextAsync(), await server.NextAsync() };
        Assert.Equal([2, 3], requests.Select(r => r.Connection).Order());
        foreach (var request in requests)
        {
            await request.AnswerAsync(request.Envelope);
        }

        Assert.Equal(["c", "d"], await Task.WhenAll(next).WaitAsync(Limit));
    }

    [Fact]
    public async Task ARequestThatTimesOutLosesItsConnection()
    {
        var server = new ScriptedServer();
        await using var transport = new WinRmTransport(Options(server));
        await Assert.ThrowsAsync<TimeoutException>(
            () => transport.SendAsync("a", TimeSpan.FromMilliseconds(100)).WaitAsync(Limit));
        Assert.Equal(1, (await server.NextAsync()).Connection);
        var next = transport.SendAsync("b", Limit);
        var request = await server.NextAsync();
        Assert.Equal((2, "b"), (request.Connection, request.Envelope));
        await request.AnswerAsync("b");
        Assert.Equal("b", await next.WaitAsync(Limit));
    }

    /// <summary>A request that waits for its turn while the transport is disposed opens no other connection.</summary>
    [Fact]
    public async Task DisposingOpensNoConnection()
    {
        for (var i = 0; i < 20; i++)
        {
            var server = new ScriptedServer();
            var transport = new WinRmTransport(Options(server));
            var (first, second) = (transport.SendAsync("a", Limit), transport.SendAsync("b", Limit));
            await (await server.NextAsync()).AnswerAsync("a");
            Assert.Equal("a", await first.WaitAsync(Limit));
            await transport.DisposeAsync();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => second.WaitAsync(Limit));
            Assert.Equal(1, server.Connections);
        }
    }

    /// <summary>A connector that does not look at its token gives a connection that nobody needs any more.</summary>
    [Fact]
    public async Task DisposingClosesTheConnectionBeingMade()
    {
        var server = new ScriptedServer { Opening = new(TaskCreationOptions.RunContinuationsAsynchronously) };
        var transport = new WinRmTransport(Options(server));
        var send = transport.SendAsync("a", Limit);
        await transport.DisposeAsync();
        server.Opening.SetResult();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => send.WaitAsync(Limit));
        await server.Closed.Task.WaitAsync(Limit);
    }

    /// <summary>The connector is asked for each connection, and the credential it gives wins.</summary>
    [Fact]
    public async Task EachConnectionHasItsCredential()
    {
        var server = new ScriptedServer { Credential = i => new NetworkCredential($"token{i}", "") };
        await using var transport = new WinRmTransport(Options(server));
        for (var i = 1; i <= 3; i++)
        {
            var send = transport.SendAsync("a", Limit);
            var request = await server.NextAsync();
            Assert.Equal(i, request.Connection);
            var expected = Convert.ToBase64String(Encoding.UTF8.GetBytes($"token{i}:"));
            Assert.Contains($"Authorization: Basic {expected}\r\n", request.Head, StringComparison.Ordinal);
            await request.AnswerAsync("a", closes: true);
            await send.WaitAsync(Limit);
        }
    }

    /// <summary>A server closes idle connections: no request goes over them.</summary>
    [Fact]
    public async Task ALostIdleConnectionIsReplaced()
    {
        var server = new ScriptedServer();
        await using var transport = new WinRmTransport(Options(server));
        for (var i = 1; i <= 3; i++)
        {
            var send = transport.SendAsync($"{i}", Limit);
            var request = await server.NextAsync();
            Assert.Equal((i, $"{i}"), (request.Connection, request.Envelope));
            await request.AnswerAsync("a");
            await send.WaitAsync(Limit);
            await request.CloseAsync();
        }
    }

    /// <summary>The server is about to close it: a request that crosses that end is lost.</summary>
    [Fact]
    public async Task AConnectionThatIsIdleForLongIsReplaced()
    {
        foreach (var (options, connections) in new (Func<WinRmOptions, WinRmOptions>, int[])[]
        {
            (o => o, [1, 1, 1, 2]),
            (o => o with { IdleTimeout = TimeSpan.FromSeconds(99) }, [1, 1, 2, 3]),
            (o => o with { IdleTimeout = null }, [1, 1, 1, 1]),
        })
        {
            var clock = new StoppedClock();
            var server = new ScriptedServer();
            await using var transport = new WinRmTransport(options(Options(server) with { TimeProvider = clock }));
            foreach (var (seconds, connection) in new[] { 0, 60, 99, 100 }.Zip(connections))
            {
                // Looking at it is no use of it.
                clock.Now += TimeSpan.FromSeconds(seconds / 2);
                if (seconds > 0)
                {
                    await transport.ConnectAsync().WaitAsync(Limit);
                }

                clock.Now += TimeSpan.FromSeconds(seconds - (seconds / 2));
                var send = transport.SendAsync("a", Limit);
                var request = await server.NextAsync();
                Assert.Equal(connection, request.Connection);
                await request.AnswerAsync("a");
                await send.WaitAsync(Limit);
            }
        }
    }

    private sealed class StoppedClock : TimeProvider
    {
        public TimeSpan Now { get; set; }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Now.Ticks;
    }

    /// <summary>The server may have processed a request that it received: it must not run twice.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARequestThatWasSentIsNotSentAgain(bool isReused)
    {
        var server = new ScriptedServer();
        await using var transport = new WinRmTransport(Options(server));
        Task<string> send;
        if (isReused)
        {
            send = transport.SendAsync("a", Limit);
            await (await server.NextAsync()).AnswerAsync("a");
            await send.WaitAsync(Limit);
        }

        send = transport.SendAsync("b", Limit);
        var request = await server.NextAsync();
        Assert.Equal((1, "b"), (request.Connection, request.Envelope));
        await request.CloseAsync();
        await Assert.ThrowsAnyAsync<IOException>(() => send.WaitAsync(Limit));

        // The next request comes next, on a new connection.
        send = transport.SendAsync("c", Limit);
        request = await server.NextAsync();
        Assert.Equal((2, "c"), (request.Connection, request.Envelope));
        await request.AnswerAsync("c");
        Assert.Equal("c", await send.WaitAsync(Limit));
    }

    [Fact]
    public async Task DisposalEndsWhatWaits()
    {
        var server = new ScriptedServer();
        var transport = new WinRmTransport(Options(server));
        var requests = new[] { transport.SendAsync("a", Limit), transport.SendAsync("b", Limit) };
        await server.NextAsync();
        await transport.DisposeAsync();
        foreach (var request in requests)
        {
            await Assert.ThrowsAsync<ObjectDisposedException>(() => request.WaitAsync(Limit));
        }

        await Assert.ThrowsAsync<ObjectDisposedException>(() => transport.SendAsync("c"));
    }

    /// <summary>Gives streams in memory, and the requests that come through them.</summary>
    private sealed class ScriptedServer : IStreamConnector
    {
        private readonly Channel<ScriptedRequest> _requests = Channel.CreateUnbounded<ScriptedRequest>();
        private int _connections;

        public int Connections => Volatile.Read(ref _connections);

        /// <summary>What connecting waits for.</summary>
        public TaskCompletionSource? Opening { get; init; }

        /// <summary>The client closed a connection.</summary>
        public TaskCompletionSource Closed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Func<int, NetworkCredential?> Credential { get; init; } = _ => null;

        public async Task<ScriptedRequest> NextAsync() => await _requests.Reader.ReadAsync().AsTask().WaitAsync(Limit);

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            var number = Interlocked.Increment(ref _connections);
            await (Opening?.Task ?? Task.CompletedTask);

            // Inline: what waits for the server has seen it close once CloseAsync returns.
            var (up, down) = (new Pipe(), new Pipe(new PipeOptions(readerScheduler: PipeScheduler.Inline)));
            _ = ServeAsync(number, up.Reader.AsStream(), down.Writer);
            var stream = new DuplexStream(down.Reader.AsStream(), up.Writer.AsStream());
            return new ConnectedStream(stream) { Credential = Credential(number) };
        }

        private async Task ServeAsync(int number, Stream input, PipeWriter output)
        {
            var head = new StringBuilder();
            var octet = new byte[1];
            while (await input.ReadAsync(octet) == 1)
            {
                head.Append((char)octet[0]);
                if (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                {
                    continue;
                }

                var length = head.ToString().Split("\r\n").Single(l => l.StartsWith("Content-Length:", StringComparison.Ordinal));
                var body = new byte[int.Parse(length["Content-Length:".Length..], System.Globalization.CultureInfo.InvariantCulture)];
                await input.ReadExactlyAsync(body);
                _requests.Writer.TryWrite(new(number, head.ToString(), Encoding.UTF8.GetString(body), output));
                head.Clear();
            }

            Closed.TrySetResult();
        }
    }

    private sealed record ScriptedRequest(int Connection, string Head, string Envelope, PipeWriter Output)
    {
        public async Task AnswerAsync(string envelope, bool closes = false)
        {
            var text = $"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\n{(closes ? "Connection: close\r\n" : "")}Content-Length: {envelope.Length}\r\n\r\n{envelope}";
            await Output.WriteAsync(Encoding.ASCII.GetBytes(text));
        }

        public async Task CloseAsync() => await Output.CompleteAsync();
    }

    private sealed class DuplexStream(Stream input, Stream output) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            input.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            output.WriteAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => output.FlushAsync(cancellationToken);

        public override void Flush() => output.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                input.Dispose();
                output.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
