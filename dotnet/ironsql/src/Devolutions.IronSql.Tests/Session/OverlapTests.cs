using System.Data;
using System.Reflection;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>Calls that overlap: each test makes them meet in the order that matters, in memory.</summary>
public sealed class OverlapTests
{
    private const string Mars = "MultipleActiveResultSets=True;";
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);

    private static readonly SqlServer Server = new(
        new DelegateHandler((_, query) => query.Sql switch
        {
            // More than a packet: the rows get to the client before the wait.
            "wait" =>
            [
                new Reply.Rows([Int("a")], Enumerable.Range(1, 3000).Select(i => new SqlValue[] { i })),
                new Reply.Delay(TimeSpan.FromSeconds(60)),
            ],
            "rows" => [new Reply.Rows([Int("a")], Enumerable.Range(1, 3).Select(i => new SqlValue[] { i }))],
            _ => [Reply.Scalar("sql", query.Sql)],
        }),
        new SqlServerOptions
        {
            Certificate = TestTdsClient.Certificate,
            Acceptor = new() { Mars = true },
        });

    private static int _pools;

    public enum Closes
    {
        Connection,
        Reader,
    }

    /// <summary>
    /// What an application does that waits for a row no longer than it wants to: the read is still in progress when all is
    /// disposed. It ends, and the next user of the pool gets a connection that works.
    /// </summary>
    [Theory]
    [InlineData("", Closes.Connection)]
    [InlineData("", Closes.Reader)]
    [InlineData(Mars, Closes.Connection)]
    [InlineData(Mars, Closes.Reader)]
    public async Task Closing_ends_a_read_in_progress(string settings, Closes what)
    {
        await using var network = new Network();
        settings = Settings(settings);
        await using (var connection = await network.OpenAsync(settings))
        {
            await using var reader = await Command(connection, "wait").ExecuteReaderAsync();
            var reading = ReadToEndAsync(reader);
            await UntilWaitingAsync(connection.CurrentClient!);
            await Task.Run(what == Closes.Reader ? reader.Close : connection.Close).WaitAsync(Limit);
            Assert.IsType<SqlException>(await Record.ExceptionAsync(() => reading.WaitAsync(Limit)));
            Assert.True(reader.IsClosed);
            if (what == Closes.Reader)
            {
                Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
            }
        }

        await AssertPoolWorksAsync(network, settings);
    }

    /// <summary>As above, for a command that nobody has a reader of.</summary>
    [Theory]
    [InlineData("")]
    [InlineData(Mars)]
    public async Task Closing_ends_a_command_in_progress(string settings)
    {
        await using var network = new Network();
        settings = Settings(settings);
        var connection = await network.OpenAsync(settings);
        var running = Command(connection, "wait").ExecuteNonQueryAsync();
        await UntilWaitingAsync(connection.CurrentClient!);
        await Task.Run(connection.Dispose).WaitAsync(Limit);
        Assert.NotNull(await Record.ExceptionAsync(() => running.WaitAsync(Limit)));
        await AssertPoolWorksAsync(network, settings);
    }

    /// <summary>The request that is being sent when the connection closes is not cut by one of the next user.</summary>
    [Fact]
    public async Task Closing_ends_a_request_being_sent()
    {
        await using var network = new Network();
        var settings = Settings();
        var connection = await network.OpenAsync(settings);
        var hold = network.Hold(static _ => true);
        var running = Command(connection, "ok").ExecuteScalarAsync();
        await hold.Reached.WaitAsync(Limit);
        await Task.Run(connection.Dispose).WaitAsync(Limit);
        hold.Release();
        Assert.NotNull(await Record.ExceptionAsync(() => running.WaitAsync(Limit)));
        await AssertPoolWorksAsync(network, settings);
        Assert.Equal(2, network.Count);
    }

    /// <summary>
    /// A session closes while it waits for data. That is the end of its read, even when the server does not answer, and not
    /// that of the connection.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_session_that_closes_leaves_the_others_alone(bool isAnswered)
    {
        await using var network = new Network();
        await using var first = await Client.ConnectAsync(SqlConfig.FromConnectionString(Settings(Mars)), network.Options);
        await using var second = await first.OpenSessionAsync();
        await using var third = await first.OpenSessionAsync();

        // The first one reads for both.
        var waiting = ReadToEndAsync(await first.QueryAsync("wait"));
        await UntilWaitingAsync(first);
        var reading = ReadToEndAsync(await second.QueryAsync("wait"));
        await UntilWaitingAsync(second);
        if (!isAnswered)
        {
            network.Drop(static packet => IsSmp(packet, SmpKind.Fin));
        }

        await second.CloseAsync().WaitAsync(Limit);
        Assert.IsType<SqlException>(await Record.ExceptionAsync(() => reading.WaitAsync(Limit)));
        Assert.Equal("ok", (await (await third.QueryAsync("ok")).ToListAsync().WaitAsync(Limit))[0][0][0].AsString());
        first.Cancel();
        Assert.IsType<SqlException>(await Record.ExceptionAsync(() => waiting.WaitAsync(Limit)));
        Assert.False(first.IsBroken);
    }

    /// <summary>The connection closes while a command opens a session for itself: it does not run on the connection of another.</summary>
    [Fact]
    public async Task A_session_that_opens_too_late_is_of_no_use()
    {
        await using var network = new Network();
        var settings = Settings(Mars);
        await using var connection = await network.OpenAsync(settings);
        await using var reader = await Command(connection, "rows").ExecuteReaderAsync();
        var hold = network.Hold(static packet => IsSmp(packet, SmpKind.Syn));
        var running = Command(connection, "late").ExecuteScalarAsync();
        await hold.Reached.WaitAsync(Limit);
        await reader.CloseAsync().WaitAsync(Limit);
        await connection.CloseAsync().WaitAsync(Limit);
        hold.Release();
        await Assert.ThrowsAsync<InvalidOperationException>(() => running.WaitAsync(Limit));
        await AssertPoolWorksAsync(network, settings);
        Assert.Equal(1, network.Count);
    }

    /// <summary>A connection that fails while its sessions close leaves its place in the pool.</summary>
    [Fact]
    public async Task A_connection_lost_while_it_closes_leaves_the_pool()
    {
        await using var network = new Network();
        var settings = Settings(Mars);
        await using (var connection = await network.OpenAsync(settings))
        {
            await using var first = await Command(connection, "rows").ExecuteReaderAsync();
            await using var second = await Command(connection, "rows").ExecuteReaderAsync();
            network.Fail(static packet => IsSmp(packet, SmpKind.Fin), new ObjectDisposedException("the connection"));
            await connection.CloseAsync();
        }

        await AssertPoolWorksAsync(network, settings);
    }

    /// <summary>One of the readers of a command closes: the command can still be cancelled for the other.</summary>
    [Fact]
    public async Task Cancels_a_command_whose_other_reader_closed()
    {
        await using var network = new Network();
        await using var connection = await network.OpenAsync(Settings(Mars));
        await using var command = Command(connection, "rows");
        var first = await command.ExecuteReaderAsync();
        command.CommandText = "wait";
        await using var second = await command.ExecuteReaderAsync();
        await first.CloseAsync();
        command.Cancel();
        Assert.IsType<SqlException>(await Record.ExceptionAsync(() => ReadToEndAsync(second).WaitAsync(Limit)));
    }

    /// <summary>
    /// A token is cancelled while the answer arrives, and the thread that cancels it gets its turn during the next request.
    /// </summary>
    [Fact]
    public async Task A_late_cancellation_does_not_stop_the_next_request()
    {
        await using var network = new Network();
        using var client = await Client.Connect(
            async: false, SqlConfig.FromConnectionString(Settings()), network.Options, CancellationToken.None);

        // Nothing but the lock tells the two threads apart: the test holds it for the one that asks.
        const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
        var watch = typeof(Client).GetField("_watch", Private)!.GetValue(client)!;
        var gate = watch.GetType().GetField("_gate", Private)!.GetValue(watch)!;
        using var source = new CancellationTokenSource();
        var cancelling = new Thread(source.Cancel) { IsBackground = true };
        var isHeld = false;
        network.OnWrite = () =>
        {
            if (!isHeld)
            {
                Monitor.Enter(gate, ref isHeld);
                cancelling.Start();
                Assert.True(SpinWait.SpinUntil(() => (cancelling.ThreadState & ThreadState.WaitSleepJoin) != 0, Limit));
            }
        };
#pragma warning disable xUnit1031 // The lock is of this thread.
        try
        {
            client.SendBatch(async: false, "first", source.Token).AsTask().GetAwaiter().GetResult();
            client.Complete(async: false, CancellationToken.None).AsTask().GetAwaiter().GetResult();
            client.SendBatch(async: false, "second", CancellationToken.None).AsTask().GetAwaiter().GetResult();
        }
        finally
        {
            Monitor.Exit(gate);
        }

        Assert.True(cancelling.Join(Limit));
        client.Complete(async: false, CancellationToken.None).AsTask().GetAwaiter().GetResult();
#pragma warning restore xUnit1031
    }

    /// <summary>The token of <c>await foreach</c> ends the wait for the next row, as that of the query does.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Cancels_an_enumeration_that_waits(bool ofQuery)
    {
        await using var network = new Network();
        await using var client = await Client.ConnectAsync(SqlConfig.FromConnectionString(Settings()), network.Options);
        using var source = new CancellationTokenSource();
        using var other = new CancellationTokenSource();
        var response = await client.QueryAsync("wait", null, ofQuery ? source.Token : other.Token);
        var reading = Task.Run(async () =>
        {
            await foreach (var item in response.WithCancellation(ofQuery ? other.Token : source.Token))
            {
            }
        });
        await UntilWaitingAsync(client);
        await source.CancelAsync();
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reading.WaitAsync(Limit));
        Assert.Equal(source.Token, error.CancellationToken);
        Assert.Equal(2UL, await client.ExecuteAsync("ok") + await client.ExecuteAsync("ok"));
    }

    /// <summary>Who gives up opening finds their own token in the exception, not one of this library.</summary>
    [Theory]
    [InlineData("connecting")]
    [InlineData("connecting without a pool")]
    [InlineData("waiting for the pool")]
    [InlineData("client")]
    public async Task Giving_up_opening_is_told_with_the_token_of_the_caller(string when)
    {
        await using var network = new Network();
        var settings = Settings(when == "connecting without a pool" ? "Pooling=False" : "");
        await using var first = new SqlConnection(settings) { Options = network.Options };
        if (when == "waiting for the pool")
        {
            await first.OpenAsync();
        }
        else
        {
            network.IsMute = true;
        }

        using var source = new CancellationTokenSource();
        await using var connection = new SqlConnection(settings) { Options = network.Options };
        var opening = when == "client"
            ? Client.ConnectAsync(SqlConfig.FromConnectionString(settings), network.Options, source.Token)
            : connection.OpenAsync(source.Token);
        await source.CancelAsync();
        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening.WaitAsync(Limit));
        Assert.Equal(source.Token, error.CancellationToken);
    }

    /// <summary>
    /// A connection is disposed while it opens, with an application's stream that takes its time to give up. Then the
    /// connection is closed, whatever becomes of the stream.
    /// </summary>
    [Fact]
    public async Task Disposing_gives_up_opening()
    {
        await using var network = new Network();
        var settings = Settings();
        var release = network.HoldConnecting();
        var connection = new SqlConnection(settings) { Options = network.Options };
        var opening = connection.OpenAsync();
        connection.Dispose();
        Assert.Equal(ConnectionState.Closed, connection.State);
        release.SetResult();
        await Assert.ThrowsAsync<InvalidOperationException>(() => opening.WaitAsync(Limit));
        await AssertPoolWorksAsync(network, settings);
    }

    /// <summary>What runs because the opening was given up may use the connection, from any thread.</summary>
    [Fact]
    public async Task Closing_holds_nobody_up_who_was_opening()
    {
        await using var network = new Network { IsMute = true };
        await using var connection = new SqlConnection(Settings()) { Options = network.Options };
        var isFree = false;
        network.OnGivenUp = () => isFree = Task.Run(() => connection.State).Wait(TimeSpan.FromSeconds(5));
        var opening = connection.OpenAsync();
        await Task.Run(connection.Close).WaitAsync(Limit);
        await Assert.ThrowsAsync<InvalidOperationException>(() => opening.WaitAsync(Limit));
        Assert.True(isFree);
    }

    private static string Settings(string settings = "") =>
        "Server=tcp:db.test;User Id=sa;Password=secret;TrustServerCertificate=True;Encrypt=Optional;Max Pool Size=1;"
        + $"Connect Timeout=10;Connect Retry Count=0;Workstation ID=overlap{Interlocked.Increment(ref _pools)};{settings}";

    private static ColumnMetadata Int(string name) => new(name, Devolutions.IronSql.Pdu.TypeInfo.FromSqlType("int")!);

    private static SqlCommand Command(SqlConnection connection, string sql) => new(sql, connection);

    private static bool IsSmp(ReadOnlySpan<byte> packet, SmpKind kind) =>
        packet.Length >= SmpHeader.Size && packet[0] == 0x53 && SmpHeader.Decode(packet[..SmpHeader.Size]).Kind == kind;

    private static async Task ReadToEndAsync(SqlDataReader reader)
    {
        do
        {
            while (await reader.ReadAsync())
            {
            }
        }
        while (await reader.NextResultAsync());
    }

    private static async Task ReadToEndAsync(QueryStream response)
    {
        while (await response.NextAsync() is not null)
        {
        }
    }

    /// <summary>Until a client has read all there is, and waits for more.</summary>
    private static async Task UntilWaitingAsync(Client client)
    {
        var buffer = typeof(Client).GetField("_buffer", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client)!;
        for (var (same, last) = (0, -1); same < 10;)
        {
            await Task.Delay(20);
            var length = client.HasPendingResponse ? ((ByteQueue)buffer).Length : -1;
            same = length >= 0 && length == last ? same + 1 : 0;
            last = length;
        }
    }

    /// <summary>The pool has a single place: whoever does not leave it keeps the next one out.</summary>
    private static async Task AssertPoolWorksAsync(Network network, string settings)
    {
        for (var i = 0; i < 2; i++)
        {
            await using var connection = await network.OpenAsync(settings).WaitAsync(Limit);
            foreach (var sql in new[] { "one", "two" })
            {
                Assert.Equal(sql, await Command(connection, sql).ExecuteScalarAsync().WaitAsync(Limit));
            }
        }
    }

    /// <summary>A write that waits for the test.</summary>
    private sealed class Held
    {
        private readonly TaskCompletionSource _reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Reached => _reached.Task;

        public void Release() => _released.SetResult();

        public Task WaitAsync()
        {
            _reached.TrySetResult();
            return _released.Task;
        }
    }

    /// <summary>Connections to the server whose writes the test decides about.</summary>
    private sealed class Network : IStreamConnector, IAsyncDisposable
    {
        private readonly MemoryListener _listener = new(Server.ServeAsync);
        private Func<byte[], Task<bool>>? _next;
        private TaskCompletionSource? _connecting;

        public Network() => Options = new() { StreamConnector = this };

        public ClientOptions Options { get; }

        /// <summary>How many connections were made.</summary>
        public int Count => _listener.Connections.Count;

        /// <summary>Whether nobody answers those who connect.</summary>
        public bool IsMute { get; set; }

        /// <summary>Called when somebody gives up connecting to a mute server.</summary>
        public Action? OnGivenUp { get; set; }

        /// <summary>Called for each write, before it.</summary>
        public Action? OnWrite { get; set; }

        /// <summary>Holds the next write that is as <paramref name="which"/> says.</summary>
        public Held Hold(Func<byte[], bool> which)
        {
            var held = new Held();
            Next(which, async () =>
            {
                await held.WaitAsync();
                return true;
            });
            return held;
        }

        /// <summary>Loses the next such write.</summary>
        public void Drop(Func<byte[], bool> which) => Next(which, () => Task.FromResult(false));

        public void Fail(Func<byte[], bool> which, Exception error) => Next(which, () => Task.FromException<bool>(error));

        /// <summary>Holds the next connection, which does not mind being given up.</summary>
        public TaskCompletionSource HoldConnecting() =>
            _connecting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<SqlConnection> OpenAsync(string settings)
        {
            var connection = new SqlConnection(settings) { Options = Options };
            await connection.OpenAsync();
            return connection;
        }

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            if (Interlocked.Exchange(ref _connecting, null) is { } connecting)
            {
                await connecting.Task;
            }

            if (IsMute)
            {
                // What waits for it goes on at once, in the thread that cancels.
                var givenUp = new TaskCompletionSource();
                await using var registration = cancellationToken.Register(() => givenUp.TrySetCanceled(cancellationToken));
                try
                {
                    await givenUp.Task.ConfigureAwait(false);
                }
                finally
                {
                    OnGivenUp?.Invoke();
                }
            }

            return new ConnectedStream(new Watched(_listener.Connect(), this));
        }

        public ValueTask DisposeAsync() => _listener.DisposeAsync();

        private void Next(Func<byte[], bool> which, Func<Task<bool>> then) => _next = packet =>
        {
            if (!which(packet))
            {
                return Task.FromResult(true);
            }

            _next = null;
            return then();
        };

        private sealed class Watched(Stream inner, Network network) : Stream
        {
            public override bool CanRead => inner.CanRead;

            public override bool CanSeek => false;

            public override bool CanWrite => inner.CanWrite;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override void Flush() => inner.Flush();

            public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
                inner.ReadAsync(buffer, cancellationToken);

            public override void Write(byte[] buffer, int offset, int count)
            {
                network.OnWrite?.Invoke();
                inner.Write(buffer, offset, count);
            }

            public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                if (network._next is not { } next || await next(buffer.ToArray()))
                {
                    await inner.WriteAsync(buffer, cancellationToken);
                }
            }

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    inner.Dispose();
                }

                base.Dispose(disposing);
            }
        }
    }
}
