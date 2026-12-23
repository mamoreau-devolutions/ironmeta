using System.Data;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>Bulk copies, transactions and readers when something else happens meanwhile. In memory.</summary>
public sealed class AdoMisuseTests
{
    private static readonly SqlServer Server = new(
        new DelegateHandler((_, query) => query.Sql switch
        {
            "rows" => [new Reply.Rows([Int("a")], Enumerable.Range(1, 3).Select(i => new SqlValue[] { i }))],
            "endless" => [new Reply.Rows([Int("a")], Enumerable.Repeat(new SqlValue[] { 1 }, int.MaxValue))],
            "close" => [new Reply.Close()],
            _ when query.Sql.Contains("TOP 0", StringComparison.OrdinalIgnoreCase) => [new Reply.Rows([Int("a")], [])],
            _ => [Reply.Scalar("sql", query.Sql)],
        }),
        new SqlServerOptions
        {
            Certificate = TestTdsClient.Certificate,
            Acceptor = new() { Mars = true },
        });

    private static readonly ClientOptions Options = new() { StreamConnector = new MemoryListener(Server.ServeAsync) };

    private static int _pools;

    [Fact]
    public void Bulk_copy_never_takes_deleted_rows()
    {
        using var connection = Open();
        using var table = Table(2);
        table.AcceptChanges();
        table.Rows[0].Delete();
        table.Rows.Add(3);
        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t" };
        bulk.WriteToServer(table, DataRowState.Deleted | DataRowState.Added);
        Assert.Equal(1, bulk.RowsCopied);
        bulk.WriteToServer(table, DataRowState.Deleted);
        Assert.Equal(2, bulk.RowsCopied);
    }

    /// <summary>Another command would end the insert, whose rows would then go into nothing.</summary>
    [Fact]
    public void A_connection_that_copies_is_busy()
    {
        using var connection = Open();
        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t", NotifyAfter = 1 };
        Exception? error = null;
        bulk.SqlRowsCopied += (_, _) => error = Record.Exception(() => Command(connection, "x").ExecuteScalar());
        using var table = Table(2);
        bulk.WriteToServer(table);
        Assert.IsType<InvalidOperationException>(error);
        Assert.Equal(2, bulk.RowsCopied);
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    /// <summary>The connection may be somebody else's by then.</summary>
    [Fact]
    public void Bulk_copy_stops_when_its_connection_closes()
    {
        var settings = Settings();
        using var connection = Create(settings);
        connection.Open();
        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t", NotifyAfter = 10_000 };
        using var other = Create(settings);
        bulk.SqlRowsCopied += (_, _) =>
        {
            connection.Close();
            other.Open();
        };
        using var table = Table(19_999);
        Assert.Throws<InvalidOperationException>(() => bulk.WriteToServer(table));
        Assert.Equal("ok", Command(other, "ok").ExecuteScalar());
    }

    [Fact]
    public void Bulk_copy_reads_from_its_own_connection_with_mars()
    {
        using var connection = Open("MultipleActiveResultSets=True");
        using var reader = Command(connection, "rows").ExecuteReader();
        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t" };
        bulk.WriteToServer(reader);
        Assert.Equal(3, bulk.RowsCopied);
    }

    /// <summary>The error of the command is what matters, for applications that connect again after some of them.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_transaction_on_a_lost_connection_is_disposed_of(bool async)
    {
        using var connection = Open();
        var error = await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            var transaction = connection.BeginTransaction();
            try
            {
                new SqlCommand("close", connection, transaction).ExecuteScalar();
            }
            finally
            {
                if (async)
                {
                    await transaction.DisposeAsync();
                }
                else
                {
                    transaction.Dispose();
                }
            }
        });
        Assert.IsType<SqlException>(error);
    }

    [Theory]
    [InlineData("")]
    [InlineData("MultipleActiveResultSets=True")]
    public void A_transaction_ends_with_its_readers(string settings)
    {
        using var connection = Open(settings);
        var transaction = connection.BeginTransaction();
        var reader = new SqlCommand("endless", connection, transaction).ExecuteReader();
        Assert.True(reader.Read());
        transaction.Dispose();

        // It must not look as if there were no more rows.
        Assert.True(reader.IsClosed);
        Assert.Throws<InvalidOperationException>(() => reader.Read());
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    [Fact]
    public async Task A_cancelled_token_commits_nothing()
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        var cancelled = new CancellationToken(canceled: true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => transaction.CommitAsync(cancelled));
        Assert.Same(connection, transaction.Connection);
        await transaction.CommitAsync();
    }

    [Theory]
    [InlineData("rows")]
    [InlineData("endless")]
    public async Task A_cancelled_token_reads_nothing(string sql)
    {
        using var connection = Open();
        using (var reader = Command(connection, sql).ExecuteReader())
        {
            var cancelled = new CancellationToken(canceled: true);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.ReadAsync(cancelled));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader.NextResultAsync(cancelled));
        }

        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    /// <summary>Waiting for a place in the pool and connecting take the connect timeout together.</summary>
    [Fact]
    public async Task The_pool_waits_no_longer_than_the_timeout()
    {
        var options = new ClientOptions { StreamConnector = new Once(Options.StreamConnector!) };
        var settings = Settings("Max Pool Size=1;Connect Timeout=4;Connect Retry Count=0");
        using var first = new SqlConnection(settings) { Options = options };
        using var second = new SqlConnection(settings) { Options = options };
        first.Open();
        var watch = Stopwatch.StartNew();
        var opening = second.OpenAsync();
        await Task.Delay(2500);
        SqlConnection.ClearPool(first);
        first.Close();
        await Assert.ThrowsAsync<SqlException>(() => opening);
        Assert.InRange(watch.Elapsed.TotalSeconds, 3.5, 5.5);
    }

    /// <summary>How an application gives up a sign-in that takes no token.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("Pooling=False")]
    public async Task Closing_gives_up_opening(string settings)
    {
        await using var mute = new MemoryListener((_, stop) => Task.Delay(Timeout.Infinite, stop));
        using var connection = new SqlConnection(Settings($"Connect Timeout=60;{settings}"))
        {
            Options = new() { StreamConnector = mute },
        };
        var opening = Task.Run(connection.Open);
        while (connection.State != ConnectionState.Connecting || mute.Connections.Count == 0)
        {
            await Task.Delay(10);
        }

        connection.Close();
        await Assert.ThrowsAsync<InvalidOperationException>(() => opening.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Equal(ConnectionState.Closed, connection.State);
    }

    /// <summary>What a server picker shows: one answer may tell of several instances.</summary>
    [Fact]
    public void Reads_what_sql_server_browser_tells()
    {
        const string Text =
            "ServerName;DB1;InstanceName;MSSQLSERVER;IsClustered;No;Version;16.0.1000.6;tcp;1433;;"
            + "ServerName;DB1;InstanceName;SQLEXPRESS;IsClustered;Yes;Version;15.0.2000.5;np;\\\\DB1\\pipe\\MSSQL$SQLEXPRESS\\sql\\query;;";
        var instances = SqlServerBrowser.Parse([5, (byte)Text.Length, (byte)(Text.Length >> 8), .. System.Text.Encoding.ASCII.GetBytes(Text)]);
        Assert.Equal(
            [
                new("DB1", "MSSQLSERVER", false, "16.0.1000.6", 1433, null),
                new("DB1", "SQLEXPRESS", true, "15.0.2000.5", null, @"\\DB1\pipe\MSSQL$SQLEXPRESS\sql\query"),
            ],
            instances);
    }

    /// <summary>A value that does not fit says which one, whatever its type.</summary>
    [Fact]
    public void A_connection_works_after_a_value_that_does_not_fit()
    {
        using var connection = Open();
        using var table = new DataTable { Locale = CultureInfo.InvariantCulture };
        table.Columns.Add("a", typeof(string));
        table.Rows.Add("1");
        table.Rows.Add("one");
        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t" };
        Assert.Contains("Row 2", Assert.Throws<InvalidOperationException>(() => bulk.WriteToServer(table)).Message, StringComparison.Ordinal);
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    /// <summary>The queries of the schema are commands as others are: they have to name the transaction.</summary>
    [Theory]
    [InlineData("Databases")]
    [InlineData("Tables")]
    [InlineData("Columns")]
    public void Lists_the_schema_within_a_transaction(string collection)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        Assert.Single(connection.GetSchema(collection).Rows);
        transaction.Commit();
    }

    /// <summary>A table has a name of three parts, and a restriction more: its type.</summary>
    [Fact]
    public void Lists_the_collections()
    {
        using var connection = Open();
        Assert.Equal(
            ["MetaDataCollections 0 0", "Databases 1 1", "Tables 4 3", "Columns 4 4"],
            connection.GetSchema().AsEnumerable().Select(row => string.Join(' ', row.ItemArray)));
        Assert.Equal("Databases", connection.GetSchema("databases").TableName);
    }

    /// <summary>The server closed a connection while it rested in the pool: the next user gets another one.</summary>
    [Theory]
    [InlineData("", true)]
    [InlineData("", false)]
    [InlineData("MultipleActiveResultSets=True", true)]
    [InlineData("MultipleActiveResultSets=True", false)]
    public async Task The_pool_finds_out_what_the_server_closed(string settings, bool encrypted)
    {
        await using var listener = new LocalSocketListener(Server.ServeAsync);
        settings = Settings($"Connect Retry Count=0;Encrypt={(encrypted ? "Mandatory" : "Optional")};{settings}");
        for (var i = 1; i <= 3; i++)
        {
            await using var connection = new SqlConnection(settings) { Options = new() { StreamConnector = listener } };
            await connection.OpenAsync();
            using (var reader = await Command(connection, "rows").ExecuteReaderAsync())
            {
                // With MARS, a second session: the server answers its end once the connection is at rest.
                if (connection.CurrentClient!.Info.Mars)
                {
                    Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
                }
            }

            Assert.Equal(i <= 2 ? 1 : 2, listener.Count);
            await connection.CloseAsync();
            if (i == 2)
            {
                await listener.DropConnectionsAsync();
            }
        }
    }

    /// <summary>
    /// A server that takes over from another one and refuses the login at first, does not know how to recover a session, or
    /// does not encrypt.
    /// </summary>
    [Theory]
    [InlineData("refuses", 3, true)]
    [InlineData("refuses", 2, false)]
    [InlineData("does not recover", 3, false)]
    [InlineData("does not encrypt", 3, false)]
    public async Task Recovers_a_session_or_fails(string other, int retries, bool recovers)
    {
        var logins = 0;
        static Reply[] Answer(ServerSession session, Query query) => [Reply.Scalar("r", session.Recovered is null ? 0 : 1)];
        var options = new SqlServerOptions { Certificate = TestTdsClient.Certificate };
        await using var first = new SqlServer(new DelegateHandler(Answer), options);
        var handler = new DelegateHandler(Answer)
        {
            OnLogin = _ => Interlocked.Increment(ref logins) <= 2 && other == "refuses"
                ? new LoginDecision.Reject(4060, "Cannot open database.")
                : new LoginDecision.Accept(),
        };
        await using var second = new SqlServer(handler, other switch
        {
            "does not recover" => options with { Acceptor = new() { SessionRecovery = false } },
            "does not encrypt" => options with { Certificate = null },
            _ => options,
        });
        var servers = new Queue<SqlServer>([first]);
        await using var listener = new LocalSocketListener(
            (stream, stop) => (servers.TryDequeue(out var server) ? server : second).ServeAsync(stream, stop));
        var config = SqlConfig.FromConnectionString(
            $"{Settings()}Encrypt=Optional;Connect Retry Count={retries};Connect Retry Interval=1");
        await using var client = await Client.ConnectAsync(config, new() { StreamConnector = listener });
        await listener.DropConnectionsAsync();
        await ProxyFixture.UntilClosedAsync(client);
        var asking = client.QueryAsync("RECOVERED");
        if (recovers)
        {
            Assert.Equal(1, (await (await asking).ToListAsync())[0][0][0].AsInt());
            Assert.Equal(1, client.Reconnections);
        }
        else
        {
            await Assert.ThrowsAsync<SqlException>(() => asking);
            Assert.True(client.IsBroken);
            Assert.Equal(0, client.Reconnections);
        }

        Assert.Equal(other == "refuses" ? retries : 1, logins);
    }

    private static DataTable Table(int rows)
    {
        var table = new DataTable { Locale = CultureInfo.InvariantCulture };
        table.Columns.Add("a", typeof(int));
        for (var i = 0; i < rows; i++)
        {
            table.Rows.Add(i);
        }

        return table;
    }

    private static ColumnMetadata Int(string name) => new(name, TypeInfo.FromSqlType("int")!);

    private static string Settings(string more = "") =>
        "Server=tcp:memory;User Id=sa;Password=secret;TrustServerCertificate=True;"
        + $"Application Name=misuse{Interlocked.Increment(ref _pools)};{more}";

    private static SqlConnection Create(string settings) => new(settings) { Options = Options };

    private static SqlConnection Open(string more = "")
    {
        var connection = Create(Settings(more));
        connection.Open();
        return connection;
    }

    private static SqlCommand Command(SqlConnection connection, string sql) => new(sql, connection);

    /// <summary>Connects once; the servers after it say nothing.</summary>
    private sealed class Once(IStreamConnector connector) : IStreamConnector
    {
        private readonly MemoryListener _mute = new((_, stop) => Task.Delay(Timeout.Infinite, stop));
        private int _connections;

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            (Interlocked.Increment(ref _connections) == 1 ? connector : _mute).ConnectAsync(host, port, cancellationToken);
    }

    /// <summary>
    /// Serves sockets of this computer that are not TCP: unlike a stream in memory, one tells when its other side closed.
    /// </summary>
    private sealed class LocalSocketListener : IStreamConnector, IAsyncDisposable
    {
        private readonly string _path = Path.Combine(Path.GetTempPath(), $"ironsql-{Guid.NewGuid():N}");
        private readonly Socket _listener = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        private readonly List<Task> _connections = [];
        private readonly Func<Stream, CancellationToken, Task> _serve;
        private CancellationTokenSource _drop = new();

        public LocalSocketListener(Func<Stream, CancellationToken, Task> serve)
        {
            _serve = serve;
            _listener.Bind(new UnixDomainSocketEndPoint(_path));
            _listener.Listen();
        }

        public int Count => _connections.Count;

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await client.ConnectAsync(new UnixDomainSocketEndPoint(_path), cancellationToken);
            var served = await _listener.AcceptAsync(cancellationToken);
            _connections.Add(ServeAsync(new NetworkStream(served, ownsSocket: true), _drop.Token));
            return new ConnectedStream(new NetworkStream(client, ownsSocket: true));
        }

        public async Task DropConnectionsAsync()
        {
            using var drop = _drop;
            _drop = new CancellationTokenSource();
            await drop.CancelAsync();
            await Task.WhenAll(_connections).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        public async ValueTask DisposeAsync()
        {
            await DropConnectionsAsync();
            _drop.Dispose();
            _listener.Dispose();
            File.Delete(_path);
        }

        private async Task ServeAsync(Stream stream, CancellationToken stop)
        {
            await using (stream)
            {
                await _serve(stream, stop);
            }
        }
    }
}
