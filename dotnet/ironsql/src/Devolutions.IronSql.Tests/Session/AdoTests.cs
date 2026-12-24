using System.Data;
using System.Data.Common;
using System.Data.SqlTypes;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>The ADO.NET classes against the test server, in memory.</summary>
public sealed class AdoTests
{
    private static readonly SqlServer Server = new(
        new DelegateHandler((session, query) => query.Sql switch
        {
            "rows" => Numbers(3),
            "two" => [.. Numbers(2), Reply.Table(["s"], ["x"])],
            "none" => Numbers(0),
            "fail in rows, rows" =>
                [new Reply.Raw(NoRowsYet), new Reply.Error(50_000, "bad"), new Reply.Done(), .. Numbers(2)],
            "fail" => [new Reply.Error(50_000, "bad")],
            "row, fail" => [Reply.Scalar("n", 1), new Reply.Error(50_000, "bad"), new Reply.Error(50_001, "worse")],
            "wait" => [new Reply.Delay(TimeSpan.FromSeconds(60))],
            "endless" => [new Reply.Rows([Int("n")], Endless(TimeSpan.Zero))],
            "slow" => [new Reply.Rows([Int("n")], Endless(TimeSpan.FromSeconds(2)))],
            "info" => [new Reply.Info(5, "hello"), new Reply.Count(4), new Reply.Count(3)],
            "messages" => [new Reply.Info(5, "a"), new Reply.Info(5, "b"), Reply.Scalar("n", 1), new Reply.Info(5, "c")],
            "close" => [new Reply.Close()],
            "xml" => [Reply.Scalar("x", SqlValue.Xml("hello"))],
            "commit, begin" => [session.BeginTransaction()],
            "commit, fail" =>
            [
                new Reply.EnvChange(new EnvChangeToken.Transaction(EnvChangeToken.TransactionKind.Rollback, session.TransactionDescriptor ?? 0)),
                new Reply.Error(50_000, "bad"),
            ],
            _ when query.Sql.Contains("TOP 0", StringComparison.OrdinalIgnoreCase) => [new Reply.Rows([Int("a"), Int("b")], [])],
            _ when query.Parameter("@p") is { } value => [Reply.Scalar("p", value)],
            _ => [Reply.Scalar("sql", query.Sql)],
        }),
        new SqlServerOptions
        {
            Certificate = TestTdsClient.Certificate,
            Acceptor = new() { Mars = true },
        });

    private static readonly ClientOptions Options = new() { StreamConnector = new MemoryListener(Server.ServeAsync) };

    private static int _pools;

    private static string Settings(string more = "") =>
        $"Server=tcp:memory;User Id=sa;Password=secret;TrustServerCertificate=True;"
        + $"Application Name=test{Interlocked.Increment(ref _pools)};{more}";

    private static ColumnMetadata Int(string name) => new(name, TypeInfo.FromSqlType("int")!);

    /// <summary>The COLMETADATA of an int: what <c>SELECT 1/0</c> sends before its error.</summary>
    private static byte[] NoRowsYet => [0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0x38, 1, (byte)'n', 0];

    private static Reply[] Numbers(int count) =>
        [new Reply.Rows([Int("n"), Int("N")], Enumerable.Range(1, count).Select(i => new SqlValue[] { i, i * 10 }))];

    /// <summary>Rows, with a pause after each few packets.</summary>
    private static IEnumerable<SqlValue[]> Endless(TimeSpan pause)
    {
        for (var i = 0; ; i++)
        {
            if (i % 10_000 == 9_999)
            {
                Thread.Sleep(pause);
            }

            yield return [i];
        }
    }

    private static SqlConnection Create(string settings) => new(settings) { Options = Options };

    private static SqlConnection Open(string more = "")
    {
        var connection = Create(Settings(more));
        connection.Open();
        return connection;
    }

    private static SqlCommand Command(SqlConnection connection, string sql, object? value = null)
    {
        var command = new SqlCommand(sql, connection);
        if (value is not null)
        {
            command.Parameters.AddWithValue("@p", value);
        }

        return command;
    }

    [Fact]
    public void Reads_rows_and_results()
    {
        using var connection = Open();
        using var reader = Command(connection, "two").ExecuteReader();
        Assert.True(reader.HasRows);
        Assert.Equal(2, reader.FieldCount);
        Assert.Equal(typeof(int), reader.GetFieldType(0));
        Assert.Equal((0, 1), (reader.GetOrdinal("n"), reader.GetOrdinal("N")));
        Assert.Throws<InvalidOperationException>(() => reader.GetInt32(0));
        Assert.True(reader.Read());
        Assert.Equal((1, 10), (reader.GetInt32(0), reader["N"]));
        Assert.Throws<InvalidCastException>(() => reader.GetString(0));
        Assert.True(reader.Read());
        Assert.False(reader.Read());
        Assert.True(reader.NextResult());
        Assert.True(reader.Read());
        Assert.Equal("x", reader.GetString(0));
        Assert.False(reader.NextResult());
    }

    [Fact]
    public void Fills_tables()
    {
        using var connection = Open();
        var set = new DataSet();
        Assert.Equal(2, new SqlDataAdapter(Command(connection, "two")).Fill(set));
        Assert.Equal(2, set.Tables.Count);
        Assert.Equal([1, 2], set.Tables[0].AsEnumerable().Select(row => row.Field<int>("n")));

        // The adapter opens a closed connection, and closes it again.
        connection.Close();
        var table = new DataTable();
        Assert.Equal(3, new SqlDataAdapter(Command(connection, "rows")).Fill(table));
        Assert.Equal(ConnectionState.Closed, connection.State);
    }

    [Theory]
    [InlineData(CommandBehavior.SingleRow)]
    [InlineData(CommandBehavior.SingleResult)]
    public void Limits_what_a_reader_shows(CommandBehavior behavior)
    {
        using var connection = Open();
        using var reader = Command(connection, "two").ExecuteReader(behavior | CommandBehavior.CloseConnection);
        Assert.True(reader.Read());
        Assert.Equal(behavior == CommandBehavior.SingleResult, reader.Read());
        Assert.False(reader.NextResult());
        reader.Close();
        Assert.Equal(ConnectionState.Closed, connection.State);
    }

    [Theory]
    [InlineData(DayOfWeek.Friday, 5)]
    [InlineData((byte)3, (byte)3)]
    [InlineData(1.5f, 1.5f)]
    [InlineData("é😀", "é😀")]
    [InlineData('x', "x")]
    [InlineData(true, true)]
    public void Sends_parameters(object value, object expected)
    {
        using var connection = Open();
        Assert.Equal(expected, Command(connection, "@p", value).ExecuteScalar());
    }

    [Fact]
    public void Sends_null_and_sql_types()
    {
        using var connection = Open();
        Assert.Equal(DBNull.Value, Command(connection, "@p", DBNull.Value).ExecuteScalar());
        Assert.Equal(1.50m, Command(connection, "@p", new SqlDecimal(1.50m)).ExecuteScalar());
        Assert.Equal(Guid.Empty, Command(connection, "@p", Guid.Empty).ExecuteScalar());
        var date = new DateTime(2024, 2, 29, 23, 59, 59, 997);
        Assert.Equal(date, Command(connection, "@p", date).ExecuteScalar());
        Assert.Throws<SqlTypeException>(() => Command(connection, "@p", DateTime.MinValue).ExecuteScalar());
    }

    [Fact]
    public void Counts_rows_and_raises_messages()
    {
        using var connection = Open();
        var messages = new List<string>();
        connection.InfoMessage += (_, e) => messages.Add(e.Message);
        Assert.Equal(7, Command(connection, "info").ExecuteNonQuery());
        Assert.Equal(["hello"], messages);
        Assert.Equal(-1, Command(connection, "rows").ExecuteNonQuery());
        Assert.Null(Command(connection, "none").ExecuteScalar());
    }

    /// <summary>What a handler of messages throws is its own, as with SqlClient.</summary>
    [Fact]
    public void A_handler_of_messages_that_throws_changes_nothing()
    {
        using var connection = Open();
        var messages = 0;
        connection.InfoMessage += (_, _) =>
        {
            messages++;
            throw new InvalidOperationException("a handler");
        };
        using (var reader = Command(connection, "messages").ExecuteReader())
        {
            Assert.True(reader.Read());
            Assert.Equal(1, reader.GetInt32(0));
        }

        Assert.Equal(3, messages);
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    [Fact]
    public async Task Tells_errors_of_the_server()
    {
        using var connection = Open();
        var error = await Assert.ThrowsAsync<SqlException>(() => Command(connection, "fail").ExecuteNonQueryAsync());
        Assert.Equal((50_000, "bad"), (error.Number, error.Message));
        Assert.Equal(unchecked((int)0x80131904), error.ErrorCode);

        // The row comes first, and the errors are not lost.
        using (var reader = Command(connection, "row, fail").ExecuteReader())
        {
            Assert.True(reader.Read());
            error = Assert.Throws<SqlException>(() =>
            {
                while (reader.Read() || reader.NextResult())
                {
                }
            });
        }

        Assert.Equal(50_000, error.Number);
        Assert.Equal(ConnectionState.Open, connection.State);
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    /// <summary>What a reader has read must not pass for everything when the command is interrupted.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void An_interrupted_reader_fails(bool cancel)
    {
        using var connection = Open();
        using var command = Command(connection, cancel ? "endless" : "slow");
        command.CommandTimeout = cancel ? 0 : 1;
        var error = Assert.Throws<SqlException>(() =>
        {
            using var reader = command.ExecuteReader();
            for (var i = 0; reader.Read(); i++)
            {
                if (cancel && i == 100)
                {
                    command.Cancel();
                }
            }
        });
        Assert.Equal(cancel ? 0 : -2, error.Number);
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Interrupts_commands(bool async)
    {
        using var connection = Open();
        using var command = Command(connection, "wait");
        command.CommandTimeout = 1;
        var error = async
            ? await Assert.ThrowsAsync<SqlException>(() => command.ExecuteScalarAsync())
            : Assert.Throws<SqlException>(() => command.ExecuteScalar());
        Assert.Equal(-2, error.Number);

        command.CommandTimeout = 0;
        using var timer = new Timer(_ => command.Cancel(), null, 200, Timeout.Infinite);
        error = async
            ? await Assert.ThrowsAsync<SqlException>(() => command.ExecuteScalarAsync())
            : Assert.Throws<SqlException>(() => command.ExecuteScalar());
        Assert.Equal(0, error.Number);

        using var source = new CancellationTokenSource(200);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => command.ExecuteScalarAsync(source.Token));
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    [Fact]
    public void Refuses_misuse()
    {
        var connection = Create(Settings());
        Assert.Throws<InvalidOperationException>(() => Command(connection, "x").ExecuteScalar());
        connection.Open();
        Assert.Throws<InvalidOperationException>(connection.Open);
        Assert.Throws<InvalidOperationException>(() => connection.ConnectionString = "Server=b");
        Assert.DoesNotContain("secret", connection.ConnectionString, StringComparison.Ordinal);
        using (Command(connection, "rows").ExecuteReader())
        {
            Assert.Throws<InvalidOperationException>(() => Command(connection, "x").ExecuteScalar());
        }

        var command = Command(connection, "x", 1);
        Assert.Throws<ArgumentException>(() => new SqlCommand().Parameters.Add(command.Parameters[0]));
        Assert.Throws<IndexOutOfRangeException>(() => command.Parameters["@other"]);
        connection.Dispose();
        Assert.Throws<InvalidOperationException>(connection.Open);
    }

    [Fact]
    public void Commands_must_name_the_transaction()
    {
        using var connection = Open();
        using (var transaction = connection.BeginTransaction())
        {
            Assert.Throws<InvalidOperationException>(() => Command(connection, "x").ExecuteScalar());
            var command = Command(connection, "x");
            command.Transaction = transaction;
            Assert.Equal("x", command.ExecuteScalar());
            transaction.Commit();
            Assert.Null(transaction.Connection);
            Assert.Throws<InvalidOperationException>(transaction.Rollback);
        }

        Assert.Equal("x", Command(connection, "x").ExecuteScalar());
    }

    [Fact]
    public void Mars_reads_several_results_at_once()
    {
        using var connection = Open("MultipleActiveResultSets=True");
        using var first = Command(connection, "rows").ExecuteReader();
        using var second = Command(connection, "rows").ExecuteReader();
        while (first.Read())
        {
            Assert.True(second.Read());
            Assert.Equal(first.GetInt32(0), second.GetInt32(0));
            Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
        }
    }

    [Fact]
    public void Pools_connections()
    {
        var settings = Settings("Max Pool Size=1;Connect Timeout=5;Connect Retry Count=0");
        using var first = Create(settings);
        using var second = Create(settings);
        first.Open();
        Assert.Throws<InvalidOperationException>(second.Open);
        first.Close();
        second.Open();
        Assert.Throws<SqlException>(() => Command(second, "close").ExecuteScalar());
        Assert.Equal(ConnectionState.Closed, second.State);

        // A dead connection does not come back to the next user, nor keep its place.
        second.Close();
        first.Open();
        Assert.Equal("ok", Command(first, "ok").ExecuteScalar());
    }

    /// <summary>An error instead of rows is not lost on who goes to the next result without reading.</summary>
    [Fact]
    public void An_error_before_the_next_result_is_thrown()
    {
        using var connection = Open();
        using var reader = Command(connection, "fail in rows, rows").ExecuteReader();
        Assert.Equal(50_000, Assert.Throws<SqlException>(() => reader.NextResult()).Number);
        Assert.True(reader.NextResult());
        Assert.True(reader.Read());
    }

    /// <summary>XML may be text without any element, or nothing at all.</summary>
    [Fact]
    public void Reads_xml_without_elements()
    {
        using var connection = Open();
        using var reader = Command(connection, "xml").ExecuteReader();
        Assert.True(reader.Read());
        Assert.Equal("hello", Assert.IsType<SqlXml>(reader.GetProviderSpecificValue(0)).Value);
    }

    /// <summary>A transaction that SQL statements ended does not stand for the next one.</summary>
    [Fact]
    public void A_transaction_is_not_the_one_after_it()
    {
        using var connection = Open();
        var transaction = connection.BeginTransaction();
        using var command = Command(connection, "commit, begin");
        command.Transaction = transaction;
        command.ExecuteNonQuery();
        Assert.Null(transaction.Connection);
        Assert.Throws<InvalidOperationException>(transaction.Commit);

        // The first rollback finds the work done, and does nothing.
        transaction.Rollback();
        Assert.Throws<InvalidOperationException>(transaction.Rollback);
    }

    /// <summary>A rollback in a <c>catch</c> does not hide the error after which the server rolled back itself.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Rolls_back_what_the_server_rolled_back(bool async)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = Command(connection, "commit, fail");
        command.Transaction = transaction;
        Assert.Equal(50_000, Assert.Throws<SqlException>(() => command.ExecuteNonQuery()).Number);
        if (async)
        {
            await transaction.RollbackAsync();
        }
        else
        {
            transaction.Rollback();
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() => transaction.RollbackAsync());
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());

        // A connection that is lost, or closed, is another matter.
        var last = connection.BeginTransaction();
        connection.Close();
        Assert.Throws<InvalidOperationException>(last.Rollback);
    }

    /// <summary>Tokens and what is in the address of a KDC proxy are secrets, as passwords are.</summary>
    [Fact]
    public void Keeps_its_secrets()
    {
        var connection = Create(Settings("KDC Proxy=https://gateway/jet/KdcProxy/secret-token"));
        connection.Open();
        Assert.DoesNotContain("secret", connection.ConnectionString, StringComparison.Ordinal);
        connection.Close();

        connection.AccessToken = "token";
        connection.Dispose();
        connection.ConnectionString = Settings();
        Assert.Null(connection.AccessToken);
    }

    [Fact]
    public void Bulk_copy_loses_no_column()
    {
        using var connection = Open();
        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t" };
        using var table = new DataTable { Locale = System.Globalization.CultureInfo.InvariantCulture };
        table.Columns.Add("a", typeof(int));
        table.Columns.Add("b", typeof(int));
        table.Rows.Add(1, 2);
        bulk.WriteToServer(table);
        Assert.Equal(1, bulk.RowsCopied);

        // The table has two: SqlClient refuses rather than leaving one out.
        table.Columns.Add("c", typeof(int));
        Assert.Throws<InvalidOperationException>(() => bulk.WriteToServer(table));
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    /// <summary>The columns of the rows then have a table of keys, even without an encrypted column.</summary>
    [Fact]
    public void Bulk_copy_goes_on_with_column_encryption()
    {
        using var connection = Open("Column Encryption Setting=Enabled");
        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t" };
        using var table = new DataTable { Locale = System.Globalization.CultureInfo.InvariantCulture };
        table.Columns.Add("a", typeof(int));
        table.Columns.Add("b", typeof(int));
        table.Rows.Add(1, 2);
        bulk.WriteToServer(table);
        Assert.Equal(1, bulk.RowsCopied);
        Assert.Equal("ok", Command(connection, "ok").ExecuteScalar());
    }

    [Fact]
    public void Bulk_copy_joins_no_transaction_unasked()
    {
        using var connection = Open();
        using var table = new DataTable { Locale = System.Globalization.CultureInfo.InvariantCulture };
        table.Columns.Add("a", typeof(int));
        table.Rows.Add(1);
        using var transaction = connection.BeginTransaction();
        using (var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t" })
        {
            Assert.Throws<InvalidOperationException>(() => bulk.WriteToServer(table));
        }

        using (var bulk = new SqlBulkCopy(connection, SqlBulkCopyOptions.Default, transaction) { DestinationTableName = "t" })
        {
            bulk.WriteToServer(table);
        }

        transaction.Commit();
    }

    /// <summary>Access tokens make new pools, which must not add up.</summary>
    [Fact]
    public async Task Forgets_pools_without_connections()
    {
        var config = SqlConfig.FromConnectionString(Settings());
        var key = new ConnectionPool.Key(Settings(), "token", null, Options);
        var pool = ConnectionPool.Get(key, config);
        var rented = await pool.Rent(async: true, config, default);
        pool.Prune(TimeSpan.Zero);
        Assert.Same(pool, ConnectionPool.Get(key, config));

        await pool.Return(async: true, rented);
        pool.Prune(TimeSpan.FromHours(1));
        Assert.Same(pool, ConnectionPool.Get(key, config));
        await Task.Delay(1);
        pool.Prune(TimeSpan.Zero);
        Assert.NotSame(pool, ConnectionPool.Get(key, config));

        // It still serves whoever has it, and keeps nothing.
        rented = await pool.Rent(async: true, config, default);
        await pool.Return(async: true, rented);
        Assert.True(rented.Client.IsBroken);
    }

    [Fact]
    public void A_clone_keeps_the_password()
    {
        using var connection = Open();
        using var clone = (SqlConnection)((ICloneable)connection).Clone();
        clone.Open();
        Assert.Equal("ok", Command(clone, "ok").ExecuteScalar());
    }

    [Fact]
    public void The_factory_makes_every_class()
    {
        DbProviderFactory factory = SqlClientFactory.Instance;
        Assert.IsType<SqlConnection>(factory.CreateConnection());
        Assert.IsType<SqlCommand>(factory.CreateCommand());
        Assert.IsType<SqlParameter>(factory.CreateParameter());
        Assert.IsType<SqlDataAdapter>(factory.CreateDataAdapter());
        Assert.IsType<SqlConnectionStringBuilder>(factory.CreateConnectionStringBuilder());
    }

    /// <summary>What follows a semicolon in a password without quotes is a keyword that nobody knows.</summary>
    [Theory]
    [InlineData("Server=db;Password=x;secret=y")]
    [InlineData("Server=db;Password=x;secret")]
    [InlineData("Server=db;Connect Timeout=15 Password=secret")]
    [InlineData("Server=db;Encrypt=true Password=secret")]
    [InlineData("Server=db;Authentication=Ntlm Password=secret")]
    public void Errors_do_not_repeat_a_connection_string(string text)
    {
        var builder = new SqlConnectionStringBuilder();
        foreach (var error in new[]
        {
            Assert.ThrowsAny<ArgumentException>(() => new SqlConnectionStringBuilder(text)),
            Assert.ThrowsAny<ArgumentException>(() => builder.ConnectionString = text),
            Assert.ThrowsAny<ArgumentException>(() => new SqlConnection(text)),
        })
        {
            Assert.DoesNotContain("secret", error.ToString());
        }
    }

    [Fact]
    public void The_key_of_a_pool_does_not_show_its_secrets()
    {
        var key = new ConnectionPool.Key("Server=db;Password=secret", "secret", @"DOMAIN\user", Options);
        Assert.DoesNotContain("secret", key.ToString());
        Assert.Contains(@"DOMAIN\user", key.ToString());
    }

    [Fact]
    public void Builds_connection_strings()
    {
        var builder = new SqlConnectionStringBuilder("server=a;Trust Server Certificate=yes;connect retry count=3")
        {
            Password = "x;'y",
            Encrypt = SqlConnectionEncryptOption.Strict,
            Authentication = SqlAuthenticationMethod.ActiveDirectoryInteractive,
        };
        Assert.Equal(
            "Data Source=a;TrustServerCertificate=True;ConnectRetryCount=3;Password=\"x;'y\";Encrypt=Strict;"
            + "Authentication=ActiveDirectoryInteractive",
            builder.ConnectionString);
        Assert.Equal(3, builder.ConnectRetryCount);
        Assert.Throws<ArgumentException>(() => builder["Bogus"] = 1);
        Assert.Throws<ArgumentException>(() => builder.PacketSize = 100);
        Assert.Throws<ArgumentException>(() => builder.ConnectTimeout = -1);
    }
}
