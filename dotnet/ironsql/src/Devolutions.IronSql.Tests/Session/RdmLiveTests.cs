using System.Buffers;
using System.Data;
using System.Data.Common;
using System.Net;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>What Remote Desktop Manager and Devolutions Server do with SqlClient, against a real SQL Server.</summary>
public sealed class RdmLiveTests
{
    private const string EveryType =
        "bi BIGINT, i INT, si SMALLINT, ti TINYINT, b BIT, r REAL, f FLOAT, d DECIMAL(20,5), m MONEY, sm SMALLMONEY, "
        + "c CHAR(5), vc VARCHAR(20), vm VARCHAR(MAX), nc NCHAR(5), nv NVARCHAR(20), nm NVARCHAR(MAX), t TEXT, nt NTEXT, "
        + "bn BINARY(4), vb VARBINARY(20), vx VARBINARY(MAX), im IMAGE, g UNIQUEIDENTIFIER, dt DATETIME, sd SMALLDATETIME, "
        + "da DATE, tm TIME, d2 DATETIME2, dz DATETIMEOFFSET, x XML, sv SQL_VARIANT";

    private const string EveryValue =
        "9000000000, 2, 3, 4, 1, 1.5, 2.25, 12345.67890, 12.3456, 1.5, 'abc', 'déf', REPLICATE(CAST('x' AS VARCHAR(MAX)), 9000), "
        + "N'é', N'😀', REPLICATE(CAST(N'é' AS NVARCHAR(MAX)), 5000), 'text', N'ntext', 0x01020304, 0x05, 0x06, 0x07, "
        + "'6F9619FF-8B86-D011-B42D-00C04FC964FF', '2024-02-29T23:59:59.997', '2024-02-29T23:59:00', '2024-02-29', "
        + "'23:59:59.1234567', '2024-02-29T23:59:59.1234567', '2024-02-29T23:59:59.1234567+05:30', '<a>1</a>', CAST(5 AS INT)";

    public enum State : byte
    {
        One = 1,
        Two = 2,
    }

    [SkippableTheory]
    [InlineData(IsolationLevel.RepeatableRead, 3)]
    [InlineData(IsolationLevel.Serializable, 4)]
    [InlineData(IsolationLevel.Snapshot, 5)]
    [InlineData(IsolationLevel.ReadUncommitted, 1)]
    public void Transactions_have_their_isolation_level(IsolationLevel level, int expected)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction(level);
        const string Sql = "SELECT CAST(transaction_isolation_level AS INT) FROM sys.dm_exec_sessions WHERE session_id = @@SPID";
        Assert.Equal(expected, Command(connection, Sql, transaction).ExecuteScalar());
        transaction.Commit();
    }

    /// <summary>DatabaseApplicationLock: a transaction holds the lock while other connections work.</summary>
    [SkippableFact]
    public void An_application_lock_lasts_as_its_transaction()
    {
        var name = $"ironsql{Guid.NewGuid():N}";
        using var first = Open("Application Name=locks");
        using var second = Open("Application Name=locks");
        using (var transaction = first.BeginTransaction())
        {
            Assert.Equal(0, Lock(first, transaction));
            using var other = second.BeginTransaction();
            Assert.Equal(-1, Lock(second, other));
        }

        using var last = second.BeginTransaction();
        Assert.Equal(0, Lock(second, last));

        int Lock(SqlConnection connection, SqlTransaction transaction)
        {
            using var command = Command(connection, "sp_getapplock", transaction);
            command.CommandType = CommandType.StoredProcedure;
            command.Parameters.AddWithValue("@Resource", name);
            command.Parameters.AddWithValue("@LockMode", "Exclusive");
            command.Parameters.AddWithValue("@LockTimeout", 0);
            var result = command.Parameters.Add("@r", SqlDbType.Int);
            result.Direction = ParameterDirection.ReturnValue;
            command.ExecuteNonQuery();
            return (int)result.Value!;
        }
    }

    [SkippableFact]
    public void Follows_changes_by_row_version()
    {
        using var connection = Open();
        Command(connection, "CREATE TABLE #t (id INT, state TINYINT, v ROWVERSION); INSERT #t (id, state) VALUES (1, 1)").ExecuteNonQuery();
        var seen = Assert.IsType<byte[]>(Command(connection, "SELECT MAX(v) FROM #t").ExecuteScalar());
        Assert.Equal(8, seen.Length);
        Command(connection, "INSERT #t (id, state) VALUES (2, 2)").ExecuteNonQuery();
        using var changes = Command(connection, "SELECT id FROM #t WHERE v > @seen AND v < MIN_ACTIVE_ROWVERSION() + 1 AND state = @state");
        changes.Parameters.AddWithValue("@seen", seen);
        changes.Parameters.AddWithValue("@state", State.Two);
        Assert.Equal(2, changes.ExecuteScalar());
    }

    [SkippableFact]
    public void Fills_a_data_set_with_several_results()
    {
        using var connection = Open();
        using IDbCommand command = Command(connection, "SELECT 1 AS a, N'x' AS b; SELECT 2 AS c WHERE 1 = 0; SELECT 3 AS d UNION ALL SELECT 4");
        IDbDataAdapter adapter = new SqlDataAdapter { SelectCommand = (SqlCommand)command };
        using var set = new DataSet();
        adapter.Fill(set);
        Assert.Equal([1, 0, 2], set.Tables.Cast<DataTable>().Select(table => table.Rows.Count));

        using var reader = command.ExecuteReader(CommandBehavior.SequentialAccess | CommandBehavior.SingleResult);
        using var loaded = new DataTable();
        loaded.Load(reader);
        Assert.Equal("x", loaded.Rows[0]["b"]);
    }

    /// <summary>The database migration of the console: every type, from one table to another.</summary>
    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public void Bulk_copy_takes_every_type(bool fromTable)
    {
        using var source = Open();
        using var target = Open();
        Command(source, $"CREATE TABLE #s ({EveryType}); INSERT #s VALUES ({EveryValue}); INSERT #s (i) VALUES (0)").ExecuteNonQuery();
        Command(target, $"CREATE TABLE #t ({EveryType})").ExecuteNonQuery();
        using var read = new DataTable();
        using (var reader = Command(source, "SELECT * FROM #s ORDER BY i DESC").ExecuteReader())
        {
            using var copy = new SqlBulkCopy(target) { DestinationTableName = "#t", BulkCopyTimeout = 0 };
            if (fromTable)
            {
                read.Load(reader);
                copy.WriteToServer(read);
            }
            else
            {
                copy.WriteToServer(reader);
            }
        }

        using var expected = new DataTable();
        new SqlDataAdapter(Command(source, "SELECT * FROM #s ORDER BY i DESC")).Fill(expected);
        using var copied = new DataTable();
        new SqlDataAdapter(Command(target, "SELECT * FROM #t ORDER BY i DESC")).Fill(copied);
        Assert.Equal(2, copied.Rows.Count);
        for (var i = 0; i < 2; i++)
        {
            foreach (DataColumn column in expected.Columns)
            {
                Assert.Equal(expected.Rows[i][column], copied.Rows[i][column.ColumnName]);
            }
        }
    }

    [SkippableFact]
    public void Bulk_copy_keeps_what_it_is_told_to()
    {
        using var connection = Open();
        Command(connection, "CREATE TABLE #t (id INT IDENTITY, a INT DEFAULT 7)").ExecuteNonQuery();
        using var table = new DataTable();
        table.Columns.Add("other", typeof(int));
        table.Columns.Add("key", typeof(int));
        table.Rows.Add(DBNull.Value, 50);
        const SqlBulkCopyOptions Keep = SqlBulkCopyOptions.KeepIdentity | SqlBulkCopyOptions.KeepNulls | SqlBulkCopyOptions.TableLock;
        foreach (var options in new[] { Keep, SqlBulkCopyOptions.Default })
        {
            using var transaction = connection.BeginTransaction();
            using var copy = new SqlBulkCopy(connection, options, transaction) { DestinationTableName = "#t", BulkCopyTimeout = 0 };
            copy.ColumnMappings.Add("key", "id");
            copy.ColumnMappings.Add("other", "a");
            copy.WriteToServer(table);
            transaction.Commit();
        }

        Assert.Equal(
            "50:null 51:7",
            Command(connection, "SELECT STRING_AGG(CONCAT(id, ':', ISNULL(CAST(a AS VARCHAR(9)), 'null')), ' ') WITHIN GROUP (ORDER BY id) FROM #t")
                .ExecuteScalar());
    }

    [SkippableFact]
    public void Types_of_the_clr_are_read()
    {
        using var connection = Open();
        using var reader = Command(
            connection,
            "SELECT CAST('/1/2/' AS HIERARCHYID), geography::Point(45, -73, 4326), CAST(N'v' AS SQL_VARIANT), CAST(NULL AS HIERARCHYID)")
            .ExecuteReader();
        Assert.True(reader.Read());
        Assert.IsType<byte[]>(reader.GetValue(0));
        Assert.IsType<byte[]>(reader.GetValue(1));
        Assert.Equal("v", reader.GetValue(2));
        Assert.True(reader.IsDBNull(3));
    }

    /// <summary>The samples, numbers from millionths to 1E+14, and long paths, with their <c>ToString()</c>.</summary>
    [SkippableFact]
    public void Text_of_clr_types_is_that_of_the_server()
    {
        const string Values = """
            SELECT geometry::Parse(s) v, geometry::Parse(s).ToString() t FROM (SELECT value s FROM STRING_SPLIT(@geometry, '|')) x;
            SELECT geography::Parse(s) v, geography::Parse(s).ToString() t FROM (SELECT value s FROM STRING_SPLIT(@geography, '|')) x;
            SELECT hierarchyid::Parse(s) v, hierarchyid::Parse(s).ToString() t FROM (SELECT value s FROM STRING_SPLIT(@hierarchyid, '|')) x;
            WITH n AS (SELECT TOP 3000 CHECKSUM(NEWID()) a, CHECKSUM(NEWID()) b, ABS(CHECKSUM(NEWID())) % 12 - 6 e, NEWID() i
                       FROM sys.all_columns x CROSS JOIN sys.all_columns y),
                 p AS (SELECT geometry::Point(a * POWER(10e0, e), b / 3e0, 0) v FROM n)
            SELECT v, v.ToString() t FROM p;
            WITH n AS (SELECT TOP 3000 ABS(CAST(CHECKSUM(NEWID()) AS bigint)) a, CHECKSUM(NEWID()) b, ABS(CHECKSUM(NEWID())) % 17 d
                       FROM sys.all_columns x CROSS JOIN sys.all_columns y),
                 p AS (SELECT hierarchyid::Parse(CONCAT('/', CAST(a * POWER(2e0, d) / 65536 AS bigint), '.', b / POWER(2, d), '/', b % 100, '/')) v FROM n)
            SELECT v, v.ToString() t FROM p
            """;
        using var connection = Open();
        using var command = Command(connection, Values);
        foreach (var type in Pdu.ClrTextTests.Samples.GroupBy(sample => sample.TypeName))
        {
            command.Parameters.AddWithValue(type.Key, string.Join('|', type.Select(sample => sample.Text)));
        }

        var count = 0;
        using var reader = command.ExecuteReader();
        do
        {
            while (reader.Read())
            {
                var text = reader.GetString(1);
                Assert.Equal(text, reader.GetString(0));
                Assert.Equal(text, reader.GetFieldValue<string>(0));
                Assert.Equal(text, reader.GetTextReader(0).ReadToEnd());
                count++;
            }
        }
        while (reader.NextResult());

        Assert.Equal(6063, count);
    }

    /// <summary>With <c>IRONSQL_LAB_BROWSER=1</c>: SQL Server Browser runs there, in a network of this computer.</summary>
    [SkippableFact]
    public async Task Sql_server_browser_lists_the_instance()
    {
        Skip.If(Environment.GetEnvironmentVariable("IRONSQL_LAB_BROWSER") is null, "IRONSQL_LAB_BROWSER is not set");
        using var connection = Open();
        var name = (string)Command(connection, "SELECT CAST(SERVERPROPERTY('MachineName') AS nvarchar(128))").ExecuteScalar()!;
        var sources = SqlDataSourceEnumerator.Instance.GetDataSources();
        Assert.Contains(sources.Rows.Cast<DataRow>(), row => name.Equals((string)row["ServerName"], StringComparison.OrdinalIgnoreCase));

        var host = connection.DataSource.Split(',', '\\')[0].Replace("tcp:", "", StringComparison.OrdinalIgnoreCase);
        var instances = await SqlServerBrowser.ListInstancesAsync(host, TimeSpan.FromSeconds(3));
        Assert.Contains(instances, found => name.Equals(found.ServerName, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>As written for SqlClient: a context for the parameters of each login, on top of sspi-rs.</summary>
    [SkippableFact]
    public void Logs_in_with_a_provider_written_for_SqlClient()
    {
        var text = Open("Pooling=False;Persist Security Info=True").ConnectionString;
        var provider = new ContextProvider();
        using var connection = new SqlConnection(text) { SspiContextProvider = provider };
        connection.Open();
        Assert.Equal("NTLM", Command(connection, "SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID").ExecuteScalar());
        Assert.Equal(2, provider.Steps);
    }

    [SkippableFact]
    public void Clears_a_pool()
    {
        var first = Spid();
        Assert.Equal(first, Spid());
        using (var connection = Open("Application Name=cleared"))
        {
            SqlConnection.ClearPool(connection);
        }

        // The number of a session may come back: when it logged in does not.
        Assert.NotEqual(first, Spid());

        static object Spid()
        {
            using var connection = Open("Application Name=cleared");
            return Command(connection, "SELECT CONCAT(session_id, ' ', CONVERT(VARCHAR(40), connect_time, 126)) FROM sys.dm_exec_connections WHERE session_id = @@SPID")
                .ExecuteScalar()!;
        }
    }

    [SkippableTheory]
    [InlineData("[dbo].[ironsql.t]]ype]")]
    [InlineData("dbo.[ironsql.t]]ype]")]
    [InlineData("[ironsql.t]]ype]")]
    public void Sends_tables(string typeName)
    {
        using var connection = Open("Pooling=False");
        Command(connection, "USE tempdb").ExecuteNonQuery();
        const string Drop = "DROP TYPE IF EXISTS [dbo].[ironsql.t]]ype]";
        Command(connection, Drop).ExecuteNonQuery();
        Command(connection, "CREATE TYPE [dbo].[ironsql.t]]ype] AS TABLE (id INT, name NVARCHAR(MAX), at DATETIME2, price DECIMAL(10, 3), data VARBINARY(50))")
            .ExecuteNonQuery();
        try
        {
            using var table = new DataTable();
            table.Columns.Add("id", typeof(int));
            table.Columns.Add("name", typeof(string));
            table.Columns.Add("at", typeof(DateTime));
            table.Columns.Add("price", typeof(System.Data.SqlTypes.SqlDecimal));
            table.Columns.Add("data", typeof(byte[]));
            var at = new DateTime(2024, 1, 1).AddTicks(1);
            table.Rows.Add(1, new string('é', 5000), at, new System.Data.SqlTypes.SqlDecimal(1.125m), new byte[] { 1 });
            table.Rows.Add(2, DBNull.Value, DBNull.Value, System.Data.SqlTypes.SqlDecimal.Null, DBNull.Value);
            using var command = Command(connection, "SELECT id, name, at, price, data FROM @t ORDER BY id");
            var parameter = command.Parameters.AddWithValue("@t", table);
            parameter.TypeName = typeName;
            using (var reader = command.ExecuteReader())
            {
                Assert.True(reader.Read());
                Assert.Equal((1, 5000, at, 1.125m), (reader.GetInt32(0), reader.GetString(1).Length, reader.GetDateTime(2), reader.GetDecimal(3)));
                Assert.True(reader.Read());
                Assert.True(reader.IsDBNull(1) && reader.IsDBNull(2) && reader.IsDBNull(3) && reader.IsDBNull(4));
                Assert.False(reader.Read());
            }

            // No value is an empty table.
            parameter.SqlDbType = SqlDbType.Structured;
            parameter.Value = null;
            Assert.Null(command.ExecuteScalar());
            table.Rows.Clear();
            parameter.Value = table;
            Assert.Null(command.ExecuteScalar());
        }
        finally
        {
            Command(connection, Drop).ExecuteNonQuery();
        }
    }

    private static SqlConnection Open(string settings = "") => AdoLiveTests.Open(settings);

    private static SqlCommand Command(SqlConnection connection, string sql, SqlTransaction? transaction = null) =>
        new(sql, connection, transaction);

    private sealed class ContextProvider : SspiContextProvider
    {
        private readonly ConditionalWeakTable<SspiAuthenticationParameters, ISecurityContext> _contexts = [];

        public int Steps { get; private set; }

        protected override bool GenerateContext(
            ReadOnlySpan<byte> incomingBlob, IBufferWriter<byte> outgoingBlobWriter, SspiAuthenticationParameters authParams)
        {
            var context = _contexts.GetValue(authParams, parameters => SspiSecurityContextFactory.Instance.CreateClient(new()
            {
                Package = SecurityPackage.Ntlm,
                Credential = new NetworkCredential(parameters.UserId, parameters.Password),
                TargetName = parameters.Resource,
                Sign = false,
                Encrypt = false,
            }));
            var step = context.StepAsync(incomingBlob.ToArray()).AsTask().GetAwaiter().GetResult();
            outgoingBlobWriter.Write(step.Token.Span);
            Steps++;
            return true;
        }
    }
}
