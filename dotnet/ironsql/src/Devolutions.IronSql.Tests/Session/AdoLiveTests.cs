using System.Data;
using Devolutions.IronSql.Connector;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>The ADO.NET classes against a real SQL Server, set up as for <see cref="LiveTests"/>.</summary>
public sealed class AdoLiveTests
{
    private static SqlConnection Open(string settings = "")
    {
        var login = ((SqlCredentials.Integrated)LiveTests.Lab().Credentials).Options;
        var builder = new SqlConnectionStringBuilder($"Encrypt=True;TrustServerCertificate=True;Integrated Security=True;{settings}")
        {
            DataSource = Environment.GetEnvironmentVariable("IRONSQL_LAB_SERVER")!,
            UserID = login.UserName,
            Password = login.Password,
        };
        var connection = new SqlConnection(builder.ConnectionString);
        connection.Open();
        return connection;
    }

    private static SqlCommand Command(SqlConnection connection, string sql, params (string Name, object Value)[] parameters)
    {
        var command = new SqlCommand(sql, connection);
        foreach (var (name, value) in parameters)
        {
            command.Parameters.AddWithValue(name, value);
        }

        return command;
    }

    [SkippableTheory]
    [InlineData("")]
    [InlineData("MultipleActiveResultSets=True")]
    public void Copies_a_table_and_fills_another(string settings)
    {
        using var connection = Open(settings);
        Command(connection, "CREATE TABLE #t (id INT IDENTITY PRIMARY KEY, name NVARCHAR(50), at DATETIME2, price MONEY, data VARBINARY(MAX))")
            .ExecuteNonQuery();
        var table = new DataTable();
        table.Columns.Add("id", typeof(int));
        table.Columns.Add("name", typeof(string));
        table.Columns.Add("at", typeof(DateTime));
        table.Columns.Add("price", typeof(decimal));
        table.Columns.Add("data", typeof(byte[]));
        for (var i = 1; i <= 1000; i++)
        {
            table.Rows.Add(i * 2, i % 7 == 0 ? DBNull.Value : $"é{i}", new DateTime(2024, 1, 1).AddTicks(i), i / 4m, new byte[i]);
        }

        using (var transaction = connection.BeginTransaction())
        {
            using var copy = new SqlBulkCopy(connection, SqlBulkCopyOptions.KeepIdentity, transaction)
            {
                DestinationTableName = "#t",
                BatchSize = 300,
            };
            copy.WriteToServer(table);
            Assert.Equal(1000, copy.RowsCopied);
            transaction.Commit();
        }

        var read = new DataTable();
        var adapter = new SqlDataAdapter(Command(connection, "SELECT * FROM #t ORDER BY id"));
        adapter.FillSchema(read, SchemaType.Source);
        Assert.Equal("id", Assert.Single(read.PrimaryKey).ColumnName);
        Assert.Equal(1000, adapter.Fill(read));
        for (var i = 0; i < 1000; i++)
        {
            Assert.Equal(table.Rows[i].ItemArray, read.Rows[i].ItemArray);
        }

        table.Rows[0]["name"] = new string('x', 51);
        using var tooLong = new SqlBulkCopy(connection) { DestinationTableName = "#t" };
        Assert.Throws<InvalidOperationException>(() => tooLong.WriteToServer(table));
        Assert.Equal(1000, Command(connection, "SELECT COUNT(*) FROM #t").ExecuteScalar());
    }

    [SkippableFact]
    public void Calls_procedures()
    {
        using var connection = Open();
        Command(connection, "CREATE PROCEDURE #p @a INT, @b INT OUTPUT, @c NVARCHAR(20) OUTPUT AS SET @b = @a * 2; SET @c += N'!'; SELECT 1; RETURN 42")
            .ExecuteNonQuery();
        using var command = new SqlCommand("#p", connection) { CommandType = CommandType.StoredProcedure };
        command.Parameters.AddWithValue("@a", 21);
        command.Parameters.Add("@b", SqlDbType.Int).Direction = ParameterDirection.Output;
        var text = command.Parameters.Add("@c", SqlDbType.NVarChar, 20);
        text.Direction = ParameterDirection.InputOutput;
        text.Value = "hi";
        var result = command.Parameters.Add("@r", SqlDbType.Int);
        result.Direction = ParameterDirection.ReturnValue;
        command.ExecuteNonQuery();
        Assert.Equal((42, "hi!", 42), (command.Parameters["@b"].Value, text.Value, result.Value));
    }

    [SkippableFact]
    public void Rolls_back()
    {
        using var connection = Open();
        Command(connection, "CREATE TABLE #t (a INT)").ExecuteNonQuery();
        using (var transaction = connection.BeginTransaction(IsolationLevel.Serializable))
        {
            var command = Command(connection, "INSERT #t VALUES (@a)", ("@a", 1));
            command.Transaction = transaction;
            Assert.Equal(1, command.ExecuteNonQuery());
            transaction.Save("s");
            command.ExecuteNonQuery();
            transaction.Rollback("s");
            transaction.Commit();
        }

        using (var transaction = connection.BeginTransaction())
        {
            var command = Command(connection, "DELETE #t");
            command.Transaction = transaction;
            Assert.Equal(1, command.ExecuteNonQuery());
        }

        Assert.Equal(1, Command(connection, "SELECT COUNT(*) FROM #t").ExecuteScalar());
    }

    /// <summary>The next user of a pooled connection finds nothing of the one before.</summary>
    [SkippableFact]
    public void The_pool_resets_connections()
    {
        object id;
        using (var connection = Open("Application Name=reset"))
        {
            id = Command(connection, "SELECT @@SPID").ExecuteScalar()!;
            Command(connection, "CREATE TABLE #left (a INT); USE tempdb; BEGIN TRAN").ExecuteNonQuery();
        }

        using var again = Open("Application Name=reset");
        Assert.Equal(id, Command(again, "SELECT @@SPID").ExecuteScalar());
        Assert.Equal("master", again.Database);
        Assert.Equal("0", Command(again, "SELECT CONCAT(OBJECT_ID('tempdb..#left'), @@TRANCOUNT)").ExecuteScalar());
    }

    [SkippableFact]
    public void Lists_databases()
    {
        using var connection = Open();
        var databases = connection.GetSchema("Databases");
        Assert.Contains("master", databases.AsEnumerable().Select(row => row.Field<string>("database_name")));
    }

    [SkippableTheory]
    [InlineData("")]
    [InlineData("MultipleActiveResultSets=True")]
    public void A_cancelled_reader_fails(string settings)
    {
        using var connection = Open(settings);
        using var command = Command(connection, "SELECT TOP 1000000 a.object_id FROM sys.all_objects a, sys.all_objects b");
        using (var reader = command.ExecuteReader())
        {
            Assert.True(reader.Read());
            command.Cancel();
            var error = Assert.Throws<SqlException>(() =>
            {
                while (reader.Read())
                {
                }
            });
            Assert.Equal(0, error.Number);
        }

        Assert.Equal(1, Command(connection, "SELECT 1").ExecuteScalar());
    }
}
