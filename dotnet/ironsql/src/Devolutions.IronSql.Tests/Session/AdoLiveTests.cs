using System.Data;
using System.Security.Cryptography;
using Devolutions.IronSql.Connector;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>The ADO.NET classes against a real SQL Server, set up as for <see cref="LiveTests"/>.</summary>
public sealed class AdoLiveTests
{
    internal static SqlConnection Open(string settings = "", ClientOptions? options = null)
    {
        var login = ((SqlCredentials.Integrated)LiveTests.Lab().Credentials).Options;
        var builder = new SqlConnectionStringBuilder($"Encrypt=True;TrustServerCertificate=True;Integrated Security=True;{settings}")
        {
            DataSource = Environment.GetEnvironmentVariable("IRONSQL_LAB_SERVER")!,
            UserID = login.UserName,
            Password = login.Password,
        };
        var connection = new SqlConnection(builder.ConnectionString) { Options = options ?? new() };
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

    [SkippableFact]
    public void Lists_tables_and_their_columns_within_a_transaction()
    {
        using var connection = Open("Database=tempdb");
        using var transaction = connection.BeginTransaction();
        using var create = Command(connection, "CREATE TABLE dbo.ironsql_schema_test (id INT NOT NULL, name NVARCHAR(50))");
        create.Transaction = transaction;
        create.ExecuteNonQuery();
        string?[] table = [null, "dbo", "ironsql_schema_test"];
        Assert.Equal("BASE TABLE", Assert.Single(connection.GetSchema("tables", table).AsEnumerable())["TABLE_TYPE"]);
        Assert.Equal(
            ["id", "name"],
            connection.GetSchema("Columns", table).AsEnumerable().Select(row => row.Field<string>("COLUMN_NAME")));
    }

    /// <summary>The changes of a table go back with the commands of the adapter, and what the server makes comes back.</summary>
    [SkippableTheory]
    [InlineData("")]
    [InlineData("MultipleActiveResultSets=True")]
    public void An_adapter_sends_changes(string settings)
    {
        using var connection = Open(settings);
        Command(connection, "CREATE TABLE #t (id INT IDENTITY PRIMARY KEY, name NVARCHAR(50)); INSERT #t VALUES ('a'), ('b'), ('c')")
            .ExecuteNonQuery();
        using var transaction = connection.BeginTransaction();
        SqlCommand Changes(string sql, params (string Name, DataRowVersion Version)[] parameters)
        {
            var command = new SqlCommand(sql, connection, transaction);
            foreach (var (name, version) in parameters)
            {
                var parameter = command.Parameters.Add($"@{name}{version}", name == "id" ? SqlDbType.Int : SqlDbType.NVarChar, 50, name);
                parameter.SourceVersion = version;
            }

            return command;
        }

        using var original = new SqlDataAdapter
        {
            SelectCommand = Changes("SELECT * FROM #t ORDER BY id"),
            InsertCommand = Changes(
                "INSERT #t VALUES (@nameCurrent); SELECT CAST(SCOPE_IDENTITY() AS INT) AS id", ("name", DataRowVersion.Current)),
            UpdateCommand = Changes(
                "UPDATE #t SET name = @nameCurrent WHERE id = @idOriginal AND name = @nameOriginal",
                ("name", DataRowVersion.Current),
                ("id", DataRowVersion.Original),
                ("name", DataRowVersion.Original)),
            DeleteCommand = Changes("DELETE #t WHERE id = @idOriginal", ("id", DataRowVersion.Original)),
            MissingSchemaAction = MissingSchemaAction.AddWithKey,
        };
        using var adapter = (SqlDataAdapter)((ICloneable)original).Clone();
        var events = new List<string>();
        adapter.RowUpdating += (_, e) => events.Add($"{e.StatementType}");
        adapter.RowUpdated += (_, e) => events.Add($"{e.StatementType} {e.RecordsAffected}");

        using var set = new DataSet();
        Assert.Equal(3, adapter.Fill(set, "t"));
        var table = set.Tables["t"]!;
        Assert.Equal("id", Assert.Single(table.PrimaryKey).ColumnName);
        table.Columns["id"]!.ReadOnly = false;
        table.Rows[0]["name"] = "A";
        table.Rows[1].Delete();
        table.Rows.Add(null, "d");
        Assert.Equal(3, adapter.Update(set, "t"));
        Assert.Equal(["Update", "Update 1", "Delete", "Delete 1", "Insert", "Insert 1"], events);
        Assert.False(set.HasChanges());
        Assert.Equal(4, table.Rows[^1]["id"]);

        // Somebody else changed the row.
        Changes("UPDATE #t SET name = 'other' WHERE id = 1").ExecuteNonQuery();
        table.Rows[0]["name"] = "B";
        Assert.Throws<DBConcurrencyException>(() => adapter.Update(table));
        transaction.Commit();
        Assert.Equal("other,c,d", Command(connection, "SELECT STRING_AGG(name, ',') WITHIN GROUP (ORDER BY id) FROM #t").ExecuteScalar());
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

    /// <summary>Always Encrypted, in a database of its own: made, then removed.</summary>
    [SkippableFact]
    public void Encrypts_columns()
    {
        const string Database = "ironsql_ae_cs_test";
        const string Store = "MSSQL_CERTIFICATE_STORE";
        const string Path = "CurrentUser/My/0123456789ABCDEF0123456789ABCDEF01234567";
        using var master = RSA.Create(2048);
        var key = new byte[32];
        Array.Fill(key, (byte)0x42);
        var encryptedKey = Convert.ToHexString(RsaColumnMasterKey.Encrypt(Path, key, master));

        using var admin = Open("Pooling=False");
        const string Drop =
            $"USE master; IF DB_ID('{Database}') IS NOT NULL BEGIN ALTER DATABASE {Database} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; "
            + $"DROP DATABASE {Database}; END";
        Command(admin, Drop).ExecuteNonQuery();
        Command(admin, $"CREATE DATABASE {Database}").ExecuteNonQuery();
        try
        {
            admin.ChangeDatabase(Database);
            static string Encrypted(string type) =>
                $"ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = k, ENCRYPTION_TYPE = {type}, ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256')";
            foreach (var statement in new[]
            {
                $"CREATE COLUMN MASTER KEY m WITH (KEY_STORE_PROVIDER_NAME = '{Store}', KEY_PATH = '{Path}')",
                $"CREATE COLUMN ENCRYPTION KEY k WITH VALUES (COLUMN_MASTER_KEY = m, ALGORITHM = 'RSA_OAEP', ENCRYPTED_VALUE = 0x{encryptedKey})",
                $"""
                CREATE TABLE dbo.People (id int NOT NULL,
                    ssn nvarchar(11) COLLATE Latin1_General_BIN2 {Encrypted("DETERMINISTIC")},
                    salary money {Encrypted("RANDOMIZED")},
                    score decimal(10, 2) {Encrypted("RANDOMIZED")},
                    born date {Encrypted("RANDOMIZED")},
                    active bit {Encrypted("RANDOMIZED")},
                    note nvarchar(max) {Encrypted("RANDOMIZED")})
                """,
                "CREATE PROCEDURE dbo.FindSsn @id int, @ssn nvarchar(11) OUTPUT AS SELECT @ssn = ssn FROM dbo.People WHERE id = @id",
            })
            {
                Command(admin, statement).ExecuteNonQuery();
            }

            var options = new ClientOptions
            {
                ColumnEncryption = new ColumnEncryption(
                    new RsaKeyStoreProvider(Store).Add(Path, master)),
            };
            using var connection = Open($"Column Encryption Setting=Enabled;Pooling=False;Database={Database}", options);
            using var insert = Command(
                connection, "INSERT INTO dbo.People VALUES (@id, @ssn, @salary, @score, @born, @active, @note)");
            insert.Parameters.Add("@id", SqlDbType.Int);
            insert.Parameters.Add("@ssn", SqlDbType.NVarChar, 11);
            insert.Parameters.Add("@salary", SqlDbType.Money);
            insert.Parameters.Add(new SqlParameter("@score", SqlDbType.Decimal) { Precision = 10, Scale = 2 });
            insert.Parameters.Add("@born", SqlDbType.Date);
            insert.Parameters.Add("@active", SqlDbType.Bit);
            insert.Parameters.Add("@note", SqlDbType.NVarChar, -1);
            object[][] people =
            [
                [1, "123-45-6789", 12.34m, 1234.56m, new DateTime(1990, 5, 17), true, new string('n', 10_000)],
                [2, "987-65-4321", -0.01m, -99.99m, new DateTime(2001, 12, 31), false, ""],
                [3, "000-00-0000", DBNull.Value, DBNull.Value, DBNull.Value, DBNull.Value, DBNull.Value],
            ];
            foreach (var person in people)
            {
                for (var i = 0; i < person.Length; i++)
                {
                    insert.Parameters[i].Value = person[i];
                }

                Assert.Equal(1, insert.ExecuteNonQuery());
            }

            using (var reader = Command(connection, "SELECT * FROM dbo.People ORDER BY id").ExecuteReader())
            {
                foreach (var person in people)
                {
                    Assert.True(reader.Read());
                    var values = new object[reader.FieldCount];
                    reader.GetValues(values);
                    Assert.Equal(person, values);
                }
            }

            // Rows that cannot be decrypted do not keep the connection from the next command.
            using var other = RSA.Create(2048);
            var wrongKey = new ClientOptions
            {
                ColumnEncryption = new ColumnEncryption(new RsaKeyStoreProvider(Store).Add(Path, other)),
            };
            using (var stranger = Open($"Column Encryption Setting=Enabled;Pooling=False;Database={Database}", wrongKey))
            {
                Assert.Throws<ColumnEncryptionException>(() => Command(stranger, "SELECT * FROM dbo.People").ExecuteReader());
                Assert.Equal(3, Command(stranger, "SELECT COUNT(*) FROM dbo.People").ExecuteScalar());
            }

            // The server compares what is encrypted.
            using var find = Command(connection, "SELECT id FROM dbo.People WHERE ssn = @ssn");
            find.Parameters.Add("@ssn", SqlDbType.NVarChar, 11).Value = "987-65-4321";
            Assert.Equal(2, find.ExecuteScalar());

            using var procedure = Command(connection, "dbo.FindSsn", ("@id", 1));
            procedure.CommandType = CommandType.StoredProcedure;
            var ssn = procedure.Parameters.Add("@ssn", SqlDbType.NVarChar, 11);
            ssn.Direction = ParameterDirection.Output;
            procedure.ExecuteNonQuery();
            Assert.Equal("123-45-6789", ssn.Value);

            // Rows go in bulk to other tables, too.
            Command(connection, "CREATE TABLE #plain (id int, name nvarchar(20))").ExecuteNonQuery();
            using var rows = new DataTable { Locale = System.Globalization.CultureInfo.InvariantCulture };
            rows.Columns.Add("id", typeof(int));
            rows.Columns.Add("name", typeof(string));
            rows.Rows.Add(7, "seven");
            using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "#plain" };
            bulk.WriteToServer(rows);
            Assert.Equal("seven", Command(connection, "SELECT name FROM #plain WHERE id = 7").ExecuteScalar());

            // And to encrypted columns, unless the key is out of reach. NULL is NULL in clear, too.
            bulk.DestinationTableName = "dbo.People";
            bulk.ColumnMappings.Add("id", "id");
            bulk.ColumnMappings.Add("name", "ssn");
            bulk.WriteToServer(rows);
            using (var stranger = Open($"Column Encryption Setting=Enabled;Pooling=False;Database={Database}", wrongKey))
            {
                using var refused = new SqlBulkCopy(stranger) { DestinationTableName = "dbo.People" };
                refused.ColumnMappings.Add("id", "id");
                refused.ColumnMappings.Add("name", "ssn");
                var error = Assert.Throws<ColumnEncryptionException>(() => refused.WriteToServer(rows));
                Assert.Contains("column ssn", error.Message, StringComparison.Ordinal);
                Assert.Equal(4, Command(stranger, "SELECT COUNT(*) FROM dbo.People").ExecuteScalar());
            }

            CopiesEveryEncryptedType(admin, connection);

            // It is encrypted for a connection that does not ask.
            var stored = Assert.IsType<byte[]>(Command(admin, "SELECT ssn FROM dbo.People WHERE id = 1").ExecuteScalar());
            Assert.True(stored.Length >= 65);
        }
        finally
        {
            Command(admin, Drop).ExecuteNonQuery();
        }
    }

    /// <summary>A table with a column of each type, encrypted both ways, copied in bulk and read back.</summary>
    private static void CopiesEveryEncryptedType(SqlConnection admin, SqlConnection connection)
    {
        (string Type, object Value)[] cells =
        [
            ("bit", true), ("tinyint", (byte)200), ("smallint", (short)-300), ("int", -123_456),
            ("bigint", 9_007_199_254_740_993), ("real", -1.5f), ("float", 3.25), ("smallmoney", -2.5m), ("money", 12.3456m),
            ("decimal(10,2)", -1234.56m), ("numeric(38,6)", 123.456789m), ("date", new DateTime(2024, 2, 29)),
            ("time(3)", new TimeSpan(0, 1, 2, 3, 456)), ("datetime2(7)", new DateTime(2024, 2, 29, 13, 45, 30, 123)),
            ("datetimeoffset(2)", new DateTimeOffset(2024, 2, 29, 13, 45, 30, TimeSpan.FromHours(-5))),
            ("datetime", new DateTime(2024, 2, 29, 13, 45, 30, 123)), ("smalldatetime", new DateTime(2024, 2, 29, 13, 45, 0)),
            ("uniqueidentifier", Guid.Parse("6F9619FF-8B86-D011-B42D-00C04FC964FF")),
            ("char(5) COLLATE Latin1_General_BIN2", "é    "), ("varchar(20) COLLATE Latin1_General_BIN2", "café"),
            ("varchar(20) COLLATE Cyrillic_General_BIN2", "мир"), ("nchar(5) COLLATE Latin1_General_BIN2", "мир  "),
            ("nvarchar(max) COLLATE Latin1_General_BIN2", new string('м', 20_000)),
            ("binary(4)", new byte[] { 1, 2, 0, 0 }), ("varbinary(10)", new byte[] { 0xDE, 0xAD }),
            ("varbinary(max)", new byte[30_000]),
        ];
        var columns = cells.SelectMany((cell, i) => new[] { "DETERMINISTIC", "RANDOMIZED" }.Select(type =>
            $"{type[0]}{i} {cell.Type} ENCRYPTED WITH (COLUMN_ENCRYPTION_KEY = k, ENCRYPTION_TYPE = {type}, "
            + "ALGORITHM = 'AEAD_AES_256_CBC_HMAC_SHA_256') NULL"));
        Command(admin, $"CREATE TABLE dbo.AllTypes (id int NOT NULL, {string.Join(", ", columns)})").ExecuteNonQuery();

        using var table = new DataTable { Locale = System.Globalization.CultureInfo.InvariantCulture };
        table.Columns.Add("id", typeof(int));
        object[] full = [1, .. cells.SelectMany(cell => new[] { cell.Value, cell.Value })];
        for (var i = 1; i < full.Length; i++)
        {
            table.Columns.Add($"c{i}", full[i].GetType());
        }

        table.Rows.Add(full);
        table.Rows.Add([2, .. Enumerable.Repeat<object>(DBNull.Value, full.Length - 1)]);
        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "dbo.AllTypes" };
        bulk.WriteToServer(table);
        using var reader = Command(connection, "SELECT * FROM dbo.AllTypes ORDER BY id").ExecuteReader();
        foreach (DataRow row in table.Rows)
        {
            Assert.True(reader.Read());
            var values = new object[reader.FieldCount];
            reader.GetValues(values);
            Assert.Equal(row.ItemArray, values);
        }
    }
}
