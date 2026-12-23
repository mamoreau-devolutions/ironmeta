using System.Data;
using System.Security.Cryptography;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>Bulk inserts into encrypted columns, against a test server that keeps what it gets.</summary>
public sealed class EncryptedBulkTests : IDisposable
{
    private const string Store = "TEST_STORE";
    private const string Path = "key";

    private static readonly byte[] Key = [.. Enumerable.Repeat((byte)0x42, 32)];

    private readonly RSA _master = RSA.Create(2048);
    private readonly List<ServerRequest.BulkLoad> _loads = [];
    private readonly List<string> _statements = [];
    private readonly SqlServer _server;

    public EncryptedBulkTests()
    {
        // The second key is not of any column inserted into: the client is to number the keys itself.
        EncryptionKeyInfo[] keys = [Info(1), Info(2)];
        ColumnMetadata Encrypted(string name, string type, int key, ColumnEncryptionType encryption) =>
            new(name, TypeInfo.FromSqlType("varbinary(81)")!)
            {
                Flags = ColumnFlags.Nullable | ColumnFlags.Encrypted,
                Crypto = new CryptoMetadata(
                    TypeInfo.FromSqlType(type)!,
                    new CipherAlgorithm(CipherAlgorithm.AeadAes256CbcHmacSha256, encryption),
                    ValueNormalization.Version,
                    Ordinal: (ushort)key,
                    Key: keys[key]),
            };

        ColumnMetadata[] columns =
        [
            new("id", TypeInfo.FromSqlType("int")!),
            Encrypted("other", "int", 0, ColumnEncryptionType.Randomized),
            Encrypted("ssn", "varchar(5)", 1, ColumnEncryptionType.Deterministic),
            Encrypted("ratio", "real", 1, ColumnEncryptionType.Randomized),
        ];
        _server = new SqlServer(
            new DelegateHandler((_, query) =>
            {
                _statements.Add(query.Sql);
                return query.Sql.Contains("TOP 0", StringComparison.Ordinal)
                    ? [new Reply.Rows(columns, []) { Keys = keys }]
                    : [new Reply.Done()];
            })
            {
                OnBulkLoad = (_, load) =>
                {
                    _loads.Add(load);
                    return [new Reply.Count((ulong)load.Rows.Count)];
                },
            },
            new SqlServerOptions { Certificate = TestTdsClient.Certificate });
    }

    [Fact]
    public void Encrypts_the_values_of_encrypted_columns()
    {
        using var connection = Open(_master);
        Copy(connection, [1, "abc", 1.5], [2, "abc", 1.5], [3, DBNull.Value, DBNull.Value]);

        var load = Assert.Single(_loads);
        Assert.Contains("INSERT BULK t ([id] int, [ssn] varbinary(81), [ratio] varbinary(81))", _statements);
        Assert.All(load.Columns.Skip(1), column =>
        {
            Assert.Equal(DataType.BigVarBinary, column.Type.Type);
            Assert.Equal(2u, column.Crypto!.Key!.CekId);
            Assert.Equal(0, column.Crypto.Ordinal);
            Assert.Empty(column.Crypto.Key.Values);
        });
        Assert.Equal([1, 2, 3], load.Rows.Select(row => row[0].AsInt()));
        Assert.Equal(load.Rows[0][1].AsBinary(), load.Rows[1][1].AsBinary());
        Assert.NotEqual(load.Rows[0][2].AsBinary(), load.Rows[1][2].AsBinary());
        Assert.True(load.Rows[2][1].IsNull && load.Rows[2][2].IsNull);

        var cells = new CellKey(Key);
        Assert.Equal("abc"u8.ToArray(), cells.Decrypt(load.Rows[0][1].AsBinary()));
        Assert.Equal(BitConverter.GetBytes(1.5f), cells.Decrypt(load.Rows[0][2].AsBinary()));
    }

    /// <summary>Nobody can check them once they are encrypted.</summary>
    [Fact]
    public void Refuses_values_that_do_not_fit()
    {
        using var connection = Open(_master);
        Assert.Contains("ssn", Refused([1, "abcdef", 1.5]).Message, StringComparison.Ordinal);
        Assert.Contains("ratio", Refused([1, "abc", 1e300]).Message, StringComparison.Ordinal);
        Assert.Empty(_loads);
        Copy(connection, [1, "abcde", 1.5]);
        Assert.Single(_loads);

        InvalidOperationException Refused(object[] row) =>
            Assert.Throws<InvalidOperationException>(() => Copy(connection, row));
    }

    [Fact]
    public void Names_the_column_whose_key_is_out_of_reach()
    {
        using var other = RSA.Create(2048);
        using var connection = Open(other);
        var error = Assert.Throws<ColumnEncryptionException>(() => Copy(connection, [1, "abc", 1.5]));
        Assert.Contains("column ssn", error.Message, StringComparison.Ordinal);

        // The server was not asked for anything, and the connection goes on.
        Assert.DoesNotContain(_statements, sql => sql.StartsWith("INSERT BULK", StringComparison.Ordinal));
        using var command = new SqlCommand("next", connection);
        command.ExecuteNonQuery();
        Assert.Equal("next", _statements[^1]);
    }

    public void Dispose()
    {
        _server.DisposeAsync().AsTask().GetAwaiter().GetResult();
        _master.Dispose();
    }

    private static void Copy(SqlConnection connection, params object[][] rows)
    {
        using var table = new DataTable { Locale = System.Globalization.CultureInfo.InvariantCulture };
        table.Columns.Add("id", typeof(int));
        table.Columns.Add("ssn", typeof(string));
        table.Columns.Add("ratio", typeof(double));
        foreach (var row in rows)
        {
            table.Rows.Add(row);
        }

        using var bulk = new SqlBulkCopy(connection) { DestinationTableName = "t" };
        foreach (DataColumn column in table.Columns)
        {
            bulk.ColumnMappings.Add(column.ColumnName, column.ColumnName);
        }

        bulk.WriteToServer(table);
    }

    private EncryptionKeyInfo Info(uint id) =>
        new(1, id, 1, 7, [new EncryptionKeyValue(RsaColumnMasterKey.Encrypt(Path, Key, _master), Store, Path, "RSA_OAEP")]);

    private SqlConnection Open(RSA master)
    {
        var connection = new SqlConnection(
            "Server=tcp:memory;User Id=sa;Password=secret;TrustServerCertificate=True;Pooling=False;Column Encryption Setting=Enabled")
        {
            Options = new ClientOptions
            {
                StreamConnector = new MemoryListener(_server.ServeAsync),
                ColumnEncryption = new ColumnEncryption(new RsaKeyStoreProvider(Store).Add(Path, master)),
            },
        };
        connection.Open();
        return connection;
    }
}
