using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Pdu;

public class RequestTests
{
    private static readonly TypeInfo Int = ValueEncoder.InferType(0);

    [Fact]
    public void TransactionDescriptorOnly()
    {
        var writer = new WireWriter();
        new AllHeaders().Encode(writer);

        // The ALL_HEADERS of the SQL batch of [MS-TDS] 4.6.
        Assert.Equal(
            [0x16, 0, 0, 0, 0x12, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
            writer.ToArray());
    }

    [Fact]
    public void AllHeadersRoundTrip()
    {
        var headers = new AllHeaders(
            0x0102_0304_0506_0708,
            3,
            new QueryNotification("id", "service=x", 60_000),
            new TraceActivity(Guid.NewGuid(), 9));
        var writer = new WireWriter();
        headers.Encode(writer);
        writer.WriteByte(0xAB);
        var reader = new TdsReader(writer.WrittenSpan);
        Assert.Equal(headers, AllHeaders.Decode(ref reader));
        Assert.Equal(1, reader.Remaining);
    }

    [Theory]
    [InlineData(32_767, 32_767, true)]
    [InlineData(32_768, 1, false)]
    [InlineData(1, 32_768, false)]
    public void OversizedNotificationFieldsAreRefused(int id, int deployment, bool fits)
    {
        var headers = new AllHeaders(
            QueryNotification: new QueryNotification(new string('i', id), new string('d', deployment)));
        var writer = new WireWriter();
        if (!fits)
        {
            Assert.Throws<EncodeException>(() => headers.Encode(writer));
            return;
        }

        headers.Encode(writer);
        var reader = new TdsReader(writer.WrittenSpan);
        Assert.Equal(headers, AllHeaders.Decode(ref reader));
    }

    [Fact]
    public void TheTransactionDescriptorIsMandatory()
    {
        Assert.Throws<WireFormatException>(() => SqlBatch.Decode([4, 0, 0, 0]));
        Assert.Throws<WireFormatException>(() => SqlBatch.Decode([3, 0, 0, 0]));
    }

    [Fact]
    public void SqlBatchRoundTrips()
    {
        var batch = new SqlBatch(new AllHeaders(5), "SELECT N'été'");
        Assert.Equal(batch, SqlBatch.Decode(batch.Encode()));
    }

    [Fact]
    public void TransactionManagerRequestsRoundTrip()
    {
        TmRequest[] requests =
        [
            new TmRequest.Begin(TdsIsolationLevel.Serializable, "t1"),
            new TmRequest.Commit("", new BeginAfter(TdsIsolationLevel.Snapshot, "next")),
            new TmRequest.Rollback("sp"),
            new TmRequest.Save("sp"),
            new TmRequest.Promote(),
            new TmRequest.GetDtcAddress(),
        ];
        foreach (var request in requests)
        {
            var message = new TransactionManagerRequest(new AllHeaders(42), request);
            Assert.Equal(message, TransactionManagerRequest.Decode(message.Encode()));
        }
    }

    [Fact]
    public void ExecuteSqlBytes()
    {
        var bytes = new RpcRequest(new AllHeaders(), [RpcCall.ExecuteSql("select @P1", 5)]).Encode();

        // After ALL_HEADERS: 0xFFFF, the number of the procedure, the options.
        Assert.Equal([0xFF, 0xFF, 0x0A, 0, 0, 0], bytes[22..28]);

        // The last parameter: "@P1", status 0, INTN(4), 5.
        Assert.Equal([3, (byte)'@', 0, (byte)'P', 0, (byte)'1', 0, 0, 0x26, 4, 4, 5, 0, 0, 0], bytes[^15..]);
    }

    [Fact]
    public void Declarations()
    {
        var call = RpcCall.ExecuteSql("SELECT @P1, @P2", 1, "abc");
        Assert.Equal(4, call.Parameters.Count);
        Assert.Equal("@P1 int, @P2 nvarchar(4000)", Text(call.Parameters[1]));

        var typed = new ParamValue.Scalar("123-45-6789", TypeInfo.FromSqlType("nvarchar(11)")!);
        Assert.Equal(
            "@a nvarchar(11), @b bigint OUTPUT, @c [dbo].[Ids] READONLY",
            RpcCall.Declare(
            [
                new RpcParam("@a", typed),
                new RpcParam("@b", 2L, ParamStatus.ByRef),
                new RpcParam("@c", new ParamValue.Table(new TableValuedParameter("Ids", []) { Schema = "dbo" })),
            ]));
    }

    [Fact]
    public void BatchedCallsRoundTrip()
    {
        var table = new TableValuedParameter("Ids", [new TvpColumn(Int), new TvpColumn(Int, IsDefault: true)])
        {
            Schema = "dbo",
            Order = [new TvpOrder(1, Ascending: true, Descending: false, Unique: true)],
            Rows = [[1, SqlValue.Null], [SqlValue.Null, SqlValue.Null]],
        };
        var cipher = new ParamCipherInfo(Int, new CipherAlgorithm(2, ColumnEncryptionType.Randomized), 1, 2, 3, 4, 1);
        var first = new RpcCall(ProcId.SpExecuteSql, new RpcParam("@P1", 5, ParamStatus.ByRef));
        var second = new RpcCall(
            "dbo.proc",
            new RpcParam("@x", SqlValue.Null),
            new RpcParam("@ids", new ParamValue.Table(table)),
            new RpcParam("@secret", new ParamValue.Encrypted([1, 2, 3], cipher)),
            new RpcParam("@none", new ParamValue.Encrypted(null, cipher)))
        {
            Options = RpcOptions.WithRecompile,
        };
        var bytes = new RpcRequest(new AllHeaders(9), [first, second]).Encode();
        var decoded = RpcRequest.Decode(bytes);

        Assert.Equal(new AllHeaders(9), decoded.Headers);
        Assert.Equal(2, decoded.Calls.Count);
        Assert.Equal(ProcId.SpExecuteSql, decoded.Calls[0].Id);
        Assert.Equal(first.Parameters, decoded.Calls[0].Parameters);
        Assert.Equal("dbo.proc", decoded.Calls[1].Name);
        Assert.Equal(RpcOptions.WithRecompile, decoded.Calls[1].Options);
        var rows = Assert.IsType<ParamValue.Table>(decoded.Calls[1].Parameters[1].Value).Value.Rows;
        Assert.Equal([[1, SqlValue.Null], [SqlValue.Null, SqlValue.Null]], rows);
        var secret = Assert.IsType<ParamValue.Encrypted>(decoded.Calls[1].Parameters[2].Value);
        Assert.Equal([1, 2, 3], secret.Ciphertext);
        Assert.Equal(cipher, secret.Cipher);
        Assert.Null(Assert.IsType<ParamValue.Encrypted>(decoded.Calls[1].Parameters[3].Value).Ciphertext);
        Assert.Equal(bytes, decoded.Encode());

        for (var length = 0; length < bytes.Length; length++)
        {
            try
            {
                RpcRequest.Decode(bytes.AsSpan(0, length));
            }
            catch (WireFormatException)
            {
                // Some prefixes are complete requests; the others fail with this, and nothing else.
            }
        }
    }

    /// <summary>A call that is not to run is still one, and does not hide the next.</summary>
    [Fact]
    public void SkippedCallsSeparateToo()
    {
        var calls = new[] { new RpcCall("a", new RpcParam("", 1)) { IsSkipped = true }, new RpcCall("b"), new RpcCall("c") };
        var bytes = new RpcRequest(new AllHeaders(), calls).Encode();
        var decoded = RpcRequest.Decode(bytes);
        Assert.Equal([("a", true), ("b", false), ("c", false)], decoded.Calls.Select(call => (call.Name!, call.IsSkipped)));
        Assert.Equal(bytes, decoded.Encode());

        // A separator that nothing follows means nothing.
        Assert.Equal(3, RpcRequest.Decode([.. bytes, 0xFF]).Calls.Count);
    }

    /// <summary>A UDT has names only in a request. Read as that of a column, it would swallow what follows.</summary>
    [Fact]
    public void UserDefinedTypesRoundTrip()
    {
        var type = new TypeInfo(DataType.Udt, TypeLength.Plp) { Udt = new UdtInfo("db", "sys", "hierarchyid") };
        var table = new TableValuedParameter("t", [new TvpColumn(type)]) { Rows = [[SqlValue.Udt([1, 2])]] };
        var request = new RpcRequest(
            new AllHeaders(),
            [
                new RpcCall(
                    "p",
                    new RpcParam("@a", new ParamValue.Scalar(SqlValue.Null, type)),
                    new RpcParam("@b", new ParamValue.Table(table))),
                new RpcCall("q"),
            ]);
        var bytes = request.Encode();
        var decoded = RpcRequest.Decode(bytes);
        Assert.Equal(["p", "q"], decoded.Calls.Select(call => call.Name));
        Assert.Equal(type, Assert.IsType<ParamValue.Scalar>(decoded.Calls[0].Parameters[0].Value).Type);
        Assert.Equal(bytes, decoded.Encode());
    }

    [Fact]
    public void TooManyParametersAreRefused()
    {
        static byte[] Request(int count) =>
            new RpcRequest(new AllHeaders(), [new RpcCall("p", Enumerable.Repeat(new RpcParam("", 1), count).ToArray())]).Encode();

        Assert.Equal(2100, RpcRequest.Decode(Request(2100)).Calls[0].Parameters.Count);
        Assert.Throws<WireFormatException>(() => RpcRequest.Decode(Request(2101)));
    }

    /// <summary>Nothing in the headers stays unread: a filter would not know of it.</summary>
    [Fact]
    public void HeadersHideNothing()
    {
        static void Decode(string headers)
        {
            var body = Convert.FromHexString(headers);
            var reader = new TdsReader([(byte)(body.Length + 4), 0, 0, 0, .. body]);
            AllHeaders.Decode(ref reader);
        }

        const string Transaction = "12000000" + "0200" + "0000000000000000" + "01000000";
        const string Notification = "0C000000" + "0100" + "0000" + "0000" + "0000";
        Decode(Transaction);
        Assert.Throws<WireFormatException>(() => Decode("14000000" + Transaction[8..] + "2F2A"));
        Assert.Throws<WireFormatException>(() => Decode(Transaction + Transaction));
        Assert.Throws<WireFormatException>(() => Decode(Transaction + Notification));
    }

    /// <summary>
    /// Columns sent as their default take no bytes in the rows: a small message must not become a huge table.
    /// </summary>
    [Fact]
    public void DefaultColumnsDoNotMultiplyMemory()
    {
        static byte[] Request(int tables, int columns, int rows)
        {
            var table = new TableValuedParameter(
                "dbo.T",
                Enumerable.Repeat(new TvpColumn(Int, IsDefault: true), columns).ToArray())
            {
                Rows = Enumerable.Repeat(new SqlValue[columns], rows).ToArray(),
            };
            var parameters = Enumerable.Repeat(new RpcParam("", new ParamValue.Table(table)), tables).ToArray();
            return new RpcRequest(new AllHeaders(), [new RpcCall("p", parameters)]).Encode();
        }

        // An identity column of many rows, as clients send it.
        RpcRequest.Decode(Request(1, 1, 100_000));

        // In one table, or spread over several.
        Assert.Throws<WireFormatException>(() => RpcRequest.Decode(Request(1, 1024, 5_000)));
        Assert.Throws<WireFormatException>(() => RpcRequest.Decode(Request(10, 1024, 500)));

        // 1,024 columns at most: the count comes after the name of the type.
        var bytes = Request(1, 1024, 1);
        ReadOnlySpan<byte> pattern = [(byte)'T', 0, 0x00, 0x04];
        var count = bytes.AsSpan().IndexOf(pattern) + 2;
        bytes[count] = 1;
        var error = Assert.Throws<WireFormatException>(() => RpcRequest.Decode(bytes));
        Assert.Contains("1025 columns", error.Message);
    }

    /// <summary>65,535 columns would mean a NULL table.</summary>
    [Theory]
    [InlineData(1024, 1024, true)]
    [InlineData(1025, 0, false)]
    [InlineData(65_535, 0, false)]
    [InlineData(1, 65_536, false)]
    public void TableCountsOutOfRangeAreRefused(int columns, int order, bool fits)
    {
        var table = new TableValuedParameter("t", Enumerable.Repeat(new TvpColumn(Int), columns).ToArray())
        {
            Order = Enumerable.Repeat(new TvpOrder(1, true, false, false), order).ToArray(),
        };
        var error = Record.Exception(() => table.Encode(new WireWriter()));
        Assert.Equal(fits, error is null);
        Assert.True(error is null or EncodeException);
    }

    private static string Text(RpcParam parameter) => ((ParamValue.Scalar)parameter.Value).Value.AsString();
}
