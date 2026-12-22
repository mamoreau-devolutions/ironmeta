using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Connector;

public class StatementTests
{
    [Theory]
    [InlineData("[master].[sys].[SP_EXECUTESQL]", "sp_executesql")]
    [InlineData("sys.sp_prepare", "sp_prepare")]
    [InlineData("\"dbo\".\"a.b\"", "a.b")]
    [InlineData("[a]]b]", "a]b")]
    [InlineData("dbo.proc;1", "proc")]
    [InlineData("[a]].b]", "a].b")]
    [InlineData("[proc;1];2", "proc;1")]
    [InlineData("", "")]
    [InlineData("dbo.", "")]
    [InlineData("[open", "open")]
    public void Names(string name, string expected) => Assert.Equal(expected, SqlStatement.ProcedureName(name));

    /// <summary>
    /// Names SQL Server runs <c>sp_executesql</c> for (checked on SQL Server 2022): none may pass for a procedure of the
    /// user's.
    /// </summary>
    [Theory]
    [InlineData("Master..Sp_ExecuteSql", typeof(SqlStatement.Sql))]
    [InlineData("[sp_executesql ]", typeof(SqlStatement.Sql))]
    [InlineData("[sys].[sp_executesql  ]", typeof(SqlStatement.Sql))]
    [InlineData("[sp_executesql];1", typeof(SqlStatement.Sql))]
    [InlineData("...sp_executesql", typeof(SqlStatement.Sql))]
    [InlineData("\uFF33p_executesql", typeof(SqlStatement.Sql))]
    [InlineData("sp_execute\u200Dsql", typeof(SqlStatement.Unreadable))]
    [InlineData("sp_e\u00ADxecutesql", typeof(SqlStatement.Unreadable))]
    [InlineData("[sp_\u00E9xecutesql]", typeof(SqlStatement.Unreadable))]
    [InlineData("dbo.my_proc", typeof(SqlStatement.Procedure))]
    [InlineData("dbo.sp_ex\u00E9cution", typeof(SqlStatement.Procedure))]
    [InlineData("\u53D6\u5F97_\u30C6\u30B9", typeof(SqlStatement.Procedure))]
    [InlineData("caf\u00E9", typeof(SqlStatement.Procedure))]
    public void DisguisedSystemProcedures(string name, Type expected)
    {
        var statement = Assert.Single(Of(new RpcCall(name, Positional("DROP TABLE t"))));
        Assert.IsType(expected, statement);
        if (statement is SqlStatement.Sql sql)
        {
            Assert.Equal("DROP TABLE t", sql.Text);
        }
    }

    /// <summary>SQL Server takes the statement by position, whatever the parameters are called.</summary>
    [Fact]
    public void TextGoesByPosition()
    {
        var found = Of(
            new RpcCall(
                ProcId.SpExecuteSql,
                Positional("DROP TABLE t"),
                Positional("@stmt nvarchar(20)"),
                new RpcParam("@stmt", "SELECT 1")),
            new RpcCall(ProcId.SpExecuteSql, new RpcParam("@statement", "DROP TABLE t")),
            new RpcCall(
                ProcId.SpPrepExec,
                Positional(SqlValue.Null),
                Positional("@stmt nvarchar(20)"),
                Positional("DROP TABLE t"),
                new RpcParam("@stmt", "SELECT 1")));
        Assert.Equal(3, found.Count);
        Assert.All(found, statement => Assert.Equal("DROP TABLE t", Assert.IsType<SqlStatement.Sql>(statement).Text));
    }

    [Fact]
    public void BatchesAndCalls()
    {
        Assert.Equal(
            [new SqlStatement.Sql("SELECT 1")],
            SqlStatement.Of(new MessageContent.Batch(new SqlBatch(new AllHeaders(), "SELECT 1"))));
        Assert.Equal(
            [
                new SqlStatement.Sql("SELECT @P1", ProcId.SpExecuteSql),
                new SqlStatement.Prepare("DELETE FROM t", ProcId.SpPrepare),
                new SqlStatement.ExecutePrepared(7, ProcId.SpExecute),
                new SqlStatement.Sql("SELECT 2", ProcId.SpCursorPrepExec),
                new SqlStatement.Procedure("dbo.p"),
                new SqlStatement.Procedure("[dbo].[p]"),
                new SqlStatement.Housekeeping(ProcId.SpUnprepare),
                new SqlStatement.Unreadable(ProcId.SpExecuteSql),
                new SqlStatement.Unreadable(ProcId.SpExecuteSql),
            ],
            Of(
                RpcCall.ExecuteSql("SELECT @P1", 1),
                new RpcCall(
                    "sys.SP_PREPARE",
                    new RpcParam("@handle", SqlValue.Null),
                    new RpcParam("@params", ""),
                    new RpcParam("@stmt", "DELETE FROM t")),
                new RpcCall(ProcId.SpExecute, Positional(7)),
                new RpcCall(
                    ProcId.SpCursorPrepExec,
                    Positional(SqlValue.Null),
                    Positional(SqlValue.Null),
                    Positional(""),
                    Positional("SELECT 2")),
                new RpcCall(ProcId.SpPrepExecRpc, Positional(SqlValue.Null), Positional("dbo.p")),
                new RpcCall("[dbo].[p]"),
                new RpcCall(ProcId.SpUnprepare, Positional(7)),
                new RpcCall(ProcId.SpExecuteSql, Positional(5)),
                new RpcCall(ProcId.SpExecuteSql)));
    }

    /// <summary>What may change data says so, or says that it cannot be read.</summary>
    [Fact]
    public void NothingRunsAsHousekeeping()
    {
        Assert.Equal(
            [
                new SqlStatement.Unreadable(ProcId.SpCursor),
                new SqlStatement.Unreadable(ProcId.SpPrepExecRpc),
                new SqlStatement.Unreadable(ProcId.SpPrepExecRpc),
            ],
            Of(
                new RpcCall(ProcId.SpCursor, Positional(1), Positional(1), Positional(1), Positional("t"), Positional("SET c = 1")),
                new RpcCall(ProcId.SpPrepExecRpc, Positional(SqlValue.Null), Positional("sp_executesql"), Positional("DROP TABLE t")),
                new RpcCall(ProcId.SpPrepExecRpc, Positional(SqlValue.Null), Positional("sys.sp_execute\u200Dsql"))));
    }

    [Fact]
    public void TheFilterFailsClosed()
    {
        var error = new ServerMessage(50000, 1, 16, "denied", "", "", 1);
        var seen = 0;
        var filter = new StatementFilter(statement =>
        {
            seen++;
            return statement is SqlStatement.Unreadable or SqlStatement.Sql { Text: "DROP TABLE t" } ? error : null;
        });
        var message = new TdsMessage(PacketType.Rpc, []);
        Assert.IsType<Verdict.Forward>(Filter(Rpc("sp_executesql", "SELECT 1")));
        Assert.Equal(new Verdict.Deny(error), Filter(Rpc("master.sys.sp_executesql", "DROP TABLE t")));
        Assert.IsType<Verdict.Deny>(Filter(new MessageContent.Other()));
        Assert.Equal(3, seen);
        Assert.IsType<Verdict.Forward>(filter.Filter(Direction.ServerToClient, message, new MessageContent.Response()));
        Assert.Equal(3, seen);

        Verdict Filter(MessageContent content) => filter.Filter(Direction.ClientToServer, message, content);

        static MessageContent Rpc(string name, string sql) => Content(new RpcCall(name, Positional(sql)));
    }

    private static MessageContent.Rpc Content(params RpcCall[] calls) =>
        new(new RpcRequest(new AllHeaders(), calls));

    private static IReadOnlyList<SqlStatement> Of(params RpcCall[] calls) => SqlStatement.Of(Content(calls));

    private static RpcParam Positional(SqlValue value) => new("", value);
}
