using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Server;

public class ResponseWriterTests
{
    [Fact]
    public void DoneFlagsOfABatch()
    {
        var writer = new ResponseWriter(ResponseScope.Batch);
        writer.Write(Reply.Scalar("n", 1));
        writer.Write(new Reply.Error(208, "Invalid object name 'x'."));
        writer.Write(new Reply.Count(3));
        writer.EndBatch();
        Assert.Equal(
            [DoneStatus.More | DoneStatus.Count, DoneStatus.Error | DoneStatus.Count],
            Statuses(writer.Take()));
    }

    [Fact]
    public void ErrorAfterTheLastStatementAddsADone()
    {
        var writer = new ResponseWriter(ResponseScope.Batch);
        writer.Write(new Reply.Done());
        writer.Write(new Reply.Error(50000, "late"));
        writer.EndBatch();
        Assert.Equal([DoneStatus.More, DoneStatus.Error], Statuses(writer.Take()));
        Assert.False(writer.IsFatal);
        writer.Write(new Reply.Error(Reply.CreateMessage(21, 20, "fatal")));
        Assert.True(writer.IsFatal);
    }

    [Fact]
    public void ProcedureCalls()
    {
        var writer = new ResponseWriter(ResponseScope.Procedure);
        writer.Write(Reply.Scalar("n", 1));
        writer.Write(new Reply.ReturnStatus(0));
        writer.EndCall(isLast: true);
        var tokens = TestTdsClient.Decode(writer.Take());
        Assert.Equal(DoneKind.InProcedure, Assert.IsType<DoneToken>(tokens[2]).Kind);
        Assert.Equal(new ReturnStatusToken(0), tokens[3]);
        var last = Assert.IsType<DoneToken>(tokens[4]);
        Assert.Equal((DoneKind.Procedure, true), (last.Kind, last.IsFinal));
    }

    [Fact]
    public void WholePacketsKeepTheLastDone()
    {
        var writer = new ResponseWriter(ResponseScope.Batch);
        writer.Write(Reply.Scalar("n", new string('x', 100)));
        var first = writer.TakeWholePackets(64);
        Assert.NotEmpty(first);
        Assert.Equal(0, first.Length % 64);
        writer.EndBatch();
        Assert.Equal([DoneStatus.Count], Statuses([.. first, .. writer.Take()]));
    }

    [Fact]
    public void SessionStateComesBeforeTheLastDone()
    {
        var state = new SessionStateToken(0, true, [new(1, [2])]);
        var writer = new ResponseWriter(ResponseScope.Batch);
        writer.Write(new Reply.Count(1));
        writer.WriteSessionState(state);
        writer.EndBatch();
        var tokens = TestTdsClient.Decode(writer.Take());
        Assert.IsType<SessionStateToken>(tokens[0]);
        Assert.Equal(DoneStatus.Count, Assert.IsType<DoneToken>(tokens[1]).Status);
        Assert.Equal(2, tokens.Count);
    }

    [Fact]
    public void EncryptedColumnsNeedColumnEncryption()
    {
        var key = new EncryptionKeyInfo(1, 1, 1, 0, []);
        var rows = new Reply.Rows([new ColumnMetadata("n", ValueEncoder.InferType(1))], []) { Keys = [key] };
        Assert.Throws<InvalidOperationException>(() => new ResponseWriter(ResponseScope.Batch).Write(rows));
    }

    private static DoneStatus[] Statuses(byte[] tokens) =>
        TestTdsClient.Decode(tokens).OfType<DoneToken>().Select(done => done.Status).ToArray();
}
