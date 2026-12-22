using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Connector;

public class SmpSessionTests
{
    [Fact]
    public void SendWindow()
    {
        var session = SmpSession.Open(1, out var syn);
        Assert.Equal(new SmpHeader(SmpKind.Syn, 1, 16, 0, 4), syn);
        for (var expected = 1u; expected <= 4; expected++)
        {
            Assert.Equal(expected, session.Data(10).Sequence);
        }

        Assert.False(session.CanSend);
        Assert.Throws<InvalidOperationException>(() => session.Data(10));
        Assert.Equal(SmpEvent.Ack, session.Receive(Header(SmpKind.Ack, 0, 6)));
        Assert.Equal(new SmpHeader(SmpKind.Data, 1, 26, 5, 4), session.Data(10));
    }

    [Fact]
    public void ReceiveWindowAndAcks()
    {
        var session = Full();
        Assert.Throws<SqlProtocolException>(() => Full().Receive(Header(SmpKind.Data, 5, 4)));
        Assert.Null(session.Consumed());
        Assert.Null(session.Consumed());
        Assert.Equal(new SmpHeader(SmpKind.Ack, 1, 16, 0, 7), session.Consumed());
        Assert.Equal(SmpEvent.Data, session.Receive(Header(SmpKind.Data, 5, 4)));

        static SmpSession Full()
        {
            var session = SmpSession.Open(1, out _);
            for (var sequence = 1u; sequence <= 4; sequence++)
            {
                Assert.Equal(SmpEvent.Data, session.Receive(Header(SmpKind.Data, sequence, 4)));
            }

            return session;
        }
    }

    [Theory]
    [InlineData(SmpKind.Data, 1, 2, 4)] // Out of order.
    [InlineData(SmpKind.Ack, 1, 0, 3)] // A shrinking window.
    [InlineData(SmpKind.Syn, 1, 0, 4)]
    [InlineData(SmpKind.Ack, 2, 0, 4)] // Another session.
    public void Violations(SmpKind kind, ushort id, uint sequence, uint window)
    {
        var session = SmpSession.Open(1, out _);
        Assert.Throws<SqlProtocolException>(() => session.Receive(Header(kind, sequence, window, id)));
    }

    [Fact]
    public void Closing()
    {
        // This side first.
        var session = SmpSession.Open(1, out _);
        Assert.Equal(SmpKind.Fin, session.Close()?.Kind);
        Assert.Null(session.Close());
        Assert.Equal(SmpEvent.Ignored, session.Receive(Header(SmpKind.Data, 1, 4)));
        Assert.Equal(SmpEvent.Fin, session.Receive(Header(SmpKind.Fin, 1, 5)));
        Assert.Equal(SmpState.Closed, session.State);

        // The peer first.
        session = SmpSession.Open(1, out _);
        Assert.Equal(SmpEvent.Fin, session.Receive(Header(SmpKind.Fin, 0, 4)));
        Assert.Throws<SqlProtocolException>(() => session.Receive(Header(SmpKind.Data, 1, 4)));
        Assert.NotNull(session.Close());
        Assert.Equal(SmpState.Closed, session.State);
    }

    [Fact]
    public void SequenceNumbersWrap()
    {
        var session = new SmpSession(1, uint.MaxValue - 1, 1);
        Assert.Equal(uint.MaxValue, session.Data(1).Sequence);
        Assert.Equal(0u, session.Data(1).Sequence);
        Assert.Equal(1u, session.Data(1).Sequence);
        Assert.False(session.CanSend);
    }

    private static SmpHeader Header(SmpKind kind, uint sequence, uint window, ushort id = 1) =>
        new(kind, id, kind == SmpKind.Data ? 20u : 16, sequence, window);
}
