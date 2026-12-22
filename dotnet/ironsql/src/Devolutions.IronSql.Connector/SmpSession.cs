using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>The state of a session ([MC-SMP] 3.1.1.2).</summary>
public enum SmpState
{
    Established,
    FinSent,
    FinReceived,
    Closed,
}

/// <summary>What a received packet means.</summary>
public enum SmpEvent
{
    /// <summary>Data for the reader follows the header.</summary>
    Data,

    /// <summary>Data that came after the session was closed on this side: drop it.</summary>
    Ignored,

    /// <summary>The peer accepts more packets.</summary>
    Ack,

    /// <summary>The peer closed the session: no more data comes.</summary>
    Fin,
}

/// <summary>
/// One client session of the Session Multiplex Protocol ([MC-SMP] 3.1, 3.3), for Multiple Active Result Sets, without I/O:
/// it checks the headers received, numbers the packets sent and says when to acknowledge. Not thread-safe.
/// </summary>
/// <remarks>SMP starts once the login is complete: LOGIN7 and its response travel outside it.</remarks>
public sealed class SmpSession
{
    /// <summary>The initial window of both directions ([MC-SMP] 3.1.3.1).</summary>
    internal const uint InitialWindow = 4;

    /// <summary>Acknowledge once more packets than this were read without telling the peer.</summary>
    private const uint AckThreshold = 2;

    // Sequence numbers wrap: they are compared by their distance.
    private uint _lastSent;
    private uint _sendLimit = InitialWindow;
    private uint _lastReceived;
    private uint _receiveLimit = InitialWindow;
    private uint _lastWindowSent = InitialWindow;

    private SmpSession(ushort id) => Id = id;

    /// <summary>For tests, starts next to where the numbers wrap.</summary>
    internal SmpSession(ushort id, uint lastSent, uint sendLimit)
        : this(id)
    {
        _lastSent = lastSent;
        _sendLimit = sendLimit;
    }

    public ushort Id { get; }

    public SmpState State { get; private set; }

    /// <summary>Whether the peer accepts another data packet.</summary>
    public bool CanSend => State == SmpState.Established && _lastSent != _sendLimit;

    /// <summary>Opens a session: send the SYN first ([MC-SMP] 3.3.2.2).</summary>
    public static SmpSession Open(ushort id, out SmpHeader syn)
    {
        var session = new SmpSession(id);
        syn = session.Control(SmpKind.Syn);
        return session;
    }

    /// <summary>The header of the next data packet, of <paramref name="length"/> bytes ([MC-SMP] 3.1.5.2.1).</summary>
    public SmpHeader Data(int length)
    {
        if (!CanSend)
        {
            throw new InvalidOperationException($"session {Id} cannot send: it is closed or its window is");
        }

        _lastSent = unchecked(_lastSent + 1);
        _lastWindowSent = _receiveLimit;
        return new SmpHeader(SmpKind.Data, Id, (uint)(SmpHeader.Size + length), _lastSent, _receiveLimit);
    }

    /// <summary>Closes the session on this side: send the FIN, if there is one ([MC-SMP] 3.1.4.4).</summary>
    public SmpHeader? Close()
    {
        switch (State)
        {
            case SmpState.Established:
                State = SmpState.FinSent;
                break;
            case SmpState.FinReceived:
                State = SmpState.Closed;
                break;
            default:
                return null;
        }

        return Control(SmpKind.Fin);
    }

    /// <summary>Processes the header of a received packet ([MC-SMP] 3.1.5.1).</summary>
    /// <exception cref="SqlProtocolException">The peer broke the protocol: close the connection.</exception>
    public SmpEvent Receive(SmpHeader header)
    {
        if (header.Session != Id || header.Kind == SmpKind.Syn || State == SmpState.Closed)
        {
            throw Violation($"unexpected {header.Kind} packet");
        }

        if (!IsAtLeast(header.Window, _sendLimit))
        {
            throw Violation("the window shrank");
        }

        SmpEvent result;
        switch (header.Kind)
        {
            case SmpKind.Data:
                if (State == SmpState.FinReceived)
                {
                    throw Violation("data after the end");
                }

                if (header.Sequence != unchecked(_lastReceived + 1))
                {
                    throw Violation("a data packet out of order");
                }

                if (!IsAtLeast(_receiveLimit, header.Sequence))
                {
                    throw Violation("data beyond the window");
                }

                _lastReceived = header.Sequence;
                if (State == SmpState.FinSent)
                {
                    Consumed(); // Accounted for, but nobody reads it any more.
                    result = SmpEvent.Ignored;
                }
                else
                {
                    result = SmpEvent.Data;
                }

                break;
            case SmpKind.Ack:
                if (State == SmpState.FinReceived)
                {
                    throw Violation("an acknowledgement after the end");
                }

                result = SmpEvent.Ack;
                break;
            default:
                State = State switch
                {
                    SmpState.Established => SmpState.FinReceived,
                    SmpState.FinSent => SmpState.Closed,
                    _ => throw Violation("a second end"),
                };
                result = SmpEvent.Fin;
                break;
        }

        _sendLimit = header.Window;
        return result;
    }

    /// <summary>
    /// A received data packet was read: the window moves. Returns the acknowledgement to send when the peer has not been
    /// told in a while ([MC-SMP] 3.1.5.2.2, 3.1.5.2.3).
    /// </summary>
    public SmpHeader? Consumed()
    {
        _receiveLimit = unchecked(_receiveLimit + 1);
        if (State != SmpState.Established || unchecked(_receiveLimit - _lastWindowSent) <= AckThreshold)
        {
            return null;
        }

        _lastWindowSent = _receiveLimit;
        return Control(SmpKind.Ack);
    }

    internal static bool IsAtLeast(uint a, uint b) => unchecked(a - b) < 0x8000_0000;

    // SYN: 0. ACK and FIN: the number of the last data packet sent, which the peer checks.
    private SmpHeader Control(SmpKind kind) => new(kind, Id, SmpHeader.Size, _lastSent, _receiveLimit);

    private SqlProtocolException Violation(string what) => new($"SMP: {what} on session {Id}");
}
