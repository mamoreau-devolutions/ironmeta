using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc;

/// <summary>
/// The sending side of a channel of RPC over HTTP v2 (MS-RPCH 3.2.1.1.4 and 3.2.1.4.1): the RPC PDUs that the recipient has
/// not acknowledged stay within its receive window. RTS PDUs are not counted. Reserve before each RPC PDU.
/// </summary>
internal sealed class SendWindow(Guid cookie, uint size)
{
    private readonly object _lock = new();
    private TaskCompletionSource _changed = NewSignal();
    private Guid _cookie = cookie;
    private uint _size = size;
    private uint _sent;
    private long _available = size;
    private bool _closed;

    /// <summary>How long to wait for an acknowledgment before sending anyway, for a peer that never acknowledges.</summary>
    internal TimeSpan AcknowledgmentTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>What the recipient has room for, and the bytes sent on this channel.</summary>
    internal (long Available, uint Sent) State
    {
        get
        {
            lock (_lock)
            {
                return (_available, _sent);
            }
        }
    }

    public bool IsClosed
    {
        get
        {
            lock (_lock)
            {
                return _closed;
            }
        }
    }

    /// <summary>A new channel instance, on which nothing was sent (recycling).</summary>
    public void Reset(Guid cookie, uint? size)
    {
        lock (_lock)
        {
            _cookie = cookie;
            _size = size ?? _size;
            _sent = 0;
            _available = _size;
            Signal();
        }
    }

    /// <summary>
    /// No acknowledgment will come any more: those who wait for one, and later callers, fail at once instead of waiting for
    /// the timeout each time.
    /// </summary>
    public void Close()
    {
        lock (_lock)
        {
            _closed = true;
            Signal();
        }
    }

    /// <summary>
    /// Waits until the recipient has room for <paramref name="length"/> bytes, and counts them as sent. A PDU larger than the
    /// window goes once nothing is unacknowledged.
    /// </summary>
    public async ValueTask ReserveAsync(int length, CancellationToken cancellationToken)
    {
        var deadline = Deadline();
        while (!TryReserve(length, deadline, out var changed))
        {
            await WaitAsync(changed, deadline, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>When a sender that starts to wait now sends beyond the window.</summary>
    public long Deadline() => Environment.TickCount64 + (long)AcknowledgmentTimeout.TotalMilliseconds;

    /// <summary>
    /// <see cref="ReserveAsync"/> without the wait: false when there is no room, and then <paramref name="changed"/> completes
    /// when it is time to try again.
    /// </summary>
    public bool TryReserve(int length, long deadline, out Task changed)
    {
        var isLate = Environment.TickCount64 >= deadline;
        lock (_lock)
        {
            if (_closed)
            {
                throw new IOException("the flow control acknowledgments of the HTTP channel ended");
            }

            changed = _changed.Task;
            if (_available < length && _available < _size && !isLate)
            {
                return false;
            }

            _available = (isLate && _available < length ? _size : _available) - length;
            _sent = unchecked(_sent + (uint)length);
            return true;
        }
    }

    /// <summary>Waits for a change of the window, or for the deadline.</summary>
    public static async Task WaitAsync(Task changed, long deadline, CancellationToken cancellationToken)
    {
        try
        {
            var left = Math.Max(0, deadline - Environment.TickCount64);
            await changed.WaitAsync(TimeSpan.FromMilliseconds(left), cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // The next try sends beyond the window.
        }
    }

    /// <summary>Takes the acknowledgments of an RTS PDU; whether it had one, be it for another channel.</summary>
    public bool Acknowledge(RtsPdu rts)
    {
        var found = false;
        foreach (var ack in rts.Commands.OfType<RtsCommand.FlowControlAck>())
        {
            found = true;
            lock (_lock)
            {
                if (ack.ChannelCookie == _cookie)
                {
                    _available = (long)ack.AvailableWindow - unchecked(_sent - ack.BytesReceived);
                    Signal();
                }
            }
        }

        return found;
    }

    /// <summary>
    /// Takes the acknowledgments that a connection carries back to the sender, until it ends. What else it reads is dropped.
    /// </summary>
    public async Task ReadAcknowledgmentsAsync(Stream stream)
    {
        try
        {
            while (await StreamTransport.ReadPduAsync(stream, CancellationToken.None).ConfigureAwait(false) is { } pdu)
            {
                if (RtsPdu.IsRts(pdu))
                {
                    Acknowledge(RtsPdu.Decode(pdu));
                }
            }
        }
        catch (Exception e) when (e is IOException or WireFormatException or ObjectDisposedException)
        {
            // The senders learn that the connection ended.
        }
        finally
        {
            Close();
        }
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private void Signal()
    {
        _changed.TrySetResult();
        _changed = NewSignal();
    }
}

/// <summary>
/// The receiving side of a channel (MS-RPCH 3.2.1.5.1): it acknowledges what it received once half of its window is used.
/// </summary>
internal sealed class ReceiveWindow(Guid cookie, uint size)
{
    private uint _received;
    private uint _unacknowledged;

    public Guid Cookie { get; } = cookie;

    /// <summary>Counts an RPC PDU that was consumed; returns the acknowledgment to send, if one is due.</summary>
    public RtsCommand.FlowControlAck? Consume(int length)
    {
        _received = unchecked(_received + (uint)length);
        _unacknowledged += (uint)length;
        if (_unacknowledged < size / 2)
        {
            return null;
        }

        _unacknowledged = 0;
        return new RtsCommand.FlowControlAck(_received, size, Cookie);
    }
}
