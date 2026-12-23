using System.Threading.Channels;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>
/// What the server lets the client cache for an open. The client caches neither data nor handles itself; it tells the
/// application, and acknowledges the server's breaks.
/// </summary>
/// <param name="Level">
/// The oplock, <see cref="OplockLevel.None"/> for nothing, or <see cref="OplockLevel.Lease"/> for a lease.
/// </param>
/// <param name="LeaseKey">The key of the lease.</param>
/// <param name="GrantedState">The state of the lease.</param>
/// <param name="Epoch">Lease version 2 epoch (SMB 3.x).</param>
public readonly record struct Caching(
    OplockLevel Level, Guid LeaseKey = default, LeaseState GrantedState = default, ushort Epoch = 0)
{
    public bool IsLease => Level == OplockLevel.Lease;

    /// <summary>The lease state, or the equivalent of the oplock level.</summary>
    public LeaseState LeaseState => Level switch
    {
        OplockLevel.Lease => GrantedState,
        OplockLevel.LevelII => LeaseState.Read,
        OplockLevel.Exclusive => LeaseState.ReadWrite,
        OplockLevel.Batch => LeaseState.ReadWriteHandle,
        _ => LeaseState.None,
    };
}

/// <summary>A break the server sent.</summary>
public abstract record CachingBreak
{
    private CachingBreak()
    {
    }

    public sealed record Oplock(FileId FileId, OplockLevel NewLevel) : CachingBreak;

    public sealed record Lease(Guid Key, LeaseState CurrentState, LeaseState NewState) : CachingBreak;
}

/// <summary>
/// The oplock and lease breaks of a connection, from when it was made (<see cref="SmbClient.SubscribeBreaks"/>). One
/// that is not read keeps the last 256 only.
/// </summary>
public sealed class BreakSubscription : IDisposable
{
    private const int Capacity = 256;

    private readonly BreakRegistry _registry;

    private readonly Channel<CachingBreak> _channel = Channel.CreateBounded<CachingBreak>(
        new BoundedChannelOptions(Capacity) { FullMode = BoundedChannelFullMode.DropOldest });

    internal BreakSubscription(BreakRegistry registry) => _registry = registry;

    /// <summary>Waits for the next break.</summary>
    public ValueTask<CachingBreak> ReadAsync(CancellationToken cancellationToken = default) =>
        _channel.Reader.ReadAsync(cancellationToken);

    /// <summary>The breaks, as they come, until the subscription is disposed.</summary>
    public IAsyncEnumerable<CachingBreak> ReadAllAsync(CancellationToken cancellationToken = default) =>
        _channel.Reader.ReadAllAsync(cancellationToken);

    public void Dispose()
    {
        _registry.Unsubscribe(this);
        _channel.Writer.TryComplete();
    }

    internal void Publish(CachingBreak caching) => _channel.Writer.TryWrite(caching);
}

/// <summary>
/// The state of an open that holds an oplock or a lease, shared by the <see cref="SmbFile"/> and the connection.
/// </summary>
internal sealed class OpenRecord(FileId fileId, ulong sessionId, uint treeId, bool encrypt, Caching caching)
{
    private readonly object _lock = new();
    private Caching _caching = caching;

    public FileId FileId { get; } = fileId;

    public ulong SessionId { get; } = sessionId;

    public uint TreeId { get; } = treeId;

    public bool Encrypt { get; } = encrypt;

    /// <summary>Set once the open is closed: its lease is then of no use to others.</summary>
    public bool IsClosed { get; set; }

    public Caching Caching
    {
        get
        {
            lock (_lock)
            {
                return _caching;
            }
        }

        set
        {
            lock (_lock)
            {
                _caching = value;
            }
        }
    }
}

/// <summary>
/// The opens that hold an oplock or a lease, and their break events ([MS-SMB2] 3.2.5.19). The channels of a session
/// share it: a server may send a break on any of them.
/// </summary>
internal sealed class BreakRegistry
{
    /// <summary>Breaks kept for opens whose CREATE response is still on its way.</summary>
    private const int MaxEarlyBreaks = 32;

    private static readonly long EarlyBreakLifetime = (long)TimeSpan.FromSeconds(2).TotalMilliseconds;

    private readonly object _lock = new();
    private readonly Dictionary<FileId, OpenRecord> _opens = [];
    private readonly Queue<EarlyBreak> _earlyBreaks = new();
    private long _lastEarlyBreak;
    private readonly List<BreakSubscription> _subscriptions = [];

    /// <summary>How many opens hold an oplock or a lease.</summary>
    public int OpenCount
    {
        get
        {
            lock (_lock)
            {
                return _opens.Count;
            }
        }
    }

    public BreakSubscription Subscribe()
    {
        var subscription = new BreakSubscription(this);
        lock (_lock)
        {
            _subscriptions.Add(subscription);
        }

        return subscription;
    }

    public void Unsubscribe(BreakSubscription subscription)
    {
        lock (_lock)
        {
            _subscriptions.Remove(subscription);
        }
    }

    /// <summary>
    /// Where the breaks are, for <see cref="Register"/>: to take before the CREATE is sent.
    /// </summary>
    public long Position
    {
        get
        {
            lock (_lock)
            {
                return _lastEarlyBreak;
            }
        }
    }

    /// <summary>
    /// Registers an open, to process its breaks. Returns those that came too early, to process now.
    /// </summary>
    /// <param name="record">The open.</param>
    /// <param name="since">
    /// The <see cref="Position"/> before its CREATE: an earlier break is one of another open, closed since, that had the
    /// same lease key or the same id.
    /// </param>
    public List<ResponseBody> Register(OpenRecord record, long since = 0)
    {
        lock (_lock)
        {
            // The opens of one lease share its state, and the freshest one counts ([MS-SMB2] 3.2.5.7.5).
            var granted = record.Caching;
            if (granted.IsLease)
            {
                foreach (var other in _opens.Values)
                {
                    var current = other.Caching;
                    if (!current.IsLease || current.LeaseKey != granted.LeaseKey)
                    {
                        continue;
                    }

                    if (IsNewer(current.Epoch, granted.Epoch))
                    {
                        record.Caching = current;
                    }
                    else
                    {
                        other.Caching = granted;
                    }
                }
            }

            _opens[record.FileId] = record;
            var early = new List<ResponseBody>();
            for (var left = _earlyBreaks.Count; left > 0; left--)
            {
                var kept = _earlyBreaks.Dequeue();
                if (!IsFor(kept.Notice, record.FileId, granted))
                {
                    _earlyBreaks.Enqueue(kept);
                }
                else if (kept.Position > since)
                {
                    early.Add(kept.Notice);
                }
            }

            return early;
        }
    }

    public void Unregister(OpenRecord record)
    {
        record.IsClosed = true;
        lock (_lock)
        {
            // The server may have given its id to another one already.
            if (_opens.GetValueOrDefault(record.FileId) == record)
            {
                _opens.Remove(record.FileId);
            }
        }
    }

    /// <summary>
    /// Processes a break notification ([MS-SMB2] 3.2.5.19.1, 3.2.5.19.2). Returns the acknowledgment to send for an
    /// open, if the server asks for one.
    /// </summary>
    public (RequestBody Acknowledgment, OpenRecord Record)? Handle(ResponseBody notice)
    {
        switch (notice)
        {
            case OplockBreakResponse oplock:
                return HandleOplock(oplock);
            case LeaseBreakNotification lease:
                return HandleLease(lease);
            default:
                // A lease break response without a request.
                return null;
        }
    }

    /// <summary>
    /// Whether a lease epoch comes after another; epochs wrap around ([MS-SMB2] 3.2.5.19.2).
    /// </summary>
    internal static bool IsNewer(ushort epoch, ushort old) =>
        epoch != old && unchecked((ushort)(epoch - old)) <= 32767;

    private (RequestBody Acknowledgment, OpenRecord Record)? HandleOplock(OplockBreakResponse notice)
    {
        OpenRecord? record;
        lock (_lock)
        {
            if (!_opens.TryGetValue(notice.FileId, out record))
            {
                KeepEarly(notice);
                return null;
            }
        }

        var old = record.Caching.Level;
        var level = notice.OplockLevel;
        record.Caching = new Caching(level);
        Publish(new CachingBreak.Oplock(notice.FileId, level));

        // A break from level II needs no acknowledgment.
        return old is OplockLevel.Exclusive or OplockLevel.Batch
            ? (new OplockBreakAcknowledgment(level, notice.FileId), record)
            : null;
    }

    private (RequestBody Acknowledgment, OpenRecord Record)? HandleLease(LeaseBreakNotification notice)
    {
        OpenRecord[] records;
        lock (_lock)
        {
            records =
            [
                .. _opens.Values.Where(r => r.Caching is { IsLease: true } c && c.LeaseKey == notice.LeaseKey),
            ];
            if (records.Length == 0)
            {
                // No open uses the lease (any more): closing them was the acknowledgment.
                KeepEarly(notice);
                return null;
            }
        }

        // 3.2.5.19.2: with epochs (SMB 3.x; they are zero before), a notification that comes late changes nothing.
        var current = records[0].Caching;
        if ((current.Epoch, notice.NewEpoch) != (0, 0) && !IsNewer(notice.NewEpoch, current.Epoch))
        {
            return notice.AckRequired
                ? (new LeaseBreakAcknowledgment(notice.LeaseKey, current.LeaseState), records[0])
                : null;
        }

        foreach (var record in records)
        {
            record.Caching = new Caching(OplockLevel.Lease, notice.LeaseKey, notice.NewState, notice.NewEpoch);
        }

        Publish(new CachingBreak.Lease(notice.LeaseKey, notice.CurrentState, notice.NewState));
        return notice.AckRequired
            ? (new LeaseBreakAcknowledgment(notice.LeaseKey, notice.NewState), records[0])
            : null;
    }

    private void Publish(CachingBreak caching)
    {
        BreakSubscription[] subscriptions;
        lock (_lock)
        {
            subscriptions = [.. _subscriptions];
        }

        foreach (var subscription in subscriptions)
        {
            subscription.Publish(caching);
        }
    }

    /// <summary>
    /// Keeps a break for an open not registered yet: its CREATE response may still be on its way to its caller. The
    /// caller holds the lock.
    /// </summary>
    private void KeepEarly(ResponseBody notice)
    {
        var now = Environment.TickCount64;
        while (_earlyBreaks.TryPeek(out var oldest)
            && (now - oldest.Received >= EarlyBreakLifetime || _earlyBreaks.Count >= MaxEarlyBreaks))
        {
            _earlyBreaks.Dequeue();
        }

        _earlyBreaks.Enqueue(new EarlyBreak(++_lastEarlyBreak, now, notice));
    }

    private static bool IsFor(ResponseBody notice, FileId fileId, Caching caching) => notice switch
    {
        OplockBreakResponse oplock => oplock.FileId == fileId,
        LeaseBreakNotification lease => caching.IsLease && caching.LeaseKey == lease.LeaseKey,
        _ => false,
    };

    private readonly record struct EarlyBreak(long Position, long Received, ResponseBody Notice);
}
