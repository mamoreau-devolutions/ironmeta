using System.Diagnostics;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>The time that deadlines are given in, which no change of the clock moves.</summary>
internal static class Clock
{
    public static TimeSpan Now => Stopwatch.GetElapsedTime(0);
}

/// <summary>A break in progress: what its holder keeps, once it acknowledges it or at the deadline.</summary>
internal readonly record struct Break<T>(T To, TimeSpan Deadline)
    where T : struct;

/// <summary>A lease, which the opens of a client with the same key share.</summary>
internal sealed class Lease
{
    public required Guid ClientGuid { get; init; }

    public required Guid Key { get; init; }

    public LeaseState State { get; set; }

    public bool IsV2 { get; init; }

    public ushort Epoch { get; set; }

    public Break<LeaseState>? Breaking { get; set; }

    /// <summary>
    /// What it caches changed during a break that lets it go on reading: it breaks again after that one.
    /// </summary>
    public bool IsOutdated { get; set; }

    public Guid? ParentKey { get; init; }

    public bool Is(Guid clientGuid, Guid? key) => Key == key && ClientGuid == clientGuid;

    public void NextEpoch()
    {
        if (IsV2)
        {
            Epoch++;
        }
    }
}

/// <summary>
/// Who asks for an open or makes a change, to tell which caching conflicts with it. The lease of the parent directory
/// it names does not break when it changes an entry of that directory.
/// </summary>
internal readonly record struct Requester(Guid ClientGuid, Guid? LeaseKey, Guid? ParentKey = null);

/// <summary>
/// A file or directory that is open, with what its opens share: sharing modes, oplocks and leases ([MS-SMB2] 3.3.1.11,
/// 3.3.1.12, 3.3.4.6, 3.3.4.7, 3.3.5.22), and byte-range locks.
/// </summary>
/// <remarks>
/// <para>A simplified version of the object store rules of [MS-FSA] 2.1.5.18:</para>
/// <list type="bullet">
/// <item>an open of a file that another client caches breaks <c>BATCH</c> and <c>EXCLUSIVE</c> oplocks to level II, and
/// removes write caching from leases; the open waits until the holders acknowledge, or the break times out;</item>
/// <item>an open granted while other opens exist gets at most level II, or a lease without write caching;</item>
/// <item>a write or a truncation breaks the level II oplocks and read caching leases of the other opens, without
/// waiting;</item>
/// <item>directories get leases only (read, or read and handle caching: [MS-SMB2] 3.3.5.9.11), which break to
/// nothing, without waiting, when an entry of the directory is added, removed, renamed or has its size or attributes
/// changed, unless the open that changes it names that lease as its parent ([MS-FSA] 2.1.4.12,
/// <c>ParentOplockKey</c>).</item>
/// </list>
/// </remarks>
internal sealed class ServerFile(string path)
{
    /// <summary>How long the holders of read caching have to acknowledge its break.</summary>
    private static readonly TimeSpan s_readBreakTimeout = TimeSpan.FromSeconds(35);

    private readonly List<Lease> _leases = [];

    /// <summary>Where the file is, which a rename changes.</summary>
    public string Path { get; set; } = path;

    /// <summary>
    /// Every open of the file, also those that take no part in sharing and caching (<see cref="Open.IsTracked"/>).
    /// </summary>
    public List<Open> Opens { get; } = [];

    public RangeLocks Locks { get; } = new();

    /// <summary>
    /// An open that deletes the file closed: the file goes with the last open, and gets no new one.
    /// </summary>
    public bool DeletePending { get; private set; }

    public bool IsOpen => Tracked.Any();

    private IEnumerable<Open> Tracked => Opens.Where(open => open.IsTracked);

    /// <summary>What the other opens must share with an open that has <paramref name="access"/>.</summary>
    private static ShareAccess Uses(AccessMask access) =>
        ((access & (AccessMask.FileReadData | AccessMask.FileExecute)) != 0 ? ShareAccess.Read : 0)
        | ((access & (AccessMask.FileWriteData | AccessMask.FileAppendData)) != 0 ? ShareAccess.Write : 0)
        | ((access & AccessMask.Delete) != 0 ? ShareAccess.Delete : 0);

    /// <summary>
    /// Whether an open with <paramref name="access"/> and <paramref name="share"/> conflicts with one there is: one
    /// reads, writes or deletes what the other does not share ([MS-FSA] 2.1.5.1.2.2). An open for attributes only takes
    /// no part.
    /// </summary>
    public bool IsSharingViolation(AccessMask access, ShareAccess share)
    {
        var uses = Uses(access);
        return uses != 0 && Tracked.Any(open => Uses(open.Access) is not 0 and var others
            && ((uses & ~open.ShareAccess) != 0 || (others & ~share) != 0));
    }

    /// <summary>
    /// FileDispositionInformation ([MS-FSA] 2.1.5.15.3): the file is deleted, or no longer, whichever open says so.
    /// False when none of its opens is tracked (a directory).
    /// </summary>
    public bool TrySetDeletePending(bool delete)
    {
        if (!IsOpen)
        {
            return false;
        }

        DeletePending = delete;
        return true;
    }

    /// <summary>
    /// Forgets a closed open, which deletes the file or not. Whether the file is to be deleted now: this was its last
    /// open, and this one or one closed before deletes it ([MS-FSA] 2.1.5.5).
    /// </summary>
    public bool Close(Open open, bool delete)
    {
        Opens.Remove(open);
        Locks.Release(open);
        if (open.IsTracked)
        {
            DeletePending |= delete;
            delete = DeletePending && !IsOpen;
        }

        if (open.Lease is { } lease && !Opens.Exists(other => other.Lease == lease))
        {
            _leases.Remove(lease);
        }

        return delete;
    }

    public bool HasLease(Guid clientGuid, Guid key) => _leases.Exists(lease => lease.Is(clientGuid, key));

    /// <summary>
    /// Breaks what conflicts with a new open by <paramref name="requester"/>. When the open has to wait for
    /// acknowledgments, the time the last of these breaks expires. Holders whose connection is gone (durable opens)
    /// lose what the break takes at once. <paramref name="leases"/> is false for an open that leases do not mind.
    /// </summary>
    public TimeSpan? BreakForOpen(Requester requester, TimeSpan timeout, bool leases)
    {
        var deadline = Clock.Now + timeout;
        List<(Open Open, ResponseBody Body)> notices = [];
        foreach (var open in Tracked)
        {
            if (open.Oplock is OplockLevel.Batch or OplockLevel.Exclusive && open.OplockBreak is null)
            {
                open.OplockBreak = new Break<OplockLevel>(OplockLevel.LevelII, deadline);
                notices.Add((open, new OplockBreakResponse(OplockLevel.LevelII, open.FileId)));
            }
        }

        if (leases)
        {
            BreakLeases(requester, LeaseState.Write, deadline, notices);
        }

        return Send(notices);
    }

    /// <summary>
    /// Breaks the handle caching of the other leases, whose holders may have kept the open that a new one conflicts
    /// with only to use it again ([MS-FSA] 2.1.5.1.2, "OPEN_BREAK_H"). Returns when to stop waiting for them.
    /// </summary>
    public TimeSpan? BreakHandles(Requester requester, TimeSpan timeout)
    {
        List<(Open Open, ResponseBody Body)> notices = [];
        BreakLeases(requester, LeaseState.Handle, Clock.Now + timeout, notices);
        return Send(notices);
    }

    /// <summary>
    /// Breaks the level II oplocks and the read caching of the others, whose content <paramref name="writer"/> changes,
    /// or a CREATE by <paramref name="requester"/> that has no open yet. Nothing waits for these breaks.
    /// </summary>
    public void BreakReads(Requester requester, Open? writer = null)
    {
        List<(Open Open, ResponseBody Body)> notices = [];
        foreach (var open in Tracked)
        {
            if (open != writer && open.Oplock == OplockLevel.LevelII && open.OplockBreak is null)
            {
                open.Oplock = OplockLevel.None;
                notices.Add((open, new OplockBreakResponse(OplockLevel.None, open.FileId)));
            }
        }

        foreach (var lease in _leases)
        {
            if (!lease.Is(requester.ClientGuid, requester.LeaseKey))
            {
                BreakReads(lease, notices);
            }
        }

        Send(notices);
    }

    /// <summary>
    /// Breaks the leases on this directory, an entry of which <paramref name="requester"/> changed.
    /// </summary>
    public void BreakListings(Requester requester)
    {
        List<(Open Open, ResponseBody Body)> notices = [];
        foreach (var lease in _leases)
        {
            if (!lease.Is(requester.ClientGuid, requester.ParentKey))
            {
                BreakReads(lease, notices);
            }
        }

        Send(notices);
    }

    /// <summary>Ends the breaks that expired: their holders get what the break offered.</summary>
    public void Expire(TimeSpan now) => EndBreaks((_, deadline) => deadline <= now);

    /// <summary>Ends at once the breaks no connection can acknowledge.</summary>
    public void SettleDisconnected() => EndBreaks((connected, _) => !connected);

    /// <summary>
    /// Adds an open and grants what it can of what it requested. Directories get leases only, without write caching.
    /// </summary>
    /// <returns>The oplock level of the response, and its lease context.</returns>
    public (OplockLevel Level, LeaseContext? Lease) Grant(Open open, OplockLevel level, LeaseContext? request)
    {
        Opens.Add(open);
        open.ParentKey = ParentKeyOf(request);
        if (!open.IsTracked)
        {
            return (OplockLevel.None, null);
        }

        var others = Tracked.Where(other => other != open).ToList();

        // An open for attributes only broke nothing: nobody caches beside one who caches writes ([MS-FSA] 2.1.5.18.2).
        var writesCached = others.Exists(other => other.Oplock is OplockLevel.Batch or OplockLevel.Exclusive)
            || _leases.Exists(lease =>
                (lease.State & LeaseState.Write) != 0 && !lease.Is(open.ClientGuid, request?.Key));
        if (request is not null)
        {
            return (OplockLevel.Lease, GrantLease(open, others, request, writesCached));
        }

        open.Oplock = level switch
        {
            _ when open.IsDirectory || writesCached => OplockLevel.None,
            OplockLevel.Batch or OplockLevel.Exclusive when others.Count == 0 => level,
            OplockLevel.Batch or OplockLevel.Exclusive or OplockLevel.LevelII => OplockLevel.LevelII,
            _ => OplockLevel.None,
        };
        return (open.Oplock, null);
    }

    /// <summary>Oplock Break Acknowledgment ([MS-SMB2] 3.3.5.22.1).</summary>
    public static OplockLevel AcknowledgeOplock(Open open, OplockLevel level)
    {
        if (open.OplockBreak is not { } pending)
        {
            throw new StatusException(NtStatus.InvalidOplockProtocol);
        }

        // Level II is all that a break offers.
        var accepted = level == OplockLevel.None || level == pending.To;
        open.Oplock = accepted ? level : OplockLevel.None;
        open.OplockBreak = null;
        return accepted ? level : throw new StatusException(NtStatus.InvalidOplockProtocol);
    }

    /// <summary>Lease Break Acknowledgment ([MS-SMB2] 3.3.5.22.2); null when the lease is not of this file.</summary>
    public LeaseState? AcknowledgeLease(Guid clientGuid, Guid key, LeaseState state)
    {
        if (_leases.Find(lease => lease.Is(clientGuid, key)) is not { } lease)
        {
            return null;
        }

        if (lease.Breaking is not { } pending)
        {
            throw new StatusException(NtStatus.Unsuccessful);
        }

        if ((state & ~pending.To) != 0)
        {
            throw new StatusException(NtStatus.RequestNotAccepted);
        }

        lease.State = state;
        lease.Breaking = null;
        if (lease.IsOutdated)
        {
            lease.IsOutdated = false;
            List<(Open Open, ResponseBody Body)> notices = [];
            BreakReads(lease, notices);
            Send(notices);
        }

        return state;
    }

    internal LeaseState? StateOf(Guid key) => _leases.Find(lease => lease.Key == key)?.State;

    /// <summary>The parent directory's lease that a lease request names.</summary>
    public static Guid? ParentKeyOf(LeaseContext? request) =>
        request is not null && (request.Flags & LeaseFlags.ParentLeaseKeySet) != 0 ? request.ParentKey : null;

    private LeaseContext GrantLease(Open open, List<Open> others, LeaseContext request, bool writesCached)
    {
        var alone = !others.Exists(other => other.Lease is not { } lease || !lease.Is(open.ClientGuid, request.Key));

        // The states a server grants are R, RH, RW and RWH.
        var possible = writesCached || (request.State & LeaseState.Read) == 0
            ? LeaseState.None
            : request.State & LeaseState.ReadWriteHandle;
        if (open.IsDirectory || !alone)
        {
            possible &= ~LeaseState.Write;
        }

        var lease = _leases.Find(lease => lease.Is(open.ClientGuid, request.Key));
        if (lease is null)
        {
            lease = new Lease
            {
                ClientGuid = open.ClientGuid,
                Key = request.Key,
                State = possible,
                IsV2 = request.IsV2,
                Epoch = (ushort)(request.Epoch + 1),
                ParentKey = request.IsV2 ? ParentKeyOf(request) : null,
            };
            _leases.Add(lease);
        }
        else if (lease.Breaking is null && possible != lease.State && (lease.State & ~possible) == 0)
        {
            // [MS-SMB2] 3.3.5.9.8, 3.3.5.9.11: only a request for all the lease has, and more, promotes it.
            lease.State = possible;
            lease.NextEpoch();
        }

        open.Lease = lease;
        return ContextOf(lease, request.IsV2);
    }

    /// <summary>The lease context that tells a client what a lease has.</summary>
    private static LeaseContext ContextOf(Lease lease, bool isV2) => new()
    {
        Key = lease.Key,
        State = lease.State,
        Flags = (lease.Breaking is null ? 0 : LeaseFlags.BreakInProgress)
            | (lease.ParentKey is null || !isV2 ? 0 : LeaseFlags.ParentLeaseKeySet),
        IsV2 = isV2,
        ParentKey = lease.ParentKey ?? default,
        Epoch = isV2 ? lease.Epoch : (ushort)0,
    };

    /// <summary>What an open has now, for a CREATE that is replayed or reclaims it.</summary>
    public static (OplockLevel Level, LeaseContext? Lease) CurrentOf(Open open, bool isV2) => open.Lease is { } lease
        ? (OplockLevel.Lease, new LeaseContext
        {
            Key = lease.Key,
            State = lease.State,
            IsV2 = isV2,
            Epoch = isV2 ? lease.Epoch : (ushort)0,
        })
        : (open.Oplock, null);

    private void BreakLeases(
        Requester requester, LeaseState taken, TimeSpan deadline, List<(Open Open, ResponseBody Body)> notices)
    {
        foreach (var lease in _leases)
        {
            if (!lease.Is(requester.ClientGuid, requester.LeaseKey) && lease.Breaking is null
                && (lease.State & taken) != 0)
            {
                BreakLease(lease, lease.State & ~taken, true, deadline, notices);
            }
        }
    }

    /// <summary>
    /// Takes all a lease has, as what it caches changes ([MS-FSA] 2.1.4.12: read caching never goes alone). Only a
    /// lease for reads breaks without an acknowledgment. One break in progress ends first.
    /// </summary>
    private void BreakReads(Lease lease, List<(Open Open, ResponseBody Body)> notices)
    {
        if ((lease.State & LeaseState.Read) == 0)
        {
            return;
        }

        if (lease.Breaking is { } pending)
        {
            lease.IsOutdated |= (pending.To & LeaseState.Read) != 0;
            return;
        }

        BreakLease(lease, LeaseState.None, lease.State != LeaseState.Read, Clock.Now + s_readBreakTimeout, notices);
    }

    private void BreakLease(
        Lease lease, LeaseState kept, bool ackRequired, TimeSpan deadline, List<(Open Open, ResponseBody Body)> notices)
    {
        lease.NextEpoch();
        var notification = new LeaseBreakNotification
        {
            NewEpoch = lease.IsV2 ? lease.Epoch : (ushort)0,
            AckRequired = ackRequired,
            LeaseKey = lease.Key,
            CurrentState = lease.State,
            NewState = kept,
        };
        if (ackRequired)
        {
            lease.Breaking = new Break<LeaseState>(kept, deadline);
        }
        else
        {
            lease.State = kept;
        }

        if (HolderOf(lease) is { } open)
        {
            notices.Add((open, notification));
        }
    }

    /// <summary>
    /// Sends notifications, and returns when the last break in progress expires, if there is any.
    /// </summary>
    private TimeSpan? Send(List<(Open Open, ResponseBody Body)> notices)
    {
        SettleDisconnected();
        foreach (var (open, body) in notices)
        {
            open.Connection?.SendBreak(open, body);
        }

        TimeSpan? last = null;
        foreach (var deadline in Tracked.Select(open => open.OplockBreak?.Deadline)
            .Concat(_leases.Select(lease => lease.Breaking?.Deadline)))
        {
            last = deadline > last || last is null ? deadline ?? last : last;
        }

        return last;
    }

    /// <summary>An open of the lease to send its break to: one whose connection is alive.</summary>
    private Open? HolderOf(Lease lease) =>
        Opens.Find(open => open.Lease == lease && open.Connection is not null);

    private void EndBreaks(Func<bool, TimeSpan, bool> ends)
    {
        foreach (var open in Tracked)
        {
            if (open.OplockBreak is { } pending && ends(open.Connection is not null, pending.Deadline))
            {
                open.Oplock = pending.To;
                open.OplockBreak = null;
            }
        }

        foreach (var lease in _leases)
        {
            if (lease.Breaking is { } pending && ends(HolderOf(lease) is not null, pending.Deadline))
            {
                lease.State = lease.IsOutdated ? LeaseState.None : pending.To;
                lease.IsOutdated = false;
                lease.Breaking = null;
            }
        }
    }
}
