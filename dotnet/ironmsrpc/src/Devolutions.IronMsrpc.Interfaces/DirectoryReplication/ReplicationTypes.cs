using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DirectoryReplication;

/// <summary>What to tell about the replication (<c>DS_REPL_INFO</c>, MS-DRSR 4.1.13.1.4): those that this client asks for.</summary>
public enum ReplicationInfoKind : uint
{
    Partners = 0,
    ConnectionFailures = 3,
    LinkFailures = 4,
    Queue = 5,
    Cursors = 8,
    AttributeChanges = 9,
    ValueChanges = 10,
    NotifiedPartners = 0xFFFF_FFFE,
}

/// <summary>Options of a partner, of an operation and of <see cref="RemoteDirectory.ReplicateAsync"/> (MS-DRSR 5.41).</summary>
[Flags]
public enum ReplicationOptions : uint
{
    None = 0,

    /// <summary>The call returns before the replication: the result is in the state of the partner later.</summary>
    Async = 0x0000_0001,

    /// <summary>From all partners: the source of the call does not count.</summary>
    AllSources = 0x0000_0008,

    /// <summary>A replica that can be written, not a read-only one.</summary>
    Writable = 0x0000_0010,
    AtStartup = 0x0000_0020,
    Scheduled = 0x0000_0040,

    /// <summary>All updates again, also those that the server has.</summary>
    Full = 0x0000_8000,

    /// <summary>Before the other operations in the queue.</summary>
    Urgent = 0x0008_0000,
}

/// <summary><c>DS_REPL_OP_TYPE</c>.</summary>
public enum ReplicationOperationKind : ushort
{
    Synchronize = 0,
    Add = 1,
    Delete = 2,
    Modify = 3,
    UpdateReferences = 4,
}

/// <summary><c>DRS_MSG_GETREPLINFO_REQ</c>, version 2.</summary>
public sealed class ReplicationInfoRequest
{
    internal static readonly NdrType<ReplicationInfoRequest> Ndr =
        Union<ReplicationInfoRequest>(NdrDiscriminant.UInt32).Arm(
            2,
            Struct<ReplicationInfoRequest>()
                .Field(U32, r => (uint)r.Kind, (r, v) => r.Kind = (ReplicationInfoKind)v)
                .Field(Unique(WideString), r => r.ObjectName, (r, v) => r.ObjectName = v)
                .Field(Uuid, r => r.SourceGuid, (r, v) => r.SourceGuid = v)
                .Field(U32, r => r.Flags, (r, v) => r.Flags = v)
                .Field(Unique(WideString), r => r.AttributeName, (r, v) => r.AttributeName = v)
                .Field(Unique(WideString), r => r.Value, (r, v) => r.Value = v)
                .Field(U32, r => r.Context, (r, v) => r.Context = v),
            (ReplicationInfoRequest r) => r,
            r => r);

    public ReplicationInfoKind Kind { get; set; }

    /// <summary>The distinguished name of the object or the naming context.</summary>
    public string? ObjectName { get; set; }

    public Guid SourceGuid { get; set; }

    /// <summary>1 for the stamps of linked attributes as well.</summary>
    public uint Flags { get; set; }

    public string? AttributeName { get; set; }

    public string? Value { get; set; }

    /// <summary>0 for the first page, then the one of the last reply.</summary>
    public uint Context { get; set; }
}

/// <summary>A domain controller that the server replicates a naming context with (<c>DS_REPL_NEIGHBORW</c>).</summary>
public sealed record ReplicationPartner
{
    internal static readonly NdrType<ReplicationPartner> Ndr = Struct<ReplicationPartner>()
        .Field(Unique(WideString), p => p.NamingContext, (p, v) => p.NamingContext = v)
        .Field(Unique(WideString), p => p.SettingsObjectName, (p, v) => p.SettingsObjectName = v)
        .Field(Unique(WideString), p => p.Address, (p, v) => p.Address = v)
        .Field(Unique(WideString), p => p.TransportName, (p, v) => p.TransportName = v)
        .Field(U32, p => (uint)p.Options, (p, v) => p.Options = (ReplicationOptions)v)
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(Uuid, p => p.NamingContextGuid, (p, v) => p.NamingContextGuid = v)
        .Field(Uuid, p => p.SettingsObjectGuid, (p, v) => p.SettingsObjectGuid = v)
        .Field(Uuid, p => p.InvocationId, (p, v) => p.InvocationId = v)
        .Field(Uuid, p => p.TransportGuid, (p, v) => p.TransportGuid = v)
        .Field(I64, p => p.LastObjectChangeSynced, (p, v) => p.LastObjectChangeSynced = v)
        .Field(I64, p => p.AttributeFilter, (p, v) => p.AttributeFilter = v)
        .Field(SamNdr.OldFileTime, p => p.LastSuccess, (p, v) => p.LastSuccess = v)
        .Field(SamNdr.OldFileTime, p => p.LastAttempt, (p, v) => p.LastAttempt = v)
        .Field(U32, p => p.LastResult, (p, v) => p.LastResult = v)
        .Field(U32, p => p.ConsecutiveFailures, (p, v) => p.ConsecutiveFailures = v);

    public string? NamingContext { get; set; }

    /// <summary>The distinguished name of its <c>nTDSDSA</c> object.</summary>
    public string? SettingsObjectName { get; set; }

    /// <summary>The GUID of that object, which <see cref="RemoteDirectory.ReplicateAsync"/> takes.</summary>
    public Guid SettingsObjectGuid { get; set; }

    /// <summary>Its name on the network.</summary>
    public string? Address { get; set; }

    /// <summary>The transport between sites; null for RPC.</summary>
    public string? TransportName { get; set; }

    public Guid TransportGuid { get; set; }

    public ReplicationOptions Options { get; set; }

    public Guid NamingContextGuid { get; set; }

    public Guid InvocationId { get; set; }

    /// <summary>The last change of an object that came from it, as its update sequence number (USN).</summary>
    public long LastObjectChangeSynced { get; set; }

    /// <summary>The same for the attributes.</summary>
    public long AttributeFilter { get; set; }

    public DateTime? LastSuccess { get; set; }

    public DateTime? LastAttempt { get; set; }

    /// <summary>The Win32 error of the last attempt; 0 for none.</summary>
    public uint LastResult { get; set; }

    public uint ConsecutiveFailures { get; set; }
}

/// <summary>A domain controller that the server could not replicate from (<c>DS_REPL_KCC_DSA_FAILUREW</c>).</summary>
public sealed record ReplicationFailure
{
    internal static readonly NdrType<ReplicationFailure> Ndr = Struct<ReplicationFailure>()
        .Field(Unique(WideString), f => f.SettingsObjectName, (f, v) => f.SettingsObjectName = v)
        .Field(Uuid, f => f.SettingsObjectGuid, (f, v) => f.SettingsObjectGuid = v)
        .Field(SamNdr.OldFileTime, f => f.FirstFailure, (f, v) => f.FirstFailure = v)
        .Field(U32, f => f.Count, (f, v) => f.Count = v)
        .Field(U32, f => f.LastResult, (f, v) => f.LastResult = v);

    /// <summary>Whether no connection could be made at all, rather than the replication over it.</summary>
    public bool IsConnection { get; init; }

    /// <summary>The distinguished name of its <c>nTDSDSA</c> object.</summary>
    public string? SettingsObjectName { get; set; }

    public Guid SettingsObjectGuid { get; set; }

    public DateTime? FirstFailure { get; set; }

    public uint Count { get; set; }

    /// <summary>The Win32 error of the last one.</summary>
    public uint LastResult { get; set; }
}

/// <summary>An operation in the replication queue (<c>DS_REPL_OPW</c>).</summary>
public sealed record ReplicationOperation
{
    internal static readonly NdrType<ReplicationOperation> Ndr = Struct<ReplicationOperation>()
        .Field(SamNdr.OldFileTime, o => o.Enqueued, (o, v) => o.Enqueued = v)
        .Field(U32, o => o.SerialNumber, (o, v) => o.SerialNumber = v)
        .Field(U32, o => o.Priority, (o, v) => o.Priority = v)
        .Field(Enum16, o => (ushort)o.Kind, (o, v) => o.Kind = (ReplicationOperationKind)v)
        .Field(U32, o => (uint)o.Options, (o, v) => o.Options = (ReplicationOptions)v)
        .Field(Unique(WideString), o => o.NamingContext, (o, v) => o.NamingContext = v)
        .Field(Unique(WideString), o => o.SettingsObjectName, (o, v) => o.SettingsObjectName = v)
        .Field(Unique(WideString), o => o.Address, (o, v) => o.Address = v)
        .Field(Uuid, o => o.NamingContextGuid, (o, v) => o.NamingContextGuid = v)
        .Field(Uuid, o => o.SettingsObjectGuid, (o, v) => o.SettingsObjectGuid = v);

    public DateTime? Enqueued { get; set; }

    public uint SerialNumber { get; set; }

    /// <summary>Those with a higher one go first.</summary>
    public uint Priority { get; set; }

    public ReplicationOperationKind Kind { get; set; }

    public ReplicationOptions Options { get; set; }

    public string? NamingContext { get; set; }

    public Guid NamingContextGuid { get; set; }

    /// <summary>The distinguished name of the <c>nTDSDSA</c> object of the other domain controller.</summary>
    public string? SettingsObjectName { get; set; }

    public Guid SettingsObjectGuid { get; set; }

    public string? Address { get; set; }
}

/// <summary>
/// How far a naming context is up to date with the changes that a domain controller made (<c>DS_REPL_CURSOR_3W</c>).
/// </summary>
public sealed record ReplicationCursor
{
    internal static readonly NdrType<ReplicationCursor> Ndr = Struct<ReplicationCursor>()
        .Field(Uuid, c => c.InvocationId, (c, v) => c.InvocationId = v)
        .Field(I64, c => c.Usn, (c, v) => c.Usn = v)
        .Field(SamNdr.OldFileTime, c => c.LastSuccess, (c, v) => c.LastSuccess = v)
        .Field(Unique(WideString), c => c.SettingsObjectName, (c, v) => c.SettingsObjectName = v);

    public Guid InvocationId { get; set; }

    /// <summary>All the changes up to this USN of that domain controller are here.</summary>
    public long Usn { get; set; }

    public DateTime? LastSuccess { get; set; }

    /// <summary>Null for a domain controller that is no longer there.</summary>
    public string? SettingsObjectName { get; set; }
}

/// <summary>The last change of an attribute of an object (<c>DS_REPL_ATTR_META_DATA_2</c>).</summary>
public sealed record AttributeChange
{
    internal static readonly NdrType<AttributeChange> Ndr = Struct<AttributeChange>()
        .Field(Unique(WideString), c => c.AttributeName, (c, v) => c.AttributeName = v)
        .Field(U32, c => c.Version, (c, v) => c.Version = v)
        .Field(SamNdr.OldFileTime, c => c.Changed, (c, v) => c.Changed = v)
        .Field(Uuid, c => c.InvocationId, (c, v) => c.InvocationId = v)
        .Field(I64, c => c.OriginatingUsn, (c, v) => c.OriginatingUsn = v)
        .Field(I64, c => c.LocalUsn, (c, v) => c.LocalUsn = v)
        .Field(Unique(WideString), c => c.SettingsObjectName, (c, v) => c.SettingsObjectName = v);

    public string? AttributeName { get; set; }

    /// <summary>How many times it changed.</summary>
    public uint Version { get; set; }

    public DateTime? Changed { get; set; }

    /// <summary>The domain controller where it was made.</summary>
    public string? SettingsObjectName { get; set; }

    public Guid InvocationId { get; set; }

    public long OriginatingUsn { get; set; }

    /// <summary>The USN of the change on the server that answers.</summary>
    public long LocalUsn { get; set; }
}

/// <summary>
/// The last change of a value of a linked attribute, such as a member of a group (<c>DS_REPL_VALUE_META_DATA_2</c>).
/// </summary>
public sealed record ValueChange
{
    internal static readonly NdrType<ValueChange> Ndr = Struct<ValueChange>()
        .Field(Unique(WideString), c => c.AttributeName, (c, v) => c.AttributeName = v)
        .Field(Unique(WideString), c => c.Value, (c, v) => c.Value = v)
        .Field(U32, c => (uint)(c.Data?.Length ?? 0), (_, _) => { })
        .Field(Full(ConformantBytes), c => c.Data, (c, v) => c.Data = v)
        .Field(SamNdr.OldFileTime, c => c.Deleted, (c, v) => c.Deleted = v)
        .Field(SamNdr.OldFileTime, c => c.Created, (c, v) => c.Created = v)
        .Field(U32, c => c.Version, (c, v) => c.Version = v)
        .Field(SamNdr.OldFileTime, c => c.Changed, (c, v) => c.Changed = v)
        .Field(Uuid, c => c.InvocationId, (c, v) => c.InvocationId = v)
        .Field(I64, c => c.OriginatingUsn, (c, v) => c.OriginatingUsn = v)
        .Field(I64, c => c.LocalUsn, (c, v) => c.LocalUsn = v)
        .Field(Unique(WideString), c => c.SettingsObjectName, (c, v) => c.SettingsObjectName = v);

    public string? AttributeName { get; set; }

    /// <summary>The distinguished name that the value has.</summary>
    public string? Value { get; set; }

    /// <summary>What the value has besides that name, for the few attributes with more.</summary>
    public byte[]? Data { get; set; }

    /// <summary>When the value was removed; null while it is there.</summary>
    public DateTime? Deleted { get; set; }

    public DateTime? Created { get; set; }

    /// <summary>How many times it changed.</summary>
    public uint Version { get; set; }

    public DateTime? Changed { get; set; }

    /// <summary>The domain controller where the last change was made.</summary>
    public string? SettingsObjectName { get; set; }

    public Guid InvocationId { get; set; }

    public long OriginatingUsn { get; set; }

    /// <summary>The USN of the change on the server that answers.</summary>
    public long LocalUsn { get; set; }
}

/// <summary><c>DRS_MSG_GETREPLINFO_REPLY</c>, with an arm for each <see cref="ReplicationInfoKind"/>.</summary>
public abstract class ReplicationInfo
{
    internal static readonly NdrType<ReplicationInfo> Ndr = Union<ReplicationInfo>(NdrDiscriminant.UInt32)
        .Arm(0, Items<ReplicationPartners, ReplicationPartner>(ReplicationPartner.Ndr), Present, OrEmpty)
        .Arm(3, Items<ConnectionFailures, ReplicationFailure>(ReplicationFailure.Ndr), Present, OrEmpty)
        .Arm(4, Items<LinkFailures, ReplicationFailure>(ReplicationFailure.Ndr), Present, OrEmpty)
        .Arm(
            5,
            Unique(Struct<ReplicationQueue>()
                .Field(SamNdr.OldFileTime, r => r.CurrentStarted, (r, v) => r.CurrentStarted = v)
                .Field(U32, r => (uint)(r.Items?.Length ?? 0), (_, _) => { })
                .Field(Conformant(ReplicationOperation.Ndr), r => r.Items ?? [], (r, v) => r.Items = v)),
            Present,
            OrEmpty)
        .Arm(8, Items<ReplicationCursors, ReplicationCursor>(ReplicationCursor.Ndr), Present, OrEmpty)
        .Arm(9, Items<AttributeChanges, AttributeChange>(AttributeChange.Ndr), Present, OrEmpty)
        .Arm(10, Items<ValueChanges, ValueChange>(ValueChange.Ndr), Present, OrEmpty)
        .Arm(
            0xFFFF_FFFE,
            Items<NotifiedPartners, ReplicationPartner>(ReplicationPartner.Ndr),
            Present,
            OrEmpty);

    private protected ReplicationInfo()
    {
    }

    private protected abstract bool IsNull { get; }

    private static NdrType<TReply?> Items<TReply, TItem>(NdrType<TItem> item)
        where TReply : ReplicationInfo<TItem>, new() => Unique(Struct<TReply>()
        .Field(U32, r => (uint)(r.Items?.Length ?? 0), (_, _) => { })
        .Field(U32, r => r.Context, (r, v) => r.Context = v)
        .Field(Conformant(item), r => r.Items ?? [], (r, v) => r.Items = v));

    private static T? Present<T>(T reply)
        where T : ReplicationInfo => reply.IsNull ? null : reply;

    private static T OrEmpty<T>(T? reply)
        where T : ReplicationInfo, new() => reply ?? new T();
}

/// <summary>A reply with entries.</summary>
public abstract class ReplicationInfo<T> : ReplicationInfo
{
    private protected ReplicationInfo()
    {
    }

    /// <summary>Null when the call failed.</summary>
    public T[]? Items { get; set; }

    /// <summary>Of cursors and values: where the next page begins, or 0xFFFFFFFF after the last one.</summary>
    public uint Context { get; set; }

    private protected override bool IsNull => Items is null;
}

/// <summary>For <see cref="ReplicationInfoKind.Partners"/>.</summary>
public sealed class ReplicationPartners : ReplicationInfo<ReplicationPartner>;

/// <summary>For <see cref="ReplicationInfoKind.NotifiedPartners"/>.</summary>
public sealed class NotifiedPartners : ReplicationInfo<ReplicationPartner>;

/// <summary>For <see cref="ReplicationInfoKind.ConnectionFailures"/>.</summary>
public sealed class ConnectionFailures : ReplicationInfo<ReplicationFailure>;

/// <summary>For <see cref="ReplicationInfoKind.LinkFailures"/>.</summary>
public sealed class LinkFailures : ReplicationInfo<ReplicationFailure>;

/// <summary>For <see cref="ReplicationInfoKind.Queue"/>. The first operation is the one that runs.</summary>
public sealed class ReplicationQueue : ReplicationInfo<ReplicationOperation>
{
    /// <summary>When the first operation started; null when none runs.</summary>
    public DateTime? CurrentStarted { get; set; }
}

/// <summary>For <see cref="ReplicationInfoKind.Cursors"/>.</summary>
public sealed class ReplicationCursors : ReplicationInfo<ReplicationCursor>;

/// <summary>For <see cref="ReplicationInfoKind.AttributeChanges"/>.</summary>
public sealed class AttributeChanges : ReplicationInfo<AttributeChange>;

/// <summary>For <see cref="ReplicationInfoKind.ValueChanges"/>.</summary>
public sealed class ValueChanges : ReplicationInfo<ValueChange>;

/// <summary><c>DRS_MSG_REPSYNC</c>, version 1.</summary>
public sealed class ReplicateRequest
{
    /// <summary>
    /// <c>DSNAME</c>, by its distinguished name only. While the pointer to it is read, there is no name yet.
    /// </summary>
    private static readonly NdrType<ObjectName> ObjectNameNdr = Struct<ObjectName>()
        .Field(U32, n => 56 + (2 * ((uint)n.Text.Length + 1)), (_, _) => { })
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(Uuid, _ => default, (_, _) => { })
        .Field(FixedBytes(28), _ => new byte[28], (_, _) => { })
        .Field(U32, n => (uint)n.Text.Length, (_, _) => { })
        .Field(
            Conformant(U16),
            n => [.. n.Text.Select(c => (ushort)c), 0],
            (n, v) => n.Text = WindowsTypes.Text(v));

    internal static readonly NdrType<ReplicateRequest> Ndr = Union<ReplicateRequest>(NdrDiscriminant.UInt32).Arm(
        1,
        Struct<ReplicateRequest>()
            .Field(
                Ref(ObjectNameNdr),
                r => new ObjectName { Text = r.NamingContext },
                (r, v) => r.NamingContext = v?.Text ?? "")
            .Field(Uuid, r => r.SourceGuid, (r, v) => r.SourceGuid = v)
            .Field(Unique(AnsiString), r => r.SourceAddress, (r, v) => r.SourceAddress = v)
            .Field(U32, r => (uint)r.Options, (r, v) => r.Options = (ReplicationOptions)v),
        (ReplicateRequest r) => r,
        r => r);

    /// <summary>Its distinguished name.</summary>
    public string NamingContext { get; set; } = "";

    /// <summary>The <see cref="ReplicationPartner.SettingsObjectGuid"/> of the partner.</summary>
    public Guid SourceGuid { get; set; }

    /// <summary>The partner by its address instead. This client leaves it null.</summary>
    public string? SourceAddress { get; set; }

    public ReplicationOptions Options { get; set; }

    private sealed class ObjectName
    {
        public string Text { get; set; } = "";
    }
}
