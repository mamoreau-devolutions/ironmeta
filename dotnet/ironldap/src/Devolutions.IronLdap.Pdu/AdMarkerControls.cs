namespace Devolutions.IronLdap.Pdu;

// The Active Directory controls sent without a value; a value received with one is ignored.

/// <summary>
/// <c>LDAP_SERVER_SHOW_DELETED_OID</c>: tombstones and deleted-objects are visible to the operation.
/// </summary>
public sealed record ShowDeleted : IControlValue<ShowDeleted>
{
    public static string Oid => AdControlOids.ShowDeleted;

    public byte[]? EncodeValue() => null;

    public static ShowDeleted DecodeValue(byte[]? value) => new();
}

/// <summary>
/// <c>LDAP_SERVER_SHOW_RECYCLED_OID</c>: tombstones, deleted-objects and recycled-objects are visible.
/// </summary>
public sealed record ShowRecycled : IControlValue<ShowRecycled>
{
    public static string Oid => AdControlOids.ShowRecycled;

    public byte[]? EncodeValue() => null;

    public static ShowRecycled DecodeValue(byte[]? value) => new();
}

/// <summary>
/// <c>LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID</c>: link values referring to deleted-objects are visible.
/// </summary>
public sealed record ShowDeactivatedLink : IControlValue<ShowDeactivatedLink>
{
    public static string Oid => AdControlOids.ShowDeactivatedLink;

    public byte[]? EncodeValue() => null;

    public static ShowDeactivatedLink DecodeValue(byte[]? value) => new();
}

/// <summary><c>LDAP_SERVER_LAZY_COMMIT_OID</c>: the DC may trade durability of updates for performance.</summary>
public sealed record LazyCommit : IControlValue<LazyCommit>
{
    public static string Oid => AdControlOids.LazyCommit;

    public byte[]? EncodeValue() => null;

    public static LazyCommit DecodeValue(byte[]? value) => new();
}

/// <summary><c>LDAP_SERVER_TREE_DELETE_OID</c>: a delete removes the whole subtree.</summary>
public sealed record TreeDelete : IControlValue<TreeDelete>
{
    public static string Oid => AdControlOids.TreeDelete;

    public byte[]? EncodeValue() => null;

    public static TreeDelete DecodeValue(byte[]? value) => new();
}

/// <summary><c>LDAP_SERVER_NOTIFICATION_OID</c>: a search that returns entries as they change.</summary>
public sealed record Notification : IControlValue<Notification>
{
    public static string Oid => AdControlOids.Notification;

    public byte[]? EncodeValue() => null;

    public static Notification DecodeValue(byte[]? value) => new();
}

/// <summary>
/// <c>LDAP_SERVER_PERMISSIVE_MODIFY_OID</c>: adding a present value or removing an absent one succeeds.
/// </summary>
public sealed record PermissiveModify : IControlValue<PermissiveModify>
{
    public static string Oid => AdControlOids.PermissiveModify;

    public byte[]? EncodeValue() => null;

    public static PermissiveModify DecodeValue(byte[]? value) => new();
}

/// <summary><c>LDAP_SERVER_SHUTDOWN_NOTIFY_OID</c>: notifies the client when the DC shuts down.</summary>
public sealed record ShutdownNotify : IControlValue<ShutdownNotify>
{
    public static string Oid => AdControlOids.ShutdownNotify;

    public byte[]? EncodeValue() => null;

    public static ShutdownNotify DecodeValue(byte[]? value) => new();
}

/// <summary><c>LDAP_SERVER_FORCE_UPDATE_OID</c>: performs an update even when it changes nothing.</summary>
public sealed record ForceUpdate : IControlValue<ForceUpdate>
{
    public static string Oid => AdControlOids.ForceUpdate;

    public byte[]? EncodeValue() => null;

    public static ForceUpdate DecodeValue(byte[]? value) => new();
}

/// <summary>
/// <c>LDAP_SERVER_RANGE_RETRIEVAL_NOERR_OID</c>: no error for a range starting past the last link value.
/// </summary>
public sealed record RangeRetrievalNoErr : IControlValue<RangeRetrievalNoErr>
{
    public static string Oid => AdControlOids.RangeRetrievalNoErr;

    public byte[]? EncodeValue() => null;

    public static RangeRetrievalNoErr DecodeValue(byte[]? value) => new();
}

/// <summary><c>LDAP_SERVER_RODC_DCPROMO_OID</c>: used when promoting an RODC.</summary>
public sealed record RodcDcpromo : IControlValue<RodcDcpromo>
{
    public static string Oid => AdControlOids.RodcDcpromo;

    public byte[]? EncodeValue() => null;

    public static RodcDcpromo DecodeValue(byte[]? value) => new();
}

/// <summary><c>LDAP_SERVER_BYPASS_QUOTA_OID</c>: quota limits do not apply to an add.</summary>
public sealed record BypassQuota : IControlValue<BypassQuota>
{
    public static string Oid => AdControlOids.BypassQuota;

    public byte[]? EncodeValue() => null;

    public static BypassQuota DecodeValue(byte[]? value) => new();
}

/// <summary><c>LDAP_SERVER_LINK_TTL_OID</c>: link values with an expiry time are returned as TTL-DNs.</summary>
public sealed record LinkTtl : IControlValue<LinkTtl>
{
    public static string Oid => AdControlOids.LinkTtl;

    public byte[]? EncodeValue() => null;

    public static LinkTtl DecodeValue(byte[]? value) => new();
}

/// <summary>
/// <c>LDAP_SERVER_THREAD_TRACE_OVERRIDE_OID</c>: asks the DC for implementation-defined troubleshooting.
/// </summary>
public sealed record ThreadTraceOverride : IControlValue<ThreadTraceOverride>
{
    public static string Oid => AdControlOids.ThreadTraceOverride;

    public byte[]? EncodeValue() => null;

    public static ThreadTraceOverride DecodeValue(byte[]? value) => new();
}

/// <summary>
/// <c>LDAP_SERVER_UPDATE_STATS_OID</c>, as a request: the response carries <see cref="UpdateStatsResponse"/>.
/// </summary>
public sealed record UpdateStats : IControlValue<UpdateStats>
{
    public static string Oid => AdControlOids.UpdateStats;

    public byte[]? EncodeValue() => null;

    public static UpdateStats DecodeValue(byte[]? value) => new();
}
