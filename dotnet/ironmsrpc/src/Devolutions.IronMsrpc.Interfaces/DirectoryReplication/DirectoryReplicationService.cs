using System.Collections.Frozen;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DirectoryReplication;

/// <summary>
/// The operations of <c>drsuapi</c>, the directory replication service (MS-DRSR 4.1), that do not hand it out. The
/// statuses are Win32 errors.
/// </summary>
/// <remarks>Domain controllers serve them over TCP, to authenticated clients.</remarks>
public static class DirectoryReplicationService
{
    /// <summary>The most names of a request, and the most domain controllers of a response.</summary>
    public const int MaxItems = 10_000;

    /// <summary>
    /// <c>IDL_DRSGetNCChanges</c>: replication, which hands out every secret of the domain to whoever may replicate.
    /// </summary>
    public const ushort GetChangesOpnum = 3;

    public static readonly SyntaxId Interface = new("e3514235-4b06-11d1-ab04-00c04fc2dcd2", 4, 0);

    /// <summary><c>NTDSAPI_CLIENT_GUID</c>: names a client that is no domain controller.</summary>
    public static readonly Guid ClientId = new("e24d201a-4fd6-11d1-a3da-0000f875ae0d");

    /// <summary>
    /// The operations that only read and do not replicate, for the policy of a gateway. Without replication itself
    /// (<see cref="GetChangesOpnum"/>, and its consistency check <c>IDL_DRSGetObjectExistence</c>), what starts or
    /// changes it, and every write.
    /// </summary>
    public static readonly IReadOnlySet<ushort> ReadOnlyOpnums = new ushort[]
    {
        0, // IDL_DRSBind
        1, // IDL_DRSUnbind
        8, // IDL_DRSVerifyNames
        9, // IDL_DRSGetMemberships
        11, // IDL_DRSGetNT4ChangeLog
        12, // IDL_DRSCrackNames
        16, // IDL_DRSDomainControllerInfo
        19, // IDL_DRSGetReplInfo
        21, // IDL_DRSGetMemberships2
        24, // IDL_DRSQuerySitesByCost
        30, // IDL_DRSReadNgcKey
    }.ToFrozenSet();

    /// <summary><c>IDL_DRSBind</c>: opens a handle, and exchanges the capabilities.</summary>
    public static readonly RpcOperation<
        (Guid? ClientId, DirectoryExtensions? Extensions),
        (DirectoryExtensions? Extensions, ContextHandle Handle, uint Status)> Bind = new(
        Interface,
        0,
        "IDL_DRSBind",
        Parameters(UniqueValue(Uuid), Unique(DirectoryExtensions.Ndr)),
        Parameters(Unique(DirectoryExtensions.Ndr), ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Handle, uint Status)> Unbind =
        new(Interface, 1, "IDL_DRSUnbind", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    /// <summary><c>IDL_DRSCrackNames</c>. Both versions are 1.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Version, CrackNamesRequest Request),
        (uint Version, CrackNamesReply Reply, uint Status)> CrackNames = new(
        Interface,
        12,
        "IDL_DRSCrackNames",
        Parameters(ContextHandle.Ndr, U32, CrackNamesRequest.Ndr),
        Parameters(U32, CrackNamesReply.Ndr, U32));

    /// <summary>
    /// <c>IDL_DRSDomainControllerInfo</c>. The version of the request is 1, that of the reply is the level asked for.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Version, DomainControllerInfoRequest Request),
        (uint Version, DomainControllerInfoReply Reply, uint Status)> GetDomainControllerInfo = new(
        Interface,
        16,
        "IDL_DRSDomainControllerInfo",
        Parameters(ContextHandle.Ndr, U32, DomainControllerInfoRequest.Ndr),
        Parameters(U32, DomainControllerInfoReply.Ndr, U32));

    /// <summary>
    /// <c>IDL_DRSGetReplInfo</c>: the state of the replication. The version of the request is 2, that of the reply the
    /// <see cref="ReplicationInfoKind"/> asked for.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Version, ReplicationInfoRequest Request),
        (uint Version, ReplicationInfo Reply, uint Status)> GetReplicationInfo = new(
        Interface,
        19,
        "IDL_DRSGetReplInfo",
        Parameters(ContextHandle.Ndr, U32, ReplicationInfoRequest.Ndr),
        Parameters(U32, ReplicationInfo.Ndr, U32));

    /// <summary><c>IDL_DRSReplicaSync</c>: replicates from a partner now. The version is 1.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Version, ReplicateRequest Request), uint> Replicate = new(
        Interface,
        2,
        "IDL_DRSReplicaSync",
        Parameters(ContextHandle.Ndr, U32, ReplicateRequest.Ndr),
        Parameters(U32));
}
