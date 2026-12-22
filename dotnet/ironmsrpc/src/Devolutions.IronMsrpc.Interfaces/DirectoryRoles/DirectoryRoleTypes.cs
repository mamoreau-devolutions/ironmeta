using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DirectoryRoles;

/// <summary>What to ask (<c>DSROLE_PRIMARY_DOMAIN_INFO_LEVEL</c>).</summary>
public enum DirectoryRoleLevel : ushort
{
    /// <summary>For a <see cref="DomainRole"/>.</summary>
    Basic = 1,

    /// <summary>For an <see cref="UpgradeInformation"/>.</summary>
    UpgradeStatus = 2,

    /// <summary>For an <see cref="OperationInformation"/>.</summary>
    OperationState = 3,
}

/// <summary>The role of a machine (<c>DSROLE_MACHINE_ROLE</c>).</summary>
public enum MachineRole : ushort
{
    StandaloneWorkstation = 0,
    MemberWorkstation = 1,
    StandaloneServer = 2,
    MemberServer = 3,

    /// <summary>A domain controller that is not the PDC emulator.</summary>
    BackupDomainController = 4,

    /// <summary>The domain controller that is the PDC emulator.</summary>
    PrimaryDomainController = 5,
}

/// <summary>The state of the directory on a machine (<c>DSROLER_PRIMARY_DOMAIN_INFO_BASIC.Flags</c>).</summary>
[Flags]
public enum DirectoryRoleFlags : uint
{
    None = 0,
    DirectoryRunning = 0x0000_0001,
    MixedMode = 0x0000_0002,

    /// <summary>Also the value of <see cref="UpgradeInformation.OperationState"/>.</summary>
    UpgradeInProgress = 0x0000_0004,
    ReadOnlyDirectory = 0x0000_0008,

    /// <summary>The GUID of the domain is known.</summary>
    DomainGuidPresent = 0x0100_0000,
}

/// <summary>The role of a machine before an upgrade (<c>DSROLE_SERVER_STATE</c>).</summary>
public enum PreviousServerRole : ushort
{
    Unknown = 0,
    Primary = 1,
    Backup = 2,
}

/// <summary>
/// Whether a machine is becoming, or ceasing to be, a domain controller (<c>DSROLE_OPERATION_STATE</c>).
/// </summary>
public enum RoleOperationState : ushort
{
    Idle = 0,
    Active = 1,
    NeedsReboot = 2,
}

/// <summary><c>DSROLER_PRIMARY_DOMAIN_INFORMATION</c>: one of the classes derived from this one.</summary>
public abstract record DirectoryRoleInformation
{
    internal static readonly NdrType<DirectoryRoleInformation> Ndr =
        Union<DirectoryRoleInformation>(NdrDiscriminant.Enum)
            .Arm((uint)DirectoryRoleLevel.Basic, DomainRole.Ndr, (DomainRole r) => r, r => r)
            .Arm((uint)DirectoryRoleLevel.UpgradeStatus, UpgradeInformation.Ndr, (UpgradeInformation u) => u, u => u)
            .Arm(
                (uint)DirectoryRoleLevel.OperationState,
                OperationInformation.Ndr,
                (OperationInformation o) => o,
                o => o);

    private protected DirectoryRoleInformation()
    {
    }
}

/// <summary>The role of a machine and its domain (<c>DSROLER_PRIMARY_DOMAIN_INFO_BASIC</c>).</summary>
public sealed record DomainRole : DirectoryRoleInformation
{
    internal static new readonly NdrType<DomainRole> Ndr = Struct<DomainRole>()
        .Field(Enum16, r => (ushort)r.MachineRole, (r, v) => r.MachineRole = (MachineRole)v)
        .Field(U32, r => (uint)r.Flags, (r, v) => r.Flags = (DirectoryRoleFlags)v)
        .Field(Unique(WideString), r => r.NetBiosName, (r, v) => r.NetBiosName = v)
        .Field(Unique(WideString), r => r.DnsName, (r, v) => r.DnsName = v)
        .Field(Unique(WideString), r => r.ForestName, (r, v) => r.ForestName = v)
        .Field(Uuid, r => r._domainGuid, (r, v) => r._domainGuid = v);

    private Guid _domainGuid;

    public MachineRole MachineRole { get; set; }

    public DirectoryRoleFlags Flags { get; set; }

    /// <summary>The NetBIOS name of the domain, or of the workgroup.</summary>
    public string? NetBiosName { get; set; }

    /// <summary>The DNS name of the domain; null out of a domain.</summary>
    public string? DnsName { get; set; }

    /// <summary>The DNS name of the forest; null out of a domain.</summary>
    public string? ForestName { get; set; }

    /// <summary>
    /// The GUID of the domain. Null without <see cref="DirectoryRoleFlags.DomainGuidPresent"/>, whatever the server
    /// sent.
    /// </summary>
    public Guid? DomainGuid
    {
        get => Flags.HasFlag(DirectoryRoleFlags.DomainGuidPresent) ? _domainGuid : null;
        set => _domainGuid = value ?? Guid.Empty;
    }

    public bool IsDomainController =>
        MachineRole is MachineRole.BackupDomainController or MachineRole.PrimaryDomainController;
}

/// <summary>Whether the upgrade of a domain controller is not over (<c>DSROLE_UPGRADE_STATUS_INFO</c>).</summary>
public sealed record UpgradeInformation : DirectoryRoleInformation
{
    internal static new readonly NdrType<UpgradeInformation> Ndr = Struct<UpgradeInformation>()
        .Field(U32, u => u.OperationState, (u, v) => u.OperationState = v)
        .Field(Enum16, u => (ushort)u.PreviousRole, (u, v) => u.PreviousRole = (PreviousServerRole)v);

    /// <summary>0, or <see cref="DirectoryRoleFlags.UpgradeInProgress"/>.</summary>
    public uint OperationState { get; set; }

    public PreviousServerRole PreviousRole { get; set; }
}

/// <summary>Whether the role of a machine is changing (<c>DSROLE_OPERATION_STATE_INFO</c>).</summary>
public sealed record OperationInformation : DirectoryRoleInformation
{
    internal static new readonly NdrType<OperationInformation> Ndr = Struct<OperationInformation>()
        .Field(Enum16, o => (ushort)o.State, (o, v) => o.State = (RoleOperationState)v);

    public RoleOperationState State { get; set; }
}
