using System.Globalization;
using System.Text;

namespace Devolutions.HvManager.Core;

/// <summary>Constants of Hyper-V Replica.</summary>
public static class ReplicationConstants
{
    /// <summary>The connection point that authorizes every primary server.</summary>
    public const string AnyPrimaryServer = "*";

    /// <summary>Trust group of an authorization entry that names none.</summary>
    public const string DefaultTrustGroup = "DEFAULT";
}

/// <summary>Role of a virtual machine in Hyper-V Replica (<c>Msvm_ComputerSystem.ReplicationMode</c>).</summary>
public enum ReplicationMode
{
    None,
    Primary,
    Replica,
    TestReplica,
    ExtendedReplica,
}

/// <summary>State of a replication relationship (<c>Msvm_ReplicationRelationship.ReplicationState</c>).</summary>
public enum ReplicationState
{
    Disabled,
    ReadyForInitialReplication,
    InitialReplicationInProgress,
    Replicating,
    SyncedReplicationComplete,
    FailedOver,
    FailoverCommitted,
    Suspended,
    Critical,
    ResynchronizationRequired,
    Resynchronizing,
    ResynchronizationSuspended,
    FailoverInProgress,
    FailbackInProgress,
    FailbackComplete,
    DiskUpdateInProgress,
    DiskUpdateCritical,
    Unknown,
    RepurposeInProgress,
    PreparedForSyncReplication,
    PreparedForGroupReverseReplication,
    FireDrillInProgress,
}

/// <summary>Health of a replication relationship.</summary>
public enum ReplicationHealth
{
    NotApplicable,
    Normal,
    Warning,
    Critical,
}

/// <summary>Which of the two relationships of a virtual machine: a replica can itself replicate to a third server.</summary>
public enum ReplicationLink
{
    Primary,
    Extended,
}

/// <summary>How changes were sent (<c>Msvm_ReplicationRelationship.LastReplicationType</c>).</summary>
public enum ReplicationKind
{
    None,
    Regular,
    ApplicationConsistent,
    Planned,
}

/// <summary>How the primary server authenticates to the replica server.</summary>
public enum ReplicationAuthentication
{
    Kerberos,
    Certificate,
}

public static class ReplicationModes
{
    public static ReplicationMode FromCode(ushort code) => code switch
    {
        1 => ReplicationMode.Primary,
        2 => ReplicationMode.Replica,
        3 => ReplicationMode.TestReplica,
        4 => ReplicationMode.ExtendedReplica,
        _ => ReplicationMode.None,
    };

    public static string Label(this ReplicationMode mode) => mode switch
    {
        ReplicationMode.Primary => "Primary",
        ReplicationMode.Replica => "Replica",
        ReplicationMode.TestReplica => "Test replica",
        ReplicationMode.ExtendedReplica => "Extended replica",
        _ => "Not enabled",
    };

    /// <summary>Whether the virtual machine receives its changes from another server.</summary>
    public static bool IsReplica(this ReplicationMode mode) => mode is ReplicationMode.Replica or ReplicationMode.ExtendedReplica;
}

public static class ReplicationStates
{
    public static ReplicationState FromCode(ushort code) => code switch
    {
        <= 16 => (ReplicationState)code,
        >= 18 and <= 21 => (ReplicationState)code,
        _ => ReplicationState.Unknown,
    };

    /// <summary>The value that <c>RequestReplicationStateChangeEx</c> takes, for the states that a client may request.</summary>
    public static ushort? RequestCode(this ReplicationState state) => state switch
    {
        ReplicationState.ReadyForInitialReplication => 1,
        ReplicationState.InitialReplicationInProgress => 2,
        ReplicationState.Replicating => 3,
        ReplicationState.SyncedReplicationComplete => 4,
        ReplicationState.Suspended => 7,
        ReplicationState.ResynchronizationRequired => 9,
        ReplicationState.DiskUpdateInProgress => 15,
        _ => null,
    };

    public static string Label(this ReplicationState state) => state switch
    {
        ReplicationState.Disabled => "Not enabled",
        ReplicationState.ReadyForInitialReplication => "Ready for initial replication",
        ReplicationState.InitialReplicationInProgress => "Initial replication in progress",
        ReplicationState.Replicating => "Replication enabled",
        ReplicationState.SyncedReplicationComplete => "Prepared for planned failover",
        ReplicationState.FailedOver => "Failover complete",
        ReplicationState.FailoverCommitted => "Failover complete, recovery points removed",
        ReplicationState.Suspended => "Paused",
        ReplicationState.Critical => "Stopped by an error",
        ReplicationState.ResynchronizationRequired => "Resynchronization required",
        ReplicationState.Resynchronizing => "Resynchronizing",
        ReplicationState.ResynchronizationSuspended => "Resynchronization paused",
        ReplicationState.FailoverInProgress => "Failover in progress",
        ReplicationState.FailbackInProgress => "Failback in progress",
        ReplicationState.FailbackComplete => "Failback complete",
        ReplicationState.DiskUpdateInProgress => "Disk update in progress",
        ReplicationState.DiskUpdateCritical => "Disk update stopped by an error",
        ReplicationState.RepurposeInProgress => "Existing replica being reused",
        ReplicationState.PreparedForSyncReplication => "Prepared for synchronous replication",
        ReplicationState.PreparedForGroupReverseReplication => "Prepared for group reverse replication",
        ReplicationState.FireDrillInProgress => "Failover drill in progress",
        _ => "Unknown",
    };
}

public static class ReplicationHealths
{
    public static ReplicationHealth FromCode(uint code) => code switch
    {
        1 => ReplicationHealth.Normal,
        2 => ReplicationHealth.Warning,
        3 => ReplicationHealth.Critical,
        _ => ReplicationHealth.NotApplicable,
    };

    public static string Label(this ReplicationHealth health) => health switch
    {
        ReplicationHealth.Normal => "Normal",
        ReplicationHealth.Warning => "Warning",
        ReplicationHealth.Critical => "Critical",
        _ => "Not applicable",
    };
}

public static class ReplicationLinks
{
    /// <summary>The end of the <c>InstanceID</c> of this link's relationship and settings.</summary>
    public static string InstanceSuffix(this ReplicationLink link) => link == ReplicationLink.Extended ? @"\1" : @"\0";
}

public static class ReplicationKinds
{
    public static ReplicationKind FromCode(ushort code) => code switch
    {
        1 => ReplicationKind.Regular,
        2 => ReplicationKind.ApplicationConsistent,
        3 => ReplicationKind.Planned,
        _ => ReplicationKind.None,
    };

    public static string Label(this ReplicationKind kind) => kind switch
    {
        ReplicationKind.Regular => "Regular",
        ReplicationKind.ApplicationConsistent => "Application-consistent",
        ReplicationKind.Planned => "Planned",
        _ => "None",
    };
}

public static class ReplicationAuthentications
{
    public static ReplicationAuthentication FromCode(ushort code) =>
        code == 2 ? ReplicationAuthentication.Certificate : ReplicationAuthentication.Kerberos;

    public static ushort Code(this ReplicationAuthentication authentication) =>
        authentication == ReplicationAuthentication.Certificate ? (ushort)2 : (ushort)1;

    public static string Label(this ReplicationAuthentication authentication) =>
        authentication == ReplicationAuthentication.Certificate ? "Certificate (HTTPS)" : "Kerberos (HTTP)";

    public static ushort DefaultPort(this ReplicationAuthentication authentication) =>
        authentication == ReplicationAuthentication.Certificate ? (ushort)443 : (ushort)80;
}

/// <summary>One replication relationship of a virtual machine (<c>Msvm_ReplicationRelationship</c>).</summary>
public sealed record ReplicationRelationship
{
    public ReplicationLink Link { get; init; }

    public ReplicationState State { get; init; }

    public ReplicationHealth Health { get; init; }

    /// <summary>Empty until the first replication completes.</summary>
    public string LastReplicationTime { get; init; } = "";

    public string LastApplyTime { get; init; } = "";

    public string LastAppConsistentTime { get; init; } = "";

    public ReplicationKind LastKind { get; init; }

    public ReplicationKind FailedOverKind { get; init; }
}

/// <summary>Replication summary of a virtual machine for the details pane and the action list.</summary>
public sealed record VmReplicationInfo
{
    public ReplicationMode Mode { get; init; }

    public ReplicationRelationship Relationship { get; init; } = new();

    /// <summary>The relationship with a third server, when this replica is extended.</summary>
    public ReplicationRelationship? Extended { get; init; }

    public string PrimaryServer { get; init; } = "";

    public string ReplicaServer { get; init; } = "";

    public string ExtendedReplicaServer { get; init; } = "";

    /// <summary>The test replica created by a test failover in progress.</summary>
    public string? TestReplicaId { get; init; }

    public bool IsEnabled => Mode != ReplicationMode.None;

    public bool IsExtended => ExtendedState != ReplicationState.Disabled;

    private ReplicationState ExtendedState => Extended?.State ?? ReplicationState.Disabled;

    /// <summary>The operations that the virtual machine accepts now, in menu order.</summary>
    public IReadOnlyList<ReplicationAction> AvailableActions(bool vmIsPaused)
    {
        var actions = new List<ReplicationAction>();
        switch (Mode)
        {
            case ReplicationMode.None:
                if (Relationship.State == ReplicationState.Critical)
                {
                    actions.AddRange([ReplicationAction.Resume(ReplicationLink.Primary), ReplicationAction.Remove]);
                }
                else if (!vmIsPaused)
                {
                    actions.Add(ReplicationAction.Enable);
                }

                return actions;
            case ReplicationMode.TestReplica:
                return actions;
            case ReplicationMode.Primary:
                AddPrimaryActions(vmIsPaused, actions);
                break;
            default:
                AddReplicaActions(actions);
                if (IsExtended)
                {
                    AddExtendedActions(vmIsPaused, actions);
                }

                break;
        }

        actions.AddRange([ReplicationAction.ViewHealth, ReplicationAction.Remove]);
        return actions;
    }

    private void AddPrimaryActions(bool vmIsPaused, List<ReplicationAction> actions)
    {
        var primary = ReplicationLink.Primary;
        var state = Relationship.State;
        switch (state)
        {
            case ReplicationState.ReadyForInitialReplication when !vmIsPaused:
                actions.Add(ReplicationAction.StartInitialReplication);
                break;
            case ReplicationState.InitialReplicationInProgress:
                actions.Add(ReplicationAction.Pause(primary));
                break;
            case ReplicationState.Resynchronizing:
                actions.AddRange([ReplicationAction.Pause(primary), ReplicationAction.StopResynchronization(primary)]);
                break;
            case ReplicationState.Replicating:
                actions.AddRange([ReplicationAction.PlannedFailover, ReplicationAction.Pause(primary)]);
                break;
            case ReplicationState.SyncedReplicationComplete:
                actions.Add(ReplicationAction.CancelPlannedFailover);
                break;
            case ReplicationState.Suspended
                or ReplicationState.Critical
                or ReplicationState.ResynchronizationRequired
                or ReplicationState.ResynchronizationSuspended:
                actions.Add(ReplicationAction.Resume(primary));
                break;
            case ReplicationState.DiskUpdateInProgress:
                actions.Add(ReplicationAction.StopDiskUpdate);
                break;
            case ReplicationState.DiskUpdateCritical:
                actions.AddRange([ReplicationAction.Resume(primary), ReplicationAction.StopDiskUpdate]);
                break;
        }

        if (Relationship.LastReplicationTime.Length == 0
            && state is not (ReplicationState.ReadyForInitialReplication or ReplicationState.DiskUpdateInProgress))
        {
            actions.Add(ReplicationAction.StopInitialReplication(primary));
        }
    }

    private void AddReplicaActions(List<ReplicationAction> actions)
    {
        var primary = ReplicationLink.Primary;
        var hasReplicated = Relationship.LastReplicationTime.Length > 0;
        var isTesting = TestReplicaId is not null;
        var canExtend = Mode == ReplicationMode.Replica && !IsExtended;
        var test = isTesting ? ReplicationAction.StopTestFailover : ReplicationAction.TestFailover;
        switch (Relationship.State)
        {
            case ReplicationState.InitialReplicationInProgress:
                actions.AddRange([ReplicationAction.ImportInitialReplica, ReplicationAction.Pause(primary)]);
                break;
            case ReplicationState.DiskUpdateInProgress when hasReplicated:
                actions.Add(ReplicationAction.Failover);
                if (isTesting)
                {
                    actions.Add(ReplicationAction.StopTestFailover);
                }

                break;
            case ReplicationState.Replicating:
                actions.AddRange([ReplicationAction.Failover, test, ReplicationAction.Pause(primary)]);
                if (canExtend)
                {
                    actions.Add(ReplicationAction.Extend);
                }

                break;
            case ReplicationState.Suspended or ReplicationState.Critical:
                if (hasReplicated)
                {
                    actions.AddRange([ReplicationAction.Failover, test]);
                }

                actions.Add(ReplicationAction.Resume(primary));
                if (hasReplicated && canExtend)
                {
                    actions.Add(ReplicationAction.Extend);
                }

                break;
            case ReplicationState.ResynchronizationSuspended:
                actions.Add(ReplicationAction.Failover);
                if (isTesting)
                {
                    actions.Add(ReplicationAction.StopTestFailover);
                }

                actions.Add(ReplicationAction.Resume(primary));
                break;
            case ReplicationState.Resynchronizing:
                actions.AddRange([ReplicationAction.Failover, ReplicationAction.Pause(primary)]);
                break;
            case ReplicationState.FailoverInProgress:
                actions.Add(ReplicationAction.CancelFailover);
                break;
            case ReplicationState.FailedOver:
                actions.AddRange([ReplicationAction.Reverse, ReplicationAction.CommitFailover, ReplicationAction.CancelFailover]);
                break;
            case ReplicationState.FailoverCommitted:
                actions.Add(ReplicationAction.Reverse);
                break;
        }
    }

    private void AddExtendedActions(bool vmIsPaused, List<ReplicationAction> actions)
    {
        var extendedLink = ReplicationLink.Extended;
        var state = Relationship.State;
        var extended = ExtendedState;

        // After a failover the replica can become the primary of the extended replica.
        var canTakeOver = state is ReplicationState.FailedOver or ReplicationState.FailoverCommitted
            && extended is not (ReplicationState.Resynchronizing or ReplicationState.InitialReplicationInProgress);
        if (canTakeOver)
        {
            actions.Add(ReplicationAction.ContinueWithExtendedReplica);
        }

        switch (extended)
        {
            case ReplicationState.ReadyForInitialReplication
                when !vmIsPaused && state is ReplicationState.Replicating or ReplicationState.Suspended:
                actions.Add(ReplicationAction.StartInitialReplication);
                break;
            case ReplicationState.InitialReplicationInProgress:
                actions.Add(ReplicationAction.Pause(extendedLink));
                break;
            case ReplicationState.Resynchronizing:
                actions.AddRange([ReplicationAction.Pause(extendedLink), ReplicationAction.StopResynchronization(extendedLink)]);
                break;
            case ReplicationState.Replicating when !canTakeOver:
                actions.Add(ReplicationAction.Pause(extendedLink));
                break;
            case ReplicationState.Suspended
                or ReplicationState.Critical
                or ReplicationState.ResynchronizationSuspended
                or ReplicationState.DiskUpdateCritical
                when !canTakeOver:
                actions.Add(ReplicationAction.Resume(extendedLink));
                break;
            case ReplicationState.ResynchronizationRequired
                when !canTakeOver
                    && state is not (ReplicationState.ResynchronizationSuspended
                        or ReplicationState.Resynchronizing
                        or ReplicationState.DiskUpdateInProgress):
                actions.Add(ReplicationAction.Resume(extendedLink));
                break;
        }

        var hasReplicated = Extended is { LastReplicationTime.Length: > 0 };
        if (!hasReplicated
            && extended is not (ReplicationState.ReadyForInitialReplication or ReplicationState.DiskUpdateInProgress))
        {
            actions.Add(ReplicationAction.StopInitialReplication(extendedLink));
        }
    }
}

/// <summary>The kinds of the operations of the Replication menu: <see cref="ReplicationAction.Kind"/>.</summary>
public enum ReplicationActionKind
{
    Enable,
    Extend,
    StartInitialReplication,
    StopInitialReplication,
    ImportInitialReplica,
    Pause,
    Resume,
    StopResynchronization,
    StopDiskUpdate,
    PlannedFailover,
    CancelPlannedFailover,
    Failover,
    TestFailover,
    StopTestFailover,
    CommitFailover,
    CancelFailover,
    Reverse,

    /// <summary>Make this failed-over replica the primary of its extended replica.</summary>
    ContinueWithExtendedReplica,
    ViewHealth,
    Remove,
}

/// <summary>
/// An operation of the Replication menu. <see cref="Link"/> is the link of <see cref="ReplicationActionKind.StopInitialReplication"/>,
/// <see cref="ReplicationActionKind.Pause"/>, <see cref="ReplicationActionKind.Resume"/> and
/// <see cref="ReplicationActionKind.StopResynchronization"/>, and <see cref="ReplicationLink.Primary"/> for the others.
/// </summary>
public readonly record struct ReplicationAction
{
    private ReplicationAction(ReplicationActionKind kind, ReplicationLink link = ReplicationLink.Primary) => (Kind, Link) = (kind, link);

    public ReplicationActionKind Kind { get; }

    public ReplicationLink Link { get; }

    public static ReplicationAction Enable => new(ReplicationActionKind.Enable);

    public static ReplicationAction Extend => new(ReplicationActionKind.Extend);

    public static ReplicationAction StartInitialReplication => new(ReplicationActionKind.StartInitialReplication);

    public static ReplicationAction ImportInitialReplica => new(ReplicationActionKind.ImportInitialReplica);

    public static ReplicationAction StopDiskUpdate => new(ReplicationActionKind.StopDiskUpdate);

    public static ReplicationAction PlannedFailover => new(ReplicationActionKind.PlannedFailover);

    public static ReplicationAction CancelPlannedFailover => new(ReplicationActionKind.CancelPlannedFailover);

    public static ReplicationAction Failover => new(ReplicationActionKind.Failover);

    public static ReplicationAction TestFailover => new(ReplicationActionKind.TestFailover);

    public static ReplicationAction StopTestFailover => new(ReplicationActionKind.StopTestFailover);

    public static ReplicationAction CommitFailover => new(ReplicationActionKind.CommitFailover);

    public static ReplicationAction CancelFailover => new(ReplicationActionKind.CancelFailover);

    public static ReplicationAction Reverse => new(ReplicationActionKind.Reverse);

    /// <summary>Make this failed-over replica the primary of its extended replica.</summary>
    public static ReplicationAction ContinueWithExtendedReplica => new(ReplicationActionKind.ContinueWithExtendedReplica);

    public static ReplicationAction ViewHealth => new(ReplicationActionKind.ViewHealth);

    public static ReplicationAction Remove => new(ReplicationActionKind.Remove);

    public static ReplicationAction StopInitialReplication(ReplicationLink link) => new(ReplicationActionKind.StopInitialReplication, link);

    public static ReplicationAction Pause(ReplicationLink link) => new(ReplicationActionKind.Pause, link);

    public static ReplicationAction Resume(ReplicationLink link) => new(ReplicationActionKind.Resume, link);

    public static ReplicationAction StopResynchronization(ReplicationLink link) => new(ReplicationActionKind.StopResynchronization, link);

    public string Label => (Kind, Link) switch
    {
        (ReplicationActionKind.Enable, _) => "Enable Replication…",
        (ReplicationActionKind.Extend, _) => "Extend Replication…",
        (ReplicationActionKind.StartInitialReplication, _) => "Start Initial Replication…",
        (ReplicationActionKind.StopInitialReplication, _) => "Cancel Initial Replication",
        (ReplicationActionKind.ImportInitialReplica, _) => "Import Initial Replica…",
        (ReplicationActionKind.Pause, ReplicationLink.Primary) => "Pause Replication",
        (ReplicationActionKind.Pause, _) => "Pause Extended Replication",
        (ReplicationActionKind.Resume, ReplicationLink.Primary) => "Resume Replication",
        (ReplicationActionKind.Resume, _) or (ReplicationActionKind.ContinueWithExtendedReplica, _) => "Resume Extended Replication",
        (ReplicationActionKind.StopResynchronization, _) => "Stop Resynchronization",
        (ReplicationActionKind.StopDiskUpdate, _) => "Stop Disk Update",
        (ReplicationActionKind.PlannedFailover, _) => "Planned Failover…",
        (ReplicationActionKind.CancelPlannedFailover, _) => "Cancel Planned Failover",
        (ReplicationActionKind.Failover, _) => "Failover…",
        (ReplicationActionKind.TestFailover, _) => "Test Failover…",
        (ReplicationActionKind.StopTestFailover, _) => "Stop Test Failover",
        (ReplicationActionKind.CommitFailover, _) => "Remove Recovery Points…",
        (ReplicationActionKind.CancelFailover, _) => "Cancel Failover",
        (ReplicationActionKind.Reverse, _) => "Reverse Replication…",
        (ReplicationActionKind.ViewHealth, _) => "View Replication Health…",
        _ => "Remove Replication…",
    };

    /// <inheritdoc/>
    public override string ToString() => Label;
}

/// <summary>Settings of one replication link (<c>Msvm_ReplicationSettingData</c>).</summary>
public sealed record ReplicationSettings
{
    /// <summary>Replication intervals that Hyper-V accepts, in seconds.</summary>
    public static IReadOnlyList<ushort> IntervalsSecs { get; } = [30, 300, 900];

    public const ushort MaxRecoveryHistory = 24;

    public const ushort MaxAppConsistentIntervalHours = 12;

    public ReplicationLink Link { get; init; } = ReplicationLink.Primary;

    public string PrimaryServer { get; init; } = "";

    /// <summary>The host that runs the primary: differs from <see cref="PrimaryServer"/> behind a cluster's replica broker.</summary>
    public string PrimaryHost { get; init; } = "";

    public string ReplicaServer { get; init; } = "";

    public string ReplicaHost { get; init; } = "";

    public ushort ReplicaPort { get; init; } = 80;

    public ReplicationAuthentication Authentication { get; init; } = ReplicationAuthentication.Kerberos;

    public string CertificateThumbprint { get; init; } = "";

    public bool BypassProxy { get; init; }

    public bool Compression { get; init; } = true;

    /// <summary>Seconds between two replications: <c>30</c>, <c>300</c> or <c>900</c>.</summary>
    public ushort IntervalSecs { get; init; } = 300;

    /// <summary>Additional hourly recovery points; <c>0</c> keeps the latest only.</summary>
    public ushort RecoveryHistory { get; init; }

    /// <summary>Hours between application-consistent recovery points; <c>0</c> for none.</summary>
    public ushort AppConsistentIntervalHours { get; init; }

    /// <summary>WMI paths of the virtual hard disks that are replicated.</summary>
    public IReadOnlyList<string> IncludedDisks { get; init; } = [];

    public bool AutoResynchronize { get; init; }

    /// <summary>Start of the daily window for automatic resynchronization, in minutes since midnight.</summary>
    public ushort AutoResynchronizeStartMins { get; init; } = (18 * 60) + 30;

    /// <summary>End of that window, in minutes since midnight.</summary>
    public ushort AutoResynchronizeEndMins { get; init; } = 6 * 60;

    public bool ReplicateHostKvp { get; init; } = true;

    /// <summary>A reason why Hyper-V would refuse the settings.</summary>
    public string? Problem()
    {
        if (string.IsNullOrWhiteSpace(ReplicaServer))
        {
            return "Enter the name of the Replica server.";
        }

        if (ReplicaPort == 0)
        {
            return "The Replica server port must be between 1 and 65535.";
        }

        if (Authentication == ReplicationAuthentication.Certificate && string.IsNullOrWhiteSpace(CertificateThumbprint))
        {
            return "Certificate-based authentication needs a certificate.";
        }

        if (!IntervalsSecs.Contains(IntervalSecs))
        {
            return "The replication frequency must be 30 seconds, 5 minutes or 15 minutes.";
        }

        if (RecoveryHistory > MaxRecoveryHistory)
        {
            return string.Create(CultureInfo.InvariantCulture, $"Keep at most {MaxRecoveryHistory} additional recovery points.");
        }

        if (AppConsistentIntervalHours > MaxAppConsistentIntervalHours)
        {
            return string.Create(
                CultureInfo.InvariantCulture,
                $"Application-consistent recovery points can be at most {MaxAppConsistentIntervalHours} hours apart.");
        }

        return IncludedDisks.Count == 0 ? "Select at least one virtual hard disk to replicate." : null;
    }
}

/// <summary>A virtual hard disk that can be replicated.</summary>
/// <param name="SettingPath">WMI path, as in <see cref="ReplicationSettings.IncludedDisks"/>.</param>
/// <param name="FilePath">The file of the disk.</param>
public sealed record ReplicableDisk(string SettingPath, string FilePath);

/// <summary>What a recovery point holds.</summary>
public enum RecoveryPointKind
{
    Standard,
    ApplicationConsistent,

    /// <summary>Made by a planned failover: nothing of the primary is missing.</summary>
    PlannedFailover,
}

public static class RecoveryPointKinds
{
    private const string Prefix = "Microsoft:Hyper-V:Snapshot:Replica:";

    public static RecoveryPointKind? FromSystemType(string systemType)
    {
        ArgumentNullException.ThrowIfNull(systemType);
        if (!systemType.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        return systemType[Prefix.Length..] switch
        {
            "Standard" => RecoveryPointKind.Standard,
            "ApplicationConsistent" => RecoveryPointKind.ApplicationConsistent,
            "PlannedFailover" => RecoveryPointKind.PlannedFailover,
            _ => null,
        };
    }

    public static string Label(this RecoveryPointKind kind) => kind switch
    {
        RecoveryPointKind.Standard => "Standard",
        RecoveryPointKind.ApplicationConsistent => "Application-consistent",
        _ => "Planned failover",
    };
}

/// <summary>A recovery point of a replica.</summary>
/// <param name="Path">WMI path of the snapshot settings.</param>
/// <param name="CreationTime">When it was made.</param>
/// <param name="Kind">What it holds.</param>
public sealed record RecoveryPoint(string Path, string CreationTime, RecoveryPointKind Kind);

/// <summary>Everything that the replication dialogs show about a virtual machine.</summary>
public sealed record VmReplicationDetails
{
    public string VmId { get; init; } = "";

    public string VmName { get; init; } = "";

    public VmReplicationInfo Info { get; init; } = new();

    public ReplicationSettings Settings { get; init; } = new();

    public ReplicationSettings? ExtendedSettings { get; init; }

    public IReadOnlyList<ReplicableDisk> Disks { get; init; } = [];

    /// <summary>Newest first.</summary>
    public IReadOnlyList<RecoveryPoint> RecoveryPoints { get; init; } = [];
}

/// <summary>How the first copy of the disks reaches the replica server.</summary>
public abstract record InitialReplicationMethod
{
    private InitialReplicationMethod()
    {
    }

    public static InitialReplicationMethod OverNetwork { get; } = new OverNetworkMethod();

    /// <summary>The replica server already has a copy of the virtual machine, a restored backup for instance.</summary>
    public static InitialReplicationMethod ExistingReplica { get; } = new ExistingReplicaMethod();

    /// <summary>Export to a folder, for <see cref="ReplicationActionKind.ImportInitialReplica"/> on the replica server.</summary>
    public static InitialReplicationMethod ExternalMedia(string exportPath) => new ExternalMediaMethod(exportPath);

    /// <summary>The <c>InitialReplicationType</c> of the method.</summary>
    public ushort Code => this switch
    {
        ExternalMediaMethod => 2,
        ExistingReplicaMethod => 3,
        _ => 1,
    };

    public sealed record OverNetworkMethod : InitialReplicationMethod;

    public sealed record ExternalMediaMethod(string ExportPath) : InitialReplicationMethod;

    public sealed record ExistingReplicaMethod : InitialReplicationMethod;
}

/// <summary>When and how to start the initial replication.</summary>
public sealed record InitialReplicationSpec
{
    public InitialReplicationMethod Method { get; init; } = InitialReplicationMethod.OverNetwork;

    /// <summary>DMTF date and time; null starts now.</summary>
    public string? StartTime { get; init; }
}

/// <summary>What the replication wizard does once its settings are known.</summary>
public enum ReplicationWizardKind
{
    Enable,
    Extend,
    Reverse,
}

/// <summary>Specification of the replication wizard: enable, extend or reverse.</summary>
public sealed record EnableReplicationSpec
{
    public required string VmId { get; init; }

    public ReplicationWizardKind Kind { get; init; }

    public required ReplicationSettings Settings { get; init; }

    /// <summary>Null leaves the initial replication to be started later.</summary>
    public InitialReplicationSpec? Initial { get; init; }
}

/// <summary>Counters of one replication link since they were last reset (<c>Msvm_ReplicationStatistics</c>).</summary>
public sealed record ReplicationStatistics
{
    public string StartTime { get; init; } = "";

    public string EndTime { get; init; } = "";

    public uint Successful { get; init; }

    public uint Missed { get; init; }

    public uint Failed { get; init; }

    public uint NetworkFailures { get; init; }

    public uint AppConsistentFailures { get; init; }

    public ulong AverageSizeBytes { get; init; }

    public ulong MaxSizeBytes { get; init; }

    public ulong PendingSizeBytes { get; init; }

    public uint AverageLatencySecs { get; init; }

    public uint MaxLatencySecs { get; init; }

    public string LastTestFailoverTime { get; init; } = "";

    /// <summary>Replications that were due in the period.</summary>
    public uint Expected => SaturatingAdd(Successful, Missed);

    /// <summary>Errors of all kinds in the period.</summary>
    public uint Errors => SaturatingAdd(SaturatingAdd(Failed, NetworkFailures), AppConsistentFailures);

    private static uint SaturatingAdd(uint a, uint b) => a > uint.MaxValue - b ? uint.MaxValue : a + b;
}

/// <summary>Health of one replication link.</summary>
public sealed record ReplicationLinkHealth
{
    public ReplicationRelationship Relationship { get; init; } = new();

    public string PrimaryServer { get; init; } = "";

    public string ReplicaServer { get; init; } = "";

    public ReplicationStatistics Statistics { get; init; } = new();

    /// <summary>Messages of Hyper-V about what is wrong.</summary>
    public IReadOnlyList<string> Issues { get; init; } = [];
}

/// <summary>Health of a virtual machine's replication, for the Replication Health window.</summary>
public sealed record ReplicationHealthReport
{
    public string VmId { get; init; } = "";

    public string VmName { get; init; } = "";

    public ReplicationMode Mode { get; init; }

    public ReplicationLinkHealth Primary { get; init; } = new();

    public ReplicationLinkHealth? Extended { get; init; }

    /// <summary>The report of a link as comma-separated values, for "Save As".</summary>
    public string ToCsv(ReplicationLink link)
    {
        var health = link == ReplicationLink.Extended ? Extended ?? Primary : Primary;
        var stats = health.Statistics;
        string Number(ulong value) => value.ToString(CultureInfo.InvariantCulture);
        var rows = new List<(string Name, string Value)>
        {
            ("Virtual machine", VmName),
            ("Replication type", Mode.Label()),
            ("Replication state", health.Relationship.State.Label()),
            ("Replication health", health.Relationship.Health.Label()),
            ("Primary server", health.PrimaryServer),
            ("Replica server", health.ReplicaServer),
            ("Statistics from", stats.StartTime),
            ("Statistics to", stats.EndTime),
            ("Average size (bytes)", Number(stats.AverageSizeBytes)),
            ("Maximum size (bytes)", Number(stats.MaxSizeBytes)),
            ("Average latency (seconds)", Number(stats.AverageLatencySecs)),
            ("Maximum latency (seconds)", Number(stats.MaxLatencySecs)),
            ("Successful replications", Number(stats.Successful)),
            ("Expected replications", Number(stats.Expected)),
            ("Errors", Number(stats.Errors)),
            ("Pending data (bytes)", Number(stats.PendingSizeBytes)),
            ("Last replication", health.Relationship.LastReplicationTime),
        };
        if (Mode.IsReplica())
        {
            rows.Add(("Last test failover", stats.LastTestFailoverTime));
        }

        rows.AddRange(health.Issues.Select(issue => ("Issue", issue)));

        var csv = new StringBuilder();
        foreach (var (name, value) in rows)
        {
            csv.Append(CsvField(name)).Append(',').Append(CsvField(value)).Append("\r\n");
        }

        return csv.ToString();
    }

    private static string CsvField(string value) =>
        value.AsSpan().IndexOfAny("\",\r\n") >= 0 ? $"\"{value.Replace("\"", "\"\"", StringComparison.Ordinal)}\"" : value;
}

/// <summary>Hyper-V Replica configuration of a host (<c>Msvm_ReplicationServiceSettingData</c> and its authorization entries).</summary>
public sealed record HostReplicationSettings
{
    public string SettingPath { get; init; } = "";

    public bool RecoveryServerEnabled { get; init; }

    public bool KerberosHttpEnabled { get; init; }

    public ushort HttpPort { get; init; }

    public bool CertHttpsEnabled { get; init; }

    public ushort HttpsPort { get; init; }

    public string CertThumbprint { get; init; } = "";

    /// <summary>Accept every authenticated server: Hyper-V keeps that as an entry for <see cref="ReplicationConstants.AnyPrimaryServer"/>.</summary>
    public bool AllowAnyAuthenticatedServer { get; init; }

    /// <summary>Where the replicas of any server are stored.</summary>
    public string DefaultStorageLocation { get; init; } = "";

    /// <summary>The <c>AllowedAuthenticationType</c> of the settings: a set of <see cref="ReplicationAuthentication"/> codes.</summary>
    public ushort AuthenticationCode => (KerberosHttpEnabled, CertHttpsEnabled) switch
    {
        (true, true) => 3,
        (false, true) => 2,
        (true, false) => 1,
        (false, false) => 0,
    };

    /// <summary>A reason why the settings cannot be saved. <paramref name="entries"/> are the servers authorized one by one.</summary>
    public string? Problem(IReadOnlyCollection<ReplicationAuthEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (!RecoveryServerEnabled)
        {
            return null;
        }

        if (!KerberosHttpEnabled && !CertHttpsEnabled)
        {
            return "Select at least one authentication type for the Replica server.";
        }

        if ((KerberosHttpEnabled && HttpPort == 0) || (CertHttpsEnabled && HttpsPort == 0))
        {
            return "Replica server ports must be between 1 and 65535.";
        }

        if (KerberosHttpEnabled && CertHttpsEnabled && HttpPort == HttpsPort)
        {
            return "Kerberos and certificate-based authentication need different ports.";
        }

        if (CertHttpsEnabled && string.IsNullOrWhiteSpace(CertThumbprint))
        {
            return "Select a certificate for certificate-based authentication.";
        }

        if (AllowAnyAuthenticatedServer)
        {
            if (string.IsNullOrWhiteSpace(DefaultStorageLocation))
            {
                return "Enter the default location for Replica files.";
            }
        }
        else if (entries.Count == 0)
        {
            return "Authorize at least one primary server, or allow any authenticated server.";
        }

        return null;
    }

    /// <summary>Whether a primary that authenticates so could replicate here.</summary>
    public bool Accepts(ReplicationAuthentication authentication) =>
        authentication == ReplicationAuthentication.Kerberos ? KerberosHttpEnabled : CertHttpsEnabled;
}

/// <summary>A primary server that may replicate to this host (<c>Msvm_ReplicationAuthorizationSettingData</c>).</summary>
public sealed record ReplicationAuthEntry
{
    public string Path { get; init; } = "";

    /// <summary>A server name, or <c>*.domain</c> for all the servers of a domain.</summary>
    public string AllowedPrimaryServer { get; init; } = "";

    public string StorageLocation { get; init; } = "";

    public string TrustGroup { get; init; } = "";

    /// <summary>Whether the entry authorizes <paramref name="server"/>.</summary>
    public bool Allows(string server)
    {
        ArgumentNullException.ThrowIfNull(server);
        var allowed = AllowedPrimaryServer.Trim();
        if (allowed == ReplicationConstants.AnyPrimaryServer || allowed.Equals(server, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!allowed.StartsWith('*'))
        {
            return false;
        }

        var suffix = allowed[1..];
        return suffix.StartsWith('.')
            && server.Length > suffix.Length
            && server.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>A certificate of the host's personal store, for certificate-based replication.</summary>
public sealed record HostCertificate
{
    public string Thumbprint { get; init; } = "";

    public string Subject { get; init; } = "";

    public string Issuer { get; init; } = "";

    public string NotAfter { get; init; } = "";
}

/// <summary>Options of a planned failover.</summary>
public sealed record PlannedFailoverSpec
{
    public required string VmId { get; init; }

    /// <summary>Replicate back to this server once the replica has taken over.</summary>
    public bool ReverseReplication { get; init; }

    /// <summary>Start the virtual machine on the replica server.</summary>
    public bool StartVm { get; init; }
}

/// <summary>A step of a planned failover, in order.</summary>
public enum PlannedFailoverStep
{
    CheckVmIsOff,
    CheckReplicaIsNotExtended,
    CheckReverseConfiguration,
    SendPendingChanges,
    FailOver,
    ReverseReplication,
    StartVm,
}

public static class PlannedFailoverSteps
{
    public static IReadOnlyList<PlannedFailoverStep> All { get; } =
    [
        PlannedFailoverStep.CheckVmIsOff,
        PlannedFailoverStep.CheckReplicaIsNotExtended,
        PlannedFailoverStep.CheckReverseConfiguration,
        PlannedFailoverStep.SendPendingChanges,
        PlannedFailoverStep.FailOver,
        PlannedFailoverStep.ReverseReplication,
        PlannedFailoverStep.StartVm,
    ];

    public static string Label(this PlannedFailoverStep step) => step switch
    {
        PlannedFailoverStep.CheckVmIsOff => "Check that the virtual machine is turned off",
        PlannedFailoverStep.CheckReplicaIsNotExtended => "Check that the replica is not extended to another server",
        PlannedFailoverStep.CheckReverseConfiguration => "Check that this server accepts reverse replication",
        PlannedFailoverStep.SendPendingChanges => "Send the changes not yet replicated",
        PlannedFailoverStep.FailOver => "Fail over to the Replica server",
        PlannedFailoverStep.ReverseReplication => "Reverse the replication direction",
        _ => "Start the virtual machine on the Replica server",
    };

    public static bool IsNeeded(this PlannedFailoverStep step, PlannedFailoverSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        return step switch
        {
            PlannedFailoverStep.CheckReplicaIsNotExtended
                or PlannedFailoverStep.CheckReverseConfiguration
                or PlannedFailoverStep.ReverseReplication => spec.ReverseReplication,
            PlannedFailoverStep.StartVm => spec.StartVm,
            _ => true,
        };
    }
}
