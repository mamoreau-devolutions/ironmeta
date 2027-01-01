namespace Devolutions.HvManager.Core;

// TODO(wave2): rest of model/replication.rs (ReplicationSettings, ReplicationAction and VmReplicationInfo.AvailableActions,
// statistics, CSV reports, HostCertificate, planned failover, recovery points...).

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
