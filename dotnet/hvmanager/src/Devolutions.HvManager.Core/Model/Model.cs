using System.Net;

namespace Devolutions.HvManager.Core;

/// <summary>
/// Enabled state of a Hyper-V virtual machine (<c>Msvm_ComputerSystem.EnabledState</c>): the values are the CIM codes. Any
/// other value is the Rust <c>Other(code)</c>, labeled "Transitioning".
/// </summary>
public enum VmState : ushort
{
    Unknown = 0,
    Running = 2,
    Off = 3,
    Stopping = 4,
    Saved = 6,
    Paused = 9,
    Starting = 10,
    Resetting = 11,
    Saving = 32773,
    Pausing = 32776,
    Resuming = 32777,
    FastSaved = 32779,
    FastSaving = 32780,

    /// <summary>Shutting down because someone asked for it, even if programs do not agree.</summary>
    ForcedShutdown = 32781,

    /// <summary>Restarting for the same reason.</summary>
    ForcedRestart = 32782,
    Hibernated = 32783,

    /// <summary>The host updates a component of it.</summary>
    Servicing = 32784,
}

public static class VmStates
{
    /// <summary>Convert a CIM <c>EnabledState</c> code to a <see cref="VmState"/>.</summary>
    public static VmState FromCim(ushort code) => (VmState)code;

    /// <summary>Whether it is none of the named states: the Rust <c>Other</c>.</summary>
    public static bool IsOther(this VmState state) => !Enum.IsDefined(state);

    /// <summary>Display name matching standard Hyper-V terminology.</summary>
    public static string Label(this VmState state) => state switch
    {
        VmState.Unknown => "Unknown",
        VmState.Running => "Running",
        VmState.Off => "Off",
        VmState.Stopping => "Stopping",
        VmState.Saved => "Saved",
        VmState.Paused => "Paused",
        VmState.Starting => "Starting",
        VmState.Resetting => "Resetting",
        VmState.Saving => "Saving",
        VmState.Pausing => "Pausing",
        VmState.Resuming => "Resuming",
        VmState.FastSaved => "Saved",
        VmState.FastSaving => "Saving",
        VmState.ForcedShutdown => "Shutting down",
        VmState.ForcedRestart => "Restarting",
        VmState.Hibernated => "Hibernated",
        VmState.Servicing => "Being serviced",
        _ => "Transitioning",
    };

    public static bool IsRunning(this VmState state) => state == VmState.Running;

    public static bool IsOff(this VmState state) => state == VmState.Off;

    public static bool IsSaved(this VmState state) => state is VmState.Saved or VmState.FastSaved;

    public static bool IsPaused(this VmState state) => state == VmState.Paused;

    /// <summary>Whether it uses the processors and the memory of the host.</summary>
    public static bool UsesHost(this VmState state) => !state.IsOff() && !state.IsSaved() && state != VmState.Hibernated;
}

/// <summary>Summary row for a virtual machine in the main VM list.</summary>
public sealed record VmSummary
{
    /// <summary>Immutable VM GUID (<c>Msvm_ComputerSystem.Name</c>).</summary>
    public string Id { get; init; } = "";

    /// <summary>User-assigned display name (<c>ElementName</c>).</summary>
    public string Name { get; init; } = "";

    /// <summary>Current power state.</summary>
    public VmState State { get; init; }

    /// <summary>Number of assigned virtual processors.</summary>
    public ushort ProcessorCount { get; init; }

    /// <summary>Host CPU usage percentage.</summary>
    public ushort CpuUsage { get; init; }

    /// <summary>Currently assigned memory in MB.</summary>
    public ulong AssignedMemoryMb { get; init; }

    /// <summary>Running uptime.</summary>
    public TimeSpan Uptime { get; init; }

    /// <summary><c>OperationalStatus</c>, which limits what can be done.</summary>
    public IReadOnlyList<ushort> OperationalStatus { get; init; } = [];

    /// <summary>What is wrong, as the host says it; empty when nothing is.</summary>
    public string Status { get; init; } = "";

    /// <summary>Configuration version (e.g. <c>12.0</c>).</summary>
    public string ConfigurationVersion { get; init; } = "";

    /// <summary>VM generation (1 or 2).</summary>
    public byte Generation { get; init; }

    /// <summary>Guest OS name reported by integration services.</summary>
    public string GuestOs { get; init; } = "";

    /// <summary>Guest IP addresses reported by integration services.</summary>
    public IReadOnlyList<IPAddress> IpAddresses { get; init; } = [];

    /// <summary>Creation timestamp string.</summary>
    public string CreationTime { get; init; } = "";

    /// <summary>Notes / description.</summary>
    public string Notes { get; init; } = "";

    /// <summary>Heartbeat status label.</summary>
    public string Heartbeat { get; init; } = "";

    public VmReplicationInfo Replication { get; init; } = new();

    /// <summary>Whether the host has a newer version of configurations.</summary>
    public bool IsUpgradable { get; init; }

    /// <summary>Without those that the host makes for replication.</summary>
    public int CheckpointCount { get; init; }

    /// <summary>The checkpoint that the virtual machine continues from.</summary>
    public CurrentCheckpoint? CurrentCheckpoint { get; init; }

    public CheckpointPolicy CheckpointPolicy { get; init; } = CheckpointPolicy.ProductionOrStandard;

    /// <summary>Whether its guest can prepare its disks for a production checkpoint now.</summary>
    public bool CanMakeProductionCheckpoint { get; init; }

    /// <summary>Whether Hyper-V takes a checkpoint at each start.</summary>
    public bool HasAutomaticCheckpoints { get; init; }

    /// <summary>Whether it or one of its checkpoints holds the memory of a system that was running.</summary>
    public bool HasSavedState { get; init; }

    public EnhancedSession EnhancedSession { get; init; }

    /// <summary>The host protects it from its own administrators: it has no basic console.</summary>
    public bool IsShielded { get; init; }

    /// <summary>What the host does with the virtual machine at the moment.</summary>
    public VmTask? Task { get; init; }

    /// <summary>Equal when all the fields are, the lists item by item: the derived equality of Rust.</summary>
    public bool Equals(VmSummary? other) =>
        other is not null
        && OperationalStatus.SequenceEqual(other.OperationalStatus)
        && IpAddresses.SequenceEqual(other.IpAddresses)
        && SameScalars(other);

    public override int GetHashCode() => HashCode.Combine(Id, Name, State);

    private bool SameScalars(VmSummary other) =>
        Id == other.Id && Name == other.Name && State == other.State && ProcessorCount == other.ProcessorCount
        && CpuUsage == other.CpuUsage && AssignedMemoryMb == other.AssignedMemoryMb && Uptime == other.Uptime
        && Status == other.Status && ConfigurationVersion == other.ConfigurationVersion && Generation == other.Generation
        && GuestOs == other.GuestOs && CreationTime == other.CreationTime && Notes == other.Notes
        && Heartbeat == other.Heartbeat && Replication == other.Replication && IsUpgradable == other.IsUpgradable
        && CheckpointCount == other.CheckpointCount && CurrentCheckpoint == other.CurrentCheckpoint
        && CheckpointPolicy == other.CheckpointPolicy && CanMakeProductionCheckpoint == other.CanMakeProductionCheckpoint
        && HasAutomaticCheckpoints == other.HasAutomaticCheckpoints && HasSavedState == other.HasSavedState
        && EnhancedSession == other.EnhancedSession && IsShielded == other.IsShielded && Task == other.Task;
}

public sealed record CurrentCheckpoint
{
    public string Id { get; init; } = "";

    public string Name { get; init; } = "";

    /// <summary>Taken at a start.</summary>
    public bool IsAutomatic { get; init; }
}

/// <summary>What a new checkpoint is, when it is worth saying.</summary>
public enum CheckpointTaken
{
    /// <summary>What the user expects.</summary>
    Normal,

    /// <summary>One without the memory of the guest, which prepared its disks as for a backup.</summary>
    Production,

    /// <summary>A standard one, because the guest could not prepare its disks.</summary>
    StandardInstead,
}

/// <summary>An operation that runs on a virtual machine.</summary>
public sealed record VmTask
{
    /// <summary>WMI path of the job.</summary>
    public string Path { get; init; } = "";

    public string Name { get; init; } = "";

    public ushort Percent { get; init; }

    public bool IsCancellable { get; init; }

    /// <summary>It moves the virtual machine to another host.</summary>
    public bool IsMove { get; init; }

    public string Label => $"{Name} ({Percent}%)";
}

/// <summary>Checkpoint tree node displayed in the Checkpoints pane.</summary>
public sealed record CheckpointNode
{
    /// <summary>Snapshot setting <c>InstanceID</c>.</summary>
    public string Id { get; init; } = "";

    /// <summary>WMI path of the snapshot <c>Msvm_VirtualSystemSettingData</c>.</summary>
    public string Path { get; init; } = "";

    /// <summary>User-visible checkpoint name.</summary>
    public string Name { get; init; } = "";

    /// <summary>Parent checkpoint <c>InstanceID</c> (if not a root checkpoint).</summary>
    public string? ParentId { get; init; }

    /// <summary>Nesting depth in the checkpoint tree (0 for roots).</summary>
    public int Depth { get; init; }

    /// <summary>True if the VM's current running/active state branches from this checkpoint.</summary>
    public bool IsCurrent { get; init; }

    /// <summary>True if created automatically by Hyper-V.</summary>
    public bool IsAutomatic { get; init; }

    /// <summary>Checkpoint kind (<c>Realized</c>, <c>Recovery</c>, <c>Replica:Standard</c>, etc.).</summary>
    public string Kind { get; init; } = "";

    public bool HasChildren { get; init; }

    public string Version { get; init; } = "";

    /// <summary>Formatted creation timestamp.</summary>
    public string CreationTime { get; init; } = "";

    /// <summary>Optional notes attached to this checkpoint.</summary>
    public string Notes { get; init; } = "";

    /// <summary>Whether the host made it for replication.</summary>
    public bool IsOfReplica => IsReplicaKind(Kind);

    /// <summary>Whether a backup that did not end left it.</summary>
    public bool IsOfRecovery => Kind == "Recovery";

    internal static bool IsReplicaKind(string kind) => kind.StartsWith("Replica", StringComparison.Ordinal);
}

/// <summary>Virtual machine screen thumbnail decoded to RGBA8.</summary>
public sealed record VmThumbnail(ushort Width, ushort Height, byte[] Rgba)
{
    public bool Equals(VmThumbnail? other) =>
        other is not null && Width == other.Width && Height == other.Height && Rgba.AsSpan().SequenceEqual(other.Rgba);

    public override int GetHashCode() => HashCode.Combine(Width, Height, Rgba.Length);
}

/// <summary>Storage controller (IDE or SCSI) attached to a VM.</summary>
public sealed record VmStorageController
{
    public string InstanceId { get; init; } = "";

    public string Path { get; init; } = "";

    public ControllerKind Kind { get; init; }

    public uint ControllerNumber { get; init; }

    public string Name { get; init; } = "";

    public IReadOnlyList<VmDriveAttachment> Drives { get; init; } = [];
}

/// <summary>Type of virtual storage controller.</summary>
public enum ControllerKind
{
    Ide,
    Scsi,
}

/// <summary>Kind of virtual drive attached to a controller.</summary>
public enum DriveKind
{
    HardDrive,
    DvdDrive,
}

public static class StorageKinds
{
    public static string Label(this ControllerKind kind) => kind switch
    {
        ControllerKind.Ide => "IDE Controller",
        ControllerKind.Scsi => "SCSI Controller",
        _ => kind.ToString(),
    };

    public static string Label(this DriveKind kind) => kind switch
    {
        DriveKind.HardDrive => "Hard Drive",
        DriveKind.DvdDrive => "DVD Drive",
        _ => kind.ToString(),
    };
}

/// <summary>Hard drive or DVD drive attached to an IDE or SCSI controller slot.</summary>
public sealed record VmDriveAttachment
{
    /// <summary>WMI path of the drive (<c>Msvm_ResourceAllocationSettingData</c>).</summary>
    public string DrivePath { get; init; } = "";

    /// <summary>WMI path of the mounted disk/ISO (<c>Msvm_StorageAllocationSettingData</c>), if media is attached.</summary>
    public string? MediaPath { get; init; }

    public DriveKind Kind { get; init; }

    public ControllerKind ControllerKind { get; init; }

    public uint ControllerNumber { get; init; }

    public uint ControllerLocation { get; init; }

    /// <summary>Path to VHD/VHDX/ISO file on the Hyper-V host, or empty if no media is mounted.</summary>
    public string HostResourcePath { get; init; } = "";

    /// <summary>Minimum IOPS reservation (0 = disabled).</summary>
    public ulong IopsReservation { get; init; }

    /// <summary>Maximum IOPS limit (0 = unlimited).</summary>
    public ulong IopsLimit { get; init; }
}

/// <summary>Guest integration service toggle entry in VM Settings.</summary>
public sealed record IntegrationServiceSetting
{
    /// <summary>WMI class name (e.g. <c>Msvm_ShutdownComponentSettingData</c>).</summary>
    public string ClassName { get; init; } = "";

    /// <summary>WMI object path for <c>ModifyResourceSettings</c>.</summary>
    public string Path { get; init; } = "";

    /// <summary>Friendly service name (<c>Operating system shutdown</c>, <c>Time synchronization</c>, etc.).</summary>
    public string DisplayName { get; init; } = "";

    /// <summary>Enabled state (<c>EnabledState == 2</c>).</summary>
    public bool Enabled { get; init; }
}

/// <summary>Automatic start action configured for a VM: the values are the CIM codes.</summary>
public enum AutoStartAction : ushort
{
    Nothing = 2,
    StartIfRunning = 3,
    AlwaysStart = 4,
}

/// <summary>Automatic stop action configured for a VM when the host shuts down: the values are the CIM codes.</summary>
public enum AutoStopAction : ushort
{
    TurnOff = 2,
    Save = 3,
    ShutDown = 4,
}

/// <summary>User checkpoint policy for a VM (<c>UserSnapshotType</c>): the values are the CIM codes.</summary>
public enum CheckpointPolicy : ushort
{
    Disabled = 2,
    ProductionOrStandard = 3,
    ProductionOnly = 4,
    Standard = 5,
}

public static class AutoStartActions
{
    /// <summary>The default of Rust: what <c>default(AutoStartAction)</c> (0) is not.</summary>
    public const AutoStartAction Default = AutoStartAction.StartIfRunning;

    public static IReadOnlyList<AutoStartAction> All { get; } =
        [AutoStartAction.Nothing, AutoStartAction.StartIfRunning, AutoStartAction.AlwaysStart];

    public static AutoStartAction FromCim(ushort code) => code switch
    {
        2 => AutoStartAction.Nothing,
        4 => AutoStartAction.AlwaysStart,
        _ => AutoStartAction.StartIfRunning,
    };

    public static string Label(this AutoStartAction action) => action switch
    {
        AutoStartAction.Nothing => "Nothing",
        AutoStartAction.AlwaysStart => "Always start this virtual machine automatically",
        _ => "Automatically start if it was running when the service stopped",
    };
}

public static class AutoStopActions
{
    /// <summary>The default of Rust: what <c>default(AutoStopAction)</c> (0) is not.</summary>
    public const AutoStopAction Default = AutoStopAction.Save;

    public static IReadOnlyList<AutoStopAction> All { get; } = [AutoStopAction.Save, AutoStopAction.TurnOff, AutoStopAction.ShutDown];

    public static AutoStopAction FromCim(ushort code) => code switch
    {
        2 => AutoStopAction.TurnOff,
        4 => AutoStopAction.ShutDown,
        _ => AutoStopAction.Save,
    };

    public static string Label(this AutoStopAction action) => action switch
    {
        AutoStopAction.TurnOff => "Turn off the virtual machine",
        AutoStopAction.ShutDown => "Shut down the guest operating system",
        _ => "Save the virtual machine state",
    };
}

public static class CheckpointPolicies
{
    /// <summary>The default of Rust: what <c>default(CheckpointPolicy)</c> (0) is not.</summary>
    public const CheckpointPolicy Default = CheckpointPolicy.ProductionOrStandard;

    public static IReadOnlyList<CheckpointPolicy> All { get; } =
    [
        CheckpointPolicy.ProductionOrStandard,
        CheckpointPolicy.ProductionOnly,
        CheckpointPolicy.Standard,
        CheckpointPolicy.Disabled,
    ];

    public static CheckpointPolicy FromCim(ushort code) => code switch
    {
        2 => CheckpointPolicy.Disabled,
        4 => CheckpointPolicy.ProductionOnly,
        5 => CheckpointPolicy.Standard,
        _ => CheckpointPolicy.ProductionOrStandard,
    };

    public static string Label(this CheckpointPolicy policy) => policy switch
    {
        CheckpointPolicy.Disabled => "Disabled",
        CheckpointPolicy.ProductionOnly => "Production only",
        CheckpointPolicy.Standard => "Standard checkpoints",
        _ => "Production (fallback to Standard)",
    };
}

/// <summary>Physical GPU reported by the Hyper-V host (<c>Msvm_PartitionableGpu</c> / <c>Win32_VideoController</c>).</summary>
public sealed record PhysicalGpuInfo
{
    public string Name { get; init; } = "";

    public string DevicePath { get; init; } = "";

    public bool Partitionable { get; init; }

    public ulong AvailableVramMb { get; init; }

    public uint MaxPartitions { get; init; }
}

/// <summary>Live migration network subnet entry (<c>Msvm_VirtualSystemMigrationNetworkSettingData</c>).</summary>
public sealed record HostMigrationNetwork
{
    public string Path { get; init; } = "";

    public string SubnetNumber { get; init; } = "";

    public byte PrefixLength { get; init; }

    public uint Metric { get; init; }
}

/// <summary>Hyper-V Host Settings (<c>Msvm_VirtualSystemManagementServiceSettingData</c> + migration + replication).</summary>
public sealed record HostSettings
{
    public string ServiceSettingPath { get; init; } = "";

    public string? MigrationSettingPath { get; init; }

    public string HostName { get; init; } = "";

    public string DefaultVhdPath { get; init; } = "";

    public string DefaultVmPath { get; init; } = "";

    public bool NumaSpanningEnabled { get; init; }

    public bool EnhancedSessionModeEnabled { get; init; }

    public bool LiveMigrationEnabled { get; init; }

    public uint MaxLiveMigrations { get; init; }

    public uint MaxStorageMigrations { get; init; }

    public bool LiveMigrationCompression { get; init; }

    public bool LiveMigrationSmb { get; init; }

    /// <summary><c>0</c> = CredSSP, <c>1</c> = Kerberos.</summary>
    public uint LiveMigrationAuthType { get; init; }

    /// <summary>Accept live migrations on any network; <see cref="MigrationNetworks"/> are not used then.</summary>
    public bool UsesAnyMigrationNetwork { get; init; }

    public IReadOnlyList<HostMigrationNetwork> MigrationNetworks { get; init; } = [];

    public IReadOnlyList<PhysicalGpuInfo> PhysicalGpus { get; init; } = [];

    public HostReplicationSettings Replication { get; init; } = new();

    public IReadOnlyList<ReplicationAuthEntry> ReplicationAuthEntries { get; init; } = [];

    /// <summary>The Hyper-V Replica Broker of the failover cluster of this host, which sets replication for all its nodes.</summary>
    public string? ReplicaBroker { get; init; }
}

/// <summary>Summary information about a connected Hyper-V host.</summary>
public sealed record HostInfo
{
    public string HostName { get; init; } = "";

    public string OsCaption { get; init; } = "";

    public string OsVersion { get; init; } = "";

    public uint LogicalProcessors { get; init; }

    public ulong TotalMemoryMb { get; init; }

    public bool VmmsRunning { get; init; }

    public string TransportLabel { get; init; } = "";
}

/// <summary>Active or recent Hyper-V background job (<c>Msvm_ConcreteJob</c>).</summary>
public sealed record HyperVJobInfo
{
    public string InstanceId { get; init; } = "";

    public string Path { get; init; } = "";

    public string Name { get; init; } = "";

    public string Description { get; init; } = "";

    public ushort JobState { get; init; }

    public string StateLabel { get; init; } = "";

    public string Status { get; init; } = "";

    public ushort PercentComplete { get; init; }

    public string StartTime { get; init; } = "";

    public uint ErrorCode { get; init; }

    public string ErrorDescription { get; init; } = "";

    public bool Cancellable { get; init; }

    /// <summary>Whether it has not ended.</summary>
    public bool IsRunning => JobState is >= 2 and <= 6;
}

/// <summary>An event that Hyper-V logged: from its own channels, or from the classic System log (<c>Win32_NTLogEvent</c>).</summary>
public sealed record HostEventLogEntry
{
    public ulong RecordNumber { get; init; }

    /// <summary>The channel, such as <c>Microsoft-Windows-Hyper-V-VMMS/Admin</c>, or <c>System</c>.</summary>
    public string LogFile { get; init; } = "";

    public string SourceName { get; init; } = "";

    public uint EventCode { get; init; }

    public string EventType { get; init; } = "";

    public string TimeGenerated { get; init; } = "";

    public string Message { get; init; } = "";
}

/// <summary>The events of Hyper-V on a host, the newest first.</summary>
public sealed record HostEvents
{
    public IReadOnlyList<HostEventLogEntry> Events { get; init; } = [];

    /// <summary>Why the channels of Hyper-V were not read, and only the System log was: null when they were.</summary>
    public string? ClassicReason { get; init; }
}
