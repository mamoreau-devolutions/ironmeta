using System.Net;

namespace Devolutions.HvManager.Core;

/// <summary>Enabled state of a Hyper-V virtual machine (<c>Msvm_ComputerSystem.EnabledState</c>).</summary>
public enum VmState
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
    RunningCritical = 32782,
    OffCritical = 32783,
    StoppingCritical = 32784,
    SavedCritical = 32785,
    PausedCritical = 32786,
    StartingCritical = 32787,
    ResetCritical = 32788,
    SavingCritical = 32789,
    PausingCritical = 32790,
    ResumingCritical = 32791,
    FastSavedCritical = 32792,
    FastSavingCritical = 32793,
    Other = 65535,
}

public static class VmStateExtensions
{
    public static VmState FromCim(int code) => code switch
    {
        0 => VmState.Unknown,
        2 => VmState.Running,
        3 => VmState.Off,
        4 => VmState.Stopping,
        6 => VmState.Saved,
        9 => VmState.Paused,
        10 => VmState.Starting,
        11 => VmState.Resetting,
        32773 => VmState.Saving,
        32776 => VmState.Pausing,
        32777 => VmState.Resuming,
        32779 => VmState.FastSaved,
        32780 => VmState.FastSaving,
        32782 => VmState.RunningCritical,
        32783 => VmState.OffCritical,
        32784 => VmState.StoppingCritical,
        32785 => VmState.SavedCritical,
        32786 => VmState.PausedCritical,
        32787 => VmState.StartingCritical,
        32788 => VmState.ResetCritical,
        32789 => VmState.SavingCritical,
        32790 => VmState.PausingCritical,
        32791 => VmState.ResumingCritical,
        32792 => VmState.FastSavedCritical,
        32793 => VmState.FastSavingCritical,
        _ => VmState.Other,
    };

    public static string Label(this VmState state) => state switch
    {
        VmState.Unknown => "Unknown",
        VmState.Running => "Running",
        VmState.Off => "Off",
        VmState.Stopping => "Stopping",
        VmState.Saved or VmState.FastSaved => "Saved",
        VmState.Paused => "Paused",
        VmState.Starting => "Starting",
        VmState.Resetting => "Resetting",
        VmState.Saving or VmState.FastSaving => "Saving",
        VmState.Pausing => "Pausing",
        VmState.Resuming => "Resuming",
        VmState.RunningCritical => "Running (Critical)",
        VmState.OffCritical => "Off (Critical)",
        VmState.StoppingCritical => "Stopping (Critical)",
        VmState.SavedCritical or VmState.FastSavedCritical => "Saved (Critical)",
        VmState.PausedCritical => "Paused (Critical)",
        VmState.StartingCritical => "Starting (Critical)",
        VmState.ResetCritical => "Resetting (Critical)",
        VmState.SavingCritical or VmState.FastSavingCritical => "Saving (Critical)",
        VmState.PausingCritical => "Pausing (Critical)",
        VmState.ResumingCritical => "Resuming (Critical)",
        _ => "Transitioning",
    };

    public static bool IsRunning(this VmState s) => s is VmState.Running or VmState.RunningCritical;
    public static bool IsOff(this VmState s) => s is VmState.Off or VmState.OffCritical;
    public static bool IsSaved(this VmState s) =>
        s is VmState.Saved or VmState.SavedCritical or VmState.FastSaved or VmState.FastSavedCritical;
    public static bool IsPaused(this VmState s) => s is VmState.Paused or VmState.PausedCritical;

    public static bool CanStart(this VmState s) => s.IsOff() || s.IsSaved();
    public static bool CanTurnOff(this VmState s) => s.IsRunning() || s.IsPaused();
    public static bool CanShutDown(this VmState s) => s.IsRunning();
    public static bool CanSave(this VmState s) => s.IsRunning() || s.IsPaused();
    public static bool CanPause(this VmState s) => s.IsRunning();
    public static bool CanResume(this VmState s) => s.IsPaused();
    public static bool CanReset(this VmState s) => s.IsRunning() || s.IsPaused();
    public static bool CanDeleteSavedState(this VmState s) => s.IsSaved();
    public static bool CanDelete(this VmState s) => s.IsOff() || s.IsSaved();
}

/// <summary>Summary row for a virtual machine in the main VM list.</summary>
public sealed record VmSummary
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public VmState State { get; init; }
    public ushort ProcessorCount { get; init; }
    public ushort CpuUsage { get; init; }
    public ulong AssignedMemoryMb { get; init; }
    public ulong MemoryDemandMb { get; init; }
    public int? AvailableMemoryPct { get; init; }
    public TimeSpan Uptime { get; init; }
    public string Status { get; init; } = "";
    public string ConfigurationVersion { get; init; } = "";
    public byte Generation { get; init; } = 1;
    public string GuestOs { get; init; } = "";
    public IReadOnlyList<IPAddress> IpAddresses { get; init; } = [];
    public string CreationTime { get; init; } = "";
    public string Notes { get; init; } = "";
    public string Heartbeat { get; init; } = "";
    public string ReplicationState { get; init; } = "";
    public string ReplicationHealth { get; init; } = "";
    public string ActiveTask { get; init; } = "";
}

public sealed record VmMemoryDetails
{
    public bool DynamicMemoryEnabled { get; init; }
    public ulong StartupMb { get; init; }
    public ulong MinimumMb { get; init; }
    public ulong MaximumMb { get; init; }
    public uint BufferPercent { get; init; }
    public uint Weight { get; init; }
    public ulong AssignedMb { get; init; }
    public ulong DemandMb { get; init; }
    public string Status { get; init; } = "";
}

public sealed record VmNetworkAdapterInfo
{
    public string InstanceId { get; init; } = "";
    public string SettingPath { get; init; } = "";
    public string? ConnectionPath { get; init; }
    public string Name { get; init; } = "Network Adapter";
    public bool IsLegacy { get; init; }
    public string SwitchName { get; init; } = "Not connected";
    public string? SwitchId { get; init; }
    public string MacAddress { get; init; } = "";
    public bool StaticMacAddress { get; init; }
    public ushort? VlanId { get; init; }
    public string Status { get; init; } = "Not connected";
    public IReadOnlyList<IPAddress> IpAddresses { get; init; } = [];
    public bool MacSpoofingAllowed { get; init; }
    public bool DhcpGuard { get; init; }
    public bool RouterGuard { get; init; }
    public bool ProtectedNetwork { get; init; }
    public ushort PortMirroringMode { get; init; }
    public bool NicTeamingAllowed { get; init; }
    public bool VmqEnabled { get; init; }
    public bool IpsecOffloadEnabled { get; init; }
    public bool SriovEnabled { get; init; }
    public ulong MinBandwidthMbps { get; init; }
    public ulong MaxBandwidthMbps { get; init; }
}

public sealed record VmReplicationInfo
{
    public bool Enabled { get; init; }
    public string Mode { get; init; } = "Not Enabled";
    public string State { get; init; } = "Disabled";
    public string Health { get; init; } = "Not Applicable";
    public string PrimaryServer { get; init; } = "";
    public string ReplicaServer { get; init; } = "";
    public string LastReplicationTime { get; init; } = "";
}

public sealed record CheckpointNode
{
    public required string Id { get; init; }
    public required string Path { get; init; }
    public required string Name { get; init; }
    public string? ParentId { get; init; }
    public int Depth { get; init; }
    public bool IsCurrent { get; init; }
    public bool IsAutomatic { get; init; }
    public string Kind { get; init; } = "";
    public string CreationTime { get; init; } = "";
    public string Notes { get; init; } = "";
}

public sealed record VmThumbnail(ushort Width, ushort Height, byte[] Rgba);

public enum ControllerKind
{
    Ide,
    Scsi,
}

public static class ControllerKindExtensions
{
    public static string Label(this ControllerKind kind) => kind switch
    {
        ControllerKind.Ide => "IDE Controller",
        ControllerKind.Scsi => "SCSI Controller",
        _ => "Controller",
    };
}

public enum DriveKind
{
    HardDrive,
    DvdDrive,
}

public static class DriveKindExtensions
{
    public static string Label(this DriveKind kind) => kind switch
    {
        DriveKind.HardDrive => "Hard Drive",
        DriveKind.DvdDrive => "DVD Drive",
        _ => "Drive",
    };
}

public sealed record VmStorageController
{
    public string InstanceId { get; init; } = "";
    public string Path { get; init; } = "";
    public ControllerKind Kind { get; init; }
    public uint ControllerNumber { get; init; }
    public string Name { get; init; } = "";
    public List<VmDriveAttachment> Drives { get; init; } = [];
}

public sealed record VmDriveAttachment
{
    public string DrivePath { get; init; } = "";
    public string? MediaPath { get; init; }
    public DriveKind Kind { get; init; }
    public ControllerKind ControllerKind { get; init; }
    public uint ControllerNumber { get; init; }
    public uint ControllerLocation { get; init; }
    public string HostResourcePath { get; init; } = "";
    public ulong IopsReservation { get; init; }
    public ulong IopsLimit { get; init; }
}

public sealed record IntegrationServiceSetting
{
    public string ClassName { get; init; } = "";
    public string Path { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public bool Enabled { get; init; }
}

public enum AutoStartAction : ushort
{
    Nothing = 2,
    StartIfRunning = 3,
    AlwaysStart = 4,
}

public enum AutoStopAction : ushort
{
    TurnOff = 2,
    Save = 3,
    ShutDown = 4,
}

public enum CheckpointPolicy : ushort
{
    Disabled = 2,
    ProductionOrStandard = 3,
    ProductionOnly = 4,
    Standard = 5,
}

public static class PolicyLabelExtensions
{
    public static AutoStartAction AutoStartFromCim(ushort v) => v switch
    {
        2 => AutoStartAction.Nothing,
        4 => AutoStartAction.AlwaysStart,
        _ => AutoStartAction.StartIfRunning,
    };

    public static string Label(this AutoStartAction a) => a switch
    {
        AutoStartAction.Nothing => "Nothing",
        AutoStartAction.AlwaysStart => "Always start this virtual machine automatically",
        _ => "Automatically start if it was running when the service stopped",
    };

    public static AutoStopAction AutoStopFromCim(ushort v) => v switch
    {
        2 => AutoStopAction.TurnOff,
        4 => AutoStopAction.ShutDown,
        _ => AutoStopAction.Save,
    };

    public static string Label(this AutoStopAction a) => a switch
    {
        AutoStopAction.TurnOff => "Turn off the virtual machine",
        AutoStopAction.ShutDown => "Shut down the guest operating system",
        _ => "Save the virtual machine state",
    };

    public static CheckpointPolicy CheckpointPolicyFromCim(ushort v) => v switch
    {
        2 => CheckpointPolicy.Disabled,
        4 => CheckpointPolicy.ProductionOnly,
        5 => CheckpointPolicy.Standard,
        _ => CheckpointPolicy.ProductionOrStandard,
    };

    public static string Label(this CheckpointPolicy p) => p switch
    {
        CheckpointPolicy.Disabled => "Disabled",
        CheckpointPolicy.ProductionOnly => "Production only",
        CheckpointPolicy.Standard => "Standard checkpoints",
        _ => "Production (fallback to Standard)",
    };
}

public sealed record VmProcessorConfig
{
    public string Path { get; init; } = "";
    public uint VirtualProcessors { get; init; } = 1;
    public uint ReservePercent { get; init; }
    public uint LimitPercent { get; init; } = 100;
    public uint Weight { get; init; } = 100;
    public bool CompatibilityForMigration { get; init; }
    public bool LimitCpuid { get; init; }
    public bool ExposeVirtualizationExtensions { get; init; }
    public uint HwThreadsPerCore { get; init; }
    public uint MaxProcessorsPerNumaNode { get; init; }
    public ulong MaxMemoryMbPerNumaNode { get; init; }
    public uint MaxNumaNodesPerSocket { get; init; }
}

public sealed record VmFcAdapterInfo
{
    public string Path { get; init; } = "";
    public string Name { get; init; } = "Fibre Channel Adapter";
    public string SanPoolId { get; init; } = "";
    public string PrimaryWwnn { get; init; } = "";
    public string PrimaryWwpn { get; init; } = "";
    public string SecondaryWwnn { get; init; } = "";
    public string SecondaryWwpn { get; init; } = "";
}

public sealed record SecureBootTemplate(string Id, string Label);

public static class SecureBootTemplates
{
    public static readonly IReadOnlyList<SecureBootTemplate> All =
    [
        new("1734C6E8-3154-4DDA-BA5F-A874CC483422", "Microsoft Windows"),
        new("272E7447-90A4-4563-A4B9-8E4AB00526CE", "Microsoft UEFI Certificate Authority"),
        new("4292AE2B-EE2C-42B5-A969-DD8F8689F6F3", "Open Source Shielded VM"),
    ];
}

public sealed record VmSecurityConfig
{
    public string Path { get; init; } = "";
    public bool TpmEnabled { get; init; }
    public bool EncryptStateAndMigration { get; init; }
    public bool Shielded { get; init; }
    public bool SecureBootEnabled { get; init; }
    public string SecureBootTemplateId { get; init; } = "";
}

public sealed record VmComPortConfig
{
    public string Path { get; init; } = "";
    public string Name { get; init; } = "COM Port";
    public string PipePath { get; init; } = "";
}

public sealed record VmFullConfig
{
    public string VmId { get; init; } = "";
    public string VssdPath { get; init; } = "";
    public string Name { get; init; } = "";
    public string Notes { get; init; } = "";
    public byte Generation { get; init; } = 1;
    public string ConfigurationVersion { get; init; } = "";
    public bool BiosNumLock { get; init; }
    public List<string> BootOrder { get; init; } = [];
    public List<string> BootSourcePaths { get; init; } = [];
    public string FloppyPath { get; init; } = "";
    public string MemoryPath { get; init; } = "";
    public VmMemoryDetails Memory { get; init; } = new();
    public VmProcessorConfig Processor { get; init; } = new();
    public VmSecurityConfig Security { get; init; } = new();
    public List<VmStorageController> Controllers { get; init; } = [];
    public List<VmNetworkAdapterInfo> NetworkAdapters { get; init; } = [];
    public List<VmFcAdapterInfo> FcAdapters { get; init; } = [];
    public List<VmComPortConfig> ComPorts { get; init; } = [];
    public List<IntegrationServiceSetting> IntegrationServices { get; init; } = [];
    public CheckpointPolicy CheckpointPolicy { get; init; } = CheckpointPolicy.ProductionOrStandard;
    public bool AutomaticCheckpointsEnabled { get; init; }
    public string CheckpointFileLocation { get; init; } = "";
    public string SmartPagingFileLocation { get; init; } = "";
    public AutoStartAction AutoStartAction { get; init; } = AutoStartAction.StartIfRunning;
    public uint AutoStartDelaySecs { get; init; }
    public AutoStopAction AutoStopAction { get; init; } = AutoStopAction.Save;
}

public sealed record PhysicalGpuInfo
{
    public string Name { get; init; } = "";
    public string DevicePath { get; init; } = "";
    public bool Partitionable { get; init; }
    public ulong AvailableVramMb { get; init; }
    public uint MaxPartitions { get; init; }
}

public sealed record HostMigrationNetwork(string Path, string SubnetNumber, byte PrefixLength, uint Metric);

public sealed record HostReplicationSettings
{
    public string SettingPath { get; init; } = "";
    public bool RecoveryServerEnabled { get; init; }
    public bool KerberosHttpEnabled { get; init; }
    public ushort HttpPort { get; init; } = 80;
    public bool CertHttpsEnabled { get; init; }
    public ushort HttpsPort { get; init; } = 443;
    public string CertThumbprint { get; init; } = "";
    public bool AllowAnyAuthenticatedServer { get; init; }
    public string DefaultStorageLocation { get; init; } = "";
}

public sealed record ReplicationAuthEntry(string Path, string AllowedPrimaryServer, string StorageLocation, string TrustGroup);

public sealed record HostSettings
{
    public string ServiceSettingPath { get; init; } = "";
    public string? MigrationSettingPath { get; init; }
    public string HostName { get; init; } = "";
    public string DefaultVhdPath { get; init; } = "";
    public string DefaultVmPath { get; init; } = "";
    public bool NumaSpanningEnabled { get; init; }
    public bool EnhancedSessionModeEnabled { get; init; }
    public string MinMacAddress { get; init; } = "";
    public string MaxMacAddress { get; init; } = "";
    public string MinWwpnAddress { get; init; } = "";
    public string MaxWwpnAddress { get; init; } = "";
    public string CurrentWwnnAddress { get; init; } = "";
    public bool LiveMigrationEnabled { get; init; }
    public uint MaxLiveMigrations { get; init; }
    public uint MaxStorageMigrations { get; init; }
    public bool LiveMigrationCompression { get; init; }
    public bool LiveMigrationSmb { get; init; }
    public ushort LiveMigrationAuthType { get; init; }
    public List<HostMigrationNetwork> MigrationNetworks { get; init; } = [];
    public List<PhysicalGpuInfo> PhysicalGpus { get; init; } = [];
    public HostReplicationSettings Replication { get; init; } = new();
    public List<ReplicationAuthEntry> ReplicationAuthEntries { get; init; } = [];
}

public sealed record VirtualSwitchExtensionInfo(
    string Path, string Name, string Vendor, string Version, string ExtensionType, bool Enabled);

public sealed record HostHbaPort(string Path, string Name, string Wwnn, string Wwpn);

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

public enum VirtualSwitchType
{
    External,
    Internal,
    Private,
}

public static class VirtualSwitchTypeExtensions
{
    public static string Label(this VirtualSwitchType t) => t switch
    {
        VirtualSwitchType.External => "External",
        VirtualSwitchType.Internal => "Internal",
        VirtualSwitchType.Private => "Private",
        _ => "Internal",
    };
}

public sealed record VirtualSwitchInfo
{
    public string Id { get; init; } = "";
    public string Path { get; init; } = "";
    public string Name { get; init; } = "";
    public string Notes { get; init; } = "";
    public VirtualSwitchType SwitchType { get; init; }
    public string? ExternalAdapterName { get; init; }
    public bool AllowManagementOs { get; init; }
    public ushort? ManagementVlanId { get; init; }
    public bool IovPreferred { get; init; }
}

public sealed record PhysicalNetworkAdapter(string DeviceId, string Path, string Name, bool IsBound);

public sealed record VirtualSanInfo
{
    public string Id { get; init; } = "";
    public string Path { get; init; } = "";
    public string Name { get; init; } = "";
    public string Notes { get; init; } = "";
    public List<string> HbaPorts { get; init; } = [];
}

public enum VhdFormat : ushort
{
    Vhd = 2,
    Vhdx = 3,
    Vhds = 4,
}

public enum VhdType : ushort
{
    Fixed = 2,
    Dynamic = 3,
    Differencing = 4,
}

public static class VhdEnumExtensions
{
    public static VhdFormat FormatFromCim(ushort v) => v switch
    {
        2 => VhdFormat.Vhd,
        4 => VhdFormat.Vhds,
        _ => VhdFormat.Vhdx,
    };

    public static string Label(this VhdFormat f) => f switch
    {
        VhdFormat.Vhd => "VHD",
        VhdFormat.Vhds => "VHD Set (VHDS)",
        _ => "VHDX",
    };

    public static string Extension(this VhdFormat f) => f switch
    {
        VhdFormat.Vhd => "vhd",
        VhdFormat.Vhds => "vhds",
        _ => "vhdx",
    };

    public static VhdType TypeFromCim(ushort v) => v switch
    {
        2 => VhdType.Fixed,
        4 => VhdType.Differencing,
        _ => VhdType.Dynamic,
    };

    public static string Label(this VhdType t) => t switch
    {
        VhdType.Fixed => "Fixed size",
        VhdType.Differencing => "Differencing",
        _ => "Dynamically expanding",
    };
}

public sealed record VirtualHardDiskInfo
{
    public string Path { get; init; } = "";
    public VhdFormat Format { get; init; } = VhdFormat.Vhdx;
    public VhdType DiskType { get; init; } = VhdType.Dynamic;
    public ulong MaxInternalSizeBytes { get; init; }
    public ulong FileSizeBytes { get; init; }
    public ulong MinInternalSizeBytes { get; init; }
    public string ParentPath { get; init; } = "";
    public uint BlockSizeBytes { get; init; }
    public uint LogicalSectorSize { get; init; } = 512;
    public uint PhysicalSectorSize { get; init; } = 4096;
    public bool InUse { get; init; }
}

public abstract record NewVmDiskOption
{
    public sealed record CreateNew(string Path, ulong SizeGb) : NewVmDiskOption;
    public sealed record UseExisting(string Path) : NewVmDiskOption;
    public sealed record AttachLater : NewVmDiskOption;
}

public sealed record NewVmSpec
{
    public required string Name { get; init; }
    public string? StorePath { get; init; }
    public byte Generation { get; init; } = 2;
    public ulong StartupMemoryMb { get; init; } = 2048;
    public bool DynamicMemory { get; init; } = true;
    public string? SwitchId { get; init; }
    public NewVmDiskOption DiskOption { get; init; } = new NewVmDiskOption.AttachLater();
    public string? InstallIsoPath { get; init; }
}

public sealed record NewVhdSpec
{
    public required string Path { get; init; }
    public VhdFormat Format { get; init; } = VhdFormat.Vhdx;
    public VhdType DiskType { get; init; } = VhdType.Dynamic;
    public ulong MaxSizeBytes { get; init; }
    public string? ParentPath { get; init; }
}

public abstract record EditVhdOperation
{
    public sealed record Compact(string Path, VhdFormat Format) : EditVhdOperation;
    public sealed record Expand(string Path, ulong NewSizeBytes) : EditVhdOperation;
    public sealed record Convert(string SourcePath, string DestinationPath, VhdFormat Format, VhdType DiskType)
        : EditVhdOperation;
    public sealed record Merge(string SourcePath, string? DestinationPath) : EditVhdOperation;
}

public sealed record NewSwitchSpec
{
    public required string Name { get; init; }
    public string Notes { get; init; } = "";
    public VirtualSwitchType SwitchType { get; init; } = VirtualSwitchType.Internal;
    public string? ExternalAdapterPath { get; init; }
    public bool AllowManagementOs { get; init; } = true;
    public ushort? ManagementVlanId { get; init; }
    public bool IovPreferred { get; init; }
}

public sealed record ExportVmSpec(string VmId, string DestinationDirectory);

public enum ImportVmType
{
    RegisterInPlace,
    Restore,
    CopyNewId,
}

public static class ImportVmTypeExtensions
{
    public static string Label(this ImportVmType t) => t switch
    {
        ImportVmType.RegisterInPlace => "Register the virtual machine in-place (use existing unique ID)",
        ImportVmType.Restore => "Restore the virtual machine (use existing unique ID)",
        ImportVmType.CopyNewId => "Copy the virtual machine (create a new unique ID)",
        _ => t.ToString(),
    };
}

public sealed record ImportVmSpec(string DefinitionPath, string SnapshotFolder, ImportVmType ImportType);

public abstract record MoveVmSpec
{
    public sealed record MoveToHost(
        string VmId,
        string DestinationHost,
        bool IncludeStorage,
        string DestinationStoragePath) : MoveVmSpec;

    public sealed record MoveStorage(
        string VmId,
        string DestinationRoot,
        bool MoveAllToSingleLocation,
        string VhdDestination,
        string SnapshotDestination,
        string SmartPagingDestination) : MoveVmSpec;
}

public sealed record EnableReplicationSpec
{
    public required string VmId { get; init; }
    public required string ReplicaServer { get; init; }
    public ushort ReplicaPort { get; init; } = 80;
    public ushort AuthType { get; init; } = 1;
    public string CertThumbprint { get; init; } = "";
    public bool CompressionEnabled { get; init; } = true;
    public ushort FrequencySeconds { get; init; } = 300;
    public ushort RecoveryHistory { get; init; }
    public ushort AppConsistentIntervalHours { get; init; }
    public bool StartImmediately { get; init; } = true;
}

public sealed record ReplicationHealthStats
{
    public string VmId { get; init; } = "";
    public string VmName { get; init; } = "";
    public bool Enabled { get; init; }
    public string Mode { get; init; } = "";
    public string State { get; init; } = "";
    public string Health { get; init; } = "";
    public string PrimaryServer { get; init; } = "";
    public string ReplicaServer { get; init; } = "";
    public string LastReplicationTime { get; init; } = "";
    public uint SuccessfulReplications { get; init; }
    public uint MissedReplications { get; init; }
    public ulong AverageSizeBytes { get; init; }
    public ulong MaxSizeBytes { get; init; }
    public ulong AverageLatencySecs { get; init; }
    public List<string> Errors { get; init; } = [];
}

public enum ReplicationAction
{
    Pause,
    Resume,
    PlannedFailover,
    Failover,
    CommitFailover,
    CancelFailover,
    TestFailover,
    StopTestFailover,
    ReverseReplication,
    Resynchronize,
    RemoveReplication,
    ResetStatistics,
}

public sealed record VmDetailsSnapshot(
    IReadOnlyList<CheckpointNode> Checkpoints,
    VmMemoryDetails Memory,
    IReadOnlyList<VmNetworkAdapterInfo> Adapters,
    VmReplicationInfo Replication,
    VmThumbnail? Thumbnail);

/// <summary>Specification submitted by the Quick Create Virtual Machine dialog.</summary>
public sealed record QuickCreateSpec
{
    public required string Name { get; init; }
    public byte Generation { get; init; } = 2;
    public ulong StartupMemoryMb { get; init; } = 4096;
    public uint VirtualProcessors { get; init; } = 2;
    public string? SwitchId { get; init; }
    public string InstallSourcePath { get; init; } = "";
    public ulong NewDiskSizeGb { get; init; } = 64;
    public bool EnableSecureBoot { get; init; } = true;
    public string SecureBootTemplateId { get; init; } = "";
    public bool StartAfterCreate { get; init; }
}

/// <summary>Detailed metadata and editable properties for a Hyper-V checkpoint.</summary>
public sealed record CheckpointDetails
{
    public string VmId { get; init; } = "";
    public string CheckpointId { get; init; } = "";
    public string Path { get; init; } = "";
    public string Name { get; init; } = "";
    public string Notes { get; init; } = "";
    public string CreationTime { get; init; } = "";
    public string Kind { get; init; } = "";
    public bool IsCurrent { get; init; }
    public bool IsAutomatic { get; init; }
    public byte Generation { get; init; } = 1;
    public string ConfigurationVersion { get; init; } = "";
    public ulong MemoryMb { get; init; }
    public bool DynamicMemory { get; init; }
    public uint VirtualProcessors { get; init; }
    public IReadOnlyList<string> Disks { get; init; } = [];
    public IReadOnlyList<string> NetworkAdapters { get; init; } = [];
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
    public string ElapsedTime { get; init; } = "";
    public uint ErrorCode { get; init; }
    public string ErrorDescription { get; init; } = "";
    public bool Cancellable { get; init; }
}

/// <summary>Hyper-V / VMMS event log entry retrieved over WMI (<c>Win32_NTLogEvent</c>).</summary>
public sealed record HostEventLogEntry
{
    public ulong RecordNumber { get; init; }
    public string LogFile { get; init; } = "";
    public string SourceName { get; init; } = "";
    public uint EventCode { get; init; }
    public string EventType { get; init; } = "";
    public string TimeGenerated { get; init; } = "";
    public string Message { get; init; } = "";
}
