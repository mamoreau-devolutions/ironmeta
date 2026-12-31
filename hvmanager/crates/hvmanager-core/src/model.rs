//! Clean-room domain model for Hyper-V hosts, virtual machines, checkpoints, switches, storage, and wizards.

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Enabled state of a Hyper-V virtual machine (`Msvm_ComputerSystem.EnabledState`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VmState {
    #[default]
    Unknown,
    Running,
    Off,
    Stopping,
    Saved,
    Paused,
    Starting,
    Resetting,
    Saving,
    Pausing,
    Resuming,
    FastSaved,
    FastSaving,
    RunningCritical,
    OffCritical,
    StoppingCritical,
    SavedCritical,
    PausedCritical,
    StartingCritical,
    ResetCritical,
    SavingCritical,
    PausingCritical,
    ResumingCritical,
    FastSavedCritical,
    FastSavingCritical,
    Other(u16),
}

impl VmState {
    /// Convert a CIM `EnabledState` code to a strongly typed [`VmState`].
    pub const fn from_cim(code: u16) -> Self {
        match code {
            0 => Self::Unknown,
            2 => Self::Running,
            3 => Self::Off,
            4 => Self::Stopping,
            6 => Self::Saved,
            9 => Self::Paused,
            10 => Self::Starting,
            11 => Self::Resetting,
            32773 => Self::Saving,
            32776 => Self::Pausing,
            32777 => Self::Resuming,
            32779 => Self::FastSaved,
            32780 => Self::FastSaving,
            32782 => Self::RunningCritical,
            32783 => Self::OffCritical,
            32784 => Self::StoppingCritical,
            32785 => Self::SavedCritical,
            32786 => Self::PausedCritical,
            32787 => Self::StartingCritical,
            32788 => Self::ResetCritical,
            32789 => Self::SavingCritical,
            32790 => Self::PausingCritical,
            32791 => Self::ResumingCritical,
            32792 => Self::FastSavedCritical,
            32793 => Self::FastSavingCritical,
            other => Self::Other(other),
        }
    }

    /// Display name matching standard Hyper-V terminology.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Running => "Running",
            Self::Off => "Off",
            Self::Stopping => "Stopping",
            Self::Saved => "Saved",
            Self::Paused => "Paused",
            Self::Starting => "Starting",
            Self::Resetting => "Resetting",
            Self::Saving => "Saving",
            Self::Pausing => "Pausing",
            Self::Resuming => "Resuming",
            Self::FastSaved => "Saved",
            Self::FastSaving => "Saving",
            Self::RunningCritical => "Running (Critical)",
            Self::OffCritical => "Off (Critical)",
            Self::StoppingCritical => "Stopping (Critical)",
            Self::SavedCritical => "Saved (Critical)",
            Self::PausedCritical => "Paused (Critical)",
            Self::StartingCritical => "Starting (Critical)",
            Self::ResetCritical => "Resetting (Critical)",
            Self::SavingCritical => "Saving (Critical)",
            Self::PausingCritical => "Pausing (Critical)",
            Self::ResumingCritical => "Resuming (Critical)",
            Self::FastSavedCritical => "Saved (Critical)",
            Self::FastSavingCritical => "Saving (Critical)",
            Self::Other(_) => "Transitioning",
        }
    }

    pub const fn is_running(self) -> bool {
        matches!(self, Self::Running | Self::RunningCritical)
    }

    pub const fn is_off(self) -> bool {
        matches!(self, Self::Off | Self::OffCritical)
    }

    pub const fn is_saved(self) -> bool {
        matches!(
            self,
            Self::Saved | Self::SavedCritical | Self::FastSaved | Self::FastSavedCritical
        )
    }

    pub const fn is_paused(self) -> bool {
        matches!(self, Self::Paused | Self::PausedCritical)
    }

    pub const fn can_start(self) -> bool {
        self.is_off() || self.is_saved()
    }

    pub const fn can_turn_off(self) -> bool {
        self.is_running() || self.is_paused()
    }

    pub const fn can_shut_down(self) -> bool {
        self.is_running()
    }

    pub const fn can_save(self) -> bool {
        self.is_running() || self.is_paused()
    }

    pub const fn can_pause(self) -> bool {
        self.is_running()
    }

    pub const fn can_resume(self) -> bool {
        self.is_paused()
    }

    pub const fn can_reset(self) -> bool {
        self.is_running() || self.is_paused()
    }

    pub const fn can_delete_saved_state(self) -> bool {
        self.is_saved()
    }

    pub const fn can_delete(self) -> bool {
        self.is_off() || self.is_saved()
    }
}

/// Summary row for a virtual machine in the main VM list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSummary {
    /// Immutable VM GUID (`Msvm_ComputerSystem.Name`).
    pub id: String,
    /// User-assigned display name (`ElementName`).
    pub name: String,
    /// Current power state.
    pub state: VmState,
    /// Number of assigned virtual processors.
    pub processor_count: u16,
    /// Host CPU usage percentage.
    pub cpu_usage: u16,
    /// Currently assigned memory in MB.
    pub assigned_memory_mb: u64,
    /// Current memory demand in MB (when reported).
    pub memory_demand_mb: u64,
    /// Available memory buffer percentage (None if static memory).
    pub available_memory_pct: Option<i32>,
    /// Running uptime.
    pub uptime: Duration,
    /// Human-readable operational status string.
    pub status: String,
    /// Configuration version (e.g. `12.0`).
    pub configuration_version: String,
    /// VM generation (1 or 2).
    pub generation: u8,
    /// Guest OS name reported by integration services.
    pub guest_os: String,
    /// Guest IP addresses reported by integration services.
    pub ip_addresses: Vec<IpAddr>,
    /// Creation timestamp string.
    pub creation_time: String,
    /// Notes / description.
    pub notes: String,
    /// Heartbeat status label.
    pub heartbeat: String,
    /// Replication state label.
    pub replication_state: String,
    /// Replication health label.
    pub replication_health: String,
    /// Whether the VM is currently running an active job/task.
    pub active_task: String,
}

/// Detailed memory metrics for the bottom Memory tab.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmMemoryDetails {
    pub dynamic_memory_enabled: bool,
    pub startup_mb: u64,
    pub minimum_mb: u64,
    pub maximum_mb: u64,
    pub buffer_percent: u32,
    pub weight: u32,
    pub assigned_mb: u64,
    pub demand_mb: u64,
    pub status: String,
}

/// Network adapter entry for the bottom Networking tab and VM Settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmNetworkAdapterInfo {
    /// WMI InstanceID of the synthetic/emulated port setting.
    pub instance_id: String,
    /// WMI object path of the port setting data.
    pub setting_path: String,
    /// WMI object path of the `Msvm_EthernetPortAllocationSettingData` connection (if connected).
    pub connection_path: Option<String>,
    /// Display name (e.g., `Network Adapter`).
    pub name: String,
    /// Whether this is a Legacy (emulated) adapter (Gen 1).
    pub is_legacy: bool,
    /// Name of the connected Virtual Switch (empty if Not connected).
    pub switch_name: String,
    /// GUID of the connected Virtual Switch (if connected).
    pub switch_id: Option<String>,
    /// Formatted MAC address (`00-15-5D-02-DC-01`).
    pub mac_address: String,
    /// True if MAC address is static rather than dynamic.
    pub static_mac_address: bool,
    /// Optional VLAN ID (if VLAN tagging is enabled).
    pub vlan_id: Option<u16>,
    /// Connection status label.
    pub status: String,
    /// Guest-reported IP addresses on this adapter.
    pub ip_addresses: Vec<IpAddr>,
    /// Enable MAC address spoofing.
    pub mac_spoofing_allowed: bool,
    /// Enable DHCP guard.
    pub dhcp_guard: bool,
    /// Enable Router guard.
    pub router_guard: bool,
    /// Protected network (move VM if network disconnects in cluster).
    pub protected_network: bool,
    /// Port mirroring mode (`0` = None, `1` = Destination, `2` = Source).
    pub port_mirroring_mode: u16,
    /// Enable NIC teaming in the guest OS.
    pub nic_teaming_allowed: bool,
    /// Enable Virtual Machine Queue (VMQ) hardware acceleration (`IovOffloadWeight` / `VmqWeight > 0`).
    pub vmq_enabled: bool,
    /// Enable IPsec task offloading (`IPSecOffloadLimit > 0`).
    pub ipsec_offload_enabled: bool,
    /// Enable Single-Root I/O Virtualization (SR-IOV) (`IovOffloadWeight > 0`).
    pub sriov_enabled: bool,
    /// Minimum bandwidth in Mbps (0 = unset).
    pub min_bandwidth_mbps: u64,
    /// Maximum bandwidth in Mbps (0 = unlimited).
    pub max_bandwidth_mbps: u64,
}

/// Replication information for the bottom Replication tab.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmReplicationInfo {
    pub enabled: bool,
    pub mode: String,
    pub state: String,
    pub health: String,
    pub primary_server: String,
    pub replica_server: String,
    pub last_replication_time: String,
}

/// Checkpoint tree node displayed in the Checkpoints pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointNode {
    /// Snapshot setting `InstanceID`.
    pub id: String,
    /// WMI path of the snapshot `Msvm_VirtualSystemSettingData`.
    pub path: String,
    /// User-visible checkpoint name.
    pub name: String,
    /// Parent checkpoint `InstanceID` (if not a root checkpoint).
    pub parent_id: Option<String>,
    /// Nesting depth in the checkpoint tree (0 for roots).
    pub depth: usize,
    /// True if the VM's current running/active state branches from this checkpoint.
    pub is_current: bool,
    /// True if created automatically by Hyper-V.
    pub is_automatic: bool,
    /// Checkpoint kind (`Realized`, `Recovery`, `Replica`, etc.).
    pub kind: String,
    /// Formatted creation timestamp.
    pub creation_time: String,
    /// Optional notes attached to this checkpoint.
    pub notes: String,
}

/// Virtual machine screen thumbnail decoded to RGBA8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmThumbnail {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

/// Storage controller (IDE or SCSI) attached to a VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmStorageController {
    pub instance_id: String,
    pub path: String,
    pub kind: ControllerKind,
    pub controller_number: u32,
    pub name: String,
    pub drives: Vec<VmDriveAttachment>,
}

/// Type of virtual storage controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControllerKind {
    Ide,
    Scsi,
}

impl ControllerKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ide => "IDE Controller",
            Self::Scsi => "SCSI Controller",
        }
    }
}

/// Hard drive or DVD drive attached to an IDE or SCSI controller slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmDriveAttachment {
    /// WMI path of the drive (`Msvm_ResourceAllocationSettingData`).
    pub drive_path: String,
    /// WMI path of the mounted disk/ISO (`Msvm_StorageAllocationSettingData`), if media is attached.
    pub media_path: Option<String>,
    pub kind: DriveKind,
    pub controller_kind: ControllerKind,
    pub controller_number: u32,
    pub controller_location: u32,
    /// Path to VHD/VHDX/ISO file on the Hyper-V host, or empty if no media is mounted.
    pub host_resource_path: String,
    /// Minimum IOPS reservation (0 = disabled).
    pub iops_reservation: u64,
    /// Maximum IOPS limit (0 = unlimited).
    pub iops_limit: u64,
}

/// Kind of virtual drive attached to a controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveKind {
    HardDrive,
    DvdDrive,
}

impl DriveKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::HardDrive => "Hard Drive",
            Self::DvdDrive => "DVD Drive",
        }
    }
}

/// Guest integration service toggle entry in VM Settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationServiceSetting {
    /// WMI class name (e.g. `Msvm_ShutdownComponentSettingData`).
    pub class_name: String,
    /// WMI object path for `ModifyResourceSettings`.
    pub path: String,
    /// Friendly service name (`Operating system shutdown`, `Time synchronization`, etc.).
    pub display_name: String,
    /// Enabled state (`EnabledState == 2`).
    pub enabled: bool,
}

/// Automatic start action configured for a VM.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoStartAction {
    Nothing = 2,
    #[default]
    StartIfRunning = 3,
    AlwaysStart = 4,
}

impl AutoStartAction {
    pub const fn from_cim(v: u16) -> Self {
        match v {
            2 => Self::Nothing,
            4 => Self::AlwaysStart,
            _ => Self::StartIfRunning,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Nothing => "Nothing",
            Self::StartIfRunning => "Automatically start if it was running when the service stopped",
            Self::AlwaysStart => "Always start this virtual machine automatically",
        }
    }

    pub const ALL: [Self; 3] = [Self::Nothing, Self::StartIfRunning, Self::AlwaysStart];
}

/// Automatic stop action configured for a VM when the host shuts down.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutoStopAction {
    TurnOff = 2,
    #[default]
    Save = 3,
    ShutDown = 4,
}

impl AutoStopAction {
    pub const fn from_cim(v: u16) -> Self {
        match v {
            2 => Self::TurnOff,
            4 => Self::ShutDown,
            _ => Self::Save,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::TurnOff => "Turn off the virtual machine",
            Self::Save => "Save the virtual machine state",
            Self::ShutDown => "Shut down the guest operating system",
        }
    }

    pub const ALL: [Self; 3] = [Self::Save, Self::TurnOff, Self::ShutDown];
}

/// User checkpoint policy for a VM (`UserSnapshotType`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointPolicy {
    Disabled = 2,
    #[default]
    ProductionOrStandard = 3,
    ProductionOnly = 4,
    Standard = 5,
}

impl CheckpointPolicy {
    pub const fn from_cim(v: u16) -> Self {
        match v {
            2 => Self::Disabled,
            4 => Self::ProductionOnly,
            5 => Self::Standard,
            _ => Self::ProductionOrStandard,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::ProductionOrStandard => "Production (fallback to Standard)",
            Self::ProductionOnly => "Production only",
            Self::Standard => "Standard checkpoints",
        }
    }

    pub const ALL: [Self; 4] = [
        Self::ProductionOrStandard,
        Self::ProductionOnly,
        Self::Standard,
        Self::Disabled,
    ];
}

/// Processor settings for a VM (`Msvm_ProcessorSettingData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmProcessorConfig {
    pub path: String,
    pub virtual_processors: u32,
    /// Reserve percentage (0..=100; WMI uses 0..=100_000).
    pub reserve_percent: u32,
    /// Maximum limit percentage (0..=100; WMI uses 0..=100_000).
    pub limit_percent: u32,
    /// Relative weight (0..=10_000).
    pub weight: u32,
    /// Migrate to a physical computer with a different processor version (`LimitProcessorFeatures`).
    pub compatibility_for_migration: bool,
    /// Run an older operating system such as Windows NT (`LimitCPUID`).
    pub limit_cpuid: bool,
    /// Expose hardware virtualization extensions for nested virtualization (`ExposeVirtualizationExtensions`).
    pub expose_virtualization_extensions: bool,
    /// Hardware threads per core (0 = host default, 1, 2).
    pub hw_threads_per_core: u32,
    /// Maximum virtual processors per NUMA node (`MaxProcessorsPerNumaNode`).
    pub max_processors_per_numa_node: u32,
    /// Maximum memory (MB) per NUMA node (`MaxMemoryBlocksPerNumaNode`).
    pub max_memory_mb_per_numa_node: u64,
    /// Maximum NUMA nodes allowed on a single physical socket (`MaxNumaNodesPerSocket`).
    pub max_numa_nodes_per_socket: u32,
}

/// Synthetic Fibre Channel adapter attached to a VM (`Msvm_SyntheticFcPortSettingData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmFcAdapterInfo {
    pub path: String,
    pub name: String,
    pub san_pool_id: String,
    pub primary_wwnn: String,
    pub primary_wwpn: String,
    pub secondary_wwnn: String,
    pub secondary_wwpn: String,
}

/// Known UEFI Secure Boot template IDs for Generation 2 VMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBootTemplate {
    pub id: &'static str,
    pub label: &'static str,
}

pub const SECURE_BOOT_TEMPLATES: [SecureBootTemplate; 3] = [
    SecureBootTemplate {
        id: "1734C6E8-3154-4DDA-BA5F-A874CC483422",
        label: "Microsoft Windows",
    },
    SecureBootTemplate {
        id: "272E7447-90A4-4563-A4B9-8E4AB00526CE",
        label: "Microsoft UEFI Certificate Authority",
    },
    SecureBootTemplate {
        id: "4292AE2B-EE2C-42B5-A969-DD8F8689F6F3",
        label: "Open Source Shielded VM",
    },
];

/// Security / vTPM settings for a Gen 2 VM (`Msvm_SecuritySettingData`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmSecurityConfig {
    pub path: String,
    pub tpm_enabled: bool,
    pub encrypt_state_and_migration: bool,
    pub shielded: bool,
    pub secure_boot_enabled: bool,
    pub secure_boot_template_id: String,
}

/// Serial COM port configuration (Generation 1 VMs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmComPortConfig {
    pub path: String,
    pub name: String,
    pub pipe_path: String,
}

/// Complete editable hardware & management configuration for the VM Settings dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmFullConfig {
    pub vm_id: String,
    pub vssd_path: String,
    pub name: String,
    pub notes: String,
    pub generation: u8,
    pub configuration_version: String,
    pub bios_num_lock: bool,
    pub boot_order: Vec<String>,
    /// WMI object paths for Gen 2 `Msvm_BootSourceSettingData` entries (matching `boot_order` indices).
    pub boot_source_paths: Vec<String>,
    /// Virtual floppy disk `.vfd` path for Gen 1 VMs (empty if None).
    pub floppy_path: String,
    pub memory_path: String,
    pub memory: VmMemoryDetails,
    pub processor: VmProcessorConfig,
    pub security: VmSecurityConfig,
    pub controllers: Vec<VmStorageController>,
    pub network_adapters: Vec<VmNetworkAdapterInfo>,
    pub fc_adapters: Vec<VmFcAdapterInfo>,
    pub com_ports: Vec<VmComPortConfig>,
    pub integration_services: Vec<IntegrationServiceSetting>,
    pub checkpoint_policy: CheckpointPolicy,
    pub automatic_checkpoints_enabled: bool,
    pub checkpoint_file_location: String,
    pub smart_paging_file_location: String,
    pub auto_start_action: AutoStartAction,
    pub auto_start_delay_secs: u32,
    pub auto_stop_action: AutoStopAction,
}

/// Physical GPU reported by the Hyper-V host (`Msvm_PartitionableGpu` / `Win32_VideoController`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalGpuInfo {
    pub name: String,
    pub device_path: String,
    pub partitionable: bool,
    pub available_vram_mb: u64,
    pub max_partitions: u32,
}

/// Live migration network subnet entry (`Msvm_VirtualSystemMigrationNetworkSettingData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMigrationNetwork {
    pub path: String,
    pub subnet_number: String,
    pub prefix_length: u8,
    pub metric: u32,
}

/// Hyper-V Replica host server configuration (`Msvm_ReplicationServiceSettingData`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostReplicationSettings {
    pub setting_path: String,
    pub recovery_server_enabled: bool,
    pub kerberos_http_enabled: bool,
    pub http_port: u16,
    pub cert_https_enabled: bool,
    pub https_port: u16,
    pub cert_thumbprint: String,
    pub allow_any_authenticated_server: bool,
    pub default_storage_location: String,
}

/// Allowed primary server authorization entry (`Msvm_ReplicationAuthorizationSettingData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationAuthEntry {
    pub path: String,
    pub allowed_primary_server: String,
    pub storage_location: String,
    pub trust_group: String,
}

/// Hyper-V Host Settings (`Msvm_VirtualSystemManagementServiceSettingData` + migration + replication).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSettings {
    pub service_setting_path: String,
    pub migration_setting_path: Option<String>,
    pub host_name: String,
    pub default_vhd_path: String,
    pub default_vm_path: String,
    pub numa_spanning_enabled: bool,
    pub enhanced_session_mode_enabled: bool,
    pub min_mac_address: String,
    pub max_mac_address: String,
    pub min_wwpn_address: String,
    pub max_wwpn_address: String,
    pub current_wwnn_address: String,
    pub live_migration_enabled: bool,
    pub max_live_migrations: u32,
    pub max_storage_migrations: u32,
    pub live_migration_compression: bool,
    pub live_migration_smb: bool,
    /// `0` = CredSSP, `1` = Kerberos.
    pub live_migration_auth_type: u16,
    pub migration_networks: Vec<HostMigrationNetwork>,
    pub physical_gpus: Vec<PhysicalGpuInfo>,
    pub replication: HostReplicationSettings,
    pub replication_auth_entries: Vec<ReplicationAuthEntry>,
}

/// Installed or attached Virtual Switch extension (`Msvm_EthernetSwitchExtension`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualSwitchExtensionInfo {
    pub path: String,
    pub name: String,
    pub vendor: String,
    pub version: String,
    pub extension_type: String,
    pub enabled: bool,
}

/// Physical Fibre Channel HBA port on the host (`Msvm_ExternalFcPort`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostHbaPort {
    pub path: String,
    pub name: String,
    pub wwnn: String,
    pub wwpn: String,
}

/// Summary information about a connected Hyper-V host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    pub host_name: String,
    pub os_caption: String,
    pub os_version: String,
    pub logical_processors: u32,
    pub total_memory_mb: u64,
    pub vmms_running: bool,
    pub transport_label: String,
}

/// Type of Hyper-V Virtual Switch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VirtualSwitchType {
    External,
    #[default]
    Internal,
    Private,
}

impl VirtualSwitchType {
    pub const fn label(self) -> &'static str {
        match self {
            Self::External => "External",
            Self::Internal => "Internal",
            Self::Private => "Private",
        }
    }

    pub const ALL: [Self; 3] = [Self::External, Self::Internal, Self::Private];
}

/// Virtual Switch displayed in Virtual Switch Manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualSwitchInfo {
    /// Switch GUID (`Msvm_VirtualEthernetSwitch.Name`).
    pub id: String,
    /// WMI path of `Msvm_VirtualEthernetSwitch`.
    pub path: String,
    /// Friendly switch name (`ElementName`).
    pub name: String,
    /// Notes / description.
    pub notes: String,
    /// Switch connectivity type.
    pub switch_type: VirtualSwitchType,
    /// Physical adapter name (if External).
    pub external_adapter_name: Option<String>,
    /// Whether the host management OS shares this adapter (if External).
    pub allow_management_os: bool,
    /// Optional management OS VLAN ID.
    pub management_vlan_id: Option<u16>,
    /// Whether SR-IOV is enabled on the switch.
    pub iov_preferred: bool,
}

/// Physical network interface on the Hyper-V host (`Msvm_ExternalEthernetPort`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalNetworkAdapter {
    pub device_id: String,
    pub path: String,
    pub name: String,
    pub is_bound: bool,
}

/// Virtual Fibre Channel SAN entry for Virtual SAN Manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualSanInfo {
    pub id: String,
    pub path: String,
    pub name: String,
    pub notes: String,
    pub hba_ports: Vec<String>,
}

/// Virtual hard disk format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VhdFormat {
    Vhd = 2,
    #[default]
    Vhdx = 3,
    Vhds = 4,
}

impl VhdFormat {
    pub const fn from_cim(v: u16) -> Self {
        match v {
            2 => Self::Vhd,
            4 => Self::Vhds,
            _ => Self::Vhdx,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Vhd => "VHD",
            Self::Vhdx => "VHDX",
            Self::Vhds => "VHD Set (VHDS)",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Vhd => "vhd",
            Self::Vhdx => "vhdx",
            Self::Vhds => "vhds",
        }
    }

    pub const ALL: [Self; 3] = [Self::Vhdx, Self::Vhd, Self::Vhds];
}

/// Virtual hard disk allocation type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VhdType {
    Fixed = 2,
    #[default]
    Dynamic = 3,
    Differencing = 4,
}

impl VhdType {
    pub const fn from_cim(v: u16) -> Self {
        match v {
            2 => Self::Fixed,
            4 => Self::Differencing,
            _ => Self::Dynamic,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Fixed => "Fixed size",
            Self::Dynamic => "Dynamically expanding",
            Self::Differencing => "Differencing",
        }
    }
}

/// Result of inspecting a virtual hard disk on the Hyper-V host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualHardDiskInfo {
    pub path: String,
    pub format: VhdFormat,
    pub disk_type: VhdType,
    pub max_internal_size_bytes: u64,
    pub file_size_bytes: u64,
    pub min_internal_size_bytes: u64,
    pub parent_path: String,
    pub block_size_bytes: u32,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub in_use: bool,
}

/// Specification submitted by the New Virtual Machine Wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVmSpec {
    pub name: String,
    /// Optional custom path to store VM configuration files (empty uses host default).
    pub store_path: Option<String>,
    /// Generation 1 or Generation 2.
    pub generation: u8,
    /// Startup memory in MB.
    pub startup_memory_mb: u64,
    /// Enable Dynamic Memory.
    pub dynamic_memory: bool,
    /// Optional Virtual Switch ID to connect the default network adapter.
    pub switch_id: Option<String>,
    /// Disk option for the new VM.
    pub disk_option: NewVmDiskOption,
    /// Optional ISO image path to attach to the virtual DVD drive.
    pub install_iso_path: Option<String>,
}

/// Virtual hard disk option in the New Virtual Machine Wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewVmDiskOption {
    /// Create a new dynamically expanding VHDX.
    CreateNew { path: String, size_gb: u64 },
    /// Attach an existing VHD/VHDX file.
    UseExisting { path: String },
    /// Create the VM without a hard disk (attach later).
    AttachLater,
}

/// Specification submitted by the New Virtual Hard Disk Wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVhdSpec {
    pub path: String,
    pub format: VhdFormat,
    pub disk_type: VhdType,
    /// Maximum size in bytes (ignored for Differencing disks).
    pub max_size_bytes: u64,
    /// Parent VHD/VHDX path (required when `disk_type == VhdType::Differencing`).
    pub parent_path: Option<String>,
}

/// Operation submitted by the Edit Virtual Hard Disk Wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditVhdOperation {
    Compact {
        path: String,
        format: VhdFormat,
    },
    Expand {
        path: String,
        new_size_bytes: u64,
    },
    Convert {
        source_path: String,
        destination_path: String,
        format: VhdFormat,
        disk_type: VhdType,
    },
    Merge {
        source_path: String,
        destination_path: Option<String>,
    },
}

/// Specification submitted by the New Virtual Switch action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSwitchSpec {
    pub name: String,
    pub notes: String,
    pub switch_type: VirtualSwitchType,
    /// Physical adapter WMI path (required when `switch_type == VirtualSwitchType::External`).
    pub external_adapter_path: Option<String>,
    /// Allow management OS to share the external adapter.
    pub allow_management_os: bool,
    /// Optional management OS VLAN ID.
    pub management_vlan_id: Option<u16>,
    /// Enable SR-IOV.
    pub iov_preferred: bool,
}

/// Specification for Export Virtual Machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportVmSpec {
    pub vm_id: String,
    pub destination_directory: String,
}

/// Import registration type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImportVmType {
    /// Register the VM in-place using its existing unique ID.
    #[default]
    RegisterInPlace,
    /// Restore the VM from copied files, keeping its existing unique ID.
    Restore,
    /// Copy the VM and generate a new unique ID.
    CopyNewId,
}

impl ImportVmType {
    pub const fn label(self) -> &'static str {
        match self {
            Self::RegisterInPlace => "Register the virtual machine in-place (use existing unique ID)",
            Self::Restore => "Restore the virtual machine (use existing unique ID)",
            Self::CopyNewId => "Copy the virtual machine (create a new unique ID)",
        }
    }

    pub const ALL: [Self; 3] = [Self::RegisterInPlace, Self::Restore, Self::CopyNewId];
}

/// Specification for Import Virtual Machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportVmSpec {
    /// Path to the `.vmcx` or `.xml` virtual machine definition file on the host.
    pub definition_path: String,
    /// Optional snapshot folder path on the host.
    pub snapshot_folder: String,
    pub import_type: ImportVmType,
}

/// Specification for Move Virtual Machine Wizard (`Msvm_VirtualSystemMigrationService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveVmSpec {
    /// Live or quick migrate the virtual machine (and optionally its storage) to another Hyper-V host.
    MoveToHost {
        vm_id: String,
        destination_host: String,
        include_storage: bool,
        destination_storage_path: String,
    },
    /// Move the virtual machine's storage files to a new folder on the same host.
    MoveStorage {
        vm_id: String,
        destination_root: String,
        move_all_to_single_location: bool,
        vhd_destination: String,
        snapshot_destination: String,
        smart_paging_destination: String,
    },
}

/// Specification for the Enable Replication Wizard (`Msvm_ReplicationService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableReplicationSpec {
    pub vm_id: String,
    pub replica_server: String,
    pub replica_port: u16,
    /// `1` = Kerberos (HTTP), `2` = Certificate (HTTPS).
    pub auth_type: u16,
    pub cert_thumbprint: String,
    pub compression_enabled: bool,
    /// Replication frequency in seconds (`30`, `300`, or `900`).
    pub frequency_seconds: u16,
    /// Number of additional recovery points (`0` = latest only, `1..=24`).
    pub recovery_history: u16,
    /// Application-consistent VSS snapshot frequency in hours (`0` = disabled, `1..=12`).
    pub app_consistent_interval_hours: u16,
    /// Automatically start initial replication over the network.
    pub start_immediately: bool,
}

/// Detailed Hyper-V Replica health & statistics (`Msvm_ReplicationService::GetReplicationStatistics`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicationHealthStats {
    pub vm_id: String,
    pub vm_name: String,
    pub enabled: bool,
    pub mode: String,
    pub state: String,
    pub health: String,
    pub primary_server: String,
    pub replica_server: String,
    pub last_replication_time: String,
    pub successful_replications: u32,
    pub missed_replications: u32,
    pub average_size_bytes: u64,
    pub max_size_bytes: u64,
    pub average_latency_secs: u64,
    pub errors: Vec<String>,
}

/// Hyper-V Replica lifecycle operations on a replicated VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicationAction {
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

/// Specification submitted by the Quick Create Virtual Machine dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickCreateSpec {
    pub name: String,
    pub generation: u8,
    pub startup_memory_mb: u64,
    pub virtual_processors: u32,
    pub switch_id: Option<String>,
    /// Local installation source path (`.iso` image or existing `.vhdx`/`.vhd` disk).
    pub install_source_path: String,
    /// Size in GB when creating a new virtual hard disk (used for `.iso` or blank VM).
    pub new_disk_size_gb: u64,
    pub enable_secure_boot: bool,
    pub secure_boot_template_id: String,
    pub start_after_create: bool,
}

/// Detailed metadata and editable properties for a Hyper-V checkpoint (`Checkpoint Settings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointDetails {
    pub vm_id: String,
    pub checkpoint_id: String,
    pub path: String,
    pub name: String,
    pub notes: String,
    pub creation_time: String,
    pub kind: String,
    pub is_current: bool,
    pub is_automatic: bool,
    pub generation: u8,
    pub configuration_version: String,
    pub memory_mb: u64,
    pub dynamic_memory: bool,
    pub virtual_processors: u32,
    pub disks: Vec<String>,
    pub network_adapters: Vec<String>,
}

/// Active or recent Hyper-V background job (`Msvm_ConcreteJob`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperVJobInfo {
    pub instance_id: String,
    pub path: String,
    pub name: String,
    pub description: String,
    pub job_state: u16,
    pub state_label: String,
    pub status: String,
    pub percent_complete: u16,
    pub start_time: String,
    pub elapsed_time: String,
    pub error_code: u32,
    pub error_description: String,
    pub cancellable: bool,
}

/// Hyper-V / VMMS event log entry retrieved over WMI (`Win32_NTLogEvent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEventLogEntry {
    pub record_number: u64,
    pub log_file: String,
    pub source_name: String,
    pub event_code: u32,
    pub event_type: String,
    pub time_generated: String,
    pub message: String,
}
