//! Clean-room domain model for Hyper-V hosts, virtual machines, checkpoints, switches, storage, and wizards.

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::console::EnhancedSession;

mod actions;
mod clock;
mod create;
mod details;
mod files;
mod gallery;
mod import;
mod migration;
mod network;
mod replication;
mod settings;
mod storage;

pub use actions::*;
pub use clock::*;
pub use create::*;
pub use details::*;
pub use files::*;
pub use gallery::*;
pub use import::*;
pub use migration::*;
pub use network::*;
pub use replication::*;
pub use settings::*;
pub use storage::*;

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
    /// Shutting down because someone asked for it, even if programs do not agree.
    ForcedShutdown,
    /// Restarting for the same reason.
    ForcedRestart,
    Hibernated,
    /// The host updates a component of it.
    Servicing,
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
            32781 => Self::ForcedShutdown,
            32782 => Self::ForcedRestart,
            32783 => Self::Hibernated,
            32784 => Self::Servicing,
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
            Self::ForcedShutdown => "Shutting down",
            Self::ForcedRestart => "Restarting",
            Self::Hibernated => "Hibernated",
            Self::Servicing => "Being serviced",
            Self::Other(_) => "Transitioning",
        }
    }

    pub const fn is_running(self) -> bool {
        matches!(self, Self::Running)
    }

    pub const fn is_off(self) -> bool {
        matches!(self, Self::Off)
    }

    pub const fn is_saved(self) -> bool {
        matches!(self, Self::Saved | Self::FastSaved)
    }

    pub const fn is_paused(self) -> bool {
        matches!(self, Self::Paused)
    }

    /// Whether it uses the processors and the memory of the host.
    pub const fn uses_host(self) -> bool {
        !self.is_off() && !self.is_saved() && !matches!(self, Self::Hibernated)
    }
}

/// Summary row for a virtual machine in the main VM list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    /// Running uptime.
    pub uptime: Duration,
    /// `OperationalStatus`, which limits what can be done: see [`VmSummary::allows`].
    pub operational_status: Vec<u16>,
    /// What is wrong, as the host says it; empty when nothing is.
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
    pub replication: VmReplicationInfo,
    /// Whether the host has a newer version of configurations.
    pub is_upgradable: bool,
    /// Without those that the host makes for replication.
    pub checkpoint_count: usize,
    /// The checkpoint that the virtual machine continues from.
    pub current_checkpoint: Option<CurrentCheckpoint>,
    pub checkpoint_policy: CheckpointPolicy,
    /// Whether its guest can prepare its disks for a production checkpoint now.
    pub can_make_production_checkpoint: bool,
    /// Whether Hyper-V takes a checkpoint at each start.
    pub has_automatic_checkpoints: bool,
    /// Whether it or one of its checkpoints holds the memory of a system that was running.
    pub has_saved_state: bool,
    pub enhanced_session: EnhancedSession,
    /// The host protects it from its own administrators: it has no basic console.
    pub is_shielded: bool,
    /// What the host does with the virtual machine at the moment.
    pub task: Option<VmTask>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CurrentCheckpoint {
    pub id: String,
    pub name: String,
    /// Taken at a start.
    pub is_automatic: bool,
}

/// What a new checkpoint is, when it is worth saying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointTaken {
    /// What the user expects.
    Normal,
    /// One without the memory of the guest, which prepared its disks as for a backup.
    Production,
    /// A standard one, because the guest could not prepare its disks.
    StandardInstead,
}

/// An operation that runs on a virtual machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmTask {
    /// WMI path of the job.
    pub path: String,
    pub name: String,
    pub percent: u16,
    pub is_cancellable: bool,
    /// It moves the virtual machine to another host.
    pub is_move: bool,
}

impl VmTask {
    pub fn label(&self) -> String {
        format!("{} ({}%)", self.name, self.percent)
    }
}

/// Checkpoint tree node displayed in the Checkpoints pane.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    /// Checkpoint kind (`Realized`, `Recovery`, `Replica:Standard`, etc.).
    pub kind: String,
    pub has_children: bool,
    pub version: String,
    /// Formatted creation timestamp.
    pub creation_time: String,
    /// Optional notes attached to this checkpoint.
    pub notes: String,
}

impl CheckpointNode {
    /// Whether the host made it for replication.
    pub fn is_of_replica(&self) -> bool {
        is_replica_kind(&self.kind)
    }

    /// Whether a backup that did not end left it.
    pub fn is_of_recovery(&self) -> bool {
        self.kind == "Recovery"
    }
}

pub(crate) fn is_replica_kind(kind: &str) -> bool {
    kind.starts_with("Replica")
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostMigrationNetwork {
    pub path: String,
    pub subnet_number: String,
    pub prefix_length: u8,
    pub metric: u32,
}

/// Hyper-V Host Settings (`Msvm_VirtualSystemManagementServiceSettingData` + migration + replication).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostSettings {
    pub service_setting_path: String,
    pub migration_setting_path: Option<String>,
    pub host_name: String,
    pub default_vhd_path: String,
    pub default_vm_path: String,
    pub numa_spanning_enabled: bool,
    pub enhanced_session_mode_enabled: bool,
    pub live_migration_enabled: bool,
    pub max_live_migrations: u32,
    pub max_storage_migrations: u32,
    pub live_migration_compression: bool,
    pub live_migration_smb: bool,
    /// `0` = CredSSP, `1` = Kerberos.
    pub live_migration_auth_type: u32,
    /// Accept live migrations on any network; `migration_networks` are not used then.
    pub uses_any_migration_network: bool,
    pub migration_networks: Vec<HostMigrationNetwork>,
    pub physical_gpus: Vec<PhysicalGpuInfo>,
    pub replication: HostReplicationSettings,
    pub replication_auth_entries: Vec<ReplicationAuthEntry>,
    /// The Hyper-V Replica Broker of the failover cluster of this host, which sets replication for all its nodes.
    pub replica_broker: Option<String>,
}

/// Summary information about a connected Hyper-V host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostInfo {
    pub host_name: String,
    pub os_caption: String,
    pub os_version: String,
    pub logical_processors: u32,
    pub total_memory_mb: u64,
    pub vmms_running: bool,
    pub transport_label: String,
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
    pub error_code: u32,
    pub error_description: String,
    pub cancellable: bool,
}

impl HyperVJobInfo {
    /// Whether it has not ended.
    pub const fn is_running(&self) -> bool {
        matches!(self.job_state, 2..=6)
    }
}

/// An event that Hyper-V logged: from its own channels, or from the classic System log (`Win32_NTLogEvent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEventLogEntry {
    pub record_number: u64,
    /// The channel, such as `Microsoft-Windows-Hyper-V-VMMS/Admin`, or `System`.
    pub log_file: String,
    pub source_name: String,
    pub event_code: u32,
    pub event_type: String,
    pub time_generated: String,
    pub message: String,
}

/// The events of Hyper-V on a host, the newest first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostEvents {
    pub events: Vec<HostEventLogEntry>,
    /// Why the channels of Hyper-V were not read, and only the System log was: `None` when they were.
    pub classic_reason: Option<String>,
}
