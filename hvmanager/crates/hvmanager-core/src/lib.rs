//! Cross-platform Hyper-V WMI management client and domain model.
//!
//! Built cleanly from scratch on top of `ironwmi` (`root\virtualization\v2` over WinRM and DCOM),
//! with zero dependency on MMC or Windows-only WMI COM APIs.

pub mod client;
pub mod connection;
pub mod error;
pub mod format;
pub mod model;
pub mod persistence;

pub use client::HyperVClient;
pub use connection::{AuthMethod, ServerConnectionConfig, TransportKind};
pub use error::{HvError, Result};
pub use ironwmi::{MachineAction, WmiTransport};
pub use model::{
    AutoStartAction, AutoStopAction, CheckpointDetails, CheckpointNode, CheckpointPolicy, ControllerKind, DriveKind,
    EditVhdOperation, EnableReplicationSpec, ExportVmSpec, HostEventLogEntry, HostHbaPort, HostInfo,
    HostMigrationNetwork, HostReplicationSettings, HostSettings, HyperVJobInfo, ImportVmSpec, ImportVmType,
    IntegrationServiceSetting, MoveVmSpec, NewSwitchSpec, NewVhdSpec, NewVmDiskOption, NewVmSpec, PhysicalGpuInfo,
    PhysicalNetworkAdapter, QuickCreateSpec, ReplicationAction, ReplicationAuthEntry, ReplicationHealthStats,
    SECURE_BOOT_TEMPLATES, SecureBootTemplate, VhdFormat, VhdType, VirtualHardDiskInfo, VirtualSanInfo,
    VirtualSwitchExtensionInfo, VirtualSwitchInfo, VirtualSwitchType, VmComPortConfig, VmDriveAttachment,
    VmFcAdapterInfo, VmFullConfig, VmMemoryDetails, VmNetworkAdapterInfo, VmProcessorConfig, VmReplicationInfo,
    VmSecurityConfig, VmState, VmStorageController, VmSummary, VmThumbnail,
};
pub use persistence::{AppPreferences, ThemePreference, default_config_path};
