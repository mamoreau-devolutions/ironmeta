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
    AutoStartAction, AutoStopAction, CheckpointNode, CheckpointPolicy, ControllerKind, DriveKind, EditVhdOperation,
    ExportVmSpec, HostInfo, HostSettings, ImportVmSpec, ImportVmType, IntegrationServiceSetting, NewSwitchSpec,
    NewVhdSpec, NewVmDiskOption, NewVmSpec, PhysicalNetworkAdapter, VhdFormat, VhdType, VirtualHardDiskInfo,
    VirtualSanInfo, VirtualSwitchInfo, VirtualSwitchType, VmComPortConfig, VmDriveAttachment, VmFullConfig,
    VmMemoryDetails, VmNetworkAdapterInfo, VmProcessorConfig, VmReplicationInfo, VmSecurityConfig, VmState,
    VmStorageController, VmSummary, VmThumbnail,
};
pub use persistence::{AppPreferences, default_config_path};
