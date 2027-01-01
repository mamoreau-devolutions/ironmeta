//! What the details pane shows about the selected virtual machine or checkpoint.

use std::net::IpAddr;

use super::{CheckpointNode, VmReplicationInfo, VmState, VmThumbnail};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmDetails {
    pub vm_id: String,
    pub checkpoints: Vec<CheckpointNode>,
    /// Whether it is a resource of a failover cluster.
    pub is_clustered: bool,
    pub devices: DeviceDetails,
    pub replication: VmReplicationInfo,
    pub thumbnail: Option<VmThumbnail>,
}

/// What a checkpoint holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckpointDetails {
    pub checkpoint_id: String,
    pub devices: DeviceDetails,
    pub thumbnail: Option<VmThumbnail>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceDetails {
    pub memory: MemoryDetails,
    pub adapters: Vec<AdapterDetails>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryDetails {
    pub startup_mb: u64,
    pub is_dynamic: bool,
    pub minimum_mb: u64,
    pub maximum_mb: u64,
    /// What the guest needs; `None` when Hyper-V does not know.
    pub demand_mb: Option<u64>,
    pub status: Option<MemoryStatus>,
}

/// How a virtual machine that runs copes with its memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryStatus {
    Enough,
    /// The buffer that it should have is not complete.
    Low,
    /// It needs more than it has.
    TooLow,
    /// It uses a file on the host's disk as memory.
    Paging,
    /// Its memory is on several nodes of the host, which is slower.
    SpansNumaNodes,
}

impl MemoryStatus {
    /// The most `AvailableMemoryBuffer` that is not enough, as a percentage of the buffer that was asked for.
    const LOW_BUFFER: i32 = 80;

    /// `buffer` is `AvailableMemoryBuffer`, `None` when Hyper-V does not know it.
    pub(crate) const fn read(
        state: VmState,
        is_dynamic: bool,
        buffer: Option<i32>,
        is_paging: bool,
        spans_numa_nodes: bool,
    ) -> Option<Self> {
        if !matches!(state, VmState::Running | VmState::Paused | VmState::Stopping) {
            return None;
        }
        if !is_dynamic {
            return if spans_numa_nodes {
                Some(Self::SpansNumaNodes)
            } else {
                None
            };
        }
        match buffer {
            _ if is_paging => Some(Self::Paging),
            None => None,
            Some(percent) if percent < 0 => Some(Self::TooLow),
            Some(percent) if percent <= Self::LOW_BUFFER => Some(Self::Low),
            Some(_) => Some(Self::Enough),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Enough => "Enough memory",
            Self::Low => "Low: part of the buffer is in use",
            Self::TooLow => "Too low: the guest needs more memory than it has",
            Self::Paging => "Too low: a paging file on the host stands in for memory",
            Self::SpansNumaNodes => "Spread over several NUMA nodes of the host",
        }
    }

    pub const fn is_warning(self) -> bool {
        matches!(self, Self::TooLow | Self::Paging)
    }
}

/// A network adapter of a virtual machine or of a checkpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdapterDetails {
    pub name: String,
    pub is_legacy: bool,
    /// Empty when Hyper-V will choose one at the first start.
    pub mac_address: String,
    pub has_static_mac: bool,
    pub vlan: Vlan,
    pub connection: AdapterConnection,
    /// As the integration services of the guest tell them.
    pub addresses: Vec<IpAddr>,
    /// `None` when it is not connected, or when the virtual machine does not run.
    pub status: Option<AdapterStatus>,
}

/// The virtual networks that an adapter takes part in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Vlan {
    #[default]
    None,
    Access(u16),
    Trunk {
        native: u16,
        allowed: Vec<u16>,
    },
    Private {
        primary: u16,
        secondary: Vec<u16>,
        mode: PrivateVlanMode,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateVlanMode {
    Isolated,
    Community,
    Promiscuous,
}

impl PrivateVlanMode {
    pub(crate) const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::Isolated,
            2 => Self::Community,
            _ => Self::Promiscuous,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Isolated => "isolated",
            Self::Community => "community",
            Self::Promiscuous => "promiscuous",
        }
    }
}

impl Vlan {
    pub fn label(&self) -> Option<String> {
        let list = |ids: &[u16]| {
            let ids: Vec<_> = ids.iter().map(ToString::to_string).collect();
            if ids.is_empty() {
                "none".to_owned()
            } else {
                ids.join(", ")
            }
        };
        match self {
            Self::None => None,
            Self::Access(id) => Some(format!("VLAN {id}")),
            Self::Trunk { native, allowed } => Some(format!("VLAN trunk, native {native}, allowed {}", list(allowed))),
            Self::Private {
                primary,
                secondary,
                mode,
            } => Some(format!(
                "Private VLAN, {}, primary {primary}, secondary {}",
                mode.label(),
                list(secondary)
            )),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AdapterConnection {
    #[default]
    Disconnected,
    /// To the virtual switch of this name.
    Switch(String),
    /// To any switch of a resource pool, which has this name.
    Pool(String),
    /// To a switch that the host does not have.
    Missing,
}

impl AdapterConnection {
    pub fn label(&self) -> String {
        match self {
            Self::Disconnected => "Not connected".to_owned(),
            Self::Switch(name) => name.clone(),
            Self::Pool(name) if name.is_empty() => "Chosen at start".to_owned(),
            Self::Pool(name) => format!("Chosen at start from the pool \u{201c}{name}\u{201d}"),
            Self::Missing => "The virtual switch does not exist".to_owned(),
        }
    }
}

/// How the driver in the guest does with an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterStatus {
    pub health: AdapterHealth,
    pub acceleration: Acceleration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterHealth {
    Good,
    /// The integration services of the guest have another version than those of the host.
    OtherVersion,
    /// The host is not set up for SR-IOV.
    SriovNotConfigured,
    /// The physical adapter cannot serve one more adapter with SR-IOV.
    SriovResources,
    /// The guest has no driver for SR-IOV.
    SriovNoDriver,
    Degraded,
    NoContact,
    LostContact,
    Failed,
}

/// What the physical adapter does for a virtual one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Acceleration {
    #[default]
    None,
    /// A queue of the physical adapter.
    Queue,
    /// SR-IOV is set up, but the guest does not use it.
    SriovIdle,
    Sriov,
}

impl AdapterHealth {
    /// From the `OperationalStatus` of `Msvm_LANEndpoint`.
    pub(crate) fn from_codes(codes: &[u16]) -> Self {
        match (codes.first(), codes.get(1)) {
            (Some(2), _) => Self::Good,
            (Some(3), Some(32775)) => Self::OtherVersion,
            (Some(3), Some(32785)) => Self::SriovNotConfigured,
            (Some(3), Some(32786)) => Self::SriovResources,
            (Some(3), Some(32787)) => Self::SriovNoDriver,
            (Some(3), _) => Self::Degraded,
            (Some(13), _) => Self::LostContact,
            (None | Some(12), _) => Self::NoContact,
            _ => Self::Failed,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Good => "OK",
            Self::OtherVersion => "OK, with integration services of another version",
            Self::SriovNotConfigured => "Degraded: the host is not set up for SR-IOV",
            Self::SriovResources => "Degraded: the physical adapter has no room for SR-IOV",
            Self::SriovNoDriver => "Degraded: the guest has no driver for SR-IOV",
            Self::Degraded => "Degraded",
            Self::NoContact => "The guest does not answer",
            Self::LostContact => "The guest no longer answers",
            Self::Failed => "Error",
        }
    }
}

impl AdapterStatus {
    pub fn label(self) -> String {
        let acceleration = match self.acceleration {
            Acceleration::None => return self.health.label().to_owned(),
            Acceleration::Queue => "VMQ active",
            Acceleration::SriovIdle => "SR-IOV assigned",
            Acceleration::Sriov => "SR-IOV active",
        };
        format!("{} ({acceleration})", self.health.label())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_status_is_for_machines_that_run() {
        let dynamic = |state, buffer, is_paging| MemoryStatus::read(state, true, buffer, is_paging, false);
        assert_eq!(dynamic(VmState::Off, Some(100), false), None);
        assert_eq!(dynamic(VmState::Running, None, false), None);
        assert_eq!(dynamic(VmState::Running, Some(81), false), Some(MemoryStatus::Enough));
        assert_eq!(dynamic(VmState::Running, Some(80), false), Some(MemoryStatus::Low));
        assert_eq!(dynamic(VmState::Paused, Some(-1), false), Some(MemoryStatus::TooLow));
        assert_eq!(dynamic(VmState::Running, Some(100), true), Some(MemoryStatus::Paging));
        let fixed = |spans| MemoryStatus::read(VmState::Running, false, None, false, spans);
        assert_eq!(fixed(false), None);
        assert_eq!(fixed(true), Some(MemoryStatus::SpansNumaNodes));
    }

    #[test]
    fn vlans_are_described_by_mode() {
        assert_eq!(Vlan::None.label(), None);
        assert_eq!(Vlan::Access(7).label().as_deref(), Some("VLAN 7"));
        let trunk = Vlan::Trunk {
            native: 1,
            allowed: vec![10, 20],
        };
        assert_eq!(trunk.label().as_deref(), Some("VLAN trunk, native 1, allowed 10, 20"));
    }

    #[test]
    fn the_second_status_tells_why_an_adapter_is_degraded() {
        assert_eq!(AdapterHealth::from_codes(&[2, 32775]), AdapterHealth::Good);
        assert_eq!(AdapterHealth::from_codes(&[3, 32775]), AdapterHealth::OtherVersion);
        assert_eq!(AdapterHealth::from_codes(&[3]), AdapterHealth::Degraded);
        assert_eq!(AdapterHealth::from_codes(&[]), AdapterHealth::NoContact);
    }
}
