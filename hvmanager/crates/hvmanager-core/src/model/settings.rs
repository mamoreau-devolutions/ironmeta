//! Settings of a virtual machine or of one of its checkpoints, what can change in each state, and what is refused.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::{
    AutoStartAction, AutoStopAction, CheckpointPolicy, ControllerKind, IntegrationServiceSetting, ReplicationLink,
    VirtualSanInfo, VirtualSwitchInfo, VmReplicationDetails, VmState,
};

/// Most devices of each kind that a virtual machine can have.
pub const MAX_SCSI_CONTROLLERS: usize = 4;
pub const MAX_NETWORK_ADAPTERS: usize = 8;
pub const MAX_LEGACY_NETWORK_ADAPTERS: usize = 4;
pub const MAX_FIBRE_CHANNEL_ADAPTERS: usize = 4;

/// Memory sizes are multiples of this, in MB.
const MEMORY_STEP_MB: u64 = 2;
const DEFAULT_IPSEC_ASSOCIATIONS: u32 = 512;
const MAX_IPSEC_ASSOCIATIONS: u32 = 4096;
const MAX_VLAN_ID: u16 = 4094;
const MAC_DIGITS: usize = 12;
const WORLD_WIDE_NAME_DIGITS: usize = 16;

/// A page of the settings of a virtual machine. Those of a device hold its [`Drive::id`] or that of the other kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsPage {
    AddHardware,
    Bios,
    Firmware,
    Security,
    Memory,
    Processor,
    ProcessorCompatibility,
    Numa,
    Controller(String),
    Drive(String),
    DriveQuality(String),
    Network(String),
    NetworkAcceleration(String),
    NetworkAdvanced(String),
    NetworkFailover(String),
    NetworkTestFailover(String),
    FibreChannel(String),
    ComPort(usize),
    Floppy,
    Name,
    IntegrationServices,
    Checkpoints,
    SmartPaging,
    StartAction,
    StopAction,
    Replication(ReplicationLink),
    ReplicatedDisks,
    RecoveryPoints(ReplicationLink),
    Resynchronization(ReplicationLink),
}

/// What an edit changes. The state of the virtual machine decides which are possible: see [`VmSettings::allows`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edit {
    /// Name and notes.
    Name,
    /// Dynamic memory on or off, and the startup memory with it.
    MemoryMode,
    /// Memory of a virtual machine without dynamic memory.
    StaticMemory,
    /// Bounds, buffer and weight.
    MemoryTuning,
    /// Number of processors, compatibility, NUMA.
    Processor,
    /// Reserve, limit and weight.
    ProcessorShare,
    Bios,
    BootOrder,
    Security,
    /// SCSI controllers, FC adapters, and network adapters of the first generation.
    Hardware,
    /// Drives of a SCSI controller.
    ScsiDrive,
    IdeDrive,
    DvdMedia,
    DriveQuality,
    FloppyMedia,
    /// Synthetic network adapters, added or removed.
    NetworkAdapter,
    NetworkConnection,
    NetworkFeatures,
    MacAddress,
    FibreChannel,
    ComPort,
    IntegrationServices,
    CheckpointPolicy,
    CheckpointFolder,
    SmartPaging,
    StartAction,
    StopAction,
    Replication,
}

/// A device that Hyper-V can start a virtual machine of the first generation from (`BootOrder`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BiosBootDevice(pub u16);

impl BiosBootDevice {
    pub const FLOPPY: Self = Self(0);
    pub const CD: Self = Self(1);
    pub const HARD_DRIVE: Self = Self(2);
    pub const NETWORK: Self = Self(3);

    pub const fn label(self) -> &'static str {
        match self {
            Self::FLOPPY => "Floppy",
            Self::CD => "CD",
            Self::HARD_DRIVE => "IDE hard drive",
            Self::NETWORK => "Legacy network adapter",
            _ => "Other device",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BootEntryKind {
    #[default]
    Unknown,
    Drive,
    Network,
    File,
}

impl BootEntryKind {
    pub const fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Drive,
            2 => Self::Network,
            3 => Self::File,
            _ => Self::Unknown,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Drive => "Drive",
            Self::Network => "Network adapter",
            Self::File => "File",
        }
    }
}

/// An entry of the boot order of the second generation (`Msvm_BootSourceSettingData`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootEntry {
    /// WMI path with its server, as `BootSourceOrder` holds it.
    pub path: String,
    pub instance_id: String,
    pub kind: BootEntryKind,
    pub description: String,
    pub firmware_path: String,
}

impl BootEntry {
    /// Identifier of the drive or network adapter that the entry starts from.
    pub fn device_id(&self) -> &str {
        self.instance_id.strip_suffix(r"\B").unwrap_or(&self.instance_id)
    }

    /// The file that a [`BootEntryKind::File`] entry starts, from its UEFI device path.
    pub fn file(&self) -> Option<&str> {
        if self.kind != BootEntryKind::File {
            return None;
        }
        // The path in the file system follows that of the partition.
        let start = self.firmware_path.rfind(r"/\")?;
        Some(&self.firmware_path[start + 1..])
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemorySettings {
    pub path: String,
    pub is_dynamic: bool,
    pub startup_mb: u64,
    pub minimum_mb: u64,
    pub maximum_mb: u64,
    pub buffer_percent: u32,
    /// `0` to `10000`.
    pub weight: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessorSettings {
    pub path: String,
    pub count: u32,
    pub reserve_percent: u32,
    pub limit_percent: u32,
    pub weight: u32,
    /// Hide the features that other processors of the same vendor do not have.
    pub is_compatible: bool,
    /// Limit what old operating systems see of the processor.
    pub limits_cpuid: bool,
    pub exposes_virtualization: bool,
}

/// Virtual NUMA topology.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NumaSettings {
    pub max_processors_per_node: u32,
    pub max_memory_mb_per_node: u64,
    pub max_nodes_per_socket: u32,
    /// `0` for those of the host.
    pub threads_per_core: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecuritySettings {
    /// Empty when Hyper-V has no such settings for the virtual machine.
    pub path: String,
    pub has_secure_boot: bool,
    pub secure_boot_template: String,
    pub has_tpm: bool,
    pub encrypts_state: bool,
    pub is_shielded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controller {
    /// `InstanceID`, or a temporary name for one that is not saved yet.
    pub id: String,
    /// WMI path; empty until it is saved.
    pub path: String,
    pub kind: ControllerKind,
}

impl Controller {
    pub const fn locations(&self) -> u32 {
        match self.kind {
            ControllerKind::Ide => 2,
            ControllerKind::Scsi => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskDriveKind {
    HardDisk,
    /// A virtual hard disk that several virtual machines use at once.
    SharedDisk,
    Dvd,
    /// Holds the key of a guest that has no TPM.
    KeyStorage,
}

impl DiskDriveKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::HardDisk => "Hard Drive",
            Self::SharedDisk => "Shared Drive",
            Self::Dvd => "DVD Drive",
            Self::KeyStorage => "Key Storage Drive",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DriveMedia {
    #[default]
    None,
    /// A virtual hard disk or an image, on the host.
    File(String),
    /// [`HostDevice::id`] of a disk or DVD drive of the host.
    Physical(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    /// `InstanceID`, or a temporary name for one that is not saved yet.
    pub id: String,
    /// WMI path; empty until it is saved.
    pub path: String,
    /// [`Controller::id`].
    pub controller: String,
    pub location: u32,
    pub kind: DiskDriveKind,
    /// WMI path of what is in the drive; empty for nothing and for a physical disk.
    pub media_path: String,
    pub media: DriveMedia,
    pub pool: String,
    pub min_iops: u64,
    pub max_iops: u64,
    /// Identifier of a storage QoS policy; empty for none.
    pub quality_policy: String,
}

impl Drive {
    pub fn file(&self) -> Option<&str> {
        match &self.media {
            DriveMedia::File(file) => Some(file.trim()),
            DriveMedia::None | DriveMedia::Physical(_) => None,
        }
    }

    pub const fn is_dvd(&self) -> bool {
        matches!(self.kind, DiskDriveKind::Dvd)
    }

    /// Whether another device is needed, rather than other settings for this one.
    pub fn is_replaced_by(&self, other: &Self) -> bool {
        let is_physical_disk =
            |drive: &Self| drive.kind == DiskDriveKind::HardDisk && matches!(drive.media, DriveMedia::Physical(_));
        self.controller != other.controller
            || self.location != other.location
            || is_physical_disk(self) != is_physical_disk(other)
    }
}

/// `Msvm_EthernetSwitchPortSecuritySettingData.MonitorMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PortMirroring {
    #[default]
    None,
    Destination,
    Source,
}

impl PortMirroring {
    pub const ALL: [Self; 3] = [Self::None, Self::Destination, Self::Source];

    pub const fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Destination,
            2 => Self::Source,
            _ => Self::None,
        }
    }

    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Destination => "Destination",
            Self::Source => "Source",
        }
    }
}

/// Address that a replica takes at a failover, for one version of IP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FailoverAddress {
    pub is_used: bool,
    pub address: String,
    /// Mask for IPv4, length of the prefix for IPv6.
    pub subnet: String,
    pub gateway: String,
    pub preferred_dns: String,
    pub alternate_dns: String,
}

impl FailoverAddress {
    fn problem<A: std::str::FromStr>(&self, version: &str, is_subnet: fn(&str) -> bool) -> Option<String> {
        if !self.is_used {
            return None;
        }
        let is_address = |text: &str| text.trim().parse::<A>().is_ok();
        if !is_address(&self.address) {
            return Some(format!("Enter an {version} address for the failover."));
        }
        if !is_subnet(self.subnet.trim()) {
            return Some(format!(
                "The subnet of the {version} address for the failover is not valid."
            ));
        }
        for (name, value) in [
            ("default gateway", &self.gateway),
            ("preferred DNS server", &self.preferred_dns),
            ("alternate DNS server", &self.alternate_dns),
        ] {
            if !value.trim().is_empty() && !is_address(value) {
                return Some(format!("The {name} is not an {version} address."));
            }
        }
        None
    }
}

fn is_ipv4_mask(text: &str) -> bool {
    text.parse::<Ipv4Addr>().is_ok_and(|mask| {
        let bits = u32::from(mask);
        bits != 0 && bits.leading_ones() + bits.trailing_zeros() == u32::BITS
    })
}

fn is_ipv6_prefix(text: &str) -> bool {
    text.parse::<u8>().is_ok_and(|length| length <= 128)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkAdapter {
    /// `InstanceID`, or a temporary name for one that is not saved yet.
    pub id: String,
    /// WMI path; empty until it is saved.
    pub path: String,
    /// WMI path of its connection; empty when it never had one.
    pub connection_path: String,
    pub name: String,
    pub is_legacy: bool,
    pub pool: String,
    /// Identifier of the virtual switch; empty when the adapter is not connected.
    pub switch: String,
    pub vlan_id: Option<u16>,
    pub has_static_mac: bool,
    pub mac_address: String,
    pub allows_mac_spoofing: bool,
    pub has_dhcp_guard: bool,
    pub has_router_guard: bool,
    pub is_protected: bool,
    pub mirroring: PortMirroring,
    pub allows_teaming: bool,
    pub has_device_naming: bool,
    pub has_vmq: bool,
    /// Most IPsec security associations to offload; `None` for no offload.
    pub ipsec_associations: Option<u32>,
    pub has_sriov: bool,
    pub limits_bandwidth: bool,
    pub min_mbps: u64,
    pub max_mbps: u64,
    /// Name of the virtual switch of its test replica; empty for none.
    pub test_switch: String,
    pub failover_ipv4: FailoverAddress,
    pub failover_ipv6: FailoverAddress,
}

impl NetworkAdapter {
    /// An adapter with what Hyper-V gives to new ones.
    pub fn new(id: String, is_legacy: bool, switch: String) -> Self {
        Self {
            id,
            name: if is_legacy {
                "Legacy Network Adapter"
            } else {
                "Network Adapter"
            }
            .to_owned(),
            is_legacy,
            switch,
            is_protected: true,
            has_vmq: !is_legacy,
            ipsec_associations: (!is_legacy).then_some(DEFAULT_IPSEC_ASSOCIATIONS),
            ..Self::default()
        }
    }

    pub fn toggle_ipsec(&mut self, is_enabled: bool) {
        self.ipsec_associations = is_enabled.then_some(DEFAULT_IPSEC_ASSOCIATIONS);
    }

    fn problem(&self) -> Option<(SettingsPage, String)> {
        let network = || SettingsPage::Network(self.id.clone());
        if self.vlan_id.is_some_and(|id| id == 0 || id > MAX_VLAN_ID) {
            return Some((network(), format!("A VLAN identifier is between 1 and {MAX_VLAN_ID}.")));
        }
        if self.limits_bandwidth {
            if self.min_mbps == 0 && self.max_mbps == 0 {
                return Some((
                    network(),
                    "Enter a minimum or a maximum bandwidth, or do not manage the bandwidth.".to_owned(),
                ));
            }
            if self.max_mbps != 0 && self.max_mbps < self.min_mbps {
                return Some((
                    network(),
                    "The maximum bandwidth cannot be less than the minimum.".to_owned(),
                ));
            }
        }
        if self
            .ipsec_associations
            .is_some_and(|count| count == 0 || count > MAX_IPSEC_ASSOCIATIONS)
        {
            return Some((
                SettingsPage::NetworkAcceleration(self.id.clone()),
                format!("Offload between 1 and {MAX_IPSEC_ASSOCIATIONS} security associations."),
            ));
        }
        let mac = hex_digits(&self.mac_address);
        if self.has_static_mac && (mac.len() != MAC_DIGITS || mac.bytes().all(|digit| digit == b'0')) {
            return Some((
                SettingsPage::NetworkAdvanced(self.id.clone()),
                "Enter the 12 hexadecimal digits of the static MAC address.".to_owned(),
            ));
        }
        self.failover_ipv4
            .problem::<Ipv4Addr>("IPv4", is_ipv4_mask)
            .or_else(|| self.failover_ipv6.problem::<Ipv6Addr>("IPv6", is_ipv6_prefix))
            .map(|text| (SettingsPage::NetworkFailover(self.id.clone()), text))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FibreChannelAdapter {
    /// `InstanceID`, or a temporary name for one that is not saved yet.
    pub id: String,
    /// WMI path; empty until it is saved.
    pub path: String,
    pub connection_path: String,
    pub name: String,
    /// [`VirtualSanInfo::id`]; empty when the adapter is not connected.
    pub san: String,
    /// World wide node name and port name of the set A.
    pub primary: [String; 2],
    /// Those of the set B, which live migrations alternate with.
    pub secondary: [String; 2],
}

impl FibreChannelAdapter {
    fn problem(&self) -> Option<String> {
        let names = self.primary.iter().chain(&self.secondary);
        if names
            .clone()
            .any(|name| hex_digits(name).len() != WORLD_WIDE_NAME_DIGITS)
        {
            return Some(format!(
                "A world wide name has {WORLD_WIDE_NAME_DIGITS} hexadecimal digits."
            ));
        }
        if hex_digits(&self.primary[1]) == hex_digits(&self.secondary[1]) {
            return Some("The port names of the sets A and B must differ.".to_owned());
        }
        None
    }
}

/// The hexadecimal digits of `text`, in upper case, without separators. Empty when it holds something else.
pub fn hex_digits(text: &str) -> String {
    let mut digits = String::new();
    for character in text.trim().chars() {
        match character {
            '-' | ':' | ' ' => {}
            digit if digit.is_ascii_hexdigit() => digits.push(digit.to_ascii_uppercase()),
            _ => return String::new(),
        }
    }
    digits
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComPort {
    pub path: String,
    /// Named pipe; empty when the port is not connected.
    pub pipe: String,
}

/// The settings of a virtual machine, or of one of its checkpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmSettings {
    /// Identifier of these settings: that of the virtual machine, or of the checkpoint.
    pub id: String,
    pub vm_id: String,
    pub path: String,
    pub is_checkpoint: bool,
    pub has_checkpoints: bool,
    pub state: VmState,
    pub name: String,
    pub notes: String,
    /// When the checkpoint was taken.
    pub creation_time: String,
    pub generation: u8,
    pub version: String,
    pub has_num_lock: bool,
    /// First generation.
    pub bios_boot_order: Vec<BiosBootDevice>,
    /// Second generation.
    pub boot_order: Vec<BootEntry>,
    pub memory: MemorySettings,
    pub processor: ProcessorSettings,
    pub numa: NumaSettings,
    pub security: SecuritySettings,
    pub controllers: Vec<Controller>,
    pub drives: Vec<Drive>,
    /// WMI path of the floppy drive; empty when there is none.
    pub floppy_drive_path: String,
    pub floppy: String,
    pub network_adapters: Vec<NetworkAdapter>,
    pub fibre_channel_adapters: Vec<FibreChannelAdapter>,
    pub com_ports: Vec<ComPort>,
    pub integration_services: Vec<IntegrationServiceSetting>,
    pub checkpoint_policy: CheckpointPolicy,
    pub has_automatic_checkpoints: bool,
    pub checkpoint_folder: String,
    pub smart_paging_folder: String,
    pub start_action: AutoStartAction,
    pub start_delay_secs: u32,
    pub stop_action: AutoStopAction,
    pub replication: Option<VmReplicationDetails>,
}

/// A disk or DVD drive of the host that a virtual machine can use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDevice {
    pub id: String,
    pub name: String,
}

/// A Secure Boot template that the host knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureBootChoice {
    pub id: String,
    pub name: String,
}

/// A pool of devices that an administrator made (`Msvm_ResourcePool`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostResourcePool {
    /// `ResourceSubType`.
    pub kind: String,
    pub id: String,
}

/// What the host offers to its virtual machines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmSettingsHost {
    pub name: String,
    pub logical_processors: u32,
    /// Smallest and largest memory of a virtual machine, in MB.
    pub memory_range_mb: (u64, u64),
    pub max_buffer_percent: u32,
    /// Topology of the host.
    pub numa: NumaSettings,
    pub switches: Vec<VirtualSwitchInfo>,
    pub sans: Vec<VirtualSanInfo>,
    pub disks: Vec<HostDevice>,
    pub dvd_drives: Vec<HostDevice>,
    pub secure_boot_templates: Vec<SecureBootChoice>,
    pub pools: Vec<HostResourcePool>,
    /// Whether the host makes the keys of encrypted virtual machines itself; `None` when it does not say.
    pub makes_keys: Option<bool>,
}

impl VmSettingsHost {
    pub const DISK_POOL: &str = "Microsoft:Hyper-V:Virtual Hard Disk";
    pub const NETWORK_POOL: &str = "Microsoft:Hyper-V:Ethernet Connection";

    pub fn pools_of(&self, kind: &str) -> Vec<&str> {
        let pools = self.pools.iter().filter(|pool| pool.kind == kind);
        pools.map(|pool| pool.id.as_str()).collect()
    }
}

impl VmSettings {
    /// Whether Hyper-V accepts such an edit in the state of the virtual machine.
    pub fn allows(&self, edit: Edit) -> bool {
        if self.is_checkpoint {
            return edit == Edit::Name;
        }
        let state = self.state;
        let is_off = state == VmState::Off;
        let is_active = matches!(state, VmState::Running | VmState::Paused);
        let is_saved = matches!(state, VmState::Saved | VmState::FastSaved);
        match edit {
            Edit::Name | Edit::StartAction | Edit::CheckpointPolicy | Edit::NetworkFeatures | Edit::Replication => true,
            Edit::MemoryMode
            | Edit::Processor
            | Edit::Bios
            | Edit::Security
            | Edit::Hardware
            | Edit::IdeDrive
            | Edit::MacAddress
            | Edit::FibreChannel => is_off,
            Edit::StaticMemory
            | Edit::MemoryTuning
            | Edit::ProcessorShare
            | Edit::BootOrder
            | Edit::FloppyMedia
            | Edit::ScsiDrive
            | Edit::DriveQuality => is_off || is_active,
            Edit::DvdMedia | Edit::NetworkConnection | Edit::ComPort => is_off || is_active || is_saved,
            Edit::NetworkAdapter => is_off || (state == VmState::Running && self.generation == 2),
            Edit::IntegrationServices => is_off || state == VmState::Running,
            Edit::StopAction | Edit::SmartPaging => is_off || is_saved,
            Edit::CheckpointFolder => !self.has_checkpoints,
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(self.state, VmState::Running | VmState::Paused)
    }

    /// Major and minor number of the configuration version.
    fn version_number(&self) -> (u32, u32) {
        let (major, minor) = self.version.split_once('.').unwrap_or((&self.version, "0"));
        (major.parse().unwrap_or(0), minor.parse().unwrap_or(0))
    }

    /// Whether the state can be encrypted: with a TPM, or with a key storage drive on the first generation.
    pub fn supports_encryption(&self) -> bool {
        !self.security.path.is_empty() && self.version_number() >= (8, 0)
    }

    pub fn controller(&self, id: &str) -> Option<&Controller> {
        self.controllers.iter().find(|controller| controller.id == id)
    }

    /// Name of a controller: its kind, and its number among those of the kind.
    pub fn controller_name(&self, id: &str) -> String {
        let Some(controller) = self.controller(id) else {
            return String::new();
        };
        let same_kind = self.controllers.iter().filter(|other| other.kind == controller.kind);
        let number = same_kind.take_while(|other| other.id != id).count();
        match controller.kind {
            // Hyper-V numbers SCSI controllers from 0 too, but one alone has no number.
            ControllerKind::Scsi if self.controllers_of(ControllerKind::Scsi) == 1 => "SCSI Controller".to_owned(),
            kind => format!("{} {number}", kind.label()),
        }
    }

    pub fn controllers_of(&self, kind: ControllerKind) -> usize {
        self.controllers
            .iter()
            .filter(|controller| controller.kind == kind)
            .count()
    }

    pub fn drive(&self, id: &str) -> Option<&Drive> {
        self.drives.iter().find(|drive| drive.id == id)
    }

    /// What a boot entry starts: a disk image, a network adapter or a file.
    pub fn boot_value(&self, entry: &BootEntry) -> String {
        let id = entry.device_id();
        if let Some(drive) = self.drive(id) {
            return match drive.file() {
                Some(file) => format!("{}, {file}", drive.kind.label()),
                None => drive.kind.label().to_owned(),
            };
        }
        if let Some(adapter) = self.network_adapter(id) {
            return adapter.name.clone();
        }
        entry.file().unwrap_or(&entry.description).to_owned()
    }

    pub fn drive_mut(&mut self, id: &str) -> Option<&mut Drive> {
        self.drives.iter_mut().find(|drive| drive.id == id)
    }

    pub fn network_adapter(&self, id: &str) -> Option<&NetworkAdapter> {
        self.network_adapters.iter().find(|adapter| adapter.id == id)
    }

    pub fn network_adapter_mut(&mut self, id: &str) -> Option<&mut NetworkAdapter> {
        self.network_adapters.iter_mut().find(|adapter| adapter.id == id)
    }

    pub fn fibre_channel_adapter(&self, id: &str) -> Option<&FibreChannelAdapter> {
        self.fibre_channel_adapters.iter().find(|adapter| adapter.id == id)
    }

    pub fn fibre_channel_adapter_mut(&mut self, id: &str) -> Option<&mut FibreChannelAdapter> {
        self.fibre_channel_adapters.iter_mut().find(|adapter| adapter.id == id)
    }

    /// The drives of a controller, by location.
    pub fn drives_of(&self, controller: &str) -> Vec<&Drive> {
        let mut drives: Vec<&Drive> = self
            .drives
            .iter()
            .filter(|drive| drive.controller == controller)
            .collect();
        drives.sort_by_key(|drive| drive.location);
        drives
    }

    /// Locations of a controller that no drive other than `except` uses.
    pub fn free_locations(&self, controller: &Controller, except: &str) -> Vec<u32> {
        (0..controller.locations())
            .filter(|location| {
                !self
                    .drives
                    .iter()
                    .any(|drive| drive.controller == controller.id && drive.location == *location && drive.id != except)
            })
            .collect()
    }

    /// Whether a controller takes a kind of drive.
    pub fn accepts(&self, controller: &Controller, kind: DiskDriveKind) -> bool {
        match (kind, controller.kind) {
            (DiskDriveKind::HardDisk, _) => true,
            (DiskDriveKind::SharedDisk, kind) => kind == ControllerKind::Scsi,
            (DiskDriveKind::Dvd, ControllerKind::Scsi) => self.generation == 2,
            (DiskDriveKind::Dvd | DiskDriveKind::KeyStorage, ControllerKind::Ide) => true,
            (DiskDriveKind::KeyStorage, ControllerKind::Scsi) => false,
        }
    }

    /// Whether the state allows to add, move or remove the drives of a controller.
    pub fn allows_drives(&self, controller: &Controller) -> bool {
        self.allows(match controller.kind {
            ControllerKind::Ide => Edit::IdeDrive,
            ControllerKind::Scsi => Edit::ScsiDrive,
        })
    }

    /// Add a drive to the first free location of a controller. Returns its identifier, or `None` when there is none.
    pub fn add_drive(&mut self, controller: &str, kind: DiskDriveKind) -> Option<String> {
        let location = *self.free_locations(self.controller(controller)?, "").first()?;
        let id = self.new_id();
        self.drives.push(Drive {
            id: id.clone(),
            path: String::new(),
            controller: controller.to_owned(),
            location,
            kind,
            media_path: String::new(),
            media: DriveMedia::None,
            pool: String::new(),
            min_iops: 0,
            max_iops: 0,
            quality_policy: String::new(),
        });
        Some(id)
    }

    pub fn add_scsi_controller(&mut self) -> String {
        let id = self.new_id();
        self.controllers.push(Controller {
            id: id.clone(),
            path: String::new(),
            kind: ControllerKind::Scsi,
        });
        id
    }

    pub fn add_network_adapter(&mut self, is_legacy: bool) -> String {
        let id = self.new_id();
        self.network_adapters
            .push(NetworkAdapter::new(id.clone(), is_legacy, String::new()));
        id
    }

    pub fn add_fibre_channel_adapter(&mut self) -> String {
        let id = self.new_id();
        self.fibre_channel_adapters.push(FibreChannelAdapter {
            id: id.clone(),
            name: "Fibre Channel Adapter".to_owned(),
            ..Default::default()
        });
        id
    }

    /// Remove a device, and with a controller its drives.
    pub fn remove_device(&mut self, id: &str) {
        self.controllers.retain(|controller| controller.id != id);
        self.drives.retain(|drive| drive.id != id && drive.controller != id);
        self.network_adapters.retain(|adapter| adapter.id != id);
        self.fibre_channel_adapters.retain(|adapter| adapter.id != id);
    }

    /// A name that no device has. Those of Hyper-V start with `Microsoft:`.
    fn new_id(&self) -> String {
        let used = self
            .controllers
            .iter()
            .map(|device| &device.id)
            .chain(self.drives.iter().map(|device| &device.id))
            .chain(self.network_adapters.iter().map(|device| &device.id))
            .chain(self.fibre_channel_adapters.iter().map(|device| &device.id));
        let last = used
            .filter_map(|id| id.strip_prefix("new:")?.parse::<u32>().ok())
            .max()
            .unwrap_or(0);
        format!("new:{}", last + 1)
    }

    /// Whether devices were added, moved or removed since `saved`: the boot order cannot be edited until they are saved.
    pub fn has_other_devices(&self, saved: &Self) -> bool {
        let drives = |settings: &Self| -> Vec<(String, String, u32)> {
            let drives = settings.drives.iter();
            drives
                .map(|drive| (drive.id.clone(), drive.controller.clone(), drive.location))
                .collect()
        };
        let adapters = |settings: &Self| -> Vec<String> {
            let adapters = settings.network_adapters.iter();
            adapters.map(|adapter| adapter.id.clone()).collect()
        };
        drives(self) != drives(saved) || adapters(self) != adapters(saved)
    }

    /// Virtual NUMA nodes and sockets that the settings give.
    pub fn numa_topology(&self) -> (u64, u64) {
        let numa = &self.numa;
        let by_processors = u64::from(self.processor.count).div_ceil(u64::from(numa.max_processors_per_node).max(1));
        let by_memory = self.memory.startup_mb.div_ceil(numa.max_memory_mb_per_node.max(1));
        // Dynamic memory hides the topology.
        let nodes = if self.memory.is_dynamic {
            1
        } else {
            by_processors.max(by_memory).max(1)
        };
        (nodes, nodes.div_ceil(u64::from(numa.max_nodes_per_socket).max(1)))
    }

    /// The first reason why Hyper-V would refuse the settings, with the page to correct. `saved` are those it has now.
    pub fn problem(&self, saved: &Self, host: &VmSettingsHost) -> Option<(SettingsPage, String)> {
        if self.name.trim().is_empty() {
            return Some((SettingsPage::Name, "Enter a name.".to_owned()));
        }
        if self.is_checkpoint {
            return None;
        }
        self.memory_problem(saved, host)
            .map(|text| (SettingsPage::Memory, text))
            .or_else(|| self.processor_problem(host).map(|text| (SettingsPage::Processor, text)))
            .or_else(|| self.drive_problem())
            .or_else(|| self.network_adapters.iter().find_map(NetworkAdapter::problem))
            .or_else(|| {
                self.fibre_channel_adapters.iter().find_map(|adapter| {
                    let text = adapter.problem()?;
                    Some((SettingsPage::FibreChannel(adapter.id.clone()), text))
                })
            })
            .or_else(|| {
                self.com_ports.iter().enumerate().find_map(|(index, port)| {
                    let pipe = port.pipe.trim();
                    let is_pipe = pipe
                        .strip_prefix(r"\\")
                        .and_then(|rest| rest.split_once('\\'))
                        .is_some_and(|(server, rest)| {
                            !server.is_empty() && rest.to_ascii_lowercase().starts_with(r"pipe\") && rest.len() > 5
                        });
                    (!pipe.is_empty() && !is_pipe).then(|| {
                        (
                            SettingsPage::ComPort(index),
                            r"Enter a named pipe as \\.\pipe\name.".to_owned(),
                        )
                    })
                })
            })
            .or_else(|| self.replication_problem(saved))
    }

    fn memory_problem(&self, saved: &Self, host: &VmSettingsHost) -> Option<String> {
        let memory = &self.memory;
        let (smallest, largest) = host.memory_range_mb;
        let sizes = if memory.is_dynamic {
            vec![memory.startup_mb, memory.minimum_mb, memory.maximum_mb]
        } else {
            vec![memory.startup_mb]
        };
        if sizes.iter().any(|size| *size < smallest || *size > largest) {
            return Some(format!(
                "The memory of a virtual machine is between {smallest} MB and {largest} MB."
            ));
        }
        if sizes.iter().any(|size| size % MEMORY_STEP_MB != 0) {
            return Some(format!("Memory sizes are multiples of {MEMORY_STEP_MB} MB."));
        }
        if memory.is_dynamic {
            if memory.minimum_mb > memory.startup_mb || memory.startup_mb > memory.maximum_mb {
                return Some("The startup memory must be between the minimum and the maximum.".to_owned());
            }
            if self.is_active()
                && (memory.minimum_mb > saved.memory.minimum_mb || memory.maximum_mb < saved.memory.maximum_mb)
            {
                return Some(
                    "While the virtual machine runs, the minimum can only be lowered and the maximum only raised."
                        .to_owned(),
                );
            }
        }
        None
    }

    fn processor_problem(&self, host: &VmSettingsHost) -> Option<String> {
        let processor = &self.processor;
        if processor.count == 0 {
            return Some("A virtual machine needs a processor.".to_owned());
        }
        if host.logical_processors > 0 && processor.count > host.logical_processors {
            return Some(format!("The host has {} logical processors.", host.logical_processors));
        }
        if processor.reserve_percent > processor.limit_percent {
            return Some("The reserve cannot be more than the limit.".to_owned());
        }
        None
    }

    fn drive_problem(&self) -> Option<(SettingsPage, String)> {
        for drive in &self.drives {
            let page = || SettingsPage::Drive(drive.id.clone());
            let name = self.controller_name(&drive.controller);
            if self.drives.iter().any(|other| {
                other.id != drive.id && other.controller == drive.controller && other.location == drive.location
            }) {
                return Some((
                    page(),
                    format!("Two drives use the location {} of the {name}.", drive.location),
                ));
            }
            match &drive.media {
                DriveMedia::File(file) if file.trim().is_empty() => {
                    return Some((page(), "Choose a file, or no media.".to_owned()));
                }
                DriveMedia::Physical(id) if id.is_empty() => {
                    return Some((page(), "Choose a drive of the host.".to_owned()));
                }
                DriveMedia::File(file) if !drive.is_dvd() => {
                    let is_same = |other: &&Drive| {
                        other.id != drive.id && other.file().is_some_and(|path| path.eq_ignore_ascii_case(file.trim()))
                    };
                    if self.drives.iter().any(|other| is_same(&other)) {
                        return Some((page(), "Another drive uses the same virtual hard disk.".to_owned()));
                    }
                }
                DriveMedia::None if drive.kind == DiskDriveKind::SharedDisk => {
                    return Some((page(), "Choose the virtual hard disk to share.".to_owned()));
                }
                DriveMedia::File(_) | DriveMedia::Physical(_) | DriveMedia::None => {}
            }
            if drive.max_iops != 0 && drive.max_iops < drive.min_iops {
                return Some((
                    SettingsPage::DriveQuality(drive.id.clone()),
                    "The maximum IOPS cannot be less than the minimum.".to_owned(),
                ));
            }
        }
        None
    }

    fn replication_problem(&self, saved: &Self) -> Option<(SettingsPage, String)> {
        let details = self.replication.as_ref()?;
        if self.replication == saved.replication {
            return None;
        }
        details
            .settings
            .problem()
            .map(|text| (SettingsPage::Replication(ReplicationLink::Primary), text))
            .or_else(|| {
                let text = details.extended_settings.as_ref()?.problem()?;
                Some((SettingsPage::Replication(ReplicationLink::Extended), text))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> VmSettingsHost {
        VmSettingsHost {
            logical_processors: 8,
            memory_range_mb: (32, 65_536),
            ..Default::default()
        }
    }

    fn settings() -> VmSettings {
        VmSettings {
            name: "vm".to_owned(),
            generation: 2,
            version: "12.0".to_owned(),
            state: VmState::Off,
            memory: MemorySettings {
                startup_mb: 1024,
                minimum_mb: 512,
                maximum_mb: 2048,
                ..Default::default()
            },
            processor: ProcessorSettings {
                count: 2,
                limit_percent: 100,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn problem_page(settings: &VmSettings) -> Option<SettingsPage> {
        settings.problem(&self::settings(), &host()).map(|(page, _)| page)
    }

    #[test]
    fn checkpoints_only_take_a_name() {
        let mut settings = settings();
        settings.is_checkpoint = true;
        assert!(settings.allows(Edit::Name));
        assert!(!settings.allows(Edit::StartAction));
        settings.memory.startup_mb = 1;
        assert_eq!(problem_page(&settings), None);
    }

    #[test]
    fn running_machines_refuse_hardware() {
        let mut settings = settings();
        settings.state = VmState::Running;
        assert!(!settings.allows(Edit::Processor));
        assert!(settings.allows(Edit::ScsiDrive));
        assert!(settings.allows(Edit::NetworkAdapter));
        assert!(!settings.allows(Edit::StopAction));
        settings.generation = 1;
        assert!(!settings.allows(Edit::NetworkAdapter));
        settings.state = VmState::Saved;
        assert!(settings.allows(Edit::DvdMedia));
        assert!(!settings.allows(Edit::ScsiDrive));
    }

    #[test]
    fn memory_is_checked_with_its_bounds() {
        let mut settings = settings();
        assert_eq!(problem_page(&settings), None);
        settings.memory.startup_mb = 1023;
        assert_eq!(problem_page(&settings), Some(SettingsPage::Memory));
        settings.memory.startup_mb = 4096;
        assert_eq!(problem_page(&settings), None);
        settings.memory.is_dynamic = true;
        assert_eq!(problem_page(&settings), Some(SettingsPage::Memory));
        settings.memory.maximum_mb = 4096;
        assert_eq!(problem_page(&settings), None);
        settings.state = VmState::Running;
        settings.memory.minimum_mb = 514;
        assert_eq!(problem_page(&settings), Some(SettingsPage::Memory));
    }

    #[test]
    fn drives_take_free_locations() {
        let mut settings = settings();
        let controller = settings.add_scsi_controller();
        let first = settings.add_drive(&controller, DiskDriveKind::HardDisk).unwrap();
        let second = settings.add_drive(&controller, DiskDriveKind::Dvd).unwrap();
        assert_ne!(first, second);
        assert_eq!(settings.drive(&second).unwrap().location, 1);
        assert_eq!(problem_page(&settings), None);
        settings.drive_mut(&second).unwrap().location = 0;
        assert_eq!(problem_page(&settings), Some(SettingsPage::Drive(first.clone())));
        settings.remove_device(&first);
        assert_eq!(problem_page(&settings), None);
        settings.remove_device(&controller);
        assert!(settings.drives.is_empty());
    }

    #[test]
    fn network_adapters_are_checked() {
        let mut settings = settings();
        let id = settings.add_network_adapter(false);
        assert_eq!(problem_page(&settings), None);
        let adapter = settings.network_adapter_mut(&id).unwrap();
        adapter.vlan_id = Some(4095);
        assert_eq!(problem_page(&settings), Some(SettingsPage::Network(id.clone())));
        let adapter = settings.network_adapter_mut(&id).unwrap();
        adapter.vlan_id = Some(4094);
        adapter.has_static_mac = true;
        adapter.mac_address = "00-15-5D-02-DC".to_owned();
        assert_eq!(problem_page(&settings), Some(SettingsPage::NetworkAdvanced(id.clone())));
        let adapter = settings.network_adapter_mut(&id).unwrap();
        adapter.mac_address = "00-15-5D-02-DC-01".to_owned();
        adapter.failover_ipv4 = FailoverAddress {
            is_used: true,
            address: "10.0.0.4".to_owned(),
            subnet: "255.0.255.0".to_owned(),
            ..Default::default()
        };
        assert_eq!(problem_page(&settings), Some(SettingsPage::NetworkFailover(id.clone())));
        settings.network_adapter_mut(&id).unwrap().failover_ipv4.subnet = "255.255.255.0".to_owned();
        assert_eq!(problem_page(&settings), None);
    }

    #[test]
    fn numa_nodes_follow_processors_and_memory() {
        let mut settings = settings();
        settings.numa = NumaSettings {
            max_processors_per_node: 1,
            max_memory_mb_per_node: 512,
            max_nodes_per_socket: 1,
            threads_per_core: 0,
        };
        assert_eq!(settings.numa_topology(), (2, 2));
        settings.memory.startup_mb = 1536;
        settings.numa.max_nodes_per_socket = 2;
        assert_eq!(settings.numa_topology(), (3, 2));
        settings.memory.is_dynamic = true;
        assert_eq!(settings.numa_topology(), (1, 1));
    }

    #[test]
    fn boot_files_are_read_from_device_paths() {
        let mut entry = BootEntry {
            kind: BootEntryKind::File,
            firmware_path: r"HD(1,GPT,34C98AC4,0x800)/\EFI\Microsoft\Boot\bootmgfw.efi".to_owned(),
            ..Default::default()
        };
        assert_eq!(entry.file(), Some(r"\EFI\Microsoft\Boot\bootmgfw.efi"));
        entry.kind = BootEntryKind::Drive;
        assert_eq!(entry.file(), None);
    }

    #[test]
    fn hexadecimal_digits_ignore_separators() {
        assert_eq!(hex_digits(" 00:15-5d "), "00155D");
        assert_eq!(hex_digits("00x5"), "");
    }
}
