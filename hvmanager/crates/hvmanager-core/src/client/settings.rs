//! Reading and changing the settings of virtual machines and checkpoints.

use std::collections::BTreeMap;

use ironwmi::Row;
use ironwmi::wmio::{CimValue, PathParts};
use tracing::warn;

use super::{
    CIMV2_NS, DISABLED, ENABLED, HyperVClient, REPLICATION_SERVICE, SECURITY_SERVICE, VM_MANAGEMENT_SERVICE,
    array_strings, extract_guid, first_reference_in_array, first_string_in_array, full_object_path, is_guid, non_empty,
    notes, notes_value, parse_generation, relative_object_path, row_bool, row_path, state_of,
};
use crate::error::{HvError, Result};
use crate::format::{
    format_dmtf_datetime, format_dmtf_interval_seconds, format_mac_address, parse_wmi_interval_seconds,
};
use crate::model::{
    AutoStartAction, AutoStopAction, BiosBootDevice, BootEntry, BootEntryKind, CheckpointPolicy, ComPort, Controller,
    ControllerKind, DiskDriveKind, Drive, DriveMedia, FailoverAddress, FibreChannelAdapter, HostDevice,
    HostResourcePool, MemorySettings, NetworkAdapter, NumaSettings, PortMirroring, ProcessorSettings, ReplicationMode,
    SecureBootChoice, SecuritySettings, VmSettings, VmSettingsHost, hex_digits,
};

/// Device types of Hyper-V (`ResourceSubType`).
pub(super) mod subtype {
    pub(in crate::client) const IDE: &str = "Microsoft:Hyper-V:Emulated IDE Controller";
    pub(in crate::client) const SCSI: &str = "Microsoft:Hyper-V:Synthetic SCSI Controller";
    pub(in crate::client) const DISK_DRIVE: &str = "Microsoft:Hyper-V:Synthetic Disk Drive";
    pub(in crate::client) const PHYSICAL_DISK: &str = "Microsoft:Hyper-V:Physical Disk Drive";
    pub(in crate::client) const DVD_DRIVE: &str = "Microsoft:Hyper-V:Synthetic DVD Drive";
    pub(in crate::client) const KEY_STORAGE: &str = "Microsoft:Hyper-V:Storage Logical Unit";
    pub(in crate::client) const FLOPPY_DRIVE: &str = "Microsoft:Hyper-V:Synthetic Diskette Drive";
    pub(in crate::client) const FLOPPY: &str = "Microsoft:Hyper-V:Virtual Floppy Disk";
    pub(in crate::client) const HARD_DISK: &str = "Microsoft:Hyper-V:Virtual Hard Disk";
    pub(in crate::client) const DVD: &str = "Microsoft:Hyper-V:Virtual CD/DVD Disk";
    pub(in crate::client) const ETHERNET: &str = "Microsoft:Hyper-V:Synthetic Ethernet Port";
    pub(in crate::client) const LEGACY_ETHERNET: &str = "Microsoft:Hyper-V:Emulated Ethernet Port";
    pub(in crate::client) const ETHERNET_CONNECTION: &str = "Microsoft:Hyper-V:Ethernet Connection";
    pub(in crate::client) const FIBRE_CHANNEL: &str = "Microsoft:Hyper-V:Synthetic FibreChannel Port";
    pub(in crate::client) const FIBRE_CHANNEL_CONNECTION: &str = "Microsoft:Hyper-V:FibreChannel Connection";
}

/// Settings of a port of a virtual switch, one class for each feature.
pub(super) mod feature {
    pub(in crate::client) const VLAN: &str = "Msvm_EthernetSwitchPortVlanSettingData";
    pub(in crate::client) const SECURITY: &str = "Msvm_EthernetSwitchPortSecuritySettingData";
    pub(in crate::client) const OFFLOAD: &str = "Msvm_EthernetSwitchPortOffloadSettingData";
    pub(in crate::client) const BANDWIDTH: &str = "Msvm_EthernetSwitchPortBandwidthSettingData";
}

pub(super) const VLAN_ACCESS_MODE: u32 = 1;
const BITS_PER_MEGABIT: u64 = 1_000_000;
/// A percentage of 100 in `Msvm_ProcessorSettingData`.
const PERCENT_UNIT: u64 = 1000;
/// Weight that turns an offload on.
const OFFLOAD_WEIGHT: u32 = 100;
/// Size of a key storage drive, in MB, in the form that Hyper-V reads.
const KEY_STORAGE_CONNECTION: &str = "size=42";
const NO_POLICY: &str = "00000000-0000-0000-0000-000000000000";

pub(super) type Changes = Vec<(&'static str, CimValue)>;

impl HyperVClient {
    // ---------------------------------------------------------------------
    // Reading
    // ---------------------------------------------------------------------

    /// The settings of a virtual machine, or of its checkpoint `checkpoint_id`, and what the host offers for them.
    pub async fn vm_settings(
        &mut self,
        vm_id: &str,
        checkpoint_id: Option<&str>,
    ) -> Result<(VmSettings, VmSettingsHost)> {
        let mut host = self.vm_settings_host().await?;
        let settings = self.load_settings(vm_id, checkpoint_id, &mut host).await?;
        Ok((settings, host))
    }

    pub async fn vm_settings_host(&mut self) -> Result<VmSettingsHost> {
        let system = self
            .wmi
            .query_in(CIMV2_NS, "SELECT * FROM Win32_ComputerSystem")
            .await?;
        let system = system.first().ok_or_else(|| HvError::NotFound {
            kind: "Host",
            id: self.config.host.clone(),
        })?;
        let mut host = VmSettingsHost {
            name: system.text("Name").to_owned(),
            logical_processors: system.number("NumberOfLogicalProcessors"),
            switches: self.list_switches().await?,
            sans: self.list_virtual_sans().await?,
            ..Default::default()
        };
        // The host describes the bounds and defaults of settings with instances of their classes.
        for row in self.device_rows("Msvm_MemorySettingData", "Definition").await? {
            match row.text("InstanceID").rsplit('\\').next() {
                Some("Default") => host.numa.max_memory_mb_per_node = row.number("MaxMemoryBlocksPerNumaNode"),
                Some("Minimum") => host.memory_range_mb.0 = row.number("VirtualQuantity"),
                Some("Maximum") => {
                    host.memory_range_mb.1 = row.number("VirtualQuantity");
                    host.max_buffer_percent = row.number("TargetMemoryBuffer");
                }
                _ => {}
            }
        }
        for row in self.device_rows("Msvm_ProcessorSettingData", "Definition").await? {
            if row.text("InstanceID").ends_with(r"\Default") {
                host.numa.max_processors_per_node = row.number("MaxProcessorsPerNumaNode");
                host.numa.max_nodes_per_socket = row.number("MaxNumaNodesPerSocket");
                host.numa.threads_per_core = row.number("HwThreadsPerCore");
            }
        }
        for row in self.device_rows("Msvm_VirtualSystemSettingData", "Definition").await? {
            if row.text("InstanceID").contains(r"\SecureBootTemplateId\") {
                host.secure_boot_templates.push(SecureBootChoice {
                    id: row.text("SecureBootTemplateId").to_owned(),
                    name: non_empty(row.text("Description"), row.text("ElementName")),
                });
            }
        }
        for row in self.wmi.query("SELECT * FROM Msvm_ResourcePool").await? {
            if !row_bool(&row, "Primordial") {
                host.pools.push(HostResourcePool {
                    kind: row.text("ResourceSubType").to_owned(),
                    id: row.text("PoolID").to_owned(),
                });
            }
        }
        for row in self.wmi.query("SELECT * FROM Msvm_DiskDrive").await? {
            // The drives of the virtual machines have the same class.
            if !is_guid(row.text("SystemName"))
                && let Some(id) = full_object_path(&row)
            {
                let name = non_empty(row.text("ElementName"), row.text("DeviceID"));
                host.disks.push(HostDevice { id, name });
            }
        }
        host.dvd_drives = self.host_dvd_drives().await?;
        host.makes_keys = match self.makes_local_keys().await {
            Ok(makes_keys) => Some(makes_keys),
            Err(err) => {
                warn!(%err, "Cannot read the configuration of the guardian service");
                None
            }
        };
        Ok(host)
    }

    pub(super) async fn host_dvd_drives(&mut self) -> Result<Vec<HostDevice>> {
        let rows = self.wmi.query_in(CIMV2_NS, "SELECT * FROM Win32_CDROMDrive").await?;
        let drives = rows.iter().map(|row| HostDevice {
            id: row.text("PNPDeviceID").to_owned(),
            name: format!("{} {}", row.text("Drive"), row.text("Name")).trim().to_owned(),
        });
        Ok(drives.collect())
    }

    /// The instances of a class for the settings `id`.
    pub(super) async fn device_rows(&mut self, class: &str, id: &str) -> Result<Vec<Row>> {
        let query = format!("SELECT * FROM {class} WHERE InstanceID LIKE 'Microsoft:{id}%'");
        Ok(self.wmi.query(&query).await?)
    }

    async fn load_settings(
        &mut self,
        vm_id: &str,
        checkpoint_id: Option<&str>,
        host: &mut VmSettingsHost,
    ) -> Result<VmSettings> {
        let vm = self.require_vm(vm_id).await?;
        let has_checkpoints = !self.wmi.hyperv().checkpoints(&vm).await?.is_empty();
        let system = match checkpoint_id {
            Some(id) => {
                let checkpoint = self.find_checkpoint(vm_id, id).await?;
                self.wmi.get(&checkpoint.path).await?
            }
            None => self.realized_vssd(vm_id).await?,
        };
        let id = system
            .text("InstanceID")
            .trim_start_matches("Microsoft:")
            .to_ascii_uppercase();
        let missing = |kind: &'static str| HvError::NotFound { kind, id: id.clone() };

        let memory_rows = self.device_rows("Msvm_MemorySettingData", &id).await?;
        let memory = memory_rows.first().ok_or_else(|| missing("Memory settings"))?;
        let processor_rows = self.device_rows("Msvm_ProcessorSettingData", &id).await?;
        let processor = processor_rows.first().ok_or_else(|| missing("Processor settings"))?;
        let security_rows = self.device_rows("Msvm_SecuritySettingData", &id).await?;
        let security = security_rows.first();
        let generation = parse_generation(system.text("VirtualSystemSubType"));

        let mut settings = VmSettings {
            vm_id: vm_id.to_ascii_uppercase(),
            path: row_path(&system)?,
            is_checkpoint: checkpoint_id.is_some(),
            has_checkpoints,
            state: state_of(&vm),
            name: system.text("ElementName").to_owned(),
            notes: notes(&system),
            creation_time: format_dmtf_datetime(system.text("CreationTime")),
            generation,
            version: system.text("Version").to_owned(),
            has_num_lock: row_bool(&system, "BIOSNumLock"),
            memory: MemorySettings {
                path: row_path(memory)?,
                is_dynamic: row_bool(memory, "DynamicMemoryEnabled"),
                startup_mb: memory.number("VirtualQuantity"),
                minimum_mb: memory.number("Reservation"),
                maximum_mb: memory.number("Limit"),
                buffer_percent: memory.number("TargetMemoryBuffer"),
                weight: memory.number("Weight"),
            },
            processor: ProcessorSettings {
                path: row_path(processor)?,
                count: processor.number("VirtualQuantity"),
                reserve_percent: percent(processor, "Reservation"),
                limit_percent: percent(processor, "Limit"),
                weight: processor.number("Weight"),
                is_compatible: row_bool(processor, "LimitProcessorFeatures"),
                limits_cpuid: row_bool(processor, "LimitCPUID"),
                exposes_virtualization: row_bool(processor, "ExposeVirtualizationExtensions"),
            },
            numa: NumaSettings {
                max_processors_per_node: processor.number("MaxProcessorsPerNumaNode"),
                max_memory_mb_per_node: memory.number("MaxMemoryBlocksPerNumaNode"),
                max_nodes_per_socket: processor.number("MaxNumaNodesPerSocket"),
                threads_per_core: processor.number("HwThreadsPerCore"),
            },
            security: SecuritySettings {
                path: security.map(row_path).transpose()?.unwrap_or_default(),
                has_secure_boot: row_bool(&system, "SecureBootEnabled"),
                secure_boot_template: system.text("SecureBootTemplateId").to_owned(),
                has_tpm: security.is_some_and(|row| row_bool(row, "TpmEnabled")),
                encrypts_state: security.is_some_and(|row| row_bool(row, "EncryptStateAndVmMigrationTraffic")),
                is_shielded: security.is_some_and(|row| row_bool(row, "ShieldingRequested")),
            },
            com_ports: self
                .device_rows("Msvm_SerialPortSettingData", &id)
                .await?
                .iter()
                .map(|row| {
                    Ok(ComPort {
                        path: row_path(row)?,
                        pipe: first_string_in_array(row, "Connection").unwrap_or_default(),
                    })
                })
                .collect::<Result<_>>()?,
            integration_services: self.load_integration_services(&id).await?,
            checkpoint_policy: CheckpointPolicy::from_cim(system.number("UserSnapshotType")),
            has_automatic_checkpoints: row_bool(&system, "AutomaticSnapshotsEnabled"),
            checkpoint_folder: system.text("SnapshotDataRoot").to_owned(),
            smart_paging_folder: system.text("SwapFileDataRoot").to_owned(),
            start_action: AutoStartAction::from_cim(system.number("AutomaticStartupAction")),
            start_delay_secs: parse_wmi_interval_seconds(system.text("AutomaticStartupActionDelay")),
            stop_action: AutoStopAction::from_cim(system.number("AutomaticShutdownAction")),
            id: id.clone(),
            ..Default::default()
        };
        if generation == 1 {
            if let Some(CimValue::Array(codes)) = system.get("BootOrder") {
                let codes = codes.iter().filter_map(CimValue::as_u64);
                settings.bios_boot_order = codes
                    .filter_map(|code| u16::try_from(code).ok().map(BiosBootDevice))
                    .collect();
            }
        } else {
            settings.boot_order = self.load_boot_order(&id, &system).await?;
        }
        self.load_storage(&id, &mut settings, host).await?;
        settings.network_adapters = self.load_network_adapters(&id, host).await?;
        settings.fibre_channel_adapters = self.load_fibre_channel_adapters(&id).await?;
        if !settings.is_checkpoint {
            let info = self.vm_replication_info(vm_id).await?;
            if info.is_enabled() && info.mode != ReplicationMode::TestReplica {
                settings.replication = Some(self.replication_details(vm_id).await?);
            }
        }
        Ok(settings)
    }

    /// The boot entries, in the order in which the firmware tries them.
    async fn load_boot_order(&mut self, id: &str, system: &Row) -> Result<Vec<BootEntry>> {
        let mut entries: BTreeMap<String, BootEntry> = BTreeMap::new();
        for row in self.device_rows("Msvm_BootSourceSettingData", id).await? {
            let instance_id = row.text("InstanceID").to_owned();
            entries.insert(
                instance_id.to_ascii_uppercase(),
                BootEntry {
                    path: String::new(),
                    instance_id,
                    kind: BootEntryKind::from_code(row.number("BootSourceType")),
                    description: non_empty(row.text("BootSourceDescription"), row.text("ElementName")),
                    firmware_path: row.text("FirmwareDevicePath").to_owned(),
                },
            );
        }
        // An entry that the order leaves out, such as a page of the firmware, is not one to try.
        Ok(array_strings(system, "BootSourceOrder")
            .into_iter()
            .filter_map(|path| {
                let entry = entries.remove(&instance_id(&path).to_ascii_uppercase())?;
                Some(BootEntry { path, ..entry })
            })
            .collect())
    }

    async fn load_storage(&mut self, id: &str, settings: &mut VmSettings, host: &mut VmSettingsHost) -> Result<()> {
        let mut devices = self.device_rows("Msvm_ResourceAllocationSettingData", id).await?;
        let media = self.device_rows("Msvm_StorageAllocationSettingData", id).await?;
        for row in &devices {
            let kind = match row.text("ResourceSubType") {
                subtype::IDE => ControllerKind::Ide,
                subtype::SCSI => ControllerKind::Scsi,
                _ => continue,
            };
            settings.controllers.push(Controller {
                id: row.text("InstanceID").to_owned(),
                path: row_path(row)?,
                kind,
            });
        }
        if settings
            .controllers
            .iter()
            .any(|controller| controller.kind == ControllerKind::Ide)
        {
            // Hyper-V does not list the key storage drives with their class.
            let system = relative_object_path(&settings.path);
            let query = format!("ASSOCIATORS OF {{{system}}} WHERE ResultClass=Msvm_VirtualLogicalUnitSettingData");
            devices.extend(self.wmi.query(&query).await?);
        }
        settings
            .controllers
            .sort_by(|a, b| (a.kind == ControllerKind::Scsi, &a.id).cmp(&(b.kind == ControllerKind::Scsi, &b.id)));

        for row in &devices {
            let instance = row.text("InstanceID");
            let inserted = media
                .iter()
                .find(|media| parent_instance_id(media).eq_ignore_ascii_case(instance));
            let kind = match row.text("ResourceSubType") {
                subtype::DISK_DRIVE | subtype::PHYSICAL_DISK => {
                    let is_shared = |media: &Row| row_bool(media, "PersistentReservationsSupported");
                    if inserted.is_some_and(is_shared) {
                        DiskDriveKind::SharedDisk
                    } else {
                        DiskDriveKind::HardDisk
                    }
                }
                subtype::DVD_DRIVE => DiskDriveKind::Dvd,
                subtype::KEY_STORAGE => DiskDriveKind::KeyStorage,
                subtype::FLOPPY_DRIVE => {
                    settings.floppy_drive_path = row_path(row)?;
                    settings.floppy = inserted
                        .and_then(|media| first_string_in_array(media, "HostResource"))
                        .unwrap_or_default();
                    continue;
                }
                _ => continue,
            };
            let resource = first_string_in_array(inserted.unwrap_or(row), "HostResource");
            let content = match (resource, inserted) {
                (Some(resource), Some(_)) if kind != DiskDriveKind::Dvd => DriveMedia::File(resource),
                (Some(resource), Some(_)) => {
                    // An image has a path, a drive of the host its Plug and Play identifier.
                    let is_drive = |device: &HostDevice| device.id.eq_ignore_ascii_case(&resource);
                    if host.dvd_drives.iter().any(is_drive) {
                        DriveMedia::Physical(resource)
                    } else {
                        DriveMedia::File(resource)
                    }
                }
                (Some(resource), None) if row.text("ResourceSubType") == subtype::PHYSICAL_DISK => {
                    DriveMedia::Physical(known_disk(host, resource))
                }
                _ => DriveMedia::None,
            };
            let policy = inserted.map_or("", |media| media.text("StorageQoSPolicyID"));
            settings.drives.push(Drive {
                id: instance.to_owned(),
                path: row_path(row)?,
                controller: parent_instance_id(row),
                location: row.text("AddressOnParent").parse().unwrap_or(0),
                kind,
                media_path: inserted.map(row_path).transpose()?.unwrap_or_default(),
                media: content,
                pool: inserted.map_or("", |media| media.text("PoolID")).to_owned(),
                min_iops: inserted.map_or(0, |media| media.number("IOPSReservation")),
                max_iops: inserted.map_or(0, |media| media.number("IOPSLimit")),
                quality_policy: if policy.trim_matches(['{', '}']) == NO_POLICY {
                    String::new()
                } else {
                    policy.to_owned()
                },
            });
        }
        Ok(())
    }

    async fn load_network_adapters(&mut self, id: &str, host: &VmSettingsHost) -> Result<Vec<NetworkAdapter>> {
        let mut ports = Vec::new();
        for (class, is_legacy) in [
            ("Msvm_SyntheticEthernetPortSettingData", false),
            ("Msvm_EmulatedEthernetPortSettingData", true),
        ] {
            let rows = self.device_rows(class, id).await?;
            ports.extend(rows.into_iter().map(|row| (row, is_legacy)));
        }
        if ports.is_empty() {
            return Ok(Vec::new());
        }
        let connections = self.device_rows("Msvm_EthernetPortAllocationSettingData", id).await?;
        let vlans = self.device_rows(feature::VLAN, id).await?;
        let securities = self.device_rows(feature::SECURITY, id).await?;
        let offloads = self.device_rows(feature::OFFLOAD, id).await?;
        let bandwidths = self.device_rows(feature::BANDWIDTH, id).await?;
        let failovers = self.device_rows("Msvm_FailoverNetworkAdapterSettingData", id).await?;

        let mut adapters = Vec::with_capacity(ports.len());
        for (port, is_legacy) in ports {
            let instance = port.text("InstanceID").to_owned();
            let connection = connections
                .iter()
                .find(|row| parent_instance_id(row).eq_ignore_ascii_case(&instance));
            let vlan = part_of(&vlans, &instance);
            let security = part_of(&securities, &instance);
            let offload = part_of(&offloads, &instance);
            let bandwidth = part_of(&bandwidths, &instance);
            let failover = part_of(&failovers, &instance);
            let defaults = NetworkAdapter::new(instance, is_legacy, String::new());
            let is_connected = connection.is_some_and(|row| row.number::<u16>("EnabledState") == ENABLED);
            let switch = connection
                .filter(|_| is_connected)
                .and_then(|row| first_string_in_array(row, "HostResource"))
                .and_then(|path| extract_guid(&path).map(str::to_ascii_uppercase))
                .unwrap_or_default();
            let (min_mbps, max_mbps) = bandwidth.map_or((0, 0), |row| {
                let megabits = |name| row.number::<u64>(name) / BITS_PER_MEGABIT;
                (megabits("Reservation"), megabits("Limit"))
            });
            adapters.push(NetworkAdapter {
                path: row_path(&port)?,
                connection_path: connection.map(row_path).transpose()?.unwrap_or_default(),
                name: non_empty(port.text("ElementName"), &defaults.name),
                pool: connection.map_or("", |row| row.text("PoolID")).to_owned(),
                // The host may know the switch with another case.
                switch: host
                    .switches
                    .iter()
                    .find(|known| known.id.eq_ignore_ascii_case(&switch))
                    .map_or(switch, |known| known.id.clone()),
                vlan_id: vlan
                    .filter(|row| row.number::<u32>("OperationMode") == VLAN_ACCESS_MODE)
                    .map(|row| row.number("AccessVlanId")),
                has_static_mac: row_bool(&port, "StaticMacAddress"),
                mac_address: format_mac_address(port.text("Address")),
                allows_mac_spoofing: security.is_some_and(|row| row_bool(row, "AllowMacSpoofing")),
                has_dhcp_guard: security.is_some_and(|row| row_bool(row, "EnableDhcpGuard")),
                has_router_guard: security.is_some_and(|row| row_bool(row, "EnableRouterGuard")),
                is_protected: row_bool(&port, "ClusterMonitored"),
                mirroring: security.map_or(PortMirroring::None, |row| {
                    PortMirroring::from_code(row.number("MonitorMode"))
                }),
                allows_teaming: security.is_some_and(|row| row_bool(row, "AllowTeaming")),
                has_device_naming: row_bool(&port, "DeviceNamingEnabled"),
                has_vmq: offload.map_or(defaults.has_vmq, |row| row.number::<u32>("VMQOffloadWeight") > 0),
                ipsec_associations: offload.map_or(defaults.ipsec_associations, |row| {
                    Some(row.number("IPSecOffloadLimit")).filter(|count| *count > 0)
                }),
                has_sriov: offload.is_some_and(|row| row.number::<u32>("IOVOffloadWeight") > 0),
                limits_bandwidth: min_mbps > 0 || max_mbps > 0,
                min_mbps,
                max_mbps,
                test_switch: connection
                    .map_or("", |row| row.text("TestReplicaSwitchName"))
                    .to_owned(),
                failover_ipv4: failover.map(|row| failover_address(row, false)).unwrap_or_default(),
                failover_ipv6: failover.map(|row| failover_address(row, true)).unwrap_or_default(),
                ..defaults
            });
        }
        Ok(adapters)
    }

    async fn load_fibre_channel_adapters(&mut self, id: &str) -> Result<Vec<FibreChannelAdapter>> {
        let ports = self.device_rows("Msvm_SyntheticFcPortSettingData", id).await?;
        if ports.is_empty() {
            return Ok(Vec::new());
        }
        let connections = self.device_rows("Msvm_FcPortAllocationSettingData", id).await?;
        ports
            .iter()
            .map(|port| {
                let instance = port.text("InstanceID");
                let connection = connections
                    .iter()
                    .find(|row| parent_instance_id(row).eq_ignore_ascii_case(instance));
                Ok(FibreChannelAdapter {
                    id: instance.to_owned(),
                    path: row_path(port)?,
                    connection_path: connection.map(row_path).transpose()?.unwrap_or_default(),
                    name: non_empty(port.text("ElementName"), "Fibre Channel Adapter"),
                    san: connection.map_or("", |row| row.text("PoolID")).to_owned(),
                    primary: ["VirtualPortWWNN", "VirtualPortWWPN"].map(|name| port.text(name).to_owned()),
                    secondary: ["SecondaryWWNN", "SecondaryWWPN"].map(|name| port.text(name).to_owned()),
                })
            })
            .collect()
    }

    /// New world wide port names from the range of the host.
    pub async fn generate_world_wide_names(&mut self, count: u32) -> Result<Vec<String>> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let output = self
            .run_job(&service, "GenerateWwpn", &[("NumberOfWwpns", CimValue::Uint32(count))])
            .await?;
        let names = array_strings(&output, "GeneratedWwpn");
        if names.len() < usize::try_from(count).unwrap_or(usize::MAX) {
            return Err(HvError::OperationFailed {
                operation: "GenerateWwpn".to_owned(),
                code: 0,
                message: "The host has no more world wide port names in its range.".to_owned(),
            });
        }
        Ok(names)
    }

    // ---------------------------------------------------------------------
    // Changing
    // ---------------------------------------------------------------------

    /// Make the settings `saved` of the host as `wanted`, changing only what differs.
    ///
    /// `saved` follows every change that the host accepts, and `wanted` gets the paths of the devices it adds: after a
    /// failure, another call goes on from there.
    pub async fn save_vm_settings(&mut self, saved: &mut VmSettings, wanted: &mut VmSettings) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let has_other_devices = wanted.has_other_devices(saved);
        self.save_system(&service, saved, wanted).await?;
        if saved.is_checkpoint {
            return Ok(());
        }
        self.save_memory(&service, saved, wanted).await?;
        self.save_processor(&service, saved, wanted).await?;
        self.save_services(&service, saved, wanted).await?;
        self.save_storage(&service, saved, wanted).await?;
        self.save_network_adapters(&service, saved, wanted).await?;
        self.save_fibre_channel_adapters(&service, saved, wanted).await?;
        self.save_security(saved, wanted).await?;
        if !has_other_devices && saved.boot_order != wanted.boot_order {
            let order = wanted.boot_order.iter();
            let order = order.map(|entry| CimValue::String(entry.path.clone())).collect();
            let changes = vec![("BootSourceOrder", CimValue::Array(order))];
            self.modify_system(&service, &saved.path, &changes).await?;
            saved.boot_order.clone_from(&wanted.boot_order);
        }
        self.save_replication(saved, wanted).await
    }

    pub(super) async fn modify_system(&mut self, service: &str, path: &str, changes: &Changes) -> Result<()> {
        let row = self.wmi.get(path).await?;
        let xml = self.wmi.row_cim_xml(&row, changes).await?;
        self.run_job(
            service,
            "ModifySystemSettings",
            &[("SystemSettings", CimValue::String(xml))],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn modify_device(&mut self, service: &str, path: &str, changes: &Changes) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let row = self.wmi.get(path).await?;
        let xml = self.wmi.row_cim_xml(&row, changes).await?;
        self.modify_resource_settings(service, vec![xml]).await?;
        Ok(())
    }

    /// Add a device from the defaults of its type. Returns its path.
    async fn add_device(&mut self, service: &str, system: &str, subtype: &str, changes: &Changes) -> Result<String> {
        let template = self.default_resource_template(subtype).await?;
        let xml = self.wmi.row_cim_xml(&template, changes).await?;
        let output = self.add_resource_settings(service, system, vec![xml]).await?;
        first_reference_in_array(&output, "ResultingResourceSettings").ok_or_else(|| HvError::OperationFailed {
            operation: "AddResourceSettings".to_owned(),
            code: 0,
            message: format!("Hyper-V does not tell which device it added ({subtype})."),
        })
    }

    async fn remove_devices(&mut self, service: &str, paths: &[&str]) -> Result<()> {
        // One after the other: what is in a drive goes before the drive.
        for path in paths.iter().filter(|path| !path.is_empty()) {
            self.remove_resource_settings(service, vec![(*path).to_owned()]).await?;
        }
        Ok(())
    }

    async fn save_system(&mut self, service: &str, saved: &mut VmSettings, wanted: &VmSettings) -> Result<()> {
        let mut changes = Changes::new();
        let text = |value: &str| CimValue::String(value.trim().to_owned());
        if saved.name != wanted.name {
            changes.push(("ElementName", text(&wanted.name)));
        }
        if saved.notes != wanted.notes {
            changes.push(("Notes", notes_value(&wanted.notes)));
        }
        if !saved.is_checkpoint {
            if saved.has_num_lock != wanted.has_num_lock {
                changes.push(("BIOSNumLock", CimValue::Boolean(wanted.has_num_lock)));
            }
            if saved.bios_boot_order != wanted.bios_boot_order {
                let codes = wanted.bios_boot_order.iter();
                let codes = codes.map(|device| CimValue::Uint16(device.0)).collect();
                changes.push(("BootOrder", CimValue::Array(codes)));
            }
            if saved.security.has_secure_boot != wanted.security.has_secure_boot {
                changes.push(("SecureBootEnabled", CimValue::Boolean(wanted.security.has_secure_boot)));
            }
            if saved.security.secure_boot_template != wanted.security.secure_boot_template {
                changes.push(("SecureBootTemplateId", text(&wanted.security.secure_boot_template)));
            }
            if saved.checkpoint_policy != wanted.checkpoint_policy {
                changes.push(("UserSnapshotType", CimValue::Uint16(wanted.checkpoint_policy as u16)));
            }
            if saved.has_automatic_checkpoints != wanted.has_automatic_checkpoints {
                changes.push((
                    "AutomaticSnapshotsEnabled",
                    CimValue::Boolean(wanted.has_automatic_checkpoints),
                ));
            }
            if saved.checkpoint_folder != wanted.checkpoint_folder {
                changes.push(("SnapshotDataRoot", text(&wanted.checkpoint_folder)));
            }
            if saved.smart_paging_folder != wanted.smart_paging_folder {
                changes.push(("SwapFileDataRoot", text(&wanted.smart_paging_folder)));
            }
            if saved.start_action != wanted.start_action {
                changes.push(("AutomaticStartupAction", CimValue::Uint16(wanted.start_action as u16)));
            }
            if saved.start_delay_secs != wanted.start_delay_secs {
                let delay = format_dmtf_interval_seconds(wanted.start_delay_secs);
                changes.push(("AutomaticStartupActionDelay", CimValue::String(delay)));
            }
            if saved.stop_action != wanted.stop_action {
                changes.push(("AutomaticShutdownAction", CimValue::Uint16(wanted.stop_action as u16)));
            }
        }
        if changes.is_empty() {
            return Ok(());
        }
        self.modify_system(service, &saved.path, &changes).await?;
        saved.name.clone_from(&wanted.name);
        saved.notes.clone_from(&wanted.notes);
        saved.has_num_lock = wanted.has_num_lock;
        saved.bios_boot_order.clone_from(&wanted.bios_boot_order);
        saved.security.has_secure_boot = wanted.security.has_secure_boot;
        saved
            .security
            .secure_boot_template
            .clone_from(&wanted.security.secure_boot_template);
        saved.checkpoint_policy = wanted.checkpoint_policy;
        saved.has_automatic_checkpoints = wanted.has_automatic_checkpoints;
        saved.checkpoint_folder.clone_from(&wanted.checkpoint_folder);
        saved.smart_paging_folder.clone_from(&wanted.smart_paging_folder);
        saved.start_action = wanted.start_action;
        saved.start_delay_secs = wanted.start_delay_secs;
        saved.stop_action = wanted.stop_action;
        Ok(())
    }

    async fn save_memory(&mut self, service: &str, saved: &mut VmSettings, wanted: &mut VmSettings) -> Result<()> {
        let memory = &mut wanted.memory;
        if !memory.is_dynamic && memory.startup_mb != saved.memory.startup_mb {
            // Hyper-V keeps the bounds of dynamic memory, and refuses a size out of them.
            memory.minimum_mb = memory.minimum_mb.min(memory.startup_mb);
            memory.maximum_mb = memory.maximum_mb.max(memory.startup_mb);
        }
        let memory = &wanted.memory;
        let mut changes = Changes::new();
        if saved.memory.is_dynamic != memory.is_dynamic {
            changes.push(("DynamicMemoryEnabled", CimValue::Boolean(memory.is_dynamic)));
        }
        for (name, old, new) in [
            ("VirtualQuantity", saved.memory.startup_mb, memory.startup_mb),
            ("Reservation", saved.memory.minimum_mb, memory.minimum_mb),
            ("Limit", saved.memory.maximum_mb, memory.maximum_mb),
            (
                "MaxMemoryBlocksPerNumaNode",
                saved.numa.max_memory_mb_per_node,
                wanted.numa.max_memory_mb_per_node,
            ),
        ] {
            if old != new {
                changes.push((name, CimValue::Uint64(new)));
            }
        }
        if saved.memory.buffer_percent != memory.buffer_percent {
            changes.push(("TargetMemoryBuffer", CimValue::Uint32(memory.buffer_percent)));
        }
        if saved.memory.weight != memory.weight {
            changes.push(("Weight", CimValue::Uint32(memory.weight)));
        }
        // Dynamic memory and a virtual NUMA topology exclude each other: the one goes before the other comes.
        let has_numa = |enabled: bool| vec![("VirtualNumaEnabled", CimValue::Boolean(enabled))];
        let (was_dynamic, is_dynamic) = (saved.memory.is_dynamic, memory.is_dynamic);
        if is_dynamic && !was_dynamic {
            self.modify_system(service, &saved.path, &has_numa(false)).await?;
        }
        self.modify_device(service, &saved.memory.path, &changes).await?;
        if was_dynamic && !is_dynamic {
            self.modify_system(service, &saved.path, &has_numa(true)).await?;
        }
        saved.memory.clone_from(memory);
        saved.numa.max_memory_mb_per_node = wanted.numa.max_memory_mb_per_node;
        Ok(())
    }

    async fn save_processor(&mut self, service: &str, saved: &mut VmSettings, wanted: &VmSettings) -> Result<()> {
        let (old, new) = (&saved.processor, &wanted.processor);
        let mut changes = Changes::new();
        for (name, old, new) in [
            ("VirtualQuantity", u64::from(old.count), u64::from(new.count)),
            (
                "Reservation",
                u64::from(old.reserve_percent) * PERCENT_UNIT,
                u64::from(new.reserve_percent) * PERCENT_UNIT,
            ),
            (
                "Limit",
                u64::from(old.limit_percent) * PERCENT_UNIT,
                u64::from(new.limit_percent) * PERCENT_UNIT,
            ),
            (
                "MaxProcessorsPerNumaNode",
                u64::from(saved.numa.max_processors_per_node),
                u64::from(wanted.numa.max_processors_per_node),
            ),
            (
                "MaxNumaNodesPerSocket",
                u64::from(saved.numa.max_nodes_per_socket),
                u64::from(wanted.numa.max_nodes_per_socket),
            ),
            (
                "HwThreadsPerCore",
                u64::from(saved.numa.threads_per_core),
                u64::from(wanted.numa.threads_per_core),
            ),
        ] {
            if old != new {
                changes.push((name, CimValue::Uint64(new)));
            }
        }
        if old.weight != new.weight {
            changes.push(("Weight", CimValue::Uint32(new.weight)));
        }
        for (name, old, new) in [
            ("LimitProcessorFeatures", old.is_compatible, new.is_compatible),
            ("LimitCPUID", old.limits_cpuid, new.limits_cpuid),
            (
                "ExposeVirtualizationExtensions",
                old.exposes_virtualization,
                new.exposes_virtualization,
            ),
        ] {
            if old != new {
                changes.push((name, CimValue::Boolean(new)));
            }
        }
        self.modify_device(service, &saved.processor.path, &changes).await?;
        saved.processor.clone_from(new);
        saved.numa = wanted.numa;
        Ok(())
    }

    /// Integration services and COM ports.
    async fn save_services(&mut self, service: &str, saved: &mut VmSettings, wanted: &VmSettings) -> Result<()> {
        for (old, new) in saved.integration_services.iter_mut().zip(&wanted.integration_services) {
            if old.enabled != new.enabled {
                let state = if new.enabled { ENABLED } else { DISABLED };
                let changes = vec![("EnabledState", CimValue::Uint16(state))];
                self.modify_device(service, &old.path, &changes).await?;
                old.enabled = new.enabled;
            }
        }
        for (old, new) in saved.com_ports.iter_mut().zip(&wanted.com_ports) {
            if old.pipe != new.pipe {
                // A port without a pipe has one that is empty, not none.
                let pipe = CimValue::String(new.pipe.trim().to_owned());
                let changes = vec![("Connection", CimValue::Array(vec![pipe]))];
                self.modify_device(service, &old.path, &changes).await?;
                old.pipe.clone_from(&new.pipe);
            }
        }
        Ok(())
    }

    async fn save_storage(&mut self, service: &str, saved: &mut VmSettings, wanted: &mut VmSettings) -> Result<()> {
        // Everything that leaves its place goes first: another drive may take it.
        for index in (0..saved.drives.len()).rev() {
            let old = &saved.drives[index];
            let new = wanted.drives.iter_mut().find(|drive| drive.id == old.id);
            if new.as_ref().is_some_and(|new| !old.is_replaced_by(new)) {
                continue;
            }
            self.remove_devices(service, &[&old.media_path, &old.path]).await?;
            if let Some(new) = new {
                new.path.clear();
                new.media_path.clear();
            }
            saved.drives.remove(index);
        }
        for index in (0..saved.controllers.len()).rev() {
            let old = &saved.controllers[index];
            if wanted.controller(&old.id).is_none() {
                self.remove_devices(service, &[&old.path]).await?;
                saved.controllers.remove(index);
            }
        }
        for controller in wanted.controllers.iter_mut().filter(|new| new.path.is_empty()) {
            controller.path = self
                .add_device(service, &saved.path, subtype::SCSI, &Changes::new())
                .await?;
            saved.controllers.push(controller.clone());
        }
        for drive in &mut wanted.drives {
            let old = saved.drives.iter().position(|old| old.id == drive.id);
            if old.is_some_and(|index| saved.drives[index] == *drive) {
                continue;
            }
            if drive.path.is_empty() {
                let parent = saved.controller(&drive.controller).ok_or_else(|| HvError::NotFound {
                    kind: "Controller",
                    id: drive.controller.clone(),
                })?;
                let mut changes = vec![
                    ("Parent", CimValue::String(parent.path.clone())),
                    ("AddressOnParent", CimValue::String(drive.location.to_string())),
                ];
                let subtype = match (drive.kind, &drive.media) {
                    (DiskDriveKind::HardDisk, DriveMedia::Physical(disk)) => {
                        changes.push(("HostResource", string_array(disk)));
                        subtype::PHYSICAL_DISK
                    }
                    (DiskDriveKind::HardDisk | DiskDriveKind::SharedDisk, _) => subtype::DISK_DRIVE,
                    (DiskDriveKind::Dvd, _) => subtype::DVD_DRIVE,
                    (DiskDriveKind::KeyStorage, _) => {
                        changes.push(("Connection", string_array(KEY_STORAGE_CONNECTION)));
                        subtype::KEY_STORAGE
                    }
                };
                drive.path = self.add_device(service, &saved.path, subtype, &changes).await?;
                // The drive is there even when what goes in it is refused.
                saved.drives.push(Drive {
                    media: DriveMedia::None,
                    ..drive.clone()
                });
            }
            self.save_media(service, &saved.path, drive).await?;
            if let Some(old) = saved.drives.iter_mut().find(|old| old.id == drive.id) {
                old.clone_from(drive);
            }
        }
        if saved.floppy != wanted.floppy {
            self.set_floppy_media(&saved.vm_id, Some(&wanted.floppy)).await?;
            saved.floppy.clone_from(&wanted.floppy);
        }
        Ok(())
    }

    /// Make what is in a drive that exists as its settings say.
    async fn save_media(&mut self, service: &str, system: &str, drive: &mut Drive) -> Result<()> {
        let resource = match &drive.media {
            DriveMedia::None => {
                self.remove_devices(service, &[&drive.media_path]).await?;
                drive.media_path.clear();
                return Ok(());
            }
            DriveMedia::Physical(disk) if !drive.is_dvd() => {
                let changes = vec![("HostResource", string_array(disk))];
                return self.modify_device(service, &drive.path, &changes).await;
            }
            DriveMedia::File(resource) | DriveMedia::Physical(resource) => resource,
        };
        let mut changes = vec![("HostResource", string_array(resource))];
        if !drive.is_dvd() {
            let policy = non_empty(&drive.quality_policy, NO_POLICY);
            changes.extend([
                ("PoolID", CimValue::String(drive.pool.clone())),
                ("IOPSReservation", CimValue::Uint64(drive.min_iops)),
                ("IOPSLimit", CimValue::Uint64(drive.max_iops)),
                ("StorageQoSPolicyID", CimValue::String(policy)),
                (
                    "PersistentReservationsSupported",
                    CimValue::Boolean(drive.kind == DiskDriveKind::SharedDisk),
                ),
            ]);
        }
        if drive.media_path.is_empty() {
            changes.push(("Parent", CimValue::String(drive.path.clone())));
            let subtype = if drive.is_dvd() {
                subtype::DVD
            } else {
                subtype::HARD_DISK
            };
            drive.media_path = self.add_device(service, system, subtype, &changes).await?;
            return Ok(());
        }
        self.modify_device(service, &drive.media_path, &changes).await
    }

    async fn save_network_adapters(
        &mut self,
        service: &str,
        saved: &mut VmSettings,
        wanted: &mut VmSettings,
    ) -> Result<()> {
        for index in (0..saved.network_adapters.len()).rev() {
            let old = &saved.network_adapters[index];
            if wanted.network_adapter(&old.id).is_none() {
                self.remove_devices(service, &[&old.path]).await?;
                saved.network_adapters.remove(index);
            }
        }
        for adapter in &mut wanted.network_adapters {
            if adapter.path.is_empty() {
                let subtype = if adapter.is_legacy {
                    subtype::LEGACY_ETHERNET
                } else {
                    subtype::ETHERNET
                };
                let changes = vec![("ElementName", CimValue::String(adapter.name.clone()))];
                adapter.path = self.add_device(service, &saved.path, subtype, &changes).await?;
                saved.network_adapters.push(NetworkAdapter {
                    path: adapter.path.clone(),
                    ..NetworkAdapter::new(adapter.id.clone(), adapter.is_legacy, String::new())
                });
            }
            let Some(old) = saved.network_adapters.iter_mut().find(|old| old.id == adapter.id) else {
                continue;
            };
            if old == adapter {
                continue;
            }
            self.save_port(service, old, adapter).await?;
            self.save_connection(service, &saved.path, old, adapter).await?;
            self.save_port_features(service, old, adapter).await?;
            if (&old.failover_ipv4, &old.failover_ipv6) != (&adapter.failover_ipv4, &adapter.failover_ipv6) {
                self.save_failover_address(&saved.vm_id, adapter).await?;
            }
            old.clone_from(adapter);
        }
        Ok(())
    }

    async fn save_port(&mut self, service: &str, old: &mut NetworkAdapter, new: &NetworkAdapter) -> Result<()> {
        let mut changes = Changes::new();
        if old.has_static_mac != new.has_static_mac {
            changes.push(("StaticMacAddress", CimValue::Boolean(new.has_static_mac)));
        }
        if !new.has_static_mac && old.has_static_mac {
            // The host chooses another when it starts the machine, but refuses to keep the static one.
            changes.push(("Address", CimValue::String(String::new())));
        } else if new.has_static_mac && (!old.has_static_mac || old.mac_address != new.mac_address) {
            changes.push(("Address", CimValue::String(hex_digits(&new.mac_address))));
        }
        if old.is_protected != new.is_protected {
            changes.push(("ClusterMonitored", CimValue::Boolean(new.is_protected)));
        }
        if old.has_device_naming != new.has_device_naming {
            changes.push(("DeviceNamingEnabled", CimValue::Boolean(new.has_device_naming)));
        }
        self.modify_device(service, &new.path, &changes).await?;
        old.has_static_mac = new.has_static_mac;
        old.mac_address.clone_from(&new.mac_address);
        old.is_protected = new.is_protected;
        old.has_device_naming = new.has_device_naming;
        Ok(())
    }

    /// The connection of an adapter to a virtual switch. One that is not connected has it too, for its features.
    async fn save_connection(
        &mut self,
        service: &str,
        system: &str,
        old: &mut NetworkAdapter,
        new: &mut NetworkAdapter,
    ) -> Result<()> {
        let is_same = old.switch == new.switch && old.pool == new.pool && old.test_switch == new.test_switch;
        if is_same && !new.connection_path.is_empty() {
            return Ok(());
        }
        let switch = if new.switch.is_empty() {
            String::new()
        } else {
            self.switch_path(&new.switch).await?
        };
        let is_connected = !switch.is_empty() || !new.pool.is_empty();
        let mut changes = vec![
            ("HostResource", string_array(&switch)),
            (
                "EnabledState",
                CimValue::Uint16(if is_connected { ENABLED } else { DISABLED }),
            ),
            ("PoolID", CimValue::String(new.pool.clone())),
        ];
        if old.test_switch != new.test_switch {
            changes.push(("TestReplicaSwitchName", CimValue::String(new.test_switch.clone())));
        }
        if new.connection_path.is_empty() {
            if !is_connected {
                // Unlike a change, an addition takes no empty name for "no switch".
                changes.retain(|(name, _)| *name != "HostResource");
            }
            changes.push(("Parent", CimValue::String(new.path.clone())));
            new.connection_path = self
                .add_device(service, system, subtype::ETHERNET_CONNECTION, &changes)
                .await?;
        } else {
            self.modify_device(service, &new.connection_path, &changes).await?;
        }
        old.connection_path.clone_from(&new.connection_path);
        old.switch.clone_from(&new.switch);
        old.pool.clone_from(&new.pool);
        old.test_switch.clone_from(&new.test_switch);
        Ok(())
    }

    /// The path of a virtual switch with its server, as connections hold it.
    pub(super) async fn switch_path(&mut self, id: &str) -> Result<String> {
        let rows = self
            .wmi
            .query(&format!("SELECT * FROM Msvm_VirtualEthernetSwitch WHERE Name='{id}'"))
            .await?;
        rows.first()
            .and_then(full_object_path)
            .ok_or_else(|| HvError::NotFound {
                kind: "Virtual switch",
                id: id.to_owned(),
            })
    }

    async fn save_port_features(
        &mut self,
        service: &str,
        old: &mut NetworkAdapter,
        new: &NetworkAdapter,
    ) -> Result<()> {
        let connection = &new.connection_path;
        if old.vlan_id != new.vlan_id {
            let changes = new.vlan_id.map(|id| {
                vec![
                    ("OperationMode", CimValue::Uint32(VLAN_ACCESS_MODE)),
                    ("AccessVlanId", CimValue::Uint16(id)),
                ]
            });
            self.save_port_feature(service, connection, feature::VLAN, changes)
                .await?;
            old.vlan_id = new.vlan_id;
        }

        let security = |adapter: &NetworkAdapter| {
            vec![
                ("AllowMacSpoofing", CimValue::Boolean(adapter.allows_mac_spoofing)),
                ("EnableDhcpGuard", CimValue::Boolean(adapter.has_dhcp_guard)),
                ("EnableRouterGuard", CimValue::Boolean(adapter.has_router_guard)),
                ("MonitorMode", CimValue::Uint8(adapter.mirroring.code())),
                ("AllowTeaming", CimValue::Boolean(adapter.allows_teaming)),
            ]
        };
        if security(old) != security(new) {
            self.save_port_feature(service, connection, feature::SECURITY, Some(security(new)))
                .await?;
        }

        let offload = |adapter: &NetworkAdapter| {
            let weight = |is_enabled: bool| CimValue::Uint32(if is_enabled { OFFLOAD_WEIGHT } else { 0 });
            vec![
                ("VMQOffloadWeight", weight(adapter.has_vmq)),
                (
                    "IPSecOffloadLimit",
                    CimValue::Uint32(adapter.ipsec_associations.unwrap_or(0)),
                ),
                ("IOVOffloadWeight", weight(adapter.has_sriov)),
            ]
        };
        if offload(old) != offload(new) {
            self.save_port_feature(service, connection, feature::OFFLOAD, Some(offload(new)))
                .await?;
        }

        let bandwidth = |adapter: &NetworkAdapter| {
            adapter.limits_bandwidth.then(|| {
                let bits = |megabits: u64| CimValue::Uint64(megabits.saturating_mul(BITS_PER_MEGABIT));
                vec![
                    ("Reservation", bits(adapter.min_mbps)),
                    ("Limit", bits(adapter.max_mbps)),
                ]
            })
        };
        if bandwidth(old) != bandwidth(new) {
            self.save_port_feature(service, connection, feature::BANDWIDTH, bandwidth(new))
                .await?;
        }
        Ok(())
    }

    /// Add, change, or without `changes` remove, a feature of the port of a connection.
    pub(super) async fn save_port_feature(
        &mut self,
        service: &str,
        connection: &str,
        class: &str,
        changes: Option<Changes>,
    ) -> Result<()> {
        let connection_id = instance_id(connection);
        let rows = self.device_rows(class, owner_id(&connection_id)).await?;
        let (method, mut arguments, feature) = match (part_of(&rows, &connection_id), changes) {
            (Some(row), None) => ("RemoveFeatureSettings", Vec::new(), CimValue::Reference(row_path(row)?)),
            (None, None) => return Ok(()),
            (Some(row), Some(changes)) => {
                let xml = self.wmi.row_cim_xml(row, &changes).await?;
                ("ModifyFeatureSettings", Vec::new(), CimValue::String(xml))
            }
            (None, Some(changes)) => {
                let defaults = self.device_rows(class, "Definition").await?;
                let defaults = defaults.first().ok_or_else(|| HvError::NotFound {
                    kind: "Port feature",
                    id: class.to_owned(),
                })?;
                let xml = self.wmi.row_cim_xml(defaults, &changes).await?;
                let affected = CimValue::Reference(connection.to_owned());
                (
                    "AddFeatureSettings",
                    vec![("AffectedConfiguration", affected)],
                    CimValue::String(xml),
                )
            }
        };
        arguments.push(("FeatureSettings", CimValue::Array(vec![feature])));
        self.run_job(service, method, &arguments).await?;
        Ok(())
    }

    async fn save_failover_address(&mut self, vm_id: &str, adapter: &NetworkAdapter) -> Result<()> {
        let rows = self
            .device_rows("Msvm_FailoverNetworkAdapterSettingData", vm_id)
            .await?;
        let row = part_of(&rows, &instance_id(&adapter.path)).ok_or_else(|| HvError::NotFound {
            kind: "Failover TCP/IP settings",
            id: adapter.name.clone(),
        })?;
        let xml = self.wmi.row_cim_xml(row, &failover_changes(adapter)).await?;
        let service = self.singleton_service(REPLICATION_SERVICE).await?;
        let vm = self.require_vm(vm_id).await?;
        self.run_job(
            &service,
            "SetFailoverNetworkAdapterSettings",
            &[
                ("ComputerSystem", CimValue::Reference(vm.path)),
                ("NetworkSettings", CimValue::Array(vec![CimValue::String(xml)])),
            ],
        )
        .await?;
        Ok(())
    }

    async fn save_fibre_channel_adapters(
        &mut self,
        service: &str,
        saved: &mut VmSettings,
        wanted: &mut VmSettings,
    ) -> Result<()> {
        for index in (0..saved.fibre_channel_adapters.len()).rev() {
            let old = &saved.fibre_channel_adapters[index];
            if wanted.fibre_channel_adapter(&old.id).is_none() {
                self.remove_devices(service, &[&old.path]).await?;
                saved.fibre_channel_adapters.remove(index);
            }
        }
        for adapter in &mut wanted.fibre_channel_adapters {
            let index = saved.fibre_channel_adapters.iter().position(|old| old.id == adapter.id);
            if index.is_some_and(|index| saved.fibre_channel_adapters[index] == *adapter) {
                continue;
            }
            let name = |text: &str| CimValue::String(hex_digits(text));
            let changes = vec![
                ("ElementName", CimValue::String(adapter.name.clone())),
                ("VirtualPortWWNN", name(&adapter.primary[0])),
                ("VirtualPortWWPN", name(&adapter.primary[1])),
                ("SecondaryWWNN", name(&adapter.secondary[0])),
                ("SecondaryWWPN", name(&adapter.secondary[1])),
            ];
            let index = if let Some(index) = index {
                self.modify_device(service, &adapter.path, &changes).await?;
                index
            } else {
                adapter.path = self
                    .add_device(service, &saved.path, subtype::FIBRE_CHANNEL, &changes)
                    .await?;
                saved.fibre_channel_adapters.push(FibreChannelAdapter {
                    san: String::new(),
                    ..adapter.clone()
                });
                saved.fibre_channel_adapters.len() - 1
            };
            let old = &mut saved.fibre_channel_adapters[index];
            if old.san != adapter.san {
                if adapter.san.is_empty() {
                    self.remove_devices(service, &[&adapter.connection_path]).await?;
                    adapter.connection_path.clear();
                } else {
                    let mut changes = vec![("PoolID", CimValue::String(adapter.san.clone()))];
                    if adapter.connection_path.is_empty() {
                        changes.push(("Parent", CimValue::String(adapter.path.clone())));
                        adapter.connection_path = self
                            .add_device(service, &saved.path, subtype::FIBRE_CHANNEL_CONNECTION, &changes)
                            .await?;
                    } else {
                        self.modify_device(service, &adapter.connection_path, &changes).await?;
                    }
                }
            }
            old.clone_from(adapter);
        }
        Ok(())
    }

    async fn save_security(&mut self, saved: &mut VmSettings, wanted: &VmSettings) -> Result<()> {
        let has_key_storage = |settings: &VmSettings| {
            settings
                .drives
                .iter()
                .any(|drive| drive.kind == DiskDriveKind::KeyStorage)
        };
        let (old, new) = (&saved.security, &wanted.security);
        if old == new || saved.security.path.is_empty() {
            return Ok(());
        }
        let row = self.wmi.get(&saved.security.path).await?;
        let service = self.singleton_service(SECURITY_SERVICE).await?;
        let needs_key =
            |security: &SecuritySettings| security.has_tpm || security.encrypts_state || security.is_shielded;
        if needs_key(new) && !needs_key(old) {
            self.ensure_key_protector(&service, &row).await?;
        }
        let xml = self
            .wmi
            .row_cim_xml(
                &row,
                &[
                    ("TpmEnabled", CimValue::Boolean(new.has_tpm)),
                    (
                        "EncryptStateAndVmMigrationTraffic",
                        CimValue::Boolean(new.encrypts_state),
                    ),
                    ("ShieldingRequested", CimValue::Boolean(new.is_shielded)),
                    ("KsdEnabled", CimValue::Boolean(has_key_storage(wanted))),
                ],
            )
            .await?;
        self.run_job(
            &service,
            "ModifySecuritySettings",
            &[("SecuritySettingData", CimValue::String(xml))],
        )
        .await?;
        saved.security.clone_from(new);
        Ok(())
    }

    async fn save_replication(&mut self, saved: &mut VmSettings, wanted: &VmSettings) -> Result<()> {
        let (Some(old), Some(new)) = (&mut saved.replication, &wanted.replication) else {
            return Ok(());
        };
        if old.settings != new.settings {
            self.modify_replication_settings(&wanted.vm_id, &new.settings).await?;
            old.settings.clone_from(&new.settings);
        }
        if let Some(settings) = &new.extended_settings
            && old.extended_settings != new.extended_settings
        {
            self.modify_replication_settings(&wanted.vm_id, settings).await?;
            old.extended_settings.clone_from(&new.extended_settings);
        }
        Ok(())
    }
}

/// An array with `text`, or empty without text.
pub(super) fn string_array(text: &str) -> CimValue {
    let text = text.trim();
    CimValue::Array(if text.is_empty() {
        Vec::new()
    } else {
        vec![CimValue::String(text.to_owned())]
    })
}

fn percent(row: &Row, property: &str) -> u32 {
    u32::try_from(row.number::<u64>(property) / PERCENT_UNIT).unwrap_or(100)
}

/// The `InstanceID` in the path of an instance.
pub(super) fn instance_id(path: &str) -> String {
    let Some(parts) = PathParts::parse(path) else {
        return String::new();
    };
    let mut keys = parts.keys.into_iter();
    keys.find(|(name, _)| name.eq_ignore_ascii_case("InstanceID"))
        .map(|(_, value)| value)
        .unwrap_or_default()
}

/// The identifier of the virtual machine or of the switch that a device with this `InstanceID` belongs to.
pub(super) fn owner_id(instance: &str) -> &str {
    let id = instance.trim_start_matches("Microsoft:");
    id.split('\\').next().unwrap_or_default()
}

pub(super) fn parent_instance_id(row: &Row) -> String {
    instance_id(row.text("Parent"))
}

/// The row whose `InstanceID` continues that of a device.
pub(super) fn part_of<'a>(rows: &'a [Row], device: &str) -> Option<&'a Row> {
    rows.iter().find(|row| {
        let id = row.text("InstanceID");
        id.get(..device.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(device))
            && id[device.len()..].starts_with('\\')
    })
}

/// The disk of `host` at a path, which may have its keys in another order. One that is not there any more is added to the
/// list, to show it.
fn known_disk(host: &mut VmSettingsHost, path: String) -> String {
    let key = |path: &str| {
        let parts = PathParts::parse(path)?;
        let keys: BTreeMap<String, String> = parts
            .keys
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_ascii_lowercase()))
            .collect();
        Some(keys)
    };
    let wanted = key(&path);
    if let Some(disk) = host
        .disks
        .iter()
        .find(|disk| wanted.is_some() && key(&disk.id) == wanted)
    {
        return disk.id.clone();
    }
    host.disks.push(HostDevice {
        id: path.clone(),
        name: "Disk that is not available".to_owned(),
    });
    path
}

const FAILOVER_IPV4: u16 = 4096;
const FAILOVER_IPV6: u16 = 4097;
const FAILOVER_BOTH: u16 = 4098;

/// The address for one version of IP: the arrays of the row mix both.
fn failover_address(row: &Row, is_ipv6: bool) -> FailoverAddress {
    let protocol: u16 = row.number("ProtocolIFType");
    let own = if is_ipv6 { FAILOVER_IPV6 } else { FAILOVER_IPV4 };
    let addresses = array_strings(row, "IPAddresses");
    let Some(position) = addresses.iter().position(|address| address.contains(':') == is_ipv6) else {
        return FailoverAddress::default();
    };
    let of_version = |name| {
        let mut items = array_strings(row, name);
        items.retain(|item| item.contains(':') == is_ipv6);
        items
    };
    let first = |items: Vec<String>| items.into_iter().next().unwrap_or_default();
    let mut dns = of_version("DNSServers").into_iter();
    FailoverAddress {
        is_used: protocol == own || protocol == FAILOVER_BOTH,
        address: addresses[position].clone(),
        subnet: array_strings(row, "Subnets").get(position).cloned().unwrap_or_default(),
        gateway: first(of_version("DefaultGateways")),
        preferred_dns: dns.next().unwrap_or_default(),
        alternate_dns: dns.next().unwrap_or_default(),
    }
}

fn failover_changes(adapter: &NetworkAdapter) -> Changes {
    let (ipv4, ipv6) = (&adapter.failover_ipv4, &adapter.failover_ipv6);
    let used: Vec<&FailoverAddress> = [ipv4, ipv6].into_iter().filter(|address| address.is_used).collect();
    let all = |values: Vec<&String>| {
        let values = values.into_iter().map(|value| value.trim());
        CimValue::Array(
            values
                .filter(|value| !value.is_empty())
                .map(|value| CimValue::String(value.to_owned()))
                .collect(),
        )
    };
    let protocol = match (ipv4.is_used, ipv6.is_used) {
        (false, true) => FAILOVER_IPV6,
        (true, true) => FAILOVER_BOTH,
        (_, false) => FAILOVER_IPV4,
    };
    vec![
        ("ProtocolIFType", CimValue::Uint16(protocol)),
        // Without an address, the replica keeps what the guest has.
        ("DHCPEnabled", CimValue::Boolean(false)),
        ("IPAddresses", all(used.iter().map(|used| &used.address).collect())),
        ("Subnets", all(used.iter().map(|used| &used.subnet).collect())),
        ("DefaultGateways", all(used.iter().map(|used| &used.gateway).collect())),
        (
            "DNSServers",
            all(used
                .iter()
                .flat_map(|used| [&used.preferred_dns, &used.alternate_dns])
                .collect()),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_ids_are_read_from_paths() {
        let path = r#"\\HOST\root\virtualization\v2:Msvm_X.InstanceID="Microsoft:AB\\CD\\0""#;
        assert_eq!(instance_id(path), r"Microsoft:AB\CD\0");
        assert_eq!(instance_id("nothing"), "");
    }

    #[test]
    fn disks_match_with_keys_in_another_order() {
        let mut host = VmSettingsHost {
            disks: vec![HostDevice {
                id: r#"\\H\root\virtualization\v2:Msvm_DiskDrive.CreationClassName="A",DeviceID="Microsoft:1\\2""#
                    .to_owned(),
                name: "Disk 1".to_owned(),
            }],
            ..Default::default()
        };
        let known = known_disk(
            &mut host,
            r#"\\h\root\virtualization\v2:Msvm_DiskDrive.DeviceID="Microsoft:1\\2",CreationClassName="A""#.to_owned(),
        );
        assert_eq!(known, host.disks[0].id);
        assert_eq!(host.disks.len(), 1);
        let other = r#"\\H\root\virtualization\v2:Msvm_DiskDrive.DeviceID="Microsoft:9""#;
        assert_eq!(known_disk(&mut host, other.to_owned()), other);
        assert_eq!(host.disks.len(), 2);
    }

    #[test]
    fn failover_addresses_of_both_versions_are_written_together() {
        let adapter = NetworkAdapter {
            failover_ipv4: FailoverAddress {
                is_used: true,
                address: "10.0.0.4".to_owned(),
                subnet: "255.255.255.0".to_owned(),
                preferred_dns: "10.0.0.1".to_owned(),
                ..Default::default()
            },
            failover_ipv6: FailoverAddress {
                is_used: true,
                address: "fd00::4".to_owned(),
                subnet: "64".to_owned(),
                gateway: "fd00::1".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        let changes = failover_changes(&adapter);
        let value = |name: &str| changes.iter().find(|(key, _)| *key == name).map(|(_, value)| value);
        assert_eq!(value("ProtocolIFType"), Some(&CimValue::Uint16(FAILOVER_BOTH)));
        let strings =
            |items: &[&str]| CimValue::Array(items.iter().map(|item| CimValue::String((*item).to_owned())).collect());
        assert_eq!(value("IPAddresses"), Some(&strings(&["10.0.0.4", "fd00::4"])));
        assert_eq!(value("Subnets"), Some(&strings(&["255.255.255.0", "64"])));
        assert_eq!(value("DefaultGateways"), Some(&strings(&["fd00::1"])));
    }
}
