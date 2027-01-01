//! What the details pane shows about one virtual machine or checkpoint.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ironwmi::wmio::CimValue;
use ironwmi::{Row, Thumbnail};
use tracing::{debug, warn};

use super::settings::{feature, parent_instance_id, part_of};
use super::{
    ENABLED, HyperVClient, VM_MANAGEMENT_SERVICE, array_strings, extract_cim_xml_prop, extract_guid,
    first_string_in_array, non_empty, relative_object_path, row_bool, state_of,
};
use crate::error::Result;
use crate::format::format_mac_address;
use crate::model::{
    Acceleration, AdapterConnection, AdapterDetails, AdapterHealth, AdapterStatus, CheckpointDetails, DeviceDetails,
    MemoryDetails, MemoryStatus, PrivateVlanMode, Vlan, VmDetails, VmThumbnail,
};

/// `MemoryAvailable` and `AvailableMemoryBuffer` of a virtual machine for which Hyper-V does not know them.
const UNKNOWN: i64 = i32::MAX as i64;
/// Width and height to ask for, which an answer of WinRM has room for.
const PICTURE_SIZE: (u16, u16) = (320, 240);
/// Octets of a pixel: five bits of red, six of green, five of blue.
const PIXEL: usize = 2;
const NO_MAC_ADDRESS: &str = "000000000000";

impl HyperVClient {
    /// What the details pane shows about a virtual machine, with its checkpoints.
    pub async fn vm_details(&mut self, vm_id: &str) -> Result<VmDetails> {
        let id = vm_id.to_ascii_uppercase();
        let vm = self.require_vm(&id).await?;
        let state = state_of(&vm);
        let mut devices = self.device_details(&id).await?;

        if state.uses_host() {
            let query = format!(
                "SELECT Name, MemoryUsage, MemoryAvailable, AvailableMemoryBuffer, SwapFilesInUse, \
                 MemorySpansPhysicalNumaNodes FROM Msvm_SummaryInformation WHERE Name='{id}'"
            );
            if let Some(row) = self.wmi.query(&query).await?.first() {
                let known = |name| {
                    row.get(name)
                        .and_then(CimValue::as_i64)
                        .filter(|value| *value != UNKNOWN)
                };
                devices.memory.demand_mb = known("MemoryAvailable").and_then(|available| {
                    let assigned: i64 = row.number("MemoryUsage");
                    u64::try_from(assigned * (100 - available) / 100).ok()
                });
                devices.memory.status = MemoryStatus::read(
                    state,
                    devices.memory.is_dynamic,
                    known("AvailableMemoryBuffer").and_then(|buffer| i32::try_from(buffer).ok()),
                    row_bool(row, "SwapFilesInUse"),
                    row_bool(row, "MemorySpansPhysicalNumaNodes"),
                );
            }
        }
        let replication = self.vm_replication_info(&id).await.unwrap_or_else(|err| {
            warn!(%err, "Cannot read the replication of a virtual machine");
            Default::default()
        });
        Ok(VmDetails {
            checkpoints: self.list_checkpoints(&id).await?,
            is_clustered: self.is_clustered(&id).await,
            thumbnail: if state.is_running() || state.is_paused() {
                self.vm_thumbnail(&id).await?
            } else {
                None
            },
            vm_id: id,
            devices,
            replication,
        })
    }

    /// What the details pane shows about a checkpoint.
    pub async fn checkpoint_details(&mut self, vm_id: &str, checkpoint_id: &str) -> Result<CheckpointDetails> {
        let checkpoint = self.find_checkpoint(vm_id, checkpoint_id).await?;
        let id = checkpoint.id.trim_start_matches("Microsoft:").to_ascii_uppercase();
        Ok(CheckpointDetails {
            devices: self.device_details(&id).await?,
            // Only a checkpoint of a system that ran has one.
            thumbnail: if row_bool(&checkpoint.row, "IsSaved") {
                self.thumbnail_of(&checkpoint.path).await
            } else {
                None
            },
            checkpoint_id: checkpoint.id,
        })
    }

    /// The screen of a virtual machine that runs.
    pub async fn vm_thumbnail(&mut self, vm_id: &str) -> Result<Option<VmThumbnail>> {
        let path = super::row_path(&self.realized_vssd(vm_id).await?)?;
        Ok(self.thumbnail_of(&path).await)
    }

    /// As [`Self::vm_thumbnail`], in a size that is that of the screen of the guest.
    pub async fn vm_picture(&mut self, vm_id: &str, size: (u16, u16)) -> Result<Option<VmThumbnail>> {
        let path = super::row_path(&self.realized_vssd(vm_id).await?)?;
        self.read_thumbnail(&path, size).await
    }

    /// The picture of a virtual machine or of a checkpoint, from the path of its settings. The reasons not to have one are
    /// many, and none matters to the user.
    async fn thumbnail_of(&mut self, settings_path: &str) -> Option<VmThumbnail> {
        match self.read_thumbnail(settings_path, PICTURE_SIZE).await {
            Ok(thumbnail) => thumbnail,
            Err(err) => {
                debug!(%err, "No picture");
                None
            }
        }
    }

    async fn read_thumbnail(
        &mut self,
        settings_path: &str,
        (width, height): (u16, u16),
    ) -> Result<Option<VmThumbnail>> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [
            ("TargetSystem", CimValue::Reference(settings_path.to_owned())),
            ("WidthPixels", CimValue::Uint16(width)),
            ("HeightPixels", CimValue::Uint16(height)),
        ];
        let pixels = self
            .call_for_octets(&service, "GetVirtualSystemThumbnailImage", &arguments, &["ImageData"])
            .await?;
        let length = usize::from(width) * usize::from(height) * PIXEL;
        Ok(pixels.filter(|pixels| pixels.len() >= length).map(|mut pixels| {
            pixels.truncate(length);
            let picture = Thumbnail { width, height, pixels };
            VmThumbnail {
                width,
                height,
                rgba: picture.to_rgba(),
            }
        }))
    }

    /// Whether a failover cluster manages it, which the cluster writes in the items that the guest can read.
    pub(super) async fn is_clustered(&mut self, id: &str) -> bool {
        const ITEM: &str = "VirtualMachineIsClustered";
        let rows = self.device_rows("Msvm_KvpExchangeComponentSettingData", id).await;
        rows.unwrap_or_default().iter().any(|row| {
            array_strings(row, "HostOnlyItems").iter().any(|item| {
                let text = |name| extract_cim_xml_prop(item, name).unwrap_or_default();
                text("Name") == ITEM && text("Data").eq_ignore_ascii_case("true")
            })
        })
    }

    /// The memory and the network adapters of the settings `id`: those of a virtual machine or of a checkpoint.
    async fn device_details(&mut self, id: &str) -> Result<DeviceDetails> {
        let memory = self.device_rows("Msvm_MemorySettingData", id).await?;
        let memory = memory.first().map_or_else(MemoryDetails::default, |row| MemoryDetails {
            startup_mb: row.number("VirtualQuantity"),
            is_dynamic: row_bool(row, "DynamicMemoryEnabled"),
            minimum_mb: row.number("Reservation"),
            maximum_mb: row.number("Limit"),
            demand_mb: None,
            status: None,
        });
        let mut adapters = Vec::new();
        for (class, is_legacy) in [
            ("Msvm_SyntheticEthernetPortSettingData", false),
            ("Msvm_EmulatedEthernetPortSettingData", true),
        ] {
            let rows = self.device_rows(class, id).await?;
            adapters.extend(rows.into_iter().map(|row| (row, is_legacy)));
        }
        if adapters.is_empty() {
            return Ok(DeviceDetails {
                memory,
                adapters: Vec::new(),
            });
        }

        let connections = self.device_rows("Msvm_EthernetPortAllocationSettingData", id).await?;
        let vlans = self.device_rows(feature::VLAN, id).await?;
        let switches: BTreeMap<String, String> = self
            .wmi
            .query("SELECT Name, ElementName FROM Msvm_VirtualEthernetSwitch")
            .await?
            .iter()
            .map(|row| {
                (
                    row.text("Name").to_ascii_uppercase(),
                    row.text("ElementName").to_owned(),
                )
            })
            .collect();
        // Only those of a virtual machine that runs; the checkpoint of one has none.
        let query = format!("SELECT * FROM Msvm_LANEndpoint WHERE SystemName='{id}'");
        let endpoints = self.wmi.query(&query).await?;
        let guests = if endpoints.is_empty() {
            Vec::new()
        } else {
            let query = format!(
                "SELECT InstanceID, IPAddresses FROM Msvm_GuestNetworkAdapterConfiguration \
                 WHERE InstanceID LIKE 'Microsoft:GuestNetwork\\\\{id}%'"
            );
            self.wmi.query(&query).await.unwrap_or_default()
        };
        let accelerations = if endpoints.is_empty() {
            Vec::new()
        } else {
            let query = "SELECT * FROM Msvm_EthernetSwitchPortOffloadData";
            let mut rows = self.wmi.query(query).await.unwrap_or_default();
            rows.retain(|row| acceleration(row) != Acceleration::None);
            rows
        };

        let mut details = Vec::with_capacity(adapters.len());
        for (row, is_legacy) in adapters {
            let instance = row.text("InstanceID");
            let device = instance.rsplit('\\').next().unwrap_or_default();
            let connection = connections
                .iter()
                .find(|row| parent_instance_id(row).eq_ignore_ascii_case(instance));
            let endpoint = endpoints
                .iter()
                .find(|row| ends_with(row.text("Name"), device) && row_bool(row, "Connected"));
            let status = match endpoint {
                Some(endpoint) => {
                    let acceleration = match connection {
                        Some(connection) if !is_legacy && !accelerations.is_empty() => {
                            self.acceleration_of(connection, &accelerations).await
                        }
                        _ => Acceleration::None,
                    };
                    Some(AdapterStatus {
                        health: AdapterHealth::from_codes(&codes(endpoint, "OperationalStatus")),
                        acceleration,
                    })
                }
                None => None,
            };
            let address = row.text("Address");
            details.push(AdapterDetails {
                name: non_empty(row.text("ElementName"), "Network Adapter"),
                is_legacy,
                mac_address: if address == NO_MAC_ADDRESS {
                    String::new()
                } else {
                    format_mac_address(address)
                },
                has_static_mac: row_bool(&row, "StaticMacAddress"),
                vlan: part_of(&vlans, instance).map(vlan).unwrap_or_default(),
                connection: connection.map_or(AdapterConnection::Disconnected, |row| connected_to(row, &switches)),
                addresses: guests
                    .iter()
                    .filter(|guest| ends_with(guest.text("InstanceID"), device))
                    .flat_map(|guest| array_strings(guest, "IPAddresses"))
                    .filter_map(|text| text.parse::<IpAddr>().ok())
                    .collect(),
                status,
            });
        }
        details.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(DeviceDetails {
            memory,
            adapters: details,
        })
    }

    /// What the physical adapter does for the port of a connection.
    async fn acceleration_of(&mut self, connection: &Row, accelerations: &[Row]) -> Acceleration {
        let Some(path) = connection.path() else {
            return Acceleration::None;
        };
        let query = format!(
            "ASSOCIATORS OF {{{}}} WHERE ResultClass=Msvm_EthernetSwitchPort",
            relative_object_path(path)
        );
        let ports = self.wmi.query(&query).await.unwrap_or_default();
        let of_port = |port: &Row| {
            let name = port.text("Name");
            accelerations
                .iter()
                .find(|row| row.text("DeviceID").eq_ignore_ascii_case(name))
                .map(acceleration)
        };
        ports.iter().find_map(of_port).unwrap_or_default()
    }
}

fn ends_with(text: &str, device: &str) -> bool {
    !device.is_empty() && text.to_ascii_uppercase().ends_with(&device.to_ascii_uppercase())
}

fn codes(row: &Row, property: &str) -> Vec<u16> {
    match row.get(property) {
        Some(CimValue::Array(items)) => items
            .iter()
            .filter_map(|item| u16::try_from(item.as_u64()?).ok())
            .collect(),
        _ => Vec::new(),
    }
}

fn acceleration(row: &Row) -> Acceleration {
    if row_bool(row, "IovVfDataPathActive") {
        Acceleration::Sriov
    } else if row.number::<u32>("IovOffloadUsage") > 0 {
        Acceleration::SriovIdle
    } else if row.number::<u32>("VMQOffloadUsage") > 0 {
        Acceleration::Queue
    } else {
        Acceleration::None
    }
}

fn connected_to(row: &Row, switches: &BTreeMap<String, String>) -> AdapterConnection {
    if row.number::<u16>("EnabledState") != ENABLED {
        return AdapterConnection::Disconnected;
    }
    match first_string_in_array(row, "HostResource") {
        None => AdapterConnection::Pool(row.text("PoolID").to_owned()),
        Some(path) => extract_guid(&path)
            .and_then(|id| switches.get(&id.to_ascii_uppercase()))
            .map_or(AdapterConnection::Missing, |name| {
                AdapterConnection::Switch(name.clone())
            }),
    }
}

fn vlan(row: &Row) -> Vlan {
    match row.number::<u32>("OperationMode") {
        1 => Vlan::Access(row.number("AccessVlanId")),
        2 => Vlan::Trunk {
            native: row.number("NativeVlanId"),
            allowed: codes(row, "TrunkVlanIdArray"),
        },
        3 => {
            let mode = PrivateVlanMode::from_code(row.number("PvlanMode"));
            Vlan::Private {
                primary: row.number("PrimaryVlanId"),
                secondary: if mode == PrivateVlanMode::Promiscuous {
                    codes(row, "SecondaryVlanIdArray")
                } else {
                    vec![row.number("SecondaryVlanId")]
                },
                mode,
            }
        }
        _ => Vlan::None,
    }
}
