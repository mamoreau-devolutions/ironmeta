//! Virtual switches, their extensions and the connection of the host to them, with
//! `Msvm_VirtualEthernetSwitchManagementService`.

use std::collections::BTreeMap;

use ironwmi::Row;
use ironwmi::wmio::{CimValue, PathParts};
use tracing::warn;

use super::settings::{Changes, VLAN_ACCESS_MODE, feature, instance_id, owner_id, part_of, subtype};
use super::{
    CIMV2_NS, DISABLED, ENABLED, HyperVClient, SWITCH_MANAGEMENT_SERVICE, array_strings, first_string_in_array,
    full_object_path, non_empty, notes, notes_value, relative_object_path, row_bool, row_path,
};
use crate::error::{HvError, Result};
use crate::format::format_mac_address;
use crate::model::{
    PhysicalNetworkAdapter, SwitchExtension, SwitchExtensionKind, SwitchHost, SwitchSettings, VirtualSwitch,
    VirtualSwitchInfo, VirtualSwitchType, hex_digits,
};

const SWITCH_SETTINGS: &str = "Msvm_VirtualEthernetSwitchSettingData";
/// `ProductType` of Windows for a desktop computer.
const WORKSTATION: u32 = 1;
const OPERATIONAL: u16 = 2;

/// What a port of a switch is connected to, if not to a virtual machine.
enum PortTarget {
    Adapter(String),
    Host,
}

/// The ports of a switch that are not those of virtual machines.
#[derive(Default)]
struct SwitchPorts<'a> {
    external: Option<(&'a Row, String)>,
    host: Vec<&'a Row>,
}

impl<'a> SwitchPorts<'a> {
    fn new(rows: &'a [Row], switch: &str) -> Self {
        let mut ports = Self::default();
        for row in rows {
            if !owner_id(row.text("InstanceID")).eq_ignore_ascii_case(switch) {
                continue;
            }
            match port_target(row) {
                Some(PortTarget::Adapter(adapter)) => ports.external = Some((row, adapter)),
                Some(PortTarget::Host) => ports.host.push(row),
                None => {}
            }
        }
        ports
    }

    fn switch_type(&self) -> VirtualSwitchType {
        if self.external.is_some() {
            VirtualSwitchType::External
        } else if self.host.is_empty() {
            VirtualSwitchType::Private
        } else {
            VirtualSwitchType::Internal
        }
    }
}

fn port_target(row: &Row) -> Option<PortTarget> {
    let resource = first_string_in_array(row, "HostResource")?;
    let parts = PathParts::parse(&resource)?;
    match parts.class.as_str() {
        "Msvm_ExternalEthernetPort" | "Msvm_WiFiPort" => {
            let mut keys = parts.keys.into_iter();
            let (_, id) = keys.find(|(name, _)| name.eq_ignore_ascii_case("DeviceID"))?;
            Some(PortTarget::Adapter(id))
        }
        "Msvm_ComputerSystem" => Some(PortTarget::Host),
        _ => None,
    }
}

impl HyperVClient {
    /// The virtual switches of the host, in the order of their names.
    pub async fn list_switches(&mut self) -> Result<Vec<VirtualSwitchInfo>> {
        let rows = self.wmi.query("SELECT * FROM Msvm_VirtualEthernetSwitch").await?;
        let ports = self.ethernet_connections().await?;
        let mut switches = Vec::with_capacity(rows.len());
        for row in rows {
            let id = row.text("Name").to_owned();
            switches.push(VirtualSwitchInfo {
                path: row_path(&row)?,
                name: row.text("ElementName").to_owned(),
                switch_type: SwitchPorts::new(&ports, &id).switch_type(),
                id,
            });
        }
        switches.sort_by_key(|switch| switch.name.to_lowercase());
        Ok(switches)
    }

    async fn ethernet_connections(&mut self) -> Result<Vec<Row>> {
        let query = "SELECT * FROM Msvm_EthernetPortAllocationSettingData";
        Ok(self.wmi.query(query).await?)
    }

    /// The virtual switches, all about them, and what they can use.
    pub async fn switch_settings(&mut self) -> Result<(SwitchSettings, SwitchHost)> {
        let infos = self.list_switches().await?;
        let ports = self.ethernet_connections().await?;
        let systems = self.wmi.query(&format!("SELECT * FROM {SWITCH_SETTINGS}")).await?;
        let vlans = self.wmi.query(&format!("SELECT * FROM {}", feature::VLAN)).await?;
        let extensions = self.switch_extensions().await?;

        let mut switches = Vec::with_capacity(infos.len());
        for info in infos {
            let system = systems
                .iter()
                .find(|row| row.text("VirtualSystemIdentifier").eq_ignore_ascii_case(&info.id))
                .ok_or_else(|| HvError::NotFound {
                    kind: "Settings of the virtual switch",
                    id: info.id.clone(),
                })?;
            let ports = SwitchPorts::new(&ports, &info.id);
            let vlan = match ports.host.as_slice() {
                [port] => part_of(&vlans, port.text("InstanceID")),
                _ => None,
            };
            switches.push(VirtualSwitch {
                notes: notes(system),
                is_shared: ports.external.is_some() && !ports.host.is_empty(),
                vlan_id: vlan.map(|row| row.number("AccessVlanId")).filter(|id| *id != 0),
                has_sriov: row_bool(system, "IOVPreferred"),
                host_ports: ports.host.len(),
                has_teaming: row_bool(system, "TeamingEnabled"),
                extensions: ordered_extensions(system, &info.id, &extensions),
                adapter: ports.external.map(|(_, adapter)| adapter).unwrap_or_default(),
                id: info.id,
                path: info.path,
                name: info.name,
                switch_type: info.switch_type,
            });
        }

        let service = self.service_settings().await?;
        let settings = SwitchSettings {
            switches,
            min_mac_address: format_mac_address(service.text("MinimumMacAddress")),
            max_mac_address: format_mac_address(service.text("MaximumMacAddress")),
        };
        let windows = self
            .wmi
            .query_in(CIMV2_NS, "SELECT CSName, ProductType FROM Win32_OperatingSystem")
            .await?;
        let windows = windows.first();
        let host = SwitchHost {
            name: windows.map(|row| row.text("CSName").to_owned()).unwrap_or_default(),
            adapters: self.physical_network_adapters().await?,
            supports_sriov: windows.is_some_and(|row| row.number::<u32>("ProductType") != WORKSTATION),
        };
        Ok((settings, host))
    }

    async fn physical_network_adapters(&mut self) -> Result<Vec<PhysicalNetworkAdapter>> {
        let mut rows = self.wmi.query("SELECT * FROM Msvm_ExternalEthernetPort").await?;
        rows.extend(self.wmi.query("SELECT * FROM Msvm_WiFiPort").await?);
        let mut adapters: Vec<PhysicalNetworkAdapter> = rows
            .iter()
            .map(|row| PhysicalNetworkAdapter {
                id: row.text("DeviceID").to_owned(),
                path: full_object_path(row).unwrap_or_default(),
                name: non_empty(row.text("ElementName"), row.text("Name")),
                mac_address: row.text("PermanentAddress").to_owned(),
                is_enabled: row.number::<u16>("EnabledState") == ENABLED,
            })
            .collect();
        adapters.sort_by_key(|adapter| adapter.name.to_lowercase());
        Ok(adapters)
    }

    /// The extensions of all switches, each with the identifier of its switch.
    async fn switch_extensions(&mut self) -> Result<Vec<(String, SwitchExtension)>> {
        let relations = self
            .wmi
            .query("SELECT * FROM Msvm_ParentEthernetSwitchExtension")
            .await?;
        let parents: BTreeMap<(String, String), String> = relations
            .iter()
            .filter_map(|row| {
                let (switch, child) = extension_key(&row.reference("Dependent")?)?;
                let (_, parent) = extension_key(&row.reference("Antecedent")?)?;
                Some(((switch, child), parent))
            })
            .collect();
        let rows = self.wmi.query("SELECT * FROM Msvm_EthernetSwitchExtension").await?;
        let extensions = rows.iter().map(|row| {
            let switch = row.text("SystemName").to_uppercase();
            let id = row.text("Name").to_uppercase();
            let parent = parents.get(&(switch.clone(), id.clone())).cloned().unwrap_or_default();
            let extension = SwitchExtension {
                path: full_object_path(row).unwrap_or_default(),
                name: non_empty(row.text("ElementName"), &id),
                description: row.text("Description").to_owned(),
                vendor: row.text("Vendor").to_owned(),
                version: row.text("Version").to_owned(),
                kind: SwitchExtensionKind::from_cim(row.number("ExtensionType")),
                is_enabled: row.number::<u16>("EnabledState") == ENABLED,
                is_running: matches!(
                    row.get("OperationalStatus"),
                    Some(CimValue::Array(states)) if states.first() == Some(&CimValue::Uint16(OPERATIONAL))
                ),
                id,
                parent,
            };
            (switch, extension)
        });
        Ok(extensions.collect())
    }

    /// Save the settings of the virtual switches. The switches that are created get their identifiers in `wanted`, and what
    /// is done already is skipped: after an error, the same settings can be saved again.
    pub async fn save_switch_settings(&mut self, old: &SwitchSettings, wanted: &mut SwitchSettings) -> Result<()> {
        if wanted.problem().is_some() {
            return Err(HvError::InvalidInput(
                "These virtual switches are not valid.".to_owned(),
            ));
        }
        let (live, host) = self.switch_settings().await?;
        for switch in &old.switches {
            if wanted.switch(&switch.id).is_none() && live.switch(&switch.id).is_some() {
                self.delete_switch(&switch.path).await?;
            }
        }
        for index in 0..wanted.switches.len() {
            let switch = wanted.switches[index].clone();
            if switch.is_new() {
                let (id, path) = self.create_switch(&switch, &host).await?;
                wanted.switches[index].id = id;
                wanted.switches[index].path = path;
                continue;
            }
            let live = live.switch(&switch.id).ok_or_else(|| HvError::NotFound {
                kind: "Virtual switch",
                id: switch.name.clone(),
            })?;
            self.modify_switch(live, &switch, &host).await?;
        }
        let range = |settings: &SwitchSettings| {
            (
                hex_digits(&settings.min_mac_address),
                hex_digits(&settings.max_mac_address),
            )
        };
        if range(&live) != range(wanted) {
            let (first, last) = range(wanted);
            self.modify_service_settings(&[
                ("MinimumMacAddress", CimValue::String(first)),
                ("MaximumMacAddress", CimValue::String(last)),
            ])
            .await?;
        }
        Ok(())
    }

    /// Create a switch, and delete it again when it cannot be connected. Returns its identifier and path.
    async fn create_switch(&mut self, switch: &VirtualSwitch, host: &SwitchHost) -> Result<(String, String)> {
        let service = self.singleton_service(SWITCH_MANAGEMENT_SERVICE).await?;
        let mut properties = vec![
            ("ElementName", CimValue::String(switch.name.trim().to_owned())),
            ("Notes", notes_value(&switch.notes)),
        ];
        if switch.switch_type == VirtualSwitchType::External && switch.has_sriov {
            properties.push(("IOVPreferred", CimValue::Boolean(true)));
        }
        let xml = self.wmi.cim_xml(SWITCH_SETTINGS, &properties).await?;
        let before = self.list_switches().await?;
        let output = self
            .run_job(&service, "DefineSystem", &[("SystemSettings", CimValue::String(xml))])
            .await?;
        let path = match output.reference("ResultingSystem") {
            Some(path) => path,
            // A job does not say what it made.
            None => {
                let mut after = self.list_switches().await?.into_iter();
                let created = after.find(|new| !before.iter().any(|old| old.id == new.id));
                created.map(|new| new.path).ok_or_else(|| HvError::NotFound {
                    kind: "Virtual switch",
                    id: switch.name.clone(),
                })?
            }
        };
        let id = self.wmi.get(&path).await?.text("Name").to_owned();
        let mut connected = switch.clone();
        connected.id.clone_from(&id);
        if let Err(error) = self.connect_switch(&service, &connected, host).await {
            if let Err(err) = self.delete_switch(&path).await {
                warn!("Cannot delete the switch that was not connected: {err}");
            }
            return Err(error);
        }
        Ok((id, path))
    }

    /// The settings of a switch.
    async fn switch_system(&mut self, id: &str) -> Result<Row> {
        let query = format!("SELECT * FROM {SWITCH_SETTINGS} WHERE VirtualSystemIdentifier='{id}'");
        let mut rows = self.wmi.query(&query).await?;
        if rows.is_empty() {
            return Err(HvError::NotFound {
                kind: "Virtual switch",
                id: id.to_owned(),
            });
        }
        Ok(rows.swap_remove(0))
    }

    /// Add the ports of a switch that has none, and give that of the host its virtual LAN.
    async fn connect_switch(&mut self, service: &str, switch: &VirtualSwitch, host: &SwitchHost) -> Result<()> {
        let external = switch.switch_type == VirtualSwitchType::External;
        self.add_switch_ports(service, switch, host, external, switch.reaches_host())
            .await?;
        self.save_switch_vlan(service, switch).await
    }

    async fn add_switch_ports(
        &mut self,
        service: &str,
        switch: &VirtualSwitch,
        host: &SwitchHost,
        external: bool,
        internal: bool,
    ) -> Result<()> {
        if !external && !internal {
            return Ok(());
        }
        let template = self.default_resource_template(subtype::ETHERNET_CONNECTION).await?;
        let adapter = if switch.switch_type == VirtualSwitchType::External {
            Some(network_adapter(host, switch)?)
        } else {
            None
        };
        let name = switch.name.trim();
        let mut ports = Vec::new();
        if let (Some(adapter), true) = (adapter, external) {
            ports.push(vec![
                ("ElementName", CimValue::String(format!("{name}_External"))),
                ("HostResource", host_resource(&adapter.path)),
            ]);
        }
        if internal {
            let host = self.host_computer_system_path().await?;
            let host = self.wmi.get(&host).await?;
            let host = full_object_path(&host).unwrap_or_default();
            let mut port: Changes = vec![
                ("ElementName", CimValue::String(name.to_owned())),
                ("HostResource", host_resource(&host)),
            ];
            // The host keeps its address on the network.
            if let Some(adapter) = adapter {
                port.push(("Address", CimValue::String(adapter.mac_address.clone())));
            }
            ports.push(port);
        }
        let mut xmls = Vec::with_capacity(ports.len());
        for port in ports {
            xmls.push(self.wmi.row_cim_xml(&template, &port).await?);
        }
        let system = row_path(&self.switch_system(&switch.id).await?)?;
        self.add_resource_settings(service, &system, xmls).await?;
        Ok(())
    }

    /// Give the port of the host its virtual LAN.
    async fn save_switch_vlan(&mut self, service: &str, switch: &VirtualSwitch) -> Result<()> {
        let rows = self.ethernet_connections().await?;
        let ports = SwitchPorts::new(&rows, &switch.id);
        let [port] = ports.host.as_slice() else {
            return Ok(());
        };
        let changes = switch.vlan_id.map(|id| {
            vec![
                ("OperationMode", CimValue::Uint32(VLAN_ACCESS_MODE)),
                ("AccessVlanId", CimValue::Uint16(id)),
            ]
        });
        self.save_port_feature(service, &row_path(port)?, feature::VLAN, changes)
            .await
    }

    async fn modify_switch(&mut self, old: &VirtualSwitch, new: &VirtualSwitch, host: &SwitchHost) -> Result<()> {
        let service = self.singleton_service(SWITCH_MANAGEMENT_SERVICE).await?;
        let name = new.name.trim();
        if old.name != name || old.notes != new.notes {
            let changes = [
                ("ElementName", CimValue::String(name.to_owned())),
                ("Notes", notes_value(&new.notes)),
            ];
            self.modify_switch_system(&service, &new.id, &changes).await?;
        }
        if old.name != name {
            self.rename_switch_ports(&service, old, name).await?;
        }
        if new.locked_connection().is_none() {
            self.reconnect_switch(&service, old, new, host).await?;
        }
        self.save_switch_extensions(&service, old, new).await
    }

    async fn modify_switch_system(&mut self, service: &str, id: &str, changes: &[(&str, CimValue)]) -> Result<()> {
        let system = self.switch_system(id).await?;
        let xml = self.wmi.row_cim_xml(&system, changes).await?;
        self.run_job(
            service,
            "ModifySystemSettings",
            &[("SystemSettings", CimValue::String(xml))],
        )
        .await?;
        Ok(())
    }

    /// The network adapters of the host on a switch have its name.
    async fn rename_switch_ports(&mut self, service: &str, old: &VirtualSwitch, name: &str) -> Result<()> {
        let rows = self.ethernet_connections().await?;
        let mut xmls = Vec::new();
        for port in SwitchPorts::new(&rows, &old.id).host {
            if port.text("ElementName") == old.name {
                let changes = [("ElementName", CimValue::String(name.to_owned()))];
                xmls.push(self.wmi.row_cim_xml(port, &changes).await?);
            }
        }
        if !xmls.is_empty() {
            self.modify_resource_settings(service, xmls).await?;
        }
        Ok(())
    }

    async fn reconnect_switch(
        &mut self,
        service: &str,
        old: &VirtualSwitch,
        new: &VirtualSwitch,
        host: &SwitchHost,
    ) -> Result<()> {
        const EXTERNAL: VirtualSwitchType = VirtualSwitchType::External;

        if old.switch_type == new.switch_type {
            let is_external = new.switch_type == EXTERNAL;
            if is_external && old.adapter != new.adapter {
                let adapter = network_adapter(host, new)?;
                let rows = self.ethernet_connections().await?;
                if let Some((port, _)) = SwitchPorts::new(&rows, &new.id).external {
                    let changes = [("HostResource", host_resource(&adapter.path))];
                    let xml = self.wmi.row_cim_xml(port, &changes).await?;
                    self.modify_resource_settings(service, vec![xml]).await?;
                }
            }
            let is_toggled = is_external && old.is_shared != new.is_shared;
            if is_toggled && new.is_shared {
                self.add_switch_ports(service, new, host, false, true).await?;
            } else if is_toggled {
                self.remove_switch_ports(service, &new.id, false).await?;
            }
            if new.reaches_host() && (is_toggled || old.vlan_id != new.vlan_id) {
                self.save_switch_vlan(service, new).await?;
            }
            return Ok(());
        }

        if old.has_sriov && old.switch_type == EXTERNAL {
            return Err(HvError::InvalidInput(
                "A switch with single-root I/O virtualization stays external.".to_owned(),
            ));
        }
        self.remove_switch_ports(service, &new.id, true).await?;
        if let Err(error) = self.connect_switch(service, new, host).await {
            // What was added of the new connection is in the way of the earlier one.
            let restored = async {
                self.remove_switch_ports(service, &new.id, true).await?;
                self.connect_switch(service, old, host).await
            };
            if let Err(err) = restored.await {
                warn!("Cannot give {} its earlier connection again: {err}", new.name);
            }
            return Err(error);
        }
        Ok(())
    }

    async fn remove_switch_ports(&mut self, service: &str, switch: &str, with_external: bool) -> Result<()> {
        let rows = self.ethernet_connections().await?;
        let ports = SwitchPorts::new(&rows, switch);
        let external = ports.external.filter(|_| with_external).map(|(row, _)| row);
        let paths: Vec<String> = external
            .into_iter()
            .chain(ports.host)
            .map(row_path)
            .collect::<Result<_>>()?;
        if !paths.is_empty() {
            self.remove_resource_settings(service, paths).await?;
        }
        Ok(())
    }

    async fn save_switch_extensions(&mut self, service: &str, old: &VirtualSwitch, new: &VirtualSwitch) -> Result<()> {
        let was_enabled = |id: &str| old.extensions.iter().any(|other| other.id == id && other.is_enabled);
        let changed = |is_enabled: bool| {
            new.extensions
                .iter()
                .filter(move |extension| extension.parent.is_empty() && extension.is_enabled == is_enabled)
                .filter(move |extension| was_enabled(&extension.id) != is_enabled)
        };
        // Only one forwarding extension is enabled at once: disable first.
        let changes: Vec<(String, bool)> = changed(false)
            .chain(changed(true))
            .map(|extension| (extension.path.clone(), extension.is_enabled))
            .collect();
        for (done, (path, is_enabled)) in changes.iter().enumerate() {
            if let Err(error) = self.enable_switch_extension(path, *is_enabled).await {
                self.undo_extension_changes(&changes[..done]).await;
                return Err(error);
            }
        }
        let order = |switch: &VirtualSwitch| -> Vec<CimValue> {
            let own = switch.extensions.iter().filter(|extension| extension.parent.is_empty());
            own.map(|extension| CimValue::String(extension.path.clone())).collect()
        };
        if order(old) != order(new) {
            let changes_of_order = [("ExtensionOrder", CimValue::Array(order(new)))];
            if let Err(error) = self.modify_switch_system(service, &new.id, &changes_of_order).await {
                self.undo_extension_changes(&changes).await;
                return Err(error);
            }
        }
        Ok(())
    }

    async fn enable_switch_extension(&mut self, path: &str, is_enabled: bool) -> Result<()> {
        let state = if is_enabled { ENABLED } else { DISABLED };
        self.run_job(
            path,
            "RequestStateChange",
            &[("RequestedState", CimValue::Uint16(state))],
        )
        .await?;
        Ok(())
    }

    async fn undo_extension_changes(&mut self, changes: &[(String, bool)]) {
        for (path, was_enabled) in changes.iter().rev() {
            if let Err(err) = self.enable_switch_extension(path, !was_enabled).await {
                warn!("Cannot undo the change of a switch extension: {err}");
            }
        }
    }

    /// Delete a virtual switch by its path.
    pub async fn delete_switch(&mut self, path: &str) -> Result<()> {
        let service = self.singleton_service(SWITCH_MANAGEMENT_SERVICE).await?;
        let affected = [("AffectedSystem", CimValue::Reference(path.to_owned()))];
        self.run_job(&service, "DestroySystem", &affected).await?;
        Ok(())
    }

    /// The settings of the Hyper-V service.
    pub(super) async fn service_settings(&mut self) -> Result<Row> {
        const CLASS: &str = "Msvm_VirtualSystemManagementServiceSettingData";

        let mut rows = self.wmi.query(&format!("SELECT * FROM {CLASS}")).await?;
        if rows.is_empty() {
            return Err(HvError::NotFound {
                kind: "Settings of the host",
                id: CLASS.to_owned(),
            });
        }
        Ok(rows.swap_remove(0))
    }

    pub(super) async fn modify_service_settings(&mut self, changes: &[(&str, CimValue)]) -> Result<()> {
        let row = self.service_settings().await?;
        let xml = self.wmi.row_cim_xml(&row, changes).await?;
        let service = self.singleton_service(super::VM_MANAGEMENT_SERVICE).await?;
        self.run_job(
            &service,
            "ModifyServiceSettings",
            &[("SettingData", CimValue::String(xml))],
        )
        .await?;
        Ok(())
    }

    /// The instances of `class` that an association connects to an object.
    pub(super) async fn related(&mut self, path: &str, association: &str, class: &str) -> Result<Vec<Row>> {
        let relative = relative_object_path(path);
        let query = format!("ASSOCIATORS OF {{{relative}}} WHERE AssocClass={association} ResultClass={class}");
        Ok(self.wmi.query(&query).await?)
    }
}

fn host_resource(path: &str) -> CimValue {
    CimValue::Array(vec![CimValue::String(path.to_owned())])
}

fn network_adapter<'a>(host: &'a SwitchHost, switch: &VirtualSwitch) -> Result<&'a PhysicalNetworkAdapter> {
    let mut adapters = host.adapters.iter();
    adapters
        .find(|adapter| adapter.id == switch.adapter)
        .ok_or_else(|| HvError::NotFound {
            kind: "Network adapter",
            id: switch.adapter.clone(),
        })
}

/// The identifiers of the switch and of the extension in the path of an extension.
fn extension_key(path: &str) -> Option<(String, String)> {
    let parts = PathParts::parse(path)?;
    let key = |name: &str| {
        let mut keys = parts.keys.iter();
        keys.find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.to_uppercase())
    };
    Some((key("SystemName")?, key("Name")?))
}

/// The extensions of a switch in their order, each followed by its parts.
fn ordered_extensions(system: &Row, switch: &str, all: &[(String, SwitchExtension)]) -> Vec<SwitchExtension> {
    let own: Vec<&SwitchExtension> = all
        .iter()
        .filter(|(owner, _)| owner.eq_ignore_ascii_case(switch))
        .map(|(_, extension)| extension)
        .collect();
    let mut ordered = Vec::new();
    for path in array_strings(system, "ExtensionOrder") {
        let Some((_, id)) = extension_key(&path) else {
            continue;
        };
        ordered.extend(own.iter().filter(|extension| extension.id == id).copied().cloned());
        ordered.extend(own.iter().filter(|extension| extension.parent == id).copied().cloned());
    }
    ordered
}

/// The name of a pool, a switch or another object in its path.
pub(super) fn object_name(path: &str) -> String {
    let Some(parts) = PathParts::parse(path) else {
        return String::new();
    };
    let mut keys = parts.keys.into_iter();
    keys.find(|(name, _)| name.eq_ignore_ascii_case("Name"))
        .map(|(_, value)| value)
        .unwrap_or_else(|| instance_id(path))
}
