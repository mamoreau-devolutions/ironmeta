//! Virtual Fibre Channel SANs: pools of the ports of the host, with `Msvm_ResourcePoolConfigurationService`.

use ironwmi::Row;
use ironwmi::wmio::CimValue;

use super::settings::subtype;
use super::switch::object_name;
use super::{HyperVClient, RESOURCE_POOL_SERVICE, array_strings, full_object_path, row_bool, row_path};
use crate::error::{HvError, Result};
use crate::model::{FibreChannelHostPort, SanSettings, VirtualSan, hex_digits};

/// Fibre Channel in `ResourceType`.
const FIBRE_CHANNEL_RESOURCE: u16 = 7;
/// `OperationalStatus` of a port whose adapter is not in the host any more.
const DORMANT: u16 = 15;
const CONNECTED_BY: &str = "Msvm_FcDeviceSAPImplementation";

impl HyperVClient {
    /// The virtual Fibre Channel SANs of the host, in the order of their names.
    pub async fn list_virtual_sans(&mut self) -> Result<Vec<VirtualSan>> {
        let query = format!(
            "SELECT * FROM Msvm_ResourcePool WHERE ResourceSubType='{}'",
            subtype::FIBRE_CHANNEL_CONNECTION
        );
        let mut sans = Vec::new();
        for row in self.wmi.query(&query).await? {
            if row_bool(&row, "Primordial") {
                continue;
            }
            let path = row_path(&row)?;
            let settings = self.pool_settings(&path).await?;
            let allocation = self.pool_allocation(&path).await?;
            let id = row.text("PoolID").to_owned();
            sans.push(VirtualSan {
                name: id.clone(),
                notes: settings.text("Notes").to_owned(),
                ports: ports_of(&allocation),
                id,
                path,
            });
        }
        sans.sort_by_key(|san| san.name.to_lowercase());
        Ok(sans)
    }

    async fn pool_settings(&mut self, pool: &str) -> Result<Row> {
        self.pool_state(pool, "Msvm_ResourcePoolSettingData").await
    }

    async fn pool_allocation(&mut self, pool: &str) -> Result<Row> {
        self.pool_state(pool, "CIM_ResourceAllocationSettingData").await
    }

    async fn pool_state(&mut self, pool: &str, class: &str) -> Result<Row> {
        let mut rows = self.related(pool, "Msvm_SettingsDefineState", class).await?;
        if rows.is_empty() {
            return Err(HvError::NotFound {
                kind: "Settings of the virtual SAN",
                id: object_name(pool),
            });
        }
        Ok(rows.swap_remove(0))
    }

    /// The virtual SANs, the names that the host gives, and the ports that the SANs can use.
    pub async fn san_settings(&mut self) -> Result<(SanSettings, Vec<FibreChannelHostPort>)> {
        let service = self.service_settings().await?;
        let settings = SanSettings {
            sans: self.list_virtual_sans().await?,
            node_name: service.text("CurrentWWNNAddress").to_owned(),
            min_port_name: service.text("MinimumWWPNAddress").to_owned(),
            max_port_name: service.text("MaximumWWPNAddress").to_owned(),
        };
        let mut ports = Vec::new();
        for row in self.wmi.query("SELECT * FROM Msvm_ExternalFcPort").await? {
            // Hyper-V makes a virtual switch for each port.
            let Some(switch) = self.switch_of_port(&row_path(&row)?).await? else {
                continue;
            };
            ports.push(FibreChannelHostPort {
                switch: switch.text("Name").to_owned(),
                switch_path: full_object_path(&switch).unwrap_or_default(),
                node_name: row.text("WWNN").to_owned(),
                port_name: row.text("WWPN").to_owned(),
                is_present: !matches!(
                    row.get("OperationalStatus"),
                    Some(CimValue::Array(states)) if states.first() == Some(&CimValue::Uint16(DORMANT))
                ),
                is_supported: row_bool(&row, "IsHyperVCapable"),
            });
        }
        ports.sort_by(|a, b| (&a.node_name, &a.port_name).cmp(&(&b.node_name, &b.port_name)));
        Ok((settings, ports))
    }

    async fn switch_of_port(&mut self, port: &str) -> Result<Option<Row>> {
        // The port, its end of the connection, the other end, the port of the switch, the switch.
        let steps = [
            (CONNECTED_BY, "Msvm_FcEndpoint"),
            ("Msvm_FcActiveConnection", "Msvm_FcEndpoint"),
            (CONNECTED_BY, "Msvm_FcSwitchPort"),
            ("Msvm_SystemDevice", "Msvm_VirtualFcSwitch"),
        ];
        let mut path = port.to_owned();
        let mut found = None;
        for (association, class) in steps {
            let rows = self.related(&path, association, class).await?;
            let Some(row) = rows.into_iter().next() else {
                return Ok(None);
            };
            path = row_path(&row)?;
            found = Some(row);
        }
        Ok(found)
    }

    /// Save the virtual SANs. Those that are created or renamed get their identifiers in `wanted`, and what is done already
    /// is skipped: after an error, the same settings can be saved again.
    pub async fn save_san_settings(&mut self, old: &SanSettings, wanted: &mut SanSettings) -> Result<()> {
        if wanted.problem().is_some() {
            return Err(HvError::InvalidInput("These virtual SANs are not valid.".to_owned()));
        }
        let (live, ports) = self.san_settings().await?;
        let service = self.singleton_service(RESOURCE_POOL_SERVICE).await?;
        for san in &old.sans {
            if wanted.san(&san.id).is_none() && live.san(&san.id).is_some() {
                let pool = [("Pool", CimValue::Reference(san.path.clone()))];
                self.run_job(&service, "DeletePool", &pool).await?;
            }
        }
        // A port is in one SAN: take the ports away before any SAN gets them.
        let mut assigned: Vec<Vec<String>> = Vec::with_capacity(wanted.sans.len());
        for san in &wanted.sans {
            let Some(live) = live.san(&san.id) else {
                assigned.push(Vec::new());
                continue;
            };
            let kept: Vec<String> = live
                .ports
                .iter()
                .filter(|port| san.ports.contains(port))
                .cloned()
                .collect();
            if kept.len() != live.ports.len() {
                self.assign_pool_ports(&service, &san.path, &ports, &kept).await?;
            }
            assigned.push(kept);
        }
        for (index, kept) in assigned.iter().enumerate() {
            let san = wanted.sans[index].clone();
            let name = san.name.trim().to_owned();
            if san.path.is_empty() {
                wanted.sans[index].path = self.create_virtual_san(&service, &san, &ports).await?;
            } else {
                let live = live.san(&san.id).ok_or_else(|| HvError::NotFound {
                    kind: "Virtual SAN",
                    id: san.name.clone(),
                })?;
                if kept.len() != san.ports.len() {
                    self.assign_pool_ports(&service, &san.path, &ports, &san.ports).await?;
                }
                if live.name != name || live.notes != san.notes {
                    self.rename_virtual_san(&service, &san).await?;
                }
            }
            wanted.sans[index].id.clone_from(&name);
            wanted.sans[index].name = name;
        }
        let names = |settings: &SanSettings| {
            [
                hex_digits(&settings.node_name),
                hex_digits(&settings.min_port_name),
                hex_digits(&settings.max_port_name),
            ]
        };
        if names(&live) != names(wanted) {
            let [node, first, last] = names(wanted);
            self.modify_service_settings(&[
                ("CurrentWWNNAddress", CimValue::String(node)),
                ("MinimumWWPNAddress", CimValue::String(first)),
                ("MaximumWWPNAddress", CimValue::String(last)),
            ])
            .await?;
        }
        Ok(())
    }

    /// The pool of all Fibre Channel ports, which the SANs take theirs from.
    async fn fibre_channel_root_pool(&mut self) -> Result<CimValue> {
        let query = format!(
            "SELECT * FROM Msvm_ResourcePool WHERE ResourceSubType='{}' AND Primordial=TRUE",
            subtype::FIBRE_CHANNEL_CONNECTION
        );
        let rows = self.wmi.query(&query).await?;
        let root = rows.first().ok_or_else(|| HvError::NotFound {
            kind: "Resource pool",
            id: subtype::FIBRE_CHANNEL_CONNECTION.to_owned(),
        })?;
        Ok(CimValue::Array(vec![CimValue::Reference(row_path(root)?)]))
    }

    async fn create_virtual_san(
        &mut self,
        service: &str,
        san: &VirtualSan,
        ports: &[FibreChannelHostPort],
    ) -> Result<String> {
        let settings = [
            ("PoolID", CimValue::String(san.name.trim().to_owned())),
            ("Notes", CimValue::String(san.notes.clone())),
            ("ResourceType", CimValue::Uint16(FIBRE_CHANNEL_RESOURCE)),
            (
                "ResourceSubType",
                CimValue::String(subtype::FIBRE_CHANNEL_CONNECTION.to_owned()),
            ),
        ];
        let settings = self.wmi.cim_xml("Msvm_ResourcePoolSettingData", &settings).await?;
        let template = self
            .default_resource_template(subtype::FIBRE_CHANNEL_CONNECTION)
            .await?;
        let resources = [("HostResource", switch_paths(ports, &san.ports)?)];
        let allocation = self.wmi.row_cim_xml(&template, &resources).await?;
        let arguments = [
            ("PoolSettings", CimValue::String(settings)),
            ("ParentPools", self.fibre_channel_root_pool().await?),
            (
                "AllocationSettings",
                CimValue::Array(vec![CimValue::String(allocation)]),
            ),
        ];
        let output = self.run_job(service, "CreatePool", &arguments).await?;
        if let Some(path) = output.reference("Pool") {
            return Ok(path);
        }
        let sans = self.list_virtual_sans().await?;
        let created = sans
            .into_iter()
            .find(|other| other.name.eq_ignore_ascii_case(san.name.trim()));
        created.map(|san| san.path).ok_or_else(|| HvError::NotFound {
            kind: "Virtual SAN",
            id: san.name.clone(),
        })
    }

    async fn assign_pool_ports(
        &mut self,
        service: &str,
        pool: &str,
        ports: &[FibreChannelHostPort],
        assigned: &[String],
    ) -> Result<()> {
        let allocation = self.pool_allocation(pool).await?;
        let resources = [("HostResource", switch_paths(ports, assigned)?)];
        let xml = self.wmi.row_cim_xml(&allocation, &resources).await?;
        let arguments = [
            ("ChildPool", CimValue::Reference(pool.to_owned())),
            ("ParentPools", self.fibre_channel_root_pool().await?),
            ("AllocationSettings", CimValue::Array(vec![CimValue::String(xml)])),
        ];
        self.run_job(service, "ModifyPoolResources", &arguments).await?;
        Ok(())
    }

    async fn rename_virtual_san(&mut self, service: &str, san: &VirtualSan) -> Result<()> {
        let settings = self.pool_settings(&san.path).await?;
        let changes = [
            ("PoolID", CimValue::String(san.name.trim().to_owned())),
            ("Notes", CimValue::String(san.notes.clone())),
        ];
        let xml = self.wmi.row_cim_xml(&settings, &changes).await?;
        let arguments = [
            ("ChildPool", CimValue::Reference(san.path.clone())),
            ("PoolSettings", CimValue::String(xml)),
        ];
        self.run_job(service, "ModifyPoolSettings", &arguments).await?;
        Ok(())
    }
}

/// The virtual switches of the ports in a pool.
fn ports_of(allocation: &Row) -> Vec<String> {
    let resources = array_strings(allocation, "HostResource");
    resources.iter().map(|path| object_name(path)).collect()
}

fn switch_paths(ports: &[FibreChannelHostPort], assigned: &[String]) -> Result<CimValue> {
    let paths = assigned.iter().map(|id| {
        let port = ports.iter().find(|port| port.switch == *id);
        port.map(|port| CimValue::String(port.switch_path.clone()))
            .ok_or_else(|| HvError::NotFound {
                kind: "Fibre Channel port",
                id: id.clone(),
            })
    });
    Ok(CimValue::Array(paths.collect::<Result<_>>()?))
}
