//! High-level Hyper-V WMI management client built on `ironwmi` (`root\virtualization\v2` and `root\cimv2`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use ironwmi::wmio::CimValue;
use ironwmi::{
    Checkpoint, DcomClient, JobStatus, MachineAction, Row, Thumbnail, WinRmConnector, WmiQueryClient, WmiTransport,
};
use tracing::{debug, warn};

use crate::connection::{ServerConnectionConfig, TransportKind};
use crate::error::{HvError, Result};
use crate::format::{
    format_dmtf_datetime, format_dmtf_interval_seconds, format_mac_address, parse_wmi_interval_seconds,
};
use crate::model::{
    AutoStartAction, AutoStopAction, CheckpointNode, CheckpointPolicy, ControllerKind, DriveKind, EditVhdOperation,
    ExportVmSpec, HostInfo, HostSettings, ImportVmSpec, ImportVmType, IntegrationServiceSetting, NewSwitchSpec,
    NewVhdSpec, NewVmDiskOption, NewVmSpec, PhysicalNetworkAdapter, VhdFormat, VhdType, VirtualHardDiskInfo,
    VirtualSanInfo, VirtualSwitchInfo, VirtualSwitchType, VmComPortConfig, VmDriveAttachment, VmFullConfig,
    VmMemoryDetails, VmNetworkAdapterInfo, VmProcessorConfig, VmReplicationInfo, VmSecurityConfig, VmState,
    VmStorageController, VmSummary, VmThumbnail,
};

const HYPERV_NS: &str = "root\\virtualization\\v2";
const CIMV2_NS: &str = "root\\cimv2";
const VM_MANAGEMENT_SERVICE: &str = "Msvm_VirtualSystemManagementService";
const SWITCH_MANAGEMENT_SERVICE: &str = "Msvm_VirtualEthernetSwitchManagementService";
const IMAGE_MANAGEMENT_SERVICE: &str = "Msvm_ImageManagementService";
const MIGRATION_SERVICE: &str = "Msvm_VirtualSystemMigrationService";
const SECURITY_SERVICE: &str = "Msvm_SecurityService";
const REALIZED_SYSTEM: &str = "Microsoft:Hyper-V:System:Realized";

/// Active connection to a Hyper-V host's WMI endpoint (`root\virtualization\v2` and `root\cimv2`).
pub struct HyperVClient {
    config: ServerConnectionConfig,
    wmi: WmiQueryClient,
}

impl std::fmt::Debug for HyperVClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperVClient")
            .field("host", &self.config.host)
            .field("transport", &self.wmi.transport())
            .finish()
    }
}

impl HyperVClient {
    /// Connect to a Hyper-V host using the specified connection configuration.
    pub async fn connect(config: ServerConnectionConfig) -> Result<Self> {
        let credentials = config.to_ironwmi_credentials()?;
        let target = config.host_with_port();

        let dcom = DcomClient::new(&target, credentials.clone());

        let wmi = match config.transport {
            TransportKind::Auto => {
                let winrm = WinRmConnector::http(&target, credentials);
                WmiQueryClient::connect(winrm, dcom, HYPERV_NS).await?
            }
            TransportKind::WinRmHttp => {
                let winrm = WinRmConnector::http(&target, credentials);
                WmiQueryClient::connect_if(winrm, dcom, HYPERV_NS, ironwmi::Timeouts::default(), |_| false).await?
            }
            TransportKind::WinRmHttps => {
                let tls = config.build_tls_config()?;
                let winrm = WinRmConnector::https(&target, credentials, tls);
                WmiQueryClient::connect_if(winrm, dcom, HYPERV_NS, ironwmi::Timeouts::default(), |_| false).await?
            }
            TransportKind::WinRmCredSsp => {
                let mut winrm = WinRmConnector::credssp(&target, credentials);
                if config.allow_ntlm_delegation {
                    winrm = winrm.allow_ntlm_delegation();
                }
                WmiQueryClient::connect_if(winrm, dcom, HYPERV_NS, ironwmi::Timeouts::default(), |_| false).await?
            }
            TransportKind::Dcom => {
                // Force DCOM directly by letting the WinRM probe fail fast and fall back to DCOM.
                let winrm = WinRmConnector::http("127.0.0.1:1", credentials);
                WmiQueryClient::connect_if(winrm, dcom, HYPERV_NS, ironwmi::Timeouts::default(), |_| true).await?
            }
        };

        debug!(host = %config.host, transport = ?wmi.transport(), "Connected to Hyper-V host");
        Ok(Self { config, wmi })
    }

    /// The connection configuration used by this client.
    pub fn config(&self) -> &ServerConnectionConfig {
        &self.config
    }

    /// Active WMI transport (`WinRm` or `Dcom`).
    pub fn transport(&self) -> WmiTransport {
        self.wmi.transport()
    }

    /// Human-readable transport label.
    pub fn transport_label(&self) -> &'static str {
        match self.wmi.transport() {
            WmiTransport::WinRm => "WinRM",
            WmiTransport::Dcom => "DCOM",
        }
    }

    /// Gracefully close the underlying WMI session.
    pub async fn close(self) -> Result<()> {
        self.wmi.close().await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Host Information & Service Management
    // -------------------------------------------------------------------------

    /// Fetch host OS, CPU, RAM, and `vmms` service status.
    pub async fn host_info(&mut self) -> Result<HostInfo> {
        let mut host_name = self.config.label().to_owned();
        let mut os_caption = String::new();
        let mut os_version = String::new();
        let mut logical_processors = 0u32;
        let mut total_memory_mb = 0u64;
        let mut vmms_running = true;

        if let Ok(rows) = self
            .wmi
            .query_in(
                CIMV2_NS,
                "SELECT Name, NumberOfLogicalProcessors, TotalPhysicalMemory FROM Win32_ComputerSystem",
            )
            .await
            && let Some(cs) = rows.first()
        {
            let name = cs.text("Name");
            if !name.is_empty() {
                host_name = name.to_owned();
            }
            logical_processors = cs.number("NumberOfLogicalProcessors");
            let total_bytes: u64 = cs.number("TotalPhysicalMemory");
            total_memory_mb = total_bytes / (1024 * 1024);
        }

        if let Ok(rows) = self
            .wmi
            .query_in(CIMV2_NS, "SELECT Caption, Version FROM Win32_OperatingSystem")
            .await
            && let Some(os) = rows.first()
        {
            os_caption = os.text("Caption").to_owned();
            os_version = os.text("Version").to_owned();
        }

        if let Ok(rows) = self
            .wmi
            .query_in(CIMV2_NS, "SELECT State FROM Win32_Service WHERE Name = 'vmms'")
            .await
            && let Some(svc) = rows.first()
        {
            vmms_running = svc.text("State").eq_ignore_ascii_case("Running");
        }

        Ok(HostInfo {
            host_name,
            os_caption,
            os_version,
            logical_processors,
            total_memory_mb,
            vmms_running,
            transport_label: self.transport_label().to_owned(),
        })
    }

    /// Start or stop the Hyper-V Virtual Machine Management Service (`vmms`).
    pub async fn set_vmms_service_running(&mut self, start: bool) -> Result<()> {
        let method = if start { "StartService" } else { "StopService" };
        let path = format!("{CIMV2_NS}:Win32_Service.Name=\"vmms\"");
        let output = self.wmi.invoke(&path, method, &[]).await?;
        let code = output.return_value().unwrap_or(0);
        if code != 0 && code != 10 {
            return Err(HvError::OperationFailed {
                operation: method.to_owned(),
                code: u32::try_from(code).unwrap_or(u32::MAX),
                message: format!("Win32_Service.{method} returned code {code}"),
            });
        }
        Ok(())
    }

    /// Load Hyper-V Host Settings (`Msvm_VirtualSystemManagementServiceSettingData` & migration settings).
    pub async fn host_settings(&mut self) -> Result<HostSettings> {
        let rows = self
            .wmi
            .query("SELECT * FROM Msvm_VirtualSystemManagementServiceSettingData")
            .await?;
        let row = rows.first().ok_or_else(|| HvError::NotFound {
            kind: "HostSettings",
            id: "Msvm_VirtualSystemManagementServiceSettingData".to_owned(),
        })?;

        let service_setting_path = row_path(row)?;
        let host_name = row
            .text("InstanceID")
            .strip_prefix("Microsoft:")
            .unwrap_or_else(|| self.config.label())
            .to_owned();

        let mut settings = HostSettings {
            service_setting_path,
            migration_setting_path: None,
            host_name,
            default_vhd_path: row.text("DefaultVirtualHardDiskPath").to_owned(),
            default_vm_path: row.text("DefaultExternalDataRoot").to_owned(),
            numa_spanning_enabled: row_bool(row, "NumaSpanningEnabled"),
            enhanced_session_mode_enabled: row_bool(row, "EnhancedSessionModeEnabled"),
            min_mac_address: format_mac_address(row.text("MinimumMacAddress")),
            max_mac_address: format_mac_address(row.text("MaximumMacAddress")),
            min_wwpn_address: row.text("MinimumWWPNAddress").to_owned(),
            max_wwpn_address: row.text("MaximumWWPNAddress").to_owned(),
            current_wwnn_address: row.text("CurrentWWNNAddress").to_owned(),
            live_migration_enabled: false,
            max_live_migrations: 2,
            max_storage_migrations: 2,
            live_migration_compression: false,
            live_migration_smb: false,
        };

        if let Ok(mig_rows) = self
            .wmi
            .query("SELECT * FROM Msvm_VirtualSystemMigrationServiceSettingData")
            .await
            && let Some(mig) = mig_rows.first()
        {
            settings.migration_setting_path = mig.path().map(str::to_owned);
            settings.live_migration_enabled = row_bool(mig, "EnableVirtualSystemMigration");
            settings.max_live_migrations = mig.number("MaximumActiveVirtualSystemMigration");
            settings.max_storage_migrations = mig.number("MaximumActiveStorageMigration");
            settings.live_migration_compression = row_bool(mig, "EnableCompression");
            settings.live_migration_smb = row_bool(mig, "EnableSmbTransport");
        }

        Ok(settings)
    }

    /// Save updated Hyper-V Host Settings via `ModifyServiceSettings`.
    pub async fn save_host_settings(&mut self, settings: &HostSettings) -> Result<()> {
        let current = self.wmi.get(&settings.service_setting_path).await?;
        let min_mac = strip_mac_separators(&settings.min_mac_address);
        let max_mac = strip_mac_separators(&settings.max_mac_address);
        let changes = [
            (
                "DefaultVirtualHardDiskPath",
                CimValue::String(settings.default_vhd_path.clone()),
            ),
            (
                "DefaultExternalDataRoot",
                CimValue::String(settings.default_vm_path.clone()),
            ),
            ("NumaSpanningEnabled", CimValue::Boolean(settings.numa_spanning_enabled)),
            (
                "EnhancedSessionModeEnabled",
                CimValue::Boolean(settings.enhanced_session_mode_enabled),
            ),
            ("MinimumMacAddress", CimValue::String(min_mac)),
            ("MaximumMacAddress", CimValue::String(max_mac)),
        ];
        let xml = self.wmi.row_cim_xml(&current, &changes).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        self.run_job(
            &service,
            "ModifyServiceSettings",
            &[("SettingData", CimValue::String(xml))],
        )
        .await?;

        if let Some(mig_path) = &settings.migration_setting_path
            && let Ok(mig_row) = self.wmi.get(mig_path).await
        {
            let mig_changes = [
                (
                    "EnableVirtualSystemMigration",
                    CimValue::Boolean(settings.live_migration_enabled),
                ),
                (
                    "MaximumActiveVirtualSystemMigration",
                    CimValue::Uint32(settings.max_live_migrations),
                ),
                (
                    "MaximumActiveStorageMigration",
                    CimValue::Uint32(settings.max_storage_migrations),
                ),
                (
                    "EnableCompression",
                    CimValue::Boolean(settings.live_migration_compression),
                ),
                ("EnableSmbTransport", CimValue::Boolean(settings.live_migration_smb)),
            ];
            let mig_xml = self.wmi.row_cim_xml(&mig_row, &mig_changes).await?;
            let mig_service = self.singleton_service(MIGRATION_SERVICE).await?;
            self.run_job(
                &mig_service,
                "ModifyServiceSettings",
                &[("SettingData", CimValue::String(mig_xml))],
            )
            .await?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Virtual Machines Listing, Details & Thumbnails
    // -------------------------------------------------------------------------

    /// Retrieve summary rows for all virtual machines on this host.
    pub async fn list_vms(&mut self) -> Result<Vec<VmSummary>> {
        let summaries = self.wmi.hyperv().summaries().await?;
        let addresses = self.wmi.hyperv().addresses().await.unwrap_or_default();

        // Load realized VSSD metadata (Version, Generation/SubType, Notes) in one batch query.
        let mut vssd_by_id: BTreeMap<String, Row> = BTreeMap::new();
        if let Ok(rows) = self
            .wmi
            .query(&format!(
                "SELECT VirtualSystemIdentifier, Version, VirtualSystemSubType, Notes FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemType='{REALIZED_SYSTEM}'"
            ))
            .await
        {
            for row in rows {
                let id = row.text("VirtualSystemIdentifier").to_ascii_uppercase();
                if !id.is_empty() {
                    vssd_by_id.insert(id, row);
                }
            }
        }

        // Load replication summary if available.
        let mut repl_by_id: BTreeMap<String, (String, String)> = BTreeMap::new();
        if let Ok(rows) = self
            .wmi
            .query("SELECT Name, ReplicationState, ReplicationHealth FROM Msvm_ComputerSystem")
            .await
        {
            for row in rows {
                let id = row.text("Name").to_ascii_uppercase();
                if is_guid(&id) {
                    let r_state = replication_state_label(row.number("ReplicationState")).to_owned();
                    let r_health = replication_health_label(row.number("ReplicationHealth")).to_owned();
                    repl_by_id.insert(id, (r_state, r_health));
                }
            }
        }

        let mut list = Vec::with_capacity(summaries.len());
        for s in summaries {
            let id_upper = s.id.to_ascii_uppercase();
            let vssd = vssd_by_id.get(&id_upper);
            let generation = vssd
                .map(|r| parse_generation(r.text("VirtualSystemSubType")))
                .unwrap_or(1);
            let configuration_version = vssd.map(|r| r.text("Version").to_owned()).unwrap_or_default();
            let notes = vssd.map(|r| r.text("Notes").to_owned()).unwrap_or_default();

            let status = s
                .status_descriptions
                .first()
                .cloned()
                .unwrap_or_else(|| operational_status_label(s.status.first().copied().unwrap_or(0)).to_owned());
            let heartbeat = heartbeat_label(s.row.number("Heartbeat")).to_owned();
            let creation_time = format_dmtf_datetime(s.row.text("CreationTime"));
            let memory_demand_mb: u64 = s.row.number("MemoryUsage");
            let ips = addresses.get(&id_upper).cloned().unwrap_or_default();
            let (replication_state, replication_health) = repl_by_id
                .get(&id_upper)
                .cloned()
                .unwrap_or_else(|| ("Disabled".to_owned(), "Not Applicable".to_owned()));

            list.push(VmSummary {
                id: s.id,
                name: s.name,
                state: VmState::from_cim(s.state),
                processor_count: s.processors,
                cpu_usage: s.processor_load,
                assigned_memory_mb: s.memory,
                memory_demand_mb,
                available_memory_pct: s.available_memory,
                uptime: s.uptime,
                status,
                configuration_version,
                generation,
                guest_os: s.system,
                ip_addresses: ips,
                creation_time,
                notes,
                heartbeat,
                replication_state,
                replication_health,
                active_task: String::new(),
            });
        }

        list.sort_by_key(|a| a.name.to_ascii_lowercase());
        Ok(list)
    }

    /// Capture a live screen thumbnail for a running VM (automatically sized for WinRM envelopes).
    pub async fn vm_thumbnail(&mut self, vm_id: &str) -> Result<Option<VmThumbnail>> {
        let Some(vm) = self.wmi.hyperv().machine(vm_id).await? else {
            return Ok(None);
        };
        if vm.state != ironwmi::RUNNING {
            return Ok(None);
        }
        let (width, height) = match self.wmi.transport() {
            WmiTransport::Dcom => (240, 180),
            WmiTransport::WinRm => Thumbnail::size_for_envelope(500_000),
        };
        let thumb = match self.wmi.hyperv().thumbnail(&vm, width, height).await {
            Ok(t) => t,
            Err(err) => {
                warn!(%vm_id, %err, "Failed to capture VM thumbnail");
                None
            }
        };
        Ok(thumb.map(|t| VmThumbnail {
            width: t.width,
            height: t.height,
            rgba: t.to_rgba(),
        }))
    }

    /// Fetch memory details for the bottom Memory tab.
    pub async fn vm_memory_details(&mut self, vm_id: &str, assigned_mb: u64) -> Result<VmMemoryDetails> {
        let id = vm_id.to_ascii_uppercase();
        let rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_MemorySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
            ))
            .await?;
        let Some(row) = rows.first() else {
            return Ok(VmMemoryDetails::default());
        };
        let dynamic = row_bool(row, "DynamicMemoryEnabled");
        let startup: u64 = row.number("VirtualQuantity");
        let min_mb: u64 = row.number("Reservation");
        let max_mb: u64 = row.number("Limit");
        let buffer: u32 = row.number("TargetMemoryBuffer");
        let weight: u32 = row.number("Weight");
        let status = if assigned_mb == 0 {
            "Off".to_owned()
        } else if dynamic {
            "OK (Dynamic)".to_owned()
        } else {
            "OK (Static)".to_owned()
        };
        Ok(VmMemoryDetails {
            dynamic_memory_enabled: dynamic,
            startup_mb: startup,
            minimum_mb: min_mb,
            maximum_mb: max_mb,
            buffer_percent: buffer,
            weight,
            assigned_mb,
            demand_mb: assigned_mb,
            status,
        })
    }

    /// Fetch network adapters for a VM (for Networking tab and VM Settings).
    pub async fn vm_network_adapters(&mut self, vm_id: &str) -> Result<Vec<VmNetworkAdapterInfo>> {
        let id = vm_id.to_ascii_uppercase();

        // Build switch lookup map (path/GUID -> name).
        let switches = self.list_switches().await.unwrap_or_default();
        let switch_by_id: BTreeMap<String, String> = switches
            .iter()
            .map(|sw| (sw.id.to_ascii_uppercase(), sw.name.clone()))
            .collect();

        // Query EthernetPortAllocationSettingData (connections to switches).
        let connections = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_EthernetPortAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
            ))
            .await
            .unwrap_or_default();

        // Query VLAN settings.
        let vlans = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_EthernetSwitchPortVlanSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
            ))
            .await
            .unwrap_or_default();

        // Query port security settings.
        let security_rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_EthernetSwitchPortSecuritySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
            ))
            .await
            .unwrap_or_default();

        // Query guest IP addresses per adapter.
        let guest_nics = self
            .wmi
            .query(&format!(
                "SELECT InstanceID, IPAddresses FROM Msvm_GuestNetworkAdapterConfiguration WHERE InstanceID LIKE 'Microsoft:GuestNetwork\\\\{id}%'"
            ))
            .await
            .unwrap_or_default();

        let mut adapters = Vec::new();

        for (class_name, is_legacy) in [
            ("Msvm_SyntheticEthernetPortSettingData", false),
            ("Msvm_EmulatedEthernetPortSettingData", true),
        ] {
            let rows = self
                .wmi
                .query(&format!(
                    "SELECT * FROM {class_name} WHERE InstanceID LIKE 'Microsoft:{id}%'"
                ))
                .await
                .unwrap_or_default();

            for row in rows {
                let instance_id = row.text("InstanceID").to_owned();
                let setting_path = row.path().unwrap_or_default().to_owned();
                let name = non_empty(
                    row.text("ElementName"),
                    if is_legacy {
                        "Legacy Network Adapter"
                    } else {
                        "Network Adapter"
                    },
                );
                let mac_address = format_mac_address(row.text("Address"));
                let static_mac = row_bool(&row, "StaticMacAddress");

                // Find matching Msvm_EthernetPortAllocationSettingData whose Parent references this port.
                let conn = connections.iter().find(|c| {
                    let parent = c.text("Parent");
                    parent.contains(&instance_id)
                        || parent.to_ascii_lowercase().contains(&instance_id.to_ascii_lowercase())
                });

                let mut switch_id = None;
                let mut switch_name = "Not connected".to_owned();
                let mut connection_path = None;
                let mut status = "Not connected".to_owned();

                if let Some(conn_row) = conn {
                    connection_path = conn_row.path().map(str::to_owned);
                    if let Some(host_res) = first_string_in_array(conn_row, "HostResource")
                        && let Some(guid) = extract_guid(&host_res)
                    {
                        let upper = guid.to_ascii_uppercase();
                        if let Some(sw_name) = switch_by_id.get(&upper) {
                            switch_name = sw_name.clone();
                        } else {
                            switch_name = upper.clone();
                        }
                        switch_id = Some(upper);
                        status = "OK".to_owned();
                    }
                }

                // Match VLAN setting by adapter GUID suffix in InstanceID.
                let adapter_guid = instance_id.rsplit('\\').next().unwrap_or_default();
                let vlan_id = vlans.iter().find_map(|v| {
                    if v.text("InstanceID").contains(adapter_guid) {
                        let mode: u16 = v.number("OperationMode");
                        if mode == 1 {
                            Some(v.number("AccessVlanId"))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                });

                let sec = security_rows
                    .iter()
                    .find(|s| s.text("InstanceID").contains(adapter_guid));
                let mac_spoofing = sec.is_some_and(|s| row_bool(s, "AllowMacSpoofing"));
                let dhcp_guard = sec.is_some_and(|s| row_bool(s, "EnableDhcpGuard"));
                let router_guard = sec.is_some_and(|s| row_bool(s, "EnableRouterGuard"));

                let mut ip_addresses = Vec::new();
                for gnic in &guest_nics {
                    if gnic
                        .text("InstanceID")
                        .to_ascii_lowercase()
                        .contains(&adapter_guid.to_ascii_lowercase())
                        && let Some(CimValue::Array(items)) = gnic.get("IPAddresses")
                    {
                        for item in items {
                            if let Some(ip) = item.as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
                                ip_addresses.push(ip);
                            }
                        }
                    }
                }

                adapters.push(VmNetworkAdapterInfo {
                    instance_id,
                    setting_path,
                    connection_path,
                    name,
                    is_legacy,
                    switch_name,
                    switch_id,
                    mac_address,
                    static_mac_address: static_mac,
                    vlan_id,
                    status,
                    ip_addresses,
                    mac_spoofing_allowed: mac_spoofing,
                    dhcp_guard,
                    router_guard,
                });
            }
        }

        Ok(adapters)
    }

    /// Fetch replication details for a VM.
    pub async fn vm_replication_info(&mut self, vm_id: &str) -> Result<VmReplicationInfo> {
        let id = vm_id.to_ascii_uppercase();
        let rows = self
            .wmi
            .query(&format!(
                "SELECT ReplicationMode, ReplicationState, ReplicationHealth FROM Msvm_ComputerSystem WHERE Name='{id}'"
            ))
            .await?;
        let Some(vm) = rows.first() else {
            return Ok(VmReplicationInfo::default());
        };
        let mode_code: u16 = vm.number("ReplicationMode");
        let enabled = mode_code != 0 && mode_code != 1;
        let mut info = VmReplicationInfo {
            enabled,
            mode: replication_mode_label(mode_code).to_owned(),
            state: replication_state_label(vm.number("ReplicationState")).to_owned(),
            health: replication_health_label(vm.number("ReplicationHealth")).to_owned(),
            primary_server: String::new(),
            replica_server: String::new(),
            last_replication_time: String::new(),
        };

        if enabled
            && let Ok(rels) = self
                .wmi
                .query(&format!(
                    "SELECT * FROM Msvm_ReplicationRelationship WHERE InstanceID LIKE 'Microsoft:{id}%'"
                ))
                .await
            && let Some(rel) = rels.first()
        {
            info.last_replication_time = format_dmtf_datetime(rel.text("LastReplicationTime"));
        }

        if enabled
            && let Ok(settings) = self
                .wmi
                .query(&format!(
                    "SELECT * FROM Msvm_ReplicationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
                ))
                .await
            && let Some(rsd) = settings.first()
        {
            info.primary_server = rsd.text("PrimaryConnectionPoint").to_owned();
            info.replica_server = rsd.text("RecoveryConnectionPoint").to_owned();
        }

        Ok(info)
    }

    // -------------------------------------------------------------------------
    // VM Power & Lifecycle Actions
    // -------------------------------------------------------------------------

    /// Perform a power state change (Start, TurnOff, Save, Pause, Reset) on a VM.
    pub async fn vm_power_action(&mut self, vm_id: &str, action: MachineAction) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        self.wmi.hyperv().request(&vm, action, |_| {}).await?;
        Ok(())
    }

    /// Gracefully shut down the guest OS via Hyper-V Integration Services.
    pub async fn vm_shut_down(&mut self, vm_id: &str, force: bool, reason: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        self.wmi.hyperv().shut_down(&vm, force, reason).await?;
        Ok(())
    }

    /// Gracefully restart the guest OS via Hyper-V Integration Services.
    pub async fn vm_restart_guest(&mut self, vm_id: &str, force: bool, reason: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        self.wmi.hyperv().restart(&vm, force, reason).await?;
        Ok(())
    }

    /// Discard a VM's saved state (transitions Saved -> Off).
    pub async fn vm_delete_saved_state(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        self.wmi.hyperv().request(&vm, MachineAction::TurnOff, |_| {}).await?;
        Ok(())
    }

    /// Permanently delete a virtual machine definition (virtual hard disk files remain on disk).
    pub async fn vm_delete(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        self.run_job(
            &service,
            "DestroySystem",
            &[("AffectedSystem", CimValue::Reference(vm.path))],
        )
        .await?;
        Ok(())
    }

    /// Rename a virtual machine.
    pub async fn vm_rename(&mut self, vm_id: &str, new_name: &str) -> Result<()> {
        if new_name.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "Virtual machine name cannot be empty.".to_owned(),
            ));
        }
        let vssd = self.realized_vssd(vm_id).await?;
        let xml = self
            .wmi
            .row_cim_xml(&vssd, &[("ElementName", CimValue::String(new_name.trim().to_owned()))])
            .await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        self.run_job(
            &service,
            "ModifySystemSettings",
            &[("SystemSettings", CimValue::String(xml))],
        )
        .await?;
        Ok(())
    }

    /// Upgrade a VM's configuration version to the latest supported by the Hyper-V host.
    pub async fn vm_upgrade_version(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        self.run_job(
            &service,
            "UpgradeSystemVersion",
            &[("ComputerSystem", CimValue::Reference(vm.path))],
        )
        .await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Checkpoints
    // -------------------------------------------------------------------------

    /// List checkpoints for a VM in hierarchical tree order.
    pub async fn list_checkpoints(&mut self, vm_id: &str) -> Result<Vec<CheckpointNode>> {
        let Some(vm) = self.wmi.hyperv().machine(vm_id).await? else {
            return Ok(Vec::new());
        };
        let checkpoints = self.wmi.hyperv().checkpoints(&vm).await?;
        let tree = Checkpoint::tree(&checkpoints);
        Ok(tree
            .into_iter()
            .map(|(depth, cp)| CheckpointNode {
                id: cp.id.clone(),
                path: cp.path.clone(),
                name: cp.name.clone(),
                parent_id: cp.parent.clone(),
                depth,
                is_current: cp.is_current,
                is_automatic: cp.is_automatic,
                kind: cp.kind.clone(),
                creation_time: format_dmtf_datetime(cp.row.text("CreationTime")),
                notes: cp.row.text("Notes").to_owned(),
            })
            .collect())
    }

    /// Create a new checkpoint for a VM.
    pub async fn create_checkpoint(&mut self, vm_id: &str, name: Option<&str>) -> Result<CheckpointNode> {
        let vm = self.require_vm(vm_id).await?;
        let cp = self.wmi.hyperv().create_checkpoint(&vm, name, |_| {}).await?;
        Ok(CheckpointNode {
            id: cp.id,
            path: cp.path,
            name: cp.name,
            parent_id: cp.parent,
            depth: 0,
            is_current: true,
            is_automatic: cp.is_automatic,
            kind: cp.kind,
            creation_time: format_dmtf_datetime(cp.row.text("CreationTime")),
            notes: cp.row.text("Notes").to_owned(),
        })
    }

    /// Apply (restore) a specific checkpoint.
    pub async fn apply_checkpoint(&mut self, vm_id: &str, checkpoint_id: &str) -> Result<()> {
        let cp = self.find_checkpoint(vm_id, checkpoint_id).await?;
        self.wmi.hyperv().apply_checkpoint(&cp, |_| {}).await?;
        Ok(())
    }

    /// Revert the VM to its most recent (current) checkpoint.
    pub async fn revert_to_current_checkpoint(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let checkpoints = self.wmi.hyperv().checkpoints(&vm).await?;
        let current = checkpoints
            .into_iter()
            .find(|c| c.is_current)
            .ok_or_else(|| HvError::NotFound {
                kind: "Current checkpoint",
                id: vm_id.to_owned(),
            })?;
        self.wmi.hyperv().apply_checkpoint(&current, |_| {}).await?;
        Ok(())
    }

    /// Delete a checkpoint, optionally deleting its entire child subtree.
    pub async fn delete_checkpoint(&mut self, vm_id: &str, checkpoint_id: &str, delete_subtree: bool) -> Result<()> {
        let cp = self.find_checkpoint(vm_id, checkpoint_id).await?;
        self.wmi.hyperv().delete_checkpoint(&cp, delete_subtree, |_| {}).await?;
        Ok(())
    }

    /// Rename a checkpoint.
    pub async fn rename_checkpoint(&mut self, vm_id: &str, checkpoint_id: &str, new_name: &str) -> Result<()> {
        if new_name.trim().is_empty() {
            return Err(HvError::InvalidInput("Checkpoint name cannot be empty.".to_owned()));
        }
        let cp = self.find_checkpoint(vm_id, checkpoint_id).await?;
        self.wmi
            .hyperv()
            .rename_checkpoint(&cp, new_name.trim(), |_| {})
            .await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Full VM Hardware & Management Settings
    // -------------------------------------------------------------------------

    /// Load the complete hardware and management settings for the VM Settings dialog.
    pub async fn load_vm_config(&mut self, vm_id: &str) -> Result<VmFullConfig> {
        let id = vm_id.to_ascii_uppercase();
        let vssd = self.realized_vssd(&id).await?;
        let vssd_path = row_path(&vssd)?;
        let generation = parse_generation(vssd.text("VirtualSystemSubType"));

        // Memory
        let mem_rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_MemorySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
            ))
            .await?;
        let mem_row = mem_rows.first().ok_or_else(|| HvError::NotFound {
            kind: "Msvm_MemorySettingData",
            id: id.clone(),
        })?;
        let memory_path = row_path(mem_row)?;
        let memory = VmMemoryDetails {
            dynamic_memory_enabled: row_bool(mem_row, "DynamicMemoryEnabled"),
            startup_mb: mem_row.number("VirtualQuantity"),
            minimum_mb: mem_row.number("Reservation"),
            maximum_mb: mem_row.number("Limit"),
            buffer_percent: mem_row.number("TargetMemoryBuffer"),
            weight: mem_row.number("Weight"),
            assigned_mb: mem_row.number("VirtualQuantity"),
            demand_mb: 0,
            status: String::new(),
        };

        // Processor
        let proc_rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_ProcessorSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
            ))
            .await?;
        let proc_row = proc_rows.first().ok_or_else(|| HvError::NotFound {
            kind: "Msvm_ProcessorSettingData",
            id: id.clone(),
        })?;
        let processor = VmProcessorConfig {
            path: row_path(proc_row)?,
            virtual_processors: proc_row.number("VirtualQuantity"),
            reserve_percent: proc_row.number::<u32>("Reservation") / 1000,
            limit_percent: proc_row.number::<u32>("Limit") / 1000,
            weight: proc_row.number("Weight"),
            compatibility_for_migration: row_bool(proc_row, "LimitProcessorFeatures"),
            limit_cpuid: row_bool(proc_row, "LimitCPUID"),
            expose_virtualization_extensions: row_bool(proc_row, "ExposeVirtualizationExtensions"),
            hw_threads_per_core: proc_row.number("HwThreadsPerCore"),
        };

        // Security (vTPM + Secure Boot)
        let mut security = VmSecurityConfig {
            secure_boot_enabled: row_bool(&vssd, "SecureBootEnabled"),
            secure_boot_template_id: vssd.text("SecureBootTemplateId").to_owned(),
            ..Default::default()
        };
        if let Ok(sec_rows) = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_SecuritySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
            ))
            .await
            && let Some(sec_row) = sec_rows.first()
        {
            security.path = sec_row.path().unwrap_or_default().to_owned();
            security.tpm_enabled = row_bool(sec_row, "TpmEnabled");
            security.encrypt_state_and_migration = row_bool(sec_row, "EncryptStateAndVmMigrationTraffic");
            security.shielded = row_bool(sec_row, "ShieldingRequested");
        }

        // Boot order labels
        let boot_order = if generation == 1 {
            parse_gen1_boot_order(&vssd)
        } else {
            self.load_gen2_boot_order(&id).await
        };

        // Storage controllers & drives
        let controllers = self.load_storage_controllers(&id).await.unwrap_or_default();

        // Network adapters
        let network_adapters = self.vm_network_adapters(&id).await.unwrap_or_default();

        // COM ports (Gen 1)
        let com_ports = self.load_com_ports(&id).await.unwrap_or_default();

        // Integration services
        let integration_services = self.load_integration_services(&id).await.unwrap_or_default();

        Ok(VmFullConfig {
            vm_id: id,
            vssd_path,
            name: vssd.text("ElementName").to_owned(),
            notes: vssd.text("Notes").to_owned(),
            generation,
            configuration_version: vssd.text("Version").to_owned(),
            bios_num_lock: row_bool(&vssd, "BIOSNumLock"),
            boot_order,
            memory_path,
            memory,
            processor,
            security,
            controllers,
            network_adapters,
            com_ports,
            integration_services,
            checkpoint_policy: CheckpointPolicy::from_cim(vssd.number("UserSnapshotType")),
            automatic_checkpoints_enabled: row_bool(&vssd, "AutomaticSnapshotsEnabled"),
            checkpoint_file_location: vssd.text("SnapshotDataRoot").to_owned(),
            smart_paging_file_location: vssd.text("SwapFileDataRoot").to_owned(),
            auto_start_action: AutoStartAction::from_cim(vssd.number("AutomaticStartupAction")),
            auto_start_delay_secs: parse_wmi_interval_seconds(vssd.text("AutomaticStartupActionDelay")),
            auto_stop_action: AutoStopAction::from_cim(vssd.number("AutomaticShutdownAction")),
        })
    }

    /// Save modified VM settings back to Hyper-V WMI.
    pub async fn save_vm_config(&mut self, cfg: &VmFullConfig) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;

        // 1. Update Msvm_VirtualSystemSettingData (Name, Notes, BIOS/Secure Boot, Checkpoints, AutoStart/Stop)
        let vssd = self.wmi.get(&cfg.vssd_path).await?;
        let mut vssd_changes: Vec<(&str, CimValue)> = vec![
            ("ElementName", CimValue::String(cfg.name.clone())),
            ("Notes", CimValue::String(cfg.notes.clone())),
            ("UserSnapshotType", CimValue::Uint16(cfg.checkpoint_policy as u16)),
            (
                "AutomaticSnapshotsEnabled",
                CimValue::Boolean(cfg.automatic_checkpoints_enabled),
            ),
            (
                "SnapshotDataRoot",
                CimValue::String(cfg.checkpoint_file_location.clone()),
            ),
            (
                "SwapFileDataRoot",
                CimValue::String(cfg.smart_paging_file_location.clone()),
            ),
            ("AutomaticStartupAction", CimValue::Uint16(cfg.auto_start_action as u16)),
            (
                "AutomaticStartupActionDelay",
                CimValue::String(format_dmtf_interval_seconds(cfg.auto_start_delay_secs)),
            ),
            ("AutomaticShutdownAction", CimValue::Uint16(cfg.auto_stop_action as u16)),
        ];
        if cfg.generation == 1 {
            vssd_changes.push(("BIOSNumLock", CimValue::Boolean(cfg.bios_num_lock)));
        } else {
            vssd_changes.push(("SecureBootEnabled", CimValue::Boolean(cfg.security.secure_boot_enabled)));
        }
        let vssd_xml = self.wmi.row_cim_xml(&vssd, &vssd_changes).await?;
        self.run_job(
            &service,
            "ModifySystemSettings",
            &[("SystemSettings", CimValue::String(vssd_xml))],
        )
        .await?;

        // 2. Update Memory (Msvm_MemorySettingData)
        let mem_row = self.wmi.get(&cfg.memory_path).await?;
        let mem_changes = [
            (
                "DynamicMemoryEnabled",
                CimValue::Boolean(cfg.memory.dynamic_memory_enabled),
            ),
            ("VirtualQuantity", CimValue::Uint64(cfg.memory.startup_mb)),
            ("Reservation", CimValue::Uint64(cfg.memory.minimum_mb)),
            ("Limit", CimValue::Uint64(cfg.memory.maximum_mb)),
            ("TargetMemoryBuffer", CimValue::Uint32(cfg.memory.buffer_percent)),
            ("Weight", CimValue::Uint32(cfg.memory.weight)),
        ];
        let mem_xml = self.wmi.row_cim_xml(&mem_row, &mem_changes).await?;
        self.modify_resource_settings(&service, vec![mem_xml]).await?;

        // 3. Update Processor (Msvm_ProcessorSettingData — including ExposeVirtualizationExtensions!)
        let proc_row = self.wmi.get(&cfg.processor.path).await?;
        let proc_changes = [
            (
                "VirtualQuantity",
                CimValue::Uint64(u64::from(cfg.processor.virtual_processors)),
            ),
            (
                "Reservation",
                CimValue::Uint64(u64::from(cfg.processor.reserve_percent) * 1000),
            ),
            ("Limit", CimValue::Uint64(u64::from(cfg.processor.limit_percent) * 1000)),
            ("Weight", CimValue::Uint32(cfg.processor.weight)),
            (
                "LimitProcessorFeatures",
                CimValue::Boolean(cfg.processor.compatibility_for_migration),
            ),
            ("LimitCPUID", CimValue::Boolean(cfg.processor.limit_cpuid)),
            (
                "ExposeVirtualizationExtensions",
                CimValue::Boolean(cfg.processor.expose_virtualization_extensions),
            ),
            (
                "HwThreadsPerCore",
                CimValue::Uint64(u64::from(cfg.processor.hw_threads_per_core)),
            ),
        ];
        let proc_xml = self.wmi.row_cim_xml(&proc_row, &proc_changes).await?;
        self.modify_resource_settings(&service, vec![proc_xml]).await?;

        // 4. Update Security (vTPM) if present on Gen 2
        if !cfg.security.path.is_empty()
            && let Ok(sec_row) = self.wmi.get(&cfg.security.path).await
        {
            let cur_tpm = row_bool(&sec_row, "TpmEnabled");
            let cur_enc = row_bool(&sec_row, "EncryptStateAndVmMigrationTraffic");
            if cur_tpm != cfg.security.tpm_enabled || cur_enc != cfg.security.encrypt_state_and_migration {
                let sec_changes = [
                    ("TpmEnabled", CimValue::Boolean(cfg.security.tpm_enabled)),
                    (
                        "EncryptStateAndVmMigrationTraffic",
                        CimValue::Boolean(cfg.security.encrypt_state_and_migration),
                    ),
                ];
                let sec_xml = self.wmi.row_cim_xml(&sec_row, &sec_changes).await?;
                if let Ok(sec_svc) = self.singleton_service(SECURITY_SERVICE).await {
                    self.run_job(
                        &sec_svc,
                        "ModifySecuritySettings",
                        &[("SecuritySettingData", CimValue::String(sec_xml))],
                    )
                    .await?;
                }
            }
        }

        // 5. Update Integration Services
        let mut is_xmls = Vec::new();
        for svc_item in &cfg.integration_services {
            if let Ok(row) = self.wmi.get(&svc_item.path).await {
                let cur_enabled = row.number::<u16>("EnabledState") == 2;
                if cur_enabled != svc_item.enabled {
                    let next_state = if svc_item.enabled { 2u16 } else { 3u16 };
                    let xml = self
                        .wmi
                        .row_cim_xml(&row, &[("EnabledState", CimValue::Uint16(next_state))])
                        .await?;
                    is_xmls.push(xml);
                }
            }
        }
        if !is_xmls.is_empty() {
            self.modify_resource_settings(&service, is_xmls).await?;
        }

        Ok(())
    }

    /// Mount or eject an ISO file on a VM's DVD drive (used by VM Settings and VMConnect Media menu).
    pub async fn set_dvd_media(&mut self, vm_id: &str, drive_path: &str, iso_path: Option<&str>) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let vssd_path = row_path(&self.realized_vssd(vm_id).await?)?;

        // Find existing mounted Msvm_StorageAllocationSettingData under this drive.
        let id = vm_id.to_ascii_uppercase();
        let media_rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'"
            ))
            .await?;
        let existing_media = media_rows.into_iter().find(|r| {
            r.text("Parent")
                .to_ascii_lowercase()
                .contains(&drive_path.to_ascii_lowercase())
        });

        match (existing_media, iso_path.filter(|p| !p.trim().is_empty())) {
            (Some(media), Some(new_iso)) => {
                let xml = self
                    .wmi
                    .row_cim_xml(
                        &media,
                        &[(
                            "HostResource",
                            CimValue::Array(vec![CimValue::String(new_iso.to_owned())]),
                        )],
                    )
                    .await?;
                self.modify_resource_settings(&service, vec![xml]).await?;
            }
            (Some(media), None) => {
                let path = row_path(&media)?;
                self.remove_resource_settings(&service, vec![path]).await?;
            }
            (None, Some(new_iso)) => {
                let default_iso = self
                    .default_resource_template("Microsoft:Hyper-V:Virtual CD/DVD Disk")
                    .await?;
                let xml = self
                    .wmi
                    .row_cim_xml(
                        &default_iso,
                        &[
                            ("Parent", CimValue::String(drive_path.to_owned())),
                            (
                                "HostResource",
                                CimValue::Array(vec![CimValue::String(new_iso.to_owned())]),
                            ),
                        ],
                    )
                    .await?;
                self.add_resource_settings(&service, &vssd_path, vec![xml]).await?;
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Add a new synthetic network adapter to a VM and optionally connect it to a virtual switch.
    pub async fn add_network_adapter(&mut self, vm_id: &str, switch_id: Option<&str>) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let vssd_path = row_path(&self.realized_vssd(vm_id).await?)?;
        let default_nic = self
            .default_resource_template("Microsoft:Hyper-V:Synthetic Ethernet Port")
            .await?;
        let nic_xml = self
            .wmi
            .row_cim_xml(
                &default_nic,
                &[
                    ("ElementName", CimValue::String("Network Adapter".to_owned())),
                    ("StaticMacAddress", CimValue::Boolean(false)),
                ],
            )
            .await?;
        let out = self.add_resource_settings(&service, &vssd_path, vec![nic_xml]).await?;

        if let Some(sw_id) = switch_id.filter(|s| !s.trim().is_empty())
            && let Some(new_nic_path) = first_reference_in_array(&out, "ResultingResourceSettings")
        {
            self.connect_adapter_to_switch(&vssd_path, &new_nic_path, Some(sw_id))
                .await?;
        }
        Ok(())
    }

    /// Connect or disconnect an existing VM network adapter to/from a Virtual Switch.
    pub async fn connect_adapter_to_switch(
        &mut self,
        vssd_path: &str,
        nic_setting_path: &str,
        switch_id: Option<&str>,
    ) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let switch_path = if let Some(sw_id) = switch_id.filter(|s| !s.trim().is_empty()) {
            let rows = self
                .wmi
                .query(&format!(
                    "SELECT * FROM Msvm_VirtualEthernetSwitch WHERE Name='{}'",
                    sw_id.to_ascii_uppercase()
                ))
                .await?;
            let sw = rows.first().ok_or_else(|| HvError::NotFound {
                kind: "VirtualSwitch",
                id: sw_id.to_owned(),
            })?;
            Some(row_path(sw)?)
        } else {
            None
        };

        let conn_template = self
            .default_resource_template("Microsoft:Hyper-V:Ethernet Connection")
            .await?;
        let host_resource = match switch_path {
            Some(p) => CimValue::Array(vec![CimValue::String(p)]),
            None => CimValue::Array(Vec::new()),
        };
        let conn_xml = self
            .wmi
            .row_cim_xml(
                &conn_template,
                &[
                    ("Parent", CimValue::String(nic_setting_path.to_owned())),
                    ("HostResource", host_resource),
                    ("EnabledState", CimValue::Uint16(2)),
                ],
            )
            .await?;
        self.add_resource_settings(&service, vssd_path, vec![conn_xml]).await?;
        Ok(())
    }

    /// Remove a device (network adapter, drive, SCSI controller) by its WMI resource setting path.
    pub async fn remove_vm_device(&mut self, setting_path: &str) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        self.remove_resource_settings(&service, vec![setting_path.to_owned()])
            .await?;
        Ok(())
    }

    /// Add a SCSI controller to a VM.
    pub async fn add_scsi_controller(&mut self, vm_id: &str) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let vssd_path = row_path(&self.realized_vssd(vm_id).await?)?;
        let tmpl = self
            .default_resource_template("Microsoft:Hyper-V:Synthetic SCSI Controller")
            .await?;
        let xml = self.wmi.row_cim_xml(&tmpl, &[]).await?;
        self.add_resource_settings(&service, &vssd_path, vec![xml]).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Virtual Switch Manager
    // -------------------------------------------------------------------------

    /// List all Hyper-V Virtual Switches on this host.
    pub async fn list_switches(&mut self) -> Result<Vec<VirtualSwitchInfo>> {
        let switches = self.wmi.query("SELECT * FROM Msvm_VirtualEthernetSwitch").await?;
        let switch_settings = self
            .wmi
            .query("SELECT * FROM Msvm_VirtualEthernetSwitchSettingData")
            .await
            .unwrap_or_default();
        let ext_ports = self
            .wmi
            .query("SELECT * FROM Msvm_ExternalEthernetPort")
            .await
            .unwrap_or_default();
        let int_ports = self
            .wmi
            .query("SELECT * FROM Msvm_InternalEthernetPort")
            .await
            .unwrap_or_default();
        let port_allocs = self
            .wmi
            .query("SELECT * FROM Msvm_EthernetPortAllocationSettingData")
            .await
            .unwrap_or_default();

        let mut result = Vec::with_capacity(switches.len());
        for sw in switches {
            let id = sw.text("Name").to_owned();
            let path = row_path(&sw)?;
            let name = sw.text("ElementName").to_owned();
            let sw_sd = switch_settings
                .iter()
                .find(|sd| sd.text("VirtualSystemIdentifier").eq_ignore_ascii_case(&id));
            let notes = sw_sd.map(|sd| sd.text("Notes").to_owned()).unwrap_or_default();
            let iov_preferred = sw_sd.is_some_and(|sd| row_bool(sd, "IOVPreferred"));

            // Determine External / Internal / Private by inspecting switch port allocations.
            let mut external_adapter_name = None;
            let mut has_internal = false;
            for alloc in &port_allocs {
                if !alloc
                    .text("InstanceID")
                    .to_ascii_lowercase()
                    .contains(&id.to_ascii_lowercase())
                {
                    continue;
                }
                if let Some(host_res) = first_string_in_array(alloc, "HostResource") {
                    if host_res.contains("Msvm_ExternalEthernetPort") {
                        external_adapter_name = ext_ports
                            .iter()
                            .find(|p| host_res.contains(p.text("DeviceID")))
                            .map(|p| p.text("ElementName").to_owned())
                            .or(Some(host_res));
                    } else if host_res.contains("Msvm_ComputerSystem") {
                        has_internal = true;
                    }
                }
            }

            if !has_internal {
                has_internal = int_ports
                    .iter()
                    .any(|p| p.text("ElementName").eq_ignore_ascii_case(&name));
            }

            let switch_type = if external_adapter_name.is_some() {
                VirtualSwitchType::External
            } else if has_internal {
                VirtualSwitchType::Internal
            } else {
                VirtualSwitchType::Private
            };

            result.push(VirtualSwitchInfo {
                id,
                path,
                name,
                notes,
                switch_type,
                external_adapter_name,
                allow_management_os: has_internal,
                management_vlan_id: None,
                iov_preferred,
            });
        }

        result.sort_by_key(|a| a.name.to_ascii_lowercase());
        Ok(result)
    }

    /// List physical network adapters eligible for External Virtual Switches.
    pub async fn list_physical_adapters(&mut self) -> Result<Vec<PhysicalNetworkAdapter>> {
        let rows = self.wmi.query("SELECT * FROM Msvm_ExternalEthernetPort").await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(PhysicalNetworkAdapter {
                device_id: row.text("DeviceID").to_owned(),
                path: row_path(&row)?,
                name: non_empty(row.text("ElementName"), row.text("Name")),
                is_bound: row_bool(&row, "IsBound"),
            });
        }
        Ok(out)
    }

    /// Create a new External, Internal, or Private Virtual Switch.
    pub async fn create_switch(&mut self, spec: &NewSwitchSpec) -> Result<()> {
        if spec.name.trim().is_empty() {
            return Err(HvError::InvalidInput("Virtual switch name cannot be empty.".to_owned()));
        }
        let service = self.singleton_service(SWITCH_MANAGEMENT_SERVICE).await?;
        let sw_xml = self
            .wmi
            .cim_xml(
                "Msvm_VirtualEthernetSwitchSettingData",
                &[
                    ("ElementName", CimValue::String(spec.name.trim().to_owned())),
                    ("Notes", CimValue::Array(vec![CimValue::String(spec.notes.clone())])),
                    ("IOVPreferred", CimValue::Boolean(spec.iov_preferred)),
                ],
            )
            .await?;

        let mut resource_settings = Vec::new();
        let port_tmpl = self
            .default_resource_template("Microsoft:Hyper-V:Ethernet Connection")
            .await?;

        match spec.switch_type {
            VirtualSwitchType::Private => {}
            VirtualSwitchType::Internal => {
                let host_cs = self.host_computer_system_path().await?;
                let int_xml = self
                    .wmi
                    .row_cim_xml(
                        &port_tmpl,
                        &[
                            ("ElementName", CimValue::String(spec.name.trim().to_owned())),
                            ("HostResource", CimValue::Array(vec![CimValue::String(host_cs)])),
                        ],
                    )
                    .await?;
                resource_settings.push(CimValue::String(int_xml));
            }
            VirtualSwitchType::External => {
                let ext_path = spec.external_adapter_path.as_deref().ok_or_else(|| {
                    HvError::InvalidInput("External switch requires a physical network adapter.".to_owned())
                })?;
                let ext_xml = self
                    .wmi
                    .row_cim_xml(
                        &port_tmpl,
                        &[
                            (
                                "ElementName",
                                CimValue::String(format!("{} External", spec.name.trim())),
                            ),
                            (
                                "HostResource",
                                CimValue::Array(vec![CimValue::String(ext_path.to_owned())]),
                            ),
                        ],
                    )
                    .await?;
                resource_settings.push(CimValue::String(ext_xml));

                if spec.allow_management_os {
                    let host_cs = self.host_computer_system_path().await?;
                    let int_xml = self
                        .wmi
                        .row_cim_xml(
                            &port_tmpl,
                            &[
                                ("ElementName", CimValue::String(spec.name.trim().to_owned())),
                                ("HostResource", CimValue::Array(vec![CimValue::String(host_cs)])),
                            ],
                        )
                        .await?;
                    resource_settings.push(CimValue::String(int_xml));
                }
            }
        }

        let mut args = vec![("SystemSettings", CimValue::String(sw_xml))];
        if !resource_settings.is_empty() {
            args.push(("ResourceSettings", CimValue::Array(resource_settings)));
        }
        self.run_job(&service, "DefineSystem", &args).await?;
        Ok(())
    }

    /// Delete a Virtual Switch by its WMI object path.
    pub async fn delete_switch(&mut self, switch_path: &str) -> Result<()> {
        let service = self.singleton_service(SWITCH_MANAGEMENT_SERVICE).await?;
        self.run_job(
            &service,
            "DestroySystem",
            &[("AffectedSystem", CimValue::Reference(switch_path.to_owned()))],
        )
        .await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Virtual SAN Manager
    // -------------------------------------------------------------------------

    /// List Virtual Fibre Channel SANs configured on the host.
    pub async fn list_virtual_sans(&mut self) -> Result<Vec<VirtualSanInfo>> {
        let rows = self
            .wmi
            .query("SELECT * FROM Msvm_ResourcePool WHERE ResourceSubType='Microsoft:Hyper-V:Synthetic FibreChannel Port' AND Primordial=FALSE")
            .await
            .unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(VirtualSanInfo {
                id: row.text("PoolID").to_owned(),
                path: row.path().unwrap_or_default().to_owned(),
                name: non_empty(row.text("ElementName"), row.text("PoolID")),
                notes: row.text("Description").to_owned(),
                hba_ports: Vec::new(),
            });
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // Virtual Hard Disk Management (Inspect, Create, Compact, Expand, Convert, Merge)
    // -------------------------------------------------------------------------

    /// Inspect a virtual hard disk file on the Hyper-V host.
    pub async fn inspect_vhd(&mut self, vhd_path: &str) -> Result<VirtualHardDiskInfo> {
        if vhd_path.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "Virtual hard disk path cannot be empty.".to_owned(),
            ));
        }
        let service = self.singleton_service(IMAGE_MANAGEMENT_SERVICE).await?;
        let out_sd = self
            .wmi
            .invoke(
                &service,
                "GetVirtualHardDiskSettingData",
                &[("Path", CimValue::String(vhd_path.trim().to_owned()))],
            )
            .await?;
        check_return(&out_sd, "GetVirtualHardDiskSettingData")?;
        let sd_xml = out_sd.text("SettingData");

        let out_state = self
            .wmi
            .invoke(
                &service,
                "GetVirtualHardDiskState",
                &[("Path", CimValue::String(vhd_path.trim().to_owned()))],
            )
            .await?;
        let state_xml = if out_state.return_value() == Some(0) {
            out_state.text("State")
        } else {
            ""
        };

        Ok(VirtualHardDiskInfo {
            path: extract_cim_xml_prop(sd_xml, "Path").unwrap_or_else(|| vhd_path.trim().to_owned()),
            format: VhdFormat::from_cim(extract_cim_xml_u64(sd_xml, "Format").unwrap_or(3) as u16),
            disk_type: VhdType::from_cim(extract_cim_xml_u64(sd_xml, "Type").unwrap_or(3) as u16),
            max_internal_size_bytes: extract_cim_xml_u64(sd_xml, "MaxInternalSize").unwrap_or(0),
            file_size_bytes: extract_cim_xml_u64(state_xml, "FileSize").unwrap_or(0),
            min_internal_size_bytes: extract_cim_xml_u64(state_xml, "MinInternalSize").unwrap_or(0),
            parent_path: extract_cim_xml_prop(sd_xml, "ParentPath").unwrap_or_default(),
            block_size_bytes: extract_cim_xml_u64(sd_xml, "BlockSize").unwrap_or(0) as u32,
            logical_sector_size: extract_cim_xml_u64(sd_xml, "LogicalSectorSize").unwrap_or(512) as u32,
            physical_sector_size: extract_cim_xml_u64(sd_xml, "PhysicalSectorSize").unwrap_or(4096) as u32,
            in_use: extract_cim_xml_prop(state_xml, "InUse")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
        })
    }

    /// Create a new VHD or VHDX virtual hard disk on the Hyper-V host.
    pub async fn create_vhd(&mut self, spec: &NewVhdSpec) -> Result<()> {
        if spec.path.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "Virtual hard disk path cannot be empty.".to_owned(),
            ));
        }
        let service = self.singleton_service(IMAGE_MANAGEMENT_SERVICE).await?;
        let mut props: Vec<(&str, CimValue)> = vec![
            ("Path", CimValue::String(spec.path.trim().to_owned())),
            ("Format", CimValue::Uint16(spec.format as u16)),
            ("Type", CimValue::Uint16(spec.disk_type as u16)),
        ];
        if spec.disk_type == VhdType::Differencing {
            let parent = spec
                .parent_path
                .as_deref()
                .ok_or_else(|| HvError::InvalidInput("Differencing disk requires a parent disk path.".to_owned()))?;
            props.push(("ParentPath", CimValue::String(parent.to_owned())));
        } else {
            props.push(("MaxInternalSize", CimValue::Uint64(spec.max_size_bytes)));
        }
        let xml = self.wmi.cim_xml("Msvm_VirtualHardDiskSettingData", &props).await?;
        self.run_job(
            &service,
            "CreateVirtualHardDisk",
            &[("VirtualDiskSettingData", CimValue::String(xml))],
        )
        .await?;
        Ok(())
    }

    /// Execute an Edit Virtual Hard Disk wizard operation (Compact, Expand, Convert, or Merge).
    pub async fn edit_vhd(&mut self, op: &EditVhdOperation) -> Result<()> {
        let service = self.singleton_service(IMAGE_MANAGEMENT_SERVICE).await?;
        match op {
            EditVhdOperation::Compact { path, format } => {
                let mode = if *format == VhdFormat::Vhdx { 1u16 } else { 0u16 };
                self.run_job(
                    &service,
                    "CompactVirtualHardDisk",
                    &[
                        ("Path", CimValue::String(path.clone())),
                        ("Mode", CimValue::Uint16(mode)),
                    ],
                )
                .await?;
            }
            EditVhdOperation::Expand { path, new_size_bytes } => {
                self.run_job(
                    &service,
                    "ResizeVirtualHardDisk",
                    &[
                        ("Path", CimValue::String(path.clone())),
                        ("MaxInternalSize", CimValue::Uint64(*new_size_bytes)),
                    ],
                )
                .await?;
            }
            EditVhdOperation::Convert {
                source_path,
                destination_path,
                format,
                disk_type,
            } => {
                let xml = self
                    .wmi
                    .cim_xml(
                        "Msvm_VirtualHardDiskSettingData",
                        &[
                            ("Path", CimValue::String(destination_path.clone())),
                            ("Format", CimValue::Uint16(*format as u16)),
                            ("Type", CimValue::Uint16(*disk_type as u16)),
                        ],
                    )
                    .await?;
                self.run_job(
                    &service,
                    "ConvertVirtualHardDisk",
                    &[
                        ("SourcePath", CimValue::String(source_path.clone())),
                        ("VirtualDiskSettingData", CimValue::String(xml)),
                    ],
                )
                .await?;
            }
            EditVhdOperation::Merge {
                source_path,
                destination_path,
            } => {
                let dest = destination_path.clone().unwrap_or_default();
                self.run_job(
                    &service,
                    "MergeVirtualHardDisk",
                    &[
                        ("SourcePath", CimValue::String(source_path.clone())),
                        ("DestinationPath", CimValue::String(dest)),
                    ],
                )
                .await?;
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // New Virtual Machine Wizard, Export & Import
    // -------------------------------------------------------------------------

    /// Create and configure a new virtual machine from a [`NewVmSpec`]. Returns the new VM's GUID.
    pub async fn create_vm(&mut self, spec: &NewVmSpec) -> Result<String> {
        if spec.name.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "Virtual machine name cannot be empty.".to_owned(),
            ));
        }
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;

        let subtype = if spec.generation == 2 {
            "Microsoft:Hyper-V:SubType:2"
        } else {
            "Microsoft:Hyper-V:SubType:1"
        };
        let mut vssd_props: Vec<(&str, CimValue)> = vec![
            ("ElementName", CimValue::String(spec.name.trim().to_owned())),
            ("VirtualSystemSubType", CimValue::String(subtype.to_owned())),
        ];
        if let Some(store) = spec.store_path.as_deref().filter(|s| !s.trim().is_empty()) {
            vssd_props.push(("ConfigurationDataRoot", CimValue::String(store.trim().to_owned())));
        }
        let vssd_xml = self.wmi.cim_xml("Msvm_VirtualSystemSettingData", &vssd_props).await?;

        let out = self
            .run_job(
                &service,
                "DefineSystem",
                &[("SystemSettings", CimValue::String(vssd_xml))],
            )
            .await?;

        // Find the newly created VM by ResultingSystem or by querying by name.
        let vm_id = if let Some(res_path) = out.reference("ResultingSystem")
            && let Some(guid) = extract_guid(&res_path)
        {
            guid.to_ascii_uppercase()
        } else {
            let vms = self.wmi.hyperv().machines().await?;
            vms.into_iter()
                .rev()
                .find(|m| m.name == spec.name.trim())
                .map(|m| m.id)
                .ok_or_else(|| HvError::NotFound {
                    kind: "Created VirtualMachine",
                    id: spec.name.clone(),
                })?
        };

        // Configure Memory
        let mem_rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_MemorySettingData WHERE InstanceID LIKE 'Microsoft:{vm_id}%'"
            ))
            .await?;
        if let Some(mem_row) = mem_rows.first() {
            let mem_xml = self
                .wmi
                .row_cim_xml(
                    mem_row,
                    &[
                        ("VirtualQuantity", CimValue::Uint64(spec.startup_memory_mb)),
                        ("Reservation", CimValue::Uint64(spec.startup_memory_mb.min(512))),
                        ("DynamicMemoryEnabled", CimValue::Boolean(spec.dynamic_memory)),
                    ],
                )
                .await?;
            self.modify_resource_settings(&service, vec![mem_xml]).await?;
        }

        // Add Network Adapter if a switch was selected (or add an unconnected default NIC like Hyper-V Manager does)
        self.add_network_adapter(&vm_id, spec.switch_id.as_deref()).await?;

        // Create and/or attach Hard Disk
        let vhd_to_attach = match &spec.disk_option {
            NewVmDiskOption::CreateNew { path, size_gb } => {
                let bytes = size_gb.saturating_mul(1024 * 1024 * 1024);
                self.create_vhd(&NewVhdSpec {
                    path: path.clone(),
                    format: VhdFormat::Vhdx,
                    disk_type: VhdType::Dynamic,
                    max_size_bytes: bytes,
                    parent_path: None,
                })
                .await?;
                Some(path.clone())
            }
            NewVmDiskOption::UseExisting { path } if !path.trim().is_empty() => Some(path.clone()),
            _ => None,
        };

        let vssd_path = row_path(&self.realized_vssd(&vm_id).await?)?;
        if let Some(vhd_path) = vhd_to_attach {
            self.attach_hard_disk(&vm_id, &vssd_path, spec.generation, &vhd_path)
                .await?;
        }

        // Attach Install ISO if requested
        if let Some(iso_path) = spec.install_iso_path.as_deref().filter(|s| !s.trim().is_empty()) {
            self.attach_dvd_iso(&vm_id, &vssd_path, spec.generation, iso_path)
                .await?;
        }

        Ok(vm_id)
    }

    /// Export a virtual machine to a directory on the Hyper-V host.
    pub async fn export_vm(&mut self, spec: &ExportVmSpec) -> Result<()> {
        if spec.destination_directory.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "Export destination directory is required.".to_owned(),
            ));
        }
        let vm = self.require_vm(&spec.vm_id).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let export_xml = self
            .wmi
            .cim_xml(
                "Msvm_VirtualSystemExportSettingData",
                &[
                    ("CopySnapshotConfiguration", CimValue::Uint8(0)),
                    ("CopyVmRuntimeInformation", CimValue::Boolean(true)),
                    ("CopyVmStorage", CimValue::Boolean(true)),
                    ("CreateVmExportSubdirectory", CimValue::Boolean(true)),
                ],
            )
            .await?;
        self.run_job(
            &service,
            "ExportSystemDefinition",
            &[
                ("ComputerSystem", CimValue::Reference(vm.path)),
                (
                    "ExportDirectory",
                    CimValue::String(spec.destination_directory.trim().to_owned()),
                ),
                ("ExportSettingData", CimValue::String(export_xml)),
            ],
        )
        .await?;
        Ok(())
    }

    /// Import a virtual machine definition (`.vmcx` / `.xml`) on the Hyper-V host.
    pub async fn import_vm(&mut self, spec: &ImportVmSpec) -> Result<()> {
        if spec.definition_path.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "Virtual machine definition file path is required.".to_owned(),
            ));
        }
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let generate_new_id = spec.import_type == ImportVmType::CopyNewId;
        let out = self
            .run_job(
                &service,
                "ImportSystemDefinition",
                &[
                    (
                        "SystemDefinitionFile",
                        CimValue::String(spec.definition_path.trim().to_owned()),
                    ),
                    (
                        "SnapshotFolder",
                        CimValue::String(spec.snapshot_folder.trim().to_owned()),
                    ),
                    ("GenerateNewSystemIdentifier", CimValue::Boolean(generate_new_id)),
                ],
            )
            .await?;

        if let Some(planned_path) = out.reference("ImportedSystem") {
            self.run_job(
                &service,
                "ValidatePlannedSystem",
                &[("PlannedSystem", CimValue::Reference(planned_path.clone()))],
            )
            .await?;
            self.run_job(
                &service,
                "RealizePlannedSystem",
                &[("PlannedSystem", CimValue::Reference(planned_path))],
            )
            .await?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    async fn require_vm(&mut self, vm_id: &str) -> Result<ironwmi::VirtualMachine> {
        self.wmi
            .hyperv()
            .machine(vm_id)
            .await?
            .ok_or_else(|| HvError::NotFound {
                kind: "VirtualMachine",
                id: vm_id.to_owned(),
            })
    }

    async fn find_checkpoint(&mut self, vm_id: &str, checkpoint_id: &str) -> Result<Checkpoint> {
        let vm = self.require_vm(vm_id).await?;
        self.wmi
            .hyperv()
            .checkpoints(&vm)
            .await?
            .into_iter()
            .find(|c| c.id.eq_ignore_ascii_case(checkpoint_id))
            .ok_or_else(|| HvError::NotFound {
                kind: "Checkpoint",
                id: checkpoint_id.to_owned(),
            })
    }

    async fn realized_vssd(&mut self, vm_id: &str) -> Result<Row> {
        let id = vm_id.to_ascii_uppercase();
        let rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{id}' AND VirtualSystemType='{REALIZED_SYSTEM}'"
            ))
            .await?;
        rows.into_iter().next().ok_or(HvError::NotFound {
            kind: "Msvm_VirtualSystemSettingData",
            id,
        })
    }

    async fn singleton_service(&mut self, class: &str) -> Result<String> {
        let rows = self.wmi.query(&format!("SELECT * FROM {class}")).await?;
        let first = rows.first().ok_or_else(|| HvError::NotFound {
            kind: "WMI service",
            id: class.to_owned(),
        })?;
        row_path(first)
    }

    async fn host_computer_system_path(&mut self) -> Result<String> {
        let rows = self.wmi.query("SELECT * FROM Msvm_ComputerSystem").await?;
        let host = rows
            .iter()
            .find(|r| !is_guid(r.text("Name")))
            .ok_or_else(|| HvError::NotFound {
                kind: "Host Msvm_ComputerSystem",
                id: self.config.host.clone(),
            })?;
        row_path(host)
    }

    async fn run_job(&mut self, target_path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        let output = self.wmi.invoke(target_path, method, arguments).await?;
        let code = output.return_value().unwrap_or(0);
        if code == 0 {
            return Ok(output);
        }
        if code == 4096 {
            let job_path = output.reference("Job").ok_or_else(|| HvError::OperationFailed {
                operation: method.to_owned(),
                code: 4096,
                message: "Hyper-V started a job without returning a Job reference.".to_owned(),
            })?;
            let status = self.wait_for_job(&job_path).await?;
            if !status.is_successful() {
                return Err(HvError::OperationFailed {
                    operation: method.to_owned(),
                    code: status.error_code,
                    message: status.to_string(),
                });
            }
            return Ok(output);
        }
        Err(HvError::OperationFailed {
            operation: method.to_owned(),
            code: u32::try_from(code).unwrap_or(u32::MAX),
            message: format!("Method {method} returned error code {code}"),
        })
    }

    async fn wait_for_job(&mut self, job_path: &str) -> Result<JobStatus> {
        loop {
            let row = self.wmi.get(job_path).await?;
            let state: u16 = row.number("JobState");
            let status = JobStatus {
                state,
                percent_complete: row.number("PercentComplete"),
                description: non_empty(row.text("JobStatus"), row.text("Caption")),
                error_code: row.number("ErrorCode"),
                error_description: non_empty(row.text("ErrorDescription"), row.text("ErrorSummaryDescription")),
            };
            if status.is_finished() {
                return Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn add_resource_settings(&mut self, service_path: &str, vssd_path: &str, xmls: Vec<String>) -> Result<Row> {
        let items = xmls.into_iter().map(CimValue::String).collect();
        self.run_job(
            service_path,
            "AddResourceSettings",
            &[
                ("AffectedConfiguration", CimValue::Reference(vssd_path.to_owned())),
                ("ResourceSettings", CimValue::Array(items)),
            ],
        )
        .await
    }

    async fn modify_resource_settings(&mut self, service_path: &str, xmls: Vec<String>) -> Result<Row> {
        let items = xmls.into_iter().map(CimValue::String).collect();
        self.run_job(
            service_path,
            "ModifyResourceSettings",
            &[("ResourceSettings", CimValue::Array(items))],
        )
        .await
    }

    async fn remove_resource_settings(&mut self, service_path: &str, paths: Vec<String>) -> Result<Row> {
        let items = paths.into_iter().map(CimValue::Reference).collect();
        self.run_job(
            service_path,
            "RemoveResourceSettings",
            &[("ResourceSettings", CimValue::Array(items))],
        )
        .await
    }

    async fn default_resource_template(&mut self, resource_subtype: &str) -> Result<Row> {
        let caps = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_AllocationCapabilities WHERE ResourceSubType='{resource_subtype}'"
            ))
            .await?;
        let cap = caps.first().ok_or_else(|| HvError::NotFound {
            kind: "AllocationCapabilities",
            id: resource_subtype.to_owned(),
        })?;
        let cap_path = row_path(cap)?;
        let refs = self
            .wmi
            .query(&format!(
                "REFERENCES OF {{{cap_path}}} WHERE ResultClass=Msvm_SettingsDefineCapabilities"
            ))
            .await?;
        for r in refs {
            if r.number::<u16>("ValueRole") == 0
                && let Some(part) = r.reference("PartComponent")
            {
                return Ok(self.wmi.get(&part).await?);
            }
        }
        Err(HvError::NotFound {
            kind: "Default resource template",
            id: resource_subtype.to_owned(),
        })
    }

    async fn attach_hard_disk(&mut self, vm_id: &str, vssd_path: &str, generation: u8, vhd_path: &str) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let controllers = self.load_storage_controllers(vm_id).await?;
        let target_kind = if generation == 2 {
            ControllerKind::Scsi
        } else {
            ControllerKind::Ide
        };
        let controller = controllers
            .iter()
            .find(|c| c.kind == target_kind)
            .ok_or_else(|| HvError::NotFound {
                kind: "Storage controller",
                id: target_kind.label().to_owned(),
            })?;

        let drive_tmpl = self
            .default_resource_template("Microsoft:Hyper-V:Synthetic Disk Drive")
            .await?;
        let drive_xml = self
            .wmi
            .row_cim_xml(
                &drive_tmpl,
                &[
                    ("Parent", CimValue::String(controller.path.clone())),
                    ("AddressOnParent", CimValue::String("0".to_owned())),
                ],
            )
            .await?;
        let out = self.add_resource_settings(&service, vssd_path, vec![drive_xml]).await?;
        let drive_path =
            first_reference_in_array(&out, "ResultingResourceSettings").ok_or_else(|| HvError::OperationFailed {
                operation: "AddResourceSettings (Disk Drive)".to_owned(),
                code: 0,
                message: "No resulting drive path returned.".to_owned(),
            })?;

        let disk_tmpl = self
            .default_resource_template("Microsoft:Hyper-V:Virtual Hard Disk")
            .await?;
        let disk_xml = self
            .wmi
            .row_cim_xml(
                &disk_tmpl,
                &[
                    ("Parent", CimValue::String(drive_path)),
                    (
                        "HostResource",
                        CimValue::Array(vec![CimValue::String(vhd_path.to_owned())]),
                    ),
                ],
            )
            .await?;
        self.add_resource_settings(&service, vssd_path, vec![disk_xml]).await?;
        Ok(())
    }

    async fn attach_dvd_iso(&mut self, vm_id: &str, vssd_path: &str, generation: u8, iso_path: &str) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let controllers = self.load_storage_controllers(vm_id).await?;
        if generation == 1 {
            // Gen 1 VMs already have a DVD drive on IDE Controller 1 Location 0.
            if let Some(dvd) = controllers
                .iter()
                .flat_map(|c| c.drives.iter())
                .find(|d| d.kind == DriveKind::DvdDrive)
            {
                return self.set_dvd_media(vm_id, &dvd.drive_path, Some(iso_path)).await;
            }
        }
        let target_kind = if generation == 2 {
            ControllerKind::Scsi
        } else {
            ControllerKind::Ide
        };
        let Some(controller) = controllers.iter().find(|c| c.kind == target_kind) else {
            return Ok(());
        };
        let slot = controller.drives.len().to_string();
        let dvd_tmpl = self
            .default_resource_template("Microsoft:Hyper-V:Synthetic DVD Drive")
            .await?;
        let dvd_xml = self
            .wmi
            .row_cim_xml(
                &dvd_tmpl,
                &[
                    ("Parent", CimValue::String(controller.path.clone())),
                    ("AddressOnParent", CimValue::String(slot)),
                ],
            )
            .await?;
        let out = self.add_resource_settings(&service, vssd_path, vec![dvd_xml]).await?;
        if let Some(drive_path) = first_reference_in_array(&out, "ResultingResourceSettings") {
            self.set_dvd_media(vm_id, &drive_path, Some(iso_path)).await?;
        }
        Ok(())
    }

    async fn load_gen2_boot_order(&mut self, vm_id: &str) -> Vec<String> {
        let Ok(rows) = self
            .wmi
            .query(&format!(
                "SELECT ElementName, FirmwareDevicePath, BootSourceDescription FROM Msvm_BootSourceSettingData WHERE InstanceID LIKE 'Microsoft:{vm_id}%'"
            ))
            .await
        else {
            return Vec::new();
        };
        rows.into_iter()
            .map(|r| non_empty(r.text("BootSourceDescription"), r.text("ElementName")))
            .collect()
    }

    async fn load_storage_controllers(&mut self, vm_id: &str) -> Result<Vec<VmStorageController>> {
        let rasds = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_ResourceAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{vm_id}%'"
            ))
            .await?;
        let storage_rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{vm_id}%'"
            ))
            .await
            .unwrap_or_default();

        let mut controllers = Vec::new();
        for row in &rasds {
            let subtype = row.text("ResourceSubType");
            let kind = match subtype {
                "Microsoft:Hyper-V:Emulated IDE Controller" => ControllerKind::Ide,
                "Microsoft:Hyper-V:Synthetic SCSI Controller" => ControllerKind::Scsi,
                _ => continue,
            };
            let number: u32 = row.text("Address").parse().unwrap_or(0);
            controllers.push(VmStorageController {
                instance_id: row.text("InstanceID").to_owned(),
                path: row.path().unwrap_or_default().to_owned(),
                kind,
                controller_number: number,
                name: format!("{} {}", kind.label(), number),
                drives: Vec::new(),
            });
        }

        for row in &rasds {
            let subtype = row.text("ResourceSubType");
            let drive_kind = match subtype {
                "Microsoft:Hyper-V:Synthetic Disk Drive" => DriveKind::HardDrive,
                "Microsoft:Hyper-V:Synthetic DVD Drive" => DriveKind::DvdDrive,
                _ => continue,
            };
            let parent = row.text("Parent");
            let drive_instance_id = row.text("InstanceID");
            let drive_path = row.path().unwrap_or_default().to_owned();
            let loc: u32 = row.text("AddressOnParent").parse().unwrap_or(0);

            // Match media (VHD/VHDX/ISO) attached to this drive.
            let media = storage_rows.iter().find(|s| {
                s.text("Parent")
                    .to_ascii_lowercase()
                    .contains(&drive_instance_id.to_ascii_lowercase())
            });
            let (media_path, host_resource_path) = match media {
                Some(m) => (
                    m.path().map(str::to_owned),
                    first_string_in_array(m, "HostResource").unwrap_or_default(),
                ),
                None => (None, String::new()),
            };

            if let Some(ctrl) = controllers.iter_mut().find(|c| {
                parent
                    .to_ascii_lowercase()
                    .contains(&c.instance_id.to_ascii_lowercase())
            }) {
                ctrl.drives.push(VmDriveAttachment {
                    drive_path,
                    media_path,
                    kind: drive_kind,
                    controller_kind: ctrl.kind,
                    controller_number: ctrl.controller_number,
                    controller_location: loc,
                    host_resource_path,
                });
            }
        }

        controllers.sort_by_key(|c| (c.kind == ControllerKind::Scsi, c.controller_number));
        for ctrl in &mut controllers {
            ctrl.drives.sort_by_key(|d| d.controller_location);
        }
        Ok(controllers)
    }

    async fn load_com_ports(&mut self, vm_id: &str) -> Result<Vec<VmComPortConfig>> {
        let rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_SerialPortSettingData WHERE InstanceID LIKE 'Microsoft:{vm_id}%'"
            ))
            .await
            .unwrap_or_default();
        Ok(rows
            .into_iter()
            .map(|r| VmComPortConfig {
                path: r.path().unwrap_or_default().to_owned(),
                name: non_empty(r.text("ElementName"), "COM Port"),
                pipe_path: first_string_in_array(&r, "Connection").unwrap_or_default(),
            })
            .collect())
    }

    async fn load_integration_services(&mut self, vm_id: &str) -> Result<Vec<IntegrationServiceSetting>> {
        const CLASSES: [(&str, &str); 6] = [
            ("Msvm_ShutdownComponentSettingData", "Operating system shutdown"),
            ("Msvm_TimeSyncComponentSettingData", "Time synchronization"),
            ("Msvm_KvpExchangeComponentSettingData", "Data Exchange"),
            ("Msvm_HeartbeatComponentSettingData", "Heartbeat"),
            ("Msvm_VssComponentSettingData", "Backup (volume snapshot)"),
            ("Msvm_GuestServiceInterfaceComponentSettingData", "Guest services"),
        ];
        let mut list = Vec::new();
        for (class_name, label) in CLASSES {
            if let Ok(rows) = self
                .wmi
                .query(&format!(
                    "SELECT * FROM {class_name} WHERE InstanceID LIKE 'Microsoft:{vm_id}%'"
                ))
                .await
                && let Some(row) = rows.first()
            {
                list.push(IntegrationServiceSetting {
                    class_name: class_name.to_owned(),
                    path: row.path().unwrap_or_default().to_owned(),
                    display_name: label.to_owned(),
                    enabled: row.number::<u16>("EnabledState") == 2,
                });
            }
        }
        Ok(list)
    }
}

fn row_path(row: &Row) -> Result<String> {
    row.path()
        .map(str::to_owned)
        .ok_or_else(|| HvError::InvalidInput("WMI instance has no object path".to_owned()))
}

fn row_bool(row: &Row, prop: &str) -> bool {
    matches!(row.get(prop), Some(CimValue::Boolean(true)))
}

fn non_empty(primary: &str, fallback: &str) -> String {
    if !primary.trim().is_empty() {
        primary.to_owned()
    } else {
        fallback.to_owned()
    }
}

fn first_string_in_array(row: &Row, prop: &str) -> Option<String> {
    match row.get(prop) {
        Some(CimValue::Array(items)) => items.first().and_then(|v| v.as_str()).map(str::to_owned),
        Some(CimValue::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn first_reference_in_array(row: &Row, prop: &str) -> Option<String> {
    match row.get(prop) {
        Some(CimValue::Array(items)) => items.first().and_then(|v| match v {
            CimValue::Reference(r) | CimValue::String(r) => Some(r.clone()),
            _ => None,
        }),
        Some(CimValue::Reference(r) | CimValue::String(r)) if !r.is_empty() => Some(r.clone()),
        _ => None,
    }
}

fn strip_mac_separators(mac: &str) -> String {
    mac.chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn parse_generation(subtype: &str) -> u8 {
    if subtype.ends_with(":2") { 2 } else { 1 }
}

fn parse_gen1_boot_order(vssd: &Row) -> Vec<String> {
    let Some(CimValue::Array(items)) = vssd.get("BootOrder") else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| v.as_u64())
        .map(|code| match code {
            0 => "Floppy".to_owned(),
            1 => "CD".to_owned(),
            2 => "IDE".to_owned(),
            3 => "Legacy Network Adapter".to_owned(),
            other => format!("Device {other}"),
        })
        .collect()
}

fn check_return(output: &Row, method: &str) -> Result<()> {
    let code = output.return_value().unwrap_or(0);
    if code == 0 {
        Ok(())
    } else {
        Err(HvError::OperationFailed {
            operation: method.to_owned(),
            code: u32::try_from(code).unwrap_or(u32::MAX),
            message: format!("Method {method} returned error code {code}"),
        })
    }
}

fn is_guid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(idx, b)| match idx {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn extract_guid(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    if bytes.len() < 36 {
        return None;
    }
    for start in 0..=bytes.len() - 36 {
        if let Ok(candidate) = std::str::from_utf8(&bytes[start..start + 36])
            && is_guid(candidate)
        {
            return Some(candidate);
        }
    }
    None
}

fn extract_cim_xml_prop(xml: &str, name: &str) -> Option<String> {
    let marker = format!("NAME=\"{name}\"");
    let pos = xml.find(&marker)?;
    let rest = &xml[pos..];
    let val_start = rest.find("<VALUE>")? + "<VALUE>".len();
    let val_end = rest[val_start..].find("</VALUE>")?;
    Some(
        rest[val_start..val_start + val_end]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\""),
    )
}

fn extract_cim_xml_u64(xml: &str, name: &str) -> Option<u64> {
    extract_cim_xml_prop(xml, name)?.trim().parse().ok()
}

const fn operational_status_label(code: u16) -> &'static str {
    match code {
        2 => "Operating normally",
        3 => "Degraded",
        5 => "Predictive Failure",
        6 => "Error",
        10 => "Stopped",
        11 => "In Service",
        12 => "No Contact",
        13 => "Lost Communication",
        15 => "Dormant",
        _ => "",
    }
}

const fn heartbeat_label(code: u16) -> &'static str {
    match code {
        2 => "OK",
        6 => "Error",
        12 => "No Contact",
        13 => "Lost Communication",
        _ => "",
    }
}

const fn replication_mode_label(code: u16) -> &'static str {
    match code {
        0 | 1 => "Not Enabled",
        2 => "Primary",
        3 => "Replica",
        4 => "Test Replica",
        5 => "Extended Replica",
        _ => "Unknown",
    }
}

const fn replication_state_label(code: u16) -> &'static str {
    match code {
        0 => "Disabled",
        1 => "Ready for initial replication",
        2 => "Initial replication in progress",
        3 => "Waiting to complete initial replication",
        4 => "Replicating",
        5 => "Synced replication complete",
        6 => "Recovered",
        7 => "Committed",
        8 => "Suspended",
        9 => "Critical",
        10 => "Waiting for start resynchronize",
        11 => "Resynchronizing",
        12 => "Resynchronize suspended",
        13 => "Failover in progress",
        14 => "Failback in progress",
        15 => "Failback complete",
        16 => "Waiting for update replication",
        17 => "Error",
        _ => "Unknown",
    }
}

const fn replication_health_label(code: u16) -> &'static str {
    match code {
        0 => "Not Applicable",
        1 => "Normal",
        2 => "Warning",
        3 => "Critical",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_guid_from_wmi_object_paths() {
        let path = r#"\\HOST\root\virtualization\v2:Msvm_VirtualEthernetSwitch.CreationClassName="Msvm_VirtualEthernetSwitch",Name="85979597-74BD-4676-B928-96489C6C6AC2""#;
        assert_eq!(extract_guid(path), Some("85979597-74BD-4676-B928-96489C6C6AC2"));
        assert_eq!(extract_guid("no-guid-here"), None);
    }

    #[test]
    fn parses_cim_xml_vhd_properties() {
        let xml = r#"<INSTANCE CLASSNAME="Msvm_VirtualHardDiskSettingData">
            <PROPERTY NAME="Path" TYPE="string"><VALUE>C:\VMs\disk &amp; 1.vhdx</VALUE></PROPERTY>
            <PROPERTY NAME="Format" TYPE="uint16"><VALUE>3</VALUE></PROPERTY>
            <PROPERTY NAME="MaxInternalSize" TYPE="uint64"><VALUE>136365211648</VALUE></PROPERTY>
        </INSTANCE>"#;
        assert_eq!(
            extract_cim_xml_prop(xml, "Path").as_deref(),
            Some(r"C:\VMs\disk & 1.vhdx")
        );
        assert_eq!(extract_cim_xml_u64(xml, "Format"), Some(3));
        assert_eq!(extract_cim_xml_u64(xml, "MaxInternalSize"), Some(136_365_211_648));
    }
}
