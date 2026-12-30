//! Async background Tokio worker managing `HyperVClient` connections and WMI jobs off the UI thread.

use std::collections::HashMap;

use hvmanager_core::{
    CheckpointNode, EditVhdOperation, ExportVmSpec, HostInfo, HostSettings, HyperVClient, ImportVmSpec, MachineAction,
    NewSwitchSpec, NewVhdSpec, NewVmSpec, PhysicalNetworkAdapter, ServerConnectionConfig, VirtualHardDiskInfo,
    VirtualSanInfo, VirtualSwitchInfo, VmFullConfig, VmMemoryDetails, VmNetworkAdapterInfo, VmReplicationInfo,
    VmSummary, VmThumbnail,
};
use rustolonia::UiSender;
use tokio::sync::mpsc;
use tracing::{error, info};

/// Commands sent from the Rustolonia UI thread to the background Tokio WMI actor.
#[derive(Debug)]
pub enum BackendCmd {
    ConnectServer {
        server_key: String,
        config: ServerConnectionConfig,
    },
    DisconnectServer {
        server_key: String,
    },
    RefreshServer {
        server_key: String,
    },
    LoadVmDetails {
        server_key: String,
        vm_id: String,
        assigned_memory_mb: u64,
    },
    VmPower {
        server_key: String,
        vm_id: String,
        vm_name: String,
        action: MachineAction,
    },
    VmShutDown {
        server_key: String,
        vm_id: String,
        vm_name: String,
        force: bool,
    },
    VmRestartGuest {
        server_key: String,
        vm_id: String,
        vm_name: String,
    },
    VmDeleteSavedState {
        server_key: String,
        vm_id: String,
        vm_name: String,
    },
    VmDelete {
        server_key: String,
        vm_id: String,
        vm_name: String,
    },
    VmRename {
        server_key: String,
        vm_id: String,
        new_name: String,
    },
    VmUpgradeVersion {
        server_key: String,
        vm_id: String,
        vm_name: String,
    },
    CreateCheckpoint {
        server_key: String,
        vm_id: String,
        vm_name: String,
        name: Option<String>,
    },
    ApplyCheckpoint {
        server_key: String,
        vm_id: String,
        checkpoint_id: String,
    },
    RevertCurrentCheckpoint {
        server_key: String,
        vm_id: String,
        vm_name: String,
    },
    DeleteCheckpoint {
        server_key: String,
        vm_id: String,
        checkpoint_id: String,
        delete_subtree: bool,
    },
    RenameCheckpoint {
        server_key: String,
        vm_id: String,
        checkpoint_id: String,
        new_name: String,
    },
    SetVmmsRunning {
        server_key: String,
        start: bool,
    },
    LoadVmConfig {
        server_key: String,
        vm_id: String,
    },
    SaveVmConfig {
        server_key: String,
        config: Box<VmFullConfig>,
    },
    AddNetworkAdapter {
        server_key: String,
        vm_id: String,
        switch_id: Option<String>,
    },
    AddScsiController {
        server_key: String,
        vm_id: String,
    },
    RemoveVmDevice {
        server_key: String,
        vm_id: String,
        setting_path: String,
    },
    SetDvdMedia {
        server_key: String,
        vm_id: String,
        drive_path: String,
        iso_path: Option<String>,
    },
    LoadHostSettings {
        server_key: String,
    },
    SaveHostSettings {
        server_key: String,
        settings: Box<HostSettings>,
    },
    LoadSwitches {
        server_key: String,
    },
    CreateSwitch {
        server_key: String,
        spec: NewSwitchSpec,
    },
    DeleteSwitch {
        server_key: String,
        switch_path: String,
    },
    LoadVirtualSans {
        server_key: String,
    },
    InspectVhd {
        server_key: String,
        path: String,
    },
    CreateVhd {
        server_key: String,
        spec: NewVhdSpec,
    },
    EditVhd {
        server_key: String,
        op: EditVhdOperation,
    },
    CreateVm {
        server_key: String,
        spec: NewVmSpec,
    },
    ExportVm {
        server_key: String,
        spec: ExportVmSpec,
    },
    ImportVm {
        server_key: String,
        spec: ImportVmSpec,
    },
}

/// Events pushed back to the Rustolonia UI thread.
#[derive(Debug)]
pub enum UiEvent {
    Busy(Option<String>),
    Status(String),
    Error(String),
    ServerConnected {
        server_key: String,
        host_info: HostInfo,
        vms: Vec<VmSummary>,
        switches: Vec<VirtualSwitchInfo>,
    },
    ServerConnectionFailed {
        server_key: String,
        message: String,
    },
    ServerDisconnected {
        server_key: String,
    },
    ServerRefreshed {
        server_key: String,
        host_info: HostInfo,
        vms: Vec<VmSummary>,
        switches: Vec<VirtualSwitchInfo>,
    },
    VmDetailsLoaded {
        server_key: String,
        vm_id: String,
        checkpoints: Vec<CheckpointNode>,
        memory: VmMemoryDetails,
        adapters: Vec<VmNetworkAdapterInfo>,
        replication: VmReplicationInfo,
        thumbnail: Option<VmThumbnail>,
    },
    VmConfigLoaded {
        server_key: String,
        config: Box<VmFullConfig>,
        switches: Vec<VirtualSwitchInfo>,
    },
    HostSettingsLoaded {
        server_key: String,
        settings: Box<HostSettings>,
    },
    SwitchesLoaded {
        server_key: String,
        switches: Vec<VirtualSwitchInfo>,
        physical_adapters: Vec<PhysicalNetworkAdapter>,
    },
    VirtualSansLoaded {
        server_key: String,
        sans: Vec<VirtualSanInfo>,
    },
    VhdInspected {
        info: Box<VirtualHardDiskInfo>,
    },
    OperationCompleted {
        server_key: String,
        message: String,
    },
}

/// Handle used by the UI thread to send async commands to the Tokio WMI backend.
#[derive(Clone)]
pub struct BackendHandle {
    tx: mpsc::UnboundedSender<BackendCmd>,
    runtime: tokio::runtime::Handle,
}

impl BackendHandle {
    /// Start the background Tokio WMI worker loop and return a cloneable handle.
    pub fn spawn(runtime: tokio::runtime::Handle, ui_tx: UiSender<UiEvent>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        runtime.spawn(run_actor(rx, ui_tx));
        Self { tx, runtime }
    }

    pub fn send(&self, cmd: BackendCmd) {
        let _ = self.tx.send(cmd);
    }

    /// Expose the shared Tokio runtime handle for VMConnect console tasks.
    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.runtime
    }
}

async fn run_actor(mut rx: mpsc::UnboundedReceiver<BackendCmd>, ui: UiSender<UiEvent>) {
    let mut clients: HashMap<String, HyperVClient> = HashMap::new();

    while let Some(cmd) = rx.recv().await {
        match cmd {
            BackendCmd::ConnectServer { server_key, config } => {
                let label = config.label().to_owned();
                let _ = ui.send(UiEvent::Busy(Some(format!("Connecting to {label}..."))));
                match HyperVClient::connect(config).await {
                    Ok(mut client) => {
                        let host_info = match client.host_info().await {
                            Ok(info) => info,
                            Err(err) => {
                                error!(%err, "host_info failed");
                                HostInfo {
                                    host_name: label.clone(),
                                    os_caption: String::new(),
                                    os_version: String::new(),
                                    logical_processors: 0,
                                    total_memory_mb: 0,
                                    vmms_running: true,
                                    transport_label: client.transport_label().to_owned(),
                                }
                            }
                        };
                        let vms = client.list_vms().await.unwrap_or_default();
                        let switches = client.list_switches().await.unwrap_or_default();
                        info!(server = %server_key, vm_count = vms.len(), "Hyper-V host connected");
                        clients.insert(server_key.clone(), client);
                        let _ = ui.send(UiEvent::ServerConnected {
                            server_key,
                            host_info,
                            vms,
                            switches,
                        });
                    }
                    Err(err) => {
                        let _ = ui.send(UiEvent::ServerConnectionFailed {
                            server_key,
                            message: err.to_string(),
                        });
                    }
                }
                let _ = ui.send(UiEvent::Busy(None));
            }

            BackendCmd::DisconnectServer { server_key } => {
                if let Some(client) = clients.remove(&server_key) {
                    let _ = client.close().await;
                }
                let _ = ui.send(UiEvent::ServerDisconnected { server_key });
            }

            BackendCmd::RefreshServer { server_key } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    refresh_and_emit(client, &server_key, &ui).await;
                }
            }

            BackendCmd::LoadVmDetails {
                server_key,
                vm_id,
                assigned_memory_mb,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let checkpoints = client.list_checkpoints(&vm_id).await.unwrap_or_default();
                    let memory = client
                        .vm_memory_details(&vm_id, assigned_memory_mb)
                        .await
                        .unwrap_or_default();
                    let adapters = client.vm_network_adapters(&vm_id).await.unwrap_or_default();
                    let replication = client.vm_replication_info(&vm_id).await.unwrap_or_default();
                    let thumbnail = client.vm_thumbnail(&vm_id).await.unwrap_or(None);
                    let _ = ui.send(UiEvent::VmDetailsLoaded {
                        server_key,
                        vm_id,
                        checkpoints,
                        memory,
                        adapters,
                        replication,
                        thumbnail,
                    });
                }
            }

            BackendCmd::VmPower {
                server_key,
                vm_id,
                vm_name,
                action,
            } => {
                let verb = match action {
                    MachineAction::Start => "Starting",
                    MachineAction::TurnOff => "Turning off",
                    MachineAction::Save => "Saving",
                    MachineAction::Pause => "Pausing",
                    MachineAction::Reset => "Resetting",
                };
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("{verb} {vm_name}..."))));
                    match client.vm_power_action(&vm_id, action).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("{verb} {vm_name} succeeded.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("{verb} {vm_name} failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::VmShutDown {
                server_key,
                vm_id,
                vm_name,
                force,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Shutting down {vm_name}..."))));
                    match client.vm_shut_down(&vm_id, force, "Hyper-V Manager shutdown").await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("Shutdown requested for {vm_name}.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Shut down {vm_name} failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::VmRestartGuest {
                server_key,
                vm_id,
                vm_name,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Restarting guest OS of {vm_name}..."))));
                    match client.vm_restart_guest(&vm_id, false, "Hyper-V Manager restart").await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("Restart requested for {vm_name}.")));
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Restart {vm_name} failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::VmDeleteSavedState {
                server_key,
                vm_id,
                vm_name,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Deleting saved state of {vm_name}..."))));
                    match client.vm_delete_saved_state(&vm_id).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("Deleted saved state of {vm_name}.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Delete saved state failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::VmDelete {
                server_key,
                vm_id,
                vm_name,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Deleting {vm_name}..."))));
                    match client.vm_delete(&vm_id).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("Deleted virtual machine {vm_name}.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Delete {vm_name} failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::VmRename {
                server_key,
                vm_id,
                new_name,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Renaming VM to {new_name}..."))));
                    match client.vm_rename(&vm_id, &new_name).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("Renamed VM to {new_name}.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Rename failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::VmUpgradeVersion {
                server_key,
                vm_id,
                vm_name,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!(
                        "Upgrading configuration version of {vm_name}..."
                    ))));
                    match client.vm_upgrade_version(&vm_id).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("Upgraded configuration version of {vm_name}.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Upgrade version failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::CreateCheckpoint {
                server_key,
                vm_id,
                vm_name,
                name,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Creating checkpoint for {vm_name}..."))));
                    match client.create_checkpoint(&vm_id, name.as_deref()).await {
                        Ok(cp) => {
                            let _ = ui.send(UiEvent::Status(format!("Checkpoint '{}' created.", cp.name)));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Create checkpoint failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::ApplyCheckpoint {
                server_key,
                vm_id,
                checkpoint_id,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Applying checkpoint...".to_owned())));
                    match client.apply_checkpoint(&vm_id, &checkpoint_id).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status("Checkpoint applied.".to_owned()));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Apply checkpoint failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::RevertCurrentCheckpoint {
                server_key,
                vm_id,
                vm_name,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Reverting {vm_name}..."))));
                    match client.revert_to_current_checkpoint(&vm_id).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("{vm_name} reverted to last checkpoint.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Revert failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::DeleteCheckpoint {
                server_key,
                vm_id,
                checkpoint_id,
                delete_subtree,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let label = if delete_subtree {
                        "Deleting checkpoint subtree..."
                    } else {
                        "Deleting checkpoint..."
                    };
                    let _ = ui.send(UiEvent::Busy(Some(label.to_owned())));
                    match client.delete_checkpoint(&vm_id, &checkpoint_id, delete_subtree).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status("Checkpoint deleted.".to_owned()));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Delete checkpoint failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::RenameCheckpoint {
                server_key,
                vm_id,
                checkpoint_id,
                new_name,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Renaming checkpoint...".to_owned())));
                    match client.rename_checkpoint(&vm_id, &checkpoint_id, &new_name).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("Checkpoint renamed to '{new_name}'.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Rename checkpoint failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::SetVmmsRunning { server_key, start } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let verb = if start { "Starting" } else { "Stopping" };
                    let _ = ui.send(UiEvent::Busy(Some(format!(
                        "{verb} Hyper-V Virtual Machine Management service..."
                    ))));
                    match client.set_vmms_service_running(start).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status(format!("{verb} vmms succeeded.")));
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("{verb} vmms failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::LoadVmConfig { server_key, vm_id } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Loading VM settings...".to_owned())));
                    let switches = client.list_switches().await.unwrap_or_default();
                    match client.load_vm_config(&vm_id).await {
                        Ok(cfg) => {
                            let _ = ui.send(UiEvent::VmConfigLoaded {
                                server_key,
                                config: Box::new(cfg),
                                switches,
                            });
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to load VM settings: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::SaveVmConfig { server_key, config } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Saving settings for {}...", config.name))));
                    match client.save_vm_config(&config).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::OperationCompleted {
                                server_key: server_key.clone(),
                                message: format!("Saved settings for '{}'.", config.name),
                            });
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to save VM settings: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::AddNetworkAdapter {
                server_key,
                vm_id,
                switch_id,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Adding network adapter...".to_owned())));
                    match client.add_network_adapter(&vm_id, switch_id.as_deref()).await {
                        Ok(()) => {
                            let switches = client.list_switches().await.unwrap_or_default();
                            if let Ok(cfg) = client.load_vm_config(&vm_id).await {
                                let _ = ui.send(UiEvent::VmConfigLoaded {
                                    server_key: server_key.clone(),
                                    config: Box::new(cfg),
                                    switches,
                                });
                            }
                            let _ = ui.send(UiEvent::Status("Network adapter added.".to_owned()));
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to add network adapter: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::AddScsiController { server_key, vm_id } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Adding SCSI controller...".to_owned())));
                    match client.add_scsi_controller(&vm_id).await {
                        Ok(()) => {
                            let switches = client.list_switches().await.unwrap_or_default();
                            if let Ok(cfg) = client.load_vm_config(&vm_id).await {
                                let _ = ui.send(UiEvent::VmConfigLoaded {
                                    server_key: server_key.clone(),
                                    config: Box::new(cfg),
                                    switches,
                                });
                            }
                            let _ = ui.send(UiEvent::Status("SCSI controller added.".to_owned()));
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to add SCSI controller: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::RemoveVmDevice {
                server_key,
                vm_id,
                setting_path,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Removing hardware device...".to_owned())));
                    match client.remove_vm_device(&setting_path).await {
                        Ok(()) => {
                            let switches = client.list_switches().await.unwrap_or_default();
                            if let Ok(cfg) = client.load_vm_config(&vm_id).await {
                                let _ = ui.send(UiEvent::VmConfigLoaded {
                                    server_key: server_key.clone(),
                                    config: Box::new(cfg),
                                    switches,
                                });
                            }
                            let _ = ui.send(UiEvent::Status("Hardware device removed.".to_owned()));
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to remove device: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::SetDvdMedia {
                server_key,
                vm_id,
                drive_path,
                iso_path,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Updating DVD drive media...".to_owned())));
                    match client.set_dvd_media(&vm_id, &drive_path, iso_path.as_deref()).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::Status("DVD media updated.".to_owned()));
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to update DVD media: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::LoadHostSettings { server_key } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Loading Hyper-V host settings...".to_owned())));
                    match client.host_settings().await {
                        Ok(settings) => {
                            let _ = ui.send(UiEvent::HostSettingsLoaded {
                                server_key,
                                settings: Box::new(settings),
                            });
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to load host settings: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::SaveHostSettings { server_key, settings } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Saving Hyper-V host settings...".to_owned())));
                    match client.save_host_settings(&settings).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::OperationCompleted {
                                server_key,
                                message: "Hyper-V host settings saved.".to_owned(),
                            });
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to save host settings: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::LoadSwitches { server_key } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Loading virtual switches...".to_owned())));
                    let switches = client.list_switches().await.unwrap_or_default();
                    let physical_adapters = client.list_physical_adapters().await.unwrap_or_default();
                    let _ = ui.send(UiEvent::SwitchesLoaded {
                        server_key,
                        switches,
                        physical_adapters,
                    });
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::CreateSwitch { server_key, spec } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!(
                        "Creating virtual switch '{}'...",
                        spec.name
                    ))));
                    match client.create_switch(&spec).await {
                        Ok(()) => {
                            let switches = client.list_switches().await.unwrap_or_default();
                            let physical_adapters = client.list_physical_adapters().await.unwrap_or_default();
                            let _ = ui.send(UiEvent::SwitchesLoaded {
                                server_key: server_key.clone(),
                                switches,
                                physical_adapters,
                            });
                            let _ = ui.send(UiEvent::Status(format!("Virtual switch '{}' created.", spec.name)));
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to create virtual switch: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::DeleteSwitch {
                server_key,
                switch_path,
            } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Removing virtual switch...".to_owned())));
                    match client.delete_switch(&switch_path).await {
                        Ok(()) => {
                            let switches = client.list_switches().await.unwrap_or_default();
                            let physical_adapters = client.list_physical_adapters().await.unwrap_or_default();
                            let _ = ui.send(UiEvent::SwitchesLoaded {
                                server_key,
                                switches,
                                physical_adapters,
                            });
                            let _ = ui.send(UiEvent::Status("Virtual switch removed.".to_owned()));
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Failed to remove virtual switch: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::LoadVirtualSans { server_key } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Loading Virtual SANs...".to_owned())));
                    let sans = client.list_virtual_sans().await.unwrap_or_default();
                    let _ = ui.send(UiEvent::VirtualSansLoaded { server_key, sans });
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::InspectVhd { server_key, path } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Inspecting {path}..."))));
                    match client.inspect_vhd(&path).await {
                        Ok(info) => {
                            let _ = ui.send(UiEvent::VhdInspected { info: Box::new(info) });
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Inspect disk failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::CreateVhd { server_key, spec } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!("Creating virtual disk {}...", spec.path))));
                    match client.create_vhd(&spec).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::OperationCompleted {
                                server_key,
                                message: format!("Created virtual hard disk '{}'.", spec.path),
                            });
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Create virtual hard disk failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::EditVhd { server_key, op } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Editing virtual hard disk...".to_owned())));
                    match client.edit_vhd(&op).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::OperationCompleted {
                                server_key,
                                message: "Virtual hard disk operation completed.".to_owned(),
                            });
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Edit virtual hard disk failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::CreateVm { server_key, spec } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some(format!(
                        "Creating virtual machine '{}'...",
                        spec.name
                    ))));
                    match client.create_vm(&spec).await {
                        Ok(vm_id) => {
                            let _ = ui.send(UiEvent::OperationCompleted {
                                server_key: server_key.clone(),
                                message: format!("Created virtual machine '{}' ({vm_id}).", spec.name),
                            });
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Create virtual machine failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::ExportVm { server_key, spec } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Exporting virtual machine...".to_owned())));
                    match client.export_vm(&spec).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::OperationCompleted {
                                server_key,
                                message: format!("Exported virtual machine to '{}'.", spec.destination_directory),
                            });
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Export virtual machine failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }

            BackendCmd::ImportVm { server_key, spec } => {
                if let Some(client) = clients.get_mut(&server_key) {
                    let _ = ui.send(UiEvent::Busy(Some("Importing virtual machine...".to_owned())));
                    match client.import_vm(&spec).await {
                        Ok(()) => {
                            let _ = ui.send(UiEvent::OperationCompleted {
                                server_key: server_key.clone(),
                                message: "Virtual machine imported.".to_owned(),
                            });
                            refresh_and_emit(client, &server_key, &ui).await;
                        }
                        Err(err) => {
                            let _ = ui.send(UiEvent::Error(format!("Import virtual machine failed: {err}")));
                        }
                    }
                    let _ = ui.send(UiEvent::Busy(None));
                }
            }
        }
    }
}

async fn refresh_and_emit(client: &mut HyperVClient, server_key: &str, ui: &UiSender<UiEvent>) {
    let host_info = match client.host_info().await {
        Ok(info) => info,
        Err(err) => {
            let _ = ui.send(UiEvent::Error(format!("Refresh host info failed: {err}")));
            return;
        }
    };
    let vms = match client.list_vms().await {
        Ok(list) => list,
        Err(err) => {
            let _ = ui.send(UiEvent::Error(format!("Refresh VMs failed: {err}")));
            return;
        }
    };
    let switches = client.list_switches().await.unwrap_or_default();
    let _ = ui.send(UiEvent::ServerRefreshed {
        server_key: server_key.to_owned(),
        host_info,
        vms,
        switches,
    });
}
