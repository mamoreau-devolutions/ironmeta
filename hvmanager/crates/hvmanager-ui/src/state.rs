//! Reactive UI state shared across the main Hyper-V Manager window and its dialogs.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use hvmanager_core::{
    AppPreferences, CheckpointDetails, CheckpointNode, HostEventLogEntry, HostHbaPort, HostInfo, HyperVClient,
    HyperVJobInfo, MachineAction, PhysicalNetworkAdapter, ServerConnectionConfig, ThemePreference, VirtualHardDiskInfo,
    VirtualSanInfo, VirtualSwitchExtensionInfo, VirtualSwitchInfo, VmDriveAttachment, VmFullConfig, VmMemoryDetails,
    VmNetworkAdapterInfo, VmReplicationInfo, VmSummary, VmThumbnail,
};
use rustolonia::{AppScope, Signal, ThemeVariant};

use crate::backend::{BackendCmd, BackendHandle, ClientFuture, Lane, UiEvent};

/// Connection lifecycle state for a server entry in the left navigation tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerStatus {
    Disconnected,
    Connecting,
    Connected { transport: String },
    Error(String),
}

/// One Hyper-V host managed in the left server navigation tree.
#[derive(Debug, Clone)]
pub struct ServerEntry {
    pub key: String,
    pub config: ServerConnectionConfig,
    pub status: ServerStatus,
    pub host_info: Option<HostInfo>,
    pub vms: Vec<VmSummary>,
    pub switches: Vec<VirtualSwitchInfo>,
}

impl ServerEntry {
    pub fn new(config: ServerConnectionConfig) -> Self {
        let key = format!("{}::{}", config.host.to_ascii_lowercase(), config.label());
        Self {
            key,
            config,
            status: ServerStatus::Disconnected,
            host_info: None,
            vms: Vec::new(),
            switches: Vec::new(),
        }
    }
}

/// Column by which the VM table is sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    State,
    CpuUsage,
    AssignedMemory,
    Uptime,
    Status,
    Version,
    Generation,
    ReplicationHealth,
    GuestOs,
    IpAddresses,
}

pub type VmConfigHandler = Box<dyn FnMut(String, VmFullConfig, Vec<VirtualSwitchInfo>)>;
pub type SwitchesHandler = Box<dyn FnMut(String, Vec<VirtualSwitchInfo>, Vec<PhysicalNetworkAdapter>, String, String)>;
pub type SwitchExtensionsHandler = Box<dyn FnMut(String, Vec<VirtualSwitchExtensionInfo>)>;
pub type SansHandler = Box<dyn FnMut(String, Vec<VirtualSanInfo>, Vec<HostHbaPort>, String, String, String)>;
pub type VhdInspectedHandler = Box<dyn FnMut(VirtualHardDiskInfo)>;
pub type CheckpointDetailsHandler = Box<dyn FnMut(String, CheckpointDetails)>;
pub type JobsHandler = Box<dyn FnMut(String, Vec<HyperVJobInfo>)>;
pub type EventsHandler = Box<dyn FnMut(String, Vec<HostEventLogEntry>)>;
pub type VmDvdDrivesHandler = Box<dyn FnMut(String, String, Vec<VmDriveAttachment>)>;
pub type DeleteVmDisksHandler = Box<dyn FnMut(String, String, String, Vec<String>)>;

/// Callbacks for modal/secondary dialog events delivered asynchronously from WMI.
#[derive(Default)]
pub struct PendingDialogHandlers {
    pub on_vm_config: Option<VmConfigHandler>,
    pub on_switches: Option<SwitchesHandler>,
    pub on_switch_extensions: Option<SwitchExtensionsHandler>,
    pub on_sans: Option<SansHandler>,
    pub on_vhd_inspected: Option<VhdInspectedHandler>,
    pub on_checkpoint_details: Option<CheckpointDetailsHandler>,
    pub on_jobs: Option<JobsHandler>,
    pub on_events: Option<EventsHandler>,
    pub on_vm_dvd_drives: Option<VmDvdDrivesHandler>,
    pub on_delete_vm_disks: Option<DeleteVmDisksHandler>,
}

/// Central UI-thread reactive application state (`Clone` is cheap: all `Signal`s are `Copy`).
#[derive(Clone)]
pub struct AppState {
    pub scope: AppScope,
    pub backend: BackendHandle,

    pub servers: Signal<Vec<ServerEntry>>,
    pub selected_server_key: Signal<Option<String>>,

    pub filter_text: Signal<String>,
    pub sort_column: Signal<SortColumn>,
    pub sort_ascending: Signal<bool>,
    pub visible_columns: Signal<Vec<String>>,
    pub auto_refresh_enabled: Signal<bool>,

    pub selected_vm_id: Signal<Option<String>>,
    pub checkpoints: Signal<Vec<CheckpointNode>>,
    pub selected_checkpoint_id: Signal<Option<String>>,

    pub vm_memory: Signal<Option<VmMemoryDetails>>,
    pub vm_adapters: Signal<Vec<VmNetworkAdapterInfo>>,
    pub vm_replication: Signal<Option<VmReplicationInfo>>,
    pub vm_thumbnail: Signal<Option<VmThumbnail>>,

    pub status_text: Signal<String>,
    pub busy_message: Signal<Option<String>>,
    /// Operations started with [`AppState::run`] that have not finished, with their number.
    pub activities: Signal<Vec<(u64, String)>>,
    next_activity: Rc<Cell<u64>>,
    pub error_banner: Signal<Option<String>>,
    pub theme_pref: Signal<ThemePreference>,

    /// Persisted preferences kept in sync with disk.
    pub preferences: Rc<RefCell<AppPreferences>>,
    /// Hooks registered when opening async dialogs.
    pub dialog_handlers: Rc<RefCell<PendingDialogHandlers>>,
    /// Cache of last selected VM details keyed by `(server_key, vm_id)`.
    pub thumbnail_cache: Rc<RefCell<HashMap<String, VmThumbnail>>>,
}

impl AppState {
    pub fn new(scope: &AppScope, backend: BackendHandle, prefs: AppPreferences) -> Self {
        let initial_servers: Vec<ServerEntry> = prefs.servers.iter().cloned().map(ServerEntry::new).collect();
        let initial_selected = initial_servers.first().map(|s| s.key.clone());
        let initial_theme = prefs.theme;
        let initial_cols = if prefs.visible_columns.is_empty() {
            AppPreferences::default().visible_columns
        } else {
            prefs.visible_columns.clone()
        };
        let auto_ref = prefs.refresh_interval_secs > 0;

        Self {
            scope: scope.clone(),
            backend,
            servers: scope.signal(initial_servers),
            selected_server_key: scope.signal(initial_selected),
            filter_text: scope.signal(String::new()),
            sort_column: scope.signal(SortColumn::Name),
            sort_ascending: scope.signal(true),
            visible_columns: scope.signal(initial_cols),
            auto_refresh_enabled: scope.signal(auto_ref),
            selected_vm_id: scope.signal(None),
            checkpoints: scope.signal(Vec::new()),
            selected_checkpoint_id: scope.signal(None),
            vm_memory: scope.signal(None),
            vm_adapters: scope.signal(Vec::new()),
            vm_replication: scope.signal(None),
            vm_thumbnail: scope.signal(None),
            status_text: scope.signal("Ready".to_owned()),
            busy_message: scope.signal(None),
            activities: scope.signal(Vec::new()),
            next_activity: Rc::default(),
            error_banner: scope.signal(None),
            theme_pref: scope.signal(initial_theme),
            preferences: Rc::new(RefCell::new(prefs)),
            dialog_handlers: Rc::new(RefCell::new(PendingDialogHandlers::default())),
            thumbnail_cache: Rc::new(RefCell::new(HashMap::new())),
        }
    }

    /// Connect all initial configured servers (e.g. `localhost` on Windows).
    pub fn connect_initial_servers(&self) {
        let servers = self.servers.get_untracked();
        for entry in servers {
            if entry.config.use_current_user || !entry.config.password.is_empty() {
                self.connect_server_by_key(&entry.key);
            }
        }
    }

    /// Add a new server configuration, persist it, select it, and connect immediately.
    pub fn add_and_connect_server(&self, config: ServerConnectionConfig) {
        let entry = ServerEntry::new(config.clone());
        let key = entry.key.clone();
        self.servers.update(|list| {
            if let Some(existing) = list.iter_mut().find(|s| s.key == key) {
                existing.config = config.clone();
            } else {
                list.push(entry);
            }
        });
        self.selected_server_key.set(Some(key.clone()));
        self.persist_servers();
        self.connect_server_by_key(&key);
    }

    /// Remove a server from the navigation tree and disconnect its WMI session.
    pub fn remove_server(&self, server_key: &str) {
        self.backend.send(BackendCmd::DisconnectServer {
            server_key: server_key.to_owned(),
        });
        self.servers.update(|list| list.retain(|s| s.key != server_key));
        if self.selected_server_key.get_untracked().as_deref() == Some(server_key) {
            let next = self.servers.get_untracked().first().map(|s| s.key.clone());
            self.selected_server_key.set(next);
            self.clear_vm_selection();
        }
        self.persist_servers();
    }

    /// Trigger a connection to an existing server entry.
    pub fn connect_server_by_key(&self, server_key: &str) {
        let mut target_config = None;
        self.servers.update(|list| {
            if let Some(s) = list.iter_mut().find(|s| s.key == server_key) {
                s.status = ServerStatus::Connecting;
                target_config = Some(s.config.clone());
            }
        });
        if let Some(config) = target_config {
            self.backend.send(BackendCmd::ConnectServer {
                server_key: server_key.to_owned(),
                config,
            });
        }
    }

    /// Refresh the currently selected server.
    pub fn refresh_selected_server(&self) {
        if let Some(key) = self.selected_server_key.get_untracked() {
            let is_connected = self
                .servers
                .get_untracked()
                .iter()
                .find(|s| s.key == key)
                .is_some_and(|s| matches!(s.status, ServerStatus::Connected { .. }));
            if is_connected {
                self.backend.send(BackendCmd::RefreshServer { server_key: key });
            } else {
                self.connect_server_by_key(&key);
            }
        }
    }

    /// Run `work` on a connection of the host, then `done` on the UI thread. `label` is in the status bar meanwhile.
    pub fn run<T, W>(
        &self,
        server_key: &str,
        lane: Lane,
        label: impl Into<String>,
        work: W,
        done: impl FnOnce(&Self, hvmanager_core::Result<T>) + 'static,
    ) where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, T> + Send + 'static,
    {
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        self.backend.send(BackendCmd::Run {
            server_key: server_key.to_owned(),
            lane,
            job: Box::new(move |client| {
                Box::pin(async move {
                    let result = match client {
                        Ok(client) => work(client).await,
                        Err(err) => Err(err),
                    };
                    // The window that asked may be gone.
                    let _ = result_tx.send(result);
                })
            }),
        });

        let id = self.next_activity.get();
        self.next_activity.set(id + 1);
        let label = label.into();
        self.activities.update(|list| list.push((id, label)));
        let state = self.clone();
        let waiting = self.scope.spawn_local(async move {
            let result = result_rx.await;
            state.activities.update(|list| list.retain(|(other, _)| *other != id));
            // An error means that the backend stopped: the application is closing.
            if let Ok(result) = result {
                done(&state, result);
            }
        });
        if let Err(err) = waiting {
            self.report_error(format!("Cannot follow the operation: {err}"));
        }
    }

    /// Run an operation that returns nothing, then refresh the host.
    pub fn run_operation<W>(
        &self,
        server_key: &str,
        lane: Lane,
        label: impl Into<String>,
        done: impl Into<String>,
        work: W,
    ) where
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, ()> + Send + 'static,
    {
        let (key, done) = (server_key.to_owned(), done.into());
        self.run(server_key, lane, label, work, move |state, result| match result {
            Ok(()) => {
                state.error_banner.set(None);
                state.status_text.set(done);
                state.refresh_server(&key);
            }
            Err(err) => state.report_error(err.to_string()),
        });
    }

    pub fn report_error(&self, message: impl Into<String>) {
        let message = message.into();
        self.error_banner.set(Some(message.clone()));
        self.status_text.set(message);
    }

    /// Load the host's virtual machines again.
    pub fn refresh_server(&self, server_key: &str) {
        self.backend.send(BackendCmd::RefreshServer {
            server_key: server_key.to_owned(),
        });
    }

    /// Select a VM and asynchronously load its checkpoints, memory, adapters, replication, and thumbnail.
    pub fn select_vm(&self, vm_id: Option<String>) {
        self.selected_vm_id.set(vm_id.clone());
        self.selected_checkpoint_id.set(None);
        let Some(vm_id) = vm_id else {
            self.checkpoints.set(Vec::new());
            self.vm_memory.set(None);
            self.vm_adapters.set(Vec::new());
            self.vm_replication.set(None);
            self.vm_thumbnail.set(None);
            return;
        };

        let cached_thumb = self.thumbnail_cache.borrow().get(&vm_id).cloned();
        self.vm_thumbnail.set(cached_thumb);

        if let Some(server) = self.active_server_untracked() {
            let assigned = server
                .vms
                .iter()
                .find(|v| v.id == vm_id)
                .map(|v| v.assigned_memory_mb)
                .unwrap_or(0);
            self.backend.send(BackendCmd::LoadVmDetails {
                server_key: server.key,
                vm_id,
                assigned_memory_mb: assigned,
            });
        }
    }

    pub fn clear_vm_selection(&self) {
        self.select_vm(None);
    }

    /// Currently selected server snapshot (untracked read for click handlers).
    pub fn active_server_untracked(&self) -> Option<ServerEntry> {
        let key = self.selected_server_key.get_untracked()?;
        self.servers.get_untracked().into_iter().find(|s| s.key == key)
    }

    /// Currently selected server snapshot (tracked read for reactive memos/effects).
    pub fn active_server(&self) -> Option<ServerEntry> {
        let key = self.selected_server_key.get()?;
        self.servers.get().into_iter().find(|s| s.key == key)
    }

    /// Currently selected VM summary (untracked).
    pub fn active_vm_untracked(&self) -> Option<VmSummary> {
        let vm_id = self.selected_vm_id.get_untracked()?;
        let server = self.active_server_untracked()?;
        server.vms.into_iter().find(|v| v.id == vm_id)
    }

    /// Currently selected VM summary (tracked).
    pub fn active_vm(&self) -> Option<VmSummary> {
        let vm_id = self.selected_vm_id.get()?;
        let server = self.active_server()?;
        server.vms.into_iter().find(|v| v.id == vm_id)
    }

    /// Filtered and sorted VMs for the active server (tracked).
    pub fn visible_vms(&self) -> Vec<VmSummary> {
        let Some(server) = self.active_server() else {
            return Vec::new();
        };
        let query = self.filter_text.get().trim().to_ascii_lowercase();
        let mut list: Vec<VmSummary> = server
            .vms
            .into_iter()
            .filter(|vm| {
                query.is_empty()
                    || vm.name.to_ascii_lowercase().contains(&query)
                    || vm.state.label().to_ascii_lowercase().contains(&query)
                    || vm.guest_os.to_ascii_lowercase().contains(&query)
            })
            .collect();

        let col = self.sort_column.get();
        let asc = self.sort_ascending.get();
        list.sort_by(|a, b| {
            let ord = match col {
                SortColumn::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                SortColumn::State => a.state.label().cmp(b.state.label()),
                SortColumn::CpuUsage => a.cpu_usage.cmp(&b.cpu_usage),
                SortColumn::AssignedMemory => a.assigned_memory_mb.cmp(&b.assigned_memory_mb),
                SortColumn::Uptime => a.uptime.cmp(&b.uptime),
                SortColumn::Status => a.status.cmp(&b.status),
                SortColumn::Version => a.configuration_version.cmp(&b.configuration_version),
                SortColumn::Generation => a.generation.cmp(&b.generation),
                SortColumn::ReplicationHealth => a
                    .replication
                    .relationship
                    .health
                    .cmp(&b.replication.relationship.health),
                SortColumn::GuestOs => a.guest_os.to_ascii_lowercase().cmp(&b.guest_os.to_ascii_lowercase()),
                SortColumn::IpAddresses => {
                    let ai = a.ip_addresses.first().map(ToString::to_string).unwrap_or_default();
                    let bi = b.ip_addresses.first().map(ToString::to_string).unwrap_or_default();
                    ai.cmp(&bi)
                }
            };
            if asc { ord } else { ord.reverse() }
        });
        list
    }

    /// Toggle sorting on `col`.
    pub fn toggle_sort(&self, col: SortColumn) {
        if self.sort_column.get_untracked() == col {
            self.sort_ascending.update(|v| *v = !*v);
        } else {
            self.sort_column.set(col);
            self.sort_ascending.set(true);
        }
    }

    /// Dispatch a VM power action for the currently selected VM.
    pub fn send_vm_power(&self, action: MachineAction) {
        if let (Some(server), Some(vm)) = (self.active_server_untracked(), self.active_vm_untracked()) {
            self.backend.send(BackendCmd::VmPower {
                server_key: server.key,
                vm_id: vm.id,
                vm_name: vm.name,
                action,
            });
        }
    }

    /// Apply a specific theme preference (`System`, `Light`, or `Dark`) and persist it.
    pub fn set_theme(&self, pref: ThemePreference) {
        self.theme_pref.set(pref);
        let variant = match pref {
            ThemePreference::System => ThemeVariant::Default,
            ThemePreference::Light => ThemeVariant::Light,
            ThemePreference::Dark => ThemeVariant::Dark,
        };
        let _ = self.scope.set_requested_theme_variant(variant);
        {
            let mut prefs = self.preferences.borrow_mut();
            prefs.theme = pref;
            let _ = prefs.save();
        }
        self.status_text.set(format!("Theme: {}", pref.label()));
    }

    /// Cycle through `System (OS Default)` → `Light` → `Dark` → `System`.
    pub fn cycle_theme(&self) {
        let next = self.theme_pref.get_untracked().cycle();
        self.set_theme(next);
    }

    pub fn set_visible_columns(&self, cols: Vec<String>) {
        self.visible_columns.set(cols.clone());
        let mut prefs = self.preferences.borrow_mut();
        prefs.visible_columns = cols;
        let _ = prefs.save();
    }

    pub fn persist_servers(&self) {
        let configs: Vec<ServerConnectionConfig> = self.servers.get_untracked().into_iter().map(|s| s.config).collect();
        let mut prefs = self.preferences.borrow_mut();
        prefs.servers = configs;
        let _ = prefs.save();
    }

    /// Process an event emitted by the background WMI Tokio worker on the UI thread.
    pub fn handle_event(&self, event: UiEvent) {
        match event {
            UiEvent::Busy(msg) => self.busy_message.set(msg),
            UiEvent::Status(msg) => self.status_text.set(msg),
            UiEvent::Error(msg) => {
                self.error_banner.set(Some(msg.clone()));
                self.status_text.set(msg);
            }
            UiEvent::ServerConnected {
                server_key,
                host_info,
                vms,
                switches,
            } => {
                let count = vms.len();
                let transport = host_info.transport_label.clone();
                let host_name = host_info.host_name.clone();
                self.servers.update(|list| {
                    if let Some(entry) = list.iter_mut().find(|s| s.key == server_key) {
                        entry.status = ServerStatus::Connected {
                            transport: transport.clone(),
                        };
                        entry.host_info = Some(host_info);
                        entry.vms = vms;
                        entry.switches = switches;
                    }
                });
                self.error_banner.set(None);
                self.status_text.set(format!(
                    "Connected to {host_name} via {transport} ({count} virtual machines)"
                ));
                if self.selected_server_key.get_untracked().as_deref() == Some(server_key.as_str()) {
                    let current_vm = self.selected_vm_id.get_untracked();
                    if let Some(vm_id) = current_vm {
                        self.select_vm(Some(vm_id));
                    }
                }
            }
            UiEvent::ServerConnectionFailed { server_key, message } => {
                self.servers.update(|list| {
                    if let Some(entry) = list.iter_mut().find(|s| s.key == server_key) {
                        entry.status = ServerStatus::Error(message.clone());
                    }
                });
                self.error_banner.set(Some(format!("Connection failed: {message}")));
                self.status_text.set(format!("Connection failed: {message}"));
            }
            UiEvent::ServerDisconnected { server_key } => {
                self.servers.update(|list| {
                    if let Some(entry) = list.iter_mut().find(|s| s.key == server_key) {
                        entry.status = ServerStatus::Disconnected;
                        entry.vms.clear();
                    }
                });
            }
            UiEvent::ServerRefreshed {
                server_key,
                host_info,
                vms,
                switches,
            } => {
                let count = vms.len();
                let host_name = host_info.host_name.clone();
                self.servers.update(|list| {
                    if let Some(entry) = list.iter_mut().find(|s| s.key == server_key) {
                        entry.host_info = Some(host_info);
                        entry.vms = vms;
                        entry.switches = switches;
                    }
                });
                self.status_text
                    .set(format!("Refreshed {host_name} ({count} virtual machines)"));
                if self.selected_server_key.get_untracked().as_deref() == Some(server_key.as_str())
                    && let Some(vm_id) = self.selected_vm_id.get_untracked()
                {
                    let still_exists = self
                        .active_server_untracked()
                        .is_some_and(|s| s.vms.iter().any(|v| v.id == vm_id));
                    if still_exists {
                        self.select_vm(Some(vm_id));
                    } else {
                        self.clear_vm_selection();
                    }
                }
            }
            UiEvent::VmDetailsLoaded {
                server_key,
                vm_id,
                checkpoints,
                memory,
                adapters,
                replication,
                thumbnail,
            } => {
                if self.selected_server_key.get_untracked().as_deref() == Some(server_key.as_str())
                    && self.selected_vm_id.get_untracked().as_deref() == Some(vm_id.as_str())
                {
                    self.checkpoints.set(checkpoints);
                    self.vm_memory.set(Some(memory));
                    self.vm_adapters.set(adapters);
                    self.vm_replication.set(Some(replication));
                    if let Some(t) = thumbnail.clone() {
                        self.thumbnail_cache.borrow_mut().insert(vm_id, t);
                    }
                    self.vm_thumbnail.set(thumbnail);
                }
            }
            UiEvent::VmConfigLoaded {
                server_key,
                config,
                switches,
            } => {
                let cb = self.dialog_handlers.borrow_mut().on_vm_config.take();
                if let Some(mut cb) = cb {
                    cb(server_key, *config, switches);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_vm_config.is_none() {
                        guard.on_vm_config = Some(cb);
                    }
                }
            }
            UiEvent::SwitchesLoaded {
                server_key,
                switches,
                physical_adapters,
                min_mac,
                max_mac,
            } => {
                let cb = self.dialog_handlers.borrow_mut().on_switches.take();
                if let Some(mut cb) = cb {
                    cb(server_key, switches, physical_adapters, min_mac, max_mac);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_switches.is_none() {
                        guard.on_switches = Some(cb);
                    }
                }
            }
            UiEvent::SwitchExtensionsLoaded { switch_id, extensions } => {
                let cb = self.dialog_handlers.borrow_mut().on_switch_extensions.take();
                if let Some(mut cb) = cb {
                    cb(switch_id, extensions);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_switch_extensions.is_none() {
                        guard.on_switch_extensions = Some(cb);
                    }
                }
            }
            UiEvent::VirtualSansLoaded {
                server_key,
                sans,
                hba_ports,
                wwnn,
                min_wwpn,
                max_wwpn,
            } => {
                let cb = self.dialog_handlers.borrow_mut().on_sans.take();
                if let Some(mut cb) = cb {
                    cb(server_key, sans, hba_ports, wwnn, min_wwpn, max_wwpn);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_sans.is_none() {
                        guard.on_sans = Some(cb);
                    }
                }
            }
            UiEvent::VhdInspected { info } => {
                let cb = self.dialog_handlers.borrow_mut().on_vhd_inspected.take();
                if let Some(mut cb) = cb {
                    cb(*info);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_vhd_inspected.is_none() {
                        guard.on_vhd_inspected = Some(cb);
                    }
                }
            }
            UiEvent::CheckpointDetailsLoaded { server_key, details } => {
                let cb = self.dialog_handlers.borrow_mut().on_checkpoint_details.take();
                if let Some(mut cb) = cb {
                    cb(server_key, *details);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_checkpoint_details.is_none() {
                        guard.on_checkpoint_details = Some(cb);
                    }
                }
            }
            UiEvent::JobsLoaded { server_key, jobs } => {
                let cb = self.dialog_handlers.borrow_mut().on_jobs.take();
                if let Some(mut cb) = cb {
                    cb(server_key, jobs);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_jobs.is_none() {
                        guard.on_jobs = Some(cb);
                    }
                }
            }
            UiEvent::EventsLoaded { server_key, events } => {
                let cb = self.dialog_handlers.borrow_mut().on_events.take();
                if let Some(mut cb) = cb {
                    cb(server_key, events);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_events.is_none() {
                        guard.on_events = Some(cb);
                    }
                }
            }
            UiEvent::VmDvdDrivesLoaded {
                server_key,
                vm_id,
                drives,
            } => {
                let cb = self.dialog_handlers.borrow_mut().on_vm_dvd_drives.take();
                if let Some(mut cb) = cb {
                    cb(server_key, vm_id, drives);
                    let mut guard = self.dialog_handlers.borrow_mut();
                    if guard.on_vm_dvd_drives.is_none() {
                        guard.on_vm_dvd_drives = Some(cb);
                    }
                }
            }
            UiEvent::VmHardDisksForDeleteLoaded {
                server_key,
                vm_id,
                vm_name,
                disk_paths,
            } => {
                let cb = self.dialog_handlers.borrow_mut().on_delete_vm_disks.take();
                if let Some(mut cb) = cb {
                    cb(server_key, vm_id, vm_name, disk_paths);
                }
            }
            UiEvent::OperationCompleted { message } => {
                self.error_banner.set(None);
                self.status_text.set(message);
            }
        }
    }
}
