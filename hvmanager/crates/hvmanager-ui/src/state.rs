//! The state of the application, shared by the main window and the dialogs.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::time::Duration;

use hvmanager_core::{
    AppPreferences, CheckpointDetails, CheckpointNode, HostInfo, HyperVClient, ServerConnectionConfig, ThemePreference,
    VmDetails, VmState, VmSummary,
};
use rustolonia::{AppScope, Signal};
use tracing::warn;

use crate::backend::{BackendHandle, ClientFuture, HostContent, Lane, read_host};
use crate::vm_list::VmColumn;

/// How soon a host is read again while something changes on it.
const SHORT_INTERVAL: Duration = Duration::from_secs(2);
/// How many lines the error banner keeps.
const ERROR_LINES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerStatus {
    Disconnected,
    Connecting,
    Connected {
        transport: String,
    },
    /// The connection could not be made: it is tried again only when the user asks, because a wrong password that is
    /// sent again and again locks the account.
    Failed(String),
    /// The connection worked, then stopped to.
    Lost(String),
}

impl ServerStatus {
    pub const fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }
}

/// A Hyper-V host of the list at the left.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerEntry {
    pub key: String,
    pub config: ServerConnectionConfig,
    pub status: ServerStatus,
    pub host_info: Option<HostInfo>,
    pub vms: Vec<VmSummary>,
    /// Whether the main window shows it: not when only a console uses it.
    pub is_listed: bool,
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
            is_listed: true,
        }
    }

    /// Whether the service that runs the virtual machines does.
    pub fn is_service_running(&self) -> bool {
        self.host_info.as_ref().is_none_or(|info| info.vmms_running)
    }

    /// The virtual machines with these identifiers that are still there.
    pub fn machines(&self, ids: &[String]) -> Vec<VmSummary> {
        let is_wanted = |vm: &&VmSummary| ids.contains(&vm.id);
        self.vms.iter().filter(is_wanted).cloned().collect()
    }
}

/// What the details pane is about.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    server_key: String,
    vm_id: String,
    checkpoint_id: Option<String>,
}

/// `Clone` is cheap and gives the same state.
#[derive(Clone)]
pub struct AppState {
    pub scope: AppScope,
    pub backend: BackendHandle,

    pub servers: Signal<Vec<ServerEntry>>,
    pub selected_server_key: Signal<Option<String>>,

    pub filter_text: Signal<String>,
    pub sort_column: Signal<VmColumn>,
    pub sorts_descending: Signal<bool>,
    pub columns: Signal<Vec<VmColumn>>,
    /// Those that the user changed, in thousandths of the width of an average column.
    pub column_widths: Signal<BTreeMap<String, u32>>,
    pub is_refreshing_itself: Signal<bool>,

    pub selected_vm_ids: Signal<Vec<String>>,
    /// `None` also when the virtual machine as it is now is selected in the tree of checkpoints.
    pub selected_checkpoint_id: Signal<Option<String>>,
    /// Of the selected virtual machine, when there is exactly one.
    pub details: Signal<Option<VmDetails>>,
    pub checkpoint_details: Signal<Option<CheckpointDetails>>,
    /// The virtual machines whose guests were asked to shut down and have not yet.
    pub shutting_down: Signal<BTreeSet<String>>,

    pub status_text: Signal<String>,
    /// Operations started with [`AppState::run`] that have not finished, with their number.
    pub activities: Signal<Vec<(u64, String)>>,
    next_activity: Rc<Cell<u64>>,
    pub error_banner: Signal<Option<String>>,
    pub theme_pref: Signal<ThemePreference>,

    /// Kept in step with the file.
    pub preferences: Rc<RefCell<AppPreferences>>,
    /// The details read last of each virtual machine, to show until new ones are there.
    known_details: Rc<RefCell<HashMap<String, VmDetails>>>,
    /// The hosts that are being read, and whether they must be read once more after that.
    refreshes: Rc<RefCell<HashMap<String, bool>>>,
    /// The same for the details.
    details_read: Rc<Cell<DetailsRead>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum DetailsRead {
    #[default]
    Idle,
    Running,
    /// Running, for something that is not shown anymore or that changed.
    Outdated,
}

/// What did not change is not drawn again: that would close menus and lose the scroll position.
pub fn set_changed<T: Clone + PartialEq + 'static>(signal: Signal<T>, value: T) {
    if signal.get_untracked() != value {
        signal.set(value);
    }
}

impl AppState {
    pub fn new(scope: &AppScope, backend: BackendHandle, prefs: AppPreferences) -> Self {
        let servers: Vec<ServerEntry> = prefs.servers.iter().cloned().map(ServerEntry::new).collect();
        let selected = servers.first().map(|server| server.key.clone());
        Self {
            scope: scope.clone(),
            backend,
            servers: scope.signal(servers),
            selected_server_key: scope.signal(selected),
            filter_text: scope.signal(String::new()),
            sort_column: scope.signal(VmColumn::from_key(&prefs.sort_column).unwrap_or(VmColumn::Name)),
            sorts_descending: scope.signal(prefs.sorts_descending),
            columns: scope.signal(VmColumn::from_keys(&prefs.visible_columns)),
            column_widths: scope.signal(prefs.column_widths.clone()),
            is_refreshing_itself: scope.signal(prefs.refresh_interval_secs > 0),
            selected_vm_ids: scope.signal(Vec::new()),
            selected_checkpoint_id: scope.signal(None),
            details: scope.signal(None),
            checkpoint_details: scope.signal(None),
            shutting_down: scope.signal(BTreeSet::new()),
            status_text: scope.signal("Ready".to_owned()),
            activities: scope.signal(Vec::new()),
            next_activity: Rc::default(),
            error_banner: scope.signal(None),
            theme_pref: scope.signal(prefs.theme),
            preferences: Rc::new(RefCell::new(prefs)),
            known_details: Rc::default(),
            refreshes: Rc::default(),
            details_read: Rc::default(),
        }
    }

    // ---------------------------------------------------------------------
    // Servers
    // ---------------------------------------------------------------------

    /// Connect the saved servers that need no password.
    pub fn connect_initial_servers(&self) {
        for mut entry in self.servers.get_untracked() {
            crate::credentials::complete(&mut entry.config);
            if entry.config.use_current_user || !entry.config.password.is_empty() {
                let key = self.put_server(entry.config, true);
                self.connect_server(&key);
            }
        }
    }

    /// Add a server to the list, or change how it is connected to, and select it.
    pub fn add_and_connect_server(&self, config: ServerConnectionConfig) {
        let key = self.put_server(config, true);
        self.select_server(&key);
        self.save_servers();
        self.connect_server(&key);
    }

    /// Returns its key.
    fn put_server(&self, config: ServerConnectionConfig, is_listed: bool) -> String {
        let entry = ServerEntry::new(config);
        let key = entry.key.clone();
        self.servers
            .update(|list| match list.iter_mut().find(|server| server.key == key) {
                Some(existing) => {
                    existing.config = entry.config;
                    existing.is_listed |= is_listed;
                }
                None => list.push(ServerEntry { is_listed, ..entry }),
            });
        key
    }

    /// Connect to a server for a console only. Returns its key; `done` gets why it failed.
    pub fn connect_for_console(
        &self,
        config: ServerConnectionConfig,
        done: impl FnOnce(&Self, Result<(), String>) + 'static,
    ) -> String {
        let key = self.put_server(config, false);
        self.connect_server_then(&key, done);
        key
    }

    pub fn remove_server(&self, server_key: &str) {
        self.backend.disconnect(server_key);
        self.servers
            .update(|list| list.retain(|server| server.key != server_key));
        if self.selected_server_key.get_untracked().as_deref() == Some(server_key) {
            let next = self.servers.get_untracked().first().map(|server| server.key.clone());
            self.selected_server_key.set(next);
            self.select_vms(Vec::new());
        }
        self.save_servers();
    }

    pub fn select_server(&self, server_key: &str) {
        if self.selected_server_key.get_untracked().as_deref() != Some(server_key) {
            self.selected_server_key.set(Some(server_key.to_owned()));
            self.select_vms(Vec::new());
        }
    }

    pub fn connect_server(&self, server_key: &str) {
        self.connect_server_then(server_key, |state, result| {
            if let Err(err) = result {
                state.report_error(err);
            }
        });
    }

    fn connect_server_then(&self, server_key: &str, done: impl FnOnce(&Self, Result<(), String>) + 'static) {
        let Some(server) = self.server(server_key) else { return };
        if server.status == ServerStatus::Connecting {
            return;
        }
        self.update_server(server_key, |server| server.status = ServerStatus::Connecting);
        let label = server.config.label().to_owned();
        let connected = self.backend.connect(server_key, server.config);
        let activity = self.begin_activity(format!("Connecting to {label}…"));
        let (state, key) = (self.clone(), server_key.to_owned());
        let waiting = self.scope.spawn_local(async move {
            let result = connected.await;
            state.end_activity(activity);
            match result {
                Ok(Ok(content)) => {
                    let count = content.vms.len();
                    state.update_server(&key, |server| {
                        server.status = ServerStatus::Connected {
                            transport: content.info.transport_label.clone(),
                        };
                        // At once, for who looks for a virtual machine on a connected server.
                        server.vms.clone_from(&content.vms);
                    });
                    state.show_content(&key, content);
                    state
                        .status_text
                        .set(format!("Connected to {label}: {count} virtual machines."));
                    done(&state, Ok(()));
                }
                Ok(Err(err)) => {
                    state.update_server(&key, |server| server.status = ServerStatus::Failed(err.to_string()));
                    done(&state, Err(format!("Cannot connect to {label}: {err}")));
                }
                // The application is closing.
                Err(_) => {}
            }
        });
        if let Err(err) = waiting {
            self.report_error(format!("Cannot follow the connection: {err}"));
        }
    }

    /// What the timer does: read the server again, without trying again what the user has to fix.
    pub fn refresh_on_timer(&self) {
        if !self.is_refreshing_itself.get_untracked() {
            return;
        }
        if let Some(server) = self.active_server_untracked() {
            match server.status {
                ServerStatus::Connected { .. } => self.refresh_server(&server.key),
                ServerStatus::Lost(_) => self.connect_server(&server.key),
                _ => {}
            }
        }
    }

    /// Read the virtual machines of a host again.
    pub fn refresh_server(&self, server_key: &str) {
        if let Some(is_outdated) = self.refreshes.borrow_mut().get_mut(server_key) {
            *is_outdated = true;
            return;
        }
        self.refreshes.borrow_mut().insert(server_key.to_owned(), false);
        let key = server_key.to_owned();
        self.run_quietly(
            server_key,
            |client| Box::pin(read_host(client)),
            move |state, result| {
                let is_outdated = state.refreshes.borrow_mut().remove(&key).unwrap_or_default();
                match result {
                    Ok(content) => {
                        let changes = content.vms.iter().any(is_changing);
                        state.show_content(&key, content);
                        if changes && !is_outdated {
                            state.refresh_soon(&key);
                        }
                    }
                    // It may have been removed or connected again meanwhile.
                    Err(_) if !state.is_connected(&key) => {}
                    Err(err) => {
                        state.update_server(&key, |server| {
                            server.status = ServerStatus::Lost(err.to_string());
                            server.vms.clear();
                        });
                        state.report_error(format!("Cannot read the virtual machines: {err}"));
                    }
                }
                if is_outdated && state.is_connected(&key) {
                    state.refresh_server(&key);
                }
            },
        );
    }

    fn refresh_soon(&self, server_key: &str) {
        let (state, key) = (self.clone(), server_key.to_owned());
        let _ = self.scope.spawn_local(async move {
            let _ = state.scope.delay_async(SHORT_INTERVAL).await;
            if state.is_connected(&key) {
                state.refresh_server(&key);
            }
        });
    }

    fn show_content(&self, server_key: &str, content: HostContent) {
        self.update_server(server_key, |server| {
            server.host_info = Some(content.info);
            server.vms = content.vms;
        });
        if self.selected_server_key.get_untracked().as_deref() != Some(server_key) {
            return;
        }
        let selected = self.selected_vm_ids.get_untracked();
        let left = self.selected_vms_untracked();
        if left.len() < selected.len() {
            self.select_vms(left.into_iter().map(|vm| vm.id).collect());
        } else {
            self.load_details();
        }
    }

    fn update_server(&self, server_key: &str, change: impl FnOnce(&mut ServerEntry)) {
        let mut servers = self.servers.get_untracked();
        if let Some(server) = servers.iter_mut().find(|server| server.key == server_key) {
            change(server);
        }
        set_changed(self.servers, servers);
    }

    pub fn server(&self, server_key: &str) -> Option<ServerEntry> {
        let mut servers = self.servers.get_untracked().into_iter();
        servers.find(|server| server.key == server_key)
    }

    fn is_connected(&self, server_key: &str) -> bool {
        self.server(server_key)
            .is_some_and(|server| server.status.is_connected())
    }

    /// The selected server. Tracked.
    pub fn active_server(&self) -> Option<ServerEntry> {
        let key = self.selected_server_key.get()?;
        self.servers.get().into_iter().find(|server| server.key == key)
    }

    pub fn active_server_untracked(&self) -> Option<ServerEntry> {
        self.server(&self.selected_server_key.get_untracked()?)
    }

    fn save_servers(&self) {
        let servers = self.servers.get_untracked().into_iter();
        let listed = servers.filter(|server| server.is_listed);
        let servers = listed.map(|server| server.config).collect();
        self.change_preferences(|preferences| preferences.servers = servers);
    }

    // ---------------------------------------------------------------------
    // Selection
    // ---------------------------------------------------------------------

    pub fn select_vms(&self, mut ids: Vec<String>) {
        // The same selection in a list that is sorted in another way.
        ids.sort();
        if self.selected_vm_ids.get_untracked() == ids {
            return;
        }
        self.selected_checkpoint_id.set(None);
        self.checkpoint_details.set(None);
        let known = match ids.as_slice() {
            [id] => self.known_details.borrow().get(id).cloned(),
            _ => None,
        };
        set_changed(self.details, known);
        self.selected_vm_ids.set(ids);
        self.load_details();
    }

    /// `None` is the virtual machine as it is now.
    pub fn select_checkpoint(&self, id: Option<String>) {
        if self.selected_checkpoint_id.get_untracked() != id {
            self.checkpoint_details.set(None);
            self.selected_checkpoint_id.set(id);
            self.load_details();
        }
    }

    /// Tracked.
    pub fn selected_vms(&self) -> Vec<VmSummary> {
        let ids = self.selected_vm_ids.get();
        self.active_server()
            .map(|server| server.machines(&ids))
            .unwrap_or_default()
    }

    fn selected_vms_untracked(&self) -> Vec<VmSummary> {
        let ids = self.selected_vm_ids.get_untracked();
        self.active_server_untracked()
            .map(|server| server.machines(&ids))
            .unwrap_or_default()
    }

    /// The selected virtual machine when there is exactly one. Tracked.
    pub fn selected_vm(&self) -> Option<VmSummary> {
        let mut vms = self.selected_vms();
        if vms.len() == 1 { vms.pop() } else { None }
    }

    /// The selected checkpoint. Tracked.
    pub fn selected_checkpoint(&self) -> Option<CheckpointNode> {
        let id = self.selected_checkpoint_id.get()?;
        let checkpoints = self.details.get()?.checkpoints;
        checkpoints.into_iter().find(|checkpoint| checkpoint.id == id)
    }

    fn shown(&self) -> Option<Shown> {
        let server = self.active_server_untracked()?;
        let ids = self.selected_vm_ids.get_untracked();
        let [vm_id] = ids.as_slice() else { return None };
        server.status.is_connected().then(|| Shown {
            server_key: server.key,
            vm_id: vm_id.clone(),
            checkpoint_id: self.selected_checkpoint_id.get_untracked(),
        })
    }

    /// Read what the details pane shows.
    fn load_details(&self) {
        let Some(shown) = self.shown() else { return };
        if self.details_read.get() != DetailsRead::Idle {
            self.details_read.set(DetailsRead::Outdated);
            return;
        }
        self.details_read.set(DetailsRead::Running);
        let asked = shown.clone();
        self.run_quietly(
            &shown.server_key.clone(),
            move |client| {
                Box::pin(async move {
                    let details = client.vm_details(&asked.vm_id).await?;
                    let is_there = |id: &&String| details.checkpoints.iter().any(|checkpoint| checkpoint.id == **id);
                    let checkpoint = match asked.checkpoint_id.as_ref().filter(is_there) {
                        Some(id) => Some(client.checkpoint_details(&asked.vm_id, id).await?),
                        None => None,
                    };
                    Ok((details, checkpoint))
                })
            },
            move |state, result| {
                let is_outdated = state.details_read.replace(DetailsRead::Idle) == DetailsRead::Outdated;
                match result {
                    Ok((details, checkpoint)) => state.show_details(&shown, details, checkpoint),
                    // A virtual machine that was deleted meanwhile, for example: the next refresh tells.
                    Err(err) => warn!(%err, "Cannot read the details of a virtual machine"),
                }
                if is_outdated {
                    state.load_details();
                }
            },
        );
    }

    fn show_details(&self, asked: &Shown, details: VmDetails, checkpoint: Option<CheckpointDetails>) {
        self.known_details
            .borrow_mut()
            .insert(details.vm_id.clone(), details.clone());
        let now = self.shown();
        if now.as_ref().is_some_and(|now| now.vm_id == asked.vm_id) {
            set_changed(self.details, Some(details));
        }
        if now.as_ref() == Some(asked) {
            if checkpoint.is_none() && asked.checkpoint_id.is_some() {
                // It was deleted.
                self.select_checkpoint(None);
            } else {
                set_changed(self.checkpoint_details, checkpoint);
            }
        }
    }

    /// The virtual machines of the list, filtered and sorted. Tracked.
    pub fn visible_vms(&self) -> Vec<VmSummary> {
        let Some(server) = self.active_server() else {
            return Vec::new();
        };
        let wanted = self.filter_text.get().trim().to_lowercase();
        let is_wanted = |vm: &VmSummary| {
            let addresses = vm.ip_addresses.iter().map(ToString::to_string);
            let texts = [vm.name.clone(), vm.state_label(), vm.guest_os.clone(), vm.notes.clone()];
            let mut texts = texts.into_iter().chain(addresses);
            wanted.is_empty() || texts.any(|text| text.to_lowercase().contains(&wanted))
        };
        let mut vms: Vec<VmSummary> = server.vms.into_iter().filter(is_wanted).collect();
        let (column, descends) = (self.sort_column.get(), self.sorts_descending.get());
        vms.sort_by(|a, b| {
            let order = column.compare(a, b);
            let order = if descends { order.reverse() } else { order };
            order.then_with(|| VmColumn::Name.compare(a, b))
        });
        vms
    }

    /// Sort by this column, or the other way when the list already is.
    pub fn sort_by(&self, column: VmColumn) {
        let descends = self.sort_column.get_untracked() == column && !self.sorts_descending.get_untracked();
        set_changed(self.sort_column, column);
        set_changed(self.sorts_descending, descends);
        self.change_preferences(|preferences| {
            column.key().clone_into(&mut preferences.sort_column);
            preferences.sorts_descending = descends;
        });
    }

    pub fn set_columns(&self, columns: Vec<VmColumn>) {
        let keys = columns.iter().map(|column| column.key().to_owned()).collect();
        self.columns.set(columns);
        self.change_preferences(|preferences| preferences.visible_columns = keys);
    }

    pub fn set_column_widths(&self, widths: BTreeMap<String, u32>) {
        // Those of the columns that are not shown stay.
        let mut all = self.column_widths.get_untracked();
        all.extend(widths);
        set_changed(self.column_widths, all.clone());
        self.change_preferences(|preferences| preferences.column_widths = all);
    }

    // ---------------------------------------------------------------------
    // Operations
    // ---------------------------------------------------------------------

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
        let activity = self.begin_activity(label.into());
        self.start(server_key, lane, work, move |state, result| {
            state.end_activity(activity);
            done(state, result);
        });
    }

    /// As [`Self::run`] on the shared connection, for what the application does by itself.
    pub fn run_quietly<T, W>(
        &self,
        server_key: &str,
        work: W,
        done: impl FnOnce(&Self, hvmanager_core::Result<T>) + 'static,
    ) where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, T> + Send + 'static,
    {
        self.start(server_key, Lane::Shared, work, done);
    }

    fn start<T, W>(
        &self,
        server_key: &str,
        lane: Lane,
        work: W,
        done: impl FnOnce(&Self, hvmanager_core::Result<T>) + 'static,
    ) where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, T> + Send + 'static,
    {
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        self.backend.run(
            server_key,
            lane,
            Box::new(move |client| {
                Box::pin(async move {
                    let result = match client {
                        Ok(client) => work(client).await,
                        Err(err) => Err(err),
                    };
                    // The window that asked may be gone.
                    let _ = result_tx.send(result);
                })
            }),
        );
        let state = self.clone();
        let waiting = self.scope.spawn_local(async move {
            // An error means that the runtime stopped: the application is closing.
            if let Ok(result) = result_rx.await {
                done(&state, result);
            }
        });
        if let Err(err) = waiting {
            self.report_error(format!("Cannot follow the operation: {err}"));
        }
    }

    fn begin_activity(&self, label: String) -> u64 {
        let id = self.next_activity.get();
        self.next_activity.set(id + 1);
        self.activities.update(|list| list.push((id, label)));
        id
    }

    fn end_activity(&self, id: u64) {
        self.activities.update(|list| list.retain(|(other, _)| *other != id));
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
        let done = done.into();
        self.follow_operation(server_key, lane, label, work, |state, result| match result {
            Ok(()) => state.status_text.set(done),
            Err((what, err)) => state.report_error(format!("{what}: {err}")),
        });
    }

    /// As [`Self::run`], with the host read again while the operation runs and after it. An error comes with the label.
    pub fn follow_operation<T, W>(
        &self,
        server_key: &str,
        lane: Lane,
        label: impl Into<String>,
        work: W,
        done: impl FnOnce(&Self, Result<T, (String, hvmanager_core::HvError)>) + 'static,
    ) where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, T> + Send + 'static,
    {
        let (key, label) = (server_key.to_owned(), label.into());
        let what = label.trim_end_matches('…').to_owned();
        self.run(server_key, lane, label, work, move |state, result| {
            done(state, result.map_err(|err| (what, err)));
            state.refresh_server(&key);
        });
        if lane == Lane::Dedicated {
            self.refresh_soon(server_key);
        }
    }

    /// Put text on the clipboard.
    pub fn copy_text(
        &self,
        window: &rustolonia::Window,
        text: String,
        done: impl FnOnce(rustolonia::Result<()>) + 'static,
    ) {
        let written = self
            .scope
            .clipboard_write(window, &rustolonia::ClipboardData::text(text));
        let _ = self.scope.spawn_local(async move {
            done(match written {
                Ok(operation) => operation.await,
                Err(err) => Err(err),
            });
        });
    }

    /// Show an error until the user dismisses it, under those that are shown already.
    pub fn report_error(&self, message: impl Into<String>) {
        let message = message.into();
        warn!("{message}");
        let shown = self.error_banner.get_untracked().unwrap_or_default();
        set_changed(self.error_banner, Some(add_error(&shown, &message)));
        self.status_text.set(message);
    }

    /// Show why a window could not be opened.
    pub fn report_failure<T>(&self, result: rustolonia::Result<T>) {
        if let Err(err) = result {
            self.report_error(format!("Cannot open the window: {err}"));
        }
    }

    // ---------------------------------------------------------------------
    // Preferences
    // ---------------------------------------------------------------------

    pub fn change_preferences(&self, change: impl FnOnce(&mut AppPreferences)) {
        let saved = {
            let mut preferences = self.preferences.borrow_mut();
            change(&mut preferences);
            preferences.save()
        };
        if let Err(err) = saved {
            self.report_error(format!("Cannot save the preferences: {err}"));
        }
    }

    pub fn set_theme(&self, theme: ThemePreference) {
        self.theme_pref.set(theme);
        let _ = self.scope.set_requested_theme_variant(crate::theme::variant_of(theme));
        self.change_preferences(|preferences| preferences.theme = theme);
    }
}

/// Whether the host is at work on a virtual machine, so that it will look different soon.
fn is_changing(vm: &VmSummary) -> bool {
    use VmState as S;
    let is_settled = matches!(
        vm.state,
        S::Unknown | S::Running | S::Off | S::Saved | S::Paused | S::FastSaved | S::Hibernated
    );
    vm.task.is_some() || !is_settled
}

fn add_error(shown: &str, message: &str) -> String {
    let others = shown.lines().filter(|line| *line != message);
    let mut lines: Vec<&str> = others.chain(message.lines()).collect();
    lines.drain(..lines.len().saturating_sub(ERROR_LINES));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_add_up_without_repeating_themselves() {
        assert_eq!(add_error("", "one"), "one");
        assert_eq!(add_error("one\ntwo", "one"), "two\none");
        let many = (0..9).fold(String::new(), |shown, number| add_error(&shown, &number.to_string()));
        assert_eq!(many, "5\n6\n7\n8");
    }
}
