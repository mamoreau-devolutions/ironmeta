//! What can be done with the selection. The menu bar, the toolbar, the context menus and the Actions pane all show the
//! commands that this module lists, and run them here.

use hvmanager_core::{
    CheckpointAction, CheckpointNode, CheckpointTaken, HvError, HyperVClient, Question, ReplicationAction, VmAction,
    VmState, VmSummary,
};
use rustolonia::Color;

use crate::backend::{ClientFuture, Lane};
use crate::console;
use crate::dialogs::new_vhd_wizard::NewDiskUse;
use crate::dialogs::{self, Answer, open_prompt_dialog, open_question};
use crate::icons;
use crate::state::{AppState, ServerEntry};
use crate::theme;

/// The reason that guests log for a shutdown or a restart.
const SHUTDOWN_REASON: &str = "Requested in Hyper-V Manager";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerAction {
    Connect,
    Refresh,
    QuickCreate,
    NewMachine,
    NewDisk,
    NewFloppy,
    Import,
    Settings,
    Switches,
    Sans,
    EditDisk,
    InspectDisk,
    Jobs,
    Events,
    StartService,
    StopService,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Server(ServerAction),
    Vm(VmAction),
    Replication(ReplicationAction),
    Checkpoint(CheckpointAction),
}

/// What commands act on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    pub server_key: String,
    pub vm_ids: Vec<String>,
    pub checkpoint: Option<CheckpointNode>,
}

impl Target {
    pub fn server(server_key: &str) -> Self {
        Self {
            server_key: server_key.to_owned(),
            ..Self::default()
        }
    }

    pub fn vm(server_key: &str, vm_id: &str) -> Self {
        Self {
            server_key: server_key.to_owned(),
            vm_ids: vec![vm_id.to_owned()],
            checkpoint: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Command {
    pub act: Act,
    pub label: &'static str,
    pub icon: &'static str,
    pub tint: Option<Color>,
    /// Menus have a separator between commands of different groups.
    pub group: u8,
}

/// The commands for one thing, with its name.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Section {
    pub title: String,
    pub target: Target,
    pub commands: Vec<Command>,
}

impl ServerAction {
    const ALL: [Self; 17] = [
        Self::Connect,
        Self::Refresh,
        Self::QuickCreate,
        Self::NewMachine,
        Self::NewDisk,
        Self::NewFloppy,
        Self::Import,
        Self::Settings,
        Self::Switches,
        Self::Sans,
        Self::EditDisk,
        Self::InspectDisk,
        Self::Jobs,
        Self::Events,
        Self::StartService,
        Self::StopService,
        Self::Remove,
    ];

    fn is_offered(self, server: &ServerEntry) -> bool {
        let is_connected = server.status.is_connected();
        let is_running = server.is_service_running();
        match self {
            Self::Connect => !is_connected,
            Self::Refresh | Self::Events => is_connected,
            Self::StartService => is_connected && !is_running,
            Self::Remove => true,
            _ => is_connected && is_running,
        }
    }

    const fn command(self) -> Command {
        let (group, label, icon, tint) = match self {
            Self::Connect => (0, "Connect", icons::SERVER, Some(theme::ACCENT)),
            Self::Refresh => (0, "Refresh", icons::REFRESH, None),
            Self::QuickCreate => (1, "Quick Create…", icons::PLUS, Some(theme::ACCENT)),
            Self::NewMachine => (1, "New Virtual Machine…", icons::PLUS, Some(theme::ACCENT)),
            Self::NewDisk => (1, "New Hard Disk…", icons::DISK, None),
            Self::NewFloppy => (1, "New Floppy Disk…", icons::DISK, None),
            Self::Import => (1, "Import Virtual Machine…", icons::IMPORT, None),
            Self::Settings => (2, "Hyper-V Settings…", icons::SETTINGS, None),
            Self::Switches => (2, "Virtual Switch Manager…", icons::SWITCH, None),
            Self::Sans => (2, "Virtual SAN Manager…", icons::SAN, None),
            Self::EditDisk => (3, "Edit Disk…", icons::DISK, None),
            Self::InspectDisk => (3, "Inspect Disk…", icons::INSPECT, None),
            Self::Jobs => (4, "Jobs…", icons::REFRESH, None),
            Self::Events => (4, "Event Logs…", icons::INSPECT, None),
            Self::StartService => (5, "Start Service", icons::PLAY, Some(theme::SUCCESS)),
            Self::StopService => (5, "Stop Service", icons::STOP, None),
            Self::Remove => (5, "Remove Server", icons::DELETE, Some(theme::DANGER)),
        };
        Command {
            act: Act::Server(self),
            label,
            icon,
            tint,
            group,
        }
    }
}

const fn vm_command(action: VmAction) -> Command {
    use VmAction as A;
    let (label, icon, tint) = match action {
        A::Connect => ("Connect…", icons::CONNECT_CONSOLE, Some(theme::ACCENT)),
        A::EditSession => ("Edit Session Settings…", icons::ENHANCED, None),
        A::Settings => ("Settings…", icons::SETTINGS, None),
        A::Upgrade => ("Upgrade Configuration Version…", icons::UPGRADE, None),
        A::Start => ("Start", icons::PLAY, Some(theme::SUCCESS)),
        A::TurnOff => ("Turn Off", icons::STOP, Some(theme::DANGER)),
        A::ShutDown => ("Shut Down", icons::POWER, None),
        A::Restart => ("Restart", icons::REFRESH, None),
        A::Save => ("Save", icons::SAVE, None),
        A::Pause => ("Pause", icons::PAUSE, Some(theme::WARNING)),
        A::Resume => ("Resume", icons::PLAY, Some(theme::SUCCESS)),
        A::Reset => ("Reset", icons::RESET, Some(theme::DANGER)),
        A::Checkpoint => ("Checkpoint", icons::CHECKPOINT, None),
        A::Revert => ("Revert", icons::REVERT, Some(theme::WARNING)),
        A::Move => ("Move…", icons::SWITCH, None),
        A::Export => ("Export…", icons::EXPORT, None),
        A::Rename => ("Rename…", icons::RENAME, None),
        A::Delete => ("Delete…", icons::DELETE, Some(theme::DANGER)),
        A::DeleteSavedState => ("Delete Saved State", icons::DELETE, Some(theme::DANGER)),
        A::CancelTask => ("Cancel Task", icons::STOP, Some(theme::DANGER)),
    };
    Command {
        act: Act::Vm(action),
        label,
        icon,
        tint,
        group: action.group(),
    }
}

const fn checkpoint_command(action: CheckpointAction) -> Command {
    use CheckpointAction as A;
    let (group, label, icon, tint) = match action {
        A::Settings => (0, "Settings…", icons::SETTINGS, None),
        A::Apply => (1, "Apply…", icons::REVERT, Some(theme::WARNING)),
        A::Export => (2, "Export…", icons::EXPORT, None),
        A::Rename => (2, "Rename…", icons::RENAME, None),
        A::Delete => (3, "Delete Checkpoint…", icons::DELETE, Some(theme::DANGER)),
        A::DeleteSubtree => (3, "Delete Checkpoint Subtree…", icons::DELETE, Some(theme::DANGER)),
    };
    Command {
        act: Act::Checkpoint(action),
        label,
        icon,
        tint,
        group,
    }
}

pub fn server_section(server: &ServerEntry) -> Section {
    let offered = ServerAction::ALL.into_iter().filter(|action| action.is_offered(server));
    Section {
        title: server.config.label().to_owned(),
        target: Target::server(&server.key),
        commands: offered.map(ServerAction::command).collect(),
    }
}

/// The commands for the selected virtual machines of the list. Tracked.
pub fn vm_section(state: &AppState) -> Option<Section> {
    let server_key = state.selected_server_key.get()?;
    let vms = state.selected_vms();
    let is_leaving = state.shutting_down.get();
    let title = match vms.as_slice() {
        [] => return None,
        [vm] => vm.name.clone(),
        several => format!("{} virtual machines", several.len()),
    };
    let mut actions = VmAction::for_selection(&vms);
    // The settings that were not saved are asked for at each connection anyway.
    let has_session = |vm: &VmSummary| state.preferences.borrow().sessions.contains_key(&vm.id);
    if !vms.iter().all(has_session) {
        actions.retain(|action| *action != VmAction::EditSession);
    }
    if vms.iter().all(|vm| is_leaving.contains(&vm.id)) {
        actions.retain(|action| *action != VmAction::ShutDown);
    }
    let mut commands: Vec<Command> = actions.into_iter().map(vm_command).collect();
    if let [vm] = vms.as_slice() {
        commands.extend(replication_commands(vm));
    }
    Some(Section {
        title,
        target: Target {
            server_key,
            vm_ids: vms.into_iter().map(|vm| vm.id).collect(),
            checkpoint: None,
        },
        commands,
    })
}

fn replication_commands(vm: &VmSummary) -> Vec<Command> {
    if !vm.is_healthy() {
        return Vec::new();
    }
    let actions = vm.replication.available_actions(vm.state.is_paused());
    let command = |action: ReplicationAction| Command {
        act: Act::Replication(action),
        label: action.label(),
        icon: icons::SERVER,
        tint: None,
        group: u8::MAX,
    };
    actions.into_iter().map(command).collect()
}

/// The commands for the selected checkpoint. Tracked.
pub fn checkpoint_section(state: &AppState) -> Option<Section> {
    let server_key = state.selected_server_key.get()?;
    let vm = state.selected_vm()?;
    let checkpoint = state.selected_checkpoint()?;
    let is_offered = |action: &CheckpointAction| vm.allows_for(&checkpoint, *action);
    let actions = CheckpointAction::ALL.into_iter().filter(is_offered);
    Some(Section {
        title: checkpoint.name.clone(),
        commands: actions.map(checkpoint_command).collect(),
        target: Target {
            server_key,
            vm_ids: vec![vm.id],
            checkpoint: Some(checkpoint),
        },
    })
}

/// Do what a command says, after the questions that it needs.
pub fn run(state: &AppState, target: &Target, act: Act) {
    let Some(server) = state.server(&target.server_key) else {
        return;
    };
    let vms = server.machines(&target.vm_ids);
    match (act, vms.as_slice()) {
        (Act::Server(action), _) => run_on_server(state, &server, action),
        (Act::Vm(action), _) => run_on_machines(state, &server, action, vms),
        (Act::Replication(action), [vm]) => {
            state.report_failure(dialogs::open_replication_action(state, &server.key, vm, action));
        }
        (Act::Checkpoint(action), [vm]) => {
            if let Some(checkpoint) = &target.checkpoint {
                run_on_checkpoint(state, &server.key, vm, checkpoint, action);
            }
        }
        // It was deleted meanwhile.
        (Act::Replication(_) | Act::Checkpoint(_), _) => {}
    }
}

/// Run an action on one virtual machine, as the console does.
pub fn run_on_machine(state: &AppState, server_key: &str, vm_id: &str, action: VmAction) {
    run(state, &Target::vm(server_key, vm_id), Act::Vm(action));
}

fn run_on_server(state: &AppState, server: &ServerEntry, action: ServerAction) {
    use ServerAction as A;
    let key = server.key.as_str();
    match action {
        A::Connect => {
            let config = &server.config;
            if config.use_current_user || !config.password.is_empty() {
                state.connect_server(key);
            } else {
                // Passwords are not saved.
                state.report_failure(dialogs::open_connect_server_dialog(state, Some(config)));
            }
        }
        A::Refresh => state.refresh_server(key),
        A::QuickCreate => state.report_failure(dialogs::open_quick_create_dialog(state, key)),
        A::NewMachine => state.report_failure(dialogs::open_new_vm_wizard(state, key)),
        A::NewDisk => state.report_failure(dialogs::open_new_vhd_wizard(state, key, NewDiskUse::Any, |_| {})),
        A::NewFloppy => state.report_failure(dialogs::open_new_floppy_dialog(state, key)),
        A::Import => state.report_failure(dialogs::open_import_vm_wizard(state, key)),
        A::Settings => dialogs::open_host_settings_dialog(state, key.to_owned()),
        A::Switches => dialogs::open_switch_manager_dialog(state, key.to_owned()),
        A::Sans => dialogs::open_san_manager_dialog(state, key.to_owned()),
        A::EditDisk => state.report_failure(dialogs::open_edit_vhd_wizard(state, key, "")),
        A::InspectDisk => state.report_failure(dialogs::open_inspect_vhd_dialog(state, key, "")),
        A::Jobs => state.report_failure(dialogs::open_jobs_dialog(state, key)),
        A::Events => state.report_failure(dialogs::open_events_dialog(state, key)),
        A::StartService => set_service_running(state, key, true),
        A::StopService => {
            let text = format!(
                "Stop the Virtual Machine Management service of {}? Its virtual machines go on, but nobody can manage them until the service runs again.",
                server.config.label()
            );
            let key = key.to_owned();
            state.confirm(Question::StopService, "Stop Service", &text, move |state| {
                set_service_running(state, &key, false);
            });
        }
        A::Remove => state.remove_server(key),
    }
}

fn set_service_running(state: &AppState, server_key: &str, runs: bool) {
    let (label, done) = if runs {
        ("Starting the service…", "The service runs.")
    } else {
        ("Stopping the service…", "The service is stopped.")
    };
    state.run_operation(server_key, Lane::Shared, label, done, move |client| {
        Box::pin(async move { client.set_vmms_service_running(runs).await })
    });
}

// ---------------------------------------------------------------------------
// Virtual machines
// ---------------------------------------------------------------------------

/// An operation on the virtual machine with the identifier that it gets.
type Work = for<'a> fn(&'a mut HyperVClient, String) -> ClientFuture<'a, ()>;

fn run_on_machines(state: &AppState, server: &ServerEntry, action: VmAction, mut vms: Vec<VmSummary>) {
    use VmAction as A;
    // Of several, only those in the right state.
    vms.retain(|vm| vm.allows(action));
    let Some(first) = vms.first().cloned() else { return };
    let key = server.key.clone();
    let names = names_of(&vms);
    match action {
        A::Connect => {
            for vm in vms {
                state.report_failure(console::open(state, &key, &vm.id, console::Opening::default()));
            }
        }
        A::EditSession => {
            let opening = console::Opening {
                edits_options: true,
                ..console::Opening::default()
            };
            state.report_failure(console::open(state, &key, &first.id, opening));
        }
        A::Settings => {
            for vm in vms {
                dialogs::open_vm_settings_dialog(state, key.clone(), vm.id);
            }
        }
        A::Upgrade => {
            let mut text = format!(
                "Upgrade the configuration of {names} from version {} to the newest one of this host? It cannot be undone, and older hosts will not run the virtual machine anymore.",
                first.configuration_version
            );
            if first.has_saved_state {
                text.push_str(
                    " Its saved state, and the memory that its checkpoints hold, are deleted: what programs had not written to the disks is lost.",
                );
            }
            state.confirm(Question::Upgrade, "Upgrade", &text, move |state| {
                on_each(state, &key, &vms, "Upgrading", |client, id| {
                    Box::pin(async move { client.vm_upgrade_version(&id).await })
                });
            });
        }
        A::Start => start(state, &key, vms),
        A::TurnOff => {
            let text = format!(
                "Turn off {names}? This is like pulling the power cord: what programs did not write to the disks is lost."
            );
            state.confirm(Question::TurnOff, "Turn Off", &text, move |state| {
                on_each(state, &key, &vms, "Turning off", |client, id| {
                    Box::pin(async move { client.vm_turn_off(&id).await })
                });
            });
        }
        A::ShutDown => {
            let text = format!("Shut down {names}?");
            state.confirm(Question::ShutDown, "Shut Down", &text, move |state| {
                for vm in vms {
                    shut_down(state, &key, vm, false);
                }
            });
        }
        A::Restart => {
            let text = format!("Restart the operating system of {names}?");
            state.confirm(Question::ShutDown, "Restart", &text, move |state| {
                for vm in vms {
                    restart(state, &key, vm, false);
                }
            });
        }
        A::Save => on_each(state, &key, &vms, "Saving", |client, id| {
            Box::pin(async move { client.vm_power_action(&id, hvmanager_core::MachineAction::Save).await })
        }),
        A::Pause => on_each(state, &key, &vms, "Pausing", |client, id| {
            Box::pin(async move { client.vm_power_action(&id, hvmanager_core::MachineAction::Pause).await })
        }),
        A::Resume => on_each(state, &key, &vms, "Resuming", |client, id| {
            Box::pin(async move { client.vm_power_action(&id, hvmanager_core::MachineAction::Start).await })
        }),
        A::Reset => {
            let text = format!(
                "Reset {names}? This is like pressing the reset button: what programs did not write to the disks is lost."
            );
            state.confirm(Question::Reset, "Reset", &text, move |state| {
                on_each(state, &key, &vms, "Resetting", |client, id| {
                    Box::pin(async move { client.vm_power_action(&id, hvmanager_core::MachineAction::Reset).await })
                });
            });
        }
        A::Checkpoint => {
            for vm in vms {
                take_checkpoint(state, &key, &vm, None);
            }
        }
        A::Revert => {
            let text = match &first.current_checkpoint {
                Some(checkpoint) => format!(
                    "Bring {names} back to the checkpoint \u{201c}{}\u{201d}? Everything that changed since is lost.",
                    checkpoint.name
                ),
                None => format!("Bring {names} back to its last checkpoint? Everything that changed since is lost."),
            };
            state.confirm(Question::Revert, "Revert", &text, move |state| {
                on_each(state, &key, &vms, "Reverting", |client, id| {
                    Box::pin(async move { client.revert_to_current_checkpoint(&id).await })
                });
            });
        }
        A::Move => state.report_failure(dialogs::open_move_vm_wizard(state, &key, &first.id, &first.name)),
        A::Export => state.report_failure(dialogs::open_export_vms_dialog(state, &key, &vms)),
        A::Rename => rename(state, key, first),
        A::Delete => {
            let text = format!("Delete {names}, with its checkpoints? The virtual hard disks stay on the host.");
            state.confirm(Question::DeleteMachine, "Delete", &text, move |state| {
                on_each(state, &key, &vms, "Deleting", |client, id| {
                    Box::pin(async move { client.vm_delete(&id).await })
                });
            });
        }
        A::DeleteSavedState => {
            let text = format!(
                "Delete the saved state of {names}? It will start as after a power failure: what programs did not write to the disks is lost."
            );
            state.confirm(Question::DeleteSavedState, "Delete Saved State", &text, move |state| {
                on_each(state, &key, &vms, "Deleting the saved state of", |client, id| {
                    Box::pin(async move { client.vm_delete_saved_state(&id).await })
                });
            });
        }
        A::CancelTask => {
            if let Some(task) = first.task {
                let label = format!("Cancelling: {}, {}…", first.name, task.name);
                let done = "The task is being cancelled.";
                state.run_operation(&key, Lane::Shared, label, done, move |client| {
                    Box::pin(async move { client.cancel_job(&task.path).await })
                });
            }
        }
    }
}

fn names_of(vms: &[VmSummary]) -> String {
    const SHOWN: usize = 5;

    let names: Vec<&str> = vms.iter().map(|vm| vm.name.as_str()).collect();
    match names.as_slice() {
        [] => String::new(),
        [only] => format!("\u{201c}{only}\u{201d}"),
        several if several.len() > SHOWN => format!("the {} virtual machines", several.len()),
        several => several.join(", "),
    }
}

/// Run an operation on each virtual machine, all at the same time.
fn on_each(state: &AppState, server_key: &str, vms: &[VmSummary], doing: &str, work: Work) {
    for vm in vms {
        let id = vm.id.clone();
        let label = format!("{doing} {}…", vm.name);
        let done = format!("{doing} {}: done.", vm.name);
        state.run_operation(server_key, Lane::Dedicated, label, done, move |client| work(client, id));
    }
}

fn start(state: &AppState, server_key: &str, vms: Vec<VmSummary>) {
    const CONTINUE: Work = |client, id| Box::pin(async move { client.vm_start(&id, false).await });
    const REVERT: Work = |client, id| Box::pin(async move { client.vm_start(&id, true).await });

    if let [vm] = vms.as_slice()
        && let Some(checkpoint) = &vm.current_checkpoint
        && checkpoint.is_automatic
        && vm.state == VmState::Off
    {
        // The checkpoint of its last start is still there: it did not stop in the normal way.
        let text = format!(
            "{} still has the checkpoint of its last start, \u{201c}{}\u{201d}. Start it as it is now, or as it was at that time? In the second case, everything that changed since is lost.",
            vm.name, checkpoint.name
        );
        let answer = |label, work: Work| {
            let (key, vms) = (server_key.to_owned(), vms.clone());
            Answer::new(label, move |state| on_each(state, &key, &vms, "Starting", work))
        };
        let answers = vec![answer("Start As It Is", CONTINUE), answer("Revert and Start", REVERT)];
        state.report_failure(open_question(state, "Start", &text, None, answers));
        return;
    }
    on_each(state, server_key, &vms, "Starting", CONTINUE);
}

fn shut_down(state: &AppState, server_key: &str, vm: VmSummary, is_forced: bool) {
    let key = server_key.to_owned();
    let id = vm.id.clone();
    state.shutting_down.update(|ids| {
        ids.insert(vm.id.clone());
    });
    state.follow_operation(
        server_key,
        Lane::Dedicated,
        format!("Shutting down {}…", vm.name),
        move |client| Box::pin(async move { client.vm_shut_down(&id, is_forced, SHUTDOWN_REASON).await }),
        move |state, result| {
            state.shutting_down.update(|ids| {
                ids.remove(&vm.id);
            });
            match result {
                Ok(()) => state.status_text.set(format!("{} is shut down.", vm.name)),
                Err((what, err)) => force_if_locked(state, &what, &err, &vm.name.clone(), move |state| {
                    shut_down(state, &key, vm, true);
                }),
            }
        },
    );
}

fn restart(state: &AppState, server_key: &str, vm: VmSummary, is_forced: bool) {
    let key = server_key.to_owned();
    let id = vm.id.clone();
    state.follow_operation(
        server_key,
        Lane::Dedicated,
        format!("Restarting {}…", vm.name),
        move |client| Box::pin(async move { client.vm_restart_guest(&id, is_forced, SHUTDOWN_REASON).await }),
        move |state, result| match result {
            Ok(()) => state.status_text.set(format!("{} restarts.", vm.name)),
            Err((what, err)) => force_if_locked(state, &what, &err, &vm.name.clone(), move |state| {
                restart(state, &key, vm, true);
            }),
        },
    );
}

/// A guest does not stop by itself while someone is signed in with a locked screen: offer to force it.
fn force_if_locked(state: &AppState, what: &str, err: &HvError, name: &str, then: impl FnOnce(&AppState) + 'static) {
    if err.is_guest_locked() {
        let text = format!(
            "Someone is signed in to {name}, with the screen locked. Stop it anyway? What programs did not save is lost."
        );
        state.confirm(Question::ForceShutDown, "Stop Anyway", &text, then);
    } else {
        state.report_error(format!("{what}: {err}"));
    }
}

/// Take a checkpoint, with the name that the host gives when there is none.
pub fn take_checkpoint(state: &AppState, server_key: &str, vm: &VmSummary, name: Option<String>) {
    let id = vm.id.clone();
    let vm_name = vm.name.clone();
    state.follow_operation(
        server_key,
        Lane::Dedicated,
        format!("Taking a checkpoint of {vm_name}…"),
        move |client| Box::pin(async move { client.create_checkpoint(&id, name.as_deref()).await }),
        move |state, result| match result {
            Ok((checkpoint, taken)) => {
                state.status_text.set(format!("Checkpoint taken: {}.", checkpoint.name));
                match taken {
                    CheckpointTaken::Normal => {}
                    CheckpointTaken::Production => state.inform(
                        Question::ProductionCheckpoint,
                        "Checkpoint",
                        &format!(
                            "The checkpoint of {vm_name} is a production one: its disks are as in a backup, without what was running in the memory."
                        ),
                    ),
                    CheckpointTaken::StandardInstead => state.inform(
                        Question::StandardCheckpoint,
                        "Checkpoint",
                        &format!(
                            "The guest of {vm_name} could not prepare its disks for a production checkpoint, so a standard one was taken, with the memory."
                        ),
                    ),
                }
            }
            Err((what, err)) => state.report_error(format!("{what}: {err}")),
        },
    );
}

fn rename(state: &AppState, key: String, vm: VmSummary) {
    let this = state.clone();
    let name = vm.name.clone();
    let shown = open_prompt_dialog(
        state,
        "Rename Virtual Machine",
        "New name:",
        &name,
        "Rename",
        move |new| {
            let id = vm.id.clone();
            let (label, done) = (format!("Renaming {}…", vm.name), format!("{} is now {new}.", vm.name));
            this.run_operation(&key, Lane::Shared, label, done, move |client| {
                Box::pin(async move { client.vm_rename(&id, &new).await })
            });
        },
    );
    state.report_failure(shown);
}

// ---------------------------------------------------------------------------
// Checkpoints
// ---------------------------------------------------------------------------

fn run_on_checkpoint(
    state: &AppState,
    server_key: &str,
    vm: &VmSummary,
    checkpoint: &CheckpointNode,
    action: CheckpointAction,
) {
    use CheckpointAction as A;
    if !vm.allows_for(checkpoint, action) {
        return;
    }
    let key = server_key.to_owned();
    let (vm_id, id, name) = (vm.id.clone(), checkpoint.id.clone(), checkpoint.name.clone());
    match action {
        A::Settings => dialogs::open_checkpoint_settings_dialog(state, key, vm_id, id),
        A::Apply => apply(state, key, vm, checkpoint),
        A::Export => {
            let shown = dialogs::open_export_checkpoint_dialog(state, server_key, vm, checkpoint);
            state.report_failure(shown);
        }
        A::Rename => {
            let this = state.clone();
            let old = name.clone();
            let shown = open_prompt_dialog(state, "Rename Checkpoint", "New name:", &name, "Rename", move |new| {
                let (vm_id, id) = (vm_id.clone(), id.clone());
                let (label, done) = (format!("Renaming {old}…"), format!("{old} is now {new}."));
                this.run_operation(&key, Lane::Shared, label, done, move |client| {
                    Box::pin(async move { client.rename_checkpoint(&vm_id, &id, &new).await })
                });
            });
            state.report_failure(shown);
        }
        A::Delete | A::DeleteSubtree => {
            let with_children = action == A::DeleteSubtree;
            let (question, text) = if with_children {
                (
                    Question::DeleteCheckpointSubtree,
                    format!("Delete the checkpoint \u{201c}{name}\u{201d} and all those below it?"),
                )
            } else {
                (
                    Question::DeleteCheckpoint,
                    format!("Delete the checkpoint \u{201c}{name}\u{201d}?"),
                )
            };
            state.confirm(question, "Delete", &text, move |state| {
                let (label, done) = (format!("Deleting {name}…"), format!("{name} is deleted."));
                state.run_operation(&key, Lane::Dedicated, label, done, move |client| {
                    Box::pin(async move { client.delete_checkpoint(&vm_id, &id, with_children).await })
                });
            });
        }
    }
}

/// Applies a checkpoint, and takes another one before when told so.
type Apply = Box<dyn FnOnce(&AppState, bool)>;

fn apply(state: &AppState, server_key: String, vm: &VmSummary, checkpoint: &CheckpointNode) {
    let can_take = vm.can_take_checkpoint();
    let (vm_id, id, name) = (vm.id.clone(), checkpoint.id.clone(), checkpoint.name.clone());
    let run = move |state: &AppState, takes_checkpoint: bool| {
        let (label, done) = (format!("Applying {name}…"), format!("{name} is applied."));
        state.run_operation(&server_key, Lane::Dedicated, label, done, move |client| {
            Box::pin(async move { client.apply_checkpoint(&vm_id, &id, takes_checkpoint).await })
        });
    };
    if !state.asks(Question::ApplyCheckpoint) {
        let takes = state.preferences.borrow().takes_checkpoint_before_apply;
        return run(state, takes && can_take);
    }
    let text = format!(
        "Bring {} back to the checkpoint \u{201c}{}\u{201d}? What it is now is lost, unless another checkpoint is taken first.",
        vm.name, checkpoint.name
    );
    let answer = |label, takes_checkpoint: bool, run: Apply| {
        Answer::new(label, move |state| {
            // For when the question is hidden.
            state.change_preferences(|preferences| preferences.takes_checkpoint_before_apply = takes_checkpoint);
            run(state, takes_checkpoint);
        })
    };
    let mut answers = Vec::new();
    if can_take {
        answers.push(answer("Take Checkpoint and Apply", true, Box::new(run.clone())));
    }
    answers.push(answer("Apply", false, Box::new(run)));
    let shown = open_question(
        state,
        "Apply Checkpoint",
        &text,
        Some(Question::ApplyCheckpoint),
        answers,
    );
    state.report_failure(shown);
}

#[cfg(test)]
mod tests {
    use hvmanager_core::{HostInfo, ServerConnectionConfig};

    use super::*;
    use crate::state::ServerStatus;

    fn labels(server: &ServerEntry) -> Vec<&'static str> {
        server_section(server)
            .commands
            .iter()
            .map(|command| command.label)
            .collect()
    }

    #[test]
    fn a_host_offers_what_it_can_do_now() {
        let mut server = ServerEntry::new(ServerConnectionConfig::local());
        assert_eq!(labels(&server), ["Connect", "Remove Server"]);
        server.status = ServerStatus::Connected {
            transport: String::new(),
        };
        assert!(labels(&server).contains(&"Stop Service"));
        server.host_info = Some(HostInfo {
            vmms_running: false,
            ..HostInfo::default()
        });
        assert_eq!(
            labels(&server),
            ["Refresh", "Event Logs…", "Start Service", "Remove Server"]
        );
    }

    #[test]
    fn questions_name_a_few_machines() {
        let vms = |count: usize| {
            let named = |number: usize| VmSummary {
                name: format!("vm{number}"),
                ..VmSummary::default()
            };
            (0..count).map(named).collect::<Vec<_>>()
        };
        assert_eq!(names_of(&vms(1)), "\u{201c}vm0\u{201d}");
        assert_eq!(names_of(&vms(2)), "vm0, vm1");
        assert_eq!(names_of(&vms(9)), "the 9 virtual machines");
    }
}
