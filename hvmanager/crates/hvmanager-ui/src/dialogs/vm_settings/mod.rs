//! Settings of a virtual machine, or of one of its checkpoints.

mod hardware;
mod management;
mod network;
mod replication;
mod storage;

use hvmanager_core::{
    ControllerKind, DiskDriveKind, DriveMedia, Edit, HostCertificate, HvError, NetworkAdapter, ReplicationLink,
    ReplicationMode, SettingsPage, VmSettings, VmSettingsHost,
};
use rustolonia::{AutomationProperties, Button, ComboBox, ComboBoxItem, Result, Signal, StackPanel};

pub(super) use storage::pool_list;

use super::form::Form;
use super::open_confirm_dialog;
use super::sections::{Section, SectionDialog, open_sections};
use crate::backend::Lane;
use crate::icons;
use crate::state::AppState;

struct VmDraft {
    /// Those that the host has, to know what changed.
    saved: VmSettings,
    wanted: VmSettings,
    host: VmSettingsHost,
    /// Certificates for replication, once a page asks for them.
    certificates: Option<Vec<HostCertificate>>,
    /// The section shown; `None` until the dialog is open.
    page: Option<Signal<SettingsPage>>,
    /// The sections shown before, and which of them is shown now.
    history: Vec<SettingsPage>,
    position: usize,
    new_hardware: hardware::NewHardware,
    new_drive: DiskDriveKind,
    boot_entry: usize,
}

impl VmDraft {
    fn new(settings: VmSettings, host: VmSettingsHost) -> Self {
        Self {
            saved: settings.clone(),
            wanted: settings,
            host,
            certificates: None,
            page: None,
            history: Vec::new(),
            position: 0,
            new_hardware: hardware::NewHardware::ScsiController,
            new_drive: DiskDriveKind::HardDisk,
            boot_entry: 0,
        }
    }

    fn visit(&mut self, page: &SettingsPage) {
        if self.history.get(self.position) != Some(page) {
            self.history.truncate(self.position + 1);
            self.history.push(page.clone());
            self.position = self.history.len() - 1;
        }
    }
}

type VmForm = Form<VmDraft>;

/// Which settings a dialog is about.
#[derive(Clone)]
struct Subject {
    vm_id: String,
    checkpoint_id: Option<String>,
}

/// Open the settings of a virtual machine.
pub fn open_vm_settings_dialog(state: &AppState, server_key: String, vm_id: String) {
    let subject = Subject {
        vm_id,
        checkpoint_id: None,
    };
    open(state, server_key, subject, None);
}

/// Open the settings that a checkpoint keeps.
pub fn open_checkpoint_settings_dialog(state: &AppState, server_key: String, vm_id: String, checkpoint_id: String) {
    let subject = Subject {
        vm_id,
        checkpoint_id: Some(checkpoint_id),
    };
    open(state, server_key, subject, Some(SettingsPage::Name));
}

fn open(state: &AppState, server_key: String, subject: Subject, initial: Option<SettingsPage>) {
    let key = server_key.clone();
    state.run(
        &server_key,
        Lane::Shared,
        "Reading the settings…",
        move |client| {
            Box::pin(async move {
                client
                    .vm_settings(&subject.vm_id, subject.checkpoint_id.as_deref())
                    .await
            })
        },
        move |state, result| {
            let shown = result.and_then(|(settings, host)| {
                show(state, &key, settings, host, initial).map_err(|err| HvError::InvalidInput(err.to_string()))
            });
            if let Err(err) = shown {
                state.report_error(err.to_string());
            }
        },
    );
}

fn title(settings: &VmSettings, host: &VmSettingsHost) -> String {
    let what = if settings.is_checkpoint {
        "Checkpoint"
    } else {
        "Virtual Machine"
    };
    format!("Settings of {what} {} on {}", settings.name, host.name)
}

fn show(
    state: &AppState,
    server_key: &str,
    settings: VmSettings,
    host: VmSettingsHost,
    initial: Option<SettingsPage>,
) -> Result<()> {
    let initial = initial.unwrap_or(if settings.generation == 2 {
        SettingsPage::Firmware
    } else {
        SettingsPage::Bios
    });
    let has_toolbar = !settings.is_checkpoint;
    let (form, page) = open_sections(
        state,
        server_key,
        SectionDialog {
            title: title(&settings, &host),
            size: (980.0, 720.0),
            sections,
            render,
            problem: |draft| draft.wanted.problem(&draft.saved, &draft.host),
            save,
            toolbar: has_toolbar.then_some(toolbar as fn(&VmForm, &StackPanel) -> Result<()>),
        },
        VmDraft::new(settings, host),
        initial,
    )?;
    form.draft_mut().page = Some(page);
    Ok(())
}

/// Show another section.
fn go(form: &VmForm, page: SettingsPage) {
    // Not while the draft is borrowed: the page is drawn at once.
    let signal = form.draft().page;
    if let Some(signal) = signal {
        signal.set(page);
    }
}

// ---------------------------------------------------------------------
// Saving and loading
// ---------------------------------------------------------------------

/// What a save leaves.
enum Saved {
    Done(Option<Box<(VmSettings, VmSettingsHost)>>),
    /// The host refused a change, but may have accepted others before it.
    Refused {
        saved: Box<VmSettings>,
        wanted: Box<VmSettings>,
        error: String,
    },
}

fn save(form: &VmForm, closes: bool) {
    let (mut saved, mut wanted) = {
        let draft = form.draft();
        (draft.saved.clone(), draft.wanted.clone())
    };
    if saved == wanted {
        if closes {
            form.close();
        } else {
            form.show_message("Nothing changed.");
        }
        return;
    }
    form.submit_then(
        Lane::Dedicated,
        format!("Saving the settings of {}…", saved.name),
        "The settings are saved.",
        move |client| {
            Box::pin(async move {
                if let Err(error) = client.save_vm_settings(&mut saved, &mut wanted).await {
                    return Ok(Saved::Refused {
                        saved: Box::new(saved),
                        wanted: Box::new(wanted),
                        error: error.to_string(),
                    });
                }
                if closes {
                    return Ok(Saved::Done(None));
                }
                let checkpoint = wanted.is_checkpoint.then_some(wanted.id.as_str());
                let settings = client.vm_settings(&wanted.vm_id, checkpoint).await?;
                Ok(Saved::Done(Some(Box::new(settings))))
            })
        },
        |form, result| match result {
            Saved::Done(None) => form.close(),
            Saved::Done(Some(settings)) => {
                replace(form, *settings);
                form.show_message("The settings are saved.");
            }
            Saved::Refused { saved, wanted, error } => {
                form.change(|draft| {
                    draft.saved = *saved;
                    draft.wanted = *wanted;
                });
                form.state.status_text.set(error.clone());
                form.show_error(error);
            }
        },
    );
}

/// Show settings that were read again, or those of another virtual machine.
fn replace(form: &VmForm, (settings, host): (VmSettings, VmSettingsHost)) {
    let _ = form.window.set_title(title(&settings, &host));
    // A device that was just added has another identifier now: stay on it, or on its place in the list.
    let page = form.draft().page.map(|page| page.get_untracked());
    let page = page.map(|page| same_page(&page, &form.draft().wanted, &settings));
    form.change(|draft| {
        draft.saved = settings.clone();
        draft.wanted = settings;
        draft.host = host;
    });
    if let Some(page) = page {
        go(form, page);
    }
}

/// The page in the new settings for what `page` was about in the old ones.
fn same_page(page: &SettingsPage, old: &VmSettings, new: &VmSettings) -> SettingsPage {
    let controller = |id: &str| -> Option<String> {
        let index = old.controllers.iter().position(|controller| controller.id == id)?;
        new.controllers.get(index).map(|controller| controller.id.clone())
    };
    let drive = |id: &str| -> Option<String> {
        if new.drive(id).is_some() {
            return Some(id.to_owned());
        }
        let drive = old.drive(id)?;
        let same = |other: &&hvmanager_core::Drive| other.media == drive.media && other.location == drive.location;
        new.drives.iter().find(same).map(|drive| drive.id.clone())
    };
    let adapter = |id: &str| -> Option<String> {
        if new.network_adapter(id).is_some() {
            return Some(id.to_owned());
        }
        let is_new = |adapter: &&NetworkAdapter| old.network_adapter(&adapter.id).is_none();
        new.network_adapters
            .iter()
            .find(is_new)
            .map(|adapter| adapter.id.clone())
    };
    let moved = match page {
        SettingsPage::Controller(id) => controller(id).map(SettingsPage::Controller),
        SettingsPage::Drive(id) => drive(id).map(SettingsPage::Drive),
        SettingsPage::DriveQuality(id) => drive(id).map(SettingsPage::DriveQuality),
        SettingsPage::Network(id) => adapter(id).map(SettingsPage::Network),
        SettingsPage::NetworkAcceleration(id) => adapter(id).map(SettingsPage::NetworkAcceleration),
        SettingsPage::NetworkAdvanced(id) => adapter(id).map(SettingsPage::NetworkAdvanced),
        _ => None,
    };
    moved.unwrap_or_else(|| page.clone())
}

fn read_again(form: &VmForm, subject: Subject) {
    form.load(
        "Reading the settings…",
        move |client| {
            Box::pin(async move {
                client
                    .vm_settings(&subject.vm_id, subject.checkpoint_id.as_deref())
                    .await
            })
        },
        replace,
    );
}

/// Read settings in place of the ones shown, once the user agrees to lose the changes.
fn leave_for(form: &VmForm, subject: Subject) -> Result<()> {
    let (has_changes, name) = {
        let draft = form.draft();
        (draft.saved != draft.wanted, draft.saved.name.clone())
    };
    if !has_changes {
        read_again(form, subject);
        return Ok(());
    }
    // The list shows the choice already: put it back until the user confirms it.
    form.redraw();
    let target = form.clone();
    open_confirm_dialog(
        &form.state,
        "Unsaved Changes",
        &format!("The changes to the settings of {name} are not saved. Discard them?"),
        "Discard",
        true,
        move || read_again(&target, subject.clone()),
    )
}

/// The virtual machine that the dialog is about, the sections shown before, and reading again.
fn toolbar(form: &VmForm, bar: &StackPanel) -> Result<()> {
    let (vm_id, position, count) = {
        let draft = form.draft();
        (draft.wanted.vm_id.clone(), draft.position, draft.history.len())
    };
    let servers = form.state.servers.get_untracked();
    let mut machines: Vec<(String, String)> = servers
        .iter()
        .find(|server| server.key == *form.server_key)
        .map(|server| server.vms.iter().map(|vm| (vm.name.clone(), vm.id.clone())).collect())
        .unwrap_or_default();
    machines.sort();
    let list = ComboBox::new()?;
    AutomationProperties::set_name(&list, "Virtual machine")?;
    list.set_width(300.0)?;
    for (name, _) in &machines {
        let item = ComboBoxItem::new()?;
        item.set_content(name)?;
        list.items()?.add(item)?;
    }
    let current = machines.iter().position(|(_, id)| id.eq_ignore_ascii_case(&vm_id));
    list.set_selected_index(current.and_then(|index| i32::try_from(index).ok()).unwrap_or(-1))?;
    {
        let (scope, form, source) = (form.scope().clone(), form.clone(), list.clone());
        list.on_selection_changed(&scope, move |_| {
            let index = usize::try_from(source.selected_index().unwrap_or(-1)).ok();
            if let Some((_, id)) = index.and_then(|index| machines.get(index)) {
                let subject = Subject {
                    vm_id: id.clone(),
                    checkpoint_id: None,
                };
                let _ = leave_for(&form, subject);
            }
        })?;
    }
    bar.children()?.add(&list)?;

    let button = |label: &str, is_enabled: bool, clicked: Box<dyn Fn(&VmForm)>| -> Result<()> {
        let button = Button::new()?;
        button.set_content(label)?;
        button.set_enabled(is_enabled)?;
        let (scope, form) = (form.scope().clone(), form.clone());
        button.on_click(&scope, move |()| clicked(&form))?;
        bar.children()?.add(button)
    };
    let step = |offset: isize| -> Box<dyn Fn(&VmForm)> {
        Box::new(move |form| {
            let page = {
                let mut draft = form.draft_mut();
                let Some(position) = draft.position.checked_add_signed(offset) else {
                    return;
                };
                let page = draft.history.get(position).cloned();
                if page.is_some() {
                    draft.position = position;
                }
                page
            };
            if let Some(page) = page {
                go(form, page);
            }
        })
    };
    button("< Back", position > 0, step(-1))?;
    button("Forward >", position + 1 < count, step(1))?;
    button(
        "Refresh",
        true,
        Box::new(move |form| {
            let subject = Subject {
                vm_id: vm_id.clone(),
                checkpoint_id: None,
            };
            let _ = leave_for(form, subject);
        }),
    )
}

// ---------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------

fn file_name(path: &str) -> &str {
    path.trim().rsplit(['\\', '/']).next().unwrap_or(path)
}

fn drive_summary(media: &DriveMedia, host: &VmSettingsHost) -> String {
    match media {
        DriveMedia::None => "Empty".to_owned(),
        DriveMedia::File(file) if file.trim().is_empty() => "No file chosen".to_owned(),
        DriveMedia::File(file) => file_name(file).to_owned(),
        DriveMedia::Physical(id) => host
            .disks
            .iter()
            .chain(&host.dvd_drives)
            .find(|device| device.id.eq_ignore_ascii_case(id))
            .map_or_else(|| "Drive of the server".to_owned(), |device| device.name.clone()),
    }
}

fn sections(draft: &VmDraft) -> Vec<Section<SettingsPage>> {
    use SettingsPage as Page;

    let (settings, host) = (&draft.wanted, &draft.host);
    let is_second = settings.generation == 2;
    let mut lines = vec![Section::group("Hardware")];
    if !settings.is_checkpoint {
        lines.push(Section::new(Page::AddHardware, icons::PLUS, "Add Hardware"));
    }
    lines.push(if is_second {
        let first = settings
            .boot_order
            .first()
            .map_or("No boot entry", |entry| entry.kind.label());
        Section::new(Page::Firmware, icons::CPU, "Firmware").summary(format!("Starts from: {first}"))
    } else {
        let first = settings.bios_boot_order.first().map_or("", |device| device.label());
        Section::new(Page::Bios, icons::CPU, "BIOS").summary(format!("Starts from: {first}"))
    });
    if is_second || settings.supports_encryption() {
        let security = &settings.security;
        lines.push(
            Section::new(Page::Security, icons::SHIELD, "Security").summary(if security.is_shielded {
                "Shielded"
            } else if security.has_tpm {
                "TPM"
            } else if security.encrypts_state {
                "Encrypted state"
            } else if security.has_secure_boot {
                "Secure Boot"
            } else {
                "None"
            }),
        );
    }
    let memory = &settings.memory;
    lines.push(
        Section::new(Page::Memory, icons::MEMORY, "Memory").summary(if memory.is_dynamic {
            format!("{} MB, dynamic", memory.startup_mb)
        } else {
            format!("{} MB", memory.startup_mb)
        }),
    );
    let count = settings.processor.count;
    let processors = format!("{count} virtual processor{}", if count == 1 { "" } else { "s" });
    lines.extend([
        Section::new(Page::Processor, icons::CPU, "Processor").summary(processors),
        Section::new(Page::ProcessorCompatibility, icons::CPU, "Compatibility")
            .summary(if settings.processor.is_compatible {
                "Same on other processors"
            } else {
                "All features"
            })
            .nested(1),
        Section::new(Page::Numa, icons::CPU, "NUMA").nested(1),
    ]);
    for controller in &settings.controllers {
        let icon = if controller.kind == ControllerKind::Ide {
            icons::CONTROLLER
        } else {
            icons::SAN
        };
        lines.push(Section::new(
            Page::Controller(controller.id.clone()),
            icon,
            settings.controller_name(&controller.id),
        ));
        for drive in settings.drives_of(&controller.id) {
            let icon = match drive.kind {
                DiskDriveKind::Dvd => icons::DVD,
                DiskDriveKind::KeyStorage => icons::SHIELD,
                DiskDriveKind::HardDisk | DiskDriveKind::SharedDisk => icons::DISK,
            };
            let mut line = Section::new(Page::Drive(drive.id.clone()), icon, drive.kind.label()).nested(1);
            if drive.kind != DiskDriveKind::KeyStorage {
                line = line.summary(drive_summary(&drive.media, host));
            }
            lines.push(line);
            if drive.kind == DiskDriveKind::HardDisk {
                let page = Page::DriveQuality(drive.id.clone());
                lines.push(Section::new(page, icons::SETTINGS, "Quality of Service").nested(2));
            }
        }
    }
    for adapter in &settings.network_adapters {
        network_sections(&mut lines, draft, adapter);
    }
    for adapter in &settings.fibre_channel_adapters {
        let san = host.sans.iter().find(|san| san.id == adapter.san);
        lines.push(
            Section::new(Page::FibreChannel(adapter.id.clone()), icons::SAN, &adapter.name)
                .summary(san.map_or("Not connected", |san| san.name.as_str())),
        );
    }
    if !is_second {
        for (index, port) in settings.com_ports.iter().enumerate() {
            let pipe = if port.pipe.is_empty() { "None" } else { &port.pipe };
            lines.push(Section::new(Page::ComPort(index), icons::COM_PORT, format!("COM {}", index + 1)).summary(pipe));
        }
        if !settings.floppy_drive_path.is_empty() {
            let floppy = if settings.floppy.is_empty() {
                "Empty"
            } else {
                file_name(&settings.floppy)
            };
            lines.push(Section::new(Page::Floppy, icons::SAVE, "Diskette Drive").summary(floppy));
        }
    }
    management_sections(&mut lines, settings);
    lines
}

fn network_sections(lines: &mut Vec<Section<SettingsPage>>, draft: &VmDraft, adapter: &NetworkAdapter) {
    use SettingsPage as Page;

    let id = || adapter.id.clone();
    let switch = draft.host.switches.iter().find(|switch| switch.id == adapter.switch);
    lines.push(
        Section::new(Page::Network(id()), icons::NETWORK, &adapter.name).summary(match switch {
            Some(switch) => switch.name.as_str(),
            None if !adapter.pool.is_empty() => adapter.pool.as_str(),
            None if adapter.switch.is_empty() => "Not connected",
            None => "The virtual switch is missing",
        }),
    );
    if !adapter.is_legacy {
        let page = Page::NetworkAcceleration(id());
        lines.push(Section::new(page, icons::SETTINGS, "Hardware Acceleration").nested(1));
    }
    lines.push(Section::new(Page::NetworkAdvanced(id()), icons::SETTINGS, "Advanced Features").nested(1));
    let mode = draft.saved.replication.as_ref().map(|details| details.info.mode);
    if !adapter.is_legacy && mode.is_some_and(|mode| mode != ReplicationMode::None) {
        lines.push(Section::new(Page::NetworkFailover(id()), icons::SETTINGS, "Failover TCP/IP").nested(1));
    }
    if mode.is_some_and(ReplicationMode::is_replica) {
        lines.push(Section::new(Page::NetworkTestFailover(id()), icons::SETTINGS, "Test Failover").nested(1));
    }
}

fn management_sections(lines: &mut Vec<Section<SettingsPage>>, settings: &VmSettings) {
    use SettingsPage as Page;

    let offered = settings
        .integration_services
        .iter()
        .filter(|service| service.enabled)
        .count();
    let all = settings.integration_services.len();
    lines.extend([
        Section::group("Management"),
        Section::new(Page::Name, icons::RENAME, "Name").summary(&settings.name),
        Section::new(Page::IntegrationServices, icons::SETTINGS, "Integration Services").summary(match offered {
            0 => "None offered",
            count if count == all => "All offered",
            _ => "Some offered",
        }),
        Section::new(Page::Checkpoints, icons::CHECKPOINT, "Checkpoints").summary(settings.checkpoint_policy.label()),
        Section::new(Page::SmartPaging, icons::DISK, "Smart Paging").summary(&settings.smart_paging_folder),
        Section::new(Page::StartAction, icons::PLAY, "Automatic Start").summary(settings.start_action.label()),
        Section::new(Page::StopAction, icons::STOP, "Automatic Stop").summary(settings.stop_action.label()),
    ]);
    let Some(details) = &settings.replication else {
        return;
    };
    if matches!(details.info.mode, ReplicationMode::None | ReplicationMode::TestReplica) {
        return;
    }
    let mut link = |link: ReplicationLink, title: &str, server: &str| {
        lines.push(Section::new(Page::Replication(link), icons::REFRESH, title).summary(server));
        lines.push(Section::new(Page::RecoveryPoints(link), icons::CHECKPOINT, "Recovery Points").nested(1));
        if link == ReplicationLink::Primary {
            lines.push(Section::new(Page::ReplicatedDisks, icons::DISK, "Virtual Hard Disks").nested(1));
        }
        lines.push(Section::new(Page::Resynchronization(link), icons::REFRESH, "Resynchronization").nested(1));
    };
    link(ReplicationLink::Primary, "Replication", details.info.mode.label());
    if let Some(extended) = &details.extended_settings {
        link(
            ReplicationLink::Extended,
            "Extended Replication",
            &extended.replica_server,
        );
    }
}

fn render(form: &VmForm, page: &SettingsPage) -> Result<()> {
    use SettingsPage as Page;

    form.draft_mut().visit(page);
    match page {
        Page::AddHardware => hardware::add_hardware(form),
        Page::Bios => hardware::bios(form),
        Page::Firmware => hardware::firmware(form),
        Page::Security => hardware::security(form),
        Page::Memory => hardware::memory(form),
        Page::Processor => hardware::processor(form),
        Page::ProcessorCompatibility => hardware::processor_compatibility(form),
        Page::Numa => hardware::numa(form),
        Page::Controller(id) => storage::controller(form, id),
        Page::Drive(id) => storage::drive(form, id),
        Page::DriveQuality(id) => storage::quality(form, id),
        Page::Floppy => storage::floppy(form),
        Page::Network(id) => network::adapter(form, id),
        Page::NetworkAcceleration(id) => network::acceleration(form, id),
        Page::NetworkAdvanced(id) => network::advanced(form, id),
        Page::NetworkFailover(id) => network::failover(form, id),
        Page::NetworkTestFailover(id) => network::test_failover(form, id),
        Page::FibreChannel(id) => network::fibre_channel(form, id),
        Page::ComPort(index) => hardware::com_port(form, *index),
        Page::Name => management::name(form),
        Page::IntegrationServices => management::integration_services(form),
        Page::Checkpoints => management::checkpoints(form),
        Page::SmartPaging => management::smart_paging(form),
        Page::StartAction => management::start_action(form),
        Page::StopAction => management::stop_action(form),
        Page::Replication(link) => replication::connection(form, *link),
        Page::ReplicatedDisks => replication::disks(form),
        Page::RecoveryPoints(link) => replication::recovery_points(form, *link),
        Page::Resynchronization(link) => replication::resynchronization(form, *link),
    }
}

/// The title of a page. What follows cannot be used when the state does not allow `edit`.
fn begin(form: &VmForm, title: &str, edit: Edit) -> Result<()> {
    form.title(title)?;
    let reason = why_not(&form.draft().wanted, edit);
    if let Some(reason) = &reason {
        form.note(reason)?;
    }
    form.set_editable(reason.is_none());
    Ok(())
}

fn why_not(settings: &VmSettings, edit: Edit) -> Option<String> {
    if settings.allows(edit) {
        return None;
    }
    Some(if settings.is_checkpoint {
        "A checkpoint keeps these settings as they were.".to_owned()
    } else if edit == Edit::CheckpointFolder {
        "The folder cannot change while the virtual machine has checkpoints.".to_owned()
    } else {
        format!(
            "Some of this cannot change in the state of the virtual machine: {}.",
            settings.state.label()
        )
    })
}

fn small(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}
