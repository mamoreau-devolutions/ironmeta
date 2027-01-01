//! Quick Create: a virtual machine from an installation image or a virtual hard disk, on one page.

use hvmanager_core::{QuickCreateSpec, SecureBootSetup, VirtualSwitchType, VmSettingsHost};
use rustolonia::Result;

use super::browse::PathKind;
use super::form::{Dialog, Form, Page, open_dialog};
use super::{open_switch_manager_dialog, open_vm_settings_dialog};
use crate::backend::Lane;
use crate::state::AppState;
use crate::vm_console::open_vm_console_by_id;

const SOURCES: PathKind = PathKind::Open(&["iso", "vhdx", "vhd"]);
/// The switch that Windows makes for itself, which gives access to the network of the host.
const DEFAULT_SWITCH: &str = "C08CB7B8-9B3C-408E-8E30-5E16A3AEB444";
/// The template for systems whose loader Microsoft signed for others, such as Linux distributions.
const OTHER_SYSTEMS_TEMPLATE: &str = "272E7447-90A4-4563-A4B9-8E4AB00526CE";
const MAX_NAME_LENGTH: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guest {
    Windows,
    /// Secure Boot with the certificate for other systems.
    Linux,
    Unsigned,
}

struct QuickDraft {
    host: VmSettingsHost,
    name: String,
    source: String,
    guest: Guest,
    switch: Option<String>,
    shows_more: bool,
    generation: u8,
    memory_mb: u64,
    processors: u32,
    disk_size_gb: u64,
}

impl QuickDraft {
    fn new(host: VmSettingsHost) -> Self {
        let switches = &host.switches;
        let switch = switches
            .iter()
            .find(|switch| switch.id.eq_ignore_ascii_case(DEFAULT_SWITCH))
            .or_else(|| {
                let mut switches = switches.iter();
                switches.find(|switch| switch.switch_type == VirtualSwitchType::External)
            })
            .or(switches.first())
            .map(|switch| switch.id.clone());
        let (smallest, largest) = host.memory_range_mb;
        Self {
            name: "New Virtual Machine".to_owned(),
            source: String::new(),
            guest: Guest::Windows,
            switch,
            shows_more: false,
            generation: 2,
            memory_mb: 4096.clamp(smallest, largest.max(smallest)),
            processors: (host.logical_processors / 2).max(1),
            disk_size_gb: 127,
            host,
        }
    }

    fn spec(&self) -> QuickCreateSpec {
        QuickCreateSpec {
            name: self.name.trim().to_owned(),
            generation: self.generation,
            processors: Some(self.processors),
            startup_memory_mb: self.memory_mb,
            switch_id: self.switch.clone(),
            source: self.source.trim().to_owned(),
            disk_size_gb: self.disk_size_gb,
            secure_boot: match self.guest {
                Guest::Windows => SecureBootSetup::Default,
                Guest::Linux => SecureBootSetup::Template(OTHER_SYSTEMS_TEMPLATE.to_owned()),
                Guest::Unsigned => SecureBootSetup::Off,
            },
        }
    }
}

/// Read what the host offers, then open the dialog.
pub fn open_quick_create_dialog(state: &AppState, server_key: &str) -> Result<()> {
    let key = server_key.to_owned();
    state.run(
        server_key,
        Lane::Shared,
        "Reading what the server offers…",
        |client| Box::pin(async move { client.vm_settings_host().await }),
        move |state, result| match result {
            Ok(host) => {
                if let Err(err) = show(state, &key, host) {
                    state.report_error(err.to_string());
                }
            }
            Err(err) => state.report_error(err.to_string()),
        },
    );
    Ok(())
}

fn show(state: &AppState, server_key: &str, host: VmSettingsHost) -> Result<()> {
    let dialog = Dialog {
        title: format!("Quick Create — {}", host.name),
        size: (680.0, 640.0),
        accept: "Create Virtual Machine",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Quick Create", render).checked(problem)],
        submit: create,
    };
    open_dialog(state, server_key, dialog, QuickDraft::new(host))?;
    Ok(())
}

fn problem(draft: &QuickDraft) -> Option<String> {
    let source = draft.source.trim().to_ascii_lowercase();
    let problem = if draft.name.trim().is_empty() {
        "Enter the name of the virtual machine."
    } else if draft.name.trim().chars().count() > MAX_NAME_LENGTH {
        "The name is too long."
    } else if !source.is_empty() && ![".iso", ".vhdx", ".vhd"].iter().any(|end| source.ends_with(end)) {
        "The installation source is an image (.iso) or a virtual hard disk (.vhdx, .vhd)."
    } else {
        return None;
    };
    Some(problem.to_owned())
}

fn render(form: &Form<QuickDraft>) -> Result<()> {
    let (name, source, guest, generation, shows_more) = {
        let draft = form.draft();
        (
            draft.name.clone(),
            draft.source.clone(),
            draft.guest,
            draft.generation,
            draft.shows_more,
        )
    };
    form.title("Quick Create")?;
    form.text("Name:", &name, |draft, value| draft.name = value)?;
    form.path("Installation source:", &source, SOURCES, |draft, value| {
        draft.source = value
    })?;
    form.note("An image to install from (.iso), or a virtual hard disk that holds a system (.vhdx, .vhd): it is copied, and stays as it is.")?;
    if generation == 2 {
        form.heading("Operating system")?;
        form.choices(
            &[
                (Guest::Windows, "Windows: Secure Boot for Windows"),
                (Guest::Linux, "Linux or another signed system: Secure Boot for them"),
                (Guest::Unsigned, "A system that is not signed: no Secure Boot"),
            ],
            &guest,
            |draft, value| draft.guest = value,
        )?;
    }
    network(form)?;
    form.toggle("More options", shows_more, |draft, value| draft.shows_more = value)?;
    if shows_more {
        more_options(form)?;
    }
    Ok(())
}

fn network(form: &Form<QuickDraft>) -> Result<()> {
    let (switches, current) = {
        let draft = form.draft();
        (draft.host.switches.clone(), draft.switch.clone())
    };
    form.heading("Network")?;
    if switches.is_empty() {
        form.note("The server has no virtual switch: the virtual machine would have no network.")?;
        return form.buttons(vec![
            (
                "Virtual Switch Manager…",
                Box::new(|form| open_switch_manager_dialog(&form.state, form.server_key.to_string())),
            ),
            (
                "Look Again",
                Box::new(|form| {
                    form.load(
                        "Reading what the server offers…",
                        |client| Box::pin(async move { client.vm_settings_host().await }),
                        |form, host| {
                            form.change(|draft| {
                                let switch = QuickDraft::new(host.clone()).switch;
                                draft.host = host;
                                draft.switch = switch;
                            });
                        },
                    );
                }),
            ),
        ]);
    }
    let mut names = vec!["Not connected".to_owned()];
    names.extend(switches.iter().map(|switch| switch.name.clone()));
    let selected = switches
        .iter()
        .position(|switch| Some(&switch.id) == current.as_ref())
        .map_or(0, |index| index + 1);
    form.select("Virtual switch:", &names, Some(selected), move |form, index| {
        let switch = index.checked_sub(1).and_then(|index| switches.get(index));
        form.draft_mut().switch = switch.map(|switch| switch.id.clone());
    })?;
    Ok(())
}

fn more_options(form: &Form<QuickDraft>) -> Result<()> {
    let (generation, memory, range, processors, most_processors, disk) = {
        let draft = form.draft();
        (
            draft.generation,
            draft.memory_mb,
            draft.host.memory_range_mb,
            draft.processors,
            draft.host.logical_processors.max(1),
            draft.disk_size_gb,
        )
    };
    form.choices(
        &[(2, "Generation 2"), (1, "Generation 1")],
        &generation,
        |draft, value| {
            draft.generation = value;
        },
    )?;
    form.number("Memory at startup (MB):", memory, range.0..=range.1, |draft, value| {
        draft.memory_mb = value;
    })?;
    form.number(
        "Virtual processors:",
        u64::from(processors),
        1..=u64::from(most_processors),
        |draft, value| draft.processors = u32::try_from(value).unwrap_or(1),
    )?;
    form.number("Size of a new disk (GB):", disk, 1..=64 * 1024, |draft, value| {
        draft.disk_size_gb = value;
    })?;
    Ok(())
}

/// A virtual machine that was just created.
struct Created {
    id: String,
    name: String,
}

fn show_created(form: &Form<QuickDraft>, created: Created) -> Result<()> {
    let dialog = Dialog {
        title: "Quick Create".to_owned(),
        size: (560.0, 280.0),
        accept: "Close",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Created", created_page)],
        submit: Form::close,
    };
    open_dialog(&form.state, &form.server_key, dialog, created)?;
    Ok(())
}

fn created_page(form: &Form<Created>) -> Result<()> {
    let name = form.draft().name.clone();
    form.title("The virtual machine is created")?;
    form.paragraph(&format!(
        "{name} is ready. Connect to it to start it and to install its operating system."
    ))?;
    form.buttons(vec![
        (
            "Connect…",
            Box::new(|form| {
                let id = form.draft().id.clone();
                open_vm_console_by_id(&form.state, &form.server_key, id);
                form.close();
            }),
        ),
        (
            "Edit Settings…",
            Box::new(|form| {
                let id = form.draft().id.clone();
                open_vm_settings_dialog(&form.state, form.server_key.to_string(), id);
                form.close();
            }),
        ),
    ])
}

fn create(form: &Form<QuickDraft>) {
    let spec = form.draft().spec();
    let name = spec.name.clone();
    form.submit_then(
        Lane::Dedicated,
        format!("Creating {name}…"),
        format!("Created {name}."),
        move |client| Box::pin(async move { client.quick_create_vm(&spec).await }),
        |form, id| {
            form.state.select_vm(Some(id.clone()));
            let name = form.draft().name.trim().to_owned();
            if let Err(err) = show_created(form, Created { id, name }) {
                form.state.report_error(err.to_string());
            }
            form.close();
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use hvmanager_core::VirtualSwitchInfo;

    #[test]
    fn the_default_switch_is_chosen_first() {
        let switch = |id: &str, switch_type| VirtualSwitchInfo {
            id: id.to_owned(),
            switch_type,
            ..Default::default()
        };
        let mut host = VmSettingsHost {
            memory_range_mb: (32, 65536),
            switches: vec![
                switch("a", VirtualSwitchType::Internal),
                switch("b", VirtualSwitchType::External),
            ],
            ..Default::default()
        };
        assert_eq!(QuickDraft::new(host.clone()).switch.as_deref(), Some("b"));
        host.switches.push(switch(
            &DEFAULT_SWITCH.to_ascii_lowercase(),
            VirtualSwitchType::Internal,
        ));
        assert_eq!(QuickDraft::new(host).switch, Some(DEFAULT_SWITCH.to_ascii_lowercase()));
    }
}
