//! Virtual SAN Manager: the virtual Fibre Channel SANs of a host, and the World Wide Names that it gives.

use hvmanager_core::{FibreChannelHostPort, SanProblem, SanSettings, VirtualSan};
use rustolonia::{Result, Signal};

use super::form::Form;
use super::open_confirm_dialog;
use super::sections::{Section, SectionDialog, open_sections};
use crate::backend::Lane;
use crate::icons;
use crate::state::AppState;

const NEW_NAME: &str = "New Fibre Channel SAN";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    NewSan,
    San(String),
    WorldWideNames,
}

struct SanDraft {
    /// As read from the host, to know what changed.
    saved: SanSettings,
    wanted: SanSettings,
    ports: Vec<FibreChannelHostPort>,
    created: u32,
    selected: Option<Signal<Key>>,
}

type SanForm = Form<SanDraft>;

impl SanDraft {
    /// Add a SAN to create, with a name that no other has; it is made when the settings are saved.
    fn add_san(&mut self) -> String {
        self.created += 1;
        let id = format!("\u{0}new-{}", self.created);
        let is_taken = |name: &str| {
            let mut sans = self.wanted.sans.iter();
            sans.any(|san| san.name.eq_ignore_ascii_case(name))
        };
        let mut name = NEW_NAME.to_owned();
        let mut number = 1;
        while is_taken(&name) {
            number += 1;
            name = format!("{NEW_NAME} ({number})");
        }
        self.wanted.sans.push(VirtualSan {
            id: id.clone(),
            name,
            ..Default::default()
        });
        id
    }
}

/// Read the virtual SANs of a host and open their dialog.
pub fn open_san_manager_dialog(state: &AppState, server_key: String) {
    let key = server_key.clone();
    state.run(
        &server_key,
        Lane::Shared,
        "Reading the virtual SANs…",
        |client| Box::pin(async move { client.san_settings().await }),
        move |state, result| {
            let shown = result
                .map_err(|err| err.to_string())
                .and_then(|(settings, ports)| show(state, &key, settings, ports).map_err(|err| err.to_string()));
            if let Err(err) = shown {
                state.report_error(err);
            }
        },
    );
}

fn show(state: &AppState, server_key: &str, settings: SanSettings, ports: Vec<FibreChannelHostPort>) -> Result<()> {
    let initial = match settings.sans.first() {
        Some(san) => Key::San(san.id.clone()),
        None => Key::NewSan,
    };
    let draft = SanDraft {
        saved: settings.clone(),
        wanted: settings,
        ports,
        created: 0,
        selected: None,
    };
    let dialog = SectionDialog {
        title: "Virtual SAN Manager".to_owned(),
        size: (880.0, 600.0),
        sections,
        render,
        problem,
        save,
        toolbar: None,
    };
    let (form, selected) = open_sections(state, server_key, dialog, draft, initial)?;
    form.draft_mut().selected = Some(selected);
    Ok(())
}

fn sections(draft: &SanDraft) -> Vec<Section<Key>> {
    let mut lines = vec![
        Section::group("Virtual Fibre Channel SANs"),
        Section::new(Key::NewSan, icons::PLUS, "New Fibre Channel SAN"),
    ];
    for san in &draft.wanted.sans {
        let summary = match san.ports.len() {
            0 => "No port".to_owned(),
            1 => "1 port".to_owned(),
            count => format!("{count} ports"),
        };
        lines.push(Section::new(Key::San(san.id.clone()), icons::SWITCH, &san.name).summary(summary));
    }
    let wanted = &draft.wanted;
    let range = format!("{} to {}", wanted.min_port_name, wanted.max_port_name);
    lines.push(Section::group("All virtual SANs"));
    lines.push(Section::new(Key::WorldWideNames, icons::SETTINGS, "World Wide Names").summary(range));
    lines
}

fn render(form: &SanForm, key: &Key) -> Result<()> {
    match key {
        Key::NewSan => new_san(form),
        Key::San(id) => san_page(form, id),
        Key::WorldWideNames => world_wide_names(form),
    }
}

fn problem(draft: &SanDraft) -> Option<(Key, String)> {
    draft.wanted.problem().map(|problem| match problem {
        SanProblem::San(id, text) => (Key::San(id), text),
        SanProblem::WorldWideNames(text) => (Key::WorldWideNames, text),
    })
}

fn new_san(form: &SanForm) -> Result<()> {
    form.title("New Fibre Channel SAN")?;
    form.paragraph(
        "A virtual SAN is a group of Fibre Channel ports of the host. The Fibre Channel adapters of the virtual machines \
         are connected to the storage through it.",
    )?;
    form.buttons(vec![(
        "Create Virtual SAN",
        Box::new(|form| {
            let (id, selected) = {
                let mut draft = form.draft_mut();
                (draft.add_san(), draft.selected)
            };
            if let Some(selected) = selected {
                selected.set(Key::San(id));
            }
        }),
    )])
}

fn san_page(form: &SanForm, id: &str) -> Result<()> {
    let (wanted, ports) = {
        let draft = form.draft();
        (draft.wanted.clone(), draft.ports.clone())
    };
    let Some(san) = wanted.san(id) else {
        return Ok(());
    };
    form.title(&san.name)?;
    {
        let id = id.to_owned();
        form.text("Name:", &san.name, move |draft, name| {
            if let Some(san) = draft.wanted.san_mut(&id) {
                san.name = name;
            }
        })?;
    }
    {
        let id = id.to_owned();
        form.multiline("Notes:", &san.notes, move |draft, notes| {
            if let Some(san) = draft.wanted.san_mut(&id) {
                san.notes = notes;
            }
        })?;
    }

    form.heading("Ports")?;
    if ports.is_empty() {
        form.warning("The host has no Fibre Channel port that Hyper-V can use.")?;
    }
    for port in &ports {
        let owner = wanted.owner(&port.switch);
        let is_ours = owner.is_some_and(|owner| owner.id == san.id);
        let status = match owner {
            Some(owner) if !is_ours => format!("used by {}", owner.name),
            _ if !port.is_present => "not in the host any more".to_owned(),
            _ if !port.is_supported => "not usable by virtual machines".to_owned(),
            Some(_) => "used by this SAN".to_owned(),
            None => "available".to_owned(),
        };
        let can_add = owner.is_none() && port.is_present && port.is_supported;
        form.set_editable(is_ours || can_add);
        let (id, switch) = (san.id.clone(), port.switch.clone());
        let label = format!("Node {}, port {}: {status}", port.node_name, port.port_name);
        form.toggle(&label, is_ours, move |draft, value| {
            draft.wanted.assign_port(&id, &switch, value);
        })?;
        form.set_editable(true);
    }

    let id = id.to_owned();
    form.buttons(vec![(
        "Remove",
        Box::new(move |form| {
            form.change(|draft| draft.wanted.sans.retain(|san| san.id != id));
        }),
    )])
}

fn world_wide_names(form: &SanForm) -> Result<()> {
    let wanted = form.draft().wanted.clone();
    form.title("World Wide Names")?;
    form.paragraph("The host gives the Fibre Channel adapters of the virtual machines their World Wide Names.")?;
    form.heading("Port names")?;
    form.text("First port name:", &wanted.min_port_name, |draft, value| {
        draft.wanted.min_port_name = value;
    })?;
    form.text("Last port name:", &wanted.max_port_name, |draft, value| {
        draft.wanted.max_port_name = value;
    })?;
    form.heading("Node name")?;
    form.text("Node name of new adapters:", &wanted.node_name, |draft, value| {
        draft.wanted.node_name = value;
    })?;
    form.note("The adapters that have names already keep them.")
}

fn save(form: &SanForm, closes: bool) {
    let removed: Vec<String> = {
        let draft = form.draft();
        let sans = draft.saved.sans.iter();
        sans.filter(|san| draft.wanted.san(&san.id).is_none())
            .map(|san| san.name.clone())
            .collect()
    };
    if removed.is_empty() {
        return submit(form, closes);
    }
    let warning = format!(
        "The virtual machines that use {} lose their Fibre Channel storage. Continue?",
        removed.join(", ")
    );
    let confirmed = form.clone();
    let shown = open_confirm_dialog(
        &form.state,
        "Remove Virtual SANs",
        &warning,
        "Continue",
        true,
        move || submit(&confirmed, closes),
    );
    if let Err(err) = shown {
        form.show_error(err.to_string());
    }
}

fn submit(form: &SanForm, closes: bool) {
    const DONE: &str = "The virtual SANs are saved.";

    let (saved, mut wanted) = {
        let draft = form.draft();
        (draft.saved.clone(), draft.wanted.clone())
    };
    if saved == wanted {
        if closes {
            form.close();
        } else {
            form.show_message(DONE);
        }
        return;
    }
    let state = form.state.clone();
    form.submit_then(
        Lane::Shared,
        "Saving the virtual SANs…",
        DONE,
        move |client| {
            Box::pin(async move {
                // What was saved before an error is kept, with the new identifiers.
                let error = client.save_san_settings(&saved, &mut wanted).await.err();
                let current = match &error {
                    None => Some(client.san_settings().await?),
                    Some(_) => None,
                };
                Ok((wanted, current, error.map(|error| error.to_string())))
            })
        },
        move |form, (wanted, current, error)| {
            if let Some(error) = error {
                keep_selection(form, &wanted);
                form.change(|draft| draft.wanted = wanted);
                form.show_error(error);
            } else if closes {
                form.close();
                state.status_text.set(DONE.to_owned());
            } else if let Some((settings, ports)) = current {
                keep_selection(form, &wanted);
                form.change(|draft| {
                    draft.saved = settings.clone();
                    draft.wanted = settings;
                    draft.ports = ports;
                });
            }
        },
    );
}

/// Select the same SAN when it got its identifier.
fn keep_selection(form: &SanForm, saved: &SanSettings) {
    let (selected, position) = {
        let draft = form.draft();
        let Some(selected) = draft.selected else { return };
        let Key::San(id) = selected.get_untracked() else {
            return;
        };
        (selected, draft.wanted.sans.iter().position(|san| san.id == id))
    };
    if let Some(san) = position.and_then(|position| saved.sans.get(position)) {
        // The list is drawn with the new SANs after this.
        form.draft_mut().wanted = saved.clone();
        selected.set(Key::San(san.id.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_sans_have_their_own_name() {
        let mut draft = SanDraft {
            saved: SanSettings::default(),
            wanted: SanSettings::default(),
            ports: Vec::new(),
            created: 0,
            selected: None,
        };
        draft.add_san();
        draft.add_san();
        let names: Vec<&str> = draft.wanted.sans.iter().map(|san| san.name.as_str()).collect();
        assert_eq!(names, [NEW_NAME, "New Fibre Channel SAN (2)"]);
    }
}
