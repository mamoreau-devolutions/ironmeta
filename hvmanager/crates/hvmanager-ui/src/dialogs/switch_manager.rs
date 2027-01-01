//! Virtual Switch Manager: the virtual switches of a host, their extensions, and the range of MAC addresses.

use hvmanager_core::{
    NetworkDisruption, PhysicalNetworkAdapter, SwitchHost, SwitchProblem, SwitchSettings, VirtualSwitch,
    VirtualSwitchType,
};
use rustolonia::{Result, Signal};

use super::form::{Command, Form};
use super::open_confirm_dialog;
use super::sections::{Section, SectionDialog, open_sections};
use crate::backend::Lane;
use crate::icons;
use crate::state::AppState;

const NEW_NAME: &str = "New Virtual Switch";
/// Virtual LAN that is suggested first.
const FIRST_VLAN: u16 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    NewSwitch,
    Switch(String),
    Extensions(String),
    MacAddresses,
}

struct SwitchDraft {
    /// As read from the host, to know what changed.
    saved: SwitchSettings,
    wanted: SwitchSettings,
    host: SwitchHost,
    /// Type of the switch to create.
    new_type: VirtualSwitchType,
    created: u32,
    selected: Option<Signal<Key>>,
}

type SwitchForm = Form<SwitchDraft>;

impl SwitchDraft {
    /// The network adapters that a switch can be given, and the one that it has.
    fn adapters(&self, switch: &str) -> Vec<PhysicalNetworkAdapter> {
        let current = self.wanted.switch(switch).map(|switch| switch.adapter.as_str());
        let adapters = self.host.adapters.iter();
        adapters
            .filter(|adapter| adapter.is_enabled || Some(adapter.id.as_str()) == current)
            .cloned()
            .collect()
    }

    /// The first adapter that no other switch has, or else the first one.
    fn free_adapter(&self, switch: &str) -> Option<String> {
        let adapters = self.adapters(switch);
        let is_free = |adapter: &&PhysicalNetworkAdapter| {
            let mut others = self.wanted.switches.iter().filter(|other| other.id != switch);
            !others.any(|other| other.adapter == adapter.id)
        };
        let free = adapters.iter().find(is_free).or_else(|| adapters.first());
        free.map(|adapter| adapter.id.clone())
    }

    /// Add a switch to create; it is made when the settings are saved.
    fn add_switch(&mut self) -> String {
        self.created += 1;
        let id = format!("new-{}", self.created);
        self.wanted.switches.push(VirtualSwitch {
            id: id.clone(),
            name: NEW_NAME.to_owned(),
            ..Default::default()
        });
        self.set_type(&id, self.new_type);
        id
    }

    fn set_type(&mut self, id: &str, switch_type: VirtualSwitchType) {
        let adapter = self.free_adapter(id).unwrap_or_default();
        // Going back to the type that the switch has now gives it its connection again.
        let saved = self
            .saved
            .switch(id)
            .filter(|old| old.switch_type == switch_type)
            .cloned();
        let Some(switch) = self.wanted.switch_mut(id) else {
            return;
        };
        switch.switch_type = switch_type;
        if let Some(saved) = saved {
            switch.adapter = saved.adapter;
            switch.is_shared = saved.is_shared;
            switch.vlan_id = saved.vlan_id;
            return;
        }
        let is_external = switch_type == VirtualSwitchType::External;
        switch.adapter = if is_external { adapter } else { String::new() };
        switch.is_shared = is_external;
        switch.has_sriov &= is_external;
        if !switch.reaches_host() {
            switch.vlan_id = None;
        }
    }
}

/// Read the virtual switches of a host and open their dialog.
pub fn open_switch_manager_dialog(state: &AppState, server_key: String) {
    let key = server_key.clone();
    state.run(
        &server_key,
        Lane::Shared,
        "Reading the virtual switches…",
        |client| Box::pin(async move { client.switch_settings().await }),
        move |state, result| {
            let shown = result
                .map_err(|err| err.to_string())
                .and_then(|(settings, host)| show(state, &key, settings, host).map_err(|err| err.to_string()));
            if let Err(err) = shown {
                state.report_error(err);
            }
        },
    );
}

fn show(state: &AppState, server_key: &str, settings: SwitchSettings, host: SwitchHost) -> Result<()> {
    let initial = match settings.switches.first() {
        Some(switch) => Key::Switch(switch.id.clone()),
        None => Key::NewSwitch,
    };
    let draft = SwitchDraft {
        saved: settings.clone(),
        wanted: settings,
        host,
        new_type: VirtualSwitchType::External,
        created: 0,
        selected: None,
    };
    let dialog = SectionDialog {
        title: format!("Virtual Switch Manager for {}", draft.host.name),
        size: (880.0, 640.0),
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

fn sections(draft: &SwitchDraft) -> Vec<Section<Key>> {
    let mut lines = vec![
        Section::group("Virtual switches"),
        Section::new(Key::NewSwitch, icons::PLUS, "New virtual switch"),
    ];
    for switch in &draft.wanted.switches {
        let adapter = draft.host.adapters.iter().find(|adapter| adapter.id == switch.adapter);
        let summary = match (switch.switch_type, adapter) {
            (VirtualSwitchType::External, Some(adapter)) => adapter.name.as_str(),
            _ if switch.is_default_switch() => "Address translation",
            (switch_type, _) => switch_type.label(),
        };
        lines.push(Section::new(Key::Switch(switch.id.clone()), icons::SWITCH, &switch.name).summary(summary));
        if !switch.is_new() && !switch.is_default_switch() {
            lines.push(Section::new(Key::Extensions(switch.id.clone()), icons::SETTINGS, "Extensions").nested(1));
        }
    }
    let range = format!("{} to {}", draft.wanted.min_mac_address, draft.wanted.max_mac_address);
    lines.push(Section::group("All virtual switches"));
    lines.push(Section::new(Key::MacAddresses, icons::SETTINGS, "MAC address range").summary(range));
    lines
}

fn render(form: &SwitchForm, key: &Key) -> Result<()> {
    form.set_editable(true);
    match key {
        Key::NewSwitch => new_switch(form),
        Key::Switch(id) => switch_page(form, id),
        Key::Extensions(id) => extensions(form, id),
        Key::MacAddresses => mac_addresses(form),
    }
}

fn problem(draft: &SwitchDraft) -> Option<(Key, String)> {
    draft.wanted.problem().map(|problem| match problem {
        SwitchProblem::Switch(id, text) => (Key::Switch(id), text),
        SwitchProblem::MacAddresses(text) => (Key::MacAddresses, text),
    })
}

const fn explanation(switch_type: VirtualSwitchType) -> &'static str {
    match switch_type {
        VirtualSwitchType::External => {
            "An external switch uses a network adapter of the host: its virtual machines are on the physical network."
        }
        VirtualSwitchType::Internal => {
            "An internal switch connects the virtual machines of this host with each other and with the host."
        }
        VirtualSwitchType::Private => {
            "A private switch connects the virtual machines of this host with each other only."
        }
    }
}

fn new_switch(form: &SwitchForm) -> Result<()> {
    let (new_type, has_adapters) = {
        let draft = form.draft();
        (
            draft.new_type,
            draft.host.adapters.iter().any(|adapter| adapter.is_enabled),
        )
    };
    form.title("New virtual switch")?;
    form.heading("Type")?;
    let types = VirtualSwitchType::ALL.map(|switch_type| (switch_type, switch_type.label()));
    form.choices(&types, &new_type, |draft, value| draft.new_type = value)?;
    form.paragraph(explanation(new_type))?;
    if new_type == VirtualSwitchType::External && !has_adapters {
        return form.warning("The host has no network adapter that is turned on: it cannot have an external switch.");
    }
    form.buttons(vec![(
        "Create Virtual Switch",
        Box::new(|form| {
            let (id, selected) = {
                let mut draft = form.draft_mut();
                (draft.add_switch(), draft.selected)
            };
            if let Some(selected) = selected {
                selected.set(Key::Switch(id));
            }
        }),
    )])
}

fn on_switch<T>(id: &str, change: impl Fn(&mut VirtualSwitch, T) + 'static) -> impl Fn(&mut SwitchDraft, T) + 'static {
    let id = id.to_owned();
    move |draft, value| {
        if let Some(switch) = draft.wanted.switch_mut(&id) {
            change(switch, value);
        }
    }
}

fn switch_page(form: &SwitchForm, id: &str) -> Result<()> {
    let Some(switch) = form.draft().wanted.switch(id).cloned() else {
        return Ok(());
    };
    form.title(&switch.name)?;
    form.set_editable(!switch.is_default_switch());
    form.text("Name:", &switch.name, on_switch(id, |switch, name| switch.name = name))?;
    form.multiline(
        "Notes:",
        &switch.notes,
        on_switch(id, |switch, notes| switch.notes = notes),
    )?;

    form.heading("Connection type")?;
    let locked = switch.locked_connection();
    if let Some(reason) = locked {
        form.note(reason)?;
    }
    let keeps_sriov = switch.has_sriov && !switch.is_new();
    form.set_editable(locked.is_none() && !keeps_sriov);
    let types = VirtualSwitchType::ALL.map(|switch_type| (switch_type, switch_type.label()));
    {
        let id = id.to_owned();
        form.choices(&types, &switch.switch_type, move |draft, value| {
            draft.set_type(&id, value);
        })?;
    }
    form.set_editable(locked.is_none());
    form.paragraph(explanation(switch.switch_type))?;
    if switch.switch_type == VirtualSwitchType::External {
        external_connection(form, &switch)?;
    }
    if switch.reaches_host() {
        form.heading("Virtual LAN of the host")?;
        form.toggle(
            "Use a virtual LAN identifier for the host",
            switch.vlan_id.is_some(),
            on_switch(id, |switch, value: bool| {
                switch.vlan_id = value.then_some(FIRST_VLAN);
            }),
        )?;
        if let Some(vlan) = switch.vlan_id {
            form.number(
                "Virtual LAN of the host:",
                u64::from(vlan),
                1..=4094,
                on_switch(id, |switch, value| switch.vlan_id = u16::try_from(value).ok()),
            )?;
            form.note("All the traffic of the host through this switch has this identifier. The virtual machines have their own.")?;
        }
    }
    form.set_editable(!switch.is_default_switch());
    let id = id.to_owned();
    form.buttons(vec![(
        "Remove",
        Box::new(move |form| {
            form.change(|draft| draft.wanted.switches.retain(|switch| switch.id != id));
        }),
    )])
}

fn external_connection(form: &SwitchForm, switch: &VirtualSwitch) -> Result<()> {
    let (adapters, supports_sriov) = {
        let draft = form.draft();
        (draft.adapters(&switch.id), draft.host.supports_sriov)
    };
    let names: Vec<String> = adapters.iter().map(|adapter| adapter.name.clone()).collect();
    let current = adapters.iter().position(|adapter| adapter.id == switch.adapter);
    {
        let id = switch.id.clone();
        form.select("Network adapter:", &names, current, move |form, index| {
            if let Some(switch) = form.draft_mut().wanted.switch_mut(&id) {
                switch.adapter.clone_from(&adapters[index].id);
            }
        })?;
    }
    form.toggle(
        "Let the host use this network adapter too",
        switch.is_shared,
        on_switch(&switch.id, |switch, value| {
            switch.is_shared = value;
            if !value {
                switch.vlan_id = None;
            }
        }),
    )?;
    if supports_sriov || switch.has_sriov {
        form.set_editable(switch.is_new());
        form.check(
            "Use single-root I/O virtualization (SR-IOV)",
            switch.has_sriov,
            on_switch(&switch.id, |switch, value| switch.has_sriov = value),
        )?;
        form.note("This can only be chosen when the switch is created. Such a switch stays external.")?;
        form.set_editable(switch.locked_connection().is_none());
    }
    Ok(())
}

fn extensions(form: &SwitchForm, id: &str) -> Result<()> {
    let Some(switch) = form.draft().wanted.switch(id).cloned() else {
        return Ok(());
    };
    form.title(&format!("Extensions of {}", switch.name))?;
    form.paragraph(
        "The traffic of the switch goes through its extensions in this order. Capturing and filtering extensions can be \
         moved among those of their type.",
    )?;
    if switch.extensions.is_empty() {
        return form.note("The switch has no extension.");
    }
    for extension in &switch.extensions {
        let is_part = !extension.parent.is_empty();
        let blocking = switch.blocking_extension(&extension.id);
        let title = format!("{} ({})", extension.name, extension.kind.label());
        if is_part {
            form.note(&format!("{title}, turned on and off with the extension above"))?;
        } else {
            form.set_editable(blocking.is_none());
            let extension_id = extension.id.clone();
            form.toggle(
                &title,
                extension.is_enabled,
                on_switch(id, move |switch, value| {
                    let mut extensions = switch.extensions.iter_mut();
                    if let Some(extension) = extensions.find(|extension| extension.id == extension_id) {
                        extension.is_enabled = value;
                    }
                }),
            )?;
            form.set_editable(true);
        }
        if let Some(blocking) = blocking {
            form.note(&format!(
                "A switch has one forwarding extension at most, and {} is turned on.",
                blocking.name
            ))?;
        }
        form.note(&format!(
            "{}\n{}, version {}",
            extension.description, extension.vendor, extension.version
        ))?;
        if extension.is_enabled && !extension.is_running {
            form.warning("The extension is turned on but does not run.")?;
        }
        let moves = [("Move Up", true), ("Move Down", false)];
        let moves: Vec<Command<'_, SwitchDraft>> = moves
            .into_iter()
            .filter(|(_, is_earlier)| switch.can_move_extension(&extension.id, *is_earlier))
            .map(|(label, is_earlier)| -> Command<'_, SwitchDraft> {
                let (id, extension) = (id.to_owned(), extension.id.clone());
                let clicked = move |form: &SwitchForm| {
                    form.change(|draft| {
                        if let Some(switch) = draft.wanted.switch_mut(&id) {
                            switch.move_extension(&extension, is_earlier);
                        }
                    });
                };
                (label, Box::new(clicked))
            })
            .collect();
        if !moves.is_empty() {
            form.buttons(moves)?;
        }
    }
    Ok(())
}

fn mac_addresses(form: &SwitchForm) -> Result<()> {
    let (first, last) = {
        let wanted = &form.draft().wanted;
        (wanted.min_mac_address.clone(), wanted.max_mac_address.clone())
    };
    form.title("MAC address range")?;
    form.paragraph("The host gives the network adapters with a dynamic MAC address one from this range.")?;
    form.text("First address:", &first, |draft, value| {
        draft.wanted.min_mac_address = value;
    })?;
    form.text("Last address:", &last, |draft, value| {
        draft.wanted.max_mac_address = value;
    })?;
    form.note("The adapters that have an address already keep it. Hosts on the same network need separate ranges.")
}

fn save(form: &SwitchForm, closes: bool) {
    let disruption = {
        let draft = form.draft();
        draft.saved.disruption(&draft.wanted)
    };
    let warning = match disruption {
        None => return submit(form, closes),
        Some(NetworkDisruption::Interrupts) => {
            "These changes can interrupt the network connections of the host and of its virtual machines. Some settings of \
             the network adapter may have to be entered again. Continue?"
        }
        Some(NetworkDisruption::Disconnects) => {
            "The host will not use the network adapter of an external switch any more. If you manage it through that \
             adapter, you lose the connection. Continue?"
        }
    };
    let confirmed = form.clone();
    let shown = open_confirm_dialog(
        &form.state,
        "Change Virtual Switches",
        warning,
        "Continue",
        true,
        move || submit(&confirmed, closes),
    );
    if let Err(err) = shown {
        form.show_error(err.to_string());
    }
}

fn submit(form: &SwitchForm, closes: bool) {
    const DONE: &str = "The virtual switches are saved.";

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
        "Saving the virtual switches…",
        DONE,
        move |client| {
            Box::pin(async move {
                // What was saved before an error is kept, with the new identifiers.
                let error = client.save_switch_settings(&saved, &mut wanted).await.err();
                let current = match &error {
                    None => Some(client.switch_settings().await?),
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
            } else if let Some((settings, host)) = current {
                keep_selection(form, &wanted);
                form.change(|draft| {
                    draft.saved = settings.clone();
                    draft.wanted = settings;
                    draft.host = host;
                });
            }
        },
    );
}

/// Select the same switch when it got its identifier.
fn keep_selection(form: &SwitchForm, saved: &SwitchSettings) {
    let (selected, position) = {
        let draft = form.draft();
        let Some(selected) = draft.selected else { return };
        let Key::Switch(id) = selected.get_untracked() else {
            return;
        };
        let mut switches = draft.wanted.switches.iter();
        (selected, switches.position(|switch| switch.id == id))
    };
    if let Some(switch) = position.and_then(|position| saved.switches.get(position)) {
        // The list is drawn with the new switches after this.
        form.draft_mut().wanted = saved.clone();
        selected.set(Key::Switch(switch.id.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> SwitchDraft {
        let adapter = |id: &str, is_enabled| PhysicalNetworkAdapter {
            id: id.to_owned(),
            is_enabled,
            ..Default::default()
        };
        let settings = SwitchSettings {
            switches: vec![VirtualSwitch {
                id: "lan".to_owned(),
                path: "path".to_owned(),
                name: "LAN".to_owned(),
                switch_type: VirtualSwitchType::External,
                adapter: "one".to_owned(),
                is_shared: true,
                vlan_id: Some(9),
                ..Default::default()
            }],
            min_mac_address: "00-15-5D-00-00-00".to_owned(),
            max_mac_address: "00-15-5D-00-00-FF".to_owned(),
        };
        SwitchDraft {
            saved: settings.clone(),
            wanted: settings,
            host: SwitchHost {
                adapters: vec![adapter("off", false), adapter("one", true), adapter("two", true)],
                ..Default::default()
            },
            new_type: VirtualSwitchType::External,
            created: 0,
            selected: None,
        }
    }

    #[test]
    fn new_external_switches_get_a_free_adapter() {
        let mut draft = draft();
        let id = draft.add_switch();
        let switch = draft.wanted.switch(&id).expect("switch");
        assert_eq!(switch.adapter, "two");
        assert!(switch.is_shared);
        assert_eq!(draft.wanted.problem(), None);
    }

    #[test]
    fn going_back_to_the_type_of_a_switch_restores_its_connection() {
        let mut draft = draft();
        draft.set_type("lan", VirtualSwitchType::Private);
        let switch = draft.wanted.switch("lan").expect("switch");
        assert_eq!((switch.adapter.as_str(), switch.vlan_id), ("", None));
        draft.set_type("lan", VirtualSwitchType::External);
        assert_eq!(draft.wanted, draft.saved);
    }
}
