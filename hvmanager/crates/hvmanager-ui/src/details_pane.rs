//! What is known about the selected virtual machine or checkpoint.

use hvmanager_core::{
    AdapterDetails, CheckpointNode, DeviceDetails, MemoryDetails, ReplicationRelationship, VmAction, VmSummary,
    VmThumbnail,
};
use rustolonia::pixel_surface::{Interpolation, PixelFormat, Placement};
use rustolonia::{
    AppScope, Border, Color, CornerRadius, Grid, HorizontalAlignment, Memo, Orientation, Result, ScrollViewer,
    StackPanel, TabControl, TabItem, TextBlock, TextWrapping, Thickness, VerticalAlignment,
};

use crate::commands::run_on_machine;
use crate::state::AppState;
use crate::theme;

/// The size of the picture of the screen.
const PICTURE: (f64, f64) = (240.0, 180.0);

/// A line of a tab.
#[derive(Debug, Clone, PartialEq)]
enum Line {
    Heading(String),
    Fact(&'static str, String),
    Warning(&'static str, String),
    Note(&'static str),
}

fn fact(name: &'static str, value: impl Into<String>) -> Line {
    Line::Fact(name, value.into())
}

pub fn build_details_pane(state: &AppState) -> Result<Border> {
    let tabs = TabControl::new()?;
    let summary = text_tab(state, "Summary", summary)?;
    let picture = picture(state)?;
    Grid::set_column(&picture, 0)?;
    Grid::set_column(&summary.1, 1)?;
    let both = Grid::new()?;
    both.set_column_definitions("Auto,*")?;
    summary.0.set_content(&both)?;
    both.children()?.add(picture)?;
    both.children()?.add(summary.1)?;
    tabs.items()?.add(summary.0)?;
    for (title, lines) in [
        ("Memory", memory as fn(&AppState) -> Vec<Line>),
        ("Networking", networking),
        ("Replication", replication),
    ] {
        let (tab, content) = text_tab(state, title, lines)?;
        tab.set_content(&content)?;
        tabs.items()?.add(tab)?;
    }
    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&tabs)?;
    Ok(border)
}

/// A tab and the lines that it shows, which are not in it yet.
fn text_tab(state: &AppState, title: &str, read: fn(&AppState) -> Vec<Line>) -> Result<(TabItem, ScrollViewer)> {
    let tab = TabItem::new()?;
    tab.set_header(title)?;
    let panel = StackPanel::new()?;
    panel.set_orientation(Orientation::Vertical)?;
    panel.set_margin(Thickness::uniform(12.0))?;
    panel.set_spacing(5.0)?;
    let lines = {
        let state = state.clone();
        state.scope.clone().memo(move || read(&state))
    };
    draw(&state.scope, &panel, lines)?;
    let scroller = ScrollViewer::new()?;
    scroller.set_content(&panel)?;
    Ok((tab, scroller))
}

fn draw(scope: &AppScope, panel: &StackPanel, lines: Memo<Vec<Line>>) -> Result<()> {
    let children = panel.children()?;
    scope.effect(move || {
        children.clear()?;
        for line in lines.get() {
            match line {
                Line::Heading(text) => {
                    let heading = text_block(&text, None)?;
                    heading.classes()?.add("section-heading")?;
                    children.add(heading)?;
                }
                Line::Note(text) => {
                    let note = text_block(text, None)?;
                    note.classes()?.add("muted")?;
                    children.add(note)?;
                }
                Line::Fact(name, value) => children.add(named_value(name, &value, None)?)?,
                Line::Warning(name, value) => children.add(named_value(name, &value, Some(theme::DANGER))?)?,
            }
        }
        Ok(())
    })?;
    Ok(())
}

fn named_value(name: &str, value: &str, color: Option<Color>) -> Result<Grid> {
    let row = Grid::new()?;
    row.set_column_definitions("170,*")?;
    let name = text_block(name, None)?;
    name.classes()?.add("muted")?;
    let value = text_block(if value.is_empty() { "—" } else { value }, color)?;
    Grid::set_column(&value, 1)?;
    row.children()?.add(name)?;
    row.children()?.add(value)?;
    Ok(row)
}

fn text_block(text: &str, color: Option<Color>) -> Result<TextBlock> {
    let block = TextBlock::new()?;
    block.set_text(text)?;
    block.set_text_wrapping(TextWrapping::Wrap)?;
    if let Some(color) = color {
        block.set_foreground(color)?;
    }
    Ok(block)
}

/// The screen of the virtual machine, which opens its console.
fn picture(state: &AppState) -> Result<Border> {
    const EMPTY: [u8; 4] = [24, 24, 28, 255];

    let scope = &state.scope;
    let surface = scope.create_display_surface()?;
    surface.set_desired_size(PICTURE.0, PICTURE.1)?;
    surface.place_layer(0, Placement::Fill, Interpolation::High, 1.0)?;
    let border = Border::new()?;
    border.classes()?.add("picture")?;
    border.set_width(PICTURE.0)?;
    border.set_height(PICTURE.1)?;
    border.set_margin(Thickness::new(12.0, 12.0, 0.0, 12.0))?;
    border.set_corner_radius(CornerRadius::uniform(4.0))?;
    border.set_vertical_alignment(VerticalAlignment::Top)?;
    border.set_horizontal_alignment(HorizontalAlignment::Left)?;
    border.set_child(surface.control())?;
    {
        let state = state.clone();
        border.on_double_tapped(scope, move |()| {
            let ids = state.selected_vm_ids.get_untracked();
            if let (Some(key), [id]) = (state.selected_server_key.get_untracked(), ids.as_slice()) {
                run_on_machine(&state, &key, id, VmAction::Connect);
            }
        })?;
    }
    let thumbnail = {
        let state = state.clone();
        scope.memo(move || thumbnail(&state))
    };
    scope.effect(move || match thumbnail.get() {
        Some(picture) => surface.set_layer_pixels(
            0,
            u32::from(picture.width),
            u32::from(picture.height),
            PixelFormat::Rgba8,
            &picture.rgba,
        ),
        None => surface.set_layer_pixels(0, 1, 1, PixelFormat::Rgba8, &EMPTY),
    })?;
    Ok(border)
}

/// The selected checkpoint, unless the host made it for replication: it is then about the virtual machine.
fn shown_checkpoint(state: &AppState) -> Option<CheckpointNode> {
    state
        .selected_checkpoint()
        .filter(|checkpoint| !checkpoint.is_of_replica())
}

fn thumbnail(state: &AppState) -> Option<VmThumbnail> {
    if shown_checkpoint(state).is_some() {
        state.checkpoint_details.get()?.thumbnail
    } else {
        state.details.get()?.thumbnail
    }
}

/// What to say instead when there is not exactly one virtual machine.
fn nothing_selected(state: &AppState) -> Vec<Line> {
    vec![Line::Note(match state.selected_vm_ids.get().len() {
        0 => "No virtual machine is selected.",
        1 => "Loading…",
        _ => "Several virtual machines are selected.",
    })]
}

fn summary(state: &AppState) -> Vec<Line> {
    let Some(vm) = state.selected_vm() else {
        return nothing_selected(state);
    };
    match shown_checkpoint(state) {
        Some(checkpoint) => summary_of_checkpoint(&checkpoint),
        None => summary_of_machine(&vm, state.details.get().is_some_and(|details| details.is_clustered)),
    }
}

fn summary_of_checkpoint(checkpoint: &CheckpointNode) -> Vec<Line> {
    vec![
        Line::Heading(checkpoint.name.clone()),
        fact("Taken:", &checkpoint.creation_time),
        fact("Configuration version:", &checkpoint.version),
        fact("Notes:", &checkpoint.notes),
    ]
}

fn summary_of_machine(vm: &VmSummary, is_clustered: bool) -> Vec<Line> {
    let mut lines = vec![
        Line::Heading(vm.name.clone()),
        fact("Created:", &vm.creation_time),
        fact("Configuration version:", &vm.configuration_version),
        fact("Generation:", vm.generation.to_string()),
        fact("Clustered:", if is_clustered { "Yes" } else { "No" }),
    ];
    if vm.state.is_running() || vm.state.is_paused() {
        lines.push(fact("Heartbeat:", &vm.heartbeat));
        lines.push(fact("Operating system:", &vm.guest_os));
    }
    if !vm.status.is_empty() {
        lines.push(Line::Warning("Problem:", vm.status.clone()));
    }
    lines.push(fact("Notes:", &vm.notes));
    lines
}

/// The devices of what is shown.
fn devices(state: &AppState) -> Option<DeviceDetails> {
    if shown_checkpoint(state).is_some() {
        Some(state.checkpoint_details.get()?.devices)
    } else {
        Some(state.details.get()?.devices)
    }
}

fn memory(state: &AppState) -> Vec<Line> {
    let (Some(vm), Some(devices)) = (state.selected_vm(), devices(state)) else {
        return nothing_selected(state);
    };
    let assigned = (shown_checkpoint(state).is_none() && vm.state.uses_host()).then_some(vm.assigned_memory_mb);
    memory_lines(&devices.memory, assigned)
}

fn memory_lines(memory: &MemoryDetails, assigned_mb: Option<u64>) -> Vec<Line> {
    let megabytes = |value: u64| format!("{value} MB");
    let mut lines = vec![
        fact("Startup memory:", megabytes(memory.startup_mb)),
        fact("Dynamic memory:", if memory.is_dynamic { "On" } else { "Off" }),
    ];
    if memory.is_dynamic {
        lines.push(fact("Minimum memory:", megabytes(memory.minimum_mb)));
        lines.push(fact("Maximum memory:", megabytes(memory.maximum_mb)));
    }
    if let Some(assigned) = assigned_mb {
        lines.push(fact("Assigned memory:", megabytes(assigned)));
        if let Some(demand) = memory.demand_mb {
            lines.push(fact("Memory demand:", megabytes(demand)));
        }
    }
    if let Some(status) = memory.status {
        let line = if status.is_warning() { Line::Warning } else { Line::Fact };
        lines.push(line("Memory status:", status.label().to_owned()));
    }
    lines
}

fn networking(state: &AppState) -> Vec<Line> {
    let (Some(_), Some(devices)) = (state.selected_vm(), devices(state)) else {
        return nothing_selected(state);
    };
    if devices.adapters.is_empty() {
        return vec![Line::Note("There are no network adapters.")];
    }
    devices.adapters.iter().flat_map(adapter_lines).collect()
}

fn adapter_lines(adapter: &AdapterDetails) -> Vec<Line> {
    let kind = if adapter.is_legacy { " (legacy)" } else { "" };
    let address = match (adapter.mac_address.as_str(), adapter.has_static_mac) {
        ("", _) => "Chosen at the first start".to_owned(),
        (address, true) => format!("{address} (static)"),
        (address, false) => format!("{address} (dynamic)"),
    };
    let mut lines = vec![
        Line::Heading(format!("{}{kind}", adapter.name)),
        fact("Connection:", adapter.connection.label()),
        fact("MAC address:", address),
    ];
    lines.extend(adapter.vlan.label().map(|vlan| fact("VLAN:", vlan)));
    if !adapter.addresses.is_empty() {
        let addresses: Vec<String> = adapter.addresses.iter().map(ToString::to_string).collect();
        lines.push(fact("IP addresses:", addresses.join(", ")));
    }
    lines.extend(adapter.status.map(|status| fact("Status:", status.label())));
    lines
}

fn replication(state: &AppState) -> Vec<Line> {
    let (Some(_), Some(details)) = (state.selected_vm(), state.details.get()) else {
        return nothing_selected(state);
    };
    let info = details.replication;
    if !info.is_enabled() {
        return vec![Line::Note("This virtual machine is not replicated.")];
    }
    let mut lines = vec![fact("Role:", info.mode.label())];
    lines.extend(link_lines(
        &info.relationship,
        &info.primary_server,
        &info.replica_server,
    ));
    if let Some(extended) = &info.extended {
        lines.push(Line::Heading("Extended replication".to_owned()));
        lines.extend(link_lines(
            extended,
            &info.replica_server,
            &info.extended_replica_server,
        ));
    }
    if info.test_replica_id.is_some() {
        lines.push(fact("Test failover:", "In progress"));
    }
    lines
}

fn link_lines(link: &ReplicationRelationship, from: &str, to: &str) -> Vec<Line> {
    use hvmanager_core::ReplicationHealth as Health;
    let health = if matches!(link.health, Health::Normal) {
        Line::Fact
    } else {
        Line::Warning
    };
    let last = if link.last_replication_time.is_empty() {
        "Never"
    } else {
        &link.last_replication_time
    };
    vec![
        fact("State:", link.state.label()),
        health("Health:", link.health.label().to_owned()),
        fact("Primary server:", from),
        fact("Replica server:", to),
        fact("Last replication:", last),
    ]
}

#[cfg(test)]
mod tests {
    use hvmanager_core::MemoryStatus;

    use super::*;

    #[test]
    fn memory_in_use_is_only_shown_for_a_machine_that_uses_some() {
        let memory = MemoryDetails {
            startup_mb: 2048,
            demand_mb: Some(900),
            status: Some(MemoryStatus::TooLow),
            ..MemoryDetails::default()
        };
        let lines = memory_lines(&memory, Some(2048));
        assert!(lines.contains(&fact("Memory demand:", "900 MB")));
        assert!(matches!(lines.last(), Some(Line::Warning("Memory status:", _))));
        let lines = memory_lines(&memory, None);
        assert!(!lines.contains(&fact("Memory demand:", "900 MB")));
    }

    #[test]
    fn an_adapter_without_an_address_gets_one_later() {
        let adapter = AdapterDetails::default();
        let lines = adapter_lines(&adapter);
        assert!(lines.contains(&fact("MAC address:", "Chosen at the first start")));
    }
}
