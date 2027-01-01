//! The checkpoints of the selected virtual machine.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use hvmanager_core::{CheckpointAction, CheckpointNode, VmAction};
use rustolonia::{
    Border, Dock, DockPanel, Grid, Key, KeyModifiers, ListBox, ListBoxItem, Orientation, Result, SelectionMode,
    StackPanel, TextBlock, Thickness, VerticalAlignment,
};

use crate::commands::{self, Act, Section};
use crate::state::AppState;
use crate::{icons, menus, theme};

/// What a row of the tree is.
#[derive(Debug, Clone, PartialEq)]
enum Row {
    Checkpoint(CheckpointNode),
    /// The virtual machine as it is now, under the checkpoint that it continues from.
    Now {
        depth: usize,
    },
}

impl Row {
    fn all(checkpoints: Vec<CheckpointNode>) -> Vec<Self> {
        let mut rows = Vec::with_capacity(checkpoints.len() + 1);
        for checkpoint in checkpoints {
            let now = checkpoint.is_current.then_some(checkpoint.depth + 1);
            rows.push(Self::Checkpoint(checkpoint));
            rows.extend(now.map(|depth| Self::Now { depth }));
        }
        rows
    }

    fn id(&self) -> Option<&str> {
        match self {
            Self::Checkpoint(checkpoint) => Some(&checkpoint.id),
            Self::Now { .. } => None,
        }
    }

    fn content(&self, state: &AppState) -> Result<StackPanel> {
        let (depth, icon, tint, text) = match self {
            Self::Checkpoint(checkpoint) => {
                let tint = if checkpoint.is_of_replica() {
                    theme::SUCCESS
                } else {
                    theme::ACCENT
                };
                let text = format!("{}   ({})", checkpoint.name, checkpoint.creation_time);
                (checkpoint.depth, icons::CHECKPOINT, tint, text)
            }
            Self::Now { depth } => (*depth, icons::PLAY, theme::SUCCESS, "Now".to_owned()),
        };
        let row = StackPanel::new()?;
        row.set_orientation(Orientation::Horizontal)?;
        row.set_spacing(6.0)?;
        row.set_margin(Thickness::new(depth as f64 * 18.0, 0.0, 0.0, 0.0))?;
        row.children()?
            .add(icons::icon_el(icon, 13.0, Some(tint)).build(&state.scope)?)?;
        let label = TextBlock::new()?;
        label.set_text(text)?;
        label.set_font_size(12.5)?;
        label.set_vertical_alignment(VerticalAlignment::Center)?;
        row.children()?.add(label)?;
        Ok(row)
    }
}

pub fn build_checkpoints_pane(state: &AppState) -> Result<Border> {
    let scope = &state.scope;
    let list = ListBox::new()?;
    list.set_selection_mode(SelectionMode::SINGLE)?;
    list.set_automation_properties_name("Checkpoints")?;
    list.set_background(rustolonia::color!("#00000000"))?;
    list.set_padding(Thickness::symmetric(0.0, 2.0))?;
    list.set_context_menu(Some(&menus::context_menu(state, |state| {
        commands::checkpoint_section(state)
            .or_else(|| now_section(state))
            .into_iter()
            .collect()
    })?))?;

    let rows = {
        let state = state.clone();
        scope.memo(move || {
            Row::all(
                state
                    .details
                    .get()
                    .map(|details| details.checkpoints)
                    .unwrap_or_default(),
            )
        })
    };
    let shown: Rc<RefCell<Vec<Row>>> = Rc::default();
    let is_updating = Rc::new(Cell::new(false));
    {
        let (state, source, shown, is_updating) =
            (state.clone(), list.clone(), Rc::clone(&shown), Rc::clone(&is_updating));
        list.on_selection_changed(scope, move |_| {
            if is_updating.get() {
                return;
            }
            let index = source
                .selected_index()
                .ok()
                .and_then(|index| usize::try_from(index).ok());
            let id = index.and_then(|index| shown.borrow().get(index)?.id().map(str::to_owned));
            state.select_checkpoint(id);
        })?;
    }
    {
        let (state, list) = (state.clone(), list.clone());
        scope.effect(move || {
            let rows = rows.get();
            let selected = state.selected_checkpoint_id.get_untracked();
            is_updating.set(true);
            let filled = fill(&state, &list, &rows, selected.as_deref());
            *shown.borrow_mut() = rows;
            is_updating.set(false);
            filled
        })?;
    }

    let notice = TextBlock::new()?;
    notice.classes()?.add("muted")?;
    notice.set_margin(Thickness::uniform(12.0))?;
    notice.set_vertical_alignment(VerticalAlignment::Top)?;
    {
        let (state, notice) = (state.clone(), notice.clone());
        scope.effect(move || {
            let text = match state.selected_vm_ids.get().len() {
                0 => "Select a virtual machine to see its checkpoints.",
                1 => match state.details.get() {
                    None => "Loading…",
                    Some(details) if details.checkpoints.is_empty() => "This virtual machine has no checkpoints.",
                    Some(_) => "",
                },
                _ => "Several virtual machines are selected.",
            };
            notice.set_visible(!text.is_empty())?;
            notice.set_text(text)
        })?;
    }
    let body = Grid::new()?;
    body.children()?.add(list)?;
    body.children()?.add(notice)?;

    let header = menus::pane_header("Checkpoints")?;
    DockPanel::set_dock(&header, Dock::Top)?;
    let dock = DockPanel::new()?;
    dock.children()?.add(header)?;
    dock.children()?.add(body)?;
    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&dock)?;
    Ok(border)
}

fn fill(state: &AppState, list: &ListBox, rows: &[Row], selected: Option<&str>) -> Result<()> {
    let items = list.items()?;
    items.clear()?;
    for row in rows {
        let item = ListBoxItem::new()?;
        item.set_padding(Thickness::symmetric(10.0, 4.0))?;
        item.set_content(&row.content(state)?)?;
        item.set_automation_properties_name(match row {
            Row::Checkpoint(checkpoint) => checkpoint.name.as_str(),
            Row::Now { .. } => "Now",
        })?;
        let this = state.clone();
        item.on_key_down(&state.scope, move |event| {
            if let Some(action) = action_of(event.key, event.key_modifiers) {
                event.handled = true;
                menus::run_offered(&this, commands::checkpoint_section, Act::Checkpoint(action));
            }
        })?;
        items.add(&item)?;
        if selected.is_some() && row.id() == selected {
            item.set_selected(true)?;
        }
    }
    Ok(())
}

fn action_of(key: Key, modifiers: KeyModifiers) -> Option<CheckpointAction> {
    match key {
        Key::Return if modifiers.contains(KeyModifiers::ALT) => Some(CheckpointAction::Settings),
        Key::Delete => Some(CheckpointAction::Delete),
        Key::F2 => Some(CheckpointAction::Rename),
        _ => None,
    }
}

/// The commands for "Now".
fn now_section(state: &AppState) -> Option<Section> {
    let mut section = commands::vm_section(state)?;
    let is_wanted = |act: Act| matches!(act, Act::Vm(VmAction::Connect | VmAction::Settings));
    section.commands.retain(|command| is_wanted(command.act));
    Some(section)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_under_the_checkpoint_that_the_machine_continues_from() {
        let node = |id: &str, depth, is_current| CheckpointNode {
            id: id.to_owned(),
            depth,
            is_current,
            ..CheckpointNode::default()
        };
        let rows = Row::all(vec![node("a", 0, false), node("b", 1, true), node("c", 1, false)]);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[2], Row::Now { depth: 2 });
        assert_eq!(rows[3].id(), Some("c"));
    }
}
