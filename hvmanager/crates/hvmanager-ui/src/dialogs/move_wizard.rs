//! Move Virtual Machine Wizard (`Msvm_VirtualSystemMigrationService`).

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::MoveVmSpec;
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment,
    Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;
use crate::theme;

struct MoveDraft {
    /// 0 = Move the virtual machine to another host, 1 = Move the virtual machine's storage
    move_kind: usize,
    destination_host: String,
    include_storage: bool,
    destination_storage_path: String,
    move_all_single_folder: bool,
    destination_root: String,
    vhd_destination: String,
    snapshot_destination: String,
    smart_paging_destination: String,
}

impl Default for MoveDraft {
    fn default() -> Self {
        Self {
            move_kind: 1,
            destination_host: String::new(),
            include_storage: true,
            destination_storage_path: r"C:\ProgramData\Microsoft\Windows\Hyper-V".to_owned(),
            move_all_single_folder: true,
            destination_root: r"C:\Users\Public\Documents\Hyper-V".to_owned(),
            vhd_destination: String::new(),
            snapshot_destination: String::new(),
            smart_paging_destination: String::new(),
        }
    }
}

/// Open the multi-step Move Virtual Machine Wizard for `vm_id` / `vm_name`.
pub fn open_move_vm_wizard(state: &AppState, server_key: String, vm_id: String, vm_name: String) -> Result<()> {
    let scope = state.scope.clone();
    let step_sig = scope.signal(0usize);
    let draft = Rc::new(RefCell::new(MoveDraft::default()));

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Move Virtual Machine Wizard — {vm_name}"))?;
    window.set_width(700.0)?;
    window.set_height(490.0)?;

    let root = DockPanel::new()?;
    let steps = ["Choose Move Type", "Specify Destination", "Summary"];

    // Footer buttons
    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let prev_btn = Button::new()?;
    prev_btn.set_content("< Previous")?;
    prev_btn.on_click(&scope, move |_| {
        step_sig.update(|s| *s = s.saturating_sub(1));
    })?;

    let next_btn = Button::new()?;
    next_btn.classes()?.add("primary")?;
    next_btn.set_content("Next >")?;
    {
        let st = state.clone();
        let sk = server_key;
        let vid = vm_id;
        let d_ref = Rc::clone(&draft);
        let win = window.clone();
        next_btn.on_click(&scope, move |_| {
            let cur = step_sig.get_untracked();
            if cur + 1 < steps.len() {
                step_sig.set(cur + 1);
            } else {
                let d = d_ref.borrow();
                let spec = if d.move_kind == 0 {
                    MoveVmSpec::MoveToHost {
                        vm_id: vid.clone(),
                        destination_host: d.destination_host.clone(),
                        include_storage: d.include_storage,
                        destination_storage_path: d.destination_storage_path.clone(),
                    }
                } else {
                    MoveVmSpec::MoveStorage {
                        vm_id: vid.clone(),
                        destination_root: d.destination_root.clone(),
                        move_all_to_single_location: d.move_all_single_folder,
                        vhd_destination: d.vhd_destination.clone(),
                        snapshot_destination: d.snapshot_destination.clone(),
                        smart_paging_destination: d.smart_paging_destination.clone(),
                    }
                };
                st.backend.send(BackendCmd::MoveVm {
                    server_key: sk.clone(),
                    spec,
                });
                let _ = win.close();
            }
        })?;
    }

    let cancel_btn = Button::new()?;
    cancel_btn.set_content("Cancel")?;
    {
        let win = window.clone();
        cancel_btn.on_click(&scope, move |_| {
            let _ = win.close();
        })?;
    }

    footer.children()?.add(prev_btn.clone())?;
    footer.children()?.add(next_btn.clone())?;
    footer.children()?.add(cancel_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    // Left step rail + right step body
    let body = Grid::new()?;
    body.set_column_definitions("210,*")?;

    let rail = StackPanel::new()?;
    rail.set_orientation(Orientation::Vertical)?;
    rail.set_margin(Thickness::uniform(14.0))?;
    rail.set_spacing(6.0)?;
    let rail_border = Border::new()?;
    rail_border.classes()?.add("pane")?;
    rail_border.set_child(&rail)?;
    Grid::set_column(&rail_border, 0)?;

    let page = StackPanel::new()?;
    page.set_orientation(Orientation::Vertical)?;
    page.set_margin(Thickness::uniform(20.0))?;
    page.set_spacing(10.0)?;
    let page_scroll = ScrollViewer::new()?;
    page_scroll.set_content(&page)?;
    Grid::set_column(&page_scroll, 1)?;

    {
        let sc = scope.clone();
        let rail_ref = rail;
        let page_ref = page;
        let d_ref = Rc::clone(&draft);
        let prev_ref = prev_btn;
        let next_ref = next_btn;
        let _ = scope.effect(move || {
            let cur = step_sig.get();
            let _ = prev_ref.set_enabled(cur > 0);
            let _ = next_ref.set_content(if cur + 1 == steps.len() { "Finish" } else { "Next >" });

            if let Ok(r_children) = rail_ref.children() {
                let _ = r_children.clear();
                for (idx, label) in steps.iter().enumerate() {
                    if let Ok(tb) = TextBlock::new() {
                        let _ = tb.set_text(format!("{}. {label}", idx + 1));
                        if idx == cur {
                            let _ = tb.set_font_weight(FontWeight::DemiBold);
                            let _ = tb.set_foreground(theme::ACCENT);
                        } else {
                            let _ = tb.classes().and_then(|c| c.add("muted"));
                        }
                        let _ = r_children.add(tb);
                    }
                }
            }

            let Ok(children) = page_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let _ = render_move_step(&sc, &vm_name, &d_ref, cur, &children);
            Ok(())
        });
    }

    body.children()?.add(rail_border)?;
    body.children()?.add(page_scroll)?;
    root.children()?.add(footer_border)?;
    root.children()?.add(body)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

fn render_move_step(
    scope: &rustolonia::AppScope,
    vm_name: &str,
    draft: &Rc<RefCell<MoveDraft>>,
    step: usize,
    children: &rustolonia::ControlList,
) -> Result<()> {
    match step {
        0 => {
            add_title(children, "Choose Move Type")?;
            add_muted(
                children,
                &format!("Select how you want to move virtual machine '{vm_name}'."),
            )?;
            let combo = ComboBox::new()?;
            for label in [
                "Move the virtual machine to another Hyper-V host (Live Migration)",
                "Move the virtual machine's storage on this host",
            ] {
                let item = ComboBoxItem::new()?;
                item.set_content(label)?;
                combo.items()?.add(item)?;
            }
            combo.set_selected_index(draft.borrow().move_kind as i32)?;
            let d = Rc::clone(draft);
            let c_ref = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                d.borrow_mut().move_kind = usize::try_from(c_ref.selected_index().unwrap_or(1)).unwrap_or(1);
            })?;
            children.add(combo)?;
        }
        1 => {
            let snap = draft.borrow();
            if snap.move_kind == 0 {
                let host = snap.destination_host.clone();
                let inc = snap.include_storage;
                let dest = snap.destination_storage_path.clone();
                drop(snap);

                add_title(children, "Specify Destination Computer")?;
                add_field(
                    scope,
                    children,
                    "Destination Hyper-V server name or FQDN:",
                    &host,
                    "e.g. hv02.corp.local",
                    {
                        let d = Rc::clone(draft);
                        move |v| d.borrow_mut().destination_host = v
                    },
                )?;
                let cb = CheckBox::new()?;
                cb.set_content("Move virtual machine data (VHDs, checkpoints, configuration) along with VM")?;
                cb.set_checked(Some(inc))?;
                let d_cb = Rc::clone(draft);
                let cb_ref = cb.clone();
                cb.on_is_checked_changed(scope, move |_| {
                    d_cb.borrow_mut().include_storage = cb_ref.is_checked().ok().flatten() == Some(true);
                })?;
                children.add(cb)?;
                add_field(
                    scope,
                    children,
                    "Destination folder on target host (when moving data):",
                    &dest,
                    r"C:\ProgramData\Microsoft\Windows\Hyper-V",
                    {
                        let d = Rc::clone(draft);
                        move |v| d.borrow_mut().destination_storage_path = v
                    },
                )?;
            } else {
                let single = snap.move_all_single_folder;
                let root = snap.destination_root.clone();
                let vhd = snap.vhd_destination.clone();
                let snap_dir = snap.snapshot_destination.clone();
                let swap_dir = snap.smart_paging_destination.clone();
                drop(snap);

                add_title(children, "Choose Storage Destination")?;
                let cb = CheckBox::new()?;
                cb.set_content("Move all of the virtual machine's data to a single location")?;
                cb.set_checked(Some(single))?;
                let d_cb = Rc::clone(draft);
                let cb_ref = cb.clone();
                cb.on_is_checked_changed(scope, move |_| {
                    d_cb.borrow_mut().move_all_single_folder = cb_ref.is_checked().ok().flatten() == Some(true);
                })?;
                children.add(cb)?;

                add_field(
                    scope,
                    children,
                    "Primary destination folder:",
                    &root,
                    r"D:\Hyper-V\VMs",
                    {
                        let d = Rc::clone(draft);
                        move |v| d.borrow_mut().destination_root = v
                    },
                )?;
                add_field(
                    scope,
                    children,
                    "Optional Virtual Hard Disks folder (when placing items separately):",
                    &vhd,
                    "Leave blank to use primary folder",
                    {
                        let d = Rc::clone(draft);
                        move |v| d.borrow_mut().vhd_destination = v
                    },
                )?;
                add_field(
                    scope,
                    children,
                    "Optional Checkpoints folder:",
                    &snap_dir,
                    "Leave blank to use primary folder",
                    {
                        let d = Rc::clone(draft);
                        move |v| d.borrow_mut().snapshot_destination = v
                    },
                )?;
                add_field(
                    scope,
                    children,
                    "Optional Smart Paging folder:",
                    &swap_dir,
                    "Leave blank to use primary folder",
                    {
                        let d = Rc::clone(draft);
                        move |v| d.borrow_mut().smart_paging_destination = v
                    },
                )?;
            }
        }
        _ => {
            let d = draft.borrow();
            add_title(children, "Completing Move Wizard")?;
            let summary = if d.move_kind == 0 {
                format!(
                    "Virtual Machine:  {vm_name}\n\
                     Operation:        Move Virtual Machine to Host\n\
                     Target Host:      {}\n\
                     Move Storage:     {}\n\
                     Storage Folder:   {}",
                    d.destination_host,
                    if d.include_storage {
                        "Yes"
                    } else {
                        "No (shared storage)"
                    },
                    d.destination_storage_path
                )
            } else {
                format!(
                    "Virtual Machine:  {vm_name}\n\
                     Operation:        Move Virtual Machine Storage\n\
                     Single Location:  {}\n\
                     Destination Root: {}",
                    if d.move_all_single_folder {
                        "Yes"
                    } else {
                        "Per-item folders"
                    },
                    d.destination_root
                )
            };
            let tb = TextBlock::new()?;
            tb.set_text(&summary)?;
            tb.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
            children.add(tb)?;
        }
    }
    Ok(())
}

fn add_title(children: &rustolonia::ControlList, text: &str) -> Result<()> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("dialog-title")?;
    tb.set_text(text)?;
    children.add(tb)?;
    Ok(())
}

fn add_muted(children: &rustolonia::ControlList, text: &str) -> Result<()> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("muted")?;
    tb.set_text(text)?;
    tb.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    children.add(tb)?;
    Ok(())
}

fn add_field(
    scope: &rustolonia::AppScope,
    children: &rustolonia::ControlList,
    label: &str,
    initial: &str,
    placeholder: &str,
    mut on_change: impl FnMut(String) + 'static,
) -> Result<()> {
    let lbl = TextBlock::new()?;
    lbl.set_text(label)?;
    children.add(lbl)?;
    let tb = TextBox::new()?;
    tb.set_placeholder_text(placeholder)?;
    tb.set_text(initial)?;
    let tb_ref = tb.clone();
    tb.on_text_changed(scope, move |_| {
        if let Ok(Some(v)) = tb_ref.text() {
            on_change(v);
        }
    })?;
    children.add(tb)?;
    Ok(())
}
