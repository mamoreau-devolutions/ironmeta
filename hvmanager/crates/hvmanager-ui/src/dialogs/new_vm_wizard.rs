//! Multi-step New Virtual Machine Wizard wired to `Msvm_VirtualSystemManagementService::DefineSystem`.

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::{NewVmDiskOption, NewVmSpec, VirtualSwitchInfo};
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment,
    Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;

#[derive(Clone)]
struct WizardDraft {
    name: String,
    store_path: String,
    generation: u8,
    startup_memory_mb: u64,
    dynamic_memory: bool,
    switch_idx: usize, // 0 == Not Connected, 1.. == switches[idx - 1]
    disk_mode: usize,  // 0 == Create New, 1 == Use Existing, 2 == Attach Later
    vhd_path: String,
    vhd_size_gb: u64,
    iso_path: String,
}

const STEPS: [&str; 7] = [
    "1. Specify Name and Location",
    "2. Specify Generation",
    "3. Assign Memory",
    "4. Configure Networking",
    "5. Connect Virtual Hard Disk",
    "6. Installation Options",
    "7. Summary",
];

/// Open the multi-step New Virtual Machine Wizard for `server_key`.
pub fn open_new_vm_wizard(state: &AppState, server_key: String, switches: Vec<VirtualSwitchInfo>) -> Result<()> {
    let scope = state.scope.clone();
    let step_sig = scope.signal(0usize);
    let draft = Rc::new(RefCell::new(WizardDraft {
        name: "New Virtual Machine".to_owned(),
        store_path: String::new(),
        generation: 2,
        startup_memory_mb: 4096,
        dynamic_memory: true,
        switch_idx: 0,
        disk_mode: 0,
        vhd_path: r"C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\New Virtual Machine.vhdx".to_owned(),
        vhd_size_gb: 64,
        iso_path: String::new(),
    }));

    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title(format!("New Virtual Machine Wizard — {server_key}"))?;
    window.set_width(740.0)?;
    window.set_height(500.0)?;

    let root = DockPanel::new()?;

    // Footer: Previous / Next / Finish / Cancel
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
    next_btn.set_content("Next >")?;
    next_btn.on_click(&scope, move |_| {
        step_sig.update(|s| {
            if *s + 1 < STEPS.len() {
                *s += 1;
            }
        });
    })?;

    let finish_btn = Button::new()?;
    finish_btn.classes()?.add("primary")?;
    finish_btn.set_content("Finish")?;
    {
        let st = state.clone();
        let sk = server_key;
        let d = Rc::clone(&draft);
        let sw_finish = switches.clone();
        let win = window.clone();
        finish_btn.on_click(&scope, move |_| {
            let snap = d.borrow().clone();
            let switch_id = if snap.switch_idx > 0 {
                sw_finish.get(snap.switch_idx - 1).map(|s| s.id.clone())
            } else {
                None
            };
            let disk_option = match snap.disk_mode {
                0 => NewVmDiskOption::CreateNew {
                    path: snap.vhd_path,
                    size_gb: snap.vhd_size_gb.max(1),
                },
                1 => NewVmDiskOption::UseExisting { path: snap.vhd_path },
                _ => NewVmDiskOption::AttachLater,
            };
            let spec = NewVmSpec {
                name: snap.name,
                store_path: (!snap.store_path.trim().is_empty()).then_some(snap.store_path),
                generation: snap.generation,
                startup_memory_mb: snap.startup_memory_mb.max(32),
                dynamic_memory: snap.dynamic_memory,
                switch_id,
                disk_option,
                install_iso_path: (!snap.iso_path.trim().is_empty()).then_some(snap.iso_path),
            };
            st.backend.send(BackendCmd::CreateVm {
                server_key: sk.clone(),
                spec,
            });
            let _ = win.close();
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
    footer.children()?.add(finish_btn)?;
    footer.children()?.add(cancel_btn)?;

    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    // Two-pane wizard layout: Left steps list | Right current step content
    let grid = Grid::new()?;
    grid.set_column_definitions("250,*")?;

    let steps_panel = StackPanel::new()?;
    steps_panel.set_orientation(Orientation::Vertical)?;
    steps_panel.set_margin(Thickness::uniform(12.0))?;
    steps_panel.set_spacing(6.0)?;

    {
        let sp = steps_panel.clone();
        let sc = scope.clone();
        let pb = prev_btn;
        let nb = next_btn;
        let _ = scope.effect(move || {
            let cur = step_sig.get();
            let _ = pb.set_enabled(cur > 0);
            let _ = nb.set_enabled(cur + 1 < STEPS.len());

            let Ok(children) = sp.children() else {
                return Ok(());
            };
            let _ = children.clear();
            for (idx, label) in STEPS.iter().enumerate() {
                if let Ok(btn) = Button::new() {
                    let _ = btn
                        .classes()
                        .and_then(|c| c.add(if idx == cur { "nav-item-selected" } else { "nav-item" }));
                    let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
                    let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);
                    if let Ok(tb) = TextBlock::new() {
                        let _ = tb.set_text(label);
                        if idx == cur {
                            let _ = tb.set_font_weight(FontWeight::DemiBold);
                        }
                        let _ = btn.set_content(&tb);
                    }
                    let _ = btn.on_click(&sc, move |_| step_sig.set(idx));
                    let _ = children.add(btn);
                }
            }
            Ok(())
        });
    }

    let left_border = Border::new()?;
    left_border.classes()?.add("pane")?;
    left_border.set_child(&steps_panel)?;
    Grid::set_column(&left_border, 0)?;

    let page_panel = StackPanel::new()?;
    page_panel.set_orientation(Orientation::Vertical)?;
    page_panel.set_margin(Thickness::uniform(20.0))?;
    page_panel.set_spacing(10.0)?;

    {
        let pp = page_panel.clone();
        let sc = scope.clone();
        let d = Rc::clone(&draft);
        let sw_list = switches;
        let _ = scope.effect(move || {
            let cur = step_sig.get();
            let Ok(children) = pp.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let _ = render_step(&sc, cur, &d, &sw_list, &children);
            Ok(())
        });
    }

    let right_scroll = ScrollViewer::new()?;
    right_scroll.set_content(&page_panel)?;
    Grid::set_column(&right_scroll, 1)?;

    grid.children()?.add(left_border)?;
    grid.children()?.add(right_scroll)?;

    root.children()?.add(footer_border)?;
    root.children()?.add(grid)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

fn render_step(
    scope: &rustolonia::AppScope,
    step: usize,
    draft: &Rc<RefCell<WizardDraft>>,
    switches: &[VirtualSwitchInfo],
    children: &rustolonia::ControlList,
) -> Result<()> {
    let snap = draft.borrow().clone();
    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text(STEPS[step])?;
    children.add(title)?;

    match step {
        0 => {
            add_text(scope, children, "Virtual machine name:", &snap.name, {
                let d = Rc::clone(draft);
                move |v| d.borrow_mut().name = v
            })?;
            add_text(
                scope,
                children,
                "Optional custom store path on Hyper-V host (blank = host default):",
                &snap.store_path,
                {
                    let d = Rc::clone(draft);
                    move |v| d.borrow_mut().store_path = v
                },
            )?;
        }
        1 => {
            let combo = ComboBox::new()?;
            for label in [
                "Generation 1 (BIOS, IDE, Legacy NIC — older OSes)",
                "Generation 2 (UEFI, Secure Boot, vTPM, SCSI — recommended)",
            ] {
                let item = ComboBoxItem::new()?;
                item.set_content(label)?;
                combo.items()?.add(item)?;
            }
            combo.set_selected_index(if snap.generation == 2 { 1 } else { 0 })?;
            let d = Rc::clone(draft);
            let r = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                d.borrow_mut().generation = if r.selected_index().unwrap_or(1) == 1 { 2 } else { 1 };
            })?;
            children.add(combo)?;
        }
        2 => {
            add_text(
                scope,
                children,
                "Startup memory (MB):",
                &snap.startup_memory_mb.to_string(),
                {
                    let d = Rc::clone(draft);
                    move |v| {
                        if let Ok(mb) = v.trim().parse::<u64>() {
                            d.borrow_mut().startup_memory_mb = mb;
                        }
                    }
                },
            )?;
            let dyn_cb = CheckBox::new()?;
            dyn_cb.set_content("Use Dynamic Memory for this virtual machine")?;
            dyn_cb.set_checked(Some(snap.dynamic_memory))?;
            let d = Rc::clone(draft);
            let r = dyn_cb.clone();
            dyn_cb.on_is_checked_changed(scope, move |_| {
                d.borrow_mut().dynamic_memory = r.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(dyn_cb)?;
        }
        3 => {
            let lbl = TextBlock::new()?;
            lbl.set_text("Virtual Switch connection:")?;
            children.add(lbl)?;
            let combo = ComboBox::new()?;
            let none_item = ComboBoxItem::new()?;
            none_item.set_content("Not Connected")?;
            combo.items()?.add(none_item)?;
            for sw in switches {
                let item = ComboBoxItem::new()?;
                item.set_content(format!("{} ({})", sw.name, sw.switch_type.label()))?;
                combo.items()?.add(item)?;
            }
            combo.set_selected_index(snap.switch_idx as i32)?;
            let d = Rc::clone(draft);
            let r = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                d.borrow_mut().switch_idx = usize::try_from(r.selected_index().unwrap_or(0)).unwrap_or(0);
            })?;
            children.add(combo)?;
        }
        4 => {
            let combo = ComboBox::new()?;
            for opt in [
                "Create a new dynamically expanding VHDX",
                "Use an existing virtual hard disk",
                "Attach a virtual hard disk later",
            ] {
                let item = ComboBoxItem::new()?;
                item.set_content(opt)?;
                combo.items()?.add(item)?;
            }
            combo.set_selected_index(snap.disk_mode as i32)?;
            let d = Rc::clone(draft);
            let r = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                d.borrow_mut().disk_mode = usize::try_from(r.selected_index().unwrap_or(0)).unwrap_or(0);
            })?;
            children.add(combo)?;

            add_text(
                scope,
                children,
                "Virtual hard disk path on host (.vhdx / .vhd):",
                &snap.vhd_path,
                {
                    let d = Rc::clone(draft);
                    move |v| d.borrow_mut().vhd_path = v
                },
            )?;
            add_text(
                scope,
                children,
                "Disk size (GB, when creating new VHDX):",
                &snap.vhd_size_gb.to_string(),
                {
                    let d = Rc::clone(draft);
                    move |v| {
                        if let Ok(gb) = v.trim().parse::<u64>() {
                            d.borrow_mut().vhd_size_gb = gb;
                        }
                    }
                },
            )?;
        }
        5 => {
            add_text(
                scope,
                children,
                "Optional bootable ISO image file path on Hyper-V host (blank = install later):",
                &snap.iso_path,
                {
                    let d = Rc::clone(draft);
                    move |v| d.borrow_mut().iso_path = v
                },
            )?;
        }
        _ => {
            let sw_name = if snap.switch_idx > 0 {
                switches
                    .get(snap.switch_idx - 1)
                    .map(|s| s.name.as_str())
                    .unwrap_or("Not Connected")
            } else {
                "Not Connected"
            };
            let disk_desc = match snap.disk_mode {
                0 => format!("Create {} GB VHDX at {}", snap.vhd_size_gb, snap.vhd_path),
                1 => format!("Use existing disk: {}", snap.vhd_path),
                _ => "Attach later".to_owned(),
            };
            let summary = TextBlock::new()?;
            summary.set_text(format!(
                "Name: {}\n\
                 Generation: Generation {}\n\
                 Startup Memory: {} MB (Dynamic: {})\n\
                 Network: {sw_name}\n\
                 Hard Disk: {disk_desc}\n\
                 Install ISO: {}\n\n\
                 Click Finish to create this virtual machine on the Hyper-V host.",
                snap.name,
                snap.generation,
                snap.startup_memory_mb,
                if snap.dynamic_memory { "Yes" } else { "No" },
                if snap.iso_path.is_empty() {
                    "None"
                } else {
                    &snap.iso_path
                },
            ))?;
            summary.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
            children.add(summary)?;
        }
    }
    Ok(())
}

fn add_text(
    scope: &rustolonia::AppScope,
    children: &rustolonia::ControlList,
    label: &str,
    initial: &str,
    mut on_change: impl FnMut(String) + 'static,
) -> Result<()> {
    let lbl = TextBlock::new()?;
    lbl.set_text(label)?;
    children.add(lbl)?;
    let tb = TextBox::new()?;
    tb.set_text(initial)?;
    let r = tb.clone();
    tb.on_text_changed(scope, move |_| {
        if let Ok(Some(val)) = r.text() {
            on_change(val);
        }
    })?;
    children.add(tb)?;
    Ok(())
}
