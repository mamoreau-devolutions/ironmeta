//! Virtual Machine Settings dialog (full 2-pane Hardware + Management parity with Hyper-V Manager).

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::{
    AutoStartAction, AutoStopAction, CheckpointPolicy, DriveKind, SECURE_BOOT_TEMPLATES, VirtualSwitchInfo,
    VmFullConfig,
};
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment,
    Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::dialogs;
use crate::icons;
use crate::state::AppState;
use crate::theme;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SettingsSection {
    AddHardware,
    FirmwareOrBios,
    Security,
    Memory,
    Processor,
    Storage,
    NetworkAdapters,
    FibreChannel,
    ComPorts,
    NameAndNotes,
    IntegrationServices,
    Checkpoints,
    SmartPaging,
    AutoStart,
    AutoStop,
}

/// Request full VM configuration from WMI and open the VM Settings dialog once loaded.
pub fn open_vm_settings_dialog(state: &AppState, server_key: String, vm_id: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_vm_config = Some(Box::new(move |sk, config, switches| {
        let _ = show_vm_settings_window(&st, sk, config, switches);
    }));
    state.backend.send(BackendCmd::LoadVmConfig { server_key, vm_id });
}

fn show_vm_settings_window(
    state: &AppState,
    server_key: String,
    initial_config: VmFullConfig,
    initial_switches: Vec<VirtualSwitchInfo>,
) -> Result<()> {
    let scope = state.scope.clone();
    let cfg = Rc::new(RefCell::new(initial_config.clone()));
    let switches_rc = Rc::new(RefCell::new(initial_switches));
    let section_sig = scope.signal(SettingsSection::Memory);
    let rev_sig = scope.signal(0u64);

    // Keep dialog in sync when hardware devices are added/updated/removed asynchronously
    {
        let c_ref = Rc::clone(&cfg);
        let sw_ref = Rc::clone(&switches_rc);
        state.dialog_handlers.borrow_mut().on_vm_config = Some(Box::new(move |_, updated, switches| {
            *c_ref.borrow_mut() = updated;
            *sw_ref.borrow_mut() = switches;
            rev_sig.update(|r| *r += 1);
        }));
    }

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Settings for {} on {}", initial_config.name, server_key))?;
    window.set_width(880.0)?;
    window.set_height(640.0)?;

    let root = DockPanel::new()?;

    // Bottom button bar (OK / Apply / Cancel)
    let footer_bar = StackPanel::new()?;
    footer_bar.set_orientation(Orientation::Horizontal)?;
    footer_bar.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer_bar.set_spacing(8.0)?;
    footer_bar.set_margin(Thickness::uniform(12.0))?;

    let ok_btn = Button::new()?;
    ok_btn.classes()?.add("primary")?;
    ok_btn.set_content("OK")?;
    {
        let st = state.clone();
        let sk = server_key.clone();
        let cfg_save = Rc::clone(&cfg);
        let win = window.clone();
        ok_btn.on_click(&scope, move |_| {
            st.backend.send(BackendCmd::SaveVmConfig {
                server_key: sk.clone(),
                config: Box::new(cfg_save.borrow().clone()),
            });
            let _ = win.close();
        })?;
    }

    let apply_btn = Button::new()?;
    apply_btn.set_content("Apply")?;
    {
        let st = state.clone();
        let sk = server_key.clone();
        let cfg_save = Rc::clone(&cfg);
        apply_btn.on_click(&scope, move |_| {
            st.backend.send(BackendCmd::SaveVmConfig {
                server_key: sk.clone(),
                config: Box::new(cfg_save.borrow().clone()),
            });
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

    footer_bar.children()?.add(ok_btn)?;
    footer_bar.children()?.add(apply_btn)?;
    footer_bar.children()?.add(cancel_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer_bar)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    // Two-pane body
    let body_grid = Grid::new()?;
    body_grid.set_column_definitions("235,*")?;

    let nav_panel = StackPanel::new()?;
    nav_panel.set_orientation(Orientation::Vertical)?;
    nav_panel.set_margin(Thickness::uniform(8.0))?;
    nav_panel.set_spacing(2.0)?;

    type NavEntry = (&'static str, &'static str, SettingsSection);
    type NavGroup = (&'static str, Vec<NavEntry>);
    let generation = initial_config.generation;
    let nav_items: Vec<NavGroup> = vec![
        (
            "Hardware",
            vec![
                ("Add Hardware", icons::PLUS, SettingsSection::AddHardware),
                (
                    if generation == 2 { "Firmware" } else { "BIOS" },
                    icons::SETTINGS,
                    SettingsSection::FirmwareOrBios,
                ),
                ("Security", icons::SHIELD, SettingsSection::Security),
                ("Memory", icons::MEMORY, SettingsSection::Memory),
                ("Processor & NUMA", icons::CPU, SettingsSection::Processor),
                ("Storage / Drives", icons::DISK, SettingsSection::Storage),
                ("Network Adapters", icons::SWITCH, SettingsSection::NetworkAdapters),
                ("Fibre Channel", icons::SAN, SettingsSection::FibreChannel),
                ("COM Ports", icons::SERVER, SettingsSection::ComPorts),
            ],
        ),
        (
            "Management",
            vec![
                ("Name & Notes", icons::RENAME, SettingsSection::NameAndNotes),
                (
                    "Integration Services",
                    icons::SETTINGS,
                    SettingsSection::IntegrationServices,
                ),
                ("Checkpoints", icons::CHECKPOINT, SettingsSection::Checkpoints),
                ("Smart Paging Location", icons::DISK, SettingsSection::SmartPaging),
                ("Automatic Start Action", icons::PLAY, SettingsSection::AutoStart),
                ("Automatic Stop Action", icons::POWER, SettingsSection::AutoStop),
            ],
        ),
    ];

    {
        let nav_ref = nav_panel.clone();
        let sc = scope.clone();
        let _ = scope.effect(move || {
            let active = section_sig.get();
            let Ok(children) = nav_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();
            for (group, entries) in &nav_items {
                if let Ok(hdr) = TextBlock::new() {
                    let _ = hdr.classes().and_then(|c| c.add("section-heading"));
                    let _ = hdr.set_margin(Thickness::new(4.0, 8.0, 4.0, 2.0));
                    let _ = hdr.set_text(group);
                    let _ = children.add(hdr);
                }
                for (label, svg, sec) in entries {
                    let is_sel = *sec == active;
                    let Ok(btn) = Button::new() else {
                        continue;
                    };
                    let _ = btn
                        .classes()
                        .and_then(|c| c.add(if is_sel { "nav-item-selected" } else { "nav-item" }));
                    let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
                    let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);
                    if let Ok(row) = StackPanel::new() {
                        let _ = row.set_orientation(Orientation::Horizontal);
                        let _ = row.set_spacing(6.0);
                        let tint = if is_sel { Some(theme::ACCENT) } else { None };
                        if let Ok(ic) = icons::icon_el(svg, 13.0, tint).build(&sc) {
                            let _ = row.children().and_then(|c| c.add(ic));
                        }
                        if let Ok(tb) = TextBlock::new() {
                            let _ = tb.set_text(label);
                            if is_sel {
                                let _ = tb.set_font_weight(FontWeight::DemiBold);
                            }
                            let _ = row.children().and_then(|c| c.add(tb));
                        }
                        let _ = btn.set_content(&row);
                    }
                    let target = sec.clone();
                    let _ = btn.on_click(&sc, move |_| section_sig.set(target.clone()));
                    let _ = children.add(btn);
                }
            }
            Ok(())
        });
    }

    let nav_scroll = ScrollViewer::new()?;
    nav_scroll.set_content(&nav_panel)?;
    let nav_border = Border::new()?;
    nav_border.classes()?.add("pane")?;
    nav_border.set_child(&nav_scroll)?;
    Grid::set_column(&nav_border, 0)?;

    // Right pane page container
    let page_panel = StackPanel::new()?;
    page_panel.set_orientation(Orientation::Vertical)?;
    page_panel.set_margin(Thickness::uniform(18.0))?;
    page_panel.set_spacing(10.0)?;

    {
        let page_ref = page_panel.clone();
        let st = state.clone();
        let sk = server_key;
        let cfg_ref = Rc::clone(&cfg);
        let sw_ref = Rc::clone(&switches_rc);
        let _ = scope.effect(move || {
            let active = section_sig.get();
            let _ = rev_sig.get();
            let Ok(children) = page_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let switches = sw_ref.borrow().clone();
            let _ = render_settings_section(&st, &sk, &cfg_ref, &switches, rev_sig, &active, &children);
            Ok(())
        });
    }

    let page_scroll = ScrollViewer::new()?;
    page_scroll.set_content(&page_panel)?;
    Grid::set_column(&page_scroll, 1)?;

    body_grid.children()?.add(nav_border)?;
    body_grid.children()?.add(page_scroll)?;

    root.children()?.add(footer_border)?;
    root.children()?.add(body_grid)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

fn render_settings_section(
    state: &AppState,
    server_key: &str,
    cfg: &Rc<RefCell<VmFullConfig>>,
    switches: &[VirtualSwitchInfo],
    rev_sig: rustolonia::Signal<u64>,
    section: &SettingsSection,
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;
    let snap = cfg.borrow().clone();

    match section {
        SettingsSection::AddHardware => {
            add_page_title(
                children,
                "Add Hardware",
                "Attach virtual network adapters, storage controllers, drives, or Fibre Channel adapters to this VM.",
            )?;

            // Network Adapter / Legacy Network Adapter
            add_section_heading(children, "Networking")?;
            let sw_combo = ComboBox::new()?;
            let none_item = ComboBoxItem::new()?;
            none_item.set_content("Not connected")?;
            sw_combo.items()?.add(none_item)?;
            for sw in switches {
                let item = ComboBoxItem::new()?;
                item.set_content(&sw.name)?;
                sw_combo.items()?.add(item)?;
            }
            sw_combo.set_selected_index(if switches.is_empty() { 0 } else { 1 })?;
            children.add(sw_combo.clone())?;

            let nic_row = StackPanel::new()?;
            nic_row.set_orientation(Orientation::Horizontal)?;
            nic_row.set_spacing(8.0)?;

            let add_nic = Button::new()?;
            add_nic.classes()?.add("primary")?;
            add_nic.set_content("Add Network Adapter")?;
            {
                let st_n = state.clone();
                let sk_n = server_key.to_owned();
                let vid_n = snap.vm_id.clone();
                let sw_ids: Vec<String> = switches.iter().map(|s| s.id.clone()).collect();
                let combo_ref = sw_combo.clone();
                add_nic.on_click(scope, move |_| {
                    let idx = combo_ref.selected_index().unwrap_or(0);
                    let switch_id = (idx > 0).then(|| sw_ids.get((idx - 1) as usize).cloned()).flatten();
                    st_n.backend.send(BackendCmd::AddNetworkAdapter {
                        server_key: sk_n.clone(),
                        vm_id: vid_n.clone(),
                        switch_id,
                    });
                })?;
            }
            nic_row.children()?.add(add_nic)?;

            if snap.generation == 1 {
                let add_leg = Button::new()?;
                add_leg.set_content("Add Legacy Network Adapter (Gen 1)")?;
                let st_l = state.clone();
                let sk_l = server_key.to_owned();
                let vid_l = snap.vm_id.clone();
                let sw_ids: Vec<String> = switches.iter().map(|s| s.id.clone()).collect();
                let combo_ref = sw_combo;
                add_leg.on_click(scope, move |_| {
                    let idx = combo_ref.selected_index().unwrap_or(0);
                    let switch_id = (idx > 0).then(|| sw_ids.get((idx - 1) as usize).cloned()).flatten();
                    st_l.backend.send(BackendCmd::AddLegacyNetworkAdapter {
                        server_key: sk_l.clone(),
                        vm_id: vid_l.clone(),
                        switch_id,
                    });
                })?;
                nic_row.children()?.add(add_leg)?;
            }
            children.add(nic_row)?;

            // Controllers & FC
            add_section_heading(children, "Controllers & Host Bus Adapters")?;
            let ctrl_row = StackPanel::new()?;
            ctrl_row.set_orientation(Orientation::Horizontal)?;
            ctrl_row.set_spacing(8.0)?;

            let add_scsi = Button::new()?;
            add_scsi.set_content("Add SCSI Controller")?;
            {
                let st_s = state.clone();
                let sk_s = server_key.to_owned();
                let vid_s = snap.vm_id.clone();
                add_scsi.on_click(scope, move |_| {
                    st_s.backend.send(BackendCmd::AddScsiController {
                        server_key: sk_s.clone(),
                        vm_id: vid_s.clone(),
                    });
                })?;
            }
            ctrl_row.children()?.add(add_scsi)?;

            let add_fc = Button::new()?;
            add_fc.set_content("Add Fibre Channel Adapter")?;
            {
                let st_f = state.clone();
                let sk_f = server_key.to_owned();
                let vid_f = snap.vm_id.clone();
                add_fc.on_click(scope, move |_| {
                    st_f.backend.send(BackendCmd::AddFcAdapter {
                        server_key: sk_f.clone(),
                        vm_id: vid_f.clone(),
                        san_pool_id: None,
                    });
                })?;
            }
            ctrl_row.children()?.add(add_fc)?;
            children.add(ctrl_row)?;

            // Attach Hard Drive or DVD Drive onto an existing controller
            if !snap.controllers.is_empty() {
                add_section_heading(children, "Attach Drive to Controller")?;
                let c_combo = ComboBox::new()?;
                for c in &snap.controllers {
                    let item = ComboBoxItem::new()?;
                    item.set_content(&c.name)?;
                    c_combo.items()?.add(item)?;
                }
                c_combo.set_selected_index(0)?;
                children.add(c_combo.clone())?;

                let media_box = TextBox::new()?;
                media_box.set_placeholder_text("Optional VHD/VHDX or ISO path on host...")?;
                children.add(media_box.clone())?;

                let drv_row = StackPanel::new()?;
                drv_row.set_orientation(Orientation::Horizontal)?;
                drv_row.set_spacing(8.0)?;

                let add_hdd = Button::new()?;
                add_hdd.set_content("Add Hard Drive")?;
                {
                    let st_h = state.clone();
                    let sk_h = server_key.to_owned();
                    let vid_h = snap.vm_id.clone();
                    let ctrls = snap.controllers.clone();
                    let cc = c_combo.clone();
                    let mb = media_box.clone();
                    add_hdd.on_click(scope, move |_| {
                        let idx = usize::try_from(cc.selected_index().unwrap_or(0)).unwrap_or(0);
                        if let Some(ctrl) = ctrls.get(idx) {
                            let next_loc = (0..64)
                                .find(|loc| !ctrl.drives.iter().any(|d| d.controller_location == *loc))
                                .unwrap_or(ctrl.drives.len() as u32);
                            let path = mb.text().ok().flatten().unwrap_or_default();
                            st_h.backend.send(BackendCmd::AddHardDrive {
                                server_key: sk_h.clone(),
                                vm_id: vid_h.clone(),
                                controller_path: ctrl.path.clone(),
                                location: next_loc,
                                vhd_path: (!path.trim().is_empty()).then_some(path),
                            });
                        }
                    })?;
                }
                drv_row.children()?.add(add_hdd)?;

                let add_dvd = Button::new()?;
                add_dvd.set_content("Add DVD Drive")?;
                {
                    let st_d = state.clone();
                    let sk_d = server_key.to_owned();
                    let vid_d = snap.vm_id;
                    let ctrls = snap.controllers;
                    add_dvd.on_click(scope, move |_| {
                        let idx = usize::try_from(c_combo.selected_index().unwrap_or(0)).unwrap_or(0);
                        if let Some(ctrl) = ctrls.get(idx) {
                            let next_loc = (0..64)
                                .find(|loc| !ctrl.drives.iter().any(|d| d.controller_location == *loc))
                                .unwrap_or(ctrl.drives.len() as u32);
                            let path = media_box.text().ok().flatten().unwrap_or_default();
                            st_d.backend.send(BackendCmd::AddDvdDrive {
                                server_key: sk_d.clone(),
                                vm_id: vid_d.clone(),
                                controller_path: ctrl.path.clone(),
                                location: next_loc,
                                iso_path: (!path.trim().is_empty()).then_some(path),
                            });
                        }
                    })?;
                }
                drv_row.children()?.add(add_dvd)?;
                children.add(drv_row)?;
            }
        }

        SettingsSection::FirmwareOrBios => {
            let heading = if snap.generation == 2 {
                "Firmware (Generation 2 UEFI)"
            } else {
                "BIOS (Generation 1)"
            };
            add_page_title(
                children,
                heading,
                "Configure boot order, Secure Boot, and firmware policy.",
            )?;
            if snap.generation == 1 {
                let numlock = CheckBox::new()?;
                numlock.set_content("Enable Num Lock at boot")?;
                numlock.set_checked(Some(snap.bios_num_lock))?;
                let c = Rc::clone(cfg);
                let cb_ref = numlock.clone();
                numlock.on_is_checked_changed(scope, move |_| {
                    c.borrow_mut().bios_num_lock = cb_ref.is_checked().ok().flatten() == Some(true);
                })?;
                children.add(numlock)?;
            } else {
                let sb = CheckBox::new()?;
                sb.set_content("Enable Secure Boot")?;
                sb.set_checked(Some(snap.security.secure_boot_enabled))?;
                let c = Rc::clone(cfg);
                let cb_ref = sb.clone();
                sb.on_is_checked_changed(scope, move |_| {
                    c.borrow_mut().security.secure_boot_enabled = cb_ref.is_checked().ok().flatten() == Some(true);
                })?;
                children.add(sb)?;

                add_label(children, "Secure Boot Template:")?;
                let tpl_combo = ComboBox::new()?;
                let mut sel = 0i32;
                for (i, tpl) in SECURE_BOOT_TEMPLATES.iter().enumerate() {
                    let item = ComboBoxItem::new()?;
                    item.set_content(tpl.label)?;
                    tpl_combo.items()?.add(item)?;
                    if snap
                        .security
                        .secure_boot_template_id
                        .to_ascii_uppercase()
                        .contains(tpl.id)
                    {
                        sel = i as i32;
                    }
                }
                tpl_combo.set_selected_index(sel)?;
                let c_tpl = Rc::clone(cfg);
                let t_ref = tpl_combo.clone();
                tpl_combo.on_selection_changed(scope, move |_| {
                    let i = usize::try_from(t_ref.selected_index().unwrap_or(0)).unwrap_or(0);
                    if let Some(tpl) = SECURE_BOOT_TEMPLATES.get(i) {
                        c_tpl.borrow_mut().security.secure_boot_template_id = tpl.id.to_owned();
                    }
                })?;
                children.add(tpl_combo)?;
            }

            add_section_heading(children, "Boot Order (use Move Up / Move Down)")?;
            for (idx, item) in snap.boot_order.iter().enumerate() {
                let row = StackPanel::new()?;
                row.set_orientation(Orientation::Horizontal)?;
                row.set_spacing(6.0)?;

                let lbl = TextBlock::new()?;
                lbl.set_width(320.0)?;
                lbl.set_text(format!("{}. {item}", idx + 1))?;
                row.children()?.add(lbl)?;

                let up = Button::new()?;
                up.set_content("Move Up")?;
                up.set_enabled(idx > 0)?;
                {
                    let c = Rc::clone(cfg);
                    up.on_click(scope, move |_| {
                        let mut g = c.borrow_mut();
                        if idx > 0 && idx < g.boot_order.len() {
                            g.boot_order.swap(idx - 1, idx);
                            if idx < g.boot_source_paths.len() {
                                g.boot_source_paths.swap(idx - 1, idx);
                            }
                            rev_sig.update(|r| *r += 1);
                        }
                    })?;
                }
                row.children()?.add(up)?;

                let dn = Button::new()?;
                dn.set_content("Move Down")?;
                dn.set_enabled(idx + 1 < snap.boot_order.len())?;
                {
                    let c = Rc::clone(cfg);
                    dn.on_click(scope, move |_| {
                        let mut g = c.borrow_mut();
                        if idx + 1 < g.boot_order.len() {
                            g.boot_order.swap(idx, idx + 1);
                            if idx + 1 < g.boot_source_paths.len() {
                                g.boot_source_paths.swap(idx, idx + 1);
                            }
                            rev_sig.update(|r| *r += 1);
                        }
                    })?;
                }
                row.children()?.add(dn)?;
                children.add(row)?;
            }
        }

        SettingsSection::Security => {
            add_page_title(
                children,
                "Security",
                "Configure virtual Trusted Platform Module (vTPM), state encryption, and Shielded VM policy (Generation 2).",
            )?;
            let tpm = CheckBox::new()?;
            tpm.set_content("Enable Trusted Platform Module (vTPM)")?;
            tpm.set_checked(Some(snap.security.tpm_enabled))?;
            let c1 = Rc::clone(cfg);
            let tpm_ref = tpm.clone();
            tpm.on_is_checked_changed(scope, move |_| {
                c1.borrow_mut().security.tpm_enabled = tpm_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(tpm)?;

            let enc = CheckBox::new()?;
            enc.set_content("Encrypt state and virtual machine migration traffic")?;
            enc.set_checked(Some(snap.security.encrypt_state_and_migration))?;
            let c2 = Rc::clone(cfg);
            let enc_ref = enc.clone();
            enc.on_is_checked_changed(scope, move |_| {
                c2.borrow_mut().security.encrypt_state_and_migration =
                    enc_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(enc)?;

            let shield = CheckBox::new()?;
            shield.set_content("Enable Shielding (Shielded VM)")?;
            shield.set_checked(Some(snap.security.shielded))?;
            let c3 = Rc::clone(cfg);
            let sh_ref = shield.clone();
            shield.on_is_checked_changed(scope, move |_| {
                c3.borrow_mut().security.shielded = sh_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(shield)?;
        }

        SettingsSection::Memory => {
            add_page_title(
                children,
                "Memory",
                "Configure startup RAM and Dynamic Memory limits (MB).",
            )?;
            add_u64_field(scope, children, "Startup RAM (MB):", snap.memory.startup_mb, {
                let c = Rc::clone(cfg);
                move |v| c.borrow_mut().memory.startup_mb = v
            })?;

            let dyn_cb = CheckBox::new()?;
            dyn_cb.set_content("Enable Dynamic Memory")?;
            dyn_cb.set_checked(Some(snap.memory.dynamic_memory_enabled))?;
            let c_dyn = Rc::clone(cfg);
            let cb_ref = dyn_cb.clone();
            dyn_cb.on_is_checked_changed(scope, move |_| {
                c_dyn.borrow_mut().memory.dynamic_memory_enabled = cb_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(dyn_cb)?;

            add_u64_field(scope, children, "Minimum RAM (MB):", snap.memory.minimum_mb, {
                let c = Rc::clone(cfg);
                move |v| c.borrow_mut().memory.minimum_mb = v
            })?;
            add_u64_field(scope, children, "Maximum RAM (MB):", snap.memory.maximum_mb, {
                let c = Rc::clone(cfg);
                move |v| c.borrow_mut().memory.maximum_mb = v
            })?;
            add_u64_field(
                scope,
                children,
                "Memory buffer (%):",
                u64::from(snap.memory.buffer_percent),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().memory.buffer_percent = u32::try_from(v).unwrap_or(20)
                },
            )?;
            add_u64_field(
                scope,
                children,
                "Memory weight (0-10000):",
                u64::from(snap.memory.weight),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().memory.weight = u32::try_from(v).unwrap_or(5000)
                },
            )?;
        }

        SettingsSection::Processor => {
            add_page_title(
                children,
                "Processor & NUMA",
                "Configure virtual processors, resource controls, nested virtualization, compatibility, and virtual NUMA topology.",
            )?;
            add_u64_field(
                scope,
                children,
                "Number of virtual processors:",
                u64::from(snap.processor.virtual_processors),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().processor.virtual_processors = u32::try_from(v.max(1)).unwrap_or(1)
                },
            )?;
            add_u64_field(
                scope,
                children,
                "Virtual machine reserve (%):",
                u64::from(snap.processor.reserve_percent),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().processor.reserve_percent = u32::try_from(v.min(100)).unwrap_or(0)
                },
            )?;
            add_u64_field(
                scope,
                children,
                "Virtual machine limit (%):",
                u64::from(snap.processor.limit_percent),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().processor.limit_percent = u32::try_from(v.min(100)).unwrap_or(100)
                },
            )?;
            add_u64_field(
                scope,
                children,
                "Relative weight (1-10000):",
                u64::from(snap.processor.weight),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().processor.weight = u32::try_from(v.clamp(1, 10_000)).unwrap_or(100)
                },
            )?;

            let nested = CheckBox::new()?;
            nested.set_content("Expose virtualization extensions (enable Nested Virtualization)")?;
            nested.set_checked(Some(snap.processor.expose_virtualization_extensions))?;
            let c_nest = Rc::clone(cfg);
            let nest_ref = nested.clone();
            nested.on_is_checked_changed(scope, move |_| {
                c_nest.borrow_mut().processor.expose_virtualization_extensions =
                    nest_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(nested)?;

            let compat = CheckBox::new()?;
            compat.set_content("Migrate to a physical computer with a different processor version")?;
            compat.set_checked(Some(snap.processor.compatibility_for_migration))?;
            let c_comp = Rc::clone(cfg);
            let comp_ref = compat.clone();
            compat.on_is_checked_changed(scope, move |_| {
                c_comp.borrow_mut().processor.compatibility_for_migration =
                    comp_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(compat)?;

            let cpuid = CheckBox::new()?;
            cpuid.set_content("Run an older operating system, such as Windows NT (Limit CPUID)")?;
            cpuid.set_checked(Some(snap.processor.limit_cpuid))?;
            let c_cpuid = Rc::clone(cfg);
            let cpuid_ref = cpuid.clone();
            cpuid.on_is_checked_changed(scope, move |_| {
                c_cpuid.borrow_mut().processor.limit_cpuid = cpuid_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(cpuid)?;

            add_section_heading(children, "Virtual NUMA Topology")?;
            add_u64_field(
                scope,
                children,
                "Maximum number of processors per NUMA node:",
                u64::from(snap.processor.max_processors_per_numa_node),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().processor.max_processors_per_numa_node = u32::try_from(v).unwrap_or(0)
                },
            )?;
            add_u64_field(
                scope,
                children,
                "Maximum amount of memory (MB) per NUMA node:",
                snap.processor.max_memory_mb_per_numa_node,
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().processor.max_memory_mb_per_numa_node = v
                },
            )?;
            add_u64_field(
                scope,
                children,
                "Maximum NUMA nodes allowed on a socket:",
                u64::from(snap.processor.max_numa_nodes_per_socket),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().processor.max_numa_nodes_per_socket = u32::try_from(v).unwrap_or(0)
                },
            )?;
        }

        SettingsSection::Storage => {
            add_page_title(
                children,
                "Storage Controllers & Drives",
                "Manage IDE/SCSI controllers, Hard Drives (with QoS & VHD tools), DVD Drives, and Floppy Drive.",
            )?;
            for (c_idx, ctrl) in snap.controllers.iter().enumerate() {
                add_section_heading(children, &ctrl.name)?;
                if ctrl.drives.is_empty() {
                    add_muted(children, "  (No drives attached)")?;
                }
                for (d_idx, drv) in ctrl.drives.iter().enumerate() {
                    let card = Border::new()?;
                    card.classes()?.add("card")?;
                    let stack = StackPanel::new()?;
                    stack.set_orientation(Orientation::Vertical)?;
                    stack.set_spacing(6.0)?;

                    let info = TextBlock::new()?;
                    info.set_font_weight(FontWeight::DemiBold)?;
                    info.set_text(format!("{} (Location {})", drv.kind.label(), drv.controller_location))?;
                    stack.children()?.add(info)?;

                    if drv.kind == DriveKind::HardDrive {
                        let path_box = TextBox::new()?;
                        path_box.set_text(&drv.host_resource_path)?;
                        path_box.set_placeholder_text("Virtual hard disk path (.vhdx / .vhd)...")?;
                        {
                            let c = Rc::clone(cfg);
                            let pb = path_box.clone();
                            path_box.on_text_changed(scope, move |_| {
                                if let Ok(Some(v)) = pb.text()
                                    && let Some(d) = c
                                        .borrow_mut()
                                        .controllers
                                        .get_mut(c_idx)
                                        .and_then(|ct| ct.drives.get_mut(d_idx))
                                {
                                    d.host_resource_path = v;
                                }
                            })?;
                        }
                        stack.children()?.add(path_box)?;

                        // VHD tool shortcuts (New / Edit / Inspect / Remove)
                        let tools = StackPanel::new()?;
                        tools.set_orientation(Orientation::Horizontal)?;
                        tools.set_spacing(6.0)?;

                        let new_b = Button::new()?;
                        new_b.set_content("New...")?;
                        {
                            let st = state.clone();
                            let sk = server_key.to_owned();
                            new_b.on_click(scope, move |_| {
                                let _ = dialogs::open_new_vhd_wizard(&st, sk.clone());
                            })?;
                        }
                        let edit_b = Button::new()?;
                        edit_b.set_content("Edit...")?;
                        {
                            let st = state.clone();
                            let sk = server_key.to_owned();
                            let c = Rc::clone(cfg);
                            edit_b.on_click(scope, move |_| {
                                let disk_path = c
                                    .borrow()
                                    .controllers
                                    .get(c_idx)
                                    .and_then(|ct| ct.drives.get(d_idx))
                                    .map(|d| d.host_resource_path.clone());
                                let _ = dialogs::open_edit_vhd_wizard_with_path(&st, sk.clone(), disk_path);
                            })?;
                        }
                        let insp_b = Button::new()?;
                        insp_b.set_content("Inspect...")?;
                        {
                            let st = state.clone();
                            let sk = server_key.to_owned();
                            let c = Rc::clone(cfg);
                            insp_b.on_click(scope, move |_| {
                                let disk_path = c
                                    .borrow()
                                    .controllers
                                    .get(c_idx)
                                    .and_then(|ct| ct.drives.get(d_idx))
                                    .map(|d| d.host_resource_path.clone());
                                let _ = dialogs::open_inspect_vhd_dialog_with_path(&st, sk.clone(), disk_path);
                            })?;
                        }
                        let rm_b = Button::new()?;
                        rm_b.classes()?.add("danger")?;
                        rm_b.set_content("Remove")?;
                        {
                            let st = state.clone();
                            let sk = server_key.to_owned();
                            let vid = snap.vm_id.clone();
                            let dp = drv.drive_path.clone();
                            rm_b.on_click(scope, move |_| {
                                st.backend.send(BackendCmd::RemoveVmDevice {
                                    server_key: sk.clone(),
                                    vm_id: vid.clone(),
                                    setting_path: dp.clone(),
                                });
                            })?;
                        }
                        tools.children()?.add(new_b)?;
                        tools.children()?.add(edit_b)?;
                        tools.children()?.add(insp_b)?;
                        tools.children()?.add(rm_b)?;
                        stack.children()?.add(tools)?;

                        // QoS Management (Min/Max IOPS)
                        let qos_row = StackPanel::new()?;
                        qos_row.set_orientation(Orientation::Horizontal)?;
                        qos_row.set_spacing(8.0)?;
                        let min_lbl = TextBlock::new()?;
                        min_lbl.classes()?.add("muted")?;
                        min_lbl.set_text("QoS Min IOPS:")?;
                        let min_box = TextBox::new()?;
                        min_box.set_width(90.0)?;
                        min_box.set_text(drv.iops_reservation.to_string())?;
                        {
                            let c = Rc::clone(cfg);
                            let mb = min_box.clone();
                            min_box.on_text_changed(scope, move |_| {
                                if let Ok(Some(t)) = mb.text()
                                    && let Ok(v) = t.trim().parse::<u64>()
                                    && let Some(d) = c
                                        .borrow_mut()
                                        .controllers
                                        .get_mut(c_idx)
                                        .and_then(|ct| ct.drives.get_mut(d_idx))
                                {
                                    d.iops_reservation = v;
                                }
                            })?;
                        }
                        let max_lbl = TextBlock::new()?;
                        max_lbl.classes()?.add("muted")?;
                        max_lbl.set_text("Max IOPS (0=unlimited):")?;
                        let max_box = TextBox::new()?;
                        max_box.set_width(90.0)?;
                        max_box.set_text(drv.iops_limit.to_string())?;
                        {
                            let c = Rc::clone(cfg);
                            let xb = max_box.clone();
                            max_box.on_text_changed(scope, move |_| {
                                if let Ok(Some(t)) = xb.text()
                                    && let Ok(v) = t.trim().parse::<u64>()
                                    && let Some(d) = c
                                        .borrow_mut()
                                        .controllers
                                        .get_mut(c_idx)
                                        .and_then(|ct| ct.drives.get_mut(d_idx))
                                {
                                    d.iops_limit = v;
                                }
                            })?;
                        }
                        qos_row.children()?.add(min_lbl)?;
                        qos_row.children()?.add(min_box)?;
                        qos_row.children()?.add(max_lbl)?;
                        qos_row.children()?.add(max_box)?;
                        stack.children()?.add(qos_row)?;
                    } else {
                        let iso_row = StackPanel::new()?;
                        iso_row.set_orientation(Orientation::Horizontal)?;
                        iso_row.set_spacing(6.0)?;
                        let iso_box = TextBox::new()?;
                        iso_box.set_width(290.0)?;
                        iso_box.set_placeholder_text("ISO image path on Hyper-V host...")?;
                        iso_box.set_text(&drv.host_resource_path)?;

                        let mount_btn = Button::new()?;
                        mount_btn.set_content("Mount ISO")?;
                        {
                            let st_m = state.clone();
                            let sk_m = server_key.to_owned();
                            let vid_m = snap.vm_id.clone();
                            let dpath_m = drv.drive_path.clone();
                            let box_ref = iso_box.clone();
                            mount_btn.on_click(scope, move |_| {
                                let path = box_ref.text().ok().flatten().unwrap_or_default();
                                st_m.backend.send(BackendCmd::SetDvdMedia {
                                    server_key: sk_m.clone(),
                                    vm_id: vid_m.clone(),
                                    drive_path: dpath_m.clone(),
                                    iso_path: (!path.trim().is_empty()).then_some(path),
                                });
                            })?;
                        }

                        let eject_btn = Button::new()?;
                        eject_btn.set_content("Eject")?;
                        {
                            let st_e = state.clone();
                            let sk_e = server_key.to_owned();
                            let vid_e = snap.vm_id.clone();
                            let dpath_e = drv.drive_path.clone();
                            eject_btn.on_click(scope, move |_| {
                                st_e.backend.send(BackendCmd::SetDvdMedia {
                                    server_key: sk_e.clone(),
                                    vm_id: vid_e.clone(),
                                    drive_path: dpath_e.clone(),
                                    iso_path: None,
                                });
                            })?;
                        }

                        let rm_btn = Button::new()?;
                        rm_btn.classes()?.add("danger")?;
                        rm_btn.set_content("Remove")?;
                        {
                            let st_r = state.clone();
                            let sk_r = server_key.to_owned();
                            let vid_r = snap.vm_id.clone();
                            let dpath_r = drv.drive_path.clone();
                            rm_btn.on_click(scope, move |_| {
                                st_r.backend.send(BackendCmd::RemoveVmDevice {
                                    server_key: sk_r.clone(),
                                    vm_id: vid_r.clone(),
                                    setting_path: dpath_r.clone(),
                                });
                            })?;
                        }

                        iso_row.children()?.add(iso_box)?;
                        iso_row.children()?.add(mount_btn)?;
                        iso_row.children()?.add(eject_btn)?;
                        iso_row.children()?.add(rm_btn)?;
                        stack.children()?.add(iso_row)?;
                    }

                    card.set_child(&stack)?;
                    children.add(card)?;
                }
            }

            // Diskette / Floppy Drive (Generation 1)
            if snap.generation == 1 {
                add_section_heading(children, "Diskette Drive (Floppy .vfd)")?;
                let fd_row = StackPanel::new()?;
                fd_row.set_orientation(Orientation::Horizontal)?;
                fd_row.set_spacing(6.0)?;
                let fd_box = TextBox::new()?;
                fd_box.set_width(300.0)?;
                fd_box.set_placeholder_text("Virtual floppy disk (.vfd) path...")?;
                fd_box.set_text(&snap.floppy_path)?;

                let m_btn = Button::new()?;
                m_btn.set_content("Mount .vfd")?;
                {
                    let st = state.clone();
                    let sk = server_key.to_owned();
                    let vid = snap.vm_id.clone();
                    let fb = fd_box.clone();
                    m_btn.on_click(scope, move |_| {
                        let p = fb.text().ok().flatten().unwrap_or_default();
                        st.backend.send(BackendCmd::SetFloppyMedia {
                            server_key: sk.clone(),
                            vm_id: vid.clone(),
                            vfd_path: (!p.trim().is_empty()).then_some(p),
                        });
                    })?;
                }
                let e_btn = Button::new()?;
                e_btn.set_content("Eject")?;
                {
                    let st = state.clone();
                    let sk = server_key.to_owned();
                    let vid = snap.vm_id;
                    e_btn.on_click(scope, move |_| {
                        st.backend.send(BackendCmd::SetFloppyMedia {
                            server_key: sk.clone(),
                            vm_id: vid.clone(),
                            vfd_path: None,
                        });
                    })?;
                }
                fd_row.children()?.add(fd_box)?;
                fd_row.children()?.add(m_btn)?;
                fd_row.children()?.add(e_btn)?;
                children.add(fd_row)?;
            }
        }

        SettingsSection::NetworkAdapters => {
            add_page_title(
                children,
                "Network Adapters",
                "Configure Virtual Switch, VLAN ID, MAC address, Hardware Acceleration, Advanced Features, and Bandwidth Management.",
            )?;
            if snap.network_adapters.is_empty() {
                add_muted(children, "No network adapters attached.")?;
            }
            for nic in &snap.network_adapters {
                let nic_draft = Rc::new(RefCell::new(nic.clone()));
                let card = Border::new()?;
                card.classes()?.add("card")?;
                let stack = StackPanel::new()?;
                stack.set_orientation(Orientation::Vertical)?;
                stack.set_spacing(6.0)?;

                let title = TextBlock::new()?;
                title.set_font_weight(FontWeight::DemiBold)?;
                title.set_text(format!("{}{}", nic.name, if nic.is_legacy { " (Legacy)" } else { "" }))?;
                stack.children()?.add(title)?;

                // Virtual Switch dropdown
                let sw_lbl = TextBlock::new()?;
                sw_lbl.classes()?.add("muted")?;
                sw_lbl.set_text("Virtual switch:")?;
                stack.children()?.add(sw_lbl)?;
                let sw_combo = ComboBox::new()?;
                let none_item = ComboBoxItem::new()?;
                none_item.set_content("Not connected")?;
                sw_combo.items()?.add(none_item)?;
                let mut sel_sw = 0i32;
                for (i, sw) in switches.iter().enumerate() {
                    let item = ComboBoxItem::new()?;
                    item.set_content(&sw.name)?;
                    sw_combo.items()?.add(item)?;
                    if nic
                        .switch_id
                        .as_deref()
                        .is_some_and(|id| id.eq_ignore_ascii_case(&sw.id))
                    {
                        sel_sw = (i + 1) as i32;
                    }
                }
                sw_combo.set_selected_index(sel_sw)?;
                {
                    let nd = Rc::clone(&nic_draft);
                    let sw_ids: Vec<(String, String)> =
                        switches.iter().map(|s| (s.id.clone(), s.name.clone())).collect();
                    let sc_ref = sw_combo.clone();
                    sw_combo.on_selection_changed(scope, move |_| {
                        let idx = sc_ref.selected_index().unwrap_or(0);
                        let mut g = nd.borrow_mut();
                        if idx > 0
                            && let Some((id, name)) = sw_ids.get((idx - 1) as usize)
                        {
                            g.switch_id = Some(id.clone());
                            g.switch_name = name.clone();
                        } else {
                            g.switch_id = None;
                            g.switch_name = "Not connected".to_owned();
                        }
                    })?;
                }
                stack.children()?.add(sw_combo)?;

                // VLAN row
                let vlan_row = StackPanel::new()?;
                vlan_row.set_orientation(Orientation::Horizontal)?;
                vlan_row.set_spacing(8.0)?;
                let vlan_cb = CheckBox::new()?;
                vlan_cb.set_content("Enable VLAN identification")?;
                vlan_cb.set_checked(Some(nic.vlan_id.is_some()))?;
                let vlan_box = TextBox::new()?;
                vlan_box.set_width(90.0)?;
                vlan_box.set_text(nic.vlan_id.map_or_else(|| "2".to_owned(), |v| v.to_string()))?;
                {
                    let nd = Rc::clone(&nic_draft);
                    let vc = vlan_cb.clone();
                    let vb = vlan_box.clone();
                    vlan_cb.on_is_checked_changed(scope, move |_| {
                        let on = vc.is_checked().ok().flatten() == Some(true);
                        let id = vb
                            .text()
                            .ok()
                            .flatten()
                            .and_then(|t| t.trim().parse::<u16>().ok())
                            .unwrap_or(2);
                        nd.borrow_mut().vlan_id = on.then_some(id);
                    })?;
                }
                {
                    let nd = Rc::clone(&nic_draft);
                    let vc = vlan_cb.clone();
                    let vb = vlan_box.clone();
                    vlan_box.on_text_changed(scope, move |_| {
                        if vc.is_checked().ok().flatten() == Some(true)
                            && let Ok(Some(t)) = vb.text()
                            && let Ok(id) = t.trim().parse::<u16>()
                        {
                            nd.borrow_mut().vlan_id = Some(id);
                        }
                    })?;
                }
                vlan_row.children()?.add(vlan_cb)?;
                vlan_row.children()?.add(vlan_box)?;
                stack.children()?.add(vlan_row)?;

                // MAC address row
                let mac_row = StackPanel::new()?;
                mac_row.set_orientation(Orientation::Horizontal)?;
                mac_row.set_spacing(8.0)?;
                let static_cb = CheckBox::new()?;
                static_cb.set_content("Static MAC:")?;
                static_cb.set_checked(Some(nic.static_mac_address))?;
                let mac_box = TextBox::new()?;
                mac_box.set_width(180.0)?;
                mac_box.set_text(&nic.mac_address)?;
                {
                    let nd = Rc::clone(&nic_draft);
                    let sc = static_cb.clone();
                    static_cb.on_is_checked_changed(scope, move |_| {
                        nd.borrow_mut().static_mac_address = sc.is_checked().ok().flatten() == Some(true);
                    })?;
                }
                {
                    let nd = Rc::clone(&nic_draft);
                    let mb = mac_box.clone();
                    mac_box.on_text_changed(scope, move |_| {
                        if let Ok(Some(t)) = mb.text() {
                            nd.borrow_mut().mac_address = t;
                        }
                    })?;
                }
                mac_row.children()?.add(static_cb)?;
                mac_row.children()?.add(mac_box)?;
                stack.children()?.add(mac_row)?;

                // Hardware Acceleration checkboxes
                let hw_row = StackPanel::new()?;
                hw_row.set_orientation(Orientation::Horizontal)?;
                hw_row.set_spacing(10.0)?;
                add_nic_toggle(scope, &hw_row, "VMQ", nic.vmq_enabled, {
                    let nd = Rc::clone(&nic_draft);
                    move |v| nd.borrow_mut().vmq_enabled = v
                })?;
                add_nic_toggle(scope, &hw_row, "IPsec Offload", nic.ipsec_offload_enabled, {
                    let nd = Rc::clone(&nic_draft);
                    move |v| nd.borrow_mut().ipsec_offload_enabled = v
                })?;
                add_nic_toggle(scope, &hw_row, "SR-IOV", nic.sriov_enabled, {
                    let nd = Rc::clone(&nic_draft);
                    move |v| nd.borrow_mut().sriov_enabled = v
                })?;
                stack.children()?.add(hw_row)?;

                // Advanced Features checkboxes (split across two clean rows so nothing clips)
                let adv_row1 = StackPanel::new()?;
                adv_row1.set_orientation(Orientation::Horizontal)?;
                adv_row1.set_spacing(12.0)?;
                add_nic_toggle(scope, &adv_row1, "MAC Spoofing", nic.mac_spoofing_allowed, {
                    let nd = Rc::clone(&nic_draft);
                    move |v| nd.borrow_mut().mac_spoofing_allowed = v
                })?;
                add_nic_toggle(scope, &adv_row1, "DHCP Guard", nic.dhcp_guard, {
                    let nd = Rc::clone(&nic_draft);
                    move |v| nd.borrow_mut().dhcp_guard = v
                })?;
                add_nic_toggle(scope, &adv_row1, "Router Guard", nic.router_guard, {
                    let nd = Rc::clone(&nic_draft);
                    move |v| nd.borrow_mut().router_guard = v
                })?;
                stack.children()?.add(adv_row1)?;

                let adv_row2 = StackPanel::new()?;
                adv_row2.set_orientation(Orientation::Horizontal)?;
                adv_row2.set_spacing(12.0)?;
                add_nic_toggle(scope, &adv_row2, "Protected Network", nic.protected_network, {
                    let nd = Rc::clone(&nic_draft);
                    move |v| nd.borrow_mut().protected_network = v
                })?;
                add_nic_toggle(scope, &adv_row2, "NIC Teaming", nic.nic_teaming_allowed, {
                    let nd = Rc::clone(&nic_draft);
                    move |v| nd.borrow_mut().nic_teaming_allowed = v
                })?;
                stack.children()?.add(adv_row2)?;

                // Port Mirroring Mode row
                let pm_row = StackPanel::new()?;
                pm_row.set_orientation(Orientation::Horizontal)?;
                pm_row.set_spacing(8.0)?;
                let pm_lbl = TextBlock::new()?;
                pm_lbl.classes()?.add("muted")?;
                pm_lbl.set_text("Port mirroring:")?;
                let pm_combo = ComboBox::new()?;
                for opt in ["None", "Destination", "Source"] {
                    let item = ComboBoxItem::new()?;
                    item.set_content(opt)?;
                    pm_combo.items()?.add(item)?;
                }
                pm_combo.set_selected_index(i32::from(nic.port_mirroring_mode.min(2)))?;
                {
                    let nd = Rc::clone(&nic_draft);
                    let r = pm_combo.clone();
                    pm_combo.on_selection_changed(scope, move |_| {
                        nd.borrow_mut().port_mirroring_mode =
                            u16::try_from(r.selected_index().unwrap_or(0)).unwrap_or(0);
                    })?;
                }
                pm_row.children()?.add(pm_lbl)?;
                pm_row.children()?.add(pm_combo)?;
                stack.children()?.add(pm_row)?;

                // Bandwidth Management row
                let bw_row = StackPanel::new()?;
                bw_row.set_orientation(Orientation::Horizontal)?;
                bw_row.set_spacing(8.0)?;
                let bmin_l = TextBlock::new()?;
                bmin_l.classes()?.add("muted")?;
                bmin_l.set_text("Min Mbps:")?;
                let bmin = TextBox::new()?;
                bmin.set_width(80.0)?;
                bmin.set_text(nic.min_bandwidth_mbps.to_string())?;
                {
                    let nd = Rc::clone(&nic_draft);
                    let r = bmin.clone();
                    bmin.on_text_changed(scope, move |_| {
                        if let Ok(Some(t)) = r.text()
                            && let Ok(v) = t.trim().parse::<u64>()
                        {
                            nd.borrow_mut().min_bandwidth_mbps = v;
                        }
                    })?;
                }
                let bmax_l = TextBlock::new()?;
                bmax_l.classes()?.add("muted")?;
                bmax_l.set_text("Max Mbps (0=unlimited):")?;
                let bmax = TextBox::new()?;
                bmax.set_width(80.0)?;
                bmax.set_text(nic.max_bandwidth_mbps.to_string())?;
                {
                    let nd = Rc::clone(&nic_draft);
                    let r = bmax.clone();
                    bmax.on_text_changed(scope, move |_| {
                        if let Ok(Some(t)) = r.text()
                            && let Ok(v) = t.trim().parse::<u64>()
                        {
                            nd.borrow_mut().max_bandwidth_mbps = v;
                        }
                    })?;
                }
                bw_row.children()?.add(bmin_l)?;
                bw_row.children()?.add(bmin)?;
                bw_row.children()?.add(bmax_l)?;
                bw_row.children()?.add(bmax)?;
                stack.children()?.add(bw_row)?;

                // Save Adapter / Remove Adapter buttons
                let actions = StackPanel::new()?;
                actions.set_orientation(Orientation::Horizontal)?;
                actions.set_spacing(8.0)?;

                let save_btn = Button::new()?;
                save_btn.classes()?.add("primary")?;
                save_btn.set_content("Apply Adapter Changes")?;
                {
                    let st_u = state.clone();
                    let sk_u = server_key.to_owned();
                    let vid_u = snap.vm_id.clone();
                    let nd = Rc::clone(&nic_draft);
                    save_btn.on_click(scope, move |_| {
                        st_u.backend.send(BackendCmd::UpdateNetworkAdapter {
                            server_key: sk_u.clone(),
                            vm_id: vid_u.clone(),
                            adapter: Box::new(nd.borrow().clone()),
                        });
                    })?;
                }

                let rm_btn = Button::new()?;
                rm_btn.classes()?.add("danger")?;
                rm_btn.set_content("Remove Adapter")?;
                {
                    let st_r = state.clone();
                    let sk_r = server_key.to_owned();
                    let vid_r = snap.vm_id.clone();
                    let spath = nic.setting_path.clone();
                    rm_btn.on_click(scope, move |_| {
                        st_r.backend.send(BackendCmd::RemoveVmDevice {
                            server_key: sk_r.clone(),
                            vm_id: vid_r.clone(),
                            setting_path: spath.clone(),
                        });
                    })?;
                }
                actions.children()?.add(save_btn)?;
                actions.children()?.add(rm_btn)?;
                stack.children()?.add(actions)?;

                card.set_child(&stack)?;
                children.add(card)?;
            }
        }

        SettingsSection::FibreChannel => {
            add_page_title(
                children,
                "Fibre Channel Adapters",
                "Virtual Fibre Channel host bus adapters connected to Virtual SAN pools.",
            )?;
            if snap.fc_adapters.is_empty() {
                add_muted(
                    children,
                    "No Fibre Channel adapters attached. Use Add Hardware to attach a Fibre Channel Adapter.",
                )?;
            }
            for fc in &snap.fc_adapters {
                let card = Border::new()?;
                card.classes()?.add("card")?;
                let stack = StackPanel::new()?;
                stack.set_orientation(Orientation::Vertical)?;
                stack.set_spacing(4.0)?;
                let lbl = TextBlock::new()?;
                lbl.set_font_weight(FontWeight::DemiBold)?;
                lbl.set_text(format!("{} — SAN: {}", fc.name, fc.san_pool_id))?;
                let wwn = TextBlock::new()?;
                wwn.classes()?.add("muted")?;
                wwn.set_text(format!(
                    "Primary WWNN/WWPN: {} / {}\nSecondary WWNN/WWPN: {} / {}",
                    fc.primary_wwnn, fc.primary_wwpn, fc.secondary_wwnn, fc.secondary_wwpn
                ))?;
                let rm = Button::new()?;
                rm.classes()?.add("danger")?;
                rm.set_horizontal_alignment(HorizontalAlignment::Left)?;
                rm.set_content("Remove Fibre Channel Adapter")?;
                let st = state.clone();
                let sk = server_key.to_owned();
                let vid = snap.vm_id.clone();
                let p = fc.path.clone();
                rm.on_click(scope, move |_| {
                    st.backend.send(BackendCmd::RemoveVmDevice {
                        server_key: sk.clone(),
                        vm_id: vid.clone(),
                        setting_path: p.clone(),
                    });
                })?;
                stack.children()?.add(lbl)?;
                stack.children()?.add(wwn)?;
                stack.children()?.add(rm)?;
                card.set_child(&stack)?;
                children.add(card)?;
            }
        }

        SettingsSection::ComPorts => {
            add_page_title(
                children,
                "COM Ports",
                "Map virtual serial ports to Windows named pipes (e.g. \\\\.\\pipe\\vm-com1). Leave blank for None.",
            )?;
            if snap.com_ports.is_empty() {
                add_muted(
                    children,
                    "No COM ports configured (Generation 2 VMs do not expose legacy COM ports).",
                )?;
            }
            for (idx, port) in snap.com_ports.iter().enumerate() {
                add_text_field(
                    scope,
                    children,
                    &format!("{} Named Pipe:", port.name),
                    &port.pipe_path,
                    {
                        let c = Rc::clone(cfg);
                        move |v| {
                            if let Some(p) = c.borrow_mut().com_ports.get_mut(idx) {
                                p.pipe_path = v;
                            }
                        }
                    },
                )?;
            }
        }

        SettingsSection::NameAndNotes => {
            add_page_title(
                children,
                "Name & Notes",
                "Edit the virtual machine name and administrative notes.",
            )?;
            add_text_field(scope, children, "Name:", &snap.name, {
                let c = Rc::clone(cfg);
                move |v| c.borrow_mut().name = v
            })?;
            add_text_field(scope, children, "Notes:", &snap.notes, {
                let c = Rc::clone(cfg);
                move |v| c.borrow_mut().notes = v
            })?;
        }

        SettingsSection::IntegrationServices => {
            add_page_title(
                children,
                "Integration Services",
                "Select the guest services offered to this virtual machine.",
            )?;
            for (idx, svc) in snap.integration_services.iter().enumerate() {
                let cb = CheckBox::new()?;
                cb.set_content(&svc.display_name)?;
                cb.set_checked(Some(svc.enabled))?;
                let c = Rc::clone(cfg);
                let cb_ref = cb.clone();
                cb.on_is_checked_changed(scope, move |_| {
                    if let Some(item) = c.borrow_mut().integration_services.get_mut(idx) {
                        item.enabled = cb_ref.is_checked().ok().flatten() == Some(true);
                    }
                })?;
                children.add(cb)?;
            }
        }

        SettingsSection::Checkpoints => {
            add_page_title(
                children,
                "Checkpoints",
                "Configure checkpoint type and storage location.",
            )?;
            add_label(children, "Checkpoint Type:")?;
            let combo = ComboBox::new()?;
            let mut sel = 0i32;
            for (idx, policy) in CheckpointPolicy::ALL.iter().enumerate() {
                let item = ComboBoxItem::new()?;
                item.set_content(policy.label())?;
                combo.items()?.add(item)?;
                if *policy == snap.checkpoint_policy {
                    sel = idx as i32;
                }
            }
            combo.set_selected_index(sel)?;
            let c_pol = Rc::clone(cfg);
            let combo_ref = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                let i = usize::try_from(combo_ref.selected_index().unwrap_or(0)).unwrap_or(0);
                if let Some(p) = CheckpointPolicy::ALL.get(i) {
                    c_pol.borrow_mut().checkpoint_policy = *p;
                }
            })?;
            children.add(combo)?;

            let auto_cb = CheckBox::new()?;
            auto_cb.set_content("Use automatic checkpoints")?;
            auto_cb.set_checked(Some(snap.automatic_checkpoints_enabled))?;
            let c_auto = Rc::clone(cfg);
            let auto_ref = auto_cb.clone();
            auto_cb.on_is_checked_changed(scope, move |_| {
                c_auto.borrow_mut().automatic_checkpoints_enabled = auto_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(auto_cb)?;

            add_text_field(
                scope,
                children,
                "Checkpoint file location:",
                &snap.checkpoint_file_location,
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().checkpoint_file_location = v
                },
            )?;
        }

        SettingsSection::SmartPaging => {
            add_page_title(
                children,
                "Smart Paging File Location",
                "Folder used for Smart Paging files when restarting with low host memory.",
            )?;
            add_text_field(
                scope,
                children,
                "Smart Paging file location:",
                &snap.smart_paging_file_location,
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().smart_paging_file_location = v
                },
            )?;
        }

        SettingsSection::AutoStart => {
            add_page_title(
                children,
                "Automatic Start Action",
                "Action to take when the physical Hyper-V host starts.",
            )?;
            let combo = ComboBox::new()?;
            let mut sel = 0i32;
            for (idx, act) in AutoStartAction::ALL.iter().enumerate() {
                let item = ComboBoxItem::new()?;
                item.set_content(act.label())?;
                combo.items()?.add(item)?;
                if *act == snap.auto_start_action {
                    sel = idx as i32;
                }
            }
            combo.set_selected_index(sel)?;
            let c_act = Rc::clone(cfg);
            let combo_ref = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                let i = usize::try_from(combo_ref.selected_index().unwrap_or(0)).unwrap_or(0);
                if let Some(a) = AutoStartAction::ALL.get(i) {
                    c_act.borrow_mut().auto_start_action = *a;
                }
            })?;
            children.add(combo)?;

            add_u64_field(
                scope,
                children,
                "Startup delay (seconds):",
                u64::from(snap.auto_start_delay_secs),
                {
                    let c = Rc::clone(cfg);
                    move |v| c.borrow_mut().auto_start_delay_secs = u32::try_from(v).unwrap_or(0)
                },
            )?;
        }

        SettingsSection::AutoStop => {
            add_page_title(
                children,
                "Automatic Stop Action",
                "Action to take when the physical Hyper-V host shuts down.",
            )?;
            let combo = ComboBox::new()?;
            let mut sel = 0i32;
            for (idx, act) in AutoStopAction::ALL.iter().enumerate() {
                let item = ComboBoxItem::new()?;
                item.set_content(act.label())?;
                combo.items()?.add(item)?;
                if *act == snap.auto_stop_action {
                    sel = idx as i32;
                }
            }
            combo.set_selected_index(sel)?;
            let c_act = Rc::clone(cfg);
            let combo_ref = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                let i = usize::try_from(combo_ref.selected_index().unwrap_or(0)).unwrap_or(0);
                if let Some(a) = AutoStopAction::ALL.get(i) {
                    c_act.borrow_mut().auto_stop_action = *a;
                }
            })?;
            children.add(combo)?;
        }
    }

    Ok(())
}

fn add_nic_toggle(
    scope: &rustolonia::AppScope,
    row: &StackPanel,
    label: &str,
    initial: bool,
    mut on_change: impl FnMut(bool) + 'static,
) -> Result<()> {
    let cb = CheckBox::new()?;
    cb.set_content(label)?;
    cb.set_checked(Some(initial))?;
    let r = cb.clone();
    cb.on_is_checked_changed(scope, move |_| {
        on_change(r.is_checked().ok().flatten() == Some(true));
    })?;
    row.children()?.add(cb)?;
    Ok(())
}

fn add_page_title(children: &rustolonia::ControlList, title: &str, subtitle: &str) -> Result<()> {
    let t = TextBlock::new()?;
    t.classes()?.add("dialog-title")?;
    t.set_text(title)?;
    children.add(t)?;
    add_muted(children, subtitle)
}

fn add_section_heading(children: &rustolonia::ControlList, title: &str) -> Result<()> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("section-heading")?;
    tb.set_margin(Thickness::new(0.0, 6.0, 0.0, 2.0))?;
    tb.set_text(title)?;
    children.add(tb)?;
    Ok(())
}

fn add_label(children: &rustolonia::ControlList, text: &str) -> Result<()> {
    let tb = TextBlock::new()?;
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

fn add_text_field(
    scope: &rustolonia::AppScope,
    children: &rustolonia::ControlList,
    label: &str,
    initial: &str,
    mut on_change: impl FnMut(String) + 'static,
) -> Result<()> {
    add_label(children, label)?;
    let tb = TextBox::new()?;
    tb.set_text(initial)?;
    let tb_ref = tb.clone();
    tb.on_text_changed(scope, move |_| {
        if let Ok(Some(val)) = tb_ref.text() {
            on_change(val);
        }
    })?;
    children.add(tb)?;
    Ok(())
}

fn add_u64_field(
    scope: &rustolonia::AppScope,
    children: &rustolonia::ControlList,
    label: &str,
    initial: u64,
    mut on_change: impl FnMut(u64) + 'static,
) -> Result<()> {
    add_label(children, label)?;
    let tb = TextBox::new()?;
    tb.set_text(initial.to_string())?;
    let tb_ref = tb.clone();
    tb.on_text_changed(scope, move |_| {
        if let Ok(Some(val)) = tb_ref.text()
            && let Ok(parsed) = val.trim().parse::<u64>()
        {
            on_change(parsed);
        }
    })?;
    children.add(tb)?;
    Ok(())
}
