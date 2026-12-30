//! Virtual Machine Settings dialog (2-pane Hardware + Management tree wired to `Msvm_VirtualSystemManagementService`).

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::{AutoStartAction, AutoStopAction, CheckpointPolicy, DriveKind, VirtualSwitchInfo, VmFullConfig};
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment,
    Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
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
    switches: Vec<VirtualSwitchInfo>,
) -> Result<()> {
    let scope = state.scope.clone();
    let cfg = Rc::new(RefCell::new(initial_config.clone()));
    let section_sig = scope.signal(SettingsSection::Memory);

    let window = Window::new()?;
    window.set_title(format!("Settings for {} on {}", initial_config.name, server_key))?;
    window.set_width(820.0)?;
    window.set_height(600.0)?;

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

    // Two-pane body: Left category tree | Right active settings page
    let body_grid = Grid::new()?;
    body_grid.set_column_definitions("230,*")?;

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
                ("Processor", icons::CPU, SettingsSection::Processor),
                ("Storage / Drives", icons::DISK, SettingsSection::Storage),
                ("Network Adapters", icons::SWITCH, SettingsSection::NetworkAdapters),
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
        let sw_list = switches;
        let _ = scope.effect(move || {
            let active = section_sig.get();
            let Ok(children) = page_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let _ = render_settings_section(&st, &sk, &cfg_ref, &sw_list, &active, &children);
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
                "Attach additional virtual devices to this VM.",
            )?;
            let add_nic = Button::new()?;
            add_nic.classes()?.add("primary")?;
            add_nic.set_content("Add Network Adapter")?;
            let st_n = state.clone();
            let sk_n = server_key.to_owned();
            let vid_n = snap.vm_id.clone();
            let first_sw = switches.first().map(|s| s.id.clone());
            add_nic.on_click(scope, move |_| {
                st_n.backend.send(BackendCmd::AddNetworkAdapter {
                    server_key: sk_n.clone(),
                    vm_id: vid_n.clone(),
                    switch_id: first_sw.clone(),
                });
            })?;
            children.add(add_nic)?;

            let add_scsi = Button::new()?;
            add_scsi.set_content("Add SCSI Controller")?;
            let st_s = state.clone();
            let sk_s = server_key.to_owned();
            let vid_s = snap.vm_id;
            add_scsi.on_click(scope, move |_| {
                st_s.backend.send(BackendCmd::AddScsiController {
                    server_key: sk_s.clone(),
                    vm_id: vid_s.clone(),
                });
            })?;
            children.add(add_scsi)?;
        }

        SettingsSection::FirmwareOrBios => {
            let heading = if snap.generation == 2 {
                "Firmware (Generation 2 UEFI)"
            } else {
                "BIOS (Generation 1)"
            };
            add_page_title(children, heading, "Configure boot options and firmware policy.")?;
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
            }
            add_label(children, "Boot Order:")?;
            for (idx, item) in snap.boot_order.iter().enumerate() {
                add_muted(children, &format!("  {}. {item}", idx + 1))?;
            }
        }

        SettingsSection::Security => {
            add_page_title(
                children,
                "Security",
                "Configure virtual Trusted Platform Module (vTPM) and state encryption (Generation 2).",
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
                "Processor",
                "Configure virtual processors, resource controls, compatibility, and nested virtualization.",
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

            // Nested virtualization checkbox (exposing ExposeVirtualizationExtensions right in the UI!)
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
        }

        SettingsSection::Storage => {
            add_page_title(
                children,
                "Storage Controllers & Drives",
                "Inspect IDE/SCSI controllers, attached virtual hard disks, and mount or eject ISO images.",
            )?;
            for ctrl in &snap.controllers {
                let hdr = TextBlock::new()?;
                hdr.classes()?.add("section-heading")?;
                hdr.set_text(&ctrl.name)?;
                children.add(hdr)?;
                if ctrl.drives.is_empty() {
                    add_muted(children, "  (No drives attached)")?;
                }
                for drv in &ctrl.drives {
                    let row = StackPanel::new()?;
                    row.set_orientation(Orientation::Vertical)?;
                    row.set_margin(Thickness::new(12.0, 2.0, 0.0, 6.0))?;
                    row.set_spacing(4.0)?;

                    let info = TextBlock::new()?;
                    let path_lbl = if drv.host_resource_path.is_empty() {
                        "None"
                    } else {
                        &drv.host_resource_path
                    };
                    info.set_text(format!(
                        "{} (Location {}): {path_lbl}",
                        drv.kind.label(),
                        drv.controller_location
                    ))?;
                    info.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
                    row.children()?.add(info)?;

                    if drv.kind == DriveKind::DvdDrive {
                        let iso_row = StackPanel::new()?;
                        iso_row.set_orientation(Orientation::Horizontal)?;
                        iso_row.set_spacing(6.0)?;
                        let iso_box = TextBox::new()?;
                        iso_box.set_width(300.0)?;
                        iso_box.set_placeholder_text("ISO image path on Hyper-V host...")?;
                        iso_box.set_text(&drv.host_resource_path)?;

                        let mount_btn = Button::new()?;
                        mount_btn.set_content("Mount ISO")?;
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

                        let eject_btn = Button::new()?;
                        eject_btn.set_content("Eject")?;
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

                        iso_row.children()?.add(iso_box)?;
                        iso_row.children()?.add(mount_btn)?;
                        iso_row.children()?.add(eject_btn)?;
                        row.children()?.add(iso_row)?;
                    }
                    children.add(row)?;
                }
            }
        }

        SettingsSection::NetworkAdapters => {
            add_page_title(
                children,
                "Network Adapters",
                "Virtual network adapters attached to this virtual machine.",
            )?;
            if snap.network_adapters.is_empty() {
                add_muted(children, "No network adapters attached.")?;
            }
            for nic in &snap.network_adapters {
                let card = Border::new()?;
                card.classes()?.add("pane")?;
                card.set_padding(Thickness::uniform(10.0))?;
                let stack = StackPanel::new()?;
                stack.set_orientation(Orientation::Vertical)?;
                stack.set_spacing(4.0)?;

                let title = TextBlock::new()?;
                title.set_font_weight(FontWeight::DemiBold)?;
                title.set_text(format!("{} — Switch: {}", nic.name, nic.switch_name))?;
                stack.children()?.add(title)?;

                let meta = TextBlock::new()?;
                meta.classes()?.add("muted")?;
                meta.set_text(format!(
                    "MAC: {} ({})  •  VLAN: {}  •  MAC Spoofing: {}  •  DHCP Guard: {}",
                    nic.mac_address,
                    if nic.static_mac_address { "Static" } else { "Dynamic" },
                    nic.vlan_id.map_or_else(|| "None".to_owned(), |v| v.to_string()),
                    if nic.mac_spoofing_allowed { "On" } else { "Off" },
                    if nic.dhcp_guard { "On" } else { "Off" },
                ))?;
                stack.children()?.add(meta)?;

                let rm_btn = Button::new()?;
                rm_btn.classes()?.add("danger")?;
                rm_btn.set_horizontal_alignment(HorizontalAlignment::Left)?;
                rm_btn.set_content("Remove Adapter")?;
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
                stack.children()?.add(rm_btn)?;

                card.set_child(&stack)?;
                children.add(card)?;
            }
        }

        SettingsSection::ComPorts => {
            add_page_title(children, "COM Ports", "Virtual serial ports (Generation 1).")?;
            if snap.com_ports.is_empty() {
                add_muted(
                    children,
                    "No COM ports configured (Generation 2 VMs do not expose legacy COM ports).",
                )?;
            }
            for port in &snap.com_ports {
                add_label(
                    children,
                    &format!(
                        "{}: {}",
                        port.name,
                        if port.pipe_path.is_empty() {
                            "None"
                        } else {
                            &port.pipe_path
                        }
                    ),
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

fn add_page_title(children: &rustolonia::ControlList, title: &str, desc: &str) -> Result<()> {
    let t = TextBlock::new()?;
    t.classes()?.add("dialog-title")?;
    t.set_text(title)?;
    children.add(t)?;
    let d = TextBlock::new()?;
    d.classes()?.add("muted")?;
    d.set_text(desc)?;
    d.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    children.add(d)?;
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
    add_text_field(scope, children, label, &initial.to_string(), move |s| {
        if let Ok(v) = s.trim().parse::<u64>() {
            on_change(v);
        }
    })
}
