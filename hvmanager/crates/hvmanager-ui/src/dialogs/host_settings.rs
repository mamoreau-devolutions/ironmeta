//! 2-pane Hyper-V Host Settings dialog (Server + User sections, matching Hyper-V Manager parity).

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::HostSettings;
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment,
    Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::icons;
use crate::state::AppState;
use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostSection {
    VirtualHardDisks,
    VirtualMachines,
    PhysicalGpus,
    NumaSpanning,
    LiveMigrations,
    StorageMigrations,
    EnhancedSessionPolicy,
    ReplicationConfig,
    UserKeyboard,
    UserMouseRelease,
    UserEnhancedSession,
    UserResetCheckboxes,
}

/// Load host settings over WMI and open the 2-pane Hyper-V Settings dialog.
pub fn open_host_settings_dialog(state: &AppState, server_key: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_host_settings = Some(Box::new(move |sk, settings| {
        let _ = show_host_settings_window(&st, sk, settings);
    }));
    state.backend.send(BackendCmd::LoadHostSettings { server_key });
}

fn show_host_settings_window(state: &AppState, server_key: String, initial: HostSettings) -> Result<()> {
    let scope = state.scope.clone();
    let settings = Rc::new(RefCell::new(initial.clone()));
    let section_sig = scope.signal(HostSection::VirtualHardDisks);
    let rev_sig = scope.signal(0u64);

    // Keep dialog updated if Replication Auth Entries are added/removed
    {
        let s_ref = Rc::clone(&settings);
        state.dialog_handlers.borrow_mut().on_host_settings = Some(Box::new(move |_, updated| {
            *s_ref.borrow_mut() = updated;
            rev_sig.update(|r| *r += 1);
        }));
    }

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Hyper-V Settings for {}", initial.host_name))?;
    window.set_width(820.0)?;
    window.set_height(580.0)?;

    let root = DockPanel::new()?;

    // Footer buttons (OK / Apply / Cancel)
    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let ok_btn = Button::new()?;
    ok_btn.classes()?.add("primary")?;
    ok_btn.set_content("OK")?;
    {
        let st = state.clone();
        let sk = server_key.clone();
        let s_ref = Rc::clone(&settings);
        let win = window.clone();
        ok_btn.on_click(&scope, move |_| {
            st.backend.send(BackendCmd::SaveHostSettings {
                server_key: sk.clone(),
                settings: Box::new(s_ref.borrow().clone()),
            });
            let _ = win.close();
        })?;
    }

    let apply_btn = Button::new()?;
    apply_btn.set_content("Apply")?;
    {
        let st = state.clone();
        let sk = server_key.clone();
        let s_ref = Rc::clone(&settings);
        apply_btn.on_click(&scope, move |_| {
            st.backend.send(BackendCmd::SaveHostSettings {
                server_key: sk.clone(),
                settings: Box::new(s_ref.borrow().clone()),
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

    footer.children()?.add(ok_btn)?;
    footer.children()?.add(apply_btn)?;
    footer.children()?.add(cancel_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    // Two-pane body
    let body = Grid::new()?;
    body.set_column_definitions("240,*")?;

    let nav_panel = StackPanel::new()?;
    nav_panel.set_orientation(Orientation::Vertical)?;
    nav_panel.set_margin(Thickness::uniform(8.0))?;
    nav_panel.set_spacing(2.0)?;

    type HostNavEntry = (&'static str, &'static str, HostSection);
    type HostNavGroup = (&'static str, &'static [HostNavEntry]);
    let nav_groups: &[HostNavGroup] = &[
        (
            "Server",
            &[
                ("Virtual Hard Disks", icons::DISK, HostSection::VirtualHardDisks),
                ("Virtual Machines", icons::VM, HostSection::VirtualMachines),
                ("Physical GPUs", icons::CPU, HostSection::PhysicalGpus),
                ("NUMA Spanning", icons::MEMORY, HostSection::NumaSpanning),
                ("Live Migrations", icons::SWITCH, HostSection::LiveMigrations),
                ("Storage Migrations", icons::DISK, HostSection::StorageMigrations),
                (
                    "Enhanced Session Policy",
                    icons::CONNECT_CONSOLE,
                    HostSection::EnhancedSessionPolicy,
                ),
                (
                    "Replication Configuration",
                    icons::SHIELD,
                    HostSection::ReplicationConfig,
                ),
            ],
        ),
        (
            "User",
            &[
                ("Keyboard", icons::SETTINGS, HostSection::UserKeyboard),
                ("Mouse Release Key", icons::SETTINGS, HostSection::UserMouseRelease),
                (
                    "Enhanced Session Mode",
                    icons::CONNECT_CONSOLE,
                    HostSection::UserEnhancedSession,
                ),
                ("Reset Check Boxes", icons::REFRESH, HostSection::UserResetCheckboxes),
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
            for (group, entries) in nav_groups {
                if let Ok(hdr) = TextBlock::new() {
                    let _ = hdr.classes().and_then(|c| c.add("section-heading"));
                    let _ = hdr.set_margin(Thickness::new(4.0, 8.0, 4.0, 2.0));
                    let _ = hdr.set_text(*group);
                    let _ = children.add(hdr);
                }
                for (label, svg, sec) in *entries {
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
                            let _ = tb.set_text(*label);
                            if is_sel {
                                let _ = tb.set_font_weight(FontWeight::DemiBold);
                            }
                            let _ = row.children().and_then(|c| c.add(tb));
                        }
                        let _ = btn.set_content(&row);
                    }
                    let target = *sec;
                    let _ = btn.on_click(&sc, move |_| section_sig.set(target));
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

    let page_panel = StackPanel::new()?;
    page_panel.set_orientation(Orientation::Vertical)?;
    page_panel.set_margin(Thickness::uniform(18.0))?;
    page_panel.set_spacing(10.0)?;

    {
        let page_ref = page_panel.clone();
        let st = state.clone();
        let sk = server_key;
        let s_ref = Rc::clone(&settings);
        let _ = scope.effect(move || {
            let active = section_sig.get();
            let _ = rev_sig.get();
            let Ok(children) = page_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let _ = render_host_section(&st, &sk, &s_ref, active, &children);
            Ok(())
        });
    }

    let page_scroll = ScrollViewer::new()?;
    page_scroll.set_content(&page_panel)?;
    Grid::set_column(&page_scroll, 1)?;

    body.children()?.add(nav_border)?;
    body.children()?.add(page_scroll)?;

    root.children()?.add(footer_border)?;
    root.children()?.add(body)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

fn render_host_section(
    state: &AppState,
    server_key: &str,
    settings: &Rc<RefCell<HostSettings>>,
    section: HostSection,
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;
    let snap = settings.borrow().clone();

    match section {
        HostSection::VirtualHardDisks => {
            add_title(
                children,
                "Virtual Hard Disks",
                "Specify the default folder on this server to store virtual hard disk files (.vhdx / .vhd).",
            )?;
            add_text(scope, children, "Default folder:", &snap.default_vhd_path, {
                let s = Rc::clone(settings);
                move |v| s.borrow_mut().default_vhd_path = v
            })?;
        }
        HostSection::VirtualMachines => {
            add_title(
                children,
                "Virtual Machines",
                "Specify the default folder on this server to store virtual machine configuration files.",
            )?;
            add_text(scope, children, "Default folder:", &snap.default_vm_path, {
                let s = Rc::clone(settings);
                move |v| s.borrow_mut().default_vm_path = v
            })?;
        }
        HostSection::PhysicalGpus => {
            add_title(
                children,
                "Physical GPUs",
                "Graphics processors detected on this Hyper-V host (GPU Partitioning / RemoteFX).",
            )?;
            if snap.physical_gpus.is_empty() {
                add_muted(children, "No physical GPUs were reported by this Hyper-V host.")?;
            } else {
                for gpu in &snap.physical_gpus {
                    let card = Border::new()?;
                    card.classes()?.add("card")?;
                    let stack = StackPanel::new()?;
                    stack.set_orientation(Orientation::Vertical)?;
                    stack.set_spacing(4.0)?;
                    let title = TextBlock::new()?;
                    title.set_font_weight(FontWeight::DemiBold)?;
                    title.set_text(&gpu.name)?;
                    let meta = TextBlock::new()?;
                    meta.classes()?.add("muted")?;
                    meta.set_text(format!(
                        "GPU Partitionable: {}  •  VRAM: {} MB  •  Max Partitions: {}\nDevice: {}",
                        if gpu.partitionable { "Yes" } else { "No" },
                        gpu.available_vram_mb,
                        gpu.max_partitions,
                        gpu.device_path
                    ))?;
                    meta.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
                    stack.children()?.add(title)?;
                    stack.children()?.add(meta)?;
                    card.set_child(&stack)?;
                    children.add(card)?;
                }
            }
        }
        HostSection::NumaSpanning => {
            add_title(
                children,
                "NUMA Spanning",
                "Allow virtual machines to span non-uniform memory architecture (NUMA) nodes.",
            )?;
            let cb = CheckBox::new()?;
            cb.set_content("Allow virtual machines to span physical NUMA nodes")?;
            cb.set_checked(Some(snap.numa_spanning_enabled))?;
            let s = Rc::clone(settings);
            let r = cb.clone();
            cb.on_is_checked_changed(scope, move |_| {
                s.borrow_mut().numa_spanning_enabled = r.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(cb)?;
        }
        HostSection::LiveMigrations => {
            add_title(
                children,
                "Live Migrations",
                "Configure incoming and outgoing live migrations, authentication protocol, and performance options.",
            )?;
            let lm_cb = CheckBox::new()?;
            lm_cb.set_content("Enable incoming and outgoing live migrations")?;
            lm_cb.set_checked(Some(snap.live_migration_enabled))?;
            {
                let s = Rc::clone(settings);
                let r = lm_cb.clone();
                lm_cb.on_is_checked_changed(scope, move |_| {
                    s.borrow_mut().live_migration_enabled = r.is_checked().ok().flatten() == Some(true);
                })?;
            }
            children.add(lm_cb)?;

            let lbl_auth = TextBlock::new()?;
            lbl_auth.set_text("Authentication protocol:")?;
            children.add(lbl_auth)?;
            let auth_combo = ComboBox::new()?;
            for opt in ["Use Credential Security Support Provider (CredSSP)", "Use Kerberos"] {
                let item = ComboBoxItem::new()?;
                item.set_content(opt)?;
                auth_combo.items()?.add(item)?;
            }
            auth_combo.set_selected_index(if snap.live_migration_auth_type == 1 { 1 } else { 0 })?;
            {
                let s = Rc::clone(settings);
                let r = auth_combo.clone();
                auth_combo.on_selection_changed(scope, move |_| {
                    s.borrow_mut().live_migration_auth_type = if r.selected_index().unwrap_or(0) == 1 { 1 } else { 0 };
                })?;
            }
            children.add(auth_combo)?;

            add_text(
                scope,
                children,
                "Simultaneous live migrations:",
                &snap.max_live_migrations.to_string(),
                {
                    let s = Rc::clone(settings);
                    move |v| {
                        if let Ok(n) = v.trim().parse::<u32>() {
                            s.borrow_mut().max_live_migrations = n;
                        }
                    }
                },
            )?;

            let comp_cb = CheckBox::new()?;
            comp_cb.set_content("Use Compression during live migration")?;
            comp_cb.set_checked(Some(snap.live_migration_compression))?;
            {
                let s = Rc::clone(settings);
                let r = comp_cb.clone();
                comp_cb.on_is_checked_changed(scope, move |_| {
                    s.borrow_mut().live_migration_compression = r.is_checked().ok().flatten() == Some(true);
                })?;
            }
            children.add(comp_cb)?;

            let smb_cb = CheckBox::new()?;
            smb_cb.set_content("Use SMB Direct / SMB transport for live migration")?;
            smb_cb.set_checked(Some(snap.live_migration_smb))?;
            {
                let s = Rc::clone(settings);
                let r = smb_cb.clone();
                smb_cb.on_is_checked_changed(scope, move |_| {
                    s.borrow_mut().live_migration_smb = r.is_checked().ok().flatten() == Some(true);
                })?;
            }
            children.add(smb_cb)?;

            let net_hdr = TextBlock::new()?;
            net_hdr.classes()?.add("section-heading")?;
            net_hdr.set_margin(Thickness::new(0.0, 10.0, 0.0, 2.0))?;
            net_hdr.set_text("Allowed Live Migration Networks")?;
            children.add(net_hdr)?;

            if snap.migration_networks.is_empty() {
                add_muted(children, "All available networks are used for live migration (no subnet restriction).")?;
            } else {
                for net in &snap.migration_networks {
                    let row = StackPanel::new()?;
                    row.set_orientation(Orientation::Horizontal)?;
                    row.set_spacing(8.0)?;
                    let tb = TextBlock::new()?;
                    tb.set_text(format!(
                        "• {}/{}  (Metric {})",
                        net.subnet_number, net.prefix_length, net.metric
                    ))?;
                    row.children()?.add(tb)?;
                    if !net.path.is_empty() {
                        let rm = Button::new()?;
                        rm.classes()?.add("danger")?;
                        rm.set_content("Remove")?;
                        let st_r = state.clone();
                        let sk_r = server_key.to_owned();
                        let np = net.path.clone();
                        rm.on_click(scope, move |_| {
                            st_r.backend.send(BackendCmd::RemoveMigrationNetwork {
                                server_key: sk_r.clone(),
                                network_path: np.clone(),
                            });
                        })?;
                        row.children()?.add(rm)?;
                    }
                    children.add(row)?;
                }
            }

            let add_row = StackPanel::new()?;
            add_row.set_orientation(Orientation::Horizontal)?;
            add_row.set_spacing(6.0)?;
            let sub_box = TextBox::new()?;
            sub_box.set_width(160.0)?;
            sub_box.set_placeholder_text("Subnet (e.g. 10.0.10.0)")?;
            let pfx_box = TextBox::new()?;
            pfx_box.set_width(60.0)?;
            pfx_box.set_text("24")?;
            let met_box = TextBox::new()?;
            met_box.set_width(70.0)?;
            met_box.set_text("100")?;
            let add_btn = Button::new()?;
            add_btn.classes()?.add("primary")?;
            add_btn.set_content("Add Subnet")?;
            {
                let st_a = state.clone();
                let sk_a = server_key.to_owned();
                let sb = sub_box.clone();
                let pb = pfx_box.clone();
                let mb = met_box.clone();
                add_btn.on_click(scope, move |_| {
                    let subnet = sb.text().ok().flatten().unwrap_or_default().trim().to_owned();
                    if subnet.is_empty() {
                        return;
                    }
                    let prefix_length = pb
                        .text()
                        .ok()
                        .flatten()
                        .unwrap_or_default()
                        .trim()
                        .parse::<u8>()
                        .unwrap_or(24);
                    let metric = mb
                        .text()
                        .ok()
                        .flatten()
                        .unwrap_or_default()
                        .trim()
                        .parse::<u32>()
                        .unwrap_or(100);
                    st_a.backend.send(BackendCmd::AddMigrationNetwork {
                        server_key: sk_a.clone(),
                        subnet,
                        prefix_length,
                        metric,
                    });
                })?;
            }
            add_row.children()?.add(sub_box)?;
            add_row.children()?.add(pfx_box)?;
            add_row.children()?.add(met_box)?;
            add_row.children()?.add(add_btn)?;
            children.add(add_row)?;
        }
        HostSection::StorageMigrations => {
            add_title(
                children,
                "Storage Migrations",
                "Specify how many simultaneous storage migrations can run on this server.",
            )?;
            add_text(
                scope,
                children,
                "Simultaneous storage migrations:",
                &snap.max_storage_migrations.to_string(),
                {
                    let s = Rc::clone(settings);
                    move |v| {
                        if let Ok(n) = v.trim().parse::<u32>() {
                            s.borrow_mut().max_storage_migrations = n;
                        }
                    }
                },
            )?;
        }
        HostSection::EnhancedSessionPolicy => {
            add_title(
                children,
                "Enhanced Session Mode Policy",
                "Control whether VMConnect clients may connect using Enhanced Session Mode (RDP over VMBus).",
            )?;
            let cb = CheckBox::new()?;
            cb.set_content("Allow enhanced session mode on this server")?;
            cb.set_checked(Some(snap.enhanced_session_mode_enabled))?;
            let s = Rc::clone(settings);
            let r = cb.clone();
            cb.on_is_checked_changed(scope, move |_| {
                s.borrow_mut().enhanced_session_mode_enabled = r.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(cb)?;
        }
        HostSection::ReplicationConfig => {
            add_title(
                children,
                "Replication Configuration",
                "Configure this Hyper-V host as a Replica server receiving replicated virtual machines.",
            )?;
            let rep = snap.replication;
            let en_cb = CheckBox::new()?;
            en_cb.set_content("Enable this computer as a Replica server")?;
            en_cb.set_checked(Some(rep.recovery_server_enabled))?;
            {
                let s = Rc::clone(settings);
                let r = en_cb.clone();
                en_cb.on_is_checked_changed(scope, move |_| {
                    s.borrow_mut().replication.recovery_server_enabled = r.is_checked().ok().flatten() == Some(true);
                })?;
            }
            children.add(en_cb)?;

            let kerb_cb = CheckBox::new()?;
            kerb_cb.set_content("Use Kerberos (HTTP)")?;
            kerb_cb.set_checked(Some(rep.kerberos_http_enabled))?;
            {
                let s = Rc::clone(settings);
                let r = kerb_cb.clone();
                kerb_cb.on_is_checked_changed(scope, move |_| {
                    s.borrow_mut().replication.kerberos_http_enabled = r.is_checked().ok().flatten() == Some(true);
                })?;
            }
            children.add(kerb_cb)?;

            add_text(scope, children, "HTTP Port:", &rep.http_port.to_string(), {
                let s = Rc::clone(settings);
                move |v| {
                    if let Ok(p) = v.trim().parse::<u16>() {
                        s.borrow_mut().replication.http_port = p;
                    }
                }
            })?;

            let cert_cb = CheckBox::new()?;
            cert_cb.set_content("Use certificate-based authentication (HTTPS)")?;
            cert_cb.set_checked(Some(rep.cert_https_enabled))?;
            {
                let s = Rc::clone(settings);
                let r = cert_cb.clone();
                cert_cb.on_is_checked_changed(scope, move |_| {
                    s.borrow_mut().replication.cert_https_enabled = r.is_checked().ok().flatten() == Some(true);
                })?;
            }
            children.add(cert_cb)?;

            add_text(scope, children, "HTTPS Port:", &rep.https_port.to_string(), {
                let s = Rc::clone(settings);
                move |v| {
                    if let Ok(p) = v.trim().parse::<u16>() {
                        s.borrow_mut().replication.https_port = p;
                    }
                }
            })?;

            add_text(scope, children, "Certificate thumbprint:", &rep.cert_thumbprint, {
                let s = Rc::clone(settings);
                move |v| s.borrow_mut().replication.cert_thumbprint = v
            })?;

            let any_cb = CheckBox::new()?;
            any_cb.set_content("Allow replication from any authenticated server")?;
            any_cb.set_checked(Some(rep.allow_any_authenticated_server))?;
            {
                let s = Rc::clone(settings);
                let r = any_cb.clone();
                any_cb.on_is_checked_changed(scope, move |_| {
                    s.borrow_mut().replication.allow_any_authenticated_server =
                        r.is_checked().ok().flatten() == Some(true);
                })?;
            }
            children.add(any_cb)?;

            add_text(
                scope,
                children,
                "Default location to store Replica files:",
                &rep.default_storage_location,
                {
                    let s = Rc::clone(settings);
                    move |v| s.borrow_mut().replication.default_storage_location = v
                },
            )?;

            // Specific server authorization entries
            let auth_hdr = TextBlock::new()?;
            auth_hdr.classes()?.add("section-heading")?;
            auth_hdr.set_margin(Thickness::new(0.0, 8.0, 0.0, 2.0))?;
            auth_hdr.set_text("Authorized Primary Servers")?;
            children.add(auth_hdr)?;

            for entry in &snap.replication_auth_entries {
                let row = StackPanel::new()?;
                row.set_orientation(Orientation::Horizontal)?;
                row.set_spacing(8.0)?;
                let lbl = TextBlock::new()?;
                lbl.set_text(format!(
                    "{}  →  {}  (Trust Group: {})",
                    entry.allowed_primary_server, entry.storage_location, entry.trust_group
                ))?;
                let rm = Button::new()?;
                rm.classes()?.add("danger")?;
                rm.set_content("Remove")?;
                let st = state.clone();
                let sk = server_key.to_owned();
                let srv = entry.allowed_primary_server.clone();
                rm.on_click(scope, move |_| {
                    st.backend.send(BackendCmd::RemoveReplicationAuthEntry {
                        server_key: sk.clone(),
                        primary_server: srv.clone(),
                    });
                })?;
                row.children()?.add(lbl)?;
                row.children()?.add(rm)?;
                children.add(row)?;
            }

            let add_row = StackPanel::new()?;
            add_row.set_orientation(Orientation::Horizontal)?;
            add_row.set_spacing(6.0)?;
            let srv_box = TextBox::new()?;
            srv_box.set_width(150.0)?;
            srv_box.set_placeholder_text("Primary server FQDN")?;
            let dir_box = TextBox::new()?;
            dir_box.set_width(170.0)?;
            dir_box.set_placeholder_text("Replica folder path")?;
            let grp_box = TextBox::new()?;
            grp_box.set_width(100.0)?;
            grp_box.set_placeholder_text("Trust group")?;
            let add_btn = Button::new()?;
            add_btn.set_content("Add")?;
            {
                let st = state.clone();
                let sk = server_key.to_owned();
                let s_b = srv_box.clone();
                let d_b = dir_box.clone();
                let g_b = grp_box.clone();
                add_btn.on_click(scope, move |_| {
                    st.backend.send(BackendCmd::AddReplicationAuthEntry {
                        server_key: sk.clone(),
                        primary_server: s_b.text().ok().flatten().unwrap_or_default(),
                        storage_location: d_b.text().ok().flatten().unwrap_or_default(),
                        trust_group: g_b.text().ok().flatten().unwrap_or_default(),
                    });
                })?;
            }
            add_row.children()?.add(srv_box)?;
            add_row.children()?.add(dir_box)?;
            add_row.children()?.add(grp_box)?;
            add_row.children()?.add(add_btn)?;
            children.add(add_row)?;
        }
        HostSection::UserKeyboard => {
            add_title(
                children,
                "Keyboard",
                "Specify how Windows key combinations are handled in Virtual Machine Connection windows.",
            )?;
            let modes = [
                ("host", "Use on the physical computer"),
                ("vm", "Use on the virtual machine"),
                (
                    "fullscreen_only",
                    "Use on the virtual machine, only when running full screen",
                ),
            ];
            let cur = state.preferences.borrow().vmconnect_keyboard_mode.clone();
            let combo = ComboBox::new()?;
            let mut sel = 2i32;
            for (i, (key, label)) in modes.iter().enumerate() {
                let item = ComboBoxItem::new()?;
                item.set_content(*label)?;
                combo.items()?.add(item)?;
                if cur == *key {
                    sel = i as i32;
                }
            }
            combo.set_selected_index(sel)?;
            let st = state.clone();
            let r = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                let idx = usize::try_from(r.selected_index().unwrap_or(2)).unwrap_or(2);
                if let Some((key, _)) = modes.get(idx) {
                    let mut prefs = st.preferences.borrow_mut();
                    prefs.vmconnect_keyboard_mode = (*key).to_owned();
                    let _ = prefs.save();
                }
            })?;
            children.add(combo)?;
        }
        HostSection::UserMouseRelease => {
            add_title(
                children,
                "Mouse Release Key",
                "Select the key combination that releases mouse capture from a basic VMConnect console.",
            )?;
            let keys = ["Ctrl+Alt+Left", "Ctrl+Alt+Right", "Ctrl+Alt+Space", "Ctrl+Alt+Shift"];
            let cur = state.preferences.borrow().vmconnect_release_key.clone();
            let combo = ComboBox::new()?;
            let mut sel = 0i32;
            for (i, label) in keys.iter().enumerate() {
                let item = ComboBoxItem::new()?;
                item.set_content(*label)?;
                combo.items()?.add(item)?;
                if cur == *label {
                    sel = i as i32;
                }
            }
            combo.set_selected_index(sel)?;
            let st = state.clone();
            let r = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                let idx = usize::try_from(r.selected_index().unwrap_or(0)).unwrap_or(0);
                if let Some(label) = keys.get(idx) {
                    let mut prefs = st.preferences.borrow_mut();
                    prefs.vmconnect_release_key = (*label).to_owned();
                    let _ = prefs.save();
                }
            })?;
            children.add(combo)?;
        }
        HostSection::UserEnhancedSession => {
            add_title(
                children,
                "Enhanced Session Mode (User)",
                "Choose whether Virtual Machine Connection opens in Enhanced Session Mode by default.",
            )?;
            let cb = CheckBox::new()?;
            cb.set_content("Use Enhanced Session Mode")?;
            cb.set_checked(Some(state.preferences.borrow().prefer_enhanced_session))?;
            let st = state.clone();
            let r = cb.clone();
            cb.on_is_checked_changed(scope, move |_| {
                let mut prefs = st.preferences.borrow_mut();
                prefs.prefer_enhanced_session = r.is_checked().ok().flatten() == Some(true);
                let _ = prefs.save();
            })?;
            children.add(cb)?;
        }
        HostSection::UserResetCheckboxes => {
            add_title(
                children,
                "Reset Check Boxes",
                "Restore all confirmation prompts and 'Do not ask me again' dialogs to their default state.",
            )?;
            let btn = Button::new()?;
            btn.set_horizontal_alignment(HorizontalAlignment::Left)?;
            btn.set_content("Reset")?;
            let st = state.clone();
            btn.on_click(scope, move |_| {
                let mut prefs = st.preferences.borrow_mut();
                prefs.confirm_destructive_actions = true;
                let _ = prefs.save();
                st.status_text
                    .set("Confirmation prompts restored to defaults.".to_owned());
            })?;
            children.add(btn)?;
        }
    }
    Ok(())
}

fn add_title(children: &rustolonia::ControlList, title: &str, subtitle: &str) -> Result<()> {
    let t = TextBlock::new()?;
    t.classes()?.add("dialog-title")?;
    t.set_text(title)?;
    children.add(t)?;
    add_muted(children, subtitle)
}

fn add_muted(children: &rustolonia::ControlList, text: &str) -> Result<()> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("muted")?;
    tb.set_text(text)?;
    tb.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    children.add(tb)?;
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
    let tb_ref = tb.clone();
    tb.on_text_changed(scope, move |_| {
        if let Ok(Some(val)) = tb_ref.text() {
            on_change(val);
        }
    })?;
    children.add(tb)?;
    Ok(())
}
