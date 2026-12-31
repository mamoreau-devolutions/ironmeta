//! Virtual Switch Manager dialog (`Msvm_VirtualEthernetSwitchManagementService` + Extensions + MAC Address Range).

use hvmanager_core::{
    NewSwitchSpec, PhysicalNetworkAdapter, VirtualSwitchExtensionInfo, VirtualSwitchInfo, VirtualSwitchType,
};
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment,
    Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::icons;
use crate::state::AppState;
use crate::theme;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SwitchNavItem {
    NewSwitch,
    Existing(String),
    MacRange,
}

/// Load virtual switches, physical NICs, and global MAC range from WMI, then open Virtual Switch Manager.
pub fn open_switch_manager_dialog(state: &AppState, server_key: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_switches = Some(Box::new(move |sk, switches, physical, min_mac, max_mac| {
        let _ = show_switch_manager_window(&st, sk, switches, physical, min_mac, max_mac);
    }));
    state.backend.send(BackendCmd::LoadSwitches { server_key });
}

fn show_switch_manager_window(
    state: &AppState,
    server_key: String,
    initial_switches: Vec<VirtualSwitchInfo>,
    physical_adapters: Vec<PhysicalNetworkAdapter>,
    initial_min_mac: String,
    initial_max_mac: String,
) -> Result<()> {
    let scope = state.scope.clone();
    let switches_sig = scope.signal(initial_switches);
    let selected_nav = scope.signal(SwitchNavItem::NewSwitch);
    let extensions_sig = scope.signal::<Vec<VirtualSwitchExtensionInfo>>(Vec::new());
    let mac_range_sig = scope.signal((initial_min_mac, initial_max_mac));

    // Keep dialog list & extensions synchronized on async replies
    {
        let sw_sig = switches_sig;
        let mr_sig = mac_range_sig;
        state.dialog_handlers.borrow_mut().on_switches = Some(Box::new(move |_, switches, _, min_mac, max_mac| {
            sw_sig.set(switches);
            mr_sig.set((min_mac, max_mac));
        }));
    }
    {
        let ext_sig = extensions_sig;
        state.dialog_handlers.borrow_mut().on_switch_extensions = Some(Box::new(move |_, exts| {
            ext_sig.set(exts);
        }));
    }

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Virtual Switch Manager for {server_key}"))?;
    window.set_width(820.0)?;
    window.set_height(560.0)?;

    let root = DockPanel::new()?;

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_margin(Thickness::uniform(10.0))?;
    let close_btn = Button::new()?;
    close_btn.classes()?.add("primary")?;
    close_btn.set_content("Close")?;
    let win_close = window.clone();
    close_btn.on_click(&scope, move |_| {
        let _ = win_close.close();
    })?;
    footer.children()?.add(close_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    let grid = Grid::new()?;
    grid.set_column_definitions("255,*")?;

    // Left list: New Virtual Switch + existing switches + Global Network Settings -> MAC Address Range
    let left_panel = StackPanel::new()?;
    left_panel.set_orientation(Orientation::Vertical)?;
    left_panel.set_margin(Thickness::uniform(8.0))?;
    left_panel.set_spacing(3.0)?;

    {
        let lp = left_panel.clone();
        let sc = scope.clone();
        let st_ext = state.clone();
        let sk_ext = server_key.clone();
        let _ = scope.effect(move || {
            let switches = switches_sig.get();
            let sel = selected_nav.get();
            let Ok(children) = lp.children() else {
                return Ok(());
            };
            let _ = children.clear();

            // "New virtual network switch"
            if let Ok(btn) = Button::new() {
                let is_new = sel == SwitchNavItem::NewSwitch;
                let _ = btn
                    .classes()
                    .and_then(|c| c.add(if is_new { "nav-item-selected" } else { "nav-item" }));
                let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
                let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);
                if let Ok(row) = StackPanel::new() {
                    let _ = row.set_orientation(Orientation::Horizontal);
                    let _ = row.set_spacing(6.0);
                    if let Ok(ic) = icons::icon_el(icons::PLUS, 13.0, Some(theme::ACCENT)).build(&sc) {
                        let _ = row.children().and_then(|c| c.add(ic));
                    }
                    if let Ok(tb) = TextBlock::new() {
                        let _ = tb.set_text("New virtual network switch");
                        let _ = tb.set_font_weight(FontWeight::DemiBold);
                        let _ = row.children().and_then(|c| c.add(tb));
                    }
                    let _ = btn.set_content(&row);
                }
                let _ = btn.on_click(&sc, move |_| selected_nav.set(SwitchNavItem::NewSwitch));
                let _ = children.add(btn);
            }

            if let Ok(hdr) = TextBlock::new() {
                let _ = hdr.classes().and_then(|c| c.add("section-heading"));
                let _ = hdr.set_margin(Thickness::new(4.0, 10.0, 4.0, 2.0));
                let _ = hdr.set_text("Virtual Switches");
                let _ = children.add(hdr);
            }

            for sw in switches {
                let is_sel = sel == SwitchNavItem::Existing(sw.id.clone());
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
                    if let Ok(ic) = icons::icon_el(icons::SWITCH, 13.0, None).build(&sc) {
                        let _ = row.children().and_then(|c| c.add(ic));
                    }
                    if let Ok(tb) = TextBlock::new() {
                        let _ = tb.set_text(format!("{} ({})", sw.name, sw.switch_type.label()));
                        let _ = row.children().and_then(|c| c.add(tb));
                    }
                    let _ = btn.set_content(&row);
                }
                let id = sw.id;
                let st_click = st_ext.clone();
                let sk_click = sk_ext.clone();
                let _ = btn.on_click(&sc, move |_| {
                    selected_nav.set(SwitchNavItem::Existing(id.clone()));
                    st_click.backend.send(BackendCmd::LoadSwitchExtensions {
                        server_key: sk_click.clone(),
                        switch_id: id.clone(),
                    });
                });
                let _ = children.add(btn);
            }

            if let Ok(hdr) = TextBlock::new() {
                let _ = hdr.classes().and_then(|c| c.add("section-heading"));
                let _ = hdr.set_margin(Thickness::new(4.0, 12.0, 4.0, 2.0));
                let _ = hdr.set_text("Global Network Settings");
                let _ = children.add(hdr);
            }
            if let Ok(btn) = Button::new() {
                let is_mac = sel == SwitchNavItem::MacRange;
                let _ = btn
                    .classes()
                    .and_then(|c| c.add(if is_mac { "nav-item-selected" } else { "nav-item" }));
                let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
                let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);
                if let Ok(row) = StackPanel::new() {
                    let _ = row.set_orientation(Orientation::Horizontal);
                    let _ = row.set_spacing(6.0);
                    if let Ok(ic) = icons::icon_el(icons::SETTINGS, 13.0, None).build(&sc) {
                        let _ = row.children().and_then(|c| c.add(ic));
                    }
                    if let Ok(tb) = TextBlock::new() {
                        let _ = tb.set_text("MAC Address Range");
                        let _ = row.children().and_then(|c| c.add(tb));
                    }
                    let _ = btn.set_content(&row);
                }
                let _ = btn.on_click(&sc, move |_| selected_nav.set(SwitchNavItem::MacRange));
                let _ = children.add(btn);
            }
            Ok(())
        });
    }

    let left_scroll = ScrollViewer::new()?;
    left_scroll.set_content(&left_panel)?;
    let left_border = Border::new()?;
    left_border.classes()?.add("pane")?;
    left_border.set_child(&left_scroll)?;
    Grid::set_column(&left_border, 0)?;

    // Right pane
    let right_panel = StackPanel::new()?;
    right_panel.set_orientation(Orientation::Vertical)?;
    right_panel.set_margin(Thickness::uniform(18.0))?;
    right_panel.set_spacing(10.0)?;

    {
        let rp = right_panel.clone();
        let st = state.clone();
        let sk = server_key;
        let phys = physical_adapters;
        let _ = scope.effect(move || {
            let switches = switches_sig.get();
            let sel = selected_nav.get();
            let exts = extensions_sig.get();
            let (min_mac, max_mac) = mac_range_sig.get();
            let Ok(children) = rp.children() else {
                return Ok(());
            };
            let _ = children.clear();

            match sel {
                SwitchNavItem::NewSwitch => {
                    let _ = render_new_switch_form(&st, &sk, &phys, &children);
                }
                SwitchNavItem::Existing(sw_id) => {
                    if let Some(sw) = switches.iter().find(|s| s.id == sw_id) {
                        let _ = render_existing_switch(&st, &sk, sw, &exts, selected_nav, &children);
                    }
                }
                SwitchNavItem::MacRange => {
                    let _ = render_mac_range_form(&st, &sk, &min_mac, &max_mac, &children);
                }
            }
            Ok(())
        });
    }

    let right_scroll = ScrollViewer::new()?;
    right_scroll.set_content(&right_panel)?;
    Grid::set_column(&right_scroll, 1)?;

    grid.children()?.add(left_border)?;
    grid.children()?.add(right_scroll)?;

    root.children()?.add(footer_border)?;
    root.children()?.add(grid)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

fn render_new_switch_form(
    state: &AppState,
    server_key: &str,
    physical: &[PhysicalNetworkAdapter],
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Create Virtual Switch")?;
    children.add(title)?;

    let name_lbl = TextBlock::new()?;
    name_lbl.set_text("Name:")?;
    children.add(name_lbl)?;
    let name_box = TextBox::new()?;
    name_box.set_placeholder_text("New Virtual Switch")?;
    children.add(name_box.clone())?;

    let notes_lbl = TextBlock::new()?;
    notes_lbl.set_text("Notes:")?;
    children.add(notes_lbl)?;
    let notes_box = TextBox::new()?;
    children.add(notes_box.clone())?;

    let type_lbl = TextBlock::new()?;
    type_lbl.set_text("Connection type:")?;
    children.add(type_lbl)?;
    let type_combo = ComboBox::new()?;
    for t in VirtualSwitchType::ALL {
        let item = ComboBoxItem::new()?;
        item.set_content(t.label())?;
        type_combo.items()?.add(item)?;
    }
    type_combo.set_selected_index(1)?;
    children.add(type_combo.clone())?;

    let nic_lbl = TextBlock::new()?;
    nic_lbl.set_text("External network adapter (for External switches):")?;
    children.add(nic_lbl)?;
    let nic_combo = ComboBox::new()?;
    for nic in physical {
        let item = ComboBoxItem::new()?;
        item.set_content(&nic.name)?;
        nic_combo.items()?.add(item)?;
    }
    if !physical.is_empty() {
        nic_combo.set_selected_index(0)?;
    }
    children.add(nic_combo.clone())?;

    let mgmt_cb = CheckBox::new()?;
    mgmt_cb.set_content("Allow management operating system to share this network adapter")?;
    mgmt_cb.set_checked(Some(true))?;
    children.add(mgmt_cb.clone())?;

    let iov_cb = CheckBox::new()?;
    iov_cb.set_content("Enable single-root I/O virtualization (SR-IOV)")?;
    iov_cb.set_checked(Some(false))?;
    children.add(iov_cb.clone())?;

    let create_btn = Button::new()?;
    create_btn.classes()?.add("primary")?;
    create_btn.set_horizontal_alignment(HorizontalAlignment::Left)?;
    create_btn.set_content("Create Virtual Switch")?;

    let st = state.clone();
    let sk = server_key.to_owned();
    let phys_paths: Vec<String> = physical.iter().map(|p| p.path.clone()).collect();
    create_btn.on_click(scope, move |_| {
        let name = name_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
        if name.is_empty() {
            return;
        }
        let notes = notes_box.text().ok().flatten().unwrap_or_default();
        let t_idx = usize::try_from(type_combo.selected_index().unwrap_or(1)).unwrap_or(1);
        let switch_type = *VirtualSwitchType::ALL
            .get(t_idx)
            .unwrap_or(&VirtualSwitchType::Internal);
        let nic_idx = usize::try_from(nic_combo.selected_index().unwrap_or(0)).unwrap_or(0);
        let external_adapter_path = (switch_type == VirtualSwitchType::External)
            .then(|| phys_paths.get(nic_idx).cloned())
            .flatten();
        let allow_management_os = mgmt_cb.is_checked().ok().flatten() == Some(true);
        let iov_preferred = iov_cb.is_checked().ok().flatten() == Some(true);

        st.backend.send(BackendCmd::CreateSwitch {
            server_key: sk.clone(),
            spec: NewSwitchSpec {
                name,
                notes,
                switch_type,
                external_adapter_path,
                allow_management_os,
                management_vlan_id: None,
                iov_preferred,
            },
        });
    })?;
    children.add(create_btn)?;
    Ok(())
}

fn render_existing_switch(
    state: &AppState,
    server_key: &str,
    sw: &VirtualSwitchInfo,
    extensions: &[VirtualSwitchExtensionInfo],
    selected_nav: rustolonia::Signal<SwitchNavItem>,
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text(&sw.name)?;
    children.add(title)?;

    let name_lbl = TextBlock::new()?;
    name_lbl.set_text("Name:")?;
    children.add(name_lbl)?;
    let name_box = TextBox::new()?;
    name_box.set_text(&sw.name)?;
    children.add(name_box.clone())?;

    let notes_lbl = TextBlock::new()?;
    notes_lbl.set_text("Notes:")?;
    children.add(notes_lbl)?;
    let notes_box = TextBox::new()?;
    notes_box.set_text(&sw.notes)?;
    children.add(notes_box.clone())?;

    let details = [
        ("Switch ID:", sw.id.as_str()),
        ("Connection Type:", sw.switch_type.label()),
        (
            "External Adapter:",
            sw.external_adapter_name.as_deref().unwrap_or("None"),
        ),
        (
            "Management OS Shared:",
            if sw.allow_management_os { "Yes" } else { "No" },
        ),
        ("SR-IOV Preferred:", if sw.iov_preferred { "Yes" } else { "No" }),
    ];
    for (k, v) in details {
        let tb = TextBlock::new()?;
        tb.classes()?.add("muted")?;
        tb.set_text(format!("{k}  {v}"))?;
        tb.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
        children.add(tb)?;
    }

    // Switch Extensions section
    let ext_hdr = TextBlock::new()?;
    ext_hdr.classes()?.add("section-heading")?;
    ext_hdr.set_margin(Thickness::new(0.0, 10.0, 0.0, 2.0))?;
    ext_hdr.set_text("Switch Extensions")?;
    children.add(ext_hdr)?;

    if extensions.is_empty() {
        let empty = TextBlock::new()?;
        empty.classes()?.add("muted")?;
        empty.set_text("No switch extensions loaded or installed on this virtual switch.")?;
        children.add(empty)?;
    } else {
        for ext in extensions {
            let row = StackPanel::new()?;
            row.set_orientation(Orientation::Horizontal)?;
            row.set_spacing(8.0)?;
            let toggle = Button::new()?;
            toggle.set_content(if ext.enabled { "Disable" } else { "Enable" })?;
            {
                let st_e = state.clone();
                let sk_e = server_key.to_owned();
                let sw_id = sw.id.clone();
                let ep = ext.path.clone();
                let next_enabled = !ext.enabled;
                toggle.on_click(scope, move |_| {
                    st_e.backend.send(BackendCmd::SetSwitchExtensionEnabled {
                        server_key: sk_e.clone(),
                        switch_id: sw_id.clone(),
                        extension_path: ep.clone(),
                        enabled: next_enabled,
                    });
                })?;
            }
            let lbl = TextBlock::new()?;
            lbl.set_text(format!(
                "{} [{}] — {} ({})  v{}",
                ext.name,
                if ext.enabled { "Enabled" } else { "Disabled" },
                ext.extension_type,
                ext.vendor,
                ext.version
            ))?;
            lbl.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
            row.children()?.add(toggle)?;
            row.children()?.add(lbl)?;
            children.add(row)?;
        }
    }

    let btn_row = StackPanel::new()?;
    btn_row.set_orientation(Orientation::Horizontal)?;
    btn_row.set_spacing(8.0)?;
    btn_row.set_margin(Thickness::new(0.0, 12.0, 0.0, 0.0))?;

    let save_btn = Button::new()?;
    save_btn.classes()?.add("primary")?;
    save_btn.set_content("Save Changes")?;
    {
        let st = state.clone();
        let sk = server_key.to_owned();
        let sid = sw.id.clone();
        save_btn.on_click(scope, move |_| {
            let new_name = name_box.text().ok().flatten().unwrap_or_default();
            let new_notes = notes_box.text().ok().flatten().unwrap_or_default();
            st.backend.send(BackendCmd::ModifySwitch {
                server_key: sk.clone(),
                switch_id: sid.clone(),
                name: new_name,
                notes: new_notes,
            });
        })?;
    }

    let del_btn = Button::new()?;
    del_btn.classes()?.add("danger")?;
    del_btn.set_content("Remove Virtual Switch")?;
    {
        let st = state.clone();
        let sk = server_key.to_owned();
        let path = sw.path.clone();
        del_btn.on_click(scope, move |_| {
            selected_nav.set(SwitchNavItem::NewSwitch);
            st.backend.send(BackendCmd::DeleteSwitch {
                server_key: sk.clone(),
                switch_path: path.clone(),
            });
        })?;
    }

    btn_row.children()?.add(save_btn)?;
    btn_row.children()?.add(del_btn)?;
    children.add(btn_row)?;
    Ok(())
}

fn render_mac_range_form(
    state: &AppState,
    server_key: &str,
    min_mac: &str,
    max_mac: &str,
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("MAC Address Range")?;
    children.add(title)?;

    let sub = TextBlock::new()?;
    sub.classes()?.add("muted")?;
    sub.set_text("Define the pool of dynamic MAC addresses assigned to virtual network adapters on this host.")?;
    sub.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    children.add(sub)?;

    let min_lbl = TextBlock::new()?;
    min_lbl.set_text("Minimum MAC address:")?;
    children.add(min_lbl)?;
    let min_box = TextBox::new()?;
    min_box.set_text(min_mac)?;
    children.add(min_box.clone())?;

    let max_lbl = TextBlock::new()?;
    max_lbl.set_text("Maximum MAC address:")?;
    children.add(max_lbl)?;
    let max_box = TextBox::new()?;
    max_box.set_text(max_mac)?;
    children.add(max_box.clone())?;

    let save_btn = Button::new()?;
    save_btn.classes()?.add("primary")?;
    save_btn.set_horizontal_alignment(HorizontalAlignment::Left)?;
    save_btn.set_content("Save MAC Address Range")?;
    let st = state.clone();
    let sk = server_key.to_owned();
    save_btn.on_click(scope, move |_| {
        st.backend.send(BackendCmd::SaveMacRange {
            server_key: sk.clone(),
            min_mac: min_box.text().ok().flatten().unwrap_or_default(),
            max_mac: max_box.text().ok().flatten().unwrap_or_default(),
        });
    })?;
    children.add(save_btn)?;
    Ok(())
}
