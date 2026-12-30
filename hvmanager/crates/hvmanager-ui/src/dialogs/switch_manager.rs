//! Virtual Switch Manager dialog (`Msvm_VirtualEthernetSwitchManagementService`).

use hvmanager_core::{NewSwitchSpec, PhysicalNetworkAdapter, VirtualSwitchInfo, VirtualSwitchType};
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment,
    Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::icons;
use crate::state::AppState;
use crate::theme;

/// Load virtual switches and physical NICs from WMI, then open Virtual Switch Manager.
pub fn open_switch_manager_dialog(state: &AppState, server_key: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_switches = Some(Box::new(move |sk, switches, physical| {
        let _ = show_switch_manager_window(&st, sk, switches, physical);
    }));
    state.backend.send(BackendCmd::LoadSwitches { server_key });
}

fn show_switch_manager_window(
    state: &AppState,
    server_key: String,
    initial_switches: Vec<VirtualSwitchInfo>,
    physical_adapters: Vec<PhysicalNetworkAdapter>,
) -> Result<()> {
    let scope = state.scope.clone();
    let switches_sig = scope.signal(initial_switches);
    let selected_id = scope.signal::<Option<String>>(None); // None == "New virtual network switch"

    // Keep dialog list synchronized on create/delete
    {
        let sw_sig = switches_sig;
        state.dialog_handlers.borrow_mut().on_switches = Some(Box::new(move |_, switches, _| {
            sw_sig.set(switches);
        }));
    }

    let window = Window::new()?;
    window.set_title(format!("Virtual Switch Manager for {server_key}"))?;
    window.set_width(780.0)?;
    window.set_height(520.0)?;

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
    grid.set_column_definitions("240,*")?;

    // Left list: New Virtual Switch + existing switches
    let left_panel = StackPanel::new()?;
    left_panel.set_orientation(Orientation::Vertical)?;
    left_panel.set_margin(Thickness::uniform(8.0))?;
    left_panel.set_spacing(3.0)?;

    {
        let lp = left_panel.clone();
        let sc = scope.clone();
        let _ = scope.effect(move || {
            let switches = switches_sig.get();
            let sel = selected_id.get();
            let Ok(children) = lp.children() else {
                return Ok(());
            };
            let _ = children.clear();

            // "New virtual network switch" entry
            if let Ok(btn) = Button::new() {
                let is_new = sel.is_none();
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
                let _ = btn.on_click(&sc, move |_| selected_id.set(None));
                let _ = children.add(btn);
            }

            if let Ok(hdr) = TextBlock::new() {
                let _ = hdr.classes().and_then(|c| c.add("section-heading"));
                let _ = hdr.set_margin(Thickness::new(4.0, 10.0, 4.0, 2.0));
                let _ = hdr.set_text("Virtual Switches");
                let _ = children.add(hdr);
            }

            for sw in switches {
                let is_sel = sel.as_deref() == Some(sw.id.as_str());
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
                let _ = btn.on_click(&sc, move |_| selected_id.set(Some(id.clone())));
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

    // Right pane: create new switch OR inspect/delete selected switch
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
            let sel = selected_id.get();
            let Ok(children) = rp.children() else {
                return Ok(());
            };
            let _ = children.clear();

            if let Some(sw_id) = sel
                && let Some(sw) = switches.iter().find(|s| s.id == sw_id)
            {
                let _ = render_existing_switch(&st, &sk, sw, selected_id, &children);
            } else {
                let _ = render_new_switch_form(&st, &sk, &phys, &children);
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
    type_combo.set_selected_index(1)?; // Internal default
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
    selected_id: rustolonia::Signal<Option<String>>,
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text(&sw.name)?;
    children.add(title)?;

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
        ("Notes:", if sw.notes.is_empty() { "—" } else { &sw.notes }),
    ];
    for (k, v) in details {
        let tb = TextBlock::new()?;
        tb.set_text(format!("{k}  {v}"))?;
        tb.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
        children.add(tb)?;
    }

    let del_btn = Button::new()?;
    del_btn.classes()?.add("danger")?;
    del_btn.set_horizontal_alignment(HorizontalAlignment::Left)?;
    del_btn.set_margin(Thickness::new(0.0, 14.0, 0.0, 0.0))?;
    del_btn.set_content("Remove Virtual Switch")?;

    let st = state.clone();
    let sk = server_key.to_owned();
    let path = sw.path.clone();
    del_btn.on_click(scope, move |_| {
        selected_id.set(None);
        st.backend.send(BackendCmd::DeleteSwitch {
            server_key: sk.clone(),
            switch_path: path.clone(),
        });
    })?;
    children.add(del_btn)?;
    Ok(())
}
