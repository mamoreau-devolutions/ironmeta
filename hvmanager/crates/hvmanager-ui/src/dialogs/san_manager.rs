//! 2-pane Virtual SAN Manager dialog (New Fibre Channel SAN, existing SANs, and Global Fibre Channel WWN Settings).

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::{HostHbaPort, VirtualSanInfo};
use rustolonia::{
    Border, Button, CheckBox, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment, Orientation, Result,
    ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::icons;
use crate::state::AppState;
use crate::theme;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SanNavItem {
    NewSan,
    Existing(String),
    GlobalSettings,
}

/// Load Virtual Fibre Channel SANs, physical HBA ports, and global WWN pool over WMI and open Virtual SAN Manager.
pub fn open_san_manager_dialog(state: &AppState, server_key: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_sans = Some(Box::new(move |sk, sans, hbas, wwnn, min_wwpn, max_wwpn| {
        let _ = show_san_manager_window(&st, sk, sans, hbas, wwnn, min_wwpn, max_wwpn);
    }));
    state.backend.send(BackendCmd::LoadVirtualSans { server_key });
}

fn show_san_manager_window(
    state: &AppState,
    server_key: String,
    initial_sans: Vec<VirtualSanInfo>,
    hba_ports: Vec<HostHbaPort>,
    initial_wwnn: String,
    initial_min_wwpn: String,
    initial_max_wwpn: String,
) -> Result<()> {
    let scope = state.scope.clone();
    let sans_sig = scope.signal(initial_sans);
    let nav_sig = scope.signal(SanNavItem::NewSan);
    let wwn_sig = scope.signal((initial_wwnn, initial_min_wwpn, initial_max_wwpn));

    {
        let s_sig = sans_sig;
        let w_sig = wwn_sig;
        state.dialog_handlers.borrow_mut().on_sans = Some(Box::new(move |_, sans, _, wwnn, min_wwpn, max_wwpn| {
            s_sig.set(sans);
            w_sig.set((wwnn, min_wwpn, max_wwpn));
        }));
    }

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Virtual SAN Manager for {server_key}"))?;
    window.set_width(780.0)?;
    window.set_height(500.0)?;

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
    grid.set_column_definitions("245,*")?;

    // Left nav pane
    let left_panel = StackPanel::new()?;
    left_panel.set_orientation(Orientation::Vertical)?;
    left_panel.set_margin(Thickness::uniform(8.0))?;
    left_panel.set_spacing(3.0)?;

    {
        let lp = left_panel.clone();
        let sc = scope.clone();
        let _ = scope.effect(move || {
            let sans = sans_sig.get();
            let sel = nav_sig.get();
            let Ok(children) = lp.children() else {
                return Ok(());
            };
            let _ = children.clear();

            if let Ok(btn) = Button::new() {
                let is_sel = sel == SanNavItem::NewSan;
                let _ = btn
                    .classes()
                    .and_then(|c| c.add(if is_sel { "nav-item-selected" } else { "nav-item" }));
                let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
                let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);
                if let Ok(row) = StackPanel::new() {
                    let _ = row.set_orientation(Orientation::Horizontal);
                    let _ = row.set_spacing(6.0);
                    if let Ok(ic) = icons::icon_el(icons::PLUS, 13.0, Some(theme::ACCENT)).build(&sc) {
                        let _ = row.children().and_then(|c| c.add(ic));
                    }
                    if let Ok(tb) = TextBlock::new() {
                        let _ = tb.set_text("New Fibre Channel SAN");
                        let _ = tb.set_font_weight(FontWeight::DemiBold);
                        let _ = row.children().and_then(|c| c.add(tb));
                    }
                    let _ = btn.set_content(&row);
                }
                let _ = btn.on_click(&sc, move |_| nav_sig.set(SanNavItem::NewSan));
                let _ = children.add(btn);
            }

            if let Ok(hdr) = TextBlock::new() {
                let _ = hdr.classes().and_then(|c| c.add("section-heading"));
                let _ = hdr.set_margin(Thickness::new(4.0, 10.0, 4.0, 2.0));
                let _ = hdr.set_text("Virtual Fibre Channel SANs");
                let _ = children.add(hdr);
            }
            for san in sans {
                let is_sel = sel == SanNavItem::Existing(san.id.clone());
                let Ok(btn) = Button::new() else {
                    continue;
                };
                let _ = btn
                    .classes()
                    .and_then(|c| c.add(if is_sel { "nav-item-selected" } else { "nav-item" }));
                let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
                let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);
                let _ = btn.set_content(&san.name);
                let id = san.id;
                let _ = btn.on_click(&sc, move |_| nav_sig.set(SanNavItem::Existing(id.clone())));
                let _ = children.add(btn);
            }

            if let Ok(hdr) = TextBlock::new() {
                let _ = hdr.classes().and_then(|c| c.add("section-heading"));
                let _ = hdr.set_margin(Thickness::new(4.0, 12.0, 4.0, 2.0));
                let _ = hdr.set_text("Global Settings");
                let _ = children.add(hdr);
            }
            if let Ok(btn) = Button::new() {
                let is_sel = sel == SanNavItem::GlobalSettings;
                let _ = btn
                    .classes()
                    .and_then(|c| c.add(if is_sel { "nav-item-selected" } else { "nav-item" }));
                let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
                let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);
                let _ = btn.set_content("Global Fibre Channel Settings");
                let _ = btn.on_click(&sc, move |_| nav_sig.set(SanNavItem::GlobalSettings));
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
        let _ = scope.effect(move || {
            let sans = sans_sig.get();
            let sel = nav_sig.get();
            let (wwnn, min_wwpn, max_wwpn) = wwn_sig.get();
            let Ok(children) = rp.children() else {
                return Ok(());
            };
            let _ = children.clear();

            match sel {
                SanNavItem::NewSan => {
                    let _ = render_new_san(&st, &sk, &hba_ports, &children);
                }
                SanNavItem::Existing(id) => {
                    if let Some(san) = sans.iter().find(|s| s.id == id) {
                        let _ = render_existing_san(&st, &sk, san, nav_sig, &children);
                    }
                }
                SanNavItem::GlobalSettings => {
                    let _ = render_global_fc(&st, &sk, &wwnn, &min_wwpn, &max_wwpn, &children);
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

fn render_new_san(
    state: &AppState,
    server_key: &str,
    hba_ports: &[HostHbaPort],
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;
    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("New Virtual Fibre Channel SAN")?;
    children.add(title)?;

    let name_lbl = TextBlock::new()?;
    name_lbl.set_text("Name:")?;
    children.add(name_lbl)?;
    let name_box = TextBox::new()?;
    name_box.set_placeholder_text("New Virtual SAN")?;
    children.add(name_box.clone())?;

    let notes_lbl = TextBlock::new()?;
    notes_lbl.set_text("Notes:")?;
    children.add(notes_lbl)?;
    let notes_box = TextBox::new()?;
    children.add(notes_box.clone())?;

    let selected_hbas = Rc::new(RefCell::new(Vec::<String>::new()));
    let hba_hdr = TextBlock::new()?;
    hba_hdr.classes()?.add("section-heading")?;
    hba_hdr.set_text("Host Fibre Channel HBA Ports")?;
    children.add(hba_hdr)?;

    if hba_ports.is_empty() {
        let empty = TextBlock::new()?;
        empty.classes()?.add("muted")?;
        empty.set_text("No physical Fibre Channel HBA ports detected on this Hyper-V host.")?;
        empty.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
        children.add(empty)?;
    } else {
        for hba in hba_ports {
            let cb = CheckBox::new()?;
            cb.set_content(format!("{} (WWNN: {} / WWPN: {})", hba.name, hba.wwnn, hba.wwpn))?;
            let sel = Rc::clone(&selected_hbas);
            let p = hba.path.clone();
            let cb_ref = cb.clone();
            cb.on_is_checked_changed(scope, move |_| {
                let checked = cb_ref.is_checked().ok().flatten() == Some(true);
                let mut list = sel.borrow_mut();
                if checked {
                    if !list.contains(&p) {
                        list.push(p.clone());
                    }
                } else {
                    list.retain(|x| x != &p);
                }
            })?;
            children.add(cb)?;
        }
    }

    let create_btn = Button::new()?;
    create_btn.classes()?.add("primary")?;
    create_btn.set_horizontal_alignment(HorizontalAlignment::Left)?;
    create_btn.set_content("Create Virtual SAN")?;
    let st = state.clone();
    let sk = server_key.to_owned();
    create_btn.on_click(scope, move |_| {
        let name = name_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
        if name.is_empty() {
            return;
        }
        st.backend.send(BackendCmd::CreateVirtualSan {
            server_key: sk.clone(),
            name,
            notes: notes_box.text().ok().flatten().unwrap_or_default(),
            hba_paths: selected_hbas.borrow().clone(),
        });
    })?;
    children.add(create_btn)?;
    Ok(())
}

fn render_existing_san(
    state: &AppState,
    server_key: &str,
    san: &VirtualSanInfo,
    nav_sig: rustolonia::Signal<SanNavItem>,
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;
    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text(&san.name)?;
    children.add(title)?;

    let meta = TextBlock::new()?;
    meta.classes()?.add("muted")?;
    meta.set_text(format!(
        "Pool ID: {}\nNotes: {}",
        san.id,
        if san.notes.is_empty() { "—" } else { &san.notes }
    ))?;
    children.add(meta)?;

    let rm_btn = Button::new()?;
    rm_btn.classes()?.add("danger")?;
    rm_btn.set_horizontal_alignment(HorizontalAlignment::Left)?;
    rm_btn.set_content("Remove Virtual SAN")?;
    let st = state.clone();
    let sk = server_key.to_owned();
    let path = san.path.clone();
    rm_btn.on_click(scope, move |_| {
        nav_sig.set(SanNavItem::NewSan);
        st.backend.send(BackendCmd::DeleteVirtualSan {
            server_key: sk.clone(),
            san_path: path.clone(),
        });
    })?;
    children.add(rm_btn)?;
    Ok(())
}

fn render_global_fc(
    state: &AppState,
    server_key: &str,
    wwnn: &str,
    min_wwpn: &str,
    max_wwpn: &str,
    children: &rustolonia::ControlList,
) -> Result<()> {
    let scope = &state.scope;
    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Global Fibre Channel Settings")?;
    children.add(title)?;

    let sub = TextBlock::new()?;
    sub.classes()?.add("muted")?;
    sub.set_text("Configure the World Wide Node Name (WWNN) and World Wide Port Name (WWPN) range for virtual HBAs.")?;
    sub.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    children.add(sub)?;

    let l1 = TextBlock::new()?;
    l1.set_text("World Wide Node Name (WWNN):")?;
    children.add(l1)?;
    let wwnn_box = TextBox::new()?;
    wwnn_box.set_text(wwnn)?;
    children.add(wwnn_box.clone())?;

    let l2 = TextBlock::new()?;
    l2.set_text("Minimum World Wide Port Name (WWPN):")?;
    children.add(l2)?;
    let min_box = TextBox::new()?;
    min_box.set_text(min_wwpn)?;
    children.add(min_box.clone())?;

    let l3 = TextBlock::new()?;
    l3.set_text("Maximum World Wide Port Name (WWPN):")?;
    children.add(l3)?;
    let max_box = TextBox::new()?;
    max_box.set_text(max_wwpn)?;
    children.add(max_box.clone())?;

    let save_btn = Button::new()?;
    save_btn.classes()?.add("primary")?;
    save_btn.set_horizontal_alignment(HorizontalAlignment::Left)?;
    save_btn.set_content("Save Global Fibre Channel Settings")?;
    let st = state.clone();
    let sk = server_key.to_owned();
    save_btn.on_click(scope, move |_| {
        st.backend.send(BackendCmd::SaveFcWwnRange {
            server_key: sk.clone(),
            wwnn: wwnn_box.text().ok().flatten().unwrap_or_default(),
            min_wwpn: min_box.text().ok().flatten().unwrap_or_default(),
            max_wwpn: max_box.text().ok().flatten().unwrap_or_default(),
        });
    })?;
    children.add(save_btn)?;
    Ok(())
}
