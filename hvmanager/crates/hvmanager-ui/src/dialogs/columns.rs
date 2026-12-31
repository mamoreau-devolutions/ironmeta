//! Add/Remove Columns dialog for customizing the Virtual Machines table.

use std::cell::RefCell;
use std::rc::Rc;

use rustolonia::{
    Border, Button, CheckBox, Dock, DockPanel, HorizontalAlignment, Orientation, Result, ScrollViewer, StackPanel,
    TextBlock, Thickness, Window,
};

use crate::state::AppState;

/// All supported columns in the Virtual Machines table `(key, label, weight)`.
pub const ALL_VM_COLUMNS: [(&str, &str, &str); 11] = [
    ("Name", "Name", "2.3*"),
    ("State", "State", "1.1*"),
    ("CpuUsage", "CPU Usage", "0.8*"),
    ("AssignedMemory", "Assigned Memory", "1.1*"),
    ("Uptime", "Uptime", "1.1*"),
    ("Status", "Status", "1.4*"),
    ("ConfigurationVersion", "Configuration Version", "0.8*"),
    ("Generation", "Generation", "0.7*"),
    ("ReplicationHealth", "Replication Health", "1.2*"),
    ("GuestOs", "Guest OS", "1.7*"),
    ("IpAddresses", "IP Addresses", "1.5*"),
];

/// Open the Add/Remove Columns dialog to configure visible VM list columns.
pub fn open_columns_dialog(state: &AppState) -> Result<()> {
    let scope = state.scope.clone();
    let current = state.visible_columns.get_untracked();
    let selected = Rc::new(RefCell::new(current));

    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title("Add/Remove Columns")?;
    window.set_width(420.0)?;
    window.set_height(480.0)?;

    let root = DockPanel::new()?;

    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(8.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Displayed Columns")?;
    body.children()?.add(title)?;

    let sub = TextBlock::new()?;
    sub.classes()?.add("muted")?;
    sub.set_text("Select which columns appear in the Virtual Machines table. Name is always shown.")?;
    sub.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    body.children()?.add(sub)?;

    for (key, label, _) in ALL_VM_COLUMNS {
        let cb = CheckBox::new()?;
        cb.set_content(label)?;
        let is_checked = key == "Name" || selected.borrow().iter().any(|k| k == key);
        cb.set_checked(Some(is_checked))?;
        if key == "Name" {
            cb.set_enabled(false)?;
        } else {
            let sel_ref = Rc::clone(&selected);
            let cb_ref = cb.clone();
            let col_key = key.to_owned();
            cb.on_is_checked_changed(&scope, move |_| {
                let checked = cb_ref.is_checked().ok().flatten() == Some(true);
                let mut list = sel_ref.borrow_mut();
                if checked {
                    if !list.iter().any(|k| k == &col_key) {
                        list.push(col_key.clone());
                    }
                } else {
                    list.retain(|k| k != &col_key);
                }
            })?;
        }
        body.children()?.add(cb)?;
    }

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let reset_btn = Button::new()?;
    reset_btn.set_content("Restore Defaults")?;
    {
        let st = state.clone();
        let win = window.clone();
        reset_btn.on_click(&scope, move |_| {
            st.set_visible_columns(hvmanager_core::AppPreferences::default().visible_columns);
            let _ = win.close();
        })?;
    }

    let ok_btn = Button::new()?;
    ok_btn.classes()?.add("primary")?;
    ok_btn.set_content("OK")?;
    {
        let st = state.clone();
        let sel_ref = Rc::clone(&selected);
        let win = window.clone();
        ok_btn.on_click(&scope, move |_| {
            // Preserve canonical display order
            let chosen = sel_ref.borrow();
            let ordered: Vec<String> = ALL_VM_COLUMNS
                .iter()
                .filter(|(k, _, _)| *k == "Name" || chosen.iter().any(|c| c == k))
                .map(|(k, _, _)| (*k).to_owned())
                .collect();
            st.set_visible_columns(ordered);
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

    footer.children()?.add(reset_btn)?;
    footer.children()?.add(ok_btn)?;
    footer.children()?.add(cancel_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    let scroller = ScrollViewer::new()?;
    scroller.set_content(&body)?;

    root.children()?.add(footer_border)?;
    root.children()?.add(scroller)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}
