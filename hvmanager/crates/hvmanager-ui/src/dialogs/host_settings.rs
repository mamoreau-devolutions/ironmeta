//! Hyper-V Host Settings dialog (`Msvm_VirtualSystemManagementServiceSettingData` + user preferences).

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::HostSettings;
use rustolonia::{
    Border, Button, CheckBox, Dock, DockPanel, HorizontalAlignment, Orientation, Result, ScrollViewer, StackPanel,
    TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;

/// Load host settings over WMI and open the Hyper-V Settings dialog.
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

    let window = Window::new()?;
    window.set_title(format!("Hyper-V Settings for {}", initial.host_name))?;
    window.set_width(620.0)?;
    window.set_height(600.0)?;

    let root = DockPanel::new()?;

    let form = StackPanel::new()?;
    form.set_orientation(Orientation::Vertical)?;
    form.set_margin(Thickness::uniform(18.0))?;
    form.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text(format!("Hyper-V Settings — {}", initial.host_name))?;
    form.children()?.add(title)?;

    add_section(&form, "Server Storage Paths")?;
    add_text(
        &scope,
        &form,
        "Default folder for Virtual Hard Disks:",
        &initial.default_vhd_path,
        {
            let s = Rc::clone(&settings);
            move |v| s.borrow_mut().default_vhd_path = v
        },
    )?;
    add_text(
        &scope,
        &form,
        "Default folder for Virtual Machines:",
        &initial.default_vm_path,
        {
            let s = Rc::clone(&settings);
            move |v| s.borrow_mut().default_vm_path = v
        },
    )?;

    add_section(&form, "NUMA Spanning & Enhanced Session Policy")?;
    let numa_cb = CheckBox::new()?;
    numa_cb.set_content("Allow virtual machines to span physical NUMA nodes")?;
    numa_cb.set_checked(Some(initial.numa_spanning_enabled))?;
    {
        let s = Rc::clone(&settings);
        let r = numa_cb.clone();
        numa_cb.on_is_checked_changed(&scope, move |_| {
            s.borrow_mut().numa_spanning_enabled = r.is_checked().ok().flatten() == Some(true);
        })?;
    }
    form.children()?.add(numa_cb)?;

    let esm_cb = CheckBox::new()?;
    esm_cb.set_content("Allow enhanced session mode on this server")?;
    esm_cb.set_checked(Some(initial.enhanced_session_mode_enabled))?;
    {
        let s = Rc::clone(&settings);
        let r = esm_cb.clone();
        esm_cb.on_is_checked_changed(&scope, move |_| {
            s.borrow_mut().enhanced_session_mode_enabled = r.is_checked().ok().flatten() == Some(true);
        })?;
    }
    form.children()?.add(esm_cb)?;

    add_section(&form, "Live Migrations & Storage Migrations")?;
    let lm_cb = CheckBox::new()?;
    lm_cb.set_content("Enable incoming and outgoing live migrations")?;
    lm_cb.set_checked(Some(initial.live_migration_enabled))?;
    {
        let s = Rc::clone(&settings);
        let r = lm_cb.clone();
        lm_cb.on_is_checked_changed(&scope, move |_| {
            s.borrow_mut().live_migration_enabled = r.is_checked().ok().flatten() == Some(true);
        })?;
    }
    form.children()?.add(lm_cb)?;

    add_text(
        &scope,
        &form,
        "Simultaneous live migrations:",
        &initial.max_live_migrations.to_string(),
        {
            let s = Rc::clone(&settings);
            move |v| {
                if let Ok(n) = v.trim().parse::<u32>() {
                    s.borrow_mut().max_live_migrations = n;
                }
            }
        },
    )?;
    add_text(
        &scope,
        &form,
        "Simultaneous storage migrations:",
        &initial.max_storage_migrations.to_string(),
        {
            let s = Rc::clone(&settings);
            move |v| {
                if let Ok(n) = v.trim().parse::<u32>() {
                    s.borrow_mut().max_storage_migrations = n;
                }
            }
        },
    )?;

    add_section(&form, "MAC Address Pool")?;
    add_text(&scope, &form, "Minimum MAC address:", &initial.min_mac_address, {
        let s = Rc::clone(&settings);
        move |v| s.borrow_mut().min_mac_address = v
    })?;
    add_text(&scope, &form, "Maximum MAC address:", &initial.max_mac_address, {
        let s = Rc::clone(&settings);
        move |v| s.borrow_mut().max_mac_address = v
    })?;

    add_section(&form, "Local User Preferences (Cross-Platform)")?;
    let user_esm = CheckBox::new()?;
    user_esm.set_content("Prefer Enhanced Session Mode in VMConnect console")?;
    user_esm.set_checked(Some(state.preferences.borrow().prefer_enhanced_session))?;
    {
        let st = state.clone();
        let r = user_esm.clone();
        user_esm.on_is_checked_changed(&scope, move |_| {
            let mut prefs = st.preferences.borrow_mut();
            prefs.prefer_enhanced_session = r.is_checked().ok().flatten() == Some(true);
            let _ = prefs.save();
        })?;
    }
    form.children()?.add(user_esm)?;

    // Footer buttons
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
        let sk = server_key;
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

    let scroller = ScrollViewer::new()?;
    scroller.set_content(&form)?;

    root.children()?.add(footer_border)?;
    root.children()?.add(scroller)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

fn add_section(panel: &StackPanel, title: &str) -> Result<()> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("section-heading")?;
    tb.set_margin(Thickness::new(0.0, 8.0, 0.0, 2.0))?;
    tb.set_text(title)?;
    panel.children()?.add(tb)?;
    Ok(())
}

fn add_text(
    scope: &rustolonia::AppScope,
    panel: &StackPanel,
    label: &str,
    initial: &str,
    mut on_change: impl FnMut(String) + 'static,
) -> Result<()> {
    let lbl = TextBlock::new()?;
    lbl.set_text(label)?;
    panel.children()?.add(lbl)?;
    let tb = TextBox::new()?;
    tb.set_text(initial)?;
    let tb_ref = tb.clone();
    tb.on_text_changed(scope, move |_| {
        if let Ok(Some(val)) = tb_ref.text() {
            on_change(val);
        }
    })?;
    panel.children()?.add(tb)?;
    Ok(())
}
