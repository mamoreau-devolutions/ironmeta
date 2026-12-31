//! Management dialogs and wizards for Hyper-V Manager.

pub mod browse;
pub mod checkpoint_settings;
pub mod columns;
pub mod edit_vhd_wizard;
pub mod export_import;
pub mod form;
pub mod host_settings;
pub mod inspect_vhd;
pub mod jobs_and_events;
pub mod move_wizard;
pub mod new_floppy;
pub mod new_vhd_wizard;
pub mod new_vm_wizard;
pub mod quick_create;
pub mod replication;
mod replication_health;
pub mod san_manager;
mod sections;
pub mod switch_manager;
pub mod vm_settings;

pub use checkpoint_settings::open_checkpoint_settings_dialog;
pub use columns::open_columns_dialog;
pub use edit_vhd_wizard::{open_edit_vhd_wizard, open_edit_vhd_wizard_with_path};
pub use export_import::{open_export_vm_dialog, open_import_vm_wizard};
pub use host_settings::open_host_settings_dialog;
pub use inspect_vhd::{open_inspect_vhd_dialog, open_inspect_vhd_dialog_with_path};
pub use jobs_and_events::{open_events_dialog, open_jobs_dialog};
pub use move_wizard::open_move_vm_wizard;
pub use new_floppy::open_new_floppy_dialog;
pub use new_vhd_wizard::open_new_vhd_wizard;
pub use new_vm_wizard::open_new_vm_wizard;
pub use quick_create::open_quick_create_dialog;
pub use replication::{open_replication_action, open_replication_menu};
pub use san_manager::open_san_manager_dialog;
pub use switch_manager::open_switch_manager_dialog;
pub use vm_settings::open_vm_settings_dialog;

use hvmanager_core::{AuthMethod, ServerConnectionConfig, TransportKind};
use rustolonia::{
    Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, HorizontalAlignment, Orientation, Result, ScrollViewer,
    StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::state::AppState;

/// Reusable confirmation dialog for destructive Hyper-V actions.
pub fn open_confirm_dialog(
    state: &AppState,
    title: &str,
    message: &str,
    confirm_label: &str,
    danger: bool,
    on_confirm: impl FnMut() + 'static,
) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title(title)?;
    window.set_width(440.0)?;
    window.set_height(190.0)?;

    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(20.0))?;
    body.set_spacing(16.0)?;

    let msg = TextBlock::new()?;
    msg.set_text(message)?;
    msg.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    body.children()?.add(msg)?;

    let buttons = StackPanel::new()?;
    buttons.set_orientation(Orientation::Horizontal)?;
    buttons.set_horizontal_alignment(HorizontalAlignment::Right)?;
    buttons.set_spacing(8.0)?;

    let ok_btn = Button::new()?;
    ok_btn.classes()?.add(if danger { "danger" } else { "primary" })?;
    ok_btn.set_content(confirm_label)?;
    let win_ok = window.clone();
    let mut cb = on_confirm;
    ok_btn.on_click(&scope, move |_| {
        cb();
        let _ = win_ok.close();
    })?;

    let cancel_btn = Button::new()?;
    cancel_btn.set_content("Cancel")?;
    let win_cancel = window.clone();
    cancel_btn.on_click(&scope, move |_| {
        let _ = win_cancel.close();
    })?;

    buttons.children()?.add(ok_btn)?;
    buttons.children()?.add(cancel_btn)?;
    body.children()?.add(buttons)?;

    window.set_content(&body)?;
    scope.mount(window)?;
    Ok(())
}

/// Reusable single-value text prompt dialog (Rename VM, Rename Checkpoint, etc.).
pub fn open_prompt_dialog(
    state: &AppState,
    title: &str,
    label: &str,
    initial_value: &str,
    ok_label: &str,
    on_submit: impl FnMut(String) + 'static,
) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title(title)?;
    window.set_width(440.0)?;
    window.set_height(200.0)?;

    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(20.0))?;
    body.set_spacing(12.0)?;

    let lbl = TextBlock::new()?;
    lbl.set_text(label)?;
    body.children()?.add(lbl)?;

    let input = TextBox::new()?;
    input.set_text(initial_value)?;
    body.children()?.add(input.clone())?;

    let buttons = StackPanel::new()?;
    buttons.set_orientation(Orientation::Horizontal)?;
    buttons.set_horizontal_alignment(HorizontalAlignment::Right)?;
    buttons.set_spacing(8.0)?;

    let ok_btn = Button::new()?;
    ok_btn.classes()?.add("primary")?;
    ok_btn.set_content(ok_label)?;
    let win_ok = window.clone();
    let input_ok = input;
    let mut cb = on_submit;
    ok_btn.on_click(&scope, move |_| {
        if let Ok(Some(text)) = input_ok.text() {
            let trimmed = text.trim().to_owned();
            if !trimmed.is_empty() {
                cb(trimmed);
                let _ = win_ok.close();
            }
        }
    })?;

    let cancel_btn = Button::new()?;
    cancel_btn.set_content("Cancel")?;
    let win_cancel = window.clone();
    cancel_btn.on_click(&scope, move |_| {
        let _ = win_cancel.close();
    })?;

    buttons.children()?.add(ok_btn)?;
    buttons.children()?.add(cancel_btn)?;
    body.children()?.add(buttons)?;

    window.set_content(&body)?;
    scope.mount(window)?;
    Ok(())
}

/// "Connect to Server" dialog supporting local and remote Hyper-V hosts over WinRM / HTTPS / CredSSP / DCOM.
pub fn open_connect_server_dialog(state: &AppState) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title("Select Computer - Connect to Hyper-V Server")?;
    window.set_width(500.0)?;
    window.set_height(520.0)?;

    let root = DockPanel::new()?;
    root.set_margin(Thickness::uniform(18.0))?;

    let form = StackPanel::new()?;
    form.set_orientation(Orientation::Vertical)?;
    form.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Connect to Hyper-V Server")?;
    form.children()?.add(title)?;

    let subtitle = TextBlock::new()?;
    subtitle.classes()?.add("muted")?;
    subtitle.set_text("Connect to a local or remote Hyper-V host using WMI over WinRM or DCOM.")?;
    subtitle.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    form.children()?.add(subtitle)?;

    let local_check = CheckBox::new()?;
    local_check.set_content("Local computer (localhost)")?;
    local_check.set_checked(Some(cfg!(windows)))?;
    form.children()?.add(local_check.clone())?;

    let host_label = TextBlock::new()?;
    host_label.set_text("Computer name, FQDN, or IP address:")?;
    form.children()?.add(host_label)?;

    let host_box = TextBox::new()?;
    host_box.set_placeholder_text("e.g. hv01.corp.local or 10.10.0.5")?;
    host_box.set_text(if cfg!(windows) { "localhost" } else { "" })?;
    form.children()?.add(host_box.clone())?;

    let transport_label = TextBlock::new()?;
    transport_label.set_text("WMI Transport:")?;
    form.children()?.add(transport_label)?;

    let transport_combo = ComboBox::new()?;
    for kind in TransportKind::ALL {
        let item = ComboBoxItem::new()?;
        item.set_content(kind.label())?;
        transport_combo.items()?.add(item)?;
    }
    transport_combo.set_selected_index(0)?;
    form.children()?.add(transport_combo.clone())?;

    let auth_label = TextBlock::new()?;
    auth_label.set_text("Authentication Package:")?;
    form.children()?.add(auth_label)?;

    let auth_combo = ComboBox::new()?;
    for method in AuthMethod::ALL {
        let item = ComboBoxItem::new()?;
        item.set_content(method.label())?;
        auth_combo.items()?.add(item)?;
    }
    auth_combo.set_selected_index(0)?;
    form.children()?.add(auth_combo.clone())?;

    let current_user_check = CheckBox::new()?;
    current_user_check.set_content("Connect as current Windows user (SSPI)")?;
    current_user_check.set_checked(Some(cfg!(windows)))?;
    form.children()?.add(current_user_check.clone())?;

    let user_label = TextBlock::new()?;
    user_label.set_text("User name (DOMAIN\\user or user@realm):")?;
    form.children()?.add(user_label)?;

    let user_box = TextBox::new()?;
    user_box.set_placeholder_text("DOMAIN\\Administrator")?;
    form.children()?.add(user_box.clone())?;

    let pass_label = TextBlock::new()?;
    pass_label.set_text("Password (kept in memory only):")?;
    form.children()?.add(pass_label)?;

    let pass_box = TextBox::new()?;
    pass_box.set_password_char('●' as u16)?;
    form.children()?.add(pass_box.clone())?;

    let kdc_label = TextBlock::new()?;
    kdc_label.set_text("Optional KDC / KDC Proxy URL (for cross-platform Kerberos):")?;
    form.children()?.add(kdc_label)?;

    let kdc_box = TextBox::new()?;
    kdc_box.set_placeholder_text("e.g. tcp://dc.corp.local:88 or https://gw.corp.local/KdcProxy")?;
    form.children()?.add(kdc_box.clone())?;

    let insecure_check = CheckBox::new()?;
    insecure_check.set_content("Accept self-signed HTTPS certificate (WinRM HTTPS)")?;
    insecure_check.set_checked(Some(false))?;
    form.children()?.add(insecure_check.clone())?;

    let host_for_local = host_box.clone();
    let local_for_cb = local_check.clone();
    local_check.on_is_checked_changed(&scope, move |_| {
        if local_for_cb.is_checked().ok().flatten() == Some(true) {
            let _ = host_for_local.set_text("localhost");
        }
    })?;

    let buttons = StackPanel::new()?;
    buttons.set_orientation(Orientation::Horizontal)?;
    buttons.set_horizontal_alignment(HorizontalAlignment::Right)?;
    buttons.set_spacing(8.0)?;
    buttons.set_margin(Thickness::new(0.0, 14.0, 0.0, 0.0))?;
    DockPanel::set_dock(&buttons, Dock::Bottom)?;

    let connect_btn = Button::new()?;
    connect_btn.classes()?.add("primary")?;
    connect_btn.set_content("Connect")?;

    let st = state.clone();
    let win_ok = window.clone();
    connect_btn.on_click(&scope, move |_| {
        let is_local = local_check.is_checked().ok().flatten() == Some(true);
        let host = if is_local {
            "localhost".to_owned()
        } else {
            host_box.text().ok().flatten().unwrap_or_default().trim().to_owned()
        };
        if host.is_empty() {
            return;
        }
        let transport_idx = usize::try_from(transport_combo.selected_index().unwrap_or(0)).unwrap_or(0);
        let transport = *TransportKind::ALL.get(transport_idx).unwrap_or(&TransportKind::Auto);
        let auth_idx = usize::try_from(auth_combo.selected_index().unwrap_or(0)).unwrap_or(0);
        let auth_method = *AuthMethod::ALL.get(auth_idx).unwrap_or(&AuthMethod::Negotiate);
        let use_current_user = current_user_check.is_checked().ok().flatten() == Some(true);
        let username = user_box.text().ok().flatten().unwrap_or_default();
        let password = pass_box.text().ok().flatten().unwrap_or_default();
        let kdc_raw = kdc_box.text().ok().flatten().unwrap_or_default();
        let kdc_url = (!kdc_raw.trim().is_empty()).then(|| kdc_raw.trim().to_owned());
        let accept_invalid_certs = insecure_check.is_checked().ok().flatten() == Some(true);

        let display_name = if is_local {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .ok()
        } else {
            Some(host.clone())
        };

        let cfg = ServerConnectionConfig {
            host,
            display_name,
            transport,
            port: None,
            auth_method,
            use_current_user,
            username,
            password,
            kdc_url,
            accept_invalid_certs,
            allow_ntlm_delegation: false,
        };
        st.add_and_connect_server(cfg);
        let _ = win_ok.close();
    })?;

    let cancel_btn = Button::new()?;
    cancel_btn.set_content("Cancel")?;
    let win_cancel = window.clone();
    cancel_btn.on_click(&scope, move |_| {
        let _ = win_cancel.close();
    })?;

    buttons.children()?.add(connect_btn)?;
    buttons.children()?.add(cancel_btn)?;

    let scroller = ScrollViewer::new()?;
    scroller.set_content(&form)?;

    root.children()?.add(buttons)?;
    root.children()?.add(scroller)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

/// Simple About dialog (no MMC SnapInAbout dependency).
pub fn open_about_dialog(state: &AppState) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title("About Hyper-V Manager (Rust)")?;
    window.set_width(460.0)?;
    window.set_height(240.0)?;

    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(22.0))?;
    body.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Hyper-V Manager (hvmanager)")?;
    body.children()?.add(title)?;

    let desc = TextBlock::new()?;
    desc.set_text(
        "Cross-platform clean-room Rust port of Hyper-V Manager.\n\
         • UI: Rustolonia (Avalonia, no MMC dependency)\n\
         • Management: ironwmi (Hyper-V WMI v2 over WinRM & DCOM)\n\
         • VM Console: IronRDP (ironrdp-vmconnect PCB V2 Enhanced & Basic modes)",
    )?;
    desc.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    body.children()?.add(desc)?;

    let close_btn = Button::new()?;
    close_btn.classes()?.add("primary")?;
    close_btn.set_horizontal_alignment(HorizontalAlignment::Right)?;
    close_btn.set_content("OK")?;
    let win = window.clone();
    close_btn.on_click(&scope, move |_| {
        let _ = win.close();
    })?;
    body.children()?.add(close_btn)?;

    window.set_content(&body)?;
    scope.mount(window)?;
    Ok(())
}

/// Enhanced Delete Virtual Machine confirmation dialog showing attached virtual hard disk paths.
pub fn open_delete_vm_dialog(state: &AppState, server_key: String, vm_id: String, vm_name: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_delete_vm_disks = Some(Box::new(move |sk, vid, vname, disk_paths| {
        let mut msg = format!(
            "Are you sure you want to permanently delete virtual machine '{vname}'?\n\n\
             The virtual machine configuration will be deleted. Attached virtual hard disks remain on disk:"
        );
        if disk_paths.is_empty() {
            msg.push_str("\n  • (No attached virtual hard disks)");
        } else {
            for p in &disk_paths {
                msg.push_str(&format!("\n  • {p}"));
            }
        }
        let st_ok = st.clone();
        let _ = open_confirm_dialog(&st, "Delete Virtual Machine", &msg, "Delete", true, move || {
            st_ok.backend.send(crate::backend::BackendCmd::VmDelete {
                server_key: sk.clone(),
                vm_id: vid.clone(),
                vm_name: vname.clone(),
            });
        });
    }));
    state
        .backend
        .send(crate::backend::BackendCmd::LoadVmHardDisksForDelete {
            server_key,
            vm_id,
            vm_name,
        });
}
