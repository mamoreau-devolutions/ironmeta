//! New Virtual Hard Disk Wizard (`Msvm_ImageManagementService::CreateVirtualHardDisk`).

use hvmanager_core::{NewVhdSpec, VhdFormat, VhdType};
use rustolonia::{
    Border, Button, ComboBox, ComboBoxItem, Dock, DockPanel, HorizontalAlignment, Orientation, Result, ScrollViewer,
    StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;

/// Open the New Virtual Hard Disk Wizard for `server_key`.
pub fn open_new_vhd_wizard(state: &AppState, server_key: String) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title(format!("New Virtual Hard Disk Wizard — {server_key}"))?;
    window.set_width(560.0)?;
    window.set_height(480.0)?;

    let root = DockPanel::new()?;
    let form = StackPanel::new()?;
    form.set_orientation(Orientation::Vertical)?;
    form.set_margin(Thickness::uniform(18.0))?;
    form.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("New Virtual Hard Disk")?;
    form.children()?.add(title)?;

    let fmt_lbl = TextBlock::new()?;
    fmt_lbl.set_text("Disk Format:")?;
    form.children()?.add(fmt_lbl)?;
    let fmt_combo = ComboBox::new()?;
    for label in [
        "VHDX (recommended, up to 64 TB)",
        "VHD (legacy, up to 2040 GB)",
        "VHD Set (.vhds, shared virtual disks for clusters)",
    ] {
        let item = ComboBoxItem::new()?;
        item.set_content(label)?;
        fmt_combo.items()?.add(item)?;
    }
    fmt_combo.set_selected_index(0)?;
    form.children()?.add(fmt_combo.clone())?;

    let type_lbl = TextBlock::new()?;
    type_lbl.set_text("Disk Type:")?;
    form.children()?.add(type_lbl)?;
    let type_combo = ComboBox::new()?;
    for label in ["Dynamically expanding", "Fixed size", "Differencing"] {
        let item = ComboBoxItem::new()?;
        item.set_content(label)?;
        type_combo.items()?.add(item)?;
    }
    type_combo.set_selected_index(0)?;
    form.children()?.add(type_combo.clone())?;

    let path_lbl = TextBlock::new()?;
    path_lbl.set_text("Full file path on Hyper-V host:")?;
    form.children()?.add(path_lbl)?;
    let path_box = TextBox::new()?;
    path_box.set_text(r"C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\NewDisk.vhdx")?;
    form.children()?.add(path_box.clone())?;

    let size_lbl = TextBlock::new()?;
    size_lbl.set_text("Size in GB (for Dynamic or Fixed disks):")?;
    form.children()?.add(size_lbl)?;
    let size_box = TextBox::new()?;
    size_box.set_text("64")?;
    form.children()?.add(size_box.clone())?;

    let parent_lbl = TextBlock::new()?;
    parent_lbl.set_text("Parent virtual hard disk path (for Differencing disks only):")?;
    form.children()?.add(parent_lbl)?;
    let parent_box = TextBox::new()?;
    parent_box.set_placeholder_text(r"C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\Parent.vhdx")?;
    form.children()?.add(parent_box.clone())?;

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let create_btn = Button::new()?;
    create_btn.classes()?.add("primary")?;
    create_btn.set_content("Create Disk")?;
    {
        let st = state.clone();
        let sk = server_key;
        let win = window.clone();
        create_btn.on_click(&scope, move |_| {
            let format = match fmt_combo.selected_index().unwrap_or(0) {
                1 => VhdFormat::Vhd,
                2 => VhdFormat::Vhds,
                _ => VhdFormat::Vhdx,
            };
            let disk_type = match type_combo.selected_index().unwrap_or(0) {
                1 => VhdType::Fixed,
                2 => VhdType::Differencing,
                _ => VhdType::Dynamic,
            };
            let path = path_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if path.is_empty() {
                return;
            }
            let size_gb: u64 = size_box
                .text()
                .ok()
                .flatten()
                .unwrap_or_default()
                .trim()
                .parse()
                .unwrap_or(64);
            let parent_raw = parent_box.text().ok().flatten().unwrap_or_default();
            let parent_path = (!parent_raw.trim().is_empty()).then(|| parent_raw.trim().to_owned());

            st.backend.send(BackendCmd::CreateVhd {
                server_key: sk.clone(),
                spec: NewVhdSpec {
                    path,
                    format,
                    disk_type,
                    max_size_bytes: size_gb.saturating_mul(1024 * 1024 * 1024),
                    parent_path,
                },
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

    footer.children()?.add(create_btn)?;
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
