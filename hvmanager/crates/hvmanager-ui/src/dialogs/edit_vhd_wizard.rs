//! Edit Virtual Hard Disk Wizard (Compact, Expand, Convert, Merge via `Msvm_ImageManagementService`).

use hvmanager_core::{EditVhdOperation, VhdFormat, VhdType};
use rustolonia::{
    Border, Button, ComboBox, ComboBoxItem, Dock, DockPanel, HorizontalAlignment, Orientation, Result, ScrollViewer,
    StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;

/// Open the Edit Virtual Hard Disk Wizard for `server_key`.
pub fn open_edit_vhd_wizard(state: &AppState, server_key: String) -> Result<()> {
    open_edit_vhd_wizard_with_path(state, server_key, None)
}

/// Open the Edit Virtual Hard Disk Wizard optionally pre-populated with a virtual disk path.
pub fn open_edit_vhd_wizard_with_path(
    state: &AppState,
    server_key: String,
    initial_path: Option<String>,
) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title(format!("Edit Virtual Hard Disk Wizard — {server_key}"))?;
    window.set_width(580.0)?;
    window.set_height(500.0)?;

    let root = DockPanel::new()?;
    let form = StackPanel::new()?;
    form.set_orientation(Orientation::Vertical)?;
    form.set_margin(Thickness::uniform(18.0))?;
    form.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Edit Virtual Hard Disk")?;
    form.children()?.add(title)?;

    let src_lbl = TextBlock::new()?;
    src_lbl.set_text("Source virtual hard disk path (.vhd / .vhdx / .vhds) on Hyper-V host:")?;
    form.children()?.add(src_lbl)?;
    let src_box = TextBox::new()?;
    src_box.set_placeholder_text(r"C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\disk.vhdx")?;
    if let Some(p) = initial_path.as_deref().filter(|s| !s.trim().is_empty()) {
        src_box.set_text(p)?;
    }
    form.children()?.add(src_box.clone())?;

    let op_lbl = TextBlock::new()?;
    op_lbl.set_text("Action:")?;
    form.children()?.add(op_lbl)?;
    let op_combo = ComboBox::new()?;
    for label in [
        "Compact (reclaim unused space)",
        "Expand (increase maximum capacity)",
        "Convert (change format or type to a new file)",
        "Merge (merge differencing disk into parent or new file)",
    ] {
        let item = ComboBoxItem::new()?;
        item.set_content(label)?;
        op_combo.items()?.add(item)?;
    }
    op_combo.set_selected_index(0)?;
    form.children()?.add(op_combo.clone())?;

    let size_lbl = TextBlock::new()?;
    size_lbl.set_text("New maximum size in GB (Expand only):")?;
    form.children()?.add(size_lbl)?;
    let size_box = TextBox::new()?;
    size_box.set_text("128")?;
    form.children()?.add(size_box.clone())?;

    let dest_lbl = TextBlock::new()?;
    dest_lbl.set_text("Destination path (Convert, or optional for Merge into new disk):")?;
    form.children()?.add(dest_lbl)?;
    let dest_box = TextBox::new()?;
    dest_box.set_placeholder_text(r"C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\converted.vhdx")?;
    form.children()?.add(dest_box.clone())?;

    let fmt_lbl = TextBlock::new()?;
    fmt_lbl.set_text("Target format (Convert / Compact):")?;
    form.children()?.add(fmt_lbl)?;
    let fmt_combo = ComboBox::new()?;
    for label in ["VHDX", "VHD", "VHD Set (VHDS)"] {
        let item = ComboBoxItem::new()?;
        item.set_content(label)?;
        fmt_combo.items()?.add(item)?;
    }
    fmt_combo.set_selected_index(0)?;
    form.children()?.add(fmt_combo.clone())?;

    let type_lbl = TextBlock::new()?;
    type_lbl.set_text("Target disk type (Convert):")?;
    form.children()?.add(type_lbl)?;
    let type_combo = ComboBox::new()?;
    for label in ["Dynamically expanding", "Fixed size"] {
        let item = ComboBoxItem::new()?;
        item.set_content(label)?;
        type_combo.items()?.add(item)?;
    }
    type_combo.set_selected_index(0)?;
    form.children()?.add(type_combo.clone())?;

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let run_btn = Button::new()?;
    run_btn.classes()?.add("primary")?;
    run_btn.set_content("Finish")?;
    {
        let st = state.clone();
        let sk = server_key;
        let win = window.clone();
        run_btn.on_click(&scope, move |_| {
            let src = src_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if src.is_empty() {
                return;
            }
            let format = match fmt_combo.selected_index().unwrap_or(0) {
                1 => VhdFormat::Vhd,
                2 => VhdFormat::Vhds,
                _ => VhdFormat::Vhdx,
            };
            let disk_type = if type_combo.selected_index().unwrap_or(0) == 1 {
                VhdType::Fixed
            } else {
                VhdType::Dynamic
            };
            let dest = dest_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            let size_gb: u64 = size_box
                .text()
                .ok()
                .flatten()
                .unwrap_or_default()
                .trim()
                .parse()
                .unwrap_or(128);

            let op = match op_combo.selected_index().unwrap_or(0) {
                0 => EditVhdOperation::Compact { path: src, format },
                1 => EditVhdOperation::Expand {
                    path: src,
                    new_size_bytes: size_gb.saturating_mul(1024 * 1024 * 1024),
                },
                2 => EditVhdOperation::Convert {
                    source_path: src,
                    destination_path: dest,
                    format,
                    disk_type,
                },
                _ => EditVhdOperation::Merge {
                    source_path: src,
                    destination_path: (!dest.is_empty()).then_some(dest),
                },
            };

            st.backend.send(BackendCmd::EditVhd {
                server_key: sk.clone(),
                op,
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

    footer.children()?.add(run_btn)?;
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
