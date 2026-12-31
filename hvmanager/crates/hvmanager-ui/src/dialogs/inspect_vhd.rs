//! Inspect Virtual Hard Disk dialog (`Msvm_ImageManagementService::GetVirtualHardDiskSettingData` / `State`).

use hvmanager_core::VirtualHardDiskInfo;
use hvmanager_core::format::format_bytes;
use rustolonia::{
    Border, Button, Dock, DockPanel, HorizontalAlignment, Orientation, Result, ScrollViewer, StackPanel, TextBlock,
    TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;

/// Open the Inspect Virtual Hard Disk dialog for `server_key`.
pub fn open_inspect_vhd_dialog(state: &AppState, server_key: String) -> Result<()> {
    open_inspect_vhd_dialog_with_path(state, server_key, None)
}

/// Open the Inspect Virtual Hard Disk dialog optionally pre-populated with a disk path (auto-inspects if set).
pub fn open_inspect_vhd_dialog_with_path(
    state: &AppState,
    server_key: String,
    initial_path: Option<String>,
) -> Result<()> {
    let scope = state.scope.clone();
    let info_sig = scope.signal::<Option<VirtualHardDiskInfo>>(None);

    {
        let sig = info_sig;
        state.dialog_handlers.borrow_mut().on_vhd_inspected = Some(Box::new(move |info| {
            sig.set(Some(info));
        }));
    }

    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title("Inspect Virtual Hard Disk")?;
    window.set_width(580.0)?;
    window.set_height(460.0)?;

    let root = DockPanel::new()?;

    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Inspect Virtual Hard Disk")?;
    body.children()?.add(title)?;

    let lbl = TextBlock::new()?;
    lbl.set_text("Full path to .vhd, .vhdx, or .vhds file on the Hyper-V host:")?;
    body.children()?.add(lbl)?;

    let input_row = StackPanel::new()?;
    input_row.set_orientation(Orientation::Horizontal)?;
    input_row.set_spacing(8.0)?;
    let path_box = TextBox::new()?;
    path_box.set_width(420.0)?;
    path_box.set_placeholder_text(r"C:\ProgramData\Microsoft\Windows\Virtual Hard Disks\disk.vhdx")?;
    if let Some(p) = initial_path.as_deref().filter(|s| !s.trim().is_empty()) {
        path_box.set_text(p)?;
    }

    let inspect_btn = Button::new()?;
    inspect_btn.classes()?.add("primary")?;
    inspect_btn.set_content("Inspect")?;
    {
        let st = state.clone();
        let sk = server_key.clone();
        let pb = path_box.clone();
        inspect_btn.on_click(&scope, move |_| {
            let path = pb.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if !path.is_empty() {
                st.backend.send(BackendCmd::InspectVhd {
                    server_key: sk.clone(),
                    path,
                });
            }
        })?;
    }
    input_row.children()?.add(path_box)?;
    input_row.children()?.add(inspect_btn)?;
    body.children()?.add(input_row)?;

    if let Some(p) = initial_path.filter(|s| !s.trim().is_empty()) {
        state.backend.send(BackendCmd::InspectVhd { server_key, path: p });
    }

    let results = StackPanel::new()?;
    results.set_orientation(Orientation::Vertical)?;
    results.set_spacing(6.0)?;
    results.set_margin(Thickness::new(0.0, 10.0, 0.0, 0.0))?;

    {
        let res_ref = results.clone();
        let _ = scope.effect(move || {
            let info = info_sig.get();
            let Ok(children) = res_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let Some(i) = info else {
                if let Ok(tb) = TextBlock::new() {
                    let _ = tb.classes().and_then(|c| c.add("muted"));
                    let _ = tb.set_text("Enter a virtual hard disk path and click Inspect to query Hyper-V.");
                    let _ = children.add(tb);
                }
                return Ok(());
            };

            let rows = [
                ("Path:", i.path.clone()),
                ("Format:", i.format.label().to_owned()),
                ("Type:", i.disk_type.label().to_owned()),
                ("Current File Size:", format_bytes(i.file_size_bytes)),
                ("Maximum Disk Size:", format_bytes(i.max_internal_size_bytes)),
                ("Minimum Internal Size:", format_bytes(i.min_internal_size_bytes)),
                ("Block Size:", format_bytes(u64::from(i.block_size_bytes))),
                (
                    "Sector Size (Logical / Physical):",
                    format!("{} B / {} B", i.logical_sector_size, i.physical_sector_size),
                ),
                (
                    "Parent Path:",
                    if i.parent_path.is_empty() {
                        "None".to_owned()
                    } else {
                        i.parent_path
                    },
                ),
                ("In Use:", if i.in_use { "Yes" } else { "No" }.to_owned()),
            ];
            for (k, v) in rows {
                if let Ok(tb) = TextBlock::new() {
                    let _ = tb.set_text(format!("{k}  {v}"));
                    let _ = tb.set_text_wrapping(rustolonia::TextWrapping::Wrap);
                    let _ = children.add(tb);
                }
            }
            Ok(())
        });
    }
    body.children()?.add(results)?;

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_margin(Thickness::uniform(10.0))?;
    let close_btn = Button::new()?;
    close_btn.set_content("Close")?;
    let win = window.clone();
    close_btn.on_click(&scope, move |_| {
        let _ = win.close();
    })?;
    footer.children()?.add(close_btn)?;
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
