//! Export Virtual Machine dialog and Import Virtual Machine Wizard.

use hvmanager_core::{ExportVmSpec, ImportVmSpec, ImportVmType};
use rustolonia::{
    Border, Button, ComboBox, ComboBoxItem, Dock, DockPanel, HorizontalAlignment, Orientation, Result, StackPanel,
    TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;

/// Open the Export Virtual Machine dialog.
pub fn open_export_vm_dialog(state: &AppState, server_key: String, vm_id: String, vm_name: String) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title(format!("Export Virtual Machine — {vm_name}"))?;
    window.set_width(520.0)?;
    window.set_height(220.0)?;

    let root = DockPanel::new()?;
    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(10.0)?;

    let lbl = TextBlock::new()?;
    lbl.set_text(format!("Destination directory on Hyper-V host to export '{vm_name}':"))?;
    body.children()?.add(lbl)?;

    let dest_box = TextBox::new()?;
    dest_box.set_placeholder_text(r"C:\HyperV-Exports")?;
    body.children()?.add(dest_box.clone())?;

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let export_btn = Button::new()?;
    export_btn.classes()?.add("primary")?;
    export_btn.set_content("Export")?;
    {
        let st = state.clone();
        let sk = server_key;
        let vid = vm_id;
        let win = window.clone();
        export_btn.on_click(&scope, move |_| {
            let dir = dest_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if !dir.is_empty() {
                st.backend.send(BackendCmd::ExportVm {
                    server_key: sk.clone(),
                    spec: ExportVmSpec {
                        vm_id: vid.clone(),
                        destination_directory: dir,
                    },
                });
                let _ = win.close();
            }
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

    footer.children()?.add(export_btn)?;
    footer.children()?.add(cancel_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    root.children()?.add(footer_border)?;
    root.children()?.add(body)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

/// Open the Import Virtual Machine Wizard.
pub fn open_import_vm_wizard(state: &AppState, server_key: String) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title(format!("Import Virtual Machine Wizard — {server_key}"))?;
    window.set_width(560.0)?;
    window.set_height(350.0)?;

    let root = DockPanel::new()?;
    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Import Virtual Machine")?;
    body.children()?.add(title)?;

    let def_lbl = TextBlock::new()?;
    def_lbl.set_text("Virtual machine definition file (.vmcx / .xml) on Hyper-V host:")?;
    body.children()?.add(def_lbl)?;
    let def_box = TextBox::new()?;
    def_box.set_placeholder_text(r"C:\HyperV-Exports\MyVM\Virtual Machines\<GUID>.vmcx")?;
    body.children()?.add(def_box.clone())?;

    let snap_lbl = TextBlock::new()?;
    snap_lbl.set_text("Optional snapshots folder path on Hyper-V host:")?;
    body.children()?.add(snap_lbl)?;
    let snap_box = TextBox::new()?;
    snap_box.set_placeholder_text(r"C:\HyperV-Exports\MyVM\Snapshots")?;
    body.children()?.add(snap_box.clone())?;

    let type_lbl = TextBlock::new()?;
    type_lbl.set_text("Import type:")?;
    body.children()?.add(type_lbl)?;
    let type_combo = ComboBox::new()?;
    for kind in ImportVmType::ALL {
        let item = ComboBoxItem::new()?;
        item.set_content(kind.label())?;
        type_combo.items()?.add(item)?;
    }
    type_combo.set_selected_index(0)?;
    body.children()?.add(type_combo.clone())?;

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let import_btn = Button::new()?;
    import_btn.classes()?.add("primary")?;
    import_btn.set_content("Import")?;
    {
        let st = state.clone();
        let sk = server_key;
        let win = window.clone();
        import_btn.on_click(&scope, move |_| {
            let def = def_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if def.is_empty() {
                return;
            }
            let snap = snap_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            let idx = usize::try_from(type_combo.selected_index().unwrap_or(0)).unwrap_or(0);
            let import_type = *ImportVmType::ALL.get(idx).unwrap_or(&ImportVmType::RegisterInPlace);

            st.backend.send(BackendCmd::ImportVm {
                server_key: sk.clone(),
                spec: ImportVmSpec {
                    definition_path: def,
                    snapshot_folder: snap,
                    import_type,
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

    footer.children()?.add(import_btn)?;
    footer.children()?.add(cancel_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    root.children()?.add(footer_border)?;
    root.children()?.add(body)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}
