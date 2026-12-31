//! New Virtual Floppy Disk dialog (`Msvm_ImageManagementService::CreateVirtualFloppyDisk`).

use rustolonia::{
    Border, Button, Dock, DockPanel, HorizontalAlignment, Orientation, Result, StackPanel, TextBlock, TextBox,
    Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;

/// Open the New Virtual Floppy Disk (`.vfd`) dialog.
pub fn open_new_floppy_dialog(state: &AppState, server_key: String) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    crate::theme::apply_app_icon(&window);
    window.set_title("New Virtual Floppy Disk")?;
    window.set_width(520.0)?;
    window.set_height(260.0)?;

    let root = DockPanel::new()?;

    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(20.0))?;
    body.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Create Virtual Floppy Disk (.vfd)")?;
    body.children()?.add(title)?;

    let sub = TextBlock::new()?;
    sub.classes()?.add("muted")?;
    sub.set_text("Creates a blank 1.44 MB virtual floppy disk image on the selected Hyper-V host.")?;
    sub.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    body.children()?.add(sub)?;

    let lbl = TextBlock::new()?;
    lbl.set_text("Virtual floppy disk file path (.vfd):")?;
    body.children()?.add(lbl)?;

    let path_box = TextBox::new()?;
    path_box.set_text(r"C:\Users\Public\Documents\Hyper-V\Virtual Hard Disks\NewFloppy.vfd")?;
    body.children()?.add(path_box.clone())?;

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let create_btn = Button::new()?;
    create_btn.classes()?.add("primary")?;
    create_btn.set_content("Create")?;
    {
        let st = state.clone();
        let sk = server_key;
        let win = window.clone();
        create_btn.on_click(&scope, move |_| {
            let path = path_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if !path.is_empty() {
                st.backend.send(BackendCmd::CreateVirtualFloppy {
                    server_key: sk.clone(),
                    path,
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

    footer.children()?.add(create_btn)?;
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
