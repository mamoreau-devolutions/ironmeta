//! Virtual SAN Manager dialog (Fibre Channel SAN pools on a Hyper-V host).

use hvmanager_core::VirtualSanInfo;
use rustolonia::{
    Border, Button, Dock, DockPanel, HorizontalAlignment, Orientation, Result, ScrollViewer, StackPanel, TextBlock,
    Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;

/// Load Virtual Fibre Channel SANs over WMI and open Virtual SAN Manager.
pub fn open_san_manager_dialog(state: &AppState, server_key: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_sans = Some(Box::new(move |sk, sans| {
        let _ = show_san_manager_window(&st, sk, sans);
    }));
    state.backend.send(BackendCmd::LoadVirtualSans { server_key });
}

fn show_san_manager_window(state: &AppState, server_key: String, sans: Vec<VirtualSanInfo>) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    window.set_title(format!("Virtual SAN Manager for {server_key}"))?;
    window.set_width(580.0)?;
    window.set_height(400.0)?;

    let root = DockPanel::new()?;

    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Virtual Fibre Channel SANs")?;
    body.children()?.add(title)?;

    if sans.is_empty() {
        let msg = TextBlock::new()?;
        msg.classes()?.add("muted")?;
        msg.set_text("No Virtual Fibre Channel SANs are configured on this Hyper-V host.")?;
        msg.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
        body.children()?.add(msg)?;
    } else {
        for san in sans {
            let card = Border::new()?;
            card.classes()?.add("pane")?;
            card.set_padding(Thickness::uniform(10.0))?;
            let tb = TextBlock::new()?;
            tb.set_text(format!("{} ({})\n{}", san.name, san.id, san.notes))?;
            card.set_child(&tb)?;
            body.children()?.add(card)?;
        }
    }

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_margin(Thickness::uniform(10.0))?;
    let close_btn = Button::new()?;
    close_btn.classes()?.add("primary")?;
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
