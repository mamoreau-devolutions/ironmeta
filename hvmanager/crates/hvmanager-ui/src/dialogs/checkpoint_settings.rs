//! Checkpoint Settings dialog (inspect snapshot configuration and edit Checkpoint Name & Notes).

use hvmanager_core::CheckpointDetails;
use rustolonia::{
    Border, Button, Dock, DockPanel, FontWeight, HorizontalAlignment, Orientation, Result, ScrollViewer, StackPanel,
    TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;
use crate::theme;

/// Load checkpoint metadata over WMI and open the Checkpoint Settings dialog.
pub fn open_checkpoint_settings_dialog(state: &AppState, server_key: String, vm_id: String, checkpoint_id: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_checkpoint_details = Some(Box::new(move |sk, details| {
        let _ = show_checkpoint_settings_window(&st, sk, details);
    }));
    state.backend.send(BackendCmd::LoadCheckpointDetails {
        server_key,
        vm_id,
        checkpoint_id,
    });
}

fn show_checkpoint_settings_window(state: &AppState, server_key: String, details: CheckpointDetails) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Checkpoint Settings — {}", details.name))?;
    window.set_width(580.0)?;
    window.set_height(560.0)?;

    let root = DockPanel::new()?;
    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text(&details.name)?;
    body.children()?.add(title)?;

    let name_lbl = TextBlock::new()?;
    name_lbl.set_text("Checkpoint Name:")?;
    body.children()?.add(name_lbl)?;
    let name_box = TextBox::new()?;
    name_box.set_text(&details.name)?;
    body.children()?.add(name_box.clone())?;

    let notes_lbl = TextBlock::new()?;
    notes_lbl.set_text("Notes:")?;
    body.children()?.add(notes_lbl)?;
    let notes_box = TextBox::new()?;
    notes_box.set_accepts_return(true)?;
    notes_box.set_height(72.0)?;
    notes_box.set_text(&details.notes)?;
    body.children()?.add(notes_box.clone())?;

    let meta_hdr = TextBlock::new()?;
    meta_hdr.classes()?.add("section-heading")?;
    meta_hdr.set_margin(Thickness::new(0.0, 8.0, 0.0, 2.0))?;
    meta_hdr.set_text("Snapshot Configuration (Read-Only)")?;
    body.children()?.add(meta_hdr)?;

    let card = Border::new()?;
    card.classes()?.add("card")?;
    let info_stack = StackPanel::new()?;
    info_stack.set_orientation(Orientation::Vertical)?;
    info_stack.set_spacing(5.0)?;

    let rows = [
        ("Creation Time:", details.creation_time.clone()),
        ("Checkpoint Type:", details.kind.clone()),
        (
            "Status:",
            format!(
                "{}{}",
                if details.is_current {
                    "Active (Now)"
                } else {
                    "Historical"
                },
                if details.is_automatic { "  •  Automatic" } else { "" }
            ),
        ),
        (
            "Generation / Version:",
            format!(
                "Generation {}  •  v{}",
                details.generation, details.configuration_version
            ),
        ),
        (
            "Memory:",
            format!(
                "{} MB ({})",
                details.memory_mb,
                if details.dynamic_memory { "Dynamic" } else { "Static" }
            ),
        ),
        ("Virtual Processors:", details.virtual_processors.to_string()),
    ];
    for (k, v) in rows {
        let row = StackPanel::new()?;
        row.set_orientation(Orientation::Horizontal)?;
        row.set_spacing(8.0)?;
        let kl = TextBlock::new()?;
        kl.classes()?.add("muted")?;
        kl.set_width(150.0)?;
        kl.set_text(k)?;
        let vl = TextBlock::new()?;
        vl.set_font_weight(FontWeight::Medium)?;
        vl.set_text(v)?;
        row.children()?.add(kl)?;
        row.children()?.add(vl)?;
        info_stack.children()?.add(row)?;
    }
    card.set_child(&info_stack)?;
    body.children()?.add(card)?;

    if !details.disks.is_empty() {
        let d_hdr = TextBlock::new()?;
        d_hdr.classes()?.add("section-heading")?;
        d_hdr.set_text("Captured Storage")?;
        body.children()?.add(d_hdr)?;
        for d in &details.disks {
            let tb = TextBlock::new()?;
            tb.classes()?.add("muted")?;
            tb.set_text(format!("• {d}"))?;
            tb.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
            body.children()?.add(tb)?;
        }
    }

    if !details.network_adapters.is_empty() {
        let n_hdr = TextBlock::new()?;
        n_hdr.classes()?.add("section-heading")?;
        n_hdr.set_text("Captured Network Adapters")?;
        body.children()?.add(n_hdr)?;
        for n in &details.network_adapters {
            let tb = TextBlock::new()?;
            tb.classes()?.add("muted")?;
            tb.set_text(format!("• {n}"))?;
            body.children()?.add(tb)?;
        }
    }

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
        let sk = server_key;
        let vm_id = details.vm_id;
        let cp_id = details.checkpoint_id;
        let win = window.clone();
        ok_btn.on_click(&scope, move |_| {
            let new_name = name_box.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if new_name.is_empty() {
                return;
            }
            let new_notes = notes_box.text().ok().flatten().unwrap_or_default();
            st.backend.send(BackendCmd::UpdateCheckpointSettings {
                server_key: sk.clone(),
                vm_id: vm_id.clone(),
                checkpoint_id: cp_id.clone(),
                name: new_name,
                notes: new_notes,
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
