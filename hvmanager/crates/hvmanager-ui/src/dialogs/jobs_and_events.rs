//! Hyper-V Active Jobs (`Msvm_ConcreteJob`) and Hyper-V Event Logs (`Win32_NTLogEvent`) dialogs.

use hvmanager_core::{HostEventLogEntry, HyperVJobInfo};
use rustolonia::{
    Border, Button, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, HorizontalAlignment, Orientation, Result,
    ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;
use crate::theme;

/// Query active/recent Hyper-V background jobs (`Msvm_ConcreteJob`) and open the Jobs Monitor window.
pub fn open_jobs_dialog(state: &AppState, server_key: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_jobs = Some(Box::new(move |sk, jobs| {
        let _ = show_jobs_window(&st, sk, jobs);
    }));
    state.backend.send(BackendCmd::LoadJobs { server_key });
}

fn show_jobs_window(state: &AppState, server_key: String, initial_jobs: Vec<HyperVJobInfo>) -> Result<()> {
    let scope = state.scope.clone();
    let jobs_sig = scope.signal(initial_jobs);

    {
        let sig = jobs_sig;
        state.dialog_handlers.borrow_mut().on_jobs = Some(Box::new(move |_, jobs| {
            sig.set(jobs);
        }));
    }

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Hyper-V Active Jobs & Tasks — {server_key}"))?;
    window.set_width(720.0)?;
    window.set_height(500.0)?;

    let root = DockPanel::new()?;

    // Header bar with Refresh
    let top_bar = DockPanel::new()?;
    let refresh_btn = Button::new()?;
    refresh_btn.classes()?.add("primary")?;
    refresh_btn.set_content("Refresh")?;
    DockPanel::set_dock(&refresh_btn, Dock::Right)?;
    {
        let st = state.clone();
        let sk = server_key.clone();
        refresh_btn.on_click(&scope, move |_| {
            st.backend.send(BackendCmd::LoadJobs { server_key: sk.clone() });
        })?;
    }
    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Hyper-V Jobs (Msvm_ConcreteJob)")?;
    top_bar.children()?.add(refresh_btn)?;
    top_bar.children()?.add(title)?;

    let top_border = Border::new()?;
    top_border.classes()?.add("pane-header")?;
    top_border.set_margin(Thickness::uniform(8.0))?;
    top_border.set_child(&top_bar)?;
    DockPanel::set_dock(&top_border, Dock::Top)?;

    let list = StackPanel::new()?;
    list.set_orientation(Orientation::Vertical)?;
    list.set_margin(Thickness::uniform(14.0))?;
    list.set_spacing(8.0)?;

    {
        let list_ref = list.clone();
        let st = state.clone();
        let sk = server_key;
        let sc = scope.clone();
        let _ = scope.effect(move || {
            let jobs = jobs_sig.get();
            let Ok(children) = list_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();

            if jobs.is_empty() {
                if let Ok(tb) = TextBlock::new() {
                    let _ = tb.classes().and_then(|c| c.add("muted"));
                    let _ = tb.set_text("No active or recent Hyper-V background jobs on this host.");
                    let _ = children.add(tb);
                }
                return Ok(());
            }

            for job in jobs {
                let Ok(card) = Border::new() else {
                    continue;
                };
                let _ = card.classes().and_then(|c| c.add("card"));
                let Ok(stack) = StackPanel::new() else {
                    continue;
                };
                let _ = stack.set_orientation(Orientation::Vertical);
                let _ = stack.set_spacing(4.0);

                if let Ok(hdr) = TextBlock::new() {
                    let _ = hdr.set_font_weight(FontWeight::DemiBold);
                    let _ = hdr.set_text(format!(
                        "{}  —  {} ({}%)",
                        job.name, job.state_label, job.percent_complete
                    ));
                    let _ = stack.children().and_then(|c| c.add(hdr));
                }
                if let Ok(meta) = TextBlock::new() {
                    let _ = meta.classes().and_then(|c| c.add("muted"));
                    let _ = meta.set_text(format!(
                        "Status: {}  •  Started: {}",
                        if job.status.is_empty() { "—" } else { &job.status },
                        if job.start_time.is_empty() {
                            "—"
                        } else {
                            &job.start_time
                        }
                    ));
                    let _ = stack.children().and_then(|c| c.add(meta));
                }
                if !job.description.is_empty()
                    && let Ok(desc) = TextBlock::new()
                {
                    let _ = desc.set_text(&job.description);
                    let _ = desc.set_text_wrapping(rustolonia::TextWrapping::Wrap);
                    let _ = stack.children().and_then(|c| c.add(desc));
                }
                if job.error_code != 0
                    && let Ok(err) = TextBlock::new()
                {
                    let _ = err.set_foreground(theme::DANGER);
                    let _ = err.set_text(format!("Error {}: {}", job.error_code, job.error_description));
                    let _ = err.set_text_wrapping(rustolonia::TextWrapping::Wrap);
                    let _ = stack.children().and_then(|c| c.add(err));
                }
                if job.cancellable
                    && matches!(job.job_state, 2..=6)
                    && let Ok(cancel_b) = Button::new()
                {
                    let _ = cancel_b.classes().and_then(|c| c.add("danger"));
                    let _ = cancel_b.set_horizontal_alignment(HorizontalAlignment::Left);
                    let _ = cancel_b.set_content("Cancel Job");
                    let st_c = st.clone();
                    let sk_c = sk.clone();
                    let jp = job.path.clone();
                    let _ = cancel_b.on_click(&sc, move |_| {
                        st_c.backend.send(BackendCmd::CancelJob {
                            server_key: sk_c.clone(),
                            job_path: jp.clone(),
                        });
                    });
                    let _ = stack.children().and_then(|c| c.add(cancel_b));
                }
                let _ = card.set_child(&stack);
                let _ = children.add(card);
            }
            Ok(())
        });
    }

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
    scroller.set_content(&list)?;
    root.children()?.add(top_border)?;
    root.children()?.add(footer_border)?;
    root.children()?.add(scroller)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

/// Query recent Hyper-V / VMMS event log entries over WMI (`Win32_NTLogEvent`) and open the Event Viewer dialog.
pub fn open_events_dialog(state: &AppState, server_key: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_events = Some(Box::new(move |sk, events| {
        let _ = show_events_window(&st, sk, events);
    }));
    state.backend.send(BackendCmd::LoadHyperVEvents {
        server_key,
        max_count: 150,
    });
}

fn show_events_window(state: &AppState, server_key: String, initial_events: Vec<HostEventLogEntry>) -> Result<()> {
    let scope = state.scope.clone();
    let events_sig = scope.signal(initial_events);
    let level_filter_sig = scope.signal("All".to_owned());
    let search_sig = scope.signal(String::new());

    {
        let sig = events_sig;
        state.dialog_handlers.borrow_mut().on_events = Some(Box::new(move |_, events| {
            sig.set(events);
        }));
    }

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Hyper-V Event Logs — {server_key}"))?;
    window.set_width(860.0)?;
    window.set_height(580.0)?;

    let root = DockPanel::new()?;

    // Filter & Refresh bar
    let top_bar = StackPanel::new()?;
    top_bar.set_orientation(Orientation::Horizontal)?;
    top_bar.set_spacing(8.0)?;
    top_bar.set_margin(Thickness::uniform(10.0))?;

    let lvl_combo = ComboBox::new()?;
    for lvl in ["All", "Error", "Warning", "Information"] {
        let item = ComboBoxItem::new()?;
        item.set_content(lvl)?;
        lvl_combo.items()?.add(item)?;
    }
    lvl_combo.set_selected_index(0)?;
    {
        let r = lvl_combo.clone();
        lvl_combo.on_selection_changed(&scope, move |_| {
            let label = match r.selected_index().unwrap_or(0) {
                1 => "Error",
                2 => "Warning",
                3 => "Information",
                _ => "All",
            };
            level_filter_sig.set(label.to_owned());
        })?;
    }

    let search_box = TextBox::new()?;
    search_box.set_width(280.0)?;
    search_box.set_placeholder_text("Filter by source, event ID, or message...")?;
    {
        let r = search_box.clone();
        search_box.on_text_changed(&scope, move |_| {
            search_sig.set(r.text().ok().flatten().unwrap_or_default());
        })?;
    }

    let refresh_btn = Button::new()?;
    refresh_btn.classes()?.add("primary")?;
    refresh_btn.set_content("Refresh Events")?;
    {
        let st = state.clone();
        let sk = server_key;
        refresh_btn.on_click(&scope, move |_| {
            st.backend.send(BackendCmd::LoadHyperVEvents {
                server_key: sk.clone(),
                max_count: 150,
            });
        })?;
    }

    top_bar.children()?.add(lvl_combo)?;
    top_bar.children()?.add(search_box)?;
    top_bar.children()?.add(refresh_btn)?;
    let top_border = Border::new()?;
    top_border.classes()?.add("toolbar-strip")?;
    top_border.set_child(&top_bar)?;
    DockPanel::set_dock(&top_border, Dock::Top)?;

    let list = StackPanel::new()?;
    list.set_orientation(Orientation::Vertical)?;
    list.set_margin(Thickness::uniform(12.0))?;
    list.set_spacing(6.0)?;

    {
        let list_ref = list.clone();
        let _ = scope.effect(move || {
            let events = events_sig.get();
            let lvl = level_filter_sig.get();
            let q = search_sig.get().trim().to_ascii_lowercase();
            let Ok(children) = list_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();

            let filtered: Vec<&HostEventLogEntry> = events
                .iter()
                .filter(|e| lvl == "All" || e.event_type.eq_ignore_ascii_case(&lvl))
                .filter(|e| {
                    q.is_empty()
                        || e.source_name.to_ascii_lowercase().contains(&q)
                        || e.message.to_ascii_lowercase().contains(&q)
                        || e.event_code.to_string().contains(&q)
                })
                .collect();

            if filtered.is_empty() {
                if let Ok(tb) = TextBlock::new() {
                    let _ = tb.classes().and_then(|c| c.add("muted"));
                    let _ = tb.set_text("No matching Hyper-V event log entries found.");
                    let _ = children.add(tb);
                }
                return Ok(());
            }

            for ev in filtered {
                let Ok(card) = Border::new() else {
                    continue;
                };
                let _ = card.classes().and_then(|c| c.add("card"));
                let Ok(stack) = StackPanel::new() else {
                    continue;
                };
                let _ = stack.set_orientation(Orientation::Vertical);
                let _ = stack.set_spacing(3.0);

                if let Ok(hdr) = TextBlock::new() {
                    let _ = hdr.set_font_weight(FontWeight::DemiBold);
                    let color = if ev.event_type.eq_ignore_ascii_case("Error") {
                        Some(theme::DANGER)
                    } else if ev.event_type.eq_ignore_ascii_case("Warning") {
                        Some(theme::WARNING)
                    } else {
                        None
                    };
                    if let Some(c) = color {
                        let _ = hdr.set_foreground(c);
                    }
                    let _ = hdr.set_text(format!(
                        "[{}] Event {} — {} ({})",
                        ev.event_type, ev.event_code, ev.source_name, ev.time_generated
                    ));
                    let _ = stack.children().and_then(|c| c.add(hdr));
                }
                if !ev.message.is_empty()
                    && let Ok(msg) = TextBlock::new()
                {
                    let _ = msg.classes().and_then(|c| c.add("muted"));
                    let _ = msg.set_text(&ev.message);
                    let _ = msg.set_text_wrapping(rustolonia::TextWrapping::Wrap);
                    let _ = stack.children().and_then(|c| c.add(msg));
                }
                let _ = card.set_child(&stack);
                let _ = children.add(card);
            }
            Ok(())
        });
    }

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
    scroller.set_content(&list)?;
    root.children()?.add(top_border)?;
    root.children()?.add(footer_border)?;
    root.children()?.add(scroller)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}
