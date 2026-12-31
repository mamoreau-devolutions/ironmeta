//! Hyper-V Replica dialogs: Enable Replication Wizard, View Replication Health, and Replication Actions.

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::format::format_bytes;
use hvmanager_core::{EnableReplicationSpec, ReplicationAction, ReplicationHealthStats};
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment,
    Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextBox, Thickness, Window,
};

use crate::backend::BackendCmd;
use crate::state::AppState;
use crate::theme;

struct ReplDraft {
    replica_server: String,
    replica_port: u16,
    auth_type: u16,
    cert_thumbprint: String,
    compression_enabled: bool,
    frequency_seconds: u16,
    recovery_history: u16,
    app_consistent_hours: u16,
    start_immediately: bool,
}

impl Default for ReplDraft {
    fn default() -> Self {
        Self {
            replica_server: String::new(),
            replica_port: 80,
            auth_type: 1,
            cert_thumbprint: String::new(),
            compression_enabled: true,
            frequency_seconds: 300,
            recovery_history: 0,
            app_consistent_hours: 0,
            start_immediately: true,
        }
    }
}

/// Open the multi-step Enable Replication Wizard for a virtual machine.
pub fn open_enable_replication_wizard(
    state: &AppState,
    server_key: String,
    vm_id: String,
    vm_name: String,
) -> Result<()> {
    let scope = state.scope.clone();
    let step_sig = scope.signal(0usize);
    let draft = Rc::new(RefCell::new(ReplDraft::default()));

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Enable Replication for {vm_name}"))?;
    window.set_width(720.0)?;
    window.set_height(520.0)?;

    let root = DockPanel::new()?;
    let steps = [
        "Replica Server",
        "Connection Parameters",
        "Replication Frequency",
        "Recovery Points",
        "Initial Replication",
        "Summary",
    ];

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let prev_btn = Button::new()?;
    prev_btn.set_content("< Previous")?;
    prev_btn.on_click(&scope, move |_| {
        step_sig.update(|s| *s = s.saturating_sub(1));
    })?;

    let next_btn = Button::new()?;
    next_btn.classes()?.add("primary")?;
    next_btn.set_content("Next >")?;
    {
        let st = state.clone();
        let sk = server_key;
        let vid = vm_id;
        let d_ref = Rc::clone(&draft);
        let win = window.clone();
        next_btn.on_click(&scope, move |_| {
            let cur = step_sig.get_untracked();
            if cur + 1 < steps.len() {
                step_sig.set(cur + 1);
            } else {
                let d = d_ref.borrow();
                st.backend.send(BackendCmd::EnableReplication {
                    server_key: sk.clone(),
                    spec: EnableReplicationSpec {
                        vm_id: vid.clone(),
                        replica_server: d.replica_server.clone(),
                        replica_port: d.replica_port,
                        auth_type: d.auth_type,
                        cert_thumbprint: d.cert_thumbprint.clone(),
                        compression_enabled: d.compression_enabled,
                        frequency_seconds: d.frequency_seconds,
                        recovery_history: d.recovery_history,
                        app_consistent_interval_hours: d.app_consistent_hours,
                        start_immediately: d.start_immediately,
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

    footer.children()?.add(prev_btn.clone())?;
    footer.children()?.add(next_btn.clone())?;
    footer.children()?.add(cancel_btn)?;
    let footer_border = Border::new()?;
    footer_border.classes()?.add("status-bar")?;
    footer_border.set_child(&footer)?;
    DockPanel::set_dock(&footer_border, Dock::Bottom)?;

    let body = Grid::new()?;
    body.set_column_definitions("210,*")?;

    let rail = StackPanel::new()?;
    rail.set_orientation(Orientation::Vertical)?;
    rail.set_margin(Thickness::uniform(14.0))?;
    rail.set_spacing(6.0)?;
    let rail_border = Border::new()?;
    rail_border.classes()?.add("pane")?;
    rail_border.set_child(&rail)?;
    Grid::set_column(&rail_border, 0)?;

    let page = StackPanel::new()?;
    page.set_orientation(Orientation::Vertical)?;
    page.set_margin(Thickness::uniform(20.0))?;
    page.set_spacing(10.0)?;
    let page_scroll = ScrollViewer::new()?;
    page_scroll.set_content(&page)?;
    Grid::set_column(&page_scroll, 1)?;

    {
        let sc = scope.clone();
        let rail_ref = rail;
        let page_ref = page;
        let d_ref = Rc::clone(&draft);
        let prev_ref = prev_btn;
        let next_ref = next_btn;
        let _ = scope.effect(move || {
            let cur = step_sig.get();
            let _ = prev_ref.set_enabled(cur > 0);
            let _ = next_ref.set_content(if cur + 1 == steps.len() { "Finish" } else { "Next >" });

            if let Ok(r_children) = rail_ref.children() {
                let _ = r_children.clear();
                for (idx, label) in steps.iter().enumerate() {
                    if let Ok(tb) = TextBlock::new() {
                        let _ = tb.set_text(format!("{}. {label}", idx + 1));
                        if idx == cur {
                            let _ = tb.set_font_weight(FontWeight::DemiBold);
                            let _ = tb.set_foreground(theme::ACCENT);
                        } else {
                            let _ = tb.classes().and_then(|c| c.add("muted"));
                        }
                        let _ = r_children.add(tb);
                    }
                }
            }

            let Ok(children) = page_ref.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let _ = render_repl_step(&sc, &vm_name, &d_ref, cur, &children);
            Ok(())
        });
    }

    body.children()?.add(rail_border)?;
    body.children()?.add(page_scroll)?;
    root.children()?.add(footer_border)?;
    root.children()?.add(body)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

fn render_repl_step(
    scope: &rustolonia::AppScope,
    vm_name: &str,
    draft: &Rc<RefCell<ReplDraft>>,
    step: usize,
    children: &rustolonia::ControlList,
) -> Result<()> {
    match step {
        0 => {
            add_title(children, "Specify Replica Server")?;
            let srv = draft.borrow().replica_server.clone();
            add_field(
                scope,
                children,
                "Replica server FQDN or NetBIOS name:",
                &srv,
                "e.g. hv-replica.corp.local",
                {
                    let d = Rc::clone(draft);
                    move |v| d.borrow_mut().replica_server = v
                },
            )?;
        }
        1 => {
            add_title(children, "Specify Connection Parameters")?;
            let (port, auth, cert, comp) = {
                let d = draft.borrow();
                (
                    d.replica_port,
                    d.auth_type,
                    d.cert_thumbprint.clone(),
                    d.compression_enabled,
                )
            };

            let lbl = TextBlock::new()?;
            lbl.set_text("Authentication type:")?;
            children.add(lbl)?;
            let combo = ComboBox::new()?;
            for opt in [
                "Use Kerberos authentication (HTTP, port 80)",
                "Use Certificate-based authentication (HTTPS, port 443)",
            ] {
                let item = ComboBoxItem::new()?;
                item.set_content(opt)?;
                combo.items()?.add(item)?;
            }
            combo.set_selected_index(if auth == 2 { 1 } else { 0 })?;
            let d_a = Rc::clone(draft);
            let c_ref = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                let idx = c_ref.selected_index().unwrap_or(0);
                let mut g = d_a.borrow_mut();
                if idx == 1 {
                    g.auth_type = 2;
                    if g.replica_port == 80 {
                        g.replica_port = 443;
                    }
                } else {
                    g.auth_type = 1;
                    if g.replica_port == 443 {
                        g.replica_port = 80;
                    }
                }
            })?;
            children.add(combo)?;

            add_field(scope, children, "Replica server port:", &port.to_string(), "80", {
                let d = Rc::clone(draft);
                move |v| {
                    if let Ok(p) = v.trim().parse::<u16>() {
                        d.borrow_mut().replica_port = p;
                    }
                }
            })?;

            add_field(
                scope,
                children,
                "Certificate thumbprint (required for HTTPS):",
                &cert,
                "Optional SHA-1 thumbprint",
                {
                    let d = Rc::clone(draft);
                    move |v| d.borrow_mut().cert_thumbprint = v
                },
            )?;

            let cb = CheckBox::new()?;
            cb.set_content("Compress the data that is transmitted over the network")?;
            cb.set_checked(Some(comp))?;
            let d_c = Rc::clone(draft);
            let cb_ref = cb.clone();
            cb.on_is_checked_changed(scope, move |_| {
                d_c.borrow_mut().compression_enabled = cb_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(cb)?;
        }
        2 => {
            add_title(children, "Configure Replication Frequency")?;
            let freq = draft.borrow().frequency_seconds;
            let combo = ComboBox::new()?;
            let opts = [(30u16, "30 seconds"), (300u16, "5 minutes"), (900u16, "15 minutes")];
            let mut sel = 1i32;
            for (idx, (secs, label)) in opts.iter().enumerate() {
                let item = ComboBoxItem::new()?;
                item.set_content(*label)?;
                combo.items()?.add(item)?;
                if *secs == freq {
                    sel = idx as i32;
                }
            }
            combo.set_selected_index(sel)?;
            let d_f = Rc::clone(draft);
            let c_ref = combo.clone();
            combo.on_selection_changed(scope, move |_| {
                let idx = usize::try_from(c_ref.selected_index().unwrap_or(1)).unwrap_or(1);
                if let Some((secs, _)) = opts.get(idx) {
                    d_f.borrow_mut().frequency_seconds = *secs;
                }
            })?;
            children.add(combo)?;
        }
        3 => {
            add_title(children, "Configure Additional Recovery Points")?;
            let (hist, vss) = {
                let d = draft.borrow();
                (d.recovery_history, d.app_consistent_hours)
            };
            add_field(
                scope,
                children,
                "Additional hourly recovery points (0 = latest only, max 24):",
                &hist.to_string(),
                "0",
                {
                    let d = Rc::clone(draft);
                    move |v| {
                        if let Ok(n) = v.trim().parse::<u16>() {
                            d.borrow_mut().recovery_history = n.min(24);
                        }
                    }
                },
            )?;
            add_field(
                scope,
                children,
                "Volume Shadow Copy Service (VSS) snapshot frequency in hours (0 = disabled, max 12):",
                &vss.to_string(),
                "0",
                {
                    let d = Rc::clone(draft);
                    move |v| {
                        if let Ok(n) = v.trim().parse::<u16>() {
                            d.borrow_mut().app_consistent_hours = n.min(12);
                        }
                    }
                },
            )?;
        }
        4 => {
            add_title(children, "Choose Initial Replication Method")?;
            let start = draft.borrow().start_immediately;
            let cb = CheckBox::new()?;
            cb.set_content("Send initial copy over the network and start replication immediately")?;
            cb.set_checked(Some(start))?;
            let d_s = Rc::clone(draft);
            let cb_ref = cb.clone();
            cb.on_is_checked_changed(scope, move |_| {
                d_s.borrow_mut().start_immediately = cb_ref.is_checked().ok().flatten() == Some(true);
            })?;
            children.add(cb)?;
        }
        _ => {
            let d = draft.borrow();
            add_title(children, "Completing Enable Replication Wizard")?;
            let tb = TextBlock::new()?;
            tb.set_text(format!(
                "Virtual Machine:      {vm_name}\n\
                 Replica Server:       {}:{}\n\
                 Authentication:       {}\n\
                 Compression:          {}\n\
                 Frequency:            {} seconds\n\
                 Recovery History:     {} hourly points\n\
                 VSS Snapshot Every:   {} hours\n\
                 Start Immediately:    {}",
                d.replica_server,
                d.replica_port,
                if d.auth_type == 2 {
                    "Certificate (HTTPS)"
                } else {
                    "Kerberos (HTTP)"
                },
                if d.compression_enabled { "Enabled" } else { "Disabled" },
                d.frequency_seconds,
                d.recovery_history,
                d.app_consistent_hours,
                if d.start_immediately { "Yes" } else { "No" },
            ))?;
            tb.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
            children.add(tb)?;
        }
    }
    Ok(())
}

/// Fetch live Hyper-V Replica health & statistics over WMI and open the View Replication Health dialog.
pub fn open_replication_health_dialog(state: &AppState, server_key: String, vm_id: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_replication_health = Some(Box::new(move |sk, stats| {
        let _ = show_replication_health_window(&st, sk, stats);
    }));
    state
        .backend
        .send(BackendCmd::LoadReplicationHealth { server_key, vm_id });
}

fn show_replication_health_window(state: &AppState, server_key: String, stats: ReplicationHealthStats) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("Replication Health for {}", stats.vm_name))?;
    window.set_width(560.0)?;
    window.set_height(460.0)?;

    let root = DockPanel::new()?;

    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(8.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text(format!("Replication Health — {}", stats.vm_name))?;
    body.children()?.add(title)?;

    let card = Border::new()?;
    card.classes()?.add("card")?;
    let info = StackPanel::new()?;
    info.set_orientation(Orientation::Vertical)?;
    info.set_spacing(5.0)?;

    let rows = [
        ("Replication State:", stats.state.clone()),
        ("Replication Health:", stats.health.clone()),
        ("Replication Mode:", stats.mode.clone()),
        ("Primary Server:", non_dash(&stats.primary_server)),
        ("Replica Server:", non_dash(&stats.replica_server)),
        ("Last Replication Time:", non_dash(&stats.last_replication_time)),
        (
            "Successful / Missed:",
            format!("{} / {}", stats.successful_replications, stats.missed_replications),
        ),
        ("Average Replication Size:", format_bytes(stats.average_size_bytes)),
        ("Maximum Replication Size:", format_bytes(stats.max_size_bytes)),
        ("Average Latency:", format!("{} seconds", stats.average_latency_secs)),
    ];
    for (k, v) in rows {
        let row = StackPanel::new()?;
        row.set_orientation(Orientation::Horizontal)?;
        row.set_spacing(8.0)?;
        let kl = TextBlock::new()?;
        kl.classes()?.add("muted")?;
        kl.set_width(185.0)?;
        kl.set_text(k)?;
        let vl = TextBlock::new()?;
        vl.set_text(&v)?;
        row.children()?.add(kl)?;
        row.children()?.add(vl)?;
        info.children()?.add(row)?;
    }
    card.set_child(&info)?;
    body.children()?.add(card)?;

    // Quick Replication Operations section
    if stats.enabled {
        let ops_hdr = TextBlock::new()?;
        ops_hdr.classes()?.add("section-heading")?;
        ops_hdr.set_margin(Thickness::new(0.0, 8.0, 0.0, 2.0))?;
        ops_hdr.set_text("Replication Operations")?;
        body.children()?.add(ops_hdr)?;

        let ops_row1 = StackPanel::new()?;
        ops_row1.set_orientation(Orientation::Horizontal)?;
        ops_row1.set_spacing(6.0)?;
        for (label, act) in [
            ("Pause", ReplicationAction::Pause),
            ("Resume", ReplicationAction::Resume),
            ("Planned Failover", ReplicationAction::PlannedFailover),
            ("Failover", ReplicationAction::Failover),
            ("Test Failover", ReplicationAction::TestFailover),
        ] {
            let btn = Button::new()?;
            btn.set_content(label)?;
            let st = state.clone();
            let sk = server_key.clone();
            let vid = stats.vm_id.clone();
            btn.on_click(&scope, move |_| {
                st.backend.send(BackendCmd::ReplicationOp {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    action: act.clone(),
                });
            })?;
            ops_row1.children()?.add(btn)?;
        }
        body.children()?.add(ops_row1)?;

        let ops_row2 = StackPanel::new()?;
        ops_row2.set_orientation(Orientation::Horizontal)?;
        ops_row2.set_spacing(6.0)?;
        for (label, act) in [
            ("Resynchronize", ReplicationAction::Resynchronize),
            ("Reverse", ReplicationAction::ReverseReplication),
            ("Cancel Failover", ReplicationAction::CancelFailover),
            ("Reset Statistics", ReplicationAction::ResetStatistics),
            ("Remove Replication", ReplicationAction::RemoveReplication),
        ] {
            let btn = Button::new()?;
            if matches!(act, ReplicationAction::RemoveReplication) {
                btn.classes()?.add("danger")?;
            }
            btn.set_content(label)?;
            let st = state.clone();
            let sk = server_key.clone();
            let vid = stats.vm_id.clone();
            btn.on_click(&scope, move |_| {
                st.backend.send(BackendCmd::ReplicationOp {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    action: act.clone(),
                });
            })?;
            ops_row2.children()?.add(btn)?;
        }
        body.children()?.add(ops_row2)?;
    }

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let close_btn = Button::new()?;
    close_btn.classes()?.add("primary")?;
    close_btn.set_content("Close")?;
    let win_close = window.clone();
    close_btn.on_click(&scope, move |_| {
        let _ = win_close.close();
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

fn non_dash(s: &str) -> String {
    if s.trim().is_empty() {
        "—".to_owned()
    } else {
        s.to_owned()
    }
}

fn add_title(children: &rustolonia::ControlList, text: &str) -> Result<()> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("dialog-title")?;
    tb.set_text(text)?;
    children.add(tb)?;
    Ok(())
}

fn add_field(
    scope: &rustolonia::AppScope,
    children: &rustolonia::ControlList,
    label: &str,
    initial: &str,
    placeholder: &str,
    mut on_change: impl FnMut(String) + 'static,
) -> Result<()> {
    let lbl = TextBlock::new()?;
    lbl.set_text(label)?;
    children.add(lbl)?;
    let tb = TextBox::new()?;
    tb.set_placeholder_text(placeholder)?;
    tb.set_text(initial)?;
    let tb_ref = tb.clone();
    tb.on_text_changed(scope, move |_| {
        if let Ok(Some(v)) = tb_ref.text() {
            on_change(v);
        }
    })?;
    children.add(tb)?;
    Ok(())
}
