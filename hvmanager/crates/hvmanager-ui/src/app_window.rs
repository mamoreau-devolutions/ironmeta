//! Main 3-pane Hyper-V Manager desktop window (Rustolonia, zero MMC dependency).

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

use hvmanager_core::format::{format_memory_mb, format_uptime};
use hvmanager_core::{MachineAction, ThemePreference, VmState, VmSummary};
use rustolonia::pixel_surface::{Interpolation, PixelFormat, Placement};
use rustolonia::{
    Border, Button, Color, ContextMenu, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment, Key, MenuBar, MenuItem,
    Orientation, PixelSurface, Result, ScrollViewer, Separator, Shortcut, StackPanel, TabControl, TabItem, TextBlock,
    TextBox, Thickness, VerticalAlignment, Window,
};

use crate::backend::BackendCmd;
use crate::dialogs;
use crate::icons;
use crate::state::{AppState, ServerStatus, SortColumn};
use crate::theme;
use crate::vm_console;

/// Mount and wire the primary Hyper-V Manager window.
pub fn build_main_window(state: &AppState) -> Result<()> {
    let scope = state.scope.clone();

    // -------------------------------------------------------------------------
    // Native Menu Bar (File, Action, View, Help)
    // -------------------------------------------------------------------------
    let menu_bar = {
        let st_connect = state.clone();
        let st_quick = state.clone();
        let st_new_vm = state.clone();
        let st_new_vhd = state.clone();
        let st_new_vfd = state.clone();
        let st_import = state.clone();
        let st_host_cfg = state.clone();
        let st_switches = state.clone();
        let st_san = state.clone();
        let st_edit_vhd = state.clone();
        let st_inspect_vhd = state.clone();
        let st_jobs = state.clone();
        let st_events = state.clone();
        let st_refresh = state.clone();
        let st_cols = state.clone();
        let st_autoref = state.clone();
        let st_theme_sys = state.clone();
        let st_theme_light = state.clone();
        let st_theme_dark = state.clone();
        let st_about = state.clone();
        let st_start = state.clone();
        let st_shutdown = state.clone();
        let st_turnoff = state.clone();
        let st_cp = state.clone();
        let st_move = state.clone();
        let st_repl = state.clone();
        let st_repl_health = state.clone();
        let st_console = state.clone();
        let st_vm_cfg = state.clone();
        let quit_scope = scope.clone();

        MenuBar::new()
            .submenu("_File", |file| {
                file.action(
                    "_Connect to Server...",
                    Some(Shortcut::primary_shift(Key::C)),
                    move || {
                        let _ = dialogs::open_connect_server_dialog(&st_connect);
                    },
                );
                file.separator();
                file.action("E_xit", Some(Shortcut::primary(Key::Q)), move || quit_scope.shutdown());
            })
            .submenu("_Action", |action| {
                action.action("_Quick Create...", None, move || {
                    if let Some(srv) = st_quick.active_server_untracked() {
                        let _ = dialogs::open_quick_create_dialog(&st_quick, srv.key, srv.switches);
                    }
                });
                action.action("_New Virtual Machine...", Some(Shortcut::primary(Key::N)), move || {
                    if let Some(srv) = st_new_vm.active_server_untracked() {
                        let _ = dialogs::open_new_vm_wizard(&st_new_vm, srv.key, srv.switches);
                    }
                });
                action.action("New Virtual _Hard Disk...", None, move || {
                    if let Some(srv) = st_new_vhd.active_server_untracked() {
                        let _ = dialogs::open_new_vhd_wizard(&st_new_vhd, srv.key);
                    }
                });
                action.action("New _Floppy Disk...", None, move || {
                    if let Some(srv) = st_new_vfd.active_server_untracked() {
                        let _ = dialogs::open_new_floppy_dialog(&st_new_vfd, srv.key);
                    }
                });
                action.action("_Import Virtual Machine...", None, move || {
                    if let Some(srv) = st_import.active_server_untracked() {
                        let _ = dialogs::open_import_vm_wizard(&st_import, srv.key);
                    }
                });
                action.separator();
                action.action("Hyper-V _Settings...", None, move || {
                    if let Some(srv) = st_host_cfg.active_server_untracked() {
                        dialogs::open_host_settings_dialog(&st_host_cfg, srv.key);
                    }
                });
                action.action("Virtual S_witch Manager...", None, move || {
                    if let Some(srv) = st_switches.active_server_untracked() {
                        dialogs::open_switch_manager_dialog(&st_switches, srv.key);
                    }
                });
                action.action("Virtual S_AN Manager...", None, move || {
                    if let Some(srv) = st_san.active_server_untracked() {
                        dialogs::open_san_manager_dialog(&st_san, srv.key);
                    }
                });
                action.action("_Edit Disk...", None, move || {
                    if let Some(srv) = st_edit_vhd.active_server_untracked() {
                        let _ = dialogs::open_edit_vhd_wizard(&st_edit_vhd, srv.key);
                    }
                });
                action.action("Ins_pect Disk...", None, move || {
                    if let Some(srv) = st_inspect_vhd.active_server_untracked() {
                        let _ = dialogs::open_inspect_vhd_dialog(&st_inspect_vhd, srv.key);
                    }
                });
                action.action("Active _Jobs / Tasks...", None, move || {
                    if let Some(srv) = st_jobs.active_server_untracked() {
                        dialogs::open_jobs_dialog(&st_jobs, srv.key);
                    }
                });
                action.action("Hyper-V Event _Logs...", None, move || {
                    if let Some(srv) = st_events.active_server_untracked() {
                        dialogs::open_events_dialog(&st_events, srv.key);
                    }
                });
                action.separator();
                action.action("_Connect Console...", None, move || {
                    launch_console_for_selected(&st_console);
                });
                action.action("VM S_ettings...", None, move || {
                    if let (Some(srv), Some(vm)) =
                        (st_vm_cfg.active_server_untracked(), st_vm_cfg.active_vm_untracked())
                    {
                        dialogs::open_vm_settings_dialog(&st_vm_cfg, srv.key, vm.id);
                    }
                });
                action.action("_Move Virtual Machine...", None, move || {
                    if let (Some(srv), Some(vm)) = (st_move.active_server_untracked(), st_move.active_vm_untracked()) {
                        let _ = dialogs::open_move_vm_wizard(&st_move, srv.key, vm.id, vm.name);
                    }
                });
                action.action("Enable _Replication...", None, move || {
                    if let (Some(srv), Some(vm)) = (st_repl.active_server_untracked(), st_repl.active_vm_untracked()) {
                        let _ = dialogs::open_enable_replication_wizard(&st_repl, srv.key, vm.id, vm.name);
                    }
                });
                action.action("View Replication _Health...", None, move || {
                    if let (Some(srv), Some(vm)) = (
                        st_repl_health.active_server_untracked(),
                        st_repl_health.active_vm_untracked(),
                    ) {
                        dialogs::open_replication_health_dialog(&st_repl_health, srv.key, vm.id);
                    }
                });
                action.separator();
                action.action("_Start", None, move || {
                    st_start.send_vm_power(MachineAction::Start);
                });
                action.action("Shut _Down", None, move || {
                    if let (Some(srv), Some(vm)) =
                        (st_shutdown.active_server_untracked(), st_shutdown.active_vm_untracked())
                    {
                        st_shutdown.backend.send(BackendCmd::VmShutDown {
                            server_key: srv.key,
                            vm_id: vm.id,
                            vm_name: vm.name,
                            force: false,
                        });
                    }
                });
                action.action("Turn _Off", None, move || {
                    st_turnoff.send_vm_power(MachineAction::TurnOff);
                });
                action.separator();
                action.action("_Checkpoint", None, move || {
                    if let (Some(srv), Some(vm)) = (st_cp.active_server_untracked(), st_cp.active_vm_untracked()) {
                        st_cp.backend.send(BackendCmd::CreateCheckpoint {
                            server_key: srv.key,
                            vm_id: vm.id,
                            vm_name: vm.name,
                            name: None,
                        });
                    }
                });
                action.separator();
                action.action("_Refresh", Some(Shortcut::primary(Key::R)), move || {
                    st_refresh.refresh_selected_server();
                });
            })
            .submenu("_View", |view| {
                view.action("_Add/Remove Columns...", None, move || {
                    let _ = dialogs::open_columns_dialog(&st_cols);
                });
                view.action("Toggle _Auto-Refresh", None, move || {
                    let next = !st_autoref.auto_refresh_enabled.get_untracked();
                    st_autoref.auto_refresh_enabled.set(next);
                    st_autoref.status_text.set(if next {
                        "Auto-refresh enabled.".to_owned()
                    } else {
                        "Auto-refresh paused.".to_owned()
                    });
                });
                view.separator();
                view.action("Theme: Follow _System (OS Default)", None, move || {
                    st_theme_sys.set_theme(ThemePreference::System);
                });
                view.action("Theme: _Light", None, move || {
                    st_theme_light.set_theme(ThemePreference::Light);
                });
                view.action("Theme: _Dark", Some(Shortcut::primary(Key::D)), move || {
                    st_theme_dark.set_theme(ThemePreference::Dark);
                });
            })
            .submenu("_Help", |help| {
                help.action("_About Hyper-V Manager...", None, move || {
                    let _ = dialogs::open_about_dialog(&st_about);
                });
            })
    };

    // -------------------------------------------------------------------------
    // Top Toolbar Strip
    // -------------------------------------------------------------------------
    let toolbar = build_toolbar(state)?;
    DockPanel::set_dock(&toolbar, Dock::Top)?;

    // -------------------------------------------------------------------------
    // Dismissible Error Banner (hidden when None)
    // -------------------------------------------------------------------------
    let error_banner = Border::new()?;
    error_banner.classes()?.add("error-banner")?;
    error_banner.set_margin(Thickness::new(8.0, 6.0, 8.0, 0.0))?;
    let err_row = DockPanel::new()?;
    let dismiss_btn = Button::new()?;
    dismiss_btn.classes()?.add("toolbar")?;
    dismiss_btn.set_content("Dismiss")?;
    DockPanel::set_dock(&dismiss_btn, Dock::Right)?;
    let st_dismiss = state.clone();
    dismiss_btn.on_click(&scope, move |_| {
        st_dismiss.error_banner.set(None);
    })?;
    let err_text = TextBlock::new()?;
    err_text.set_foreground(theme::DANGER)?;
    err_text.set_vertical_alignment(VerticalAlignment::Center)?;
    err_text.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    err_row.children()?.add(dismiss_btn)?;
    err_row.children()?.add(err_text.clone())?;
    error_banner.set_child(&err_row)?;
    DockPanel::set_dock(&error_banner, Dock::Top)?;

    {
        let eb = error_banner.clone();
        let et = err_text;
        let err_sig = state.error_banner;
        let _ = scope.effect(move || {
            if let Some(msg) = err_sig.get() {
                let _ = et.set_text(&msg);
                let _ = eb.set_visible(true);
            } else {
                let _ = eb.set_visible(false);
            }
            Ok(())
        });
    }

    // -------------------------------------------------------------------------
    // Bottom Status Bar
    // -------------------------------------------------------------------------
    let status_bar = build_status_bar(state)?;
    DockPanel::set_dock(&status_bar, Dock::Bottom)?;

    // -------------------------------------------------------------------------
    // 3-Pane Workspace: Left Server Tree | Center Workspace | Right Actions Pane
    // -------------------------------------------------------------------------
    let left_pane = build_left_server_pane(state)?;
    let center_pane = build_center_workspace(state)?;
    let right_pane = build_right_actions_pane(state)?;

    let main_grid = Grid::new()?;
    main_grid.set_column_definitions("235,*,240")?;
    main_grid.set_row_definitions("*")?;
    Grid::set_column(&left_pane, 0)?;
    Grid::set_column(&center_pane, 1)?;
    Grid::set_column(&right_pane, 2)?;
    main_grid.children()?.add(left_pane)?;
    main_grid.children()?.add(center_pane)?;
    main_grid.children()?.add(right_pane)?;

    // Assemble root DockPanel
    let root = DockPanel::new()?;
    let menu_bar_ctrl = scope.native_menu_bar_el().build(&scope)?;
    DockPanel::set_dock(&menu_bar_ctrl, Dock::Top)?;
    root.children()?.add(menu_bar_ctrl)?;
    root.children()?.add(toolbar)?;
    root.children()?.add(error_banner)?;
    root.children()?.add(status_bar)?;
    root.children()?.add(main_grid)?;

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title("Hyper-V Manager")?;
    window.set_width(1440.0)?;
    window.set_height(860.0)?;
    window.set_content(&root)?;
    let native_menu = menu_bar.build(&scope)?;
    scope.set_window_menu(&window, Some(&native_menu))?;
    scope.mount(window)?;

    // Periodic auto-refresh timer respecting `AppPreferences.refresh_interval_secs`
    let interval_secs = u64::from(state.preferences.borrow().refresh_interval_secs.max(15));
    let st_tick = state.clone();
    let tick_tx = scope.channel(move |_: ()| {
        if st_tick.auto_refresh_enabled.get_untracked() && st_tick.busy_message.get_untracked().is_none() {
            st_tick.refresh_selected_server();
        }
    });
    state.backend.runtime().spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        interval.tick().await; // skip initial immediate tick
        loop {
            interval.tick().await;
            if tick_tx.send(()).is_err() {
                break;
            }
        }
    });

    Ok(())
}

fn build_toolbar(state: &AppState) -> Result<Border> {
    let scope = state.scope.clone();
    let strip = StackPanel::new()?;
    strip.set_orientation(Orientation::Horizontal)?;
    strip.set_spacing(4.0)?;

    let add_btn = |svg: &'static str, label: &str, tint: Option<Color>, on_click: Box<dyn FnMut()>| -> Result<()> {
        let btn = make_icon_button(&scope, "toolbar", svg, label, tint, on_click)?;
        strip.children()?.add(btn)?;
        Ok(())
    };

    {
        let st = state.clone();
        add_btn(
            icons::SERVER,
            "Connect to Server...",
            Some(theme::ACCENT),
            Box::new(move || {
                let _ = dialogs::open_connect_server_dialog(&st);
            }),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::PLUS,
            "Quick Create",
            Some(theme::ACCENT),
            Box::new(move || {
                if let Some(srv) = st.active_server_untracked() {
                    let _ = dialogs::open_quick_create_dialog(&st, srv.key, srv.switches);
                }
            }),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::PLUS,
            "New VM",
            Some(theme::ACCENT),
            Box::new(move || {
                if let Some(srv) = st.active_server_untracked() {
                    let _ = dialogs::open_new_vm_wizard(&st, srv.key, srv.switches);
                }
            }),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::REFRESH,
            "Refresh",
            None,
            Box::new(move || st.refresh_selected_server()),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::CONNECT_CONSOLE,
            "Connect",
            Some(theme::ACCENT),
            Box::new(move || launch_console_for_selected(&st)),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::SETTINGS,
            "VM Settings",
            None,
            Box::new(move || {
                if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                    dialogs::open_vm_settings_dialog(&st, srv.key, vm.id);
                }
            }),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::PLAY,
            "Start",
            Some(theme::SUCCESS),
            Box::new(move || st.send_vm_power(MachineAction::Start)),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::POWER,
            "Shut Down",
            None,
            Box::new(move || {
                if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                    st.backend.send(BackendCmd::VmShutDown {
                        server_key: srv.key,
                        vm_id: vm.id,
                        vm_name: vm.name,
                        force: false,
                    });
                }
            }),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::STOP,
            "Turn Off",
            Some(theme::DANGER),
            Box::new(move || {
                confirm_and_power(
                    &st,
                    MachineAction::TurnOff,
                    "Turn Off Virtual Machine",
                    "Are you sure you want to turn off this virtual machine? Unsaved data may be lost.",
                )
            }),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::SAVE,
            "Save",
            None,
            Box::new(move || st.send_vm_power(MachineAction::Save)),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::PAUSE,
            "Pause",
            Some(theme::WARNING),
            Box::new(move || st.send_vm_power(MachineAction::Pause)),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::CHECKPOINT,
            "Checkpoint",
            None,
            Box::new(move || {
                if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                    st.backend.send(BackendCmd::CreateCheckpoint {
                        server_key: srv.key,
                        vm_id: vm.id,
                        vm_name: vm.name,
                        name: None,
                    });
                }
            }),
        )?;
    }
    {
        let st = state.clone();
        add_btn(
            icons::SWITCH,
            "Switches",
            None,
            Box::new(move || {
                if let Some(srv) = st.active_server_untracked() {
                    dialogs::open_switch_manager_dialog(&st, srv.key);
                }
            }),
        )?;
    }
    {
        let st = state.clone();
        add_btn(icons::THEME, "Theme", None, Box::new(move || st.cycle_theme()))?;
    }

    let border = Border::new()?;
    border.classes()?.add("toolbar-strip")?;
    border.set_child(&strip)?;
    Ok(border)
}

fn build_left_server_pane(state: &AppState) -> Result<Border> {
    let scope = state.scope.clone();
    let dock = DockPanel::new()?;

    let header = pane_header("Hyper-V Manager")?;
    DockPanel::set_dock(&header, Dock::Top)?;

    let list_panel = StackPanel::new()?;
    list_panel.set_orientation(Orientation::Vertical)?;
    list_panel.set_margin(Thickness::uniform(6.0))?;
    list_panel.set_spacing(2.0)?;

    let st = state.clone();
    let list_ref = list_panel.clone();
    let _ = scope.effect(move || {
        let servers = st.servers.get();
        let selected = st.selected_server_key.get();
        let Ok(children) = list_ref.children() else {
            return Ok(());
        };
        let _ = children.clear();

        if servers.is_empty() {
            if let Ok(empty) = TextBlock::new() {
                let _ = empty.classes().and_then(|c| c.add("muted"));
                let _ = empty.set_margin(Thickness::uniform(8.0));
                let _ = empty.set_text("No servers configured.\nClick \"Connect to Server...\" to add a Hyper-V host.");
                let _ = empty.set_text_wrapping(rustolonia::TextWrapping::Wrap);
                let _ = children.add(empty);
            }
            return Ok(());
        }

        for entry in servers {
            let is_selected = selected.as_deref() == Some(entry.key.as_str());
            let Ok(btn) = Button::new() else {
                continue;
            };
            let _ = btn
                .classes()?
                .add(if is_selected { "nav-item-selected" } else { "nav-item" });
            let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
            let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);

            if let Ok(row) = StackPanel::new() {
                let _ = row.set_orientation(Orientation::Vertical);
                let _ = row.set_spacing(2.0);

                if let Ok(top) = StackPanel::new() {
                    let _ = top.set_orientation(Orientation::Horizontal);
                    let _ = top.set_spacing(6.0);
                    let tint = match &entry.status {
                        ServerStatus::Connected { .. } => Some(theme::SUCCESS),
                        ServerStatus::Connecting => Some(theme::WARNING),
                        ServerStatus::Error(_) => Some(theme::DANGER),
                        ServerStatus::Disconnected => Some(theme::MUTED),
                    };
                    if let Ok(ic) = icons::icon_el(icons::SERVER, 14.0, tint).build(&st.scope) {
                        let _ = top.children().and_then(|c| c.add(ic));
                    }
                    if let Ok(lbl) = TextBlock::new() {
                        let _ = lbl.set_text(entry.config.label());
                        let _ = lbl.set_font_weight(if is_selected {
                            FontWeight::DemiBold
                        } else {
                            FontWeight::Normal
                        });
                        let _ = top.children().and_then(|c| c.add(lbl));
                    }
                    let _ = row.children().and_then(|c| c.add(top));
                }

                if let Ok(sub) = TextBlock::new() {
                    let _ = sub.classes()?.add("muted");
                    let _ = sub.set_margin(Thickness::new(20.0, 0.0, 0.0, 0.0));
                    let status_str = match &entry.status {
                        ServerStatus::Connected { transport } => {
                            let running = entry.vms.iter().filter(|v| v.state.is_running()).count();
                            format!("{transport} • {} VMs ({running} running)", entry.vms.len())
                        }
                        ServerStatus::Connecting => "Connecting...".to_owned(),
                        ServerStatus::Disconnected => "Disconnected".to_owned(),
                        ServerStatus::Error(_) => "Connection error".to_owned(),
                    };
                    let _ = sub.set_text(&status_str);
                    let _ = row.children().and_then(|c| c.add(sub));
                }

                let _ = btn.set_content(&row);
            }

            let st_click = st.clone();
            let key = entry.key.clone();
            let _ = btn.on_click(&st.scope, move |_| {
                st_click.selected_server_key.set(Some(key.clone()));
                st_click.clear_vm_selection();
            });
            if let Ok(ctx) = build_server_context_menu(&st, &entry) {
                let _ = btn.set_context_menu(Some(&ctx));
            }
            let _ = children.add(btn);
        }
        Ok(())
    });

    let scroller = ScrollViewer::new()?;
    scroller.set_content(&list_panel)?;

    dock.children()?.add(header)?;
    dock.children()?.add(scroller)?;

    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&dock)?;
    Ok(border)
}

fn build_center_workspace(state: &AppState) -> Result<Grid> {
    let grid = Grid::new()?;
    grid.set_column_definitions("*")?;
    grid.set_row_definitions("2*,1*,220")?;

    let vms_pane = build_vm_list_pane(state)?;
    let checkpoints_pane = build_checkpoints_pane(state)?;
    let details_pane = build_details_pane(state)?;

    Grid::set_row(&vms_pane, 0)?;
    Grid::set_row(&checkpoints_pane, 1)?;
    Grid::set_row(&details_pane, 2)?;

    grid.children()?.add(vms_pane)?;
    grid.children()?.add(checkpoints_pane)?;
    grid.children()?.add(details_pane)?;
    Ok(grid)
}

fn build_vm_list_pane(state: &AppState) -> Result<Border> {
    let scope = state.scope.clone();
    let dock = DockPanel::new()?;

    // Header bar with search box & Columns button
    let header_dock = DockPanel::new()?;
    let hdr_right = StackPanel::new()?;
    hdr_right.set_orientation(Orientation::Horizontal)?;
    hdr_right.set_spacing(6.0)?;
    DockPanel::set_dock(&hdr_right, Dock::Right)?;

    let cols_btn = Button::new()?;
    cols_btn.classes()?.add("toolbar")?;
    cols_btn.set_content("Columns...")?;
    {
        let st = state.clone();
        cols_btn.on_click(&scope, move |_| {
            let _ = dialogs::open_columns_dialog(&st);
        })?;
    }

    let search = TextBox::new()?;
    search.set_placeholder_text("Filter virtual machines...")?;
    search.set_width(210.0)?;
    {
        let st = state.clone();
        let search_ref = search.clone();
        search.on_text_changed(&scope, move |_| {
            let txt = search_ref.text().ok().flatten().unwrap_or_default();
            st.filter_text.set(txt);
        })?;
    }

    hdr_right.children()?.add(search)?;
    hdr_right.children()?.add(cols_btn)?;

    let title = TextBlock::new()?;
    title.classes()?.add("pane-title")?;
    title.set_vertical_alignment(VerticalAlignment::Center)?;
    title.set_text("Virtual Machines")?;
    header_dock.children()?.add(hdr_right)?;
    header_dock.children()?.add(title)?;

    let header_border = Border::new()?;
    header_border.classes()?.add("pane-header")?;
    header_border.set_child(&header_dock)?;
    DockPanel::set_dock(&header_border, Dock::Top)?;

    // Reactive Column Header Row (clickable to sort, tracks Add/Remove Columns)
    let col_header_host = Border::new()?;
    col_header_host.set_border_brush(rustolonia::color!("#80808022"))?;
    col_header_host.set_border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0))?;
    DockPanel::set_dock(&col_header_host, Dock::Top)?;

    {
        let st = state.clone();
        let host_ref = col_header_host.clone();
        let _ = scope.effect(move || {
            let cols = active_column_defs(&st.visible_columns.get());
            let defs = col_definitions_str(&cols);
            let Ok(grid) = Grid::new() else {
                return Ok(());
            };
            let _ = grid.set_column_definitions(&defs);
            let _ = grid.set_margin(Thickness::symmetric(10.0, 4.0));
            for (idx, col) in cols.iter().enumerate() {
                if let Ok(btn) = Button::new() {
                    let _ = btn.classes().and_then(|c| c.add("toolbar"));
                    let _ = btn.set_padding(Thickness::symmetric(4.0, 2.0));
                    let _ = btn.set_horizontal_alignment(HorizontalAlignment::Left);
                    if let Ok(tb) = TextBlock::new() {
                        let _ = tb.classes().and_then(|c| c.add("col-header"));
                        let _ = tb.set_text(col.label);
                        let _ = btn.set_content(&tb);
                    }
                    let _ = Grid::set_column(&btn, idx as i32);
                    let st_c = st.clone();
                    let sort_kind = col.sort;
                    let _ = btn.on_click(&st.scope, move |_| st_c.toggle_sort(sort_kind));
                    let _ = grid.children().and_then(|c| c.add(btn));
                }
            }
            let _ = host_ref.set_child(&grid);
            Ok(())
        });
    }

    // Reactive VM rows container (with double-click-to-connect detection)
    let rows_panel = StackPanel::new()?;
    rows_panel.set_orientation(Orientation::Vertical)?;
    rows_panel.set_spacing(1.0)?;
    rows_panel.set_margin(Thickness::symmetric(4.0, 2.0))?;

    let last_click: Rc<RefCell<Option<(String, Instant)>>> = Rc::new(RefCell::new(None));
    let st = state.clone();
    let rows_ref = rows_panel.clone();
    let _ = scope.effect(move || {
        let vms = st.visible_vms();
        let selected_id = st.selected_vm_id.get();
        let cols = active_column_defs(&st.visible_columns.get());
        let defs = col_definitions_str(&cols);
        let Ok(children) = rows_ref.children() else {
            return Ok(());
        };
        let _ = children.clear();

        if vms.is_empty() {
            if let Ok(empty) = TextBlock::new() {
                let _ = empty.classes().and_then(|c| c.add("muted"));
                let _ = empty.set_margin(Thickness::uniform(14.0));
                let _ = empty.set_text("No virtual machines to display.");
                let _ = children.add(empty);
            }
            return Ok(());
        }

        for vm in vms {
            let is_selected = selected_id.as_deref() == Some(vm.id.as_str());
            if let Ok(row_btn) = build_vm_row(&st, &vm, is_selected, &cols, &defs, &last_click) {
                let _ = children.add(row_btn);
            }
        }
        Ok(())
    });

    let scroller = ScrollViewer::new()?;
    scroller.set_content(&rows_panel)?;

    dock.children()?.add(header_border)?;
    dock.children()?.add(col_header_host)?;
    dock.children()?.add(scroller)?;

    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&dock)?;
    Ok(border)
}

#[derive(Clone, Copy)]
struct VmColumnDef {
    key: &'static str,
    label: &'static str,
    width: &'static str,
    sort: SortColumn,
}

fn active_column_defs(visible_keys: &[String]) -> Vec<VmColumnDef> {
    const ALL: [VmColumnDef; 11] = [
        VmColumnDef {
            key: "Name",
            label: "Name",
            width: "2.3*",
            sort: SortColumn::Name,
        },
        VmColumnDef {
            key: "State",
            label: "State",
            width: "1.1*",
            sort: SortColumn::State,
        },
        VmColumnDef {
            key: "CpuUsage",
            label: "CPU",
            width: "0.75*",
            sort: SortColumn::CpuUsage,
        },
        VmColumnDef {
            key: "AssignedMemory",
            label: "Memory",
            width: "1.05*",
            sort: SortColumn::AssignedMemory,
        },
        VmColumnDef {
            key: "Uptime",
            label: "Uptime",
            width: "1.1*",
            sort: SortColumn::Uptime,
        },
        VmColumnDef {
            key: "Status",
            label: "Status",
            width: "1.4*",
            sort: SortColumn::Status,
        },
        VmColumnDef {
            key: "ConfigurationVersion",
            label: "Ver.",
            width: "0.7*",
            sort: SortColumn::Version,
        },
        VmColumnDef {
            key: "Generation",
            label: "Gen.",
            width: "0.6*",
            sort: SortColumn::Generation,
        },
        VmColumnDef {
            key: "ReplicationHealth",
            label: "Replication",
            width: "1.1*",
            sort: SortColumn::ReplicationHealth,
        },
        VmColumnDef {
            key: "GuestOs",
            label: "Guest OS",
            width: "1.6*",
            sort: SortColumn::GuestOs,
        },
        VmColumnDef {
            key: "IpAddresses",
            label: "IP Addresses",
            width: "1.4*",
            sort: SortColumn::IpAddresses,
        },
    ];
    let mut out: Vec<VmColumnDef> = ALL
        .iter()
        .copied()
        .filter(|c| c.key == "Name" || visible_keys.iter().any(|k| k == c.key))
        .collect();
    if out.is_empty() {
        out.push(ALL[0]);
    }
    out
}

fn col_definitions_str(cols: &[VmColumnDef]) -> String {
    cols.iter().map(|c| c.width).collect::<Vec<_>>().join(",")
}

fn build_vm_row(
    state: &AppState,
    vm: &VmSummary,
    is_selected: bool,
    cols: &[VmColumnDef],
    col_defs: &str,
    last_click: &Rc<RefCell<Option<(String, Instant)>>>,
) -> Result<Button> {
    let scope = &state.scope;
    let btn = Button::new()?;
    btn.classes()?
        .add(if is_selected { "vm-row-selected" } else { "vm-row" })?;
    btn.set_horizontal_alignment(HorizontalAlignment::Stretch)?;
    btn.set_horizontal_content_alignment(HorizontalAlignment::Stretch)?;

    let grid = Grid::new()?;
    grid.set_column_definitions(col_defs)?;
    let icon_tint = state_color(vm.state);

    for (idx, col) in cols.iter().enumerate() {
        let col_idx = idx as i32;
        match col.key {
            "Name" => {
                let name_row = StackPanel::new()?;
                name_row.set_orientation(Orientation::Horizontal)?;
                name_row.set_spacing(6.0)?;
                name_row
                    .children()?
                    .add(icons::icon_el(icons::VM, 14.0, Some(icon_tint)).build(scope)?)?;
                let name_tb = TextBlock::new()?;
                name_tb.set_text(&vm.name)?;
                name_tb.set_vertical_alignment(VerticalAlignment::Center)?;
                if is_selected {
                    name_tb.set_font_weight(FontWeight::DemiBold)?;
                }
                name_row.children()?.add(name_tb)?;
                Grid::set_column(&name_row, col_idx)?;
                grid.children()?.add(name_row)?;
            }
            "State" => {
                let pill = Border::new()?;
                pill.classes()?.add(state_pill_class(vm.state))?;
                pill.set_horizontal_alignment(HorizontalAlignment::Left)?;
                pill.set_vertical_alignment(VerticalAlignment::Center)?;
                let state_tb = TextBlock::new()?;
                state_tb.set_text(vm.state.label())?;
                state_tb.set_font_size(11.5)?;
                state_tb.set_foreground(icon_tint)?;
                pill.set_child(&state_tb)?;
                Grid::set_column(&pill, col_idx)?;
                grid.children()?.add(pill)?;
            }
            "CpuUsage" => {
                let tb = cell_text(&if vm.state.is_running() {
                    format!("{}%", vm.cpu_usage)
                } else {
                    String::new()
                })?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            "AssignedMemory" => {
                let tb = cell_text(&format_memory_mb(vm.assigned_memory_mb))?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            "Uptime" => {
                let tb = cell_text(&format_uptime(vm.uptime))?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            "Status" => {
                let tb = cell_text(&vm.status)?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            "ConfigurationVersion" => {
                let tb = cell_text(&vm.configuration_version)?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            "Generation" => {
                let tb = cell_text(&format!("Gen {}", vm.generation))?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            "ReplicationHealth" => {
                let tb = cell_text(&vm.replication_health)?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            "GuestOs" => {
                let tb = cell_text(&vm.guest_os)?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            "IpAddresses" => {
                let ips = vm
                    .ip_addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let tb = cell_text(&ips)?;
                Grid::set_column(&tb, col_idx)?;
                grid.children()?.add(tb)?;
            }
            _ => {}
        }
    }

    btn.set_content(&grid)?;

    let st_click = state.clone();
    let vm_id = vm.id.clone();
    let lc = Rc::clone(last_click);
    btn.on_click(scope, move |_| {
        let now = Instant::now();
        let is_double = lc
            .borrow()
            .as_ref()
            .is_some_and(|(prev_id, t)| prev_id == &vm_id && now.duration_since(*t).as_millis() <= 450);
        if is_double {
            *lc.borrow_mut() = None;
            st_click.select_vm(Some(vm_id.clone()));
            launch_console_for_selected(&st_click);
        } else {
            *lc.borrow_mut() = Some((vm_id.clone(), now));
            st_click.select_vm(Some(vm_id.clone()));
        }
    })?;
    if let Ok(ctx) = build_vm_context_menu(state, vm) {
        let _ = btn.set_context_menu(Some(&ctx));
    }
    Ok(btn)
}

fn build_checkpoints_pane(state: &AppState) -> Result<Border> {
    let scope = state.scope.clone();
    let dock = DockPanel::new()?;

    let header = pane_header("Checkpoints")?;
    DockPanel::set_dock(&header, Dock::Top)?;

    let tree_panel = StackPanel::new()?;
    tree_panel.set_orientation(Orientation::Vertical)?;
    tree_panel.set_margin(Thickness::uniform(6.0))?;
    tree_panel.set_spacing(2.0)?;

    let st = state.clone();
    let panel_ref = tree_panel.clone();
    let _ = scope.effect(move || {
        let cps = st.checkpoints.get();
        let selected_cp = st.selected_checkpoint_id.get();
        let selected_vm = st.active_vm();
        let Ok(children) = panel_ref.children() else {
            return Ok(());
        };
        let _ = children.clear();

        if selected_vm.is_none() {
            if let Ok(lbl) = TextBlock::new() {
                let _ = lbl.classes().and_then(|c| c.add("muted"));
                let _ = lbl.set_margin(Thickness::uniform(8.0));
                let _ = lbl.set_text("Select a virtual machine to view its checkpoints.");
                let _ = children.add(lbl);
            }
            return Ok(());
        }

        if cps.is_empty() {
            if let Ok(lbl) = TextBlock::new() {
                let _ = lbl.classes().and_then(|c| c.add("muted"));
                let _ = lbl.set_margin(Thickness::uniform(8.0));
                let _ = lbl.set_text("This virtual machine has no checkpoints.");
                let _ = children.add(lbl);
            }
            return Ok(());
        }

        for cp in cps {
            let is_sel = selected_cp.as_deref() == Some(cp.id.as_str());
            let Ok(btn) = Button::new() else {
                continue;
            };
            let _ = btn.classes()?.add(if is_sel { "vm-row-selected" } else { "vm-row" });
            let _ = btn.set_horizontal_alignment(HorizontalAlignment::Stretch);
            let _ = btn.set_horizontal_content_alignment(HorizontalAlignment::Left);

            if let Ok(row) = StackPanel::new() {
                let _ = row.set_orientation(Orientation::Horizontal);
                let _ = row.set_spacing(6.0);
                let _ = row.set_margin(Thickness::new((cp.depth as f64) * 18.0, 0.0, 0.0, 0.0));
                let tint = if cp.is_current { theme::SUCCESS } else { theme::ACCENT };
                if let Ok(ic) = icons::icon_el(icons::CHECKPOINT, 13.0, Some(tint)).build(&st.scope) {
                    let _ = row.children().and_then(|c| c.add(ic));
                }
                if let Ok(lbl) = TextBlock::new() {
                    let suffix = if cp.is_current { "  [Now]" } else { "" };
                    let _ = lbl.set_text(format!("{}{suffix}  —  {}", cp.name, cp.creation_time));
                    let _ = row.children().and_then(|c| c.add(lbl));
                }
                let _ = btn.set_content(&row);
            }

            let st_click = st.clone();
            let cp_id = cp.id.clone();
            let _ = btn.on_click(&st.scope, move |_| {
                st_click.selected_checkpoint_id.set(Some(cp_id.clone()));
            });
            if let Ok(ctx) = build_checkpoint_context_menu(&st, &cp) {
                let _ = btn.set_context_menu(Some(&ctx));
            }
            let _ = children.add(btn);
        }
        Ok(())
    });

    let scroller = ScrollViewer::new()?;
    scroller.set_content(&tree_panel)?;

    dock.children()?.add(header)?;
    dock.children()?.add(scroller)?;

    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&dock)?;
    Ok(border)
}

fn build_details_pane(state: &AppState) -> Result<Border> {
    let scope = state.scope.clone();
    let tabs = TabControl::new()?;

    // --- Tab 1: Summary (Live Screen Thumbnail + Metadata) ---
    let summary_tab = TabItem::new()?;
    summary_tab.set_header("Summary")?;

    let summary_grid = Grid::new()?;
    summary_grid.set_column_definitions("186,*")?;
    summary_grid.set_margin(Thickness::uniform(10.0))?;

    // Live VM screen thumbnail PixelSurface
    let thumb_surface: Rc<RefCell<Option<PixelSurface>>> = Rc::new(RefCell::new(None));
    let surface = scope.create_display_surface()?;
    let _ = surface.set_desired_size(166.0, 124.0);
    let _ = surface.set_background(Some(0xFF18181C));
    let _ = surface.place_layer(0, Placement::Fill, Interpolation::High, 1.0);
    let blank_thumb: Vec<u8> = [24u8, 24, 28, 255].repeat(160 * 120);
    let _ = surface.set_layer_pixels(0, 160, 120, PixelFormat::Rgba8, &blank_thumb);
    *thumb_surface.borrow_mut() = Some(surface.clone());

    let thumb_box = Border::new()?;
    thumb_box.set_width(168.0)?;
    thumb_box.set_height(126.0)?;
    thumb_box.set_border_brush(rustolonia::color!("#80808044"))?;
    thumb_box.set_border_thickness(Thickness::uniform(1.0))?;
    thumb_box.set_corner_radius(rustolonia::CornerRadius::uniform(4.0))?;
    thumb_box.set_vertical_alignment(VerticalAlignment::Top)?;
    thumb_box.set_horizontal_alignment(HorizontalAlignment::Left)?;
    thumb_box.set_child(surface.control())?;
    Grid::set_column(&thumb_box, 0)?;

    let summary_info = StackPanel::new()?;
    summary_info.set_orientation(Orientation::Vertical)?;
    summary_info.set_spacing(4.0)?;
    Grid::set_column(&summary_info, 1)?;

    {
        let st = state.clone();
        let surf_ref = thumb_surface;
        let info_panel = summary_info.clone();
        let _ = scope.effect(move || {
            let vm = st.active_vm();
            let thumb = st.vm_thumbnail.get();
            if let Some(s) = surf_ref.borrow().as_ref() {
                if let Some(t) = thumb {
                    let _ = s.set_layer_pixels(0, u32::from(t.width), u32::from(t.height), PixelFormat::Rgba8, &t.rgba);
                } else {
                    let blank: Vec<u8> = [24u8, 24, 28, 255].repeat(160 * 120);
                    let _ = s.set_layer_pixels(0, 160, 120, PixelFormat::Rgba8, &blank);
                }
            }

            let Ok(children) = info_panel.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let Some(vm) = vm else {
                if let Ok(lbl) = TextBlock::new() {
                    let _ = lbl.classes().and_then(|c| c.add("muted"));
                    let _ = lbl.set_text("Select a virtual machine to inspect its summary and live preview.");
                    let _ = children.add(lbl);
                }
                return Ok(());
            };
            let ips = if vm.ip_addresses.is_empty() {
                "—".to_owned()
            } else {
                vm.ip_addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let rows = [
                ("Name:", vm.name.clone()),
                (
                    "State / Generation:",
                    format!(
                        "{}  •  Generation {}  •  Config v{}",
                        vm.state.label(),
                        vm.generation,
                        vm.configuration_version
                    ),
                ),
                (
                    "Guest OS:",
                    if vm.guest_os.is_empty() {
                        "—".to_owned()
                    } else {
                        vm.guest_os.clone()
                    },
                ),
                ("IP Addresses:", ips),
                (
                    "Heartbeat / Created:",
                    format!(
                        "{}  •  {}",
                        if vm.heartbeat.is_empty() { "—" } else { &vm.heartbeat },
                        vm.creation_time
                    ),
                ),
                (
                    "Notes:",
                    if vm.notes.is_empty() {
                        "—".to_owned()
                    } else {
                        vm.notes
                    },
                ),
            ];
            for (k, v) in rows {
                let _ = add_kv_row(&children, k, &v);
            }
            Ok(())
        });
    }

    summary_grid.children()?.add(thumb_box)?;
    summary_grid.children()?.add(summary_info)?;
    summary_tab.set_content(&summary_grid)?;

    // --- Tab 2: Memory ---
    let mem_tab = TabItem::new()?;
    mem_tab.set_header("Memory")?;
    let mem_panel = StackPanel::new()?;
    mem_panel.set_orientation(Orientation::Vertical)?;
    mem_panel.set_margin(Thickness::uniform(10.0))?;
    mem_panel.set_spacing(5.0)?;
    {
        let st = state.clone();
        let panel = mem_panel.clone();
        let _ = scope.effect(move || {
            let mem = st.vm_memory.get();
            let Ok(children) = panel.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let Some(m) = mem else {
                let _ = add_muted(&children, "Select a virtual machine to view memory metrics.");
                return Ok(());
            };
            let _ = add_kv_row(&children, "Assigned Memory:", &format!("{} MB", m.assigned_mb));
            let _ = add_kv_row(&children, "Startup RAM:", &format!("{} MB", m.startup_mb));
            let _ = add_kv_row(
                &children,
                "Dynamic Memory:",
                if m.dynamic_memory_enabled {
                    "Enabled"
                } else {
                    "Disabled (Static)"
                },
            );
            if m.dynamic_memory_enabled {
                let _ = add_kv_row(
                    &children,
                    "Min / Max RAM:",
                    &format!("{} MB  /  {} MB", m.minimum_mb, m.maximum_mb),
                );
                let _ = add_kv_row(
                    &children,
                    "Buffer / Weight:",
                    &format!("{}%  •  Weight {}", m.buffer_percent, m.weight),
                );
            }
            let _ = add_kv_row(&children, "Memory Status:", &m.status);
            Ok(())
        });
    }
    mem_tab.set_content(&mem_panel)?;

    // --- Tab 3: Networking ---
    let net_tab = TabItem::new()?;
    net_tab.set_header("Networking")?;
    let net_panel = StackPanel::new()?;
    net_panel.set_orientation(Orientation::Vertical)?;
    net_panel.set_margin(Thickness::uniform(10.0))?;
    net_panel.set_spacing(6.0)?;
    {
        let st = state.clone();
        let panel = net_panel.clone();
        let _ = scope.effect(move || {
            let adapters = st.vm_adapters.get();
            let Ok(children) = panel.children() else {
                return Ok(());
            };
            let _ = children.clear();
            if adapters.is_empty() {
                let _ = add_muted(&children, "No network adapters or no virtual machine selected.");
                return Ok(());
            }
            for nic in adapters {
                let vlan = nic
                    .vlan_id
                    .map(|id| format!("VLAN {id}"))
                    .unwrap_or_else(|| "No VLAN".to_owned());
                let ips = if nic.ip_addresses.is_empty() {
                    "—".to_owned()
                } else {
                    nic.ip_addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let summary = format!(
                    "Switch: {}  |  MAC: {}  |  {}  |  IP: {}",
                    nic.switch_name, nic.mac_address, vlan, ips
                );
                let _ = add_kv_row(&children, &format!("{}:", nic.name), &summary);
            }
            Ok(())
        });
    }
    let net_scroll = ScrollViewer::new()?;
    net_scroll.set_content(&net_panel)?;
    net_tab.set_content(&net_scroll)?;

    // --- Tab 4: Replication ---
    let repl_tab = TabItem::new()?;
    repl_tab.set_header("Replication")?;
    let repl_panel = StackPanel::new()?;
    repl_panel.set_orientation(Orientation::Vertical)?;
    repl_panel.set_margin(Thickness::uniform(10.0))?;
    repl_panel.set_spacing(5.0)?;
    {
        let st = state.clone();
        let panel = repl_panel.clone();
        let _ = scope.effect(move || {
            let repl = st.vm_replication.get();
            let Ok(children) = panel.children() else {
                return Ok(());
            };
            let _ = children.clear();
            let Some(r) = repl else {
                let _ = add_muted(&children, "Select a virtual machine to view replication status.");
                return Ok(());
            };
            if !r.enabled {
                let _ = add_muted(&children, "Replication is not enabled for this virtual machine.");
                return Ok(());
            }
            let _ = add_kv_row(&children, "Mode:", &r.mode);
            let _ = add_kv_row(&children, "State:", &r.state);
            let _ = add_kv_row(&children, "Health:", &r.health);
            let _ = add_kv_row(
                &children,
                "Primary / Replica:",
                &format!("{} → {}", r.primary_server, r.replica_server),
            );
            let _ = add_kv_row(&children, "Last Replication:", &r.last_replication_time);
            Ok(())
        });
    }
    repl_tab.set_content(&repl_panel)?;

    tabs.items()?.add(summary_tab)?;
    tabs.items()?.add(mem_tab)?;
    tabs.items()?.add(net_tab)?;
    tabs.items()?.add(repl_tab)?;

    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&tabs)?;
    Ok(border)
}

fn build_right_actions_pane(state: &AppState) -> Result<Border> {
    let scope = state.scope.clone();
    let dock = DockPanel::new()?;

    let header = pane_header("Actions")?;
    DockPanel::set_dock(&header, Dock::Top)?;

    let actions_panel = StackPanel::new()?;
    actions_panel.set_orientation(Orientation::Vertical)?;
    actions_panel.set_margin(Thickness::uniform(8.0))?;
    actions_panel.set_spacing(3.0)?;

    let st = state.clone();
    let panel_ref = actions_panel.clone();
    let _ = scope.effect(move || {
        let server = st.active_server();
        let vm = st.active_vm();
        let selected_cp_id = st.selected_checkpoint_id.get();
        let cps = st.checkpoints.get();

        let Ok(children) = panel_ref.children() else {
            return Ok(());
        };
        let _ = children.clear();

        // --- Server Actions ---
        let host_label = server
            .as_ref()
            .map(|s| s.config.label().to_owned())
            .unwrap_or_else(|| "Hyper-V Server".to_owned());
        let _ = add_section_heading(&children, &host_label);

        {
            let st_c = st.clone();
            let _ = add_action_btn(
                &st.scope,
                &children,
                icons::SERVER,
                "Connect to Server...",
                Some(theme::ACCENT),
                move || {
                    let _ = dialogs::open_connect_server_dialog(&st_c);
                },
            );
        }

        if let Some(srv) = &server {
            let is_connected = matches!(srv.status, ServerStatus::Connected { .. });
            let sk = srv.key.clone();

            {
                let st_r = st.clone();
                let _ = add_action_btn(&st.scope, &children, icons::REFRESH, "Refresh", None, move || {
                    st_r.refresh_selected_server();
                });
            }

            if is_connected {
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let sw_n = srv.switches.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::PLUS,
                        "Quick Create...",
                        Some(theme::ACCENT),
                        move || {
                            let _ = dialogs::open_quick_create_dialog(&st_n, sk_n.clone(), sw_n.clone());
                        },
                    );
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let sw_n = srv.switches.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::PLUS,
                        "New Virtual Machine...",
                        Some(theme::ACCENT),
                        move || {
                            let _ = dialogs::open_new_vm_wizard(&st_n, sk_n.clone(), sw_n.clone());
                        },
                    );
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let _ = add_action_btn(&st.scope, &children, icons::DISK, "New Hard Disk...", None, move || {
                        let _ = dialogs::open_new_vhd_wizard(&st_n, sk_n.clone());
                    });
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::DISK,
                        "New Floppy Disk...",
                        None,
                        move || {
                            let _ = dialogs::open_new_floppy_dialog(&st_n, sk_n.clone());
                        },
                    );
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::IMPORT,
                        "Import Virtual Machine...",
                        None,
                        move || {
                            let _ = dialogs::open_import_vm_wizard(&st_n, sk_n.clone());
                        },
                    );
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::SETTINGS,
                        "Hyper-V Settings...",
                        None,
                        move || {
                            dialogs::open_host_settings_dialog(&st_n, sk_n.clone());
                        },
                    );
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::SWITCH,
                        "Virtual Switch Manager...",
                        None,
                        move || {
                            dialogs::open_switch_manager_dialog(&st_n, sk_n.clone());
                        },
                    );
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::SAN,
                        "Virtual SAN Manager...",
                        None,
                        move || {
                            dialogs::open_san_manager_dialog(&st_n, sk_n.clone());
                        },
                    );
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let _ = add_action_btn(&st.scope, &children, icons::DISK, "Edit Disk...", None, move || {
                        let _ = dialogs::open_edit_vhd_wizard(&st_n, sk_n.clone());
                    });
                }
                {
                    let st_n = st.clone();
                    let sk_n = sk.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::INSPECT,
                        "Inspect Disk...",
                        None,
                        move || {
                            let _ = dialogs::open_inspect_vhd_dialog(&st_n, sk_n.clone());
                        },
                    );
                }
                {
                    let st_j = st.clone();
                    let sk_j = sk.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::REFRESH,
                        "Active Jobs...",
                        None,
                        move || {
                            dialogs::open_jobs_dialog(&st_j, sk_j.clone());
                        },
                    );
                }
                {
                    let st_e = st.clone();
                    let sk_e = sk.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::INSPECT,
                        "Hyper-V Event Logs...",
                        None,
                        move || {
                            dialogs::open_events_dialog(&st_e, sk_e.clone());
                        },
                    );
                }
                let vmms_running = srv.host_info.as_ref().is_none_or(|h| h.vmms_running);
                let st_svc = st.clone();
                let sk_svc = sk.clone();
                let label = if vmms_running { "Stop Service" } else { "Start Service" };
                let _ = add_action_btn(&st.scope, &children, icons::POWER, label, None, move || {
                    st_svc.backend.send(BackendCmd::SetVmmsRunning {
                        server_key: sk_svc.clone(),
                        start: !vmms_running,
                    });
                });
            }

            {
                let st_rm = st.clone();
                let sk_rm = sk;
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::DELETE,
                    "Remove Server",
                    Some(theme::DANGER),
                    move || {
                        st_rm.remove_server(&sk_rm);
                    },
                );
            }
        }

        // --- Selected VM Actions ---
        if let (Some(srv), Some(vm)) = (&server, &vm) {
            let _ = add_section_heading(&children, &vm.name);

            {
                let st_c = st.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::CONNECT_CONSOLE,
                    "Connect...",
                    Some(theme::ACCENT),
                    move || {
                        launch_console_for_selected(&st_c);
                    },
                );
            }
            {
                let st_s = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let _ = add_action_btn(&st.scope, &children, icons::SETTINGS, "Settings...", None, move || {
                    dialogs::open_vm_settings_dialog(&st_s, sk.clone(), vid.clone());
                });
            }

            if vm.state.can_start() {
                let st_a = st.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::PLAY,
                    "Start",
                    Some(theme::SUCCESS),
                    move || {
                        st_a.send_vm_power(MachineAction::Start);
                    },
                );
            }
            if vm.state.can_resume() {
                let st_a = st.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::PLAY,
                    "Resume",
                    Some(theme::SUCCESS),
                    move || {
                        st_a.send_vm_power(MachineAction::Start);
                    },
                );
            }
            if vm.state.can_shut_down() {
                let st_a = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(&st.scope, &children, icons::POWER, "Shut Down...", None, move || {
                    let st_ok = st_a.clone();
                    let sk = sk.clone();
                    let vid = vid.clone();
                    let vname = vname.clone();
                    let _ = dialogs::open_confirm_dialog(
                        &st_a,
                        "Shut Down Virtual Machine",
                        &format!("Send a graceful OS shutdown request to '{vname}'?"),
                        "Shut Down",
                        false,
                        move || {
                            st_ok.backend.send(BackendCmd::VmShutDown {
                                server_key: sk.clone(),
                                vm_id: vid.clone(),
                                vm_name: vname.clone(),
                                force: false,
                            });
                        },
                    );
                });
            }
            if vm.state.can_turn_off() {
                let st_a = st.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::STOP,
                    "Turn Off...",
                    Some(theme::DANGER),
                    move || {
                        confirm_and_power(
                            &st_a,
                            MachineAction::TurnOff,
                            "Turn Off Virtual Machine",
                            "Cutting power may cause unsaved data loss. Continue?",
                        );
                    },
                );
            }
            if vm.state.can_save() {
                let st_a = st.clone();
                let _ = add_action_btn(&st.scope, &children, icons::SAVE, "Save", None, move || {
                    st_a.send_vm_power(MachineAction::Save);
                });
            }
            if vm.state.can_pause() {
                let st_a = st.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::PAUSE,
                    "Pause",
                    Some(theme::WARNING),
                    move || {
                        st_a.send_vm_power(MachineAction::Pause);
                    },
                );
            }
            if vm.state.can_reset() {
                let st_a = st.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::RESET,
                    "Reset...",
                    Some(theme::WARNING),
                    move || {
                        confirm_and_power(
                            &st_a,
                            MachineAction::Reset,
                            "Reset Virtual Machine",
                            "Hard-resetting the virtual machine may cause unsaved data loss. Continue?",
                        );
                    },
                );
            }
            {
                let st_cp = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(&st.scope, &children, icons::CHECKPOINT, "Checkpoint", None, move || {
                    st_cp.backend.send(BackendCmd::CreateCheckpoint {
                        server_key: sk.clone(),
                        vm_id: vid.clone(),
                        vm_name: vname.clone(),
                        name: None,
                    });
                });
            }
            if cps.iter().any(|c| c.is_current) {
                let st_rev = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::REVERT,
                    "Revert...",
                    Some(theme::WARNING),
                    move || {
                        let st_ok = st_rev.clone();
                        let sk = sk.clone();
                        let vid = vid.clone();
                        let vname = vname.clone();
                        let _ = dialogs::open_confirm_dialog(
                            &st_rev,
                            "Revert Virtual Machine",
                            &format!("Revert '{vname}' to its previous checkpoint? Current state will be lost."),
                            "Revert",
                            true,
                            move || {
                                st_ok.backend.send(BackendCmd::RevertCurrentCheckpoint {
                                    server_key: sk.clone(),
                                    vm_id: vid.clone(),
                                    vm_name: vname.clone(),
                                });
                            },
                        );
                    },
                );
            }
            if vm.state.can_shut_down() {
                let st_r = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(&st.scope, &children, icons::RESET, "Restart Guest", None, move || {
                    st_r.backend.send(BackendCmd::VmRestartGuest {
                        server_key: sk.clone(),
                        vm_id: vid.clone(),
                        vm_name: vname.clone(),
                    });
                });
            }
            {
                let st_ex = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(&st.scope, &children, icons::EXPORT, "Export...", None, move || {
                    let _ = dialogs::open_export_vm_dialog(&st_ex, sk.clone(), vid.clone(), vname.clone());
                });
            }
            {
                let st_mv = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(&st.scope, &children, icons::EXPORT, "Move...", None, move || {
                    let _ = dialogs::open_move_vm_wizard(&st_mv, sk.clone(), vid.clone(), vname.clone());
                });
            }
            {
                let st_rp = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::SHIELD,
                    "Enable Replication...",
                    None,
                    move || {
                        let _ = dialogs::open_enable_replication_wizard(&st_rp, sk.clone(), vid.clone(), vname.clone());
                    },
                );
            }
            {
                let st_rh = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::INSPECT,
                    "View Replication Health...",
                    None,
                    move || {
                        dialogs::open_replication_health_dialog(&st_rh, sk.clone(), vid.clone());
                    },
                );
            }
            {
                let st_rn = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let old_name = vm.name.clone();
                let _ = add_action_btn(&st.scope, &children, icons::RENAME, "Rename...", None, move || {
                    let st_ok = st_rn.clone();
                    let sk = sk.clone();
                    let vid = vid.clone();
                    let _ = dialogs::open_prompt_dialog(
                        &st_rn,
                        "Rename Virtual Machine",
                        "New virtual machine name:",
                        &old_name,
                        "Rename",
                        move |new_name| {
                            st_ok.backend.send(BackendCmd::VmRename {
                                server_key: sk.clone(),
                                vm_id: vid.clone(),
                                new_name,
                            });
                        },
                    );
                });
            }
            {
                let st_up = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::UPGRADE,
                    "Upgrade Version...",
                    None,
                    move || {
                        let st_ok = st_up.clone();
                        let sk = sk.clone();
                        let vid = vid.clone();
                        let vname = vname.clone();
                        let _ = dialogs::open_confirm_dialog(
                            &st_up,
                            "Upgrade Configuration Version",
                            &format!(
                                "Upgrade '{vname}' to the latest host configuration version? This cannot be undone."
                            ),
                            "Upgrade",
                            false,
                            move || {
                                st_ok.backend.send(BackendCmd::VmUpgradeVersion {
                                    server_key: sk.clone(),
                                    vm_id: vid.clone(),
                                    vm_name: vname.clone(),
                                });
                            },
                        );
                    },
                );
            }
            if vm.state.can_delete_saved_state() {
                let st_ds = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::DELETE,
                    "Delete Saved State...",
                    Some(theme::DANGER),
                    move || {
                        let st_ok = st_ds.clone();
                        let sk = sk.clone();
                        let vid = vid.clone();
                        let vname = vname.clone();
                        let _ = dialogs::open_confirm_dialog(
                            &st_ds,
                            "Delete Saved State",
                            &format!("Discard saved memory state for '{vname}'?"),
                            "Delete Saved State",
                            true,
                            move || {
                                st_ok.backend.send(BackendCmd::VmDeleteSavedState {
                                    server_key: sk.clone(),
                                    vm_id: vid.clone(),
                                    vm_name: vname.clone(),
                                });
                            },
                        );
                    },
                );
            }
            if vm.state.can_delete() {
                let st_del = st.clone();
                let sk = srv.key.clone();
                let vid = vm.id.clone();
                let vname = vm.name.clone();
                let _ = add_action_btn(
                    &st.scope,
                    &children,
                    icons::DELETE,
                    "Delete...",
                    Some(theme::DANGER),
                    move || {
                        dialogs::open_delete_vm_dialog(&st_del, sk.clone(), vid.clone(), vname.clone());
                    },
                );
            }

            // --- Selected Checkpoint Actions ---
            if let Some(cp_id) = selected_cp_id
                && let Some(cp) = cps.iter().find(|c| c.id == cp_id)
            {
                let _ = add_section_heading(&children, &format!("Checkpoint: {}", cp.name));
                {
                    let st_cs = st.clone();
                    let sk = srv.key.clone();
                    let vid = vm.id.clone();
                    let cid = cp.id.clone();
                    let _ = add_action_btn(&st.scope, &children, icons::SETTINGS, "Settings...", None, move || {
                        dialogs::open_checkpoint_settings_dialog(&st_cs, sk.clone(), vid.clone(), cid.clone());
                    });
                }
                {
                    let st_ap = st.clone();
                    let sk = srv.key.clone();
                    let vid = vm.id.clone();
                    let cid = cp.id.clone();
                    let cname = cp.name.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::REVERT,
                        "Apply...",
                        Some(theme::ACCENT),
                        move || {
                            let st_ok = st_ap.clone();
                            let sk = sk.clone();
                            let vid = vid.clone();
                            let cid = cid.clone();
                            let _ = dialogs::open_confirm_dialog(
                                &st_ap,
                                "Apply Checkpoint",
                                &format!("Apply checkpoint '{cname}'? Current VM state will be replaced."),
                                "Apply",
                                true,
                                move || {
                                    st_ok.backend.send(BackendCmd::ApplyCheckpoint {
                                        server_key: sk.clone(),
                                        vm_id: vid.clone(),
                                        checkpoint_id: cid.clone(),
                                    });
                                },
                            );
                        },
                    );
                }
                {
                    let st_ec = st.clone();
                    let sk = srv.key.clone();
                    let vid = vm.id.clone();
                    let cid = cp.id.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::EXPORT,
                        "Export Checkpoint...",
                        None,
                        move || {
                            let st_ok = st_ec.clone();
                            let sk = sk.clone();
                            let vid = vid.clone();
                            let cid = cid.clone();
                            let _ = dialogs::open_prompt_dialog(
                                &st_ec,
                                "Export Checkpoint",
                                "Destination folder on Hyper-V host:",
                                r"C:\HyperV-Exports",
                                "Export",
                                move |dest| {
                                    st_ok.backend.send(BackendCmd::ExportCheckpoint {
                                        server_key: sk.clone(),
                                        vm_id: vid.clone(),
                                        checkpoint_id: cid.clone(),
                                        destination_directory: dest,
                                    });
                                },
                            );
                        },
                    );
                }
                {
                    let st_rn = st.clone();
                    let sk = srv.key.clone();
                    let vid = vm.id.clone();
                    let cid = cp.id.clone();
                    let cname = cp.name.clone();
                    let _ = add_action_btn(&st.scope, &children, icons::RENAME, "Rename...", None, move || {
                        let st_ok = st_rn.clone();
                        let sk = sk.clone();
                        let vid = vid.clone();
                        let cid = cid.clone();
                        let _ = dialogs::open_prompt_dialog(
                            &st_rn,
                            "Rename Checkpoint",
                            "New checkpoint name:",
                            &cname,
                            "Rename",
                            move |new_name| {
                                st_ok.backend.send(BackendCmd::RenameCheckpoint {
                                    server_key: sk.clone(),
                                    vm_id: vid.clone(),
                                    checkpoint_id: cid.clone(),
                                    new_name,
                                });
                            },
                        );
                    });
                }
                {
                    let st_dl = st.clone();
                    let sk = srv.key.clone();
                    let vid = vm.id.clone();
                    let cid = cp.id.clone();
                    let cname = cp.name.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::DELETE,
                        "Delete Checkpoint...",
                        Some(theme::DANGER),
                        move || {
                            let st_ok = st_dl.clone();
                            let sk = sk.clone();
                            let vid = vid.clone();
                            let cid = cid.clone();
                            let _ = dialogs::open_confirm_dialog(
                                &st_dl,
                                "Delete Checkpoint",
                                &format!("Delete checkpoint '{cname}'?"),
                                "Delete",
                                true,
                                move || {
                                    st_ok.backend.send(BackendCmd::DeleteCheckpoint {
                                        server_key: sk.clone(),
                                        vm_id: vid.clone(),
                                        checkpoint_id: cid.clone(),
                                        delete_subtree: false,
                                    });
                                },
                            );
                        },
                    );
                }
                {
                    let st_dl = st.clone();
                    let sk = srv.key.clone();
                    let vid = vm.id.clone();
                    let cid = cp.id.clone();
                    let cname = cp.name.clone();
                    let _ = add_action_btn(
                        &st.scope,
                        &children,
                        icons::DELETE,
                        "Delete Subtree...",
                        Some(theme::DANGER),
                        move || {
                            let st_ok = st_dl.clone();
                            let sk = sk.clone();
                            let vid = vid.clone();
                            let cid = cid.clone();
                            let _ = dialogs::open_confirm_dialog(
                                &st_dl,
                                "Delete Checkpoint Subtree",
                                &format!("Delete checkpoint '{cname}' and all child checkpoints?"),
                                "Delete Subtree",
                                true,
                                move || {
                                    st_ok.backend.send(BackendCmd::DeleteCheckpoint {
                                        server_key: sk.clone(),
                                        vm_id: vid.clone(),
                                        checkpoint_id: cid.clone(),
                                        delete_subtree: true,
                                    });
                                },
                            );
                        },
                    );
                }
            }
        }
        Ok(())
    });

    let scroller = ScrollViewer::new()?;
    scroller.set_content(&actions_panel)?;

    dock.children()?.add(header)?;
    dock.children()?.add(scroller)?;

    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&dock)?;
    Ok(border)
}

fn build_status_bar(state: &AppState) -> Result<Border> {
    let scope = state.scope.clone();
    let dock = DockPanel::new()?;

    let host_meta = TextBlock::new()?;
    host_meta.classes()?.add("muted")?;
    DockPanel::set_dock(&host_meta, Dock::Right)?;

    let left_status = TextBlock::new()?;
    left_status.classes()?.add("muted")?;

    let st = state.clone();
    let ls = left_status.clone();
    let hm = host_meta.clone();
    let _ = scope.effect(move || {
        let busy = st.busy_message.get();
        let status = st.status_text.get();
        let _ = ls.set_text(busy.as_deref().unwrap_or(&status));

        if let Some(srv) = st.active_server()
            && let Some(info) = srv.host_info
        {
            let _ = hm.set_text(format!(
                "{} • {} vCPUs • {} GB RAM • {}",
                info.transport_label,
                info.logical_processors,
                info.total_memory_mb / 1024,
                info.os_caption
            ));
        } else {
            let _ = hm.set_text("");
        }
        Ok(())
    });

    dock.children()?.add(host_meta)?;
    dock.children()?.add(left_status)?;

    let border = Border::new()?;
    border.classes()?.add("status-bar")?;
    border.set_child(&dock)?;
    Ok(border)
}

fn launch_console_for_selected(state: &AppState) {
    if let (Some(srv), Some(vm)) = (state.active_server_untracked(), state.active_vm_untracked())
        && let Err(err) = vm_console::open_vm_console(state, srv.key, srv.config, vm)
    {
        state
            .error_banner
            .set(Some(format!("Failed to open VM console window: {err:?}")));
    }
}

fn confirm_and_power(state: &AppState, action: MachineAction, title: &str, msg: &str) {
    if state.active_vm_untracked().is_none() {
        return;
    }
    let st = state.clone();
    let _ = dialogs::open_confirm_dialog(state, title, msg, title, true, move || {
        st.send_vm_power(action);
    });
}

fn pane_header(title: &str) -> Result<Border> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("pane-title")?;
    tb.set_text(title)?;
    let border = Border::new()?;
    border.classes()?.add("pane-header")?;
    border.set_child(&tb)?;
    Ok(border)
}

fn cell_text(text: &str) -> Result<TextBlock> {
    let tb = TextBlock::new()?;
    tb.set_text(text)?;
    tb.set_vertical_alignment(VerticalAlignment::Center)?;
    tb.set_font_size(12.0)?;
    Ok(tb)
}

fn add_kv_row(children: &rustolonia::ControlList, key: &str, value: &str) -> Result<()> {
    let row = StackPanel::new()?;
    row.set_orientation(Orientation::Horizontal)?;
    row.set_spacing(6.0)?;
    let k = TextBlock::new()?;
    k.classes()?.add("muted")?;
    k.set_width(135.0)?;
    k.set_text(key)?;
    let v = TextBlock::new()?;
    v.set_text(value)?;
    v.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    row.children()?.add(k)?;
    row.children()?.add(v)?;
    children.add(row)?;
    Ok(())
}

fn add_muted(children: &rustolonia::ControlList, text: &str) -> Result<()> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("muted")?;
    tb.set_text(text)?;
    children.add(tb)?;
    Ok(())
}

fn add_section_heading(children: &rustolonia::ControlList, title: &str) -> Result<()> {
    let tb = TextBlock::new()?;
    tb.classes()?.add("section-heading")?;
    tb.set_margin(Thickness::new(4.0, 10.0, 4.0, 3.0))?;
    tb.set_text(title)?;
    children.add(tb)?;
    Ok(())
}

fn add_action_btn(
    scope: &rustolonia::AppScope,
    children: &rustolonia::ControlList,
    svg: &'static str,
    label: &str,
    tint: Option<Color>,
    on_click: impl FnMut() + 'static,
) -> Result<()> {
    let btn = make_icon_button(scope, "action-item", svg, label, tint, Box::new(on_click))?;
    btn.set_horizontal_alignment(HorizontalAlignment::Stretch)?;
    btn.set_horizontal_content_alignment(HorizontalAlignment::Left)?;
    children.add(btn)?;
    Ok(())
}

fn make_icon_button(
    scope: &rustolonia::AppScope,
    class_name: &str,
    svg: &'static str,
    label: &str,
    tint: Option<Color>,
    mut on_click: Box<dyn FnMut()>,
) -> Result<Button> {
    let btn = Button::new()?;
    btn.classes()?.add(class_name)?;
    let row = StackPanel::new()?;
    row.set_orientation(Orientation::Horizontal)?;
    row.set_spacing(6.0)?;
    row.children()?.add(icons::icon_el(svg, 14.0, tint).build(scope)?)?;
    let tb = TextBlock::new()?;
    tb.set_text(label)?;
    tb.set_vertical_alignment(VerticalAlignment::Center)?;
    tb.set_font_size(12.5)?;
    row.children()?.add(tb)?;
    btn.set_content(&row)?;
    btn.on_click(scope, move |_| on_click())?;
    Ok(btn)
}

const fn state_color(state: VmState) -> Color {
    match state {
        VmState::Running | VmState::Starting | VmState::Resuming => theme::SUCCESS,
        VmState::Paused | VmState::Pausing | VmState::Resetting => theme::WARNING,
        VmState::Saved | VmState::Saving | VmState::FastSaved | VmState::FastSaving => theme::ACCENT,
        VmState::RunningCritical
        | VmState::OffCritical
        | VmState::PausedCritical
        | VmState::SavedCritical
        | VmState::StoppingCritical => theme::DANGER,
        _ => theme::MUTED,
    }
}

const fn state_pill_class(state: VmState) -> &'static str {
    if state.is_running() {
        "pill-running"
    } else if state.is_saved() {
        "pill-saved"
    } else if state.is_paused() {
        "pill-paused"
    } else {
        "pill-off"
    }
}

fn add_ctx_item(
    scope: &rustolonia::AppScope,
    menu: &ContextMenu,
    header: &str,
    mut on_click: impl FnMut() + 'static,
) -> Result<()> {
    let item = MenuItem::new()?;
    item.set_header(header)?;
    item.on_click(scope, move |_| on_click())?;
    menu.items()?.add(item)?;
    Ok(())
}

fn add_ctx_sep(menu: &ContextMenu) -> Result<()> {
    let sep = Separator::new()?;
    menu.items()?.add(sep)?;
    Ok(())
}

fn build_server_context_menu(state: &AppState, entry: &crate::state::ServerEntry) -> Result<ContextMenu> {
    let scope = &state.scope;
    let menu = ContextMenu::new()?;
    let sk = entry.key.clone();
    let switches = entry.switches.clone();
    let connected = matches!(entry.status, ServerStatus::Connected { .. });

    {
        let st = state.clone();
        let k = sk.clone();
        add_ctx_item(scope, &menu, if connected { "Refresh" } else { "Connect" }, move || {
            st.selected_server_key.set(Some(k.clone()));
            st.refresh_selected_server();
        })?;
    }
    if connected {
        add_ctx_sep(&menu)?;
        {
            let st = state.clone();
            let k = sk.clone();
            let sw = switches.clone();
            add_ctx_item(scope, &menu, "Quick Create...", move || {
                let _ = dialogs::open_quick_create_dialog(&st, k.clone(), sw.clone());
            })?;
        }
        {
            let st = state.clone();
            let k = sk.clone();
            let sw = switches;
            add_ctx_item(scope, &menu, "New Virtual Machine...", move || {
                let _ = dialogs::open_new_vm_wizard(&st, k.clone(), sw.clone());
            })?;
        }
        {
            let st = state.clone();
            let k = sk.clone();
            add_ctx_item(scope, &menu, "Import Virtual Machine...", move || {
                let _ = dialogs::open_import_vm_wizard(&st, k.clone());
            })?;
        }
        add_ctx_sep(&menu)?;
        {
            let st = state.clone();
            let k = sk.clone();
            add_ctx_item(scope, &menu, "Hyper-V Settings...", move || {
                dialogs::open_host_settings_dialog(&st, k.clone());
            })?;
        }
        {
            let st = state.clone();
            let k = sk.clone();
            add_ctx_item(scope, &menu, "Virtual Switch Manager...", move || {
                dialogs::open_switch_manager_dialog(&st, k.clone());
            })?;
        }
        {
            let st = state.clone();
            let k = sk.clone();
            add_ctx_item(scope, &menu, "Virtual SAN Manager...", move || {
                dialogs::open_san_manager_dialog(&st, k.clone());
            })?;
        }
        add_ctx_sep(&menu)?;
        {
            let st = state.clone();
            let k = sk.clone();
            add_ctx_item(scope, &menu, "Active Jobs / Tasks...", move || {
                dialogs::open_jobs_dialog(&st, k.clone());
            })?;
        }
        {
            let st = state.clone();
            let k = sk.clone();
            add_ctx_item(scope, &menu, "Hyper-V Event Logs...", move || {
                dialogs::open_events_dialog(&st, k.clone());
            })?;
        }
        add_ctx_sep(&menu)?;
        {
            let vmms_running = entry.host_info.as_ref().is_none_or(|h| h.vmms_running);
            let st = state.clone();
            let k = sk.clone();
            add_ctx_item(
                scope,
                &menu,
                if vmms_running { "Stop Service" } else { "Start Service" },
                move || {
                    st.backend.send(BackendCmd::SetVmmsRunning {
                        server_key: k.clone(),
                        start: !vmms_running,
                    });
                },
            )?;
        }
    }
    add_ctx_sep(&menu)?;
    {
        let st = state.clone();
        add_ctx_item(scope, &menu, "Remove Server", move || {
            st.remove_server(&sk);
        })?;
    }
    Ok(menu)
}

fn build_vm_context_menu(state: &AppState, vm: &VmSummary) -> Result<ContextMenu> {
    let scope = &state.scope;
    let menu = ContextMenu::new()?;
    let vid = vm.id.clone();
    let vname = vm.name.clone();
    let vstate = vm.state;

    {
        let st = state.clone();
        let id = vid.clone();
        add_ctx_item(scope, &menu, "Connect...", move || {
            st.select_vm(Some(id.clone()));
            launch_console_for_selected(&st);
        })?;
    }
    {
        let st = state.clone();
        let id = vid.clone();
        add_ctx_item(scope, &menu, "Settings...", move || {
            if let Some(srv) = st.active_server_untracked() {
                dialogs::open_vm_settings_dialog(&st, srv.key, id.clone());
            }
        })?;
    }
    add_ctx_sep(&menu)?;
    if vstate.can_start() || vstate.can_resume() {
        let st = state.clone();
        let id = vid.clone();
        let label = if vstate.can_resume() { "Resume" } else { "Start" };
        add_ctx_item(scope, &menu, label, move || {
            st.select_vm(Some(id.clone()));
            st.send_vm_power(MachineAction::Start);
        })?;
    }
    if vstate.can_shut_down() {
        let st = state.clone();
        let id = vid.clone();
        let name = vname.clone();
        add_ctx_item(scope, &menu, "Shut Down...", move || {
            if let Some(srv) = st.active_server_untracked() {
                let st_ok = st.clone();
                let sk = srv.key;
                let id_c = id.clone();
                let name_c = name.clone();
                let _ = dialogs::open_confirm_dialog(
                    &st,
                    "Shut Down Virtual Machine",
                    &format!("Send a graceful OS shutdown request to '{name}'?"),
                    "Shut Down",
                    false,
                    move || {
                        st_ok.backend.send(BackendCmd::VmShutDown {
                            server_key: sk.clone(),
                            vm_id: id_c.clone(),
                            vm_name: name_c.clone(),
                            force: false,
                        });
                    },
                );
            }
        })?;
    }
    if vstate.can_turn_off() {
        let st = state.clone();
        let id = vid.clone();
        add_ctx_item(scope, &menu, "Turn Off...", move || {
            st.select_vm(Some(id.clone()));
            confirm_and_power(
                &st,
                MachineAction::TurnOff,
                "Turn Off Virtual Machine",
                "Cutting power may cause unsaved data loss. Continue?",
            );
        })?;
    }
    if vstate.can_save() {
        let st = state.clone();
        let id = vid.clone();
        add_ctx_item(scope, &menu, "Save", move || {
            st.select_vm(Some(id.clone()));
            st.send_vm_power(MachineAction::Save);
        })?;
    }
    if vstate.can_pause() {
        let st = state.clone();
        let id = vid.clone();
        add_ctx_item(scope, &menu, "Pause", move || {
            st.select_vm(Some(id.clone()));
            st.send_vm_power(MachineAction::Pause);
        })?;
    }
    if vstate.can_reset() {
        let st = state.clone();
        let id = vid.clone();
        add_ctx_item(scope, &menu, "Reset...", move || {
            st.select_vm(Some(id.clone()));
            confirm_and_power(
                &st,
                MachineAction::Reset,
                "Reset Virtual Machine",
                "Hard-resetting the virtual machine may cause unsaved data loss. Continue?",
            );
        })?;
    }
    if vstate.can_shut_down() {
        let st = state.clone();
        let id = vid.clone();
        let name = vname.clone();
        add_ctx_item(scope, &menu, "Restart Guest", move || {
            if let Some(srv) = st.active_server_untracked() {
                st.backend.send(BackendCmd::VmRestartGuest {
                    server_key: srv.key,
                    vm_id: id.clone(),
                    vm_name: name.clone(),
                });
            }
        })?;
    }
    add_ctx_sep(&menu)?;
    {
        let st = state.clone();
        let id = vid.clone();
        let name = vname.clone();
        add_ctx_item(scope, &menu, "Checkpoint", move || {
            if let Some(srv) = st.active_server_untracked() {
                st.backend.send(BackendCmd::CreateCheckpoint {
                    server_key: srv.key,
                    vm_id: id.clone(),
                    vm_name: name.clone(),
                    name: None,
                });
            }
        })?;
    }
    {
        let st = state.clone();
        let id = vid.clone();
        let name = vname.clone();
        add_ctx_item(scope, &menu, "Export...", move || {
            if let Some(srv) = st.active_server_untracked() {
                let _ = dialogs::open_export_vm_dialog(&st, srv.key, id.clone(), name.clone());
            }
        })?;
    }
    {
        let st = state.clone();
        let id = vid.clone();
        let name = vname.clone();
        add_ctx_item(scope, &menu, "Move...", move || {
            if let Some(srv) = st.active_server_untracked() {
                let _ = dialogs::open_move_vm_wizard(&st, srv.key, id.clone(), name.clone());
            }
        })?;
    }
    {
        let st = state.clone();
        let id = vid.clone();
        let name = vname.clone();
        add_ctx_item(scope, &menu, "Rename...", move || {
            if let Some(srv) = st.active_server_untracked() {
                let st_ok = st.clone();
                let sk = srv.key;
                let id_c = id.clone();
                let _ = dialogs::open_prompt_dialog(
                    &st,
                    "Rename Virtual Machine",
                    "New virtual machine name:",
                    &name,
                    "Rename",
                    move |new_name| {
                        st_ok.backend.send(BackendCmd::VmRename {
                            server_key: sk.clone(),
                            vm_id: id_c.clone(),
                            new_name,
                        });
                    },
                );
            }
        })?;
    }
    add_ctx_sep(&menu)?;
    {
        let st = state.clone();
        let id = vid.clone();
        let name = vname.clone();
        add_ctx_item(scope, &menu, "Enable Replication...", move || {
            if let Some(srv) = st.active_server_untracked() {
                let _ = dialogs::open_enable_replication_wizard(&st, srv.key, id.clone(), name.clone());
            }
        })?;
    }
    {
        let st = state.clone();
        let id = vid.clone();
        add_ctx_item(scope, &menu, "View Replication Health...", move || {
            if let Some(srv) = st.active_server_untracked() {
                dialogs::open_replication_health_dialog(&st, srv.key, id.clone());
            }
        })?;
    }
    {
        let st = state.clone();
        let id = vid.clone();
        let name = vname.clone();
        add_ctx_item(scope, &menu, "Upgrade Configuration Version...", move || {
            if let Some(srv) = st.active_server_untracked() {
                let st_ok = st.clone();
                let sk = srv.key;
                let id_c = id.clone();
                let name_c = name.clone();
                let _ = dialogs::open_confirm_dialog(
                    &st,
                    "Upgrade Configuration Version",
                    &format!("Upgrade '{name}' to the latest host configuration version? This cannot be undone."),
                    "Upgrade",
                    false,
                    move || {
                        st_ok.backend.send(BackendCmd::VmUpgradeVersion {
                            server_key: sk.clone(),
                            vm_id: id_c.clone(),
                            vm_name: name_c.clone(),
                        });
                    },
                );
            }
        })?;
    }
    if vstate.can_delete() {
        add_ctx_sep(&menu)?;
        let st = state.clone();
        add_ctx_item(scope, &menu, "Delete...", move || {
            if let Some(srv) = st.active_server_untracked() {
                dialogs::open_delete_vm_dialog(&st, srv.key, vid.clone(), vname.clone());
            }
        })?;
    }
    Ok(menu)
}

fn build_checkpoint_context_menu(state: &AppState, cp: &hvmanager_core::CheckpointNode) -> Result<ContextMenu> {
    let scope = &state.scope;
    let menu = ContextMenu::new()?;
    let cid = cp.id.clone();
    let cname = cp.name.clone();

    {
        let st = state.clone();
        let id = cid.clone();
        add_ctx_item(scope, &menu, "Settings...", move || {
            if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                dialogs::open_checkpoint_settings_dialog(&st, srv.key, vm.id, id.clone());
            }
        })?;
    }
    {
        let st = state.clone();
        let id = cid.clone();
        let name = cname.clone();
        add_ctx_item(scope, &menu, "Apply...", move || {
            if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                let st_ok = st.clone();
                let sk = srv.key;
                let vid = vm.id;
                let id_c = id.clone();
                let _ = dialogs::open_confirm_dialog(
                    &st,
                    "Apply Checkpoint",
                    &format!("Apply checkpoint '{name}'? Current VM state will be replaced."),
                    "Apply",
                    true,
                    move || {
                        st_ok.backend.send(BackendCmd::ApplyCheckpoint {
                            server_key: sk.clone(),
                            vm_id: vid.clone(),
                            checkpoint_id: id_c.clone(),
                        });
                    },
                );
            }
        })?;
    }
    {
        let st = state.clone();
        let id = cid.clone();
        let name = cname.clone();
        add_ctx_item(scope, &menu, "Rename...", move || {
            if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                let st_ok = st.clone();
                let sk = srv.key;
                let vid = vm.id;
                let id_c = id.clone();
                let _ = dialogs::open_prompt_dialog(
                    &st,
                    "Rename Checkpoint",
                    "New checkpoint name:",
                    &name,
                    "Rename",
                    move |new_name| {
                        st_ok.backend.send(BackendCmd::RenameCheckpoint {
                            server_key: sk.clone(),
                            vm_id: vid.clone(),
                            checkpoint_id: id_c.clone(),
                            new_name,
                        });
                    },
                );
            }
        })?;
    }
    {
        let st = state.clone();
        let id = cid.clone();
        add_ctx_item(scope, &menu, "Export...", move || {
            if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                let st_ok = st.clone();
                let sk = srv.key;
                let vid = vm.id;
                let id_c = id.clone();
                let _ = dialogs::open_prompt_dialog(
                    &st,
                    "Export Checkpoint",
                    "Destination folder on Hyper-V host:",
                    r"C:\HyperV-Exports",
                    "Export",
                    move |dest| {
                        st_ok.backend.send(BackendCmd::ExportCheckpoint {
                            server_key: sk.clone(),
                            vm_id: vid.clone(),
                            checkpoint_id: id_c.clone(),
                            destination_directory: dest,
                        });
                    },
                );
            }
        })?;
    }
    add_ctx_sep(&menu)?;
    {
        let st = state.clone();
        let id = cid.clone();
        let name = cname.clone();
        add_ctx_item(scope, &menu, "Delete Checkpoint...", move || {
            if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                let st_ok = st.clone();
                let sk = srv.key;
                let vid = vm.id;
                let id_c = id.clone();
                let _ = dialogs::open_confirm_dialog(
                    &st,
                    "Delete Checkpoint",
                    &format!("Delete checkpoint '{name}'?"),
                    "Delete",
                    true,
                    move || {
                        st_ok.backend.send(BackendCmd::DeleteCheckpoint {
                            server_key: sk.clone(),
                            vm_id: vid.clone(),
                            checkpoint_id: id_c.clone(),
                            delete_subtree: false,
                        });
                    },
                );
            }
        })?;
    }
    {
        let st = state.clone();
        add_ctx_item(scope, &menu, "Delete Checkpoint Subtree...", move || {
            if let (Some(srv), Some(vm)) = (st.active_server_untracked(), st.active_vm_untracked()) {
                let st_ok = st.clone();
                let sk = srv.key;
                let vid = vm.id;
                let id_c = cid.clone();
                let _ = dialogs::open_confirm_dialog(
                    &st,
                    "Delete Checkpoint Subtree",
                    &format!("Delete checkpoint '{cname}' and all child checkpoints?"),
                    "Delete Subtree",
                    true,
                    move || {
                        st_ok.backend.send(BackendCmd::DeleteCheckpoint {
                            server_key: sk.clone(),
                            vm_id: vid.clone(),
                            checkpoint_id: id_c.clone(),
                            delete_subtree: true,
                        });
                    },
                );
            }
        })?;
    }
    Ok(menu)
}
