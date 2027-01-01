//! Embedded VMConnect Console Window powered by IronRDP (`hvmanager-rdp`) and Rustolonia `PixelSurface`.
//!
//! Includes full VMConnect menu bar (File, Action, Media, Clipboard, View), dynamic display resizing
//! (MS-RDPEDISP), dirty-rect partial BGRA8 blitting, zoom/display options, Type Clipboard Text,
//! Enhanced/Basic toggle, and Off/Saved/Paused overlay with direct Start/Resume.

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hvmanager_core::{MachineAction, ServerConnectionConfig, VmDriveAttachment, VmSummary};
use hvmanager_rdp::{
    ConsoleEvent, ConsoleInput, MouseButton as RdpMouseButton, SessionMode, VmConnectRequest, key_name_to_scancode,
    spawn_vmconnect_session,
};
use rustolonia::pixel_surface::{
    Interpolation, MouseButton as UiMouseButton, PixelFormat, Placement, PointerKind, SurfaceInput,
};
use rustolonia::{
    Border, Button, CheckBox, ComboBox, ComboBoxItem, Dock, DockPanel, Grid, HorizontalAlignment, Key, MenuBar,
    Orientation, PixelSurface, Result, Shortcut, StackPanel, TextBlock, Thickness, VerticalAlignment, Window,
    WindowState,
};
use tokio::sync::mpsc;

use crate::backend::{BackendCmd, Lane};
use crate::dialogs;
use crate::icons;
use crate::state::AppState;
use crate::theme;

const RESOLUTIONS: [(u16, u16, &str); 6] = [
    (800, 600, "800 x 600"),
    (1024, 768, "1024 x 768"),
    (1280, 800, "1280 x 800 (Default)"),
    (1366, 768, "1366 x 768"),
    (1600, 900, "1600 x 900"),
    (1920, 1080, "1920 x 1080 (Full HD)"),
];

const RESIZE_DEBOUNCE_MS: u64 = 220;

/// Read what a virtual machine is like now, then open its console.
pub fn open_vm_console_by_id(state: &AppState, server_key: &str, vm_id: String) {
    let key = server_key.to_owned();
    state.run(
        server_key,
        Lane::Shared,
        "Reading the virtual machine…",
        |client| Box::pin(async move { client.list_vms().await }),
        move |state, result| {
            let opened = result.map_err(|err| err.to_string()).and_then(|vms| {
                let servers = state.servers.get_untracked();
                let server = servers.into_iter().find(|server| server.key == key);
                let vm = vms.into_iter().find(|vm| vm.id.eq_ignore_ascii_case(&vm_id));
                let (Some(server), Some(vm)) = (server, vm) else {
                    return Err("The virtual machine is gone.".to_owned());
                };
                open_vm_console(state, server.key, server.config, vm).map_err(|err| err.to_string())
            });
            if let Err(err) = opened {
                state.report_error(err);
            }
        },
    );
}

/// Open a standalone Rustolonia VMConnect console window for `vm` on `server`.
pub fn open_vm_console(
    state: &AppState,
    server_key: String,
    server: ServerConnectionConfig,
    vm: VmSummary,
) -> Result<()> {
    let scope = state.scope.clone();
    let prefer_enhanced = state.preferences.borrow().prefer_enhanced_session;
    let initial_mode = if prefer_enhanced {
        SessionMode::Enhanced
    } else {
        SessionMode::Basic
    };

    let is_initially_running = vm.state.is_running();
    let status_sig = scope.signal(if is_initially_running {
        format!("Connecting to {}...", vm.name)
    } else {
        format!("Virtual machine '{}' is {}.", vm.name, vm.state.label())
    });
    let mode_sig = scope.signal(initial_mode);
    let desired_size_sig = scope.signal((1280u16, 800u16));
    let resolution_sig = scope.signal("1280 x 800".to_owned());
    let zoom_label_sig = scope.signal("Auto".to_owned());
    let dynamic_resize_sig = scope.signal(true);
    let dc_ready_sig = scope.signal(false);
    let overlay_visible_sig = scope.signal(!is_initially_running);
    let overlay_text_sig = scope.signal(format!(
        "'{}' is currently {}.\nClick Start to power on the virtual machine and connect automatically.",
        vm.name,
        vm.state.label()
    ));

    let input_tx_holder: Arc<Mutex<Option<mpsc::UnboundedSender<ConsoleInput>>>> = Arc::new(Mutex::new(None));
    let surface_holder: Arc<Mutex<Option<PixelSurface>>> = Arc::new(Mutex::new(None));
    let remote_size: Arc<Mutex<(u16, u16)>> = Arc::new(Mutex::new((1280, 800)));
    let layer_size: Arc<Mutex<(u16, u16)>> = Arc::new(Mutex::new((0, 0)));
    let framebuffer: Arc<Mutex<(u16, u16, Vec<u8>)>> = Arc::new(Mutex::new((0, 0, Vec::new())));
    let zoom_factor: Arc<Mutex<Option<f64>>> = Arc::new(Mutex::new(None));
    let dynamic_resize_flag = Arc::new(AtomicBool::new(true));
    let zoom_is_auto = Arc::new(AtomicBool::new(true));
    let resize_gen = Arc::new(AtomicU64::new(0));

    // Shared helper to schedule a debounced Display Control resize matching the surface viewport.
    let schedule_resize: Arc<dyn Fn(u32, u32, u32, bool) + Send + Sync> = {
        let runtime = state.backend.runtime().clone();
        let input_holder = Arc::clone(&input_tx_holder);
        let rem_sz = Arc::clone(&remote_size);
        let dyn_flag = Arc::clone(&dynamic_resize_flag);
        let auto_flag = Arc::clone(&zoom_is_auto);
        let gen_counter = Arc::clone(&resize_gen);
        Arc::new(move |width_px: u32, height_px: u32, scale_pct: u32, immediate: bool| {
            if !dyn_flag.load(Ordering::Relaxed) || !auto_flag.load(Ordering::Relaxed) {
                return;
            }
            let target_w = width_px.clamp(200, 8192) & !1;
            let target_h = height_px.clamp(200, 8192);
            let scale = scale_pct.clamp(100, 500);
            let (cur_w, cur_h) = rem_sz.lock().map(|g| *g).unwrap_or((0, 0));
            if target_w.abs_diff(u32::from(cur_w)) <= 2 && target_h.abs_diff(u32::from(cur_h)) <= 2 {
                return;
            }
            let my_gen = gen_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let tx_holder = Arc::clone(&input_holder);
            let gen_check = Arc::clone(&gen_counter);
            let dyn_check = Arc::clone(&dyn_flag);
            let auto_check = Arc::clone(&auto_flag);
            if immediate {
                if let Ok(guard) = tx_holder.lock()
                    && let Some(tx) = guard.as_ref()
                {
                    let _ = tx.send(ConsoleInput::Resize {
                        width: target_w,
                        height: target_h,
                        scale_factor: Some(scale),
                    });
                }
                return;
            }
            runtime.spawn(async move {
                tokio::time::sleep(Duration::from_millis(RESIZE_DEBOUNCE_MS)).await;
                if gen_check.load(Ordering::SeqCst) != my_gen
                    || !dyn_check.load(Ordering::Relaxed)
                    || !auto_check.load(Ordering::Relaxed)
                {
                    return;
                }
                if let Ok(guard) = tx_holder.lock()
                    && let Some(tx) = guard.as_ref()
                {
                    let _ = tx.send(ConsoleInput::Resize {
                        width: target_w,
                        height: target_h,
                        scale_factor: Some(scale),
                    });
                }
            });
        })
    };

    // Create channel delivering IronRDP ConsoleEvents onto the UI thread.
    let surface_for_events = Arc::clone(&surface_holder);
    let remote_size_for_events = Arc::clone(&remote_size);
    let layer_size_for_events = Arc::clone(&layer_size);
    let fb_for_events = Arc::clone(&framebuffer);
    let zoom_for_events = Arc::clone(&zoom_factor);
    let sched_for_events = Arc::clone(&schedule_resize);
    let ui_events = scope.channel(move |event: ConsoleEvent| match event {
        ConsoleEvent::Connecting(msg) => {
            dc_ready_sig.set(false);
            status_sig.set(msg);
        }
        ConsoleEvent::Connected { width, height, mode } => {
            overlay_visible_sig.set(false);
            mode_sig.set(mode);
            if let Ok(mut sz) = remote_size_for_events.lock() {
                *sz = (width, height);
            }
            resolution_sig.set(format!("{width} x {height}"));
            let mode_label = match mode {
                SessionMode::Enhanced => "Enhanced Session",
                SessionMode::Basic => "Basic Session",
                _ => "Connected",
            };
            status_sig.set(format!("Connected ({mode_label})"));
        }
        ConsoleEvent::DisplayControlReady(ready) => {
            dc_ready_sig.set(ready);
            if ready {
                let mode_label = match mode_sig.get_untracked() {
                    SessionMode::Enhanced => "Enhanced Session",
                    SessionMode::Basic => "Basic Session",
                    _ => "Connected",
                };
                status_sig.set(format!("Connected ({mode_label} • Dynamic Resize)"));
                if let Ok(guard) = surface_for_events.lock()
                    && let Some(surface) = guard.as_ref()
                    && let Ok(metrics) = surface.metrics()
                {
                    let (pw, ph) = metrics.physical_size();
                    let scale_pct = (metrics.scaling * 100.0).round().clamp(100.0, 500.0) as u32;
                    if pw >= 200 && ph >= 200 {
                        sched_for_events(pw, ph, scale_pct, true);
                    }
                }
            }
        }
        ConsoleEvent::DesktopResized { width, height } => {
            if let Ok(mut sz) = remote_size_for_events.lock() {
                *sz = (width, height);
            }
            resolution_sig.set(format!("{width} x {height}"));
            if let Ok(guard) = surface_for_events.lock()
                && let Some(surface) = guard.as_ref()
                && let Ok(z) = zoom_for_events.lock()
                && let Some(factor) = *z
            {
                let _ = surface.place_layer(
                    0,
                    Placement::Rect {
                        x: 0.0,
                        y: 0.0,
                        width: f64::from(width) * factor,
                        height: f64::from(height) * factor,
                    },
                    Interpolation::High,
                    1.0,
                );
            }
        }
        ConsoleEvent::FrameRegion {
            desktop_width,
            desktop_height,
            x,
            y,
            width,
            height,
            bgra,
        } => {
            overlay_visible_sig.set(false);
            let mut size_changed = false;
            if let Ok(mut sz) = remote_size_for_events.lock()
                && *sz != (desktop_width, desktop_height)
            {
                *sz = (desktop_width, desktop_height);
                size_changed = true;
            }
            if size_changed {
                resolution_sig.set(format!("{desktop_width} x {desktop_height}"));
            }
            if let Ok(guard) = surface_for_events.lock()
                && let Some(surface) = guard.as_ref()
            {
                let need_alloc = layer_size_for_events
                    .lock()
                    .map(|g| *g != (desktop_width, desktop_height))
                    .unwrap_or(true);
                if need_alloc {
                    let _ = surface.set_layer(
                        0,
                        u32::from(desktop_width),
                        u32::from(desktop_height),
                        PixelFormat::Bgra8,
                    );
                    if let Ok(mut lsz) = layer_size_for_events.lock() {
                        *lsz = (desktop_width, desktop_height);
                    }
                }
                let _ = surface.write_layer(
                    0,
                    i32::from(x),
                    i32::from(y),
                    u32::from(width),
                    u32::from(height),
                    &bgra,
                    usize::from(width) * 4,
                );
            }
            if let Ok(mut fb) = fb_for_events.lock() {
                let need_len = usize::from(desktop_width) * usize::from(desktop_height) * 4;
                if fb.0 != desktop_width || fb.1 != desktop_height || fb.2.len() != need_len {
                    fb.0 = desktop_width;
                    fb.1 = desktop_height;
                    fb.2 = vec![0u8; need_len];
                }
                let dst_stride = usize::from(desktop_width) * 4;
                let src_stride = usize::from(width) * 4;
                for row in 0..usize::from(height) {
                    let dy = usize::from(y) + row;
                    if dy >= usize::from(desktop_height) {
                        break;
                    }
                    let dst_off = dy * dst_stride + usize::from(x) * 4;
                    let src_off = row * src_stride;
                    let copy_len = src_stride.min(dst_stride.saturating_sub(usize::from(x) * 4));
                    if src_off + copy_len <= bgra.len() && dst_off + copy_len <= fb.2.len() {
                        fb.2[dst_off..dst_off + copy_len].copy_from_slice(&bgra[src_off..src_off + copy_len]);
                    }
                }
            }
        }
        ConsoleEvent::Disconnected(reason) => {
            dc_ready_sig.set(false);
            status_sig.set(format!("Disconnected: {reason}"));
        }
        ConsoleEvent::Error(err) => {
            dc_ready_sig.set(false);
            status_sig.set(format!("Console error: {err}"));
        }
    });

    let start_session: Rc<dyn Fn(SessionMode, u16, u16)> = {
        let backend = state.backend.clone();
        let server = server.clone();
        let vm_id = vm.id.clone();
        let vm_name = vm.name.clone();
        let input_holder = Arc::clone(&input_tx_holder);
        let surface_ref = Arc::clone(&surface_holder);
        let dyn_flag = Arc::clone(&dynamic_resize_flag);
        let auto_flag = Arc::clone(&zoom_is_auto);
        Rc::new(move |mode: SessionMode, width: u16, height: u16| {
            if let Ok(mut guard) = input_holder.lock()
                && let Some(old_tx) = guard.take()
            {
                let _ = old_tx.send(ConsoleInput::Disconnect);
            }
            let (in_tx, in_rx) = mpsc::unbounded_channel();
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
            if let Ok(mut guard) = input_holder.lock() {
                *guard = Some(in_tx);
            }

            let mut req_w = width;
            let mut req_h = height;
            let mut req_scale = 100u32;
            if let Ok(guard) = surface_ref.lock()
                && let Some(surface) = guard.as_ref()
                && let Ok(metrics) = surface.metrics()
            {
                req_scale = (metrics.scaling * 100.0).round().clamp(100.0, 500.0) as u32;
                if dyn_flag.load(Ordering::Relaxed) && auto_flag.load(Ordering::Relaxed) {
                    let (pw, ph) = metrics.physical_size();
                    if pw >= 320 && ph >= 240 {
                        req_w = u16::try_from(pw.clamp(200, 8192) & !1).unwrap_or(width);
                        req_h = u16::try_from(ph.clamp(200, 8192)).unwrap_or(height);
                    }
                }
            }

            let mut req = VmConnectRequest::new(server.clone(), vm_id.clone(), vm_name.clone());
            req.mode = mode;
            req.width = req_w;
            req.height = req_h;
            req.scale_factor = req_scale;

            let ui_forward = ui_events.clone();
            backend.runtime().spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    let _ = ui_forward.send(ev);
                }
            });
            spawn_vmconnect_session(req, in_rx, ev_tx);
        })
    };

    // Build PixelSurface forwarding pointer, keyboard, and dynamic viewport resize events to IronRDP.
    let surface = {
        let input_holder = Arc::clone(&input_tx_holder);
        let surface_ref = Arc::clone(&surface_holder);
        let remote_size_input = Arc::clone(&remote_size);
        let sched_resize = Arc::clone(&schedule_resize);
        scope.create_pixel_surface(move |input| {
            match input {
                SurfaceInput::Resize(metrics) => {
                    let (pw, ph) = metrics.physical_size();
                    let scale_pct = (metrics.scaling * 100.0).round().clamp(100.0, 500.0) as u32;
                    if pw >= 200 && ph >= 200 {
                        sched_resize(pw, ph, scale_pct, false);
                    }
                    return Ok(false);
                }
                SurfaceInput::Text(_) => return Ok(false),
                _ => {}
            }

            let Some(tx) = input_holder.lock().ok().and_then(|g| g.clone()) else {
                return Ok(false);
            };
            match input {
                SurfaceInput::Pointer(p) => {
                    let (rw, rh) = remote_size_input.lock().map(|g| *g).unwrap_or((1280, 800));
                    let (sw, sh) = surface_ref
                        .lock()
                        .ok()
                        .and_then(|g| g.as_ref().and_then(|s| s.metrics().ok()))
                        .map(|m| (m.width.max(1.0), m.height.max(1.0)))
                        .unwrap_or((f64::from(rw), f64::from(rh)));
                    let rx = ((p.x / sw).clamp(0.0, 1.0) * f64::from(rw.saturating_sub(1))) as u16;
                    let ry = ((p.y / sh).clamp(0.0, 1.0) * f64::from(rh.saturating_sub(1))) as u16;
                    match p.kind {
                        PointerKind::Moved => {
                            let _ = tx.send(ConsoleInput::MouseMove { x: rx, y: ry });
                        }
                        PointerKind::Pressed | PointerKind::Released => {
                            let _ = tx.send(ConsoleInput::MouseMove { x: rx, y: ry });
                            if let Some(btn) = map_mouse_button(p.button) {
                                let _ = tx.send(ConsoleInput::MouseButton {
                                    button: btn,
                                    pressed: p.kind == PointerKind::Pressed,
                                });
                            }
                        }
                        PointerKind::Wheel => {
                            if p.delta_y.abs() > f64::EPSILON {
                                let delta = (p.delta_y * 120.0).clamp(-1200.0, 1200.0) as i16;
                                let _ = tx.send(ConsoleInput::MouseWheel { vertical: true, delta });
                            }
                            if p.delta_x.abs() > f64::EPSILON {
                                let delta = (p.delta_x * 120.0).clamp(-1200.0, 1200.0) as i16;
                                let _ = tx.send(ConsoleInput::MouseWheel { vertical: false, delta });
                            }
                        }
                        _ => return Ok(false),
                    }
                    Ok(true)
                }
                SurfaceInput::Key { down, key, .. } => {
                    if let Some(k) = key {
                        let name = format!("{k:?}");
                        if let Some(scancode) = key_name_to_scancode(&name) {
                            let _ = tx.send(ConsoleInput::Key {
                                scancode,
                                pressed: *down,
                            });
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                SurfaceInput::Text(_) | SurfaceInput::Resize(_) => Ok(false),
            }
        })?
    };
    let _ = surface.set_background(Some(0xFF141418));
    let _ = surface.place_layer(0, Placement::Fill, Interpolation::High, 1.0);
    if let Ok(mut guard) = surface_holder.lock() {
        *guard = Some(surface.clone());
    }

    // Paint an opaque dark waiting canvas until the first RDP frame arrives.
    let init_bgra: Vec<u8> = [24u8, 20, 20, 255].repeat(640 * 400);
    let _ = surface.set_layer_pixels(0, 640, 400, PixelFormat::Bgra8, &init_bgra);
    if let Ok(mut lsz) = layer_size.lock() {
        *lsz = (640, 400);
    }

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!(
        "{} on {} - Virtual Machine Connection",
        vm.name,
        server.label()
    ))?;
    window.set_width(1300.0)?;
    window.set_height(780.0)?;

    // Helper to apply zoom factor to PixelSurface placement
    let apply_zoom: Rc<dyn Fn(Option<f64>, &'static str)> = {
        let surf = surface.clone();
        let rem_sz = Arc::clone(&remote_size);
        let z_holder = Arc::clone(&zoom_factor);
        let auto_flag = Arc::clone(&zoom_is_auto);
        let sched = Arc::clone(&schedule_resize);
        Rc::new(move |scale: Option<f64>, label: &'static str| {
            zoom_label_sig.set(label.to_owned());
            if let Ok(mut z) = z_holder.lock() {
                *z = scale;
            }
            auto_flag.store(scale.is_none(), Ordering::Relaxed);
            match scale {
                None => {
                    let _ = surf.place_layer(0, Placement::Fill, Interpolation::High, 1.0);
                    if let Ok(metrics) = surf.metrics() {
                        let (pw, ph) = metrics.physical_size();
                        let scale_pct = (metrics.scaling * 100.0).round().clamp(100.0, 500.0) as u32;
                        if pw >= 200 && ph >= 200 {
                            sched(pw, ph, scale_pct, true);
                        }
                    }
                }
                Some(factor) => {
                    let (rw, rh) = rem_sz.lock().map(|g| *g).unwrap_or((1280, 800));
                    let _ = surf.place_layer(
                        0,
                        Placement::Rect {
                            x: 0.0,
                            y: 0.0,
                            width: f64::from(rw) * factor,
                            height: f64::from(rh) * factor,
                        },
                        Interpolation::High,
                        1.0,
                    );
                }
            }
        })
    };

    // Helper to start VM & schedule auto-connect after a short boot delay
    let trigger_start_and_connect: Rc<dyn Fn()> = {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        let starter = Rc::clone(&start_session);
        let ui_delay = scope.channel(move |_: ()| {
            let (w, h) = desired_size_sig.get_untracked();
            starter(mode_sig.get_untracked(), w, h);
        });
        Rc::new(move || {
            overlay_text_sig.set(format!("Starting '{vname}' and connecting VMConnect console..."));
            status_sig.set(format!("Starting {vname}..."));
            backend.send(BackendCmd::VmPower {
                server_key: sk.clone(),
                vm_id: vid.clone(),
                vm_name: vname.clone(),
                action: MachineAction::Start,
            });
            let tx = ui_delay.clone();
            backend.runtime().spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let _ = tx.send(());
            });
        })
    };

    // -------------------------------------------------------------------------
    // Native VMConnect Menu Bar (File, Action, Media, Clipboard, View)
    // -------------------------------------------------------------------------
    let menu_bar = {
        let st_settings = state.clone();
        let sk_settings = server_key.clone();
        let vid_settings = vm.id.clone();

        let st_disp = state.clone();
        let starter_disp = Rc::clone(&start_session);
        let dyn_flag_disp = Arc::clone(&dynamic_resize_flag);

        let win_exit = window.clone();

        let cad_holder = Arc::clone(&input_tx_holder);
        let start_fn = Rc::clone(&trigger_start_and_connect);

        let b_off = state.backend.clone();
        let sk_off = server_key.clone();
        let vid_off = vm.id.clone();
        let vname_off = vm.name.clone();

        let b_shut = state.backend.clone();
        let sk_shut = server_key.clone();
        let vid_shut = vm.id.clone();
        let vname_shut = vm.name.clone();

        let b_save = state.backend.clone();
        let sk_save = server_key.clone();
        let vid_save = vm.id.clone();
        let vname_save = vm.name.clone();

        let b_pause = state.backend.clone();
        let sk_pause = server_key.clone();
        let vid_pause = vm.id.clone();
        let vname_pause = vm.name.clone();

        let b_reset = state.backend.clone();
        let sk_reset = server_key.clone();
        let vid_reset = vm.id.clone();
        let vname_reset = vm.name.clone();

        let b_cp = state.backend.clone();
        let sk_cp = server_key.clone();
        let vid_cp = vm.id.clone();
        let vname_cp = vm.name.clone();

        let b_rev = state.backend.clone();
        let sk_rev = server_key.clone();
        let vid_rev = vm.id.clone();
        let vname_rev = vm.name.clone();

        let st_iso = state.clone();
        let sk_iso = server_key.clone();
        let vid_iso = vm.id.clone();
        let vname_iso = vm.name.clone();

        let st_fd = state.clone();
        let sk_fd = server_key.clone();
        let vid_fd = vm.id.clone();

        let b_fde = state.backend.clone();
        let sk_fde = server_key.clone();
        let vid_fde = vm.id.clone();

        let st_clip = state.clone();
        let clip_holder = Arc::clone(&input_tx_holder);
        let clip_os_holder = Arc::clone(&input_tx_holder);
        let fb_capture = Arc::clone(&framebuffer);
        let vname_capture = vm.name.clone();
        let st_about = state.clone();

        let starter_mode = Rc::clone(&start_session);
        let dyn_flag_menu = Arc::clone(&dynamic_resize_flag);
        let surf_menu = surface.clone();
        let sched_menu = Arc::clone(&schedule_resize);
        let win_fs = window.clone();
        let z_auto = Rc::clone(&apply_zoom);
        let z_50 = Rc::clone(&apply_zoom);
        let z_75 = Rc::clone(&apply_zoom);
        let z_100 = Rc::clone(&apply_zoom);
        let z_125 = Rc::clone(&apply_zoom);
        let z_150 = Rc::clone(&apply_zoom);
        let z_200 = Rc::clone(&apply_zoom);

        MenuBar::new()
            .submenu("_File", |file| {
                file.action("_Settings...", None, move || {
                    dialogs::open_vm_settings_dialog(&st_settings, sk_settings.clone(), vid_settings.clone());
                });
                file.action("_Display Options...", None, move || {
                    let _ = open_display_options_dialog(
                        &st_disp,
                        mode_sig,
                        desired_size_sig,
                        dynamic_resize_sig,
                        Arc::clone(&dyn_flag_disp),
                        Rc::clone(&starter_disp),
                    );
                });
                file.separator();
                file.action("E_xit", Some(Shortcut::primary(Key::W)), move || {
                    let _ = win_exit.close();
                });
            })
            .submenu("_Action", |act| {
                act.action("Ctrl+Alt+_Delete", None, move || {
                    if let Ok(guard) = cad_holder.lock()
                        && let Some(tx) = guard.as_ref()
                    {
                        let _ = tx.send(ConsoleInput::SendCtrlAltDel);
                    }
                });
                act.separator();
                act.action("_Start / Resume", None, move || start_fn());
                act.action("Turn _Off", None, move || {
                    b_off.send(BackendCmd::VmPower {
                        server_key: sk_off.clone(),
                        vm_id: vid_off.clone(),
                        vm_name: vname_off.clone(),
                        action: MachineAction::TurnOff,
                    });
                });
                act.action("Shut _Down", None, move || {
                    b_shut.send(BackendCmd::VmShutDown {
                        server_key: sk_shut.clone(),
                        vm_id: vid_shut.clone(),
                        vm_name: vname_shut.clone(),
                        force: false,
                    });
                });
                act.action("Sa_ve", None, move || {
                    b_save.send(BackendCmd::VmPower {
                        server_key: sk_save.clone(),
                        vm_id: vid_save.clone(),
                        vm_name: vname_save.clone(),
                        action: MachineAction::Save,
                    });
                });
                act.action("_Pause", None, move || {
                    b_pause.send(BackendCmd::VmPower {
                        server_key: sk_pause.clone(),
                        vm_id: vid_pause.clone(),
                        vm_name: vname_pause.clone(),
                        action: MachineAction::Pause,
                    });
                });
                act.action("_Reset", None, move || {
                    b_reset.send(BackendCmd::VmPower {
                        server_key: sk_reset.clone(),
                        vm_id: vid_reset.clone(),
                        vm_name: vname_reset.clone(),
                        action: MachineAction::Reset,
                    });
                });
                act.separator();
                act.action("_Checkpoint", None, move || {
                    b_cp.send(BackendCmd::CreateCheckpoint {
                        server_key: sk_cp.clone(),
                        vm_id: vid_cp.clone(),
                        vm_name: vname_cp.clone(),
                        name: None,
                    });
                });
                act.action("R_evert", None, move || {
                    b_rev.send(BackendCmd::RevertCurrentCheckpoint {
                        server_key: sk_rev.clone(),
                        vm_id: vid_rev.clone(),
                        vm_name: vname_rev.clone(),
                    });
                });
            })
            .submenu("_Media", |media| {
                media.action("DVD Drive — _Insert / Eject Disk (.iso)...", None, move || {
                    open_dvd_media_dialog(&st_iso, sk_iso.clone(), vid_iso.clone(), vname_iso.clone());
                });
                media.separator();
                media.action("Diskette Drive — Insert _Floppy (.vfd)...", None, move || {
                    let st_ok = st_fd.clone();
                    let sk = sk_fd.clone();
                    let vid = vid_fd.clone();
                    let _ = dialogs::open_prompt_dialog(
                        &st_fd,
                        "Insert Virtual Floppy Disk",
                        "Virtual floppy disk path (.vfd) on Hyper-V host:",
                        "",
                        "Insert",
                        move |path| {
                            st_ok.backend.send(BackendCmd::SetFloppyMedia {
                                server_key: sk.clone(),
                                vm_id: vid.clone(),
                                vfd_path: Some(path),
                            });
                        },
                    );
                });
                media.action("Diskette Drive — _Eject Floppy", None, move || {
                    b_fde.send(BackendCmd::SetFloppyMedia {
                        server_key: sk_fde.clone(),
                        vm_id: vid_fde.clone(),
                        vfd_path: None,
                    });
                });
            })
            .submenu("_Clipboard", |clip| {
                clip.action("_Type Clipboard Text", None, move || {
                    if let Some(text) = read_os_clipboard_text()
                        && !text.is_empty()
                    {
                        if let Ok(guard) = clip_os_holder.lock()
                            && let Some(tx) = guard.as_ref()
                        {
                            let _ = tx.send(ConsoleInput::TypeText(text));
                            status_sig.set("Typed OS clipboard text into virtual machine.".to_owned());
                        }
                    } else {
                        status_sig.set("Clipboard does not contain text.".to_owned());
                    }
                });
                clip.action("Type _Custom Text...", None, move || {
                    let holder = Arc::clone(&clip_holder);
                    let _ = dialogs::open_prompt_dialog(
                        &st_clip,
                        "Type Text into VM Console",
                        "Text to type as virtual keyboard scancodes:",
                        "",
                        "Type Text",
                        move |text| {
                            if let Ok(guard) = holder.lock()
                                && let Some(tx) = guard.as_ref()
                            {
                                let _ = tx.send(ConsoleInput::TypeText(text));
                            }
                        },
                    );
                });
                clip.separator();
                clip.action("Capture _Screen (Save PNG)...", None, move || {
                    let snapshot = fb_capture.lock().ok().map(|g| (g.0, g.1, g.2.clone()));
                    if let Some((w, h, bgra)) = snapshot
                        && w > 0
                        && h > 0
                        && bgra.len() == usize::from(w) * usize::from(h) * 4
                    {
                        match save_bgra_screenshot_png(&vname_capture, w, h, &bgra) {
                            Ok(path) => status_sig.set(format!("Screenshot saved to {}", path.display())),
                            Err(err) => status_sig.set(format!("Failed to save screenshot: {err}")),
                        }
                    } else {
                        status_sig.set("No rendered frame available to capture yet.".to_owned());
                    }
                });
            })
            .submenu("_View", |view| {
                view.action("_Toggle Enhanced / Basic Session", None, move || {
                    let next = match mode_sig.get_untracked() {
                        SessionMode::Enhanced => SessionMode::Basic,
                        _ => SessionMode::Enhanced,
                    };
                    mode_sig.set(next);
                    let (w, h) = desired_size_sig.get_untracked();
                    starter_mode(next, w, h);
                });
                view.action("Toggle _Dynamic Resize (Fit Window)", None, move || {
                    let next = !dynamic_resize_sig.get_untracked();
                    dynamic_resize_sig.set(next);
                    dyn_flag_menu.store(next, Ordering::Relaxed);
                    if next && let Ok(metrics) = surf_menu.metrics() {
                        let (pw, ph) = metrics.physical_size();
                        let scale_pct = (metrics.scaling * 100.0).round().clamp(100.0, 500.0) as u32;
                        if pw >= 200 && ph >= 200 {
                            sched_menu(pw, ph, scale_pct, true);
                        }
                    }
                });
                view.action("_Full Screen", Some(Shortcut::primary(Key::F)), move || {
                    let is_fs = matches!(win_fs.window_state(), Ok(WindowState::FullScreen));
                    let _ = win_fs.set_window_state(if is_fs {
                        WindowState::Normal
                    } else {
                        WindowState::FullScreen
                    });
                });
                view.separator();
                view.action("Zoom: _Auto (Fit Window)", None, move || z_auto(None, "Auto"));
                view.action("Zoom: 50%", None, move || z_50(Some(0.5), "50%"));
                view.action("Zoom: 75%", None, move || z_75(Some(0.75), "75%"));
                view.action("Zoom: 100%", None, move || z_100(Some(1.0), "100%"));
                view.action("Zoom: 125%", None, move || z_125(Some(1.25), "125%"));
                view.action("Zoom: 150%", None, move || z_150(Some(1.5), "150%"));
                view.action("Zoom: 200%", None, move || z_200(Some(2.0), "200%"));
            })
            .submenu("_Help", |help| {
                help.action("_About Virtual Machine Connection...", None, move || {
                    let _ = dialogs::open_about_dialog(&st_about);
                });
            })
    };

    // -------------------------------------------------------------------------
    // Toolbar Buttons
    // -------------------------------------------------------------------------
    let toolbar = StackPanel::new()?;
    toolbar.set_orientation(Orientation::Horizontal)?;
    toolbar.set_spacing(2.0)?;

    let add_tb_btn = |panel: &StackPanel,
                      svg: &'static str,
                      label: &str,
                      tint: Option<rustolonia::Color>,
                      on_click: Box<dyn FnMut()>|
     -> Result<()> {
        let btn = Button::new()?;
        btn.classes()?.add("toolbar")?;
        let row = StackPanel::new()?;
        row.set_orientation(Orientation::Horizontal)?;
        row.set_spacing(5.0)?;
        row.children()?.add(icons::icon_el(svg, 14.0, tint).build(&scope)?)?;
        let tb = TextBlock::new()?;
        tb.set_text(label)?;
        tb.set_vertical_alignment(VerticalAlignment::Center)?;
        row.children()?.add(tb)?;
        btn.set_content(&row)?;
        let mut cb = on_click;
        btn.on_click(&scope, move |_| {
            cb();
        })?;
        panel.children()?.add(btn)?;
        Ok(())
    };

    {
        let holder = Arc::clone(&input_tx_holder);
        add_tb_btn(
            &toolbar,
            icons::SHIELD,
            "Ctrl+Alt+Del",
            Some(theme::ACCENT),
            Box::new(move || {
                if let Ok(guard) = holder.lock()
                    && let Some(tx) = guard.as_ref()
                {
                    let _ = tx.send(ConsoleInput::SendCtrlAltDel);
                }
            }),
        )?;
    }
    {
        let start_fn = Rc::clone(&trigger_start_and_connect);
        add_tb_btn(
            &toolbar,
            icons::PLAY,
            "Start",
            Some(theme::SUCCESS),
            Box::new(move || start_fn()),
        )?;
    }
    {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        add_tb_btn(
            &toolbar,
            icons::POWER,
            "Shut Down",
            None,
            Box::new(move || {
                backend.send(BackendCmd::VmShutDown {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    vm_name: vname.clone(),
                    force: false,
                });
            }),
        )?;
    }
    {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        add_tb_btn(
            &toolbar,
            icons::STOP,
            "Turn Off",
            Some(theme::DANGER),
            Box::new(move || {
                backend.send(BackendCmd::VmPower {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    vm_name: vname.clone(),
                    action: MachineAction::TurnOff,
                });
            }),
        )?;
    }
    {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        add_tb_btn(
            &toolbar,
            icons::SAVE,
            "Save",
            None,
            Box::new(move || {
                backend.send(BackendCmd::VmPower {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    vm_name: vname.clone(),
                    action: MachineAction::Save,
                });
            }),
        )?;
    }
    {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        add_tb_btn(
            &toolbar,
            icons::PAUSE,
            "Pause",
            Some(theme::WARNING),
            Box::new(move || {
                backend.send(BackendCmd::VmPower {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    vm_name: vname.clone(),
                    action: MachineAction::Pause,
                });
            }),
        )?;
    }
    {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        add_tb_btn(
            &toolbar,
            icons::RESET,
            "Reset",
            None,
            Box::new(move || {
                backend.send(BackendCmd::VmPower {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    vm_name: vname.clone(),
                    action: MachineAction::Reset,
                });
            }),
        )?;
    }
    {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        add_tb_btn(
            &toolbar,
            icons::CHECKPOINT,
            "Checkpoint",
            None,
            Box::new(move || {
                backend.send(BackendCmd::CreateCheckpoint {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    vm_name: vname.clone(),
                    name: None,
                });
            }),
        )?;
    }
    {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        add_tb_btn(
            &toolbar,
            icons::REVERT,
            "Revert",
            Some(theme::WARNING),
            Box::new(move || {
                backend.send(BackendCmd::RevertCurrentCheckpoint {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    vm_name: vname.clone(),
                });
            }),
        )?;
    }
    {
        let starter = Rc::clone(&start_session);
        add_tb_btn(
            &toolbar,
            icons::CONNECT_CONSOLE,
            "Enhanced/Basic",
            Some(theme::ACCENT),
            Box::new(move || {
                let next = match mode_sig.get_untracked() {
                    SessionMode::Enhanced => SessionMode::Basic,
                    _ => SessionMode::Enhanced,
                };
                mode_sig.set(next);
                let (w, h) = desired_size_sig.get_untracked();
                starter(next, w, h);
            }),
        )?;
    }
    {
        let st_d = state.clone();
        let starter = Rc::clone(&start_session);
        let dyn_flag = Arc::clone(&dynamic_resize_flag);
        add_tb_btn(
            &toolbar,
            icons::SETTINGS,
            "Display",
            None,
            Box::new(move || {
                let _ = open_display_options_dialog(
                    &st_d,
                    mode_sig,
                    desired_size_sig,
                    dynamic_resize_sig,
                    Arc::clone(&dyn_flag),
                    Rc::clone(&starter),
                );
            }),
        )?;
    }
    {
        let starter = Rc::clone(&start_session);
        add_tb_btn(
            &toolbar,
            icons::REFRESH,
            "Reconnect",
            None,
            Box::new(move || {
                let (w, h) = desired_size_sig.get_untracked();
                starter(mode_sig.get_untracked(), w, h);
            }),
        )?;
    }
    {
        let win_fs = window.clone();
        add_tb_btn(
            &toolbar,
            icons::CONNECT_CONSOLE,
            "Full Screen",
            None,
            Box::new(move || {
                let is_fs = matches!(win_fs.window_state(), Ok(WindowState::FullScreen));
                let _ = win_fs.set_window_state(if is_fs {
                    WindowState::Normal
                } else {
                    WindowState::FullScreen
                });
            }),
        )?;
    }
    {
        let st_s = state.clone();
        let sk_s = server_key;
        let vid_s = vm.id.clone();
        add_tb_btn(
            &toolbar,
            icons::SETTINGS,
            "Settings",
            None,
            Box::new(move || {
                dialogs::open_vm_settings_dialog(&st_s, sk_s.clone(), vid_s.clone());
            }),
        )?;
    }

    let toolbar_border = Border::new()?;
    toolbar_border.classes()?.add("toolbar-strip")?;
    toolbar_border.set_child(&toolbar)?;
    DockPanel::set_dock(&toolbar_border, Dock::Top)?;

    // Status bar
    let status_row = DockPanel::new()?;
    let res_tb = TextBlock::new()?;
    res_tb.classes()?.add("muted")?;
    res_tb.set_horizontal_alignment(HorizontalAlignment::Right)?;
    DockPanel::set_dock(&res_tb, Dock::Right)?;
    let status_tb = TextBlock::new()?;
    status_tb.classes()?.add("muted")?;
    status_row.children()?.add(res_tb.clone())?;
    status_row.children()?.add(status_tb.clone())?;

    let status_border = Border::new()?;
    status_border.classes()?.add("status-bar")?;
    status_border.set_child(&status_row)?;
    DockPanel::set_dock(&status_border, Dock::Bottom)?;

    let _ = scope.effect(move || {
        let _ = status_tb.set_text(status_sig.get());
        Ok(())
    });
    let _ = scope.effect(move || {
        let dyn_label = if dynamic_resize_sig.get() && dc_ready_sig.get() {
            "  •  Dynamic Resize"
        } else if dynamic_resize_sig.get() {
            "  •  Auto-Fit"
        } else {
            ""
        };
        let _ = res_tb.set_text(format!(
            "{}{dyn_label}  •  Zoom: {}",
            resolution_sig.get(),
            zoom_label_sig.get()
        ));
        Ok(())
    });

    // Center viewport Grid: PixelSurface + Off/Saved/Paused overlay card
    let viewport = Grid::new()?;
    viewport.children()?.add(surface.control().clone())?;

    let overlay = Border::new()?;
    overlay.set_background(rustolonia::color!("#141418e8"))?;
    let ov_card = Border::new()?;
    ov_card.classes()?.add("card")?;
    ov_card.set_horizontal_alignment(HorizontalAlignment::Center)?;
    ov_card.set_vertical_alignment(VerticalAlignment::Center)?;
    ov_card.set_width(440.0)?;

    let ov_stack = StackPanel::new()?;
    ov_stack.set_orientation(Orientation::Vertical)?;
    ov_stack.set_spacing(12.0)?;
    ov_stack.set_horizontal_alignment(HorizontalAlignment::Center)?;

    let ov_title = TextBlock::new()?;
    ov_title.classes()?.add("dialog-title")?;
    ov_title.set_foreground(rustolonia::color!("#f3f4f6"))?;
    ov_title.set_text(&vm.name)?;
    ov_title.set_horizontal_alignment(HorizontalAlignment::Center)?;

    let ov_msg = TextBlock::new()?;
    ov_msg.set_foreground(rustolonia::color!("#b8c0cc"))?;
    ov_msg.set_font_size(12.5)?;
    ov_msg.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
    ov_msg.set_horizontal_alignment(HorizontalAlignment::Center)?;

    let ov_btns = StackPanel::new()?;
    ov_btns.set_orientation(Orientation::Horizontal)?;
    ov_btns.set_spacing(8.0)?;
    ov_btns.set_horizontal_alignment(HorizontalAlignment::Center)?;

    let ov_start = Button::new()?;
    ov_start.classes()?.add("primary")?;
    ov_start.set_content(if vm.state.is_paused() { "Resume" } else { "Start" })?;
    {
        let start_fn = Rc::clone(&trigger_start_and_connect);
        ov_start.on_click(&scope, move |_| start_fn())?;
    }

    let ov_connect = Button::new()?;
    ov_connect.set_background(rustolonia::color!("#ffffff26"))?;
    ov_connect.set_foreground(rustolonia::color!("#f3f4f6"))?;
    ov_connect.set_content("Connect Anyway")?;
    {
        let starter = Rc::clone(&start_session);
        ov_connect.on_click(&scope, move |_| {
            overlay_visible_sig.set(false);
            let (w, h) = desired_size_sig.get_untracked();
            starter(mode_sig.get_untracked(), w, h);
        })?;
    }

    ov_btns.children()?.add(ov_start)?;
    ov_btns.children()?.add(ov_connect)?;
    ov_stack.children()?.add(ov_title)?;
    ov_stack.children()?.add(ov_msg.clone())?;
    ov_stack.children()?.add(ov_btns)?;
    ov_card.set_child(&ov_stack)?;
    overlay.set_child(&ov_card)?;
    viewport.children()?.add(overlay.clone())?;

    {
        let ov_ref = overlay;
        let msg_ref = ov_msg;
        let _ = scope.effect(move || {
            let _ = ov_ref.set_visible(overlay_visible_sig.get());
            let _ = msg_ref.set_text(overlay_text_sig.get());
            Ok(())
        });
    }

    let root = DockPanel::new()?;
    let menu_ctrl = scope.native_menu_bar_el().build(&scope)?;
    DockPanel::set_dock(&menu_ctrl, Dock::Top)?;
    root.children()?.add(menu_ctrl)?;
    root.children()?.add(toolbar_border)?;
    root.children()?.add(status_border)?;
    root.children()?.add(viewport)?;

    window.set_content(&root)?;
    let built_menu = menu_bar.build(&scope)?;
    scope.set_window_menu(&window, Some(&built_menu))?;

    let disconnect_on_close = input_tx_holder;
    window.on_closing(&scope, move |_| {
        if let Ok(mut guard) = disconnect_on_close.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(ConsoleInput::Disconnect);
        }
    })?;

    scope.mount(window)?;

    // Kick off the IronRDP VMConnect connection immediately if the VM is already running!
    if is_initially_running {
        let (w, h) = desired_size_sig.get_untracked();
        start_session(initial_mode, w, h);
    }
    Ok(())
}

/// VMConnect Display & Enhanced Session Connection Options dialog.
fn open_display_options_dialog(
    state: &AppState,
    mode_sig: rustolonia::Signal<SessionMode>,
    desired_size_sig: rustolonia::Signal<(u16, u16)>,
    dynamic_resize_sig: rustolonia::Signal<bool>,
    dynamic_resize_flag: Arc<AtomicBool>,
    start_session: Rc<dyn Fn(SessionMode, u16, u16)>,
) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title("Display Configuration - Virtual Machine Connection")?;
    window.set_width(450.0)?;
    window.set_height(320.0)?;

    let root = DockPanel::new()?;
    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("Display Configuration")?;
    body.children()?.add(title)?;

    let lbl = TextBlock::new()?;
    lbl.set_text("Desktop resolution (when dynamic resize is off):")?;
    body.children()?.add(lbl)?;

    let (cur_w, cur_h) = desired_size_sig.get_untracked();
    let res_combo = ComboBox::new()?;
    let mut sel = 2i32;
    for (idx, (w, h, label)) in RESOLUTIONS.iter().enumerate() {
        let item = ComboBoxItem::new()?;
        item.set_content(*label)?;
        res_combo.items()?.add(item)?;
        if *w == cur_w && *h == cur_h {
            sel = idx as i32;
        }
    }
    res_combo.set_selected_index(sel)?;
    body.children()?.add(res_combo.clone())?;

    let dyn_cb = CheckBox::new()?;
    dyn_cb.set_content("Dynamically resize desktop to match window size (MS-RDPEDISP)")?;
    dyn_cb.set_checked(Some(dynamic_resize_sig.get_untracked()))?;
    body.children()?.add(dyn_cb.clone())?;

    let esm_cb = CheckBox::new()?;
    esm_cb.set_content("Use Enhanced Session Mode (RDP over VMBus)")?;
    esm_cb.set_checked(Some(mode_sig.get_untracked() == SessionMode::Enhanced))?;
    body.children()?.add(esm_cb.clone())?;

    let footer = StackPanel::new()?;
    footer.set_orientation(Orientation::Horizontal)?;
    footer.set_horizontal_alignment(HorizontalAlignment::Right)?;
    footer.set_spacing(8.0)?;
    footer.set_margin(Thickness::uniform(12.0))?;

    let ok_btn = Button::new()?;
    ok_btn.classes()?.add("primary")?;
    ok_btn.set_content("Connect")?;
    {
        let st = state.clone();
        let win = window.clone();
        ok_btn.on_click(&scope, move |_| {
            let idx = usize::try_from(res_combo.selected_index().unwrap_or(2)).unwrap_or(2);
            let (w, h, _) = *RESOLUTIONS.get(idx).unwrap_or(&(1280, 800, ""));
            let enhanced = esm_cb.is_checked().ok().flatten() == Some(true);
            let dyn_resize = dyn_cb.is_checked().ok().flatten() == Some(true);
            let next_mode = if enhanced {
                SessionMode::Enhanced
            } else {
                SessionMode::Basic
            };
            desired_size_sig.set((w, h));
            mode_sig.set(next_mode);
            dynamic_resize_sig.set(dyn_resize);
            dynamic_resize_flag.store(dyn_resize, Ordering::Relaxed);
            {
                let mut prefs = st.preferences.borrow_mut();
                prefs.prefer_enhanced_session = enhanced;
                let _ = prefs.save();
            }
            start_session(next_mode, w, h);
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

    root.children()?.add(footer_border)?;
    root.children()?.add(body)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

const fn map_mouse_button(button: UiMouseButton) -> Option<RdpMouseButton> {
    match button {
        UiMouseButton::Left => Some(RdpMouseButton::Left),
        UiMouseButton::Right => Some(RdpMouseButton::Right),
        UiMouseButton::Middle => Some(RdpMouseButton::Middle),
        UiMouseButton::X1 => Some(RdpMouseButton::X1),
        UiMouseButton::X2 => Some(RdpMouseButton::X2),
        UiMouseButton::None => None,
    }
}

/// Direct VMConnect DVD Drive Media manager (Insert `.iso` or Eject without opening full VM Settings).
fn open_dvd_media_dialog(state: &AppState, server_key: String, vm_id: String, vm_name: String) {
    let st = state.clone();
    state.dialog_handlers.borrow_mut().on_vm_dvd_drives = Some(Box::new(move |sk, vid, drives| {
        let _ = show_dvd_media_window(&st, sk, vid, &vm_name, drives);
    }));
    state.backend.send(BackendCmd::LoadVmDvdDrives { server_key, vm_id });
}

fn show_dvd_media_window(
    state: &AppState,
    server_key: String,
    vm_id: String,
    vm_name: &str,
    drives: Vec<VmDriveAttachment>,
) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(format!("DVD Drive Media — {vm_name}"))?;
    window.set_width(560.0)?;
    window.set_height(360.0)?;

    let root = DockPanel::new()?;
    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(18.0))?;
    body.set_spacing(10.0)?;

    let title = TextBlock::new()?;
    title.classes()?.add("dialog-title")?;
    title.set_text("DVD Drive Media")?;
    body.children()?.add(title)?;

    if drives.is_empty() {
        let empty = TextBlock::new()?;
        empty.classes()?.add("muted")?;
        empty.set_text("No DVD drives are attached to this virtual machine. Add a DVD drive in VM Settings first.")?;
        empty.set_text_wrapping(rustolonia::TextWrapping::Wrap)?;
        body.children()?.add(empty)?;
    } else {
        for drv in drives {
            let card = Border::new()?;
            card.classes()?.add("card")?;
            let stack = StackPanel::new()?;
            stack.set_orientation(Orientation::Vertical)?;
            stack.set_spacing(6.0)?;

            let hdr = TextBlock::new()?;
            hdr.set_text(format!(
                "{} {} Location {} (DVD Drive)",
                drv.controller_kind.label(),
                drv.controller_number,
                drv.controller_location
            ))?;
            stack.children()?.add(hdr)?;

            let iso_box = rustolonia::TextBox::new()?;
            iso_box.set_text(&drv.host_resource_path)?;
            iso_box.set_placeholder_text(r"C:\ISOs\image.iso on Hyper-V host")?;
            stack.children()?.add(iso_box.clone())?;

            let btn_row = StackPanel::new()?;
            btn_row.set_orientation(Orientation::Horizontal)?;
            btn_row.set_spacing(8.0)?;

            let insert_btn = Button::new()?;
            insert_btn.classes()?.add("primary")?;
            insert_btn.set_content("Insert Disk (.iso)")?;
            {
                let st = state.clone();
                let sk = server_key.clone();
                let vid = vm_id.clone();
                let dp = drv.drive_path.clone();
                let ib = iso_box.clone();
                insert_btn.on_click(&scope, move |_| {
                    let path = ib.text().ok().flatten().unwrap_or_default().trim().to_owned();
                    if !path.is_empty() {
                        st.backend.send(BackendCmd::SetDvdMedia {
                            server_key: sk.clone(),
                            vm_id: vid.clone(),
                            drive_path: dp.clone(),
                            iso_path: Some(path),
                        });
                    }
                })?;
            }

            let eject_btn = Button::new()?;
            eject_btn.set_content("Eject")?;
            {
                let st = state.clone();
                let sk = server_key.clone();
                let vid = vm_id.clone();
                let dp = drv.drive_path;
                let ib = iso_box;
                eject_btn.on_click(&scope, move |_| {
                    let _ = ib.set_text("");
                    st.backend.send(BackendCmd::SetDvdMedia {
                        server_key: sk.clone(),
                        vm_id: vid.clone(),
                        drive_path: dp.clone(),
                        iso_path: None,
                    });
                })?;
            }

            btn_row.children()?.add(insert_btn)?;
            btn_row.children()?.add(eject_btn)?;
            stack.children()?.add(btn_row)?;
            card.set_child(&stack)?;
            body.children()?.add(card)?;
        }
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

    let scroller = rustolonia::ScrollViewer::new()?;
    scroller.set_content(&body)?;
    root.children()?.add(footer_border)?;
    root.children()?.add(scroller)?;
    window.set_content(&root)?;
    scope.mount(window)?;
    Ok(())
}

/// Read plain text from the host OS clipboard (Windows native API, macOS `pbpaste`, Linux `wl-paste`/`xclip`).
#[cfg(windows)]
fn read_os_clipboard_text() -> Option<String> {
    const CF_UNICODETEXT: u32 = 13;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(hwnd: *mut std::ffi::c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(format: u32) -> *mut std::ffi::c_void;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalLock(hmem: *mut std::ffi::c_void) -> *const u16;
        fn GlobalUnlock(hmem: *mut std::ffi::c_void) -> i32;
    }
    // SAFETY: Passing NULL opens the clipboard associated with the current task.
    if unsafe { OpenClipboard(std::ptr::null_mut()) } == 0 {
        return None;
    }
    // SAFETY: Clipboard is open; requesting standard CF_UNICODETEXT handle.
    let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
    let mut out = None;
    if !handle.is_null() {
        // SAFETY: Valid global memory handle returned by GetClipboardData while clipboard is open.
        let ptr = unsafe { GlobalLock(handle) };
        if !ptr.is_null() {
            let mut len = 0usize;
            loop {
                // SAFETY: Win32 ends CF_UNICODETEXT with a NUL, and `len` is not past it.
                let unit = unsafe { ptr.add(len) };
                // SAFETY: As above.
                if unsafe { unit.read() } == 0 || len == 65_536 {
                    break;
                }
                len += 1;
            }
            // SAFETY: Slice covers `len` valid UTF-16 code units before the NUL terminator.
            let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
            out = Some(String::from_utf16_lossy(slice));
            // SAFETY: Balances the matching GlobalLock call above.
            let _ = unsafe { GlobalUnlock(handle) };
        }
    }
    // SAFETY: Balances the matching OpenClipboard call above.
    let _ = unsafe { CloseClipboard() };
    out
}

#[cfg(target_os = "macos")]
fn read_os_clipboard_text() -> Option<String> {
    let out = std::process::Command::new("pbpaste").output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_os_clipboard_text() -> Option<String> {
    for (cmd, args) in [
        ("wl-paste", &["--no-newline"][..]),
        ("xclip", &["-o", "-selection", "clipboard"][..]),
        ("xsel", &["-ob"][..]),
    ] {
        if let Ok(out) = std::process::Command::new(cmd).args(args).output()
            && out.status.success()
        {
            return Some(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    }
    None
}

/// Save a BGRA8 framebuffer to a valid PNG file in the user's Pictures directory (or temp dir fallback).
fn save_bgra_screenshot_png(vm_name: &str, width: u16, height: u16, bgra: &[u8]) -> std::io::Result<PathBuf> {
    let dir = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| PathBuf::from(h).join("Pictures"))
        .filter(|p| p.exists() || std::fs::create_dir_all(p).is_ok())
        .unwrap_or_else(std::env::temp_dir);
    let safe_name: String = vm_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("VMConnect-{safe_name}-{ts}.png"));
    let png = encode_bgra_png(u32::from(width), u32::from(height), bgra);
    std::fs::write(&path, png)?;
    Ok(path)
}

/// Zero-dependency pure-Rust PNG encoder (RGBA8 via stored zlib blocks).
fn encode_bgra_png(width: u32, height: u32, bgra: &[u8]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut raw = Vec::with_capacity(h * (1 + w * 4));
    for y in 0..h {
        raw.push(0); // filter type 0 (None)
        let row = &bgra[y * w * 4..(y + 1) * w * 4];
        for px in row.as_chunks::<4>().0 {
            raw.extend_from_slice(&[px[2], px[1], px[0], 255]);
        }
    }

    // Wrap raw scanlines in valid zlib stream using uncompressed DEFLATE stored blocks.
    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65_535 + 1) * 5 + 6);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut offset = 0usize;
    while offset < raw.len() {
        let remaining = raw.len() - offset;
        let block_len = remaining.min(65_535);
        let is_final = offset + block_len == raw.len();
        zlib.push(u8::from(is_final));
        let len16 = block_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + block_len]);
        offset += block_len;
    }
    let adler = adler32(&raw);
    zlib.extend_from_slice(&adler.to_be_bytes());

    let mut out = Vec::with_capacity(zlib.len() + 64);
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &zlib);
    write_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn write_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in tag.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}
