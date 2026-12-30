//! Embedded VMConnect Console Window powered by IronRDP (`hvmanager-rdp`) and Rustolonia `PixelSurface`.

use std::rc::Rc;
use std::sync::{Arc, Mutex};

use hvmanager_core::{MachineAction, ServerConnectionConfig, VmSummary};
use hvmanager_rdp::{
    ConsoleEvent, ConsoleInput, MouseButton as RdpMouseButton, SessionMode, VmConnectRequest, key_name_to_scancode,
    spawn_vmconnect_session,
};
use rustolonia::pixel_surface::{MouseButton as UiMouseButton, PixelFormat, PointerKind, SurfaceInput};
use rustolonia::{
    Border, Button, Dock, DockPanel, HorizontalAlignment, Orientation, PixelSurface, Result, StackPanel, TextBlock,
    VerticalAlignment, Window,
};
use tokio::sync::mpsc;

use crate::backend::BackendCmd;
use crate::icons;
use crate::state::AppState;
use crate::theme;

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

    let status_sig = scope.signal(format!("Connecting to {}...", vm.name));
    let mode_sig = scope.signal(initial_mode);
    let resolution_sig = scope.signal("1280 x 800".to_owned());

    let input_tx_holder: Arc<Mutex<Option<mpsc::UnboundedSender<ConsoleInput>>>> = Arc::new(Mutex::new(None));
    let surface_holder: Arc<Mutex<Option<PixelSurface>>> = Arc::new(Mutex::new(None));
    let remote_size: Arc<Mutex<(u16, u16)>> = Arc::new(Mutex::new((1280, 800)));

    // Create channel delivering IronRDP ConsoleEvents onto the UI thread.
    let surface_for_events = surface_holder.clone();
    let remote_size_for_events = remote_size.clone();
    let ui_events = scope.channel(move |event: ConsoleEvent| match event {
        ConsoleEvent::Connecting(msg) => {
            status_sig.set(msg);
        }
        ConsoleEvent::Connected { width, height, mode } => {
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
        ConsoleEvent::Frame { width, height, rgba } => {
            if let Ok(mut sz) = remote_size_for_events.lock() {
                *sz = (width, height);
            }
            if let Ok(guard) = surface_for_events.lock()
                && let Some(surface) = guard.as_ref()
            {
                let _ = surface.set_layer_pixels(0, u32::from(width), u32::from(height), PixelFormat::Rgba8, &rgba);
            }
        }
        ConsoleEvent::Disconnected(reason) => {
            status_sig.set(format!("Disconnected: {reason}"));
        }
        ConsoleEvent::Error(err) => {
            status_sig.set(format!("Console error: {err}"));
        }
    });

    let start_session: Rc<dyn Fn(SessionMode)> = {
        let backend = state.backend.clone();
        let server = server.clone();
        let vm_id = vm.id.clone();
        let vm_name = vm.name.clone();
        let input_holder = input_tx_holder.clone();
        let ui_events = ui_events.clone();
        Rc::new(move |mode: SessionMode| {
            // Gracefully close any existing session first.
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

            let mut req = VmConnectRequest::new(server.clone(), vm_id.clone(), vm_name.clone());
            req.mode = mode;

            let ui_forward = ui_events.clone();
            backend.runtime().spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    let _ = ui_forward.send(ev);
                }
            });
            spawn_vmconnect_session(req, in_rx, ev_tx);
        })
    };

    // Build PixelSurface forwarding pointer & keyboard input to IronRDP.
    let surface = {
        let input_holder = input_tx_holder.clone();
        let remote_size = remote_size.clone();
        let surface_ref = surface_holder.clone();
        scope.create_pixel_surface(move |input| {
            let Some(tx) = input_holder.lock().ok().and_then(|g| g.clone()) else {
                return Ok(false);
            };
            match input {
                SurfaceInput::Pointer(p) => {
                    let (rw, rh) = remote_size.lock().map(|g| *g).unwrap_or((1280, 800));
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
    if let Ok(mut guard) = surface_holder.lock() {
        *guard = Some(surface.clone());
    }

    // Paint an initial dark waiting canvas until the first RDP frame arrives.
    let init_rgba = vec![24u8; 640 * 400 * 4];
    let _ = surface.set_layer_pixels(0, 640, 400, PixelFormat::Rgba8, &init_rgba);

    // Toolbar buttons
    let toolbar = StackPanel::new()?;
    toolbar.set_orientation(Orientation::Horizontal)?;
    toolbar.set_spacing(4.0)?;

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

    // Ctrl+Alt+Del
    {
        let holder = input_tx_holder.clone();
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

    // Power controls wired directly to WMI backend
    {
        let backend = state.backend.clone();
        let sk = server_key.clone();
        let vid = vm.id.clone();
        let vname = vm.name.clone();
        add_tb_btn(
            &toolbar,
            icons::PLAY,
            "Start",
            Some(theme::SUCCESS),
            Box::new(move || {
                backend.send(BackendCmd::VmPower {
                    server_key: sk.clone(),
                    vm_id: vid.clone(),
                    vm_name: vname.clone(),
                    action: MachineAction::Start,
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

    // Enhanced / Basic mode toggle & reconnect
    {
        let starter = start_session.clone();
        add_tb_btn(
            &toolbar,
            icons::CONNECT_CONSOLE,
            "Toggle Enhanced/Basic",
            Some(theme::ACCENT),
            Box::new(move || {
                let next = match mode_sig.get_untracked() {
                    SessionMode::Enhanced => SessionMode::Basic,
                    _ => SessionMode::Enhanced,
                };
                mode_sig.set(next);
                starter(next);
            }),
        )?;
    }
    {
        let starter = start_session.clone();
        add_tb_btn(
            &toolbar,
            icons::REFRESH,
            "Reconnect",
            None,
            Box::new(move || {
                starter(mode_sig.get_untracked());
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

    // Keep status text and resolution reactive
    scope.effect(move || {
        let _ = status_tb.set_text(&status_sig.get());
        Ok(())
    });
    scope.effect(move || {
        let _ = res_tb.set_text(&resolution_sig.get());
        Ok(())
    });

    let root = DockPanel::new()?;
    root.children()?.add(toolbar_border)?;
    root.children()?.add(status_border)?;
    root.children()?.add(surface.control().clone())?;

    let window = Window::new()?;
    window.set_title(&format!(
        "{} on {} - Virtual Machine Connection",
        vm.name,
        server.label()
    ))?;
    window.set_width(1120.0)?;
    window.set_height(740.0)?;
    window.set_content(&root)?;

    let disconnect_on_close = input_tx_holder.clone();
    window.on_closing(&scope, move |_| {
        if let Ok(mut guard) = disconnect_on_close.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(ConsoleInput::Disconnect);
        }
    })?;

    scope.mount(window)?;

    // Kick off the IronRDP VMConnect connection immediately!
    start_session(initial_mode);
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
