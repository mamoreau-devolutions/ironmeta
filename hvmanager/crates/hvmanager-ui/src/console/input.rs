//! The keyboard and the mouse, on their way to the guest.

use std::rc::Rc;

use hvmanager_core::{KeyboardMode, MOUSE_RELEASE_KEYS};
use hvmanager_rdp::{Input, MouseButton, Scancode, scancode_of};
use rustolonia::Result;
use rustolonia::pixel_surface::{MouseButton as SurfaceButton, PointerInput, PointerKind, SurfaceInput};

use super::platform::{self, KeyboardHook, Keystroke, MouseTrap};
use super::{Console, with_console};

const CONTROL: [Scancode; 2] = [Scancode::from_u8(false, 0x1D), Scancode::from_u8(true, 0x1D)];
const ALT: [Scancode; 2] = [Scancode::from_u8(false, 0x38), Scancode::from_u8(true, 0x38)];
const SHIFT: [Scancode; 2] = [Scancode::from_u8(false, 0x2A), Scancode::from_u8(false, 0x36)];
const DELETE: Scancode = Scancode::from_u8(true, 0x53);
const END: Scancode = Scancode::from_u8(true, 0x4F);
const LEFT: Scancode = Scancode::from_u8(true, 0x4B);
const RIGHT: Scancode = Scancode::from_u8(true, 0x4D);
const SPACE: Scancode = Scancode::from_u8(false, 0x39);
/// Caps Lock, Num Lock and Scroll Lock.
const LOCKS: [Scancode; 3] = [
    Scancode::from_u8(false, 0x3A),
    Scancode::from_u8(false, 0x45),
    Scancode::from_u8(false, 0x46),
];

/// What the console keeps from the rest of this computer.
#[derive(Default)]
pub struct Held {
    /// The guest only takes movements of the mouse, so that the pointer of this computer has nowhere to be.
    is_relative: bool,
    /// Whether the user clicked on the screen of such a guest.
    has_mouse: bool,
    trap: Option<MouseTrap>,
    /// Where the pointer was, when it cannot be held.
    last: Option<(f64, f64)>,
    hook: Option<KeyboardHook>,
    /// The key that ended a combination of this window: its release is not for the guest.
    swallowed: Option<Scancode>,
}

impl Held {
    pub fn release_mouse(&mut self) {
        self.has_mouse = false;
        self.trap = None;
        self.last = None;
    }
}

/// What a key combination does in this window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Combination {
    CtrlAltDelete,
    Release,
}

/// What a key does while Control and Alt are pressed.
fn combination(scancode: Scancode, release_key: &str) -> Option<Combination> {
    let releases = match MOUSE_RELEASE_KEYS.iter().position(|name| *name == release_key) {
        Some(1) => scancode == RIGHT,
        Some(2) => scancode == SPACE,
        Some(3) => SHIFT.contains(&scancode),
        _ => scancode == LEFT,
    };
    if releases {
        Some(Combination::Release)
    } else {
        (scancode == END).then_some(Combination::CtrlAltDelete)
    }
}

const fn button_of(button: SurfaceButton) -> Option<MouseButton> {
    Some(match button {
        SurfaceButton::Left => MouseButton::Left,
        SurfaceButton::Right => MouseButton::Right,
        SurfaceButton::Middle => MouseButton::Middle,
        SurfaceButton::X1 => MouseButton::X1,
        SurfaceButton::X2 => MouseButton::X2,
        SurfaceButton::None => return None,
    })
}

pub fn press_ctrl_alt_delete(input: &mut Input) {
    input.release_all();
    let keys = [CONTROL[0], ALT[0], DELETE];
    for key in keys {
        input.key(key, true);
    }
    for key in keys.into_iter().rev() {
        input.key(key, false);
    }
}

fn has_control_and_alt(input: &mut Input) -> bool {
    let is_pressed = |keys: [Scancode; 2]| keys.iter().any(|key| input.is_pressed(*key));
    is_pressed(CONTROL) && is_pressed(ALT)
}

impl Console {
    /// Returns whether the event is used: the menus do not get the others.
    pub(super) fn on_input(self: &Rc<Self>, event: &SurfaceInput) -> Result<bool> {
        match event {
            SurfaceInput::Resize(_) => {
                self.surface_changed()?;
                Ok(false)
            }
            SurfaceInput::Pointer(pointer) => self.on_pointer(pointer),
            SurfaceInput::Key { down, physical_key, .. } => {
                let Some(key) = physical_key.filter(|_| self.is_connected()) else {
                    return Ok(false);
                };
                let name = format!("{key:?}");
                let scancode = scancode_of(&name);
                Ok(self.on_key(scancode, name == "Pause", *down))
            }
            SurfaceInput::Text(_) => Ok(self.is_connected()),
        }
    }

    // ---------------------------------------------------------------------
    // Keyboard
    // ---------------------------------------------------------------------

    fn on_key(self: &Rc<Self>, scancode: Option<Scancode>, is_pause: bool, is_down: bool) -> bool {
        let has_modifiers = self.with_input(has_control_and_alt).unwrap_or(false);
        if is_pause {
            if is_down && has_modifiers {
                self.with_input(Input::release_all);
                let _ = self.set_full_screen(!self.is_full_screen.get_untracked());
            } else if is_down {
                self.with_input(|input| input.pause());
            }
            return true;
        }
        let Some(scancode) = scancode else { return false };
        if !is_down
            && self
                .held
                .borrow_mut()
                .swallowed
                .take_if(|key| *key == scancode)
                .is_some()
        {
            return true;
        }
        if is_down && has_modifiers {
            let release_key = self.state.preferences.borrow().vmconnect_release_key.clone();
            match combination(scancode, &release_key) {
                Some(Combination::CtrlAltDelete) => {
                    self.held.borrow_mut().swallowed = Some(scancode);
                    self.with_input(Input::release_all);
                    self.press_ctrl_alt_delete();
                    return true;
                }
                Some(Combination::Release) if self.held.borrow().has_mouse => {
                    self.held.borrow_mut().swallowed = Some(scancode);
                    self.with_input(Input::release_all);
                    self.release_mouse();
                    return true;
                }
                _ => {}
            }
        }
        self.with_input(|input| input.key(scancode, is_down));
        true
    }

    fn on_keystroke(self: &Rc<Self>, stroke: Keystroke) -> bool {
        let scancode = Scancode::from_u8(stroke.is_extended, stroke.scancode);
        if LOCKS.contains(&scancode) && !stroke.is_pause {
            // This computer has to know them too. They come back by the window.
            return false;
        }
        self.on_key(Some(scancode), stroke.is_pause, stroke.is_down)
    }

    /// Take or give back what the preferences and the focus ask for.
    pub(super) fn update_capture(self: &Rc<Self>) {
        let is_active = self.window.is_active().unwrap_or(false);
        let has_focus = is_active && self.surface.control().is_focused().unwrap_or(false);
        let is_used = has_focus && self.is_connected();
        if !is_used {
            self.with_input(Input::release_all);
            self.release_mouse();
        }
        let mode = self.state.preferences.borrow().keyboard_mode;
        let wants_keyboard = match mode {
            KeyboardMode::Host => self.held.borrow().has_mouse,
            KeyboardMode::Vm => true,
            KeyboardMode::FullscreenOnly => self.is_full_screen.get_untracked() || self.held.borrow().has_mouse,
        };
        let has_hook = self.held.borrow().hook.is_some();
        if is_used && wants_keyboard && !has_hook {
            let id = self.id;
            let on_key = move |stroke| with_console(id, |console| console.on_keystroke(stroke)).unwrap_or(false);
            self.held.borrow_mut().hook = KeyboardHook::new(on_key);
        } else if has_hook && !(is_used && wants_keyboard) {
            self.held.borrow_mut().hook = None;
        }
        self.has_keyboard.set_if_changed(self.held.borrow().hook.is_some());
        if is_used && let Some((scroll, number, capitals)) = platform::lock_keys() {
            self.with_input(|input| input.set_locks(scroll, number, capitals));
        }
    }

    // ---------------------------------------------------------------------
    // Mouse
    // ---------------------------------------------------------------------

    pub(super) fn set_relative_mouse(self: &Rc<Self>, is_relative: bool) {
        self.held.borrow_mut().is_relative = is_relative;
        if !is_relative {
            self.release_mouse();
        }
    }

    fn release_mouse(self: &Rc<Self>) {
        let had_mouse = {
            let mut held = self.held.borrow_mut();
            let had_mouse = held.has_mouse;
            held.release_mouse();
            had_mouse
        };
        if had_mouse {
            self.has_mouse.set(false);
            let _ = self.surface.set_cursor(rustolonia::pixel_surface::Cursor::Arrow);
            self.update_capture();
        }
    }

    fn take_mouse(self: &Rc<Self>) -> Result<()> {
        {
            let mut held = self.held.borrow_mut();
            held.has_mouse = true;
            held.trap = MouseTrap::new();
        }
        self.has_mouse.set(true);
        self.surface.set_cursor(rustolonia::pixel_surface::Cursor::None)?;
        self.update_capture();
        Ok(())
    }

    fn on_pointer(self: &Rc<Self>, pointer: &PointerInput) -> Result<bool> {
        if self.is_full_screen.get_untracked() {
            self.watch_bar(pointer.y);
        }
        if !self.is_connected() {
            return Ok(false);
        }
        if pointer.kind == PointerKind::Pressed {
            self.surface.focus()?;
        }
        if self.held.borrow().is_relative {
            self.on_relative_pointer(pointer)?;
            return Ok(true);
        }
        let geometry = self.screen.geometry.get();
        let position = geometry.to_guest(self.screen.desktop.get(), pointer.x, pointer.y);
        match pointer.kind {
            PointerKind::Exited => self.place_pointer(false)?,
            PointerKind::CaptureLost => {
                self.with_input(Input::release_all);
            }
            PointerKind::Wheel => {
                self.with_input(|input| input.wheel(pointer.delta_y, pointer.delta_x));
            }
            PointerKind::Entered | PointerKind::Moved => {
                self.move_pointer(position)?;
                self.with_input(|input| input.move_to(position.0, position.1));
            }
            PointerKind::Pressed | PointerKind::Released => {
                self.with_input(|input| {
                    input.move_to(position.0, position.1);
                    if let Some(button) = button_of(pointer.button) {
                        input.button(button, pointer.kind == PointerKind::Pressed);
                    }
                });
            }
        }
        Ok(true)
    }

    /// The first click gives the mouse to the guest, until the user takes it back with the keyboard.
    fn on_relative_pointer(self: &Rc<Self>, pointer: &PointerInput) -> Result<()> {
        if !self.held.borrow().has_mouse {
            if pointer.kind == PointerKind::Pressed {
                self.take_mouse()?;
            }
            return Ok(());
        }
        match pointer.kind {
            PointerKind::Moved => {
                let (x, y) = {
                    let mut held = self.held.borrow_mut();
                    let last = held.last.replace((pointer.x, pointer.y));
                    match (&held.trap, last) {
                        (Some(trap), _) => trap.motion(),
                        (None, Some((x, y))) => (distance(x, pointer.x), distance(y, pointer.y)),
                        (None, None) => (0, 0),
                    }
                };
                let short = |value: i32| i16::try_from(value.clamp(-1000, 1000)).unwrap_or(0);
                self.with_input(|input| input.move_by(short(x), short(y)));
            }
            PointerKind::Wheel => {
                self.with_input(|input| input.wheel(pointer.delta_y, pointer.delta_x));
            }
            PointerKind::Pressed | PointerKind::Released => {
                if let Some(button) = button_of(pointer.button) {
                    self.with_input(|input| input.relative_button(button, pointer.kind == PointerKind::Pressed));
                }
            }
            PointerKind::Entered | PointerKind::Exited | PointerKind::CaptureLost => {}
        }
        Ok(())
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "positions in a window are small"
)]
fn distance(from: f64, to: f64) -> i32 {
    (to.round() - from.round()) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combinations_follow_the_preference() {
        assert_eq!(combination(LEFT, "Ctrl+Alt+Left"), Some(Combination::Release));
        assert_eq!(combination(LEFT, "Ctrl+Alt+Right"), None);
        assert_eq!(combination(SPACE, "Ctrl+Alt+Space"), Some(Combination::Release));
        assert_eq!(combination(SHIFT[1], "Ctrl+Alt+Shift"), Some(Combination::Release));
        assert_eq!(combination(END, "Ctrl+Alt+Left"), Some(Combination::CtrlAltDelete));
    }

    #[test]
    fn movements_add_up_to_the_way() {
        let way = [0.2, 0.9, 1.4, 2.6];
        let steps = way.windows(2).map(|step| distance(step[0], step[1])).sum::<i32>();
        assert_eq!(steps, distance(0.2, 2.6));
    }
}
