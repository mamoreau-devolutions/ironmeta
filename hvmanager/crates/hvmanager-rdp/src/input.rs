//! What the user types and points at, sent to the session.

use std::time::Duration;

use ironrdp_client::rdp::{RdpInputEvent, RdpInputSender};
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations, synchronize_event};
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse_rel::{MouseRelPdu, PointerRelFlags};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

/// One notch of a mouse wheel.
const NOTCH: f64 = 120.0;
/// How long to wait when the session is slower than the user.
const RETRY: Duration = Duration::from_millis(5);

/// The keyboard and the mouse of a session. It knows what is pressed.
pub struct Input {
    state: Database,
    sender: mpsc::UnboundedSender<RdpInputEvent>,
    /// What of a wheel notch was not sent yet, vertically and horizontally.
    wheel: (f64, f64),
}

impl Input {
    pub(crate) fn new() -> (Self, mpsc::UnboundedReceiver<RdpInputEvent>) {
        let (sender, receiver) = mpsc::unbounded_channel();
        let input = Self {
            state: Database::new(),
            sender,
            wheel: (0.0, 0.0),
        };
        (input, receiver)
    }

    /// An error means that the session ended, which its events tell.
    fn send(&self, event: RdpInputEvent) {
        let _ = self.sender.send(event);
    }

    fn apply(&mut self, operation: Operation) {
        let events = self.state.apply([operation]);
        if !events.is_empty() {
            self.send(RdpInputEvent::FastPath(events));
        }
    }

    pub fn move_to(&mut self, x: u16, y: u16) {
        self.apply(Operation::MouseMove(MousePosition { x, y }));
    }

    /// Move by a distance, for a guest that only knows a mouse without position.
    pub fn move_by(&mut self, x: i16, y: i16) {
        if (x, y) != (0, 0) {
            self.send_relative(PointerRelFlags::MOVE, x, y);
        }
    }

    fn send_relative(&self, flags: PointerRelFlags, x_delta: i16, y_delta: i16) {
        let event = FastPathInputEvent::MouseEventRel(MouseRelPdu {
            flags,
            x_delta,
            y_delta,
        });
        self.send(RdpInputEvent::FastPath([event].into_iter().collect()));
    }

    pub fn button(&mut self, button: MouseButton, is_pressed: bool) {
        self.apply(if is_pressed {
            Operation::MouseButtonPressed(button)
        } else {
            Operation::MouseButtonReleased(button)
        });
    }

    /// As [`Self::button`], of a mouse without position.
    pub fn relative_button(&mut self, button: MouseButton, is_pressed: bool) {
        let mut flags = match button {
            MouseButton::Left => PointerRelFlags::BUTTON1,
            MouseButton::Right => PointerRelFlags::BUTTON2,
            MouseButton::Middle => PointerRelFlags::BUTTON3,
            MouseButton::X1 => PointerRelFlags::XBUTTON1,
            MouseButton::X2 => PointerRelFlags::XBUTTON2,
        };
        flags.set(PointerRelFlags::DOWN, is_pressed);
        self.send_relative(flags, 0, 0);
    }

    /// Turn the wheels by notches. Touchpads turn them by parts of one.
    pub fn wheel(&mut self, vertical: f64, horizontal: f64) {
        self.wheel.0 += vertical * NOTCH;
        self.wheel.1 += horizontal * NOTCH;
        let (vertical, horizontal) = (whole(&mut self.wheel.0), whole(&mut self.wheel.1));
        for (is_vertical, rotation_units) in [(true, vertical), (false, horizontal)] {
            if rotation_units != 0 {
                self.apply(Operation::WheelRotations(WheelRotations {
                    is_vertical,
                    rotation_units,
                }));
            }
        }
    }

    pub fn key(&mut self, scancode: Scancode, is_pressed: bool) {
        self.apply(if is_pressed {
            Operation::KeyPressed(scancode)
        } else {
            Operation::KeyReleased(scancode)
        });
    }

    /// The Pause key, which has no release of its own.
    pub fn pause(&self) {
        const CONTROL: u8 = 0x1D;
        const NUM_LOCK: u8 = 0x45;

        let up = KeyboardFlags::RELEASE;
        let events = [
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED1, CONTROL),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), NUM_LOCK),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED1 | up, CONTROL),
            FastPathInputEvent::KeyboardEvent(up, NUM_LOCK),
        ];
        self.send(RdpInputEvent::FastPath(events.into_iter().collect()));
    }

    pub fn is_pressed(&self, scancode: Scancode) -> bool {
        self.state.is_key_pressed(scancode)
    }

    /// Release all keys and buttons, when the session loses the focus.
    pub fn release_all(&mut self) {
        let events = self.state.release_all();
        if !events.is_empty() {
            self.send(RdpInputEvent::FastPath(events));
        }
    }

    /// Tell which lock keys are on.
    pub fn set_locks(&self, scroll: bool, number: bool, capitals: bool) {
        let event = synchronize_event(scroll, number, capitals, false);
        self.send(RdpInputEvent::FastPath([event].into_iter().collect()));
    }

    /// Only for an enhanced session: a basic one would connect again.
    pub fn resize(&self, width: u16, height: u16, scale_factor: u32) {
        self.send(RdpInputEvent::Resize {
            width,
            height,
            scale_factor,
            physical_size: None,
        });
    }
}

/// Take the whole units of a rotation.
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "the value is clamped to the range of the type"
)]
fn whole(rotation: &mut f64) -> i16 {
    let units = rotation.trunc().clamp(-f64::from(i16::MAX), f64::from(i16::MAX));
    *rotation -= units;
    units as i16
}

/// Pass the input on to the session, which takes a limited number of events at a time.
pub(crate) async fn forward(mut events: mpsc::UnboundedReceiver<RdpInputEvent>, session: RdpInputSender) {
    while let Some(mut event) = events.recv().await {
        loop {
            match session.try_send(event) {
                Ok(()) => break,
                Err(TrySendError::Full(refused)) => event = refused,
                Err(TrySendError::Closed(_)) => return,
            }
            tokio::time::sleep(RETRY).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(receiver: &mut mpsc::UnboundedReceiver<RdpInputEvent>) -> Vec<FastPathInputEvent> {
        let mut events = Vec::new();
        while let Ok(event) = receiver.try_recv() {
            if let RdpInputEvent::FastPath(list) = event {
                events.extend(list);
            }
        }
        events
    }

    #[test]
    fn parts_of_a_notch_add_up() {
        let (mut input, mut receiver) = Input::new();
        for _ in 0..3 {
            input.wheel(0.001, 0.0);
        }
        assert!(sent(&mut receiver).is_empty());
        input.wheel(1.0, 0.0);
        assert_eq!(sent(&mut receiver).len(), 1);
    }

    #[test]
    fn what_is_pressed_is_released_when_the_focus_is_lost() {
        let (mut input, mut receiver) = Input::new();
        input.key(Scancode::from_u8(false, 0x1D), true);
        input.button(MouseButton::Left, true);
        assert_eq!(sent(&mut receiver).len(), 2);
        input.release_all();
        assert_eq!(sent(&mut receiver).len(), 2);
        assert!(!input.is_pressed(Scancode::from_u8(false, 0x1D)));
    }

    #[test]
    fn a_mouse_without_position_sends_distances() {
        let (mut input, mut receiver) = Input::new();
        input.move_by(0, 0);
        input.move_by(3, -2);
        input.relative_button(MouseButton::Right, true);
        let events = sent(&mut receiver);
        let [
            FastPathInputEvent::MouseEventRel(motion),
            FastPathInputEvent::MouseEventRel(press),
        ] = events.as_slice()
        else {
            panic!("unexpected events: {events:?}");
        };
        assert_eq!((motion.x_delta, motion.y_delta), (3, -2));
        assert_eq!(press.flags, PointerRelFlags::BUTTON2 | PointerRelFlags::DOWN);
    }
}
