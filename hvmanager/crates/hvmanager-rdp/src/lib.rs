//! The console of Hyper-V virtual machines over RDP, with the client engine of IronRDP.

mod input;
pub mod keymap;
mod pnp;
mod redirection;
mod session;

pub use input::Input;
pub use ironrdp_input::{MouseButton, Scancode};
pub use keymap::scancode_of;
pub use pnp::{PnpDevice, pnp_devices};
pub use redirection::{UsbDevice, usb_devices};
pub use session::{Close, Desktop, End, Frame, Mode, MonitorArea, PointerShape, Session, SessionEvent, SessionRequest};
