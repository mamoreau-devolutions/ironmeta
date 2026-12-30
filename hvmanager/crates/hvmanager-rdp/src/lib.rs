//! Embedded Hyper-V VMConnect console client powered by IronRDP.
//!
//! Speaks Hyper-V's **PCB V2 → TLS → CredSSP → X.224** handshake on TCP port 2179 via
//! `ironrdp-vmconnect`, then drives the active RDP graphics and input session with
//! `ironrdp-session` and `ironrdp-input`.

pub mod keymap;
pub mod session;

pub use ironrdp_input::{MouseButton, Scancode};
pub use keymap::{key_name_to_scancode, scancodes};
pub use session::{
    ConsoleEvent, ConsoleInput, RdpError, SessionMode, VmConnectRequest, run_vmconnect_session, spawn_vmconnect_session,
};
