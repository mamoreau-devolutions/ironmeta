//! Cross-platform Hyper-V WMI management client and domain model.
//!
//! Built cleanly from scratch on top of `ironwmi` (`root\virtualization\v2` over WinRM and DCOM),
//! with zero dependency on MMC or Windows-only WMI COM APIs.

pub mod client;
pub mod connection;
pub mod console;
pub mod error;
pub mod follow;
pub mod format;
pub mod model;
pub mod persistence;
pub mod share;

pub use client::HyperVClient;
pub use connection::{AuthMethod, ServerConnectionConfig, TransportKind};
pub use console::{
    ConsoleFacts, ConsoleMedia, ConsolePreferences, ConsolePulse, DEFAULT_CONSOLE_PORT, EnhancedSession, MAX_ZOOM,
    MIN_ZOOM, SessionOptions, SoundPlace, ZOOM_LEVELS,
};
pub use error::{HvError, Result};
pub use follow::Follower;
pub use ironwmi::{MachineAction, WmiTransport};
pub use model::*;
pub use persistence::{
    AppPreferences, KeyboardMode, MOUSE_RELEASE_KEYS, Question, ThemePreference, default_config_path,
};
pub use share::SHARE_EXTENSION;
