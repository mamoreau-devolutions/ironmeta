//! Clean-room geometric SVG vector path icons for Hyper-V Manager.
//!
//! All paths are authored from scratch on a 24x24 viewbox for crisp HiDPI rendering
//! via Rustolonia's `PathIcon`, with zero reused external bitmap or icon resources.

use rustolonia::{Color, El, PathIcon, VerticalAlignment};

pub const SERVER: &str = "M3 4h18v6H3V4zm0 10h18v6H3v-6zm2-8v2h2V6H5zm0 10v2h2v-2H5zm4-10v2h10V6H9zm0 10v2h10v-2H9z";
pub const VM: &str = "M3 4h18v12H3V4zm2 2v8h14V6H5zm4 12h6v2H9v-2zm-3 2h12v1H6v-1z";
pub const CONNECT_CONSOLE: &str = "M2 4h20v13H2V4zm2 2v9h16V6H4zm4 13h8v2H8v-2zm2-11l4 3-4 3V8z";
pub const PLAY: &str = "M6 4l14 8-14 8V4z";
pub const STOP: &str = "M5 5h14v14H5V5z";
pub const POWER: &str = "M11 2h2v10h-2V2zm5.66 3.34l1.41-1.41A9 9 0 1 1 5.93 3.93l1.41 1.41a7 7 0 1 0 9.32 0z";
pub const SAVE: &str = "M4 3h13l3 3v15H4V3zm2 2v14h12V7.83L16.17 6H15v4H7V5H6zm3 0v3h4V5H9zm-1 8h8v5H8v-5z";
pub const PAUSE: &str = "M6 4h4v16H6V4zm8 0h4v16h-4V4z";
pub const RESET: &str = "M12 4V1L7 5l5 4V6a6 6 0 1 1-6 6H4a8 8 0 1 0 8-8z";
pub const CHECKPOINT: &str = "M4 5h16v14H4V5zm2 2v10h12V7H6zm6 2a3 3 0 1 1 0 6 3 3 0 0 1 0-6z";
pub const REVERT: &str = "M12 5a7 7 0 1 1-6.32 4H3l3.5-4.5L10 9H7.74A5 5 0 1 0 12 7V5z";
pub const SETTINGS: &str = "M10 2h4l.6 2.4a7.7 7.7 0 0 1 1.8.8l2.2-1.2 2.8 2.8-1.2 2.2c.3.6.6 1.2.8 1.8L22 10v4l-2.4.6a7.7 7.7 0 0 1-.8 1.8l1.2 2.2-2.8 2.8-2.2-1.2a7.7 7.7 0 0 1-1.8.8L14 22h-4l-.6-2.4a7.7 7.7 0 0 1-1.8-.8l-2.2 1.2-2.8-2.8 1.2-2.2a7.7 7.7 0 0 1-.8-1.8L2 14v-4l2.4-.6a7.7 7.7 0 0 1 .8-1.8L4 5.4 6.8 2.6l2.2 1.2a7.7 7.7 0 0 1 1.8-.8L10 2zm2 7a3 3 0 1 0 0 6 3 3 0 0 0 0-6z";
pub const PLUS: &str = "M11 4h2v7h7v2h-7v7h-2v-7H4v-2h7V4z";
pub const REFRESH: &str = "M17.65 6.35A7.95 7.95 0 0 0 12 4a8 8 0 1 0 7.75 10h-2.09A6 6 0 1 1 12 6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z";
pub const SWITCH: &str = "M3 7h12V4l5 4-5 4V9H3V7zm18 10H9v3l-5-4 5-4v3h12v2z";
pub const DISK: &str = "M12 3C7.03 3 3 4.79 3 7v10c0 2.21 4.03 4 9 4s9-1.79 9-4V7c0-2.21-4.03-4-9-4zm0 2c3.87 0 7 1.12 7 2s-3.13 2-7 2-7-1.12-7-2 3.13-2 7-2zm0 14c-3.87 0-7-1.12-7-2v-2.23c1.61.78 4.18 1.23 7 1.23s5.39-.45 7-1.23V17c0 .88-3.13 2-7 2z";
pub const SAN: &str =
    "M4 6h5v5H4V6zm11 0h5v5h-5V6zM9.5 13h5v5h-5v-5zM9 8h6v1H9V8zm-2 3h1v4h1.5v1H7v-5zm9 0h1v5h-2.5v-1H16v-4z";
pub const IMPORT: &str = "M12 3v10.17l3.59-3.58L17 11l-5 5-5-5 1.41-1.41L11 13.17V3h1zM4 18h16v2H4v-2z";
pub const EXPORT: &str = "M12 16V5.83l-3.59 3.58L7 8l5-5 5 5-1.41 1.41L13 5.83V16h-1zM4 18h16v2H4v-2z";
pub const DELETE: &str = "M6 7h12v13H6V7zm2 2v9h8V9H8zm1-5h6l1 1h3v2H5V5h3l1-1z";
pub const RENAME: &str = "M4 17.25V20h2.75L17.81 8.94l-2.75-2.75L4 17.25zM20.71 6.04a1 1 0 0 0 0-1.41l-1.34-1.34a1 1 0 0 0-1.41 0l-1.13 1.13 2.75 2.75 1.13-1.13z";
pub const INSPECT: &str =
    "M10 4a6 6 0 1 0 3.9 10.56l4.77 4.77 1.41-1.41-4.77-4.77A6 6 0 0 0 10 4zm0 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8z";
pub const UPGRADE: &str = "M12 3l7 7h-4v7H9v-7H5l7-7zM5 19h14v2H5v-2z";
pub const SHIELD: &str = "M12 2l8 3v6c0 5.25-3.4 9.74-8 11-4.6-1.26-8-5.75-8-11V5l8-3zm0 2.18L6 6.43V11c0 4.1 2.55 7.64 6 8.82 3.45-1.18 6-4.72 6-8.82V6.43l-6-2.25z";
pub const CPU: &str = "M7 7h10v10H7V7zm2 2v6h6V9H9zm-5 1h2v2H4v-2zm0 4h2v2H4v-2zm14-4h2v2h-2v-2zm0 4h2v2h-2v-2zM10 4h2v2h-2V4zm4 0h2v2h-2V4zm-4 14h2v2h-2v-2zm4 0h2v2h-2v-2z";
pub const MEMORY: &str = "M3 7h18v9H3V7zm2 2v5h14V9H5zm2 1h2v3H7v-3zm4 0h2v3h-2v-3zm4 0h2v3h-2v-3zM5 17h2v2H5v-2zm4 0h2v2H9v-2zm4 0h2v2h-2v-2zm4 0h2v2h-2v-2z";
pub const CONTROLLER: &str = "M3 8h18v8H3V8zm2 2v4h14v-4H5zm1 1h2v2H6v-2zm3 0h2v2H9v-2zm3 0h2v2h-2v-2zM5 17h14v2H5v-2z";
pub const FOLDER: &str = "M3 5h6l2 2h10v12H3V5zm2 4v8h14V9H5z";
pub const FILE: &str = "M6 3h8l5 5v13H6V3zm2 2v14h9V9h-4V5H8z";
pub const DVD: &str = "M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18zm0 2a7 7 0 1 0 0 14 7 7 0 0 0 0-14zm0 4a3 3 0 1 1 0 6 3 3 0 0 1 0-6zm0 2a1 1 0 1 0 0 2 1 1 0 0 0 0-2z";
pub const NETWORK: &str =
    "M9 3h6v6h-2v3h7v3h2v6h-6v-6h2v-1H6v1h2v6H2v-6h2v-3h7V9H9V3zm2 2v2h2V5h-2zM4 17v2h2v-2H4zm14 0v2h2v-2h-2z";
pub const COM_PORT: &str = "M2 7h20l-3 10H5L2 7zm2.7 2l1.8 6h11l1.8-6H4.7zM8 10h2v1.5H8V10zm3 0h2v1.5h-2V10zm3 0h2v1.5h-2V10zM9.5 12.5h2V14h-2v-1.5zm3 0h2V14h-2v-1.5z";

pub const ENHANCED: &str =
    "M3 4h18v12H3V4zm2 2v8h14V6H5zm-1 12h16v2H4v-2zM12 7l1 2.2 2.2.8-2.2.9L12 13l-1-2.1L8.8 10l2.2-.8L12 7z";
pub const KEYBOARD: &str =
    "M2 6h20v12H2V6zm2 2v8h16V8H4zm1 1h2v2H5V9zm3 0h2v2H8V9zm3 0h2v2h-2V9zm3 0h2v2h-2V9zm3 0h2v2h-2V9zM7 13h10v2H7v-2z";
pub const MOUSE: &str = "M12 2a6 6 0 0 1 6 6v8a6 6 0 0 1-12 0V8a6 6 0 0 1 6-6zm-1 2.1A4 4 0 0 0 8 8v1h3V4.1zm2 0V9h3V8a4 4 0 0 0-3-3.9zM8 11v5a4 4 0 0 0 8 0v-5H8z";
pub const LOCK: &str = "M8 10V7a4 4 0 0 1 8 0v3h2v11H6V10h2zm2 0h4V7a2 2 0 0 0-4 0v3zm1 4v3h2v-3h-2z";
pub const SHARE: &str = "M4 9h4v2H6v8h12v-8h-2V9h4v12H4V9zm8-7l5 5-1.4 1.4L13 5.8V15h-2V5.8L8.4 8.4 7 7l5-5z";
pub const MINIMIZE: &str = "M5 17h14v2H5v-2z";
pub const RESTORE: &str = "M8 4h12v12h-4v4H4V8h4V4zm2 2v2h6v6h2V6h-8zm-4 4v8h8v-8H6z";
pub const CLOSE: &str =
    "M6.4 5L12 10.6 17.6 5 19 6.4 13.4 12l5.6 5.6-1.4 1.4L12 13.4 6.4 19 5 17.6l5.6-5.6L5 6.4 6.4 5z";
pub const PIN: &str = "M8 3h8v2l-1 1v5l3 3v2h-5v5l-1 1-1-1v-5H6v-2l3-3V6L8 5V3z";

/// Create a crisp vector `PathIcon` element sized to `size`x`size` logical pixels.
pub fn icon_el(svg_data: &'static str, size: f64, tint: Option<Color>) -> El<PathIcon> {
    let mut el = PathIcon::el()
        .data(svg_data)
        .width(size)
        .height(size)
        .vertical_alignment(VerticalAlignment::Center);
    if let Some(c) = tint {
        el = el.foreground(c);
    }
    el
}
