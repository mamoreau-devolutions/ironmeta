//! Pure-Rust Fluent-inspired styling for Hyper-V Manager (light & dark themes) and embedded app icon helper.

use std::path::PathBuf;
use std::sync::OnceLock;

use hvmanager_core::ThemePreference;
use rustolonia::{Color, FontWeight, Style, StyleSheet, ThemeVariant, Thickness, Window, color};

const APP_ICON_BYTES: &[u8] = include_bytes!("../assets/hvmanager.ico");
static APP_ICON_PATH: OnceLock<Option<String>> = OnceLock::new();

/// Materialize the embedded original `hvmanager.ico` once and apply it to `window`.
pub fn apply_app_icon(window: &Window) {
    let icon_path = APP_ICON_PATH.get_or_init(|| {
        let dir = icon_cache_dir();
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("hvmanager.ico");
        let needs_write = std::fs::metadata(&path).map_or(true, |m| m.len() != APP_ICON_BYTES.len() as u64);
        if needs_write && std::fs::write(&path, APP_ICON_BYTES).is_err() {
            return None;
        }
        Some(path.to_string_lossy().into_owned())
    });
    if let Some(path) = icon_path {
        let _ = window.set_icon(path);
    }
}

fn icon_cache_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("hvmanager");
        }
    }
    std::env::temp_dir().join("hvmanager")
}

pub const ACCENT: Color = color!("#0067c0");
pub const ACCENT_HOVER: Color = color!("#005a9e");
pub const SUCCESS: Color = color!("#2ea043");
pub const WARNING: Color = color!("#c19c00");
pub const DANGER: Color = color!("#c42b1c");
pub const MUTED: Color = color!("#6b7280");

pub const fn variant_of(theme: ThemePreference) -> ThemeVariant {
    match theme {
        ThemePreference::System => ThemeVariant::Default,
        ThemePreference::Light => ThemeVariant::Light,
        ThemePreference::Dark => ThemeVariant::Dark,
    }
}

/// Build the application `StyleSheet` shared across the main window, dialogs, wizards, and console window.
///
/// NOTE: Rustolonia's `color!("#RRGGBBAA")` macro uses CSS `#RRGGBBAA` order (alpha LAST).
pub fn build_stylesheet() -> StyleSheet {
    StyleSheet::from([
        // Primary action button
        Style::select("Button.primary")
            .background(ACCENT)
            .foreground(color!("#ffffff"))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(14.0, 6.0)),
        Style::select("Button.primary:pointerover").background(ACCENT_HOVER),
        // Danger action button
        Style::select("Button.danger")
            .background(DANGER)
            .foreground(color!("#ffffff"))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(14.0, 6.0)),
        Style::select("Button.danger:pointerover").background(color!("#a4262c")),
        // Subtle toolbar button
        Style::select("Button.toolbar")
            .background(color!("#00000000"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(8.0, 5.0)),
        Style::select("Button.toolbar:pointerover").background(color!("#8080801e")),
        // Right-pane Action link/button
        Style::select("Button.action-item")
            .background(color!("#00000000"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(8.0, 5.0)),
        Style::select("Button.action-item:pointerover").background(color!("#0067c01c")),
        // Navigation server tree row
        Style::select("Button.nav-item")
            .background(color!("#00000000"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(8.0, 6.0)),
        Style::select("Button.nav-item:pointerover").background(color!("#80808018")),
        Style::select("Button.nav-item-selected")
            .background(color!("#0067c026"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(8.0, 6.0)),
        // The names of the columns, which sort
        Style::select("Button.col-header")
            .background(color!("#00000000"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(0.0)
            .padding(Thickness::new(0.0, 5.0, 8.0, 5.0)),
        Style::select("Button.col-header:pointerover").background(color!("#80808018")),
        Style::select("Border.list-header")
            .border_brush(color!("#80808028"))
            .border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0)),
        // Compact Fluent TabItem headers (overrides Avalonia's 24pt default)
        Style::select("TabItem")
            .font_size(13.0)
            .font_weight(FontWeight::Medium)
            .min_height(32.0)
            .padding(Thickness::symmetric(12.0, 4.0)),
        // Pane container, cards & headers
        Style::select("Border.pane")
            .border_brush(color!("#80808033"))
            .border_thickness(Thickness::uniform(1.0)),
        Style::select("Border.card")
            .background(color!("#8080800f"))
            .border_brush(color!("#80808030"))
            .border_thickness(Thickness::uniform(1.0))
            .corner_radius(6.0)
            .padding(Thickness::uniform(12.0)),
        Style::select("Border.pane-header")
            .background(color!("#80808014"))
            .border_brush(color!("#80808028"))
            .border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0))
            .padding(Thickness::symmetric(10.0, 6.0)),
        Style::select("Border.toolbar-strip")
            .background(color!("#8080800e"))
            .border_brush(color!("#80808028"))
            .border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0))
            .padding(Thickness::symmetric(8.0, 4.0)),
        Style::select("Border.status-bar")
            .background(color!("#80808014"))
            .border_brush(color!("#80808028"))
            .border_thickness(Thickness::new(0.0, 1.0, 0.0, 0.0))
            .padding(Thickness::symmetric(10.0, 5.0)),
        Style::select("Border.error-banner")
            .background(color!("#c42b1c22"))
            .border_brush(DANGER)
            .border_thickness(Thickness::uniform(1.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(10.0, 6.0)),
        // Typography helpers
        Style::select("TextBlock.pane-title")
            .font_size(12.5)
            .font_weight(FontWeight::DemiBold),
        Style::select("TextBlock.section-heading")
            .font_size(11.5)
            .font_weight(FontWeight::DemiBold)
            .foreground(ACCENT),
        Style::select("TextBlock.muted").foreground(MUTED).font_size(11.5),
        Style::select("TextBlock.col-header")
            .font_size(11.5)
            .font_weight(FontWeight::DemiBold)
            .foreground(MUTED),
        Style::select("TextBlock.dialog-title")
            .font_size(17.0)
            .font_weight(FontWeight::DemiBold),
    ])
}
