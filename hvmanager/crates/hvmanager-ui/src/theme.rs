//! Pure-Rust Fluent-inspired styling for Hyper-V Manager (light & dark themes).

use rustolonia::{Color, FontWeight, Style, StyleSheet, Thickness, color};

pub const ACCENT: Color = color!("#0067c0");
pub const ACCENT_HOVER: Color = color!("#005a9e");
pub const SUCCESS: Color = color!("#107c10");
pub const WARNING: Color = color!("#c19c00");
pub const DANGER: Color = color!("#c42b1c");
pub const MUTED: Color = color!("#6b7280");

/// Build the application `StyleSheet` shared across the main window, dialogs, wizards, and console window.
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
        Style::select("Button.toolbar:pointerover").background(color!("#18808080")),
        // Right-pane Action link/button
        Style::select("Button.action-item")
            .background(color!("#00000000"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(8.0, 5.0)),
        Style::select("Button.action-item:pointerover").background(color!("#1a0067c0")),
        // Navigation server tree row
        Style::select("Button.nav-item")
            .background(color!("#00000000"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(8.0, 6.0)),
        Style::select("Button.nav-item:pointerover").background(color!("#14808080")),
        Style::select("Button.nav-item-selected")
            .background(color!("#260067c0"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(8.0, 6.0)),
        // VM list row
        Style::select("Button.vm-row")
            .background(color!("#00000000"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(2.0)
            .padding(Thickness::symmetric(8.0, 5.0)),
        Style::select("Button.vm-row:pointerover").background(color!("#14808080")),
        Style::select("Button.vm-row-selected")
            .background(color!("#280067c0"))
            .border_thickness(Thickness::uniform(0.0))
            .corner_radius(2.0)
            .padding(Thickness::symmetric(8.0, 5.0)),
        // Pane container & headers
        Style::select("Border.pane")
            .border_brush(color!("#33808080"))
            .border_thickness(Thickness::uniform(1.0)),
        Style::select("Border.pane-header")
            .background(color!("#12808080"))
            .border_brush(color!("#28808080"))
            .border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0))
            .padding(Thickness::symmetric(10.0, 6.0)),
        Style::select("Border.toolbar-strip")
            .background(color!("#0d808080"))
            .border_brush(color!("#28808080"))
            .border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0))
            .padding(Thickness::symmetric(8.0, 4.0)),
        Style::select("Border.status-bar")
            .background(color!("#12808080"))
            .border_brush(color!("#28808080"))
            .border_thickness(Thickness::new(1.0, 1.0, 0.0, 0.0))
            .padding(Thickness::symmetric(10.0, 4.0)),
        Style::select("Border.error-banner")
            .background(color!("#24c42b1c"))
            .border_brush(DANGER)
            .border_thickness(Thickness::uniform(1.0))
            .corner_radius(4.0)
            .padding(Thickness::symmetric(10.0, 6.0)),
        // State pill badges
        Style::select("Border.pill-running")
            .background(color!("#24107c10"))
            .corner_radius(10.0)
            .padding(Thickness::symmetric(8.0, 2.0)),
        Style::select("Border.pill-off")
            .background(color!("#22808080"))
            .corner_radius(10.0)
            .padding(Thickness::symmetric(8.0, 2.0)),
        Style::select("Border.pill-saved")
            .background(color!("#240067c0"))
            .corner_radius(10.0)
            .padding(Thickness::symmetric(8.0, 2.0)),
        Style::select("Border.pill-paused")
            .background(color!("#28c19c00"))
            .corner_radius(10.0)
            .padding(Thickness::symmetric(8.0, 2.0)),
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
