//! Cross-platform PS/2 XT keyboard scancode tables for IronRDP VMConnect input.

use ironrdp_input::Scancode;

/// Well-known PS/2 scancodes for VMConnect toolbar shortcuts (such as Ctrl+Alt+Del).
pub mod scancodes {
    use ironrdp_input::Scancode;

    pub const LEFT_CTRL: Scancode = Scancode::from_u8(false, 0x1D);
    pub const LEFT_ALT: Scancode = Scancode::from_u8(false, 0x38);
    pub const LEFT_SHIFT: Scancode = Scancode::from_u8(false, 0x2A);
    pub const DELETE: Scancode = Scancode::from_u8(true, 0x53);
    pub const ENTER: Scancode = Scancode::from_u8(false, 0x1C);
    pub const TAB: Scancode = Scancode::from_u8(false, 0x0F);
    pub const BACKSPACE: Scancode = Scancode::from_u8(false, 0x0E);
    pub const ESCAPE: Scancode = Scancode::from_u8(false, 0x01);
}

/// Map an Avalonia / Rustolonia key name (or `Debug` key label) to a PS/2 XT scancode.
pub fn key_name_to_scancode(name: &str) -> Option<Scancode> {
    let sc = match name {
        "Escape" => Scancode::from_u8(false, 0x01),
        "D1" => Scancode::from_u8(false, 0x02),
        "D2" => Scancode::from_u8(false, 0x03),
        "D3" => Scancode::from_u8(false, 0x04),
        "D4" => Scancode::from_u8(false, 0x05),
        "D5" => Scancode::from_u8(false, 0x06),
        "D6" => Scancode::from_u8(false, 0x07),
        "D7" => Scancode::from_u8(false, 0x08),
        "D8" => Scancode::from_u8(false, 0x09),
        "D9" => Scancode::from_u8(false, 0x0A),
        "D0" => Scancode::from_u8(false, 0x0B),
        "OemMinus" => Scancode::from_u8(false, 0x0C),
        "OemPlus" => Scancode::from_u8(false, 0x0D),
        "Back" => Scancode::from_u8(false, 0x0E),
        "Tab" => Scancode::from_u8(false, 0x0F),
        "Q" => Scancode::from_u8(false, 0x10),
        "W" => Scancode::from_u8(false, 0x11),
        "E" => Scancode::from_u8(false, 0x12),
        "R" => Scancode::from_u8(false, 0x13),
        "T" => Scancode::from_u8(false, 0x14),
        "Y" => Scancode::from_u8(false, 0x15),
        "U" => Scancode::from_u8(false, 0x16),
        "I" => Scancode::from_u8(false, 0x17),
        "O" => Scancode::from_u8(false, 0x18),
        "P" => Scancode::from_u8(false, 0x19),
        "OemOpenBrackets" => Scancode::from_u8(false, 0x1A),
        "OemCloseBrackets" => Scancode::from_u8(false, 0x1B),
        "Return" | "Enter" => Scancode::from_u8(false, 0x1C),
        "LeftCtrl" => Scancode::from_u8(false, 0x1D),
        "A" => Scancode::from_u8(false, 0x1E),
        "S" => Scancode::from_u8(false, 0x1F),
        "D" => Scancode::from_u8(false, 0x20),
        "F" => Scancode::from_u8(false, 0x21),
        "G" => Scancode::from_u8(false, 0x22),
        "H" => Scancode::from_u8(false, 0x23),
        "J" => Scancode::from_u8(false, 0x24),
        "K" => Scancode::from_u8(false, 0x25),
        "L" => Scancode::from_u8(false, 0x26),
        "OemSemicolon" | "Oem1" => Scancode::from_u8(false, 0x27),
        "OemQuotes" | "Oem7" => Scancode::from_u8(false, 0x28),
        "OemTilde" | "Oem3" => Scancode::from_u8(false, 0x29),
        "LeftShift" => Scancode::from_u8(false, 0x2A),
        "OemPipe" | "Oem5" | "OemBackslash" => Scancode::from_u8(false, 0x2B),
        "Z" => Scancode::from_u8(false, 0x2C),
        "X" => Scancode::from_u8(false, 0x2D),
        "C" => Scancode::from_u8(false, 0x2E),
        "V" => Scancode::from_u8(false, 0x2F),
        "B" => Scancode::from_u8(false, 0x30),
        "N" => Scancode::from_u8(false, 0x31),
        "M" => Scancode::from_u8(false, 0x32),
        "OemComma" => Scancode::from_u8(false, 0x33),
        "OemPeriod" => Scancode::from_u8(false, 0x34),
        "OemQuestion" | "Oem2" => Scancode::from_u8(false, 0x35),
        "RightShift" => Scancode::from_u8(false, 0x36),
        "Multiply" => Scancode::from_u8(false, 0x37),
        "LeftAlt" => Scancode::from_u8(false, 0x38),
        "Space" => Scancode::from_u8(false, 0x39),
        "Capital" | "CapsLock" => Scancode::from_u8(false, 0x3A),
        "F1" => Scancode::from_u8(false, 0x3B),
        "F2" => Scancode::from_u8(false, 0x3C),
        "F3" => Scancode::from_u8(false, 0x3D),
        "F4" => Scancode::from_u8(false, 0x3E),
        "F5" => Scancode::from_u8(false, 0x3F),
        "F6" => Scancode::from_u8(false, 0x40),
        "F7" => Scancode::from_u8(false, 0x41),
        "F8" => Scancode::from_u8(false, 0x42),
        "F9" => Scancode::from_u8(false, 0x43),
        "F10" => Scancode::from_u8(false, 0x44),
        "NumLock" => Scancode::from_u8(false, 0x45),
        "Scroll" => Scancode::from_u8(false, 0x46),
        "NumPad7" => Scancode::from_u8(false, 0x47),
        "NumPad8" => Scancode::from_u8(false, 0x48),
        "NumPad9" => Scancode::from_u8(false, 0x49),
        "Subtract" => Scancode::from_u8(false, 0x4A),
        "NumPad4" => Scancode::from_u8(false, 0x4B),
        "NumPad5" => Scancode::from_u8(false, 0x4C),
        "NumPad6" => Scancode::from_u8(false, 0x4D),
        "Add" => Scancode::from_u8(false, 0x4E),
        "NumPad1" => Scancode::from_u8(false, 0x4F),
        "NumPad2" => Scancode::from_u8(false, 0x50),
        "NumPad3" => Scancode::from_u8(false, 0x51),
        "NumPad0" => Scancode::from_u8(false, 0x52),
        "Decimal" => Scancode::from_u8(false, 0x53),
        "F11" => Scancode::from_u8(false, 0x57),
        "F12" => Scancode::from_u8(false, 0x58),
        // Extended keys
        "RightCtrl" => Scancode::from_u8(true, 0x1D),
        "Divide" => Scancode::from_u8(true, 0x35),
        "RightAlt" => Scancode::from_u8(true, 0x38),
        "Home" => Scancode::from_u8(true, 0x47),
        "Up" => Scancode::from_u8(true, 0x48),
        "PageUp" | "Prior" => Scancode::from_u8(true, 0x49),
        "Left" => Scancode::from_u8(true, 0x4B),
        "Right" => Scancode::from_u8(true, 0x4D),
        "End" => Scancode::from_u8(true, 0x4F),
        "Down" => Scancode::from_u8(true, 0x50),
        "PageDown" | "Next" => Scancode::from_u8(true, 0x51),
        "Insert" => Scancode::from_u8(true, 0x52),
        "Delete" => Scancode::from_u8(true, 0x53),
        "LWin" => Scancode::from_u8(true, 0x5B),
        "RWin" => Scancode::from_u8(true, 0x5C),
        "Apps" => Scancode::from_u8(true, 0x5D),
        _ => return None,
    };
    Some(sc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_keys_and_extended_arrows() {
        assert_eq!(key_name_to_scancode("A"), Some(Scancode::from_u8(false, 0x1E)));
        assert_eq!(key_name_to_scancode("Delete"), Some(Scancode::from_u8(true, 0x53)));
        assert_eq!(key_name_to_scancode("Up"), Some(Scancode::from_u8(true, 0x48)));
        assert_eq!(key_name_to_scancode("UnknownKey"), None);
    }
}
