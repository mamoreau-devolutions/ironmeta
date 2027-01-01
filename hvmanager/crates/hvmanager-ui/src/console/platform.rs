//! What the console needs of the operating system beyond the user interface framework. Everything here runs on the thread
//! of the user interface.

/// A monitor of this computer, in pixels of the whole desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Screen {
    pub left: i32,
    pub top: i32,
    pub width: u16,
    pub height: u16,
    pub is_primary: bool,
    /// Whether the window of the console is on it.
    pub has_window: bool,
}

/// A drive of this computer that a session can use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDrive {
    /// As `C:`.
    pub id: String,
    pub name: String,
}

/// A key as Windows reports it before any window gets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keystroke {
    pub scancode: u8,
    pub is_extended: bool,
    pub is_down: bool,
    /// Pause, or Break with the Control key.
    pub is_pause: bool,
}

/// The rectangle that covers all the screens: left, top, width and height.
pub fn covering(screens: &[Screen]) -> Option<(i32, i32, i32, i32)> {
    let left = screens.iter().map(|screen| screen.left).min()?;
    let top = screens.iter().map(|screen| screen.top).min()?;
    let right = screens
        .iter()
        .map(|screen| screen.left + i32::from(screen.width))
        .max()?;
    let bottom = screens
        .iter()
        .map(|screen| screen.top + i32::from(screen.height))
        .max()?;
    Some((left, top, right - left, bottom - top))
}

#[cfg(windows)]
pub use windows_platform::{
    KeyboardHook, MouseTrap, copy_picture, cover, keep_on_screen, keyboard_layout, local_drives, lock_keys, screens,
};

#[cfg(not(windows))]
pub use other_platform::{
    KeyboardHook, MouseTrap, copy_picture, cover, keep_on_screen, keyboard_layout, local_drives, lock_keys, screens,
};

#[cfg(windows)]
mod windows_platform {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::rc::Rc;

    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFOHEADER, EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITOR_DEFAULTTONEAREST,
        MONITORINFO, MonitorFromWindow,
    };
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW};
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, GetKeyboardLayout, VIRTUAL_KEY, VK_CANCEL, VK_CAPITAL, VK_NUMLOCK, VK_PAUSE, VK_SCROLL,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, ClipCursor, GetCursorPos, GetWindowRect, HC_ACTION, HHOOK, KBDLLHOOKSTRUCT, LLKHF_EXTENDED,
        LLKHF_UP, MONITORINFOF_PRIMARY, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SetCursorPos,
        SetWindowPos, SetWindowsHookExW, UnhookWindowsHookEx, WH_KEYBOARD_LL,
    };
    use windows::core::{BOOL, PCWSTR};

    use super::{Keystroke, LocalDrive, Screen};

    const fn handle(window: isize) -> HWND {
        HWND(std::ptr::without_provenance_mut(window.cast_unsigned()))
    }

    unsafe extern "system" fn add_monitor(monitor: HMONITOR, _: HDC, _: *mut RECT, list: LPARAM) -> BOOL {
        let list: *mut Vec<HMONITOR> = std::ptr::with_exposed_provenance_mut(list.0.cast_unsigned());
        // SAFETY: `screens` passes a pointer to its vector, which nothing else uses until the enumeration ends.
        unsafe { (*list).push(monitor) };
        true.into()
    }

    pub fn screens(window: isize) -> Vec<Screen> {
        let mut monitors: Vec<HMONITOR> = Vec::new();
        let list = LPARAM((&raw mut monitors).expose_provenance().cast_signed());
        // SAFETY: the callback gets the pointer to `monitors`, which outlives the call.
        let _ = unsafe { EnumDisplayMonitors(None, None, Some(add_monitor), list) };
        // SAFETY: a window that is gone is a valid argument.
        let current = unsafe { MonitorFromWindow(handle(window), MONITOR_DEFAULTTONEAREST) };
        let describe = |monitor: HMONITOR| {
            let mut info = MONITORINFO {
                cbSize: u32::try_from(size_of::<MONITORINFO>()).ok()?,
                ..MONITORINFO::default()
            };
            // SAFETY: `info` has the size that it says.
            unsafe { GetMonitorInfoW(monitor, &raw mut info) }.ok().ok()?;
            let area = info.rcMonitor;
            Some(Screen {
                left: area.left,
                top: area.top,
                width: u16::try_from(area.right - area.left).ok()?,
                height: u16::try_from(area.bottom - area.top).ok()?,
                is_primary: info.dwFlags & MONITORINFOF_PRIMARY != 0,
                has_window: monitor == current,
            })
        };
        monitors.into_iter().filter_map(describe).collect()
    }

    /// Put a window at a place of the desktop, in pixels.
    pub fn cover(window: isize, (left, top, width, height): (i32, i32, i32, i32)) -> bool {
        let flags = SWP_NOZORDER | SWP_FRAMECHANGED;
        // SAFETY: a window that is gone is an error.
        unsafe { SetWindowPos(handle(window), None, left, top, width, height, flags) }.is_ok()
    }

    /// Move a window that reaches out of its screen, or behind the taskbar, back into it.
    pub fn keep_on_screen(window: isize) {
        let mut area = RECT::default();
        // SAFETY: a window that is gone is an error.
        if unsafe { GetWindowRect(handle(window), &raw mut area) }.is_err() {
            return;
        }
        let Ok(size) = u32::try_from(size_of::<MONITORINFO>()) else {
            return;
        };
        let mut info = MONITORINFO {
            cbSize: size,
            ..MONITORINFO::default()
        };
        // SAFETY: a window that is gone is a valid argument.
        let monitor = unsafe { MonitorFromWindow(handle(window), MONITOR_DEFAULTTONEAREST) };
        // SAFETY: `info` has the size that it says.
        if !unsafe { GetMonitorInfoW(monitor, &raw mut info) }.as_bool() {
            return;
        }
        let free = info.rcWork;
        // The title bar matters more than the other end, for a window that is too large.
        let left = area.left.min(free.right - (area.right - area.left)).max(free.left);
        let top = area.top.min(free.bottom - (area.bottom - area.top)).max(free.top);
        if (left, top) != (area.left, area.top) {
            let flags = SWP_NOZORDER | SWP_NOSIZE | SWP_NOACTIVATE;
            // SAFETY: as before.
            let _ = unsafe { SetWindowPos(handle(window), None, left, top, 0, 0, flags) };
        }
    }

    /// The layout of the keyboard of this user, as the guest takes it.
    pub fn keyboard_layout() -> Option<u32> {
        // SAFETY: zero is the thread that calls.
        let layout = unsafe { GetKeyboardLayout(0) };
        // The low word is the language, whose usual layout has the same number.
        let language = u32::try_from(layout.0.addr() & 0xFFFF).ok()?;
        (language != 0).then_some(language)
    }

    /// Whether Scroll Lock, Num Lock and Caps Lock are on.
    pub fn lock_keys() -> Option<(bool, bool, bool)> {
        let is_on = |key: VIRTUAL_KEY| {
            // SAFETY: any key is a valid argument.
            let state = unsafe { GetKeyState(i32::from(key.0)) };
            state & 1 != 0
        };
        Some((is_on(VK_SCROLL), is_on(VK_NUMLOCK), is_on(VK_CAPITAL)))
    }

    pub fn local_drives() -> Vec<LocalDrive> {
        /// There is no such drive, or it has no disk.
        const UNUSABLE: [u32; 2] = [0, 1];

        // SAFETY: no argument.
        let letters = unsafe { GetLogicalDrives() };
        let drives = ('A'..='Z').enumerate();
        let drives = drives.filter(|(index, _)| letters & (1 << index) != 0);
        let describe = |(_, letter): (usize, char)| {
            let root: Vec<u16> = format!("{letter}:\\\0").encode_utf16().collect();
            let root = PCWSTR(root.as_ptr());
            // SAFETY: `root` ends with a zero.
            let kind = unsafe { GetDriveTypeW(root) };
            if UNUSABLE.contains(&kind) {
                return None;
            }
            let mut label = [0_u16; 64];
            // SAFETY: `root` ends with a zero.
            let found = unsafe { GetVolumeInformationW(root, Some(&mut label), None, None, None, None) };
            let length = label.iter().position(|unit| *unit == 0).unwrap_or(0);
            let label = String::from_utf16_lossy(&label[..length]);
            let name = match (found.is_ok() && !label.is_empty(), kind) {
                (true, _) => format!("{label} ({letter}:)"),
                (false, 2) => format!("Removable drive ({letter}:)"),
                (false, 4) => format!("Network drive ({letter}:)"),
                (false, 5) => format!("DVD drive ({letter}:)"),
                _ => format!("Local disk ({letter}:)"),
            };
            Some(LocalDrive {
                id: format!("{letter}:"),
                name,
            })
        };
        drives.filter_map(describe).collect()
    }

    /// Put a picture on the clipboard, from rows of red, green, blue and alpha. Returns the file to put there instead,
    /// on systems that only take files.
    pub fn copy_picture(width: u16, height: u16, rgba: &[u8]) -> Result<Option<PathBuf>, String> {
        const BITMAP: u32 = 8;

        let header = BITMAPINFOHEADER {
            biSize: 40,
            biWidth: i32::from(width),
            biHeight: i32::from(height),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..BITMAPINFOHEADER::default()
        };
        let mut data = Vec::with_capacity(40 + rgba.len());
        data.extend(header.biSize.to_le_bytes());
        data.extend(header.biWidth.to_le_bytes());
        data.extend(header.biHeight.to_le_bytes());
        data.extend(header.biPlanes.to_le_bytes());
        data.extend(header.biBitCount.to_le_bytes());
        data.extend(header.biCompression.to_le_bytes());
        data.resize(40, 0);
        // The rows go from the bottom to the top.
        for row in rgba.chunks_exact(usize::from(width) * 4).rev() {
            for pixel in row.as_chunks::<4>().0 {
                data.extend([pixel[2], pixel[1], pixel[0], 0]);
            }
        }

        let memory = copy_to_global(&data).map_err(|err| err.message())?;
        let result = put_on_clipboard(BITMAP, memory);
        if result.is_err() {
            // SAFETY: the clipboard did not take the memory.
            let _ = unsafe { GlobalFree(Some(memory)) };
        }
        result.map(|()| None).map_err(|err| err.message())
    }

    fn copy_to_global(data: &[u8]) -> windows::core::Result<HGLOBAL> {
        // SAFETY: any size is valid.
        let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, data.len()) }?;
        // SAFETY: the memory was just allocated.
        let target = unsafe { GlobalLock(memory) }.cast::<u8>();
        if target.is_null() {
            return Err(windows::core::Error::from_thread());
        }
        // SAFETY: the memory has the size of the data, and nothing else uses it.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), target, data.len()) };
        // SAFETY: it is locked. An error only means that it is not anymore.
        let _ = unsafe { GlobalUnlock(memory) };
        Ok(memory)
    }

    fn put_on_clipboard(format: u32, memory: HGLOBAL) -> windows::core::Result<()> {
        // SAFETY: no window has to own the clipboard.
        unsafe { OpenClipboard(None) }?;
        // SAFETY: the clipboard is open.
        let result = unsafe { EmptyClipboard() };
        // SAFETY: the clipboard is open, and owns the memory once this succeeds.
        let result = result.and_then(|()| unsafe { SetClipboardData(format, Some(HANDLE(memory.0))) }.map(drop));
        // SAFETY: it is open.
        let _ = unsafe { CloseClipboard() };
        result
    }

    /// Keeps the pointer where it is, to tell its movements only. Dropping it frees the pointer.
    #[derive(Debug)]
    pub struct MouseTrap {
        center: POINT,
    }

    impl MouseTrap {
        pub fn new() -> Option<Self> {
            /// How far the pointer can go before it is put back: a fast movement is cut there.
            const REACH: i32 = 200;

            let mut center = POINT::default();
            // SAFETY: the position is valid for the call.
            unsafe { GetCursorPos(&raw mut center) }.ok()?;
            let area = RECT {
                left: center.x - REACH,
                top: center.y - REACH,
                right: center.x + REACH,
                bottom: center.y + REACH,
            };
            // SAFETY: the area is valid for the call.
            unsafe { ClipCursor(Some(&raw const area)) }.ok()?;
            Some(Self { center })
        }

        fn center(&self) {
            // SAFETY: any position is valid.
            let _ = unsafe { SetCursorPos(self.center.x, self.center.y) };
        }

        /// How far the pointer moved since the last time.
        pub fn motion(&self) -> (i32, i32) {
            let mut position = POINT::default();
            // SAFETY: the position is valid for the call.
            if unsafe { GetCursorPos(&raw mut position) }.is_err() {
                return (0, 0);
            }
            let motion = (position.x - self.center.x, position.y - self.center.y);
            if motion != (0, 0) {
                self.center();
            }
            motion
        }
    }

    impl Drop for MouseTrap {
        fn drop(&mut self) {
            // SAFETY: none is the whole desktop.
            let _ = unsafe { ClipCursor(None) };
        }
    }

    type OnKey = Rc<dyn Fn(Keystroke) -> bool>;

    thread_local! {
        /// Who gets the keys: Windows calls a hook on the thread that made it, without any data of its own.
        static ON_KEY: RefCell<Option<OnKey>> = const { RefCell::new(None) };
    }

    /// Gets the keys before Windows uses them, such as Alt+Tab, until it is dropped. There is one at a time.
    #[derive(Debug)]
    pub struct KeyboardHook(HHOOK);

    impl KeyboardHook {
        /// `on_key` tells whether it used the key, which no window gets then.
        pub fn new(on_key: impl Fn(Keystroke) -> bool + 'static) -> Option<Self> {
            // SAFETY: the procedure has the right type, and lives as long as the process.
            let hook = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook_procedure), None, 0) }.ok()?;
            ON_KEY.set(Some(Rc::new(on_key)));
            Some(Self(hook))
        }
    }

    impl Drop for KeyboardHook {
        fn drop(&mut self) {
            ON_KEY.set(None);
            // SAFETY: the hook is there until now.
            let _ = unsafe { UnhookWindowsHookEx(self.0) };
        }
    }

    unsafe extern "system" fn hook_procedure(code: i32, message: WPARAM, data: LPARAM) -> LRESULT {
        if u32::try_from(code) == Ok(HC_ACTION) {
            let key: *const KBDLLHOOKSTRUCT = std::ptr::with_exposed_provenance(data.0.cast_unsigned());
            // SAFETY: for this code, Windows passes a pointer to this structure.
            let key = unsafe { *key };
            if key.scanCode > 0xFF {
                // The Control key that Windows adds to AltGr. The guest adds its own.
                return LRESULT(1);
            }
            let on_key = ON_KEY.with_borrow(Clone::clone);
            let stroke = Keystroke {
                scancode: u8::try_from(key.scanCode & 0xFF).unwrap_or(0),
                is_extended: key.flags.contains(LLKHF_EXTENDED),
                is_down: !key.flags.contains(LLKHF_UP),
                is_pause: [VK_PAUSE, VK_CANCEL]
                    .iter()
                    .any(|pause| u32::from(pause.0) == key.vkCode),
            };
            if on_key.is_some_and(|on_key| on_key(stroke)) {
                return LRESULT(1);
            }
        }
        // SAFETY: these are the arguments of this call.
        unsafe { CallNextHookEx(None, code, message, data) }
    }
}

#[cfg(not(windows))]
mod other_platform {
    use std::fs::File;
    use std::path::PathBuf;

    use super::{Keystroke, LocalDrive, Screen};

    /// Not known: the window tells its own.
    pub fn screens(_: isize) -> Vec<Screen> {
        Vec::new()
    }

    pub fn cover(_: isize, _: (i32, i32, i32, i32)) -> bool {
        false
    }

    pub fn keep_on_screen(_: isize) {}

    pub fn keyboard_layout() -> Option<u32> {
        None
    }

    pub fn lock_keys() -> Option<(bool, bool, bool)> {
        None
    }

    pub fn local_drives() -> Vec<LocalDrive> {
        let home = std::env::var("HOME").ok();
        let drive = |folder: String| LocalDrive {
            name: format!("Home folder ({folder})"),
            id: folder,
        };
        home.map(drive).into_iter().collect()
    }

    pub fn copy_picture(width: u16, height: u16, rgba: &[u8]) -> Result<Option<PathBuf>, String> {
        let path = std::env::temp_dir().join("hvmanager-screen.png");
        let write = || -> Result<(), png::EncodingError> {
            let mut encoder = png::Encoder::new(File::create(&path)?, width.into(), height.into());
            encoder.set_color(png::ColorType::Rgba);
            encoder.write_header()?.write_image_data(rgba)
        };
        write().map_err(|err| err.to_string())?;
        Ok(Some(path))
    }

    /// The pointer cannot be held on this system: its movements are those within the window.
    #[derive(Debug)]
    pub struct MouseTrap;

    impl MouseTrap {
        pub fn new() -> Option<Self> {
            None
        }

        #[expect(clippy::unused_self, reason = "the trap of Windows has a position")]
        pub fn motion(&self) -> (i32, i32) {
            (0, 0)
        }
    }

    /// The system keeps its own key combinations here.
    #[derive(Debug)]
    pub struct KeyboardHook;

    impl KeyboardHook {
        pub fn new(_: impl Fn(Keystroke) -> bool + 'static) -> Option<Self> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen(left: i32, top: i32) -> Screen {
        Screen {
            left,
            top,
            width: 1920,
            height: 1080,
            is_primary: left == 0,
            has_window: false,
        }
    }

    #[test]
    fn several_screens_are_covered_by_one_rectangle() {
        assert_eq!(covering(&[]), None);
        let two = [screen(0, 0), screen(-1920, 200)];
        assert_eq!(covering(&two), Some((-1920, 0, 3840, 1280)));
    }
}
