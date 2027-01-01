//! What the console of a virtual machine remembers.

use serde::{Deserialize, Serialize};

use crate::model::{HostDevice, VmDriveAttachment};

/// The port of the console service of a host that does not tell another one.
pub const DEFAULT_CONSOLE_PORT: u16 = 2179;

/// Whether the guest of a virtual machine takes an enhanced session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EnhancedSession {
    /// The host is too old to tell.
    #[default]
    Unknown,
    Ready,
    /// The host or the virtual machine does not allow it. Also the state of a virtual machine that is off.
    Disabled,
    /// It is allowed, but the guest is not ready, or does not have the services.
    NotReady,
}

/// See [`HyperVClient::console_pulse`](crate::HyperVClient::console_pulse).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConsolePulse {
    /// `EnabledState`; none when the virtual machine is not there.
    pub state: Option<u16>,
    pub enhanced_session: EnhancedSession,
}

/// What a session with the console of a virtual machine has to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleFacts {
    pub port: u16,
    /// An enhanced session goes through a Hyper-V socket, as for a Linux guest. It cannot use printers.
    pub uses_hyperv_socket: bool,
    /// A failover cluster manages the virtual machine.
    pub is_clustered: bool,
}

/// The drives of a virtual machine for discs and floppy disks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsoleMedia {
    pub dvd_drives: Vec<VmDriveAttachment>,
    /// What is in the floppy drive, if there is one. Empty when nothing is.
    pub floppy: Option<String>,
    /// The DVD drives of the host, which a virtual machine of the first generation can use.
    pub host_dvd_drives: Vec<HostDevice>,
}

impl ConsoleMedia {
    /// The drive of the host that a drive of the virtual machine uses.
    pub fn captured(&self, drive: &VmDriveAttachment) -> Option<&HostDevice> {
        let uses = |device: &&HostDevice| device.id.eq_ignore_ascii_case(&drive.host_resource_path);
        self.host_dvd_drives.iter().find(uses)
    }
}

/// The desktop sizes that the guest is usually asked for, from the smallest one.
pub const DESKTOP_SIZES: [(u16, u16); 17] = [
    (640, 480),
    (800, 600),
    (1024, 768),
    (1152, 864),
    (1280, 720),
    (1280, 768),
    (1280, 800),
    (1280, 1024),
    (1366, 768),
    (1440, 900),
    (1400, 1050),
    (1600, 900),
    (1680, 1050),
    (1600, 1200),
    (1920, 1080),
    (1920, 1200),
    (2560, 1600),
];

/// The zoom levels of the menu of the console, in percent.
pub const ZOOM_LEVELS: [u32; 7] = [25, 50, 75, 100, 125, 150, 200];
pub const MIN_ZOOM: u32 = 10;
pub const MAX_ZOOM: u32 = 500;

/// Where the sound of the guest plays in an enhanced session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoundPlace {
    #[default]
    ThisComputer,
    Nowhere,
    Guest,
}

impl SoundPlace {
    pub const ALL: [Self; 3] = [Self::ThisComputer, Self::Nowhere, Self::Guest];

    pub const fn label(self) -> &'static str {
        match self {
            Self::ThisComputer => "On this computer",
            Self::Nowhere => "Nowhere",
            Self::Guest => "On the virtual machine",
        }
    }
}

/// How an enhanced session with a virtual machine looks, and what of this computer it can use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionOptions {
    /// Of the desktop in a window.
    pub width: u16,
    pub height: u16,
    pub full_screen: bool,
    /// Full screen covers all monitors.
    pub all_monitors: bool,
    pub clipboard: bool,
    pub printers: bool,
    pub smart_cards: bool,
    /// Passkeys and security keys.
    pub web_authn: bool,
    /// The letters of drives on Windows; a folder on other systems.
    pub drives: Vec<String>,
    /// Also the drives that are plugged in during the session.
    pub later_drives: bool,
    /// The instance IDs of USB devices.
    pub usb_devices: Vec<String>,
    /// Also the USB devices that are plugged in during the session.
    pub later_usb_devices: bool,
    /// The instance IDs of Plug and Play devices: media players, phones and cameras.
    pub pnp_devices: Vec<String>,
    pub sound: SoundPlace,
    pub microphone: bool,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            width: 1366,
            height: 768,
            full_screen: false,
            all_monitors: false,
            clipboard: true,
            printers: false,
            smart_cards: false,
            web_authn: false,
            drives: Vec::new(),
            later_drives: false,
            usb_devices: Vec::new(),
            later_usb_devices: false,
            pnp_devices: Vec::new(),
            sound: SoundPlace::default(),
            microphone: false,
        }
    }
}

impl SessionOptions {
    /// The sizes to offer for a screen, from the smallest one, with that of the screen itself last.
    pub fn sizes_for(screen: (u16, u16)) -> Vec<(u16, u16)> {
        let fits = |size: &(u16, u16)| size.0 <= screen.0 && size.1 <= screen.1 && *size != screen;
        let mut sizes: Vec<_> = DESKTOP_SIZES.into_iter().filter(fits).collect();
        sizes.push(screen);
        sizes
    }
}

/// The window of the console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsolePreferences {
    pub shows_toolbar: bool,
    /// In percent of the pixels of the screen; none follows the scale of the screen.
    pub zoom: Option<u32>,
    /// Of the top left corner, in pixels of the screen.
    pub position: Option<(i32, i32)>,
}

impl Default for ConsolePreferences {
    fn default() -> Self {
        Self {
            shows_toolbar: true,
            zoom: None,
            position: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_fit_the_screen_and_end_with_it() {
        let sizes = SessionOptions::sizes_for((1920, 1080));
        assert_eq!(sizes.first(), Some(&(640, 480)));
        assert_eq!(sizes.last(), Some(&(1920, 1080)));
        assert_eq!(sizes.iter().filter(|size| **size == (1920, 1080)).count(), 1);
        assert!(!sizes.contains(&(1600, 1200)));
        assert_eq!(SessionOptions::sizes_for((500, 400)), [(500, 400)]);
    }

    #[test]
    fn old_settings_get_the_defaults_of_new_ones() {
        let options: SessionOptions = serde_json::from_str(r#"{"width":1024,"height":768}"#).expect("options");
        assert_eq!((options.width, options.clipboard), (1024, true));
        assert!(options.drives.is_empty());
    }
}
