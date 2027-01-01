//! What of this computer an enhanced session can use.

use hvmanager_core::{SessionOptions, SoundPlace};
use ironrdp_cfg::AudioMode;
use ironrdp_client::config::{ClipboardType, ConfigBuilder};
use ironrdp_client::rdp::RdpClient;
#[cfg(any(windows, target_os = "macos"))]
use ironrdp_client::rdp::RdpInputSender;
use ironrdp_rdpeusb_native::{UsbDeviceMatch, UsbRedirectionConfig};

/// A USB device of this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbDevice {
    pub id: String,
    pub name: String,
    /// The system lets the session have it: on Windows, only devices with the `WinUSB` driver.
    pub is_available: bool,
}

/// The USB devices of this computer. It can take a while.
pub fn usb_devices() -> std::io::Result<Vec<UsbDevice>> {
    let devices = ironrdp_rdpeusb_native::local_devices()?;
    let describe = |device: ironrdp_rdpeusb_native::LocalUsbDevice| {
        let identity = device.identity;
        let model = format!("USB device {:04X}:{:04X}", identity.vendor_id, identity.product_id);
        let words: Vec<String> = [device.manufacturer, device.product].into_iter().flatten().collect();
        let is_usable = |driver: &str| {
            let driver = driver.to_ascii_lowercase();
            driver == "winusb" || driver == "usbccgp"
        };
        Some(UsbDevice {
            id: identity.instance_id?,
            name: if words.is_empty() { model } else { words.join(" ") },
            is_available: !cfg!(windows) || device.driver.as_deref().is_some_and(is_usable),
        })
    };
    Ok(devices.into_iter().filter_map(describe).collect())
}

/// Ask for what the options allow. `None` is a basic session, which has nothing of this.
pub(crate) fn configure(builder: ConfigBuilder, options: Option<&SessionOptions>) -> ConfigBuilder {
    let Some(options) = options else {
        return builder
            .with_audio_mode(AudioMode::Disabled)
            .with_audio_capture(false)
            .with_clipboard(ClipboardType::Disable)
            .with_rdpdr(false)
            .with_printers(false)
            .with_smartcard(false)
            .with_webauthn(false)
            .with_usb_redirection(None)
            .with_pnp_redirection(None);
    };
    let has_drives = !options.drives.is_empty() || options.later_drives;
    let has_usb = !options.usb_devices.is_empty() || options.later_usb_devices;
    let usb = UsbRedirectionConfig {
        devices: options
            .usb_devices
            .iter()
            .cloned()
            .map(UsbDeviceMatch::InstanceId)
            .collect(),
        auto: options.later_usb_devices,
        ..UsbRedirectionConfig::default()
    };
    builder
        .with_audio_mode(match options.sound {
            SoundPlace::ThisComputer => AudioMode::RedirectToClient,
            SoundPlace::Nowhere => AudioMode::Disabled,
            SoundPlace::Guest => AudioMode::PlayOnServer,
        })
        .with_audio_capture(options.microphone)
        .with_clipboard(if options.clipboard {
            ClipboardType::Enable
        } else {
            ClipboardType::Disable
        })
        .with_rdpdr(has_drives || options.printers || options.smart_cards)
        .with_printers(options.printers)
        .with_easy_print(options.printers)
        .with_smartcard(options.smart_cards)
        .with_webauthn(options.web_authn)
        .with_usb_redirection(has_usb.then_some(usb))
        .with_pnp_redirection(crate::pnp::config(&options.pnp_devices))
}

#[cfg(any(windows, target_os = "macos"))]
#[derive(Debug, Clone)]
struct ClipboardProxy(RdpInputSender);

#[cfg(any(windows, target_os = "macos"))]
impl ironrdp_cliprdr::backend::ClipboardMessageProxy for ClipboardProxy {
    fn send_clipboard_message(&self, message: ironrdp_cliprdr::backend::ClipboardMessage) {
        if self.0.send_clipboard(message).is_err() {
            tracing::warn!("The session ended before a change of the clipboard");
        }
    }
}

/// What has to live as long as the session, on the thread that opened it.
#[derive(Default)]
pub(crate) struct Guard {
    #[cfg(windows)]
    _clipboard: Option<ironrdp_cliprdr_native::WinClipboard>,
    #[cfg(windows)]
    _drives: Option<ironrdp_rdpdr_native::LogicalDriveWatcher>,
    #[cfg(target_os = "macos")]
    _clipboard: Option<ironrdp_cliprdr_native::MacClipboard>,
}

/// Connect the clipboard and the devices of this computer. What is not there is left out of the session.
///
/// The clipboard of Windows and macOS belongs to the thread that runs the user interface, so this runs there.
pub(crate) fn attach(client: RdpClient, options: &SessionOptions) -> (RdpClient, Guard) {
    let mut guard = Guard::default();
    let client = attach_clipboard(client, options, &mut guard);
    let client = attach_devices(client, options, &mut guard);
    (client, guard)
}

#[cfg(any(windows, target_os = "macos"))]
fn attach_clipboard(client: RdpClient, options: &SessionOptions, guard: &mut Guard) -> RdpClient {
    if !options.clipboard {
        return client;
    }
    let proxy = ClipboardProxy(client.input_sender());
    #[cfg(windows)]
    let clipboard = ironrdp_cliprdr_native::WinClipboard::with_file_transfer(proxy, true);
    #[cfg(target_os = "macos")]
    let clipboard = ironrdp_cliprdr_native::MacClipboard::new(proxy);
    match clipboard {
        Ok(clipboard) => {
            let factory = clipboard.backend_factory();
            guard._clipboard = Some(clipboard);
            client.with_cliprdr_backend_factory(factory)
        }
        Err(err) => {
            tracing::warn!(%err, "The session goes without the clipboard");
            client.with_cliprdr_backend_factory(ironrdp_cliprdr_native::StubClipboard::new().backend_factory())
        }
    }
}

/// The client has its own clipboard here.
#[cfg(not(any(windows, target_os = "macos")))]
fn attach_clipboard(client: RdpClient, _: &SessionOptions, _: &mut Guard) -> RdpClient {
    client
}

#[cfg(windows)]
fn attach_devices(client: RdpClient, options: &SessionOptions, guard: &mut Guard) -> RdpClient {
    use ironrdp_rdpdr_native::{
        LogicalDriveSelection, WindowsPrinterRedirection, WindowsPrinterSelection, WindowsRdpdrBackendFactory,
    };
    use tracing::warn;

    let has_drives = !options.drives.is_empty() || options.later_drives;
    if !has_drives && !options.printers && !options.smart_cards {
        return client;
    }
    let letters = options.drives.iter().filter_map(|drive| drive.chars().next());
    let selection = LogicalDriveSelection::from_letters(false, letters);
    let factory = WindowsRdpdrBackendFactory::from_drives(Vec::new())
        .and_then(|factory| factory.with_logical_drives(selection.clone()));
    let factory = match factory {
        Ok(factory) => factory,
        Err(err) => {
            warn!(%err, "The session goes without the devices of this computer");
            return client;
        }
    };
    let printers = if options.printers {
        WindowsPrinterRedirection::new(WindowsPrinterSelection::All)
    } else {
        WindowsPrinterRedirection::default()
    };
    let factory = factory
        .with_dynamic_drives(options.later_drives)
        .with_smartcard(options.smart_cards)
        .with_printer_redirection(printers);
    if options.later_drives {
        match watch_drives(selection, client.input_sender()) {
            Ok(watcher) => guard._drives = Some(watcher),
            Err(err) => warn!(%err, "The session goes without the drives that are plugged in later"),
        }
    }
    client.with_rdpdr_backend_factory(Box::new(factory))
}

#[cfg(windows)]
fn watch_drives(
    selection: ironrdp_rdpdr_native::LogicalDriveSelection,
    session: RdpInputSender,
) -> std::io::Result<ironrdp_rdpdr_native::LogicalDriveWatcher> {
    use ironrdp_client::rdp::RdpInputEvent;
    use ironrdp_rdpdr_native::{LogicalDriveChange, LogicalDriveWatcher};
    use tokio::sync::mpsc::error::TrySendError;

    LogicalDriveWatcher::spawn(selection, move |change| {
        let event = match change {
            LogicalDriveChange::Arrived(drive) => RdpInputEvent::AddRdpdrDrive {
                device_id: drive.device_id(),
                name: drive.display_name(),
            },
            LogicalDriveChange::Removed(drive) => RdpInputEvent::RemoveRdpdrDrive {
                device_id: drive.device_id(),
            },
        };
        // The watcher tries again later when the session is busy.
        !matches!(session.try_send(event), Err(TrySendError::Full(_)))
    })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn attach_devices(client: RdpClient, options: &SessionOptions, _: &mut Guard) -> RdpClient {
    const DRIVE_ID: u32 = 1;

    let Some(folder) = options.drives.first() else {
        return client;
    };
    let name = std::path::Path::new(folder)
        .file_name()
        .map_or_else(|| "Files".to_owned(), |name| name.to_string_lossy().into_owned());
    let factory = ironrdp_rdpdr_native::backend::NixRdpdrBackendFactory::new(folder.clone()).with_drive(DRIVE_ID, name);
    client.with_rdpdr_backend_factory(Box::new(factory))
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn attach_devices(client: RdpClient, _: &SessionOptions, _: &mut Guard) -> RdpClient {
    client
}
