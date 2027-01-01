//! The settings of an enhanced session: its size, and what of this computer it can use.

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::{SessionOptions, SoundPlace};
use hvmanager_rdp::{PnpDevice, UsbDevice};
use rustolonia::Result;

use super::platform::{self, LocalDrive, Screen};
use crate::dialogs::form::{Dialog, Form, Page, open_dialog};
use crate::state::AppState;

/// What the dialog is about.
pub struct Request {
    pub vm_id: String,
    pub title: String,
    pub options: SessionOptions,
    /// Whether the options are saved.
    pub keeps: bool,
    pub uses_hyperv_socket: bool,
    pub screens: Vec<Screen>,
}

type Answer = Box<dyn FnOnce(Option<SessionOptions>)>;

struct Draft {
    request: Request,
    drives: Vec<LocalDrive>,
    /// Read after the dialog opened: it can take a while.
    usb_devices: Option<Vec<UsbDevice>>,
    pnp_devices: Option<Vec<PnpDevice>>,
    /// Called once, also when the dialog is closed.
    answer: Rc<RefCell<Option<Answer>>>,
}

/// Ask for the options. `answer` gets none when the user does not want the session.
pub fn open(state: &AppState, request: Request, answer: impl FnOnce(Option<SessionOptions>) + 'static) -> Result<()> {
    let dialog = Dialog {
        title: format!("Connect to {}", request.title),
        size: (560.0, 680.0),
        accept: "Connect",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Session", render)],
        submit,
    };
    let draft = Draft {
        request,
        drives: platform::local_drives(),
        usb_devices: None,
        pnp_devices: None,
        answer: Rc::new(RefCell::new(Some(Box::new(answer)))),
    };
    let form = open_dialog(state, "", dialog, draft)?;
    form.when_closed(|form| give_answer(form, None))?;
    read_usb_devices(form.clone());
    read_pnp_devices(form);
    Ok(())
}

fn read_usb_devices(form: Form<Draft>) {
    let state = form.state.clone();
    let reading = state.backend.runtime().spawn_blocking(hvmanager_rdp::usb_devices);
    let _ = state.scope.spawn_local(async move {
        let devices = reading.await.ok().and_then(std::result::Result::ok);
        form.change(|draft| draft.usb_devices = Some(devices.unwrap_or_default()));
    });
}

fn read_pnp_devices(form: Form<Draft>) {
    let state = form.state.clone();
    let reading = state.backend.runtime().spawn_blocking(hvmanager_rdp::pnp_devices);
    let _ = state.scope.spawn_local(async move {
        let devices = reading.await.ok().and_then(std::result::Result::ok);
        form.change(|draft| draft.pnp_devices = Some(devices.unwrap_or_default()));
    });
}

fn give_answer(form: &Form<Draft>, options: Option<SessionOptions>) {
    let answer = form.draft().answer.borrow_mut().take();
    if let Some(answer) = answer {
        answer(options);
    }
}

fn submit(form: &Form<Draft>) {
    let (vm_id, options, keeps) = {
        let draft = form.draft();
        let request = &draft.request;
        (request.vm_id.clone(), request.options.clone(), request.keeps)
    };
    let saved = form.state.preferences.borrow().sessions.get(&vm_id).cloned();
    if saved.as_ref() != keeps.then_some(&options) {
        form.state.change_preferences(|preferences| {
            if keeps {
                preferences.sessions.insert(vm_id, options.clone());
            } else {
                preferences.sessions.remove(&vm_id);
            }
        });
    }
    give_answer(form, Some(options));
    form.close();
}

/// The labels of the list, with the sizes that they stand for.
fn sizes(options: &SessionOptions, screens: &[Screen]) -> Vec<(String, (u16, u16))> {
    let screen = screens
        .iter()
        .find(|screen| screen.has_window)
        .or_else(|| screens.first())
        .map_or((u16::MAX, u16::MAX), |screen| (screen.width, screen.height));
    let mut sizes = SessionOptions::sizes_for(screen);
    // That of the screen is the full screen, which is apart.
    sizes.pop();
    let current = (options.width, options.height);
    if !options.full_screen && !sizes.contains(&current) {
        sizes.push(current);
    }
    sizes
        .into_iter()
        .map(|(width, height)| (format!("{width} × {height} pixels"), (width, height)))
        .collect()
}

/// Add a thing to a list, or remove it.
fn set_member(list: &mut Vec<String>, id: &str, is_member: bool) {
    list.retain(|other| other != id);
    if is_member {
        list.push(id.to_owned());
    }
}

fn render(form: &Form<Draft>) -> Result<()> {
    let (options, keeps, uses_hyperv_socket, screens) = {
        let draft = form.draft();
        let request = &draft.request;
        (
            request.options.clone(),
            request.keeps,
            request.uses_hyperv_socket,
            request.screens.clone(),
        )
    };
    render_desktop(form, &options, &screens)?;

    form.heading("Sound")?;
    form.select(
        "Play the sound of the virtual machine:",
        &SoundPlace::ALL.map(|place| place.label().to_owned()),
        SoundPlace::ALL.iter().position(|place| *place == options.sound),
        |form, index| {
            if let Some(place) = SoundPlace::ALL.get(index) {
                form.draft_mut().request.options.sound = *place;
            }
        },
    )?;
    form.check("Record from this computer", options.microphone, |draft, value| {
        draft.request.options.microphone = value;
    })?;

    form.heading("Devices of this computer")?;
    form.check("Clipboard", options.clipboard, |draft, value| {
        draft.request.options.clipboard = value;
    })?;
    let printers = form.check("Printers", options.printers && !uses_hyperv_socket, |draft, value| {
        draft.request.options.printers = value;
    })?;
    printers.set_enabled(!uses_hyperv_socket)?;
    form.check("Smart cards", options.smart_cards, |draft, value| {
        draft.request.options.smart_cards = value;
    })?;
    let passkeys = form.check("Passkeys and security keys", options.web_authn, |draft, value| {
        draft.request.options.web_authn = value;
    })?;
    passkeys.set_enabled(cfg!(windows))?;
    render_drives(form, &options)?;
    render_usb_devices(form, &options)?;
    render_pnp_devices(form, &options)?;

    form.heading("Next time")?;
    form.check(
        "Keep these settings for this virtual machine, and do not ask again",
        keeps,
        |draft, value| draft.request.keeps = value,
    )?;
    form.note("\u{201c}Enhanced Session Settings\u{201d} in the View menu opens them again.")
}

fn render_desktop(form: &Form<Draft>, options: &SessionOptions, screens: &[Screen]) -> Result<()> {
    form.heading("Desktop")?;
    let sizes = sizes(options, screens);
    let mut labels: Vec<String> = sizes.iter().map(|(label, _)| label.clone()).collect();
    labels.push("Full screen".to_owned());
    let current = if options.full_screen {
        Some(sizes.len())
    } else {
        let size = (options.width, options.height);
        sizes.iter().position(|(_, other)| *other == size)
    };
    form.select("Size:", &labels, current, move |form, index| {
        let size = sizes.get(index).map(|(_, size)| *size);
        let is_changed = {
            let options = &form.draft().request.options;
            options.full_screen != size.is_none() || size.is_some_and(|size| size != (options.width, options.height))
        };
        if !is_changed {
            return;
        }
        form.change(|draft| {
            let options = &mut draft.request.options;
            options.full_screen = size.is_none();
            if let Some((width, height)) = size {
                (options.width, options.height) = (width, height);
            }
        });
    })?;
    let all = form.check(
        "Use all monitors in full screen",
        options.all_monitors && screens.len() > 1,
        |draft, value| draft.request.options.all_monitors = value,
    )?;
    all.set_enabled(screens.len() > 1)
}

fn render_drives(form: &Form<Draft>, options: &SessionOptions) -> Result<()> {
    let drives = form.draft().drives.clone();
    form.heading("Drives")?;
    for drive in drives {
        let is_used = options.drives.contains(&drive.id);
        form.check(&drive.name, is_used, move |draft, value| {
            set_member(&mut draft.request.options.drives, &drive.id, value);
        })?;
    }
    let later = form.check(
        "Drives that are plugged in later",
        options.later_drives,
        |draft, value| draft.request.options.later_drives = value,
    )?;
    later.set_enabled(cfg!(windows))
}

fn render_usb_devices(form: &Form<Draft>, options: &SessionOptions) -> Result<()> {
    form.heading("USB devices")?;
    let devices = form.draft().usb_devices.clone();
    match devices {
        None => form.note("Looking for devices…")?,
        Some(devices) => {
            let (usable, others): (Vec<_>, Vec<_>) = devices.into_iter().partition(|device| device.is_available);
            for device in usable {
                let is_used = options.usb_devices.contains(&device.id);
                form.check(&device.name, is_used, move |draft, value| {
                    set_member(&mut draft.request.options.usb_devices, &device.id, value);
                })?;
            }
            if !others.is_empty() {
                form.note(&format!(
                    "{} other devices belong to this computer: a session can only have those with the WinUSB driver.",
                    others.len()
                ))?;
            }
        }
    }
    form.check(
        "USB devices that are plugged in later",
        options.later_usb_devices,
        |draft, value| draft.request.options.later_usb_devices = value,
    )?;
    Ok(())
}

fn render_pnp_devices(form: &Form<Draft>, options: &SessionOptions) -> Result<()> {
    if !cfg!(windows) {
        return Ok(());
    }
    form.heading("Media players, phones and cameras")?;
    let devices = form.draft().pnp_devices.clone();
    match devices {
        None => form.note("Looking for devices…")?,
        Some(devices) if devices.is_empty() => form.note("This computer has none plugged in.")?,
        Some(devices) => {
            for device in devices {
                let is_used = options.pnp_devices.contains(&device.id);
                form.check(&device.name, is_used, move |draft, value| {
                    set_member(&mut draft.request.options.pnp_devices, &device.id, value);
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_that_is_not_usual_stays_in_the_list() {
        let screen = Screen {
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
            is_primary: true,
            has_window: true,
        };
        let options = SessionOptions {
            width: 1111,
            height: 777,
            ..SessionOptions::default()
        };
        let sizes = sizes(&options, &[screen]);
        assert_eq!(sizes.last().map(|(_, size)| *size), Some((1111, 777)));
        // The size of the screen is the full screen.
        assert!(!sizes.iter().any(|(_, size)| *size == (1920, 1080)));
    }

    #[test]
    fn members_are_there_once() {
        let mut list = vec!["C:".to_owned()];
        set_member(&mut list, "D:", true);
        set_member(&mut list, "D:", true);
        set_member(&mut list, "C:", false);
        assert_eq!(list, ["D:"]);
    }
}
