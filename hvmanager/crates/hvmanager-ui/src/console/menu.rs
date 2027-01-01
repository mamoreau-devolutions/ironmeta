//! What the user can do in a console, in its menus and its toolbar.

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::{ConsoleMedia, Question, VmAction, VmDriveAttachment, VmState, ZOOM_LEVELS, host_file_name};
use rustolonia::{Key, KeyModifiers, NativeMenuItem, Result, Shortcut};

use super::{Console, Machine, Phase};
use crate::dialogs::browse::{FLOPPY_FILES, HostPlace, ISO_FILES, PathKind, open_host_browser};
use crate::dialogs::{self, form};

/// The number of an item that does nothing. Zero is not a number that an item can have.
const NO_PICK: u32 = 1 << 29;

/// What an item of a menu or a button does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    Settings,
    Exit,
    CtrlAltDelete,
    Act(VmAction),
    Share,
    /// The nth DVD drive.
    EjectDisc(usize),
    InsertDisc(usize),
    /// Use a drive of the host as the nth drive.
    CaptureDrive(usize, String),
    EjectFloppy,
    InsertFloppy,
    TypeClipboard,
    CopyScreen,
    FullScreen,
    Toolbar,
    Enhanced,
    SessionSettings,
    Zoom(Option<u32>),
    CustomZoom,
    Help,
    About,
}

/// What the menus and the toolbar depend on.
#[derive(Debug, Clone, PartialEq)]
pub struct Offer {
    machine: Option<Machine>,
    phase: Phase,
    pub is_enhanced: bool,
    media: ConsoleMedia,
    zoom: Option<u32>,
    shows_toolbar: bool,
    is_full_screen: bool,
    names_checkpoints: bool,
}

impl Offer {
    fn is_connected(&self) -> bool {
        self.phase == Phase::Connected
    }

    fn is_running(&self) -> bool {
        self.machine.as_ref().is_some_and(|machine| machine.state.is_running())
    }

    fn allows(&self, action: VmAction) -> bool {
        self.machine.as_ref().is_some_and(|machine| machine.allows(action))
    }

    /// One item starts and turns off, as another pauses and resumes.
    pub fn toggled(&self, first: VmAction, second: VmAction) -> VmAction {
        if !self.allows(first) && self.allows(second) {
            second
        } else {
            first
        }
    }

    pub fn can_share(&self) -> bool {
        self.machine.as_ref().is_some_and(|machine| machine.can_share)
    }

    pub fn is_enabled(&self, pick: &Pick) -> bool {
        let is_there = self.machine.is_some() && !matches!(self.phase, Phase::Gone(_));
        match pick {
            Pick::Exit | Pick::Help | Pick::About | Pick::Toolbar => true,
            Pick::Settings => self.allows(VmAction::Settings),
            Pick::CtrlAltDelete | Pick::TypeClipboard => self.is_running() && self.is_connected(),
            Pick::Act(action) => self.allows(*action),
            Pick::Share => self
                .machine
                .as_ref()
                .is_some_and(|machine| machine.can_share && machine.allows(VmAction::Export)),
            Pick::EjectDisc(_)
            | Pick::InsertDisc(_)
            | Pick::CaptureDrive(..)
            | Pick::EjectFloppy
            | Pick::InsertFloppy => is_there,
            Pick::CopyScreen => {
                let has_screen = |machine: &Machine| matches!(machine.state, VmState::Running | VmState::Paused);
                self.is_connected() && self.machine.as_ref().is_some_and(has_screen)
            }
            Pick::FullScreen => self.is_connected() || self.is_full_screen,
            Pick::Enhanced => {
                let can_change = |machine: &Machine| machine.can_be_enhanced() && !machine.is_shielded;
                self.machine.as_ref().is_some_and(can_change)
            }
            Pick::SessionSettings => self.machine.as_ref().is_some_and(Machine::can_be_enhanced),
            Pick::Zoom(_) | Pick::CustomZoom => !self.is_enhanced && self.is_running() && !self.is_full_screen,
        }
    }

    fn file(&self, bar: &mut Bar) -> Vec<NativeMenuItem> {
        vec![
            bar.command(self, "_Settings…", Pick::Settings, Some(primary(Key::O))),
            NativeMenuItem::separator(),
            bar.command(self, "E_xit", Pick::Exit, None),
        ]
    }

    fn action(&self, bar: &mut Bar) -> Vec<NativeMenuItem> {
        use VmAction as A;
        let power = self.toggled(A::Start, A::TurnOff);
        let power_label = if power == A::Start { "_Start" } else { "_Turn Off…" };
        let pause = self.toggled(A::Pause, A::Resume);
        let pause_label = if pause == A::Pause { "_Pause" } else { "_Resume" };
        let checkpoint = if self.names_checkpoints {
            "Check_point…"
        } else {
            "Check_point"
        };
        let keys = Shortcut::new(control_alt(), Key::End);
        let mut items = vec![
            bar.command(self, "_Ctrl+Alt+Delete", Pick::CtrlAltDelete, Some(keys)),
            NativeMenuItem::separator(),
            bar.command(self, power_label, Pick::Act(power), Some(primary(Key::S))),
            bar.command(self, "Shut _Down…", Pick::Act(A::ShutDown), Some(primary(Key::D))),
            bar.command(self, "S_ave", Pick::Act(A::Save), Some(primary(Key::A))),
            NativeMenuItem::separator(),
            bar.command(self, pause_label, Pick::Act(pause), Some(primary(Key::P))),
            bar.command(self, "R_eset…", Pick::Act(A::Reset), Some(primary(Key::R))),
            NativeMenuItem::separator(),
            bar.command(self, checkpoint, Pick::Act(A::Checkpoint), Some(primary(Key::N))),
            bar.command(self, "Re_vert…", Pick::Act(A::Revert), Some(primary(Key::E))),
        ];
        if self.can_share() {
            items.push(NativeMenuItem::separator());
            items.push(bar.command(self, "S_hare…", Pick::Share, Some(primary(Key::H))));
        }
        items
    }

    fn media(&self, bar: &mut Bar) -> Vec<NativeMenuItem> {
        let mut menus = Vec::new();
        let is_first_generation = self.machine.as_ref().is_some_and(|machine| machine.generation == 1);
        for (number, drive) in self.media.dvd_drives.iter().enumerate() {
            let mut items = Vec::new();
            let captured = self.media.captured(drive);
            if let Some(name) = content_of(drive, captured.map(|device| device.name.as_str())) {
                items.push(bar.command(self, &format!("_Eject {name}"), Pick::EjectDisc(number), None));
            }
            items.push(bar.command(self, "_Insert Disc…", Pick::InsertDisc(number), None));
            if is_first_generation && !self.media.host_dvd_drives.is_empty() {
                items.push(NativeMenuItem::separator());
                for device in &self.media.host_dvd_drives {
                    let is_used = captured.is_some_and(|captured| captured.id == device.id);
                    let pick = if is_used {
                        Pick::EjectDisc(number)
                    } else {
                        Pick::CaptureDrive(number, device.id.clone())
                    };
                    let is_enabled = self.is_enabled(&pick);
                    let label = format!("Use {} of the Host", plain(&device.name));
                    items.push(NativeMenuItem::check(bar.number(pick), label, is_used).enabled(is_enabled));
                }
            }
            let place = format!(
                "DVD Drive ({} {}, Location {})",
                drive.controller_kind.label(),
                drive.controller_number,
                drive.controller_location
            );
            menus.push(NativeMenuItem::submenu(place, items));
        }
        if let Some(disk) = &self.media.floppy {
            let mut items = Vec::new();
            if !disk.is_empty() {
                let label = format!("_Eject {}", plain(host_file_name(disk)));
                items.push(bar.command(self, &label, Pick::EjectFloppy, None));
            }
            items.push(bar.command(self, "_Insert Disk…", Pick::InsertFloppy, None));
            menus.push(NativeMenuItem::submenu("Floppy Drive", items));
        }
        if menus.is_empty() {
            menus.push(NativeMenuItem::command(NO_PICK, "There Are No Drives for Discs").enabled(false));
        }
        menus
    }

    fn view(&self, bar: &mut Bar) -> Vec<NativeMenuItem> {
        let mut zoom = vec![bar.zoom(self, "_Automatic", None)];
        zoom.push(NativeMenuItem::separator());
        for level in ZOOM_LEVELS {
            zoom.push(bar.zoom(self, &format!("{level}%"), Some(level)));
        }
        zoom.push(NativeMenuItem::separator());
        let custom = self.zoom.filter(|zoom| !ZOOM_LEVELS.contains(zoom));
        let label = custom.map_or_else(|| "_Custom…".to_owned(), |zoom| format!("_Custom ({zoom}%)…"));
        let is_enabled = self.is_enabled(&Pick::CustomZoom);
        zoom.push(NativeMenuItem::radio(bar.number(Pick::CustomZoom), label, custom.is_some()).enabled(is_enabled));

        let full_screen = Shortcut::new(control_alt(), Key::Pause);
        vec![
            bar.command(self, "_Full Screen", Pick::FullScreen, Some(full_screen)),
            NativeMenuItem::check(bar.number(Pick::Toolbar), "_Toolbar", self.shows_toolbar),
            NativeMenuItem::separator(),
            NativeMenuItem::check(bar.number(Pick::Enhanced), "_Enhanced Session", self.is_enhanced)
                .enabled(self.is_enabled(&Pick::Enhanced)),
            bar.command(self, "Enhanced Session _Settings…", Pick::SessionSettings, None),
            NativeMenuItem::separator(),
            NativeMenuItem::submenu("_Zoom", zoom),
        ]
    }

    fn items(&self, bar: &mut Bar) -> Vec<NativeMenuItem> {
        let (file, action, media) = (self.file(bar), self.action(bar), self.media(bar));
        let clipboard = vec![
            bar.command(
                self,
                "_Type Text of the Clipboard",
                Pick::TypeClipboard,
                Some(primary(Key::V)),
            ),
            bar.command(self, "_Copy the Screen", Pick::CopyScreen, Some(primary(Key::C))),
        ];
        let view = self.view(bar);
        let help = vec![
            bar.command(self, "_Keys…", Pick::Help, Some(Shortcut::key(Key::F1))),
            NativeMenuItem::separator(),
            bar.command(self, "_About Hyper-V Manager…", Pick::About, None),
        ];
        let menus = [
            ("_File", file),
            ("_Action", action),
            ("_Media", media),
            ("_Clipboard", clipboard),
            ("_View", view),
            ("_Help", help),
        ];
        let menus = menus.into_iter();
        menus
            .map(|(label, items)| NativeMenuItem::submenu(label, items))
            .collect()
    }
}

const fn primary(key: Key) -> Shortcut {
    Shortcut::primary(key)
}

const fn control_alt() -> KeyModifiers {
    KeyModifiers::from_bits_retain(KeyModifiers::CONTROL.bits() | KeyModifiers::ALT.bits())
}

/// An underscore marks an access key.
fn plain(text: &str) -> String {
    text.replace('_', "__")
}

/// What is in a drive, or what it uses of the host.
fn content_of(drive: &VmDriveAttachment, captured: Option<&str>) -> Option<String> {
    let name = captured.unwrap_or_else(|| host_file_name(&drive.host_resource_path));
    (!name.is_empty()).then(|| plain(name))
}

/// The number of an item is its place in the list, from one.
#[derive(Default)]
struct Bar {
    picks: Vec<Pick>,
}

impl Bar {
    fn number(&mut self, pick: Pick) -> u32 {
        self.picks.push(pick);
        u32::try_from(self.picks.len()).unwrap_or(u32::MAX)
    }

    fn command(&mut self, offer: &Offer, label: &str, pick: Pick, shortcut: Option<Shortcut>) -> NativeMenuItem {
        let is_enabled = offer.is_enabled(&pick);
        let item = NativeMenuItem::command(self.number(pick), label).enabled(is_enabled);
        match shortcut {
            Some(shortcut) => item.shortcut(shortcut),
            None => item,
        }
    }

    fn zoom(&mut self, offer: &Offer, label: &str, zoom: Option<u32>) -> NativeMenuItem {
        let pick = Pick::Zoom(zoom);
        let is_enabled = offer.is_enabled(&pick);
        NativeMenuItem::radio(self.number(pick), label, offer.zoom == zoom).enabled(is_enabled)
    }
}

impl Console {
    /// Tracked.
    pub(super) fn offer(&self) -> Offer {
        Offer {
            machine: self.machine.get().map(|machine| Machine {
                // It changes all the time, and nothing here depends on it.
                task: None,
                ..machine
            }),
            phase: self.phase.get(),
            is_enhanced: self.is_enhanced.get(),
            media: self.media.get(),
            zoom: self.zoom.get(),
            shows_toolbar: self.shows_toolbar.get(),
            is_full_screen: self.is_full_screen.get(),
            names_checkpoints: self.state.asks(Question::NameCheckpoint),
        }
    }

    pub(super) fn attach_menu(self: &Rc<Self>) -> Result<()> {
        let scope = &self.state.scope;
        let bar = Rc::new(RefCell::new(Bar::default()));
        let menu = {
            let (this, bar) = (Rc::downgrade(self), Rc::clone(&bar));
            scope.create_native_menu(move |number| {
                let index = usize::try_from(number).ok().and_then(|number| number.checked_sub(1));
                let pick = index.and_then(|index| bar.borrow().picks.get(index).cloned());
                if let (Some(console), Some(pick)) = (this.upgrade(), pick) {
                    console.pick(pick);
                }
            })?
        };
        scope.set_window_menu(&self.window, Some(&menu))?;
        let offer = self.offers();
        scope.effect(move || {
            let mut new = Bar::default();
            let items = offer.get().items(&mut new);
            *bar.borrow_mut() = new;
            menu.set_items(&items)
        })?;
        Ok(())
    }

    pub(super) fn offers(self: &Rc<Self>) -> rustolonia::Memo<Offer> {
        let this = Rc::downgrade(self);
        // The window that is gone has nothing to offer.
        let none = self.offer();
        self.state
            .scope
            .memo(move || this.upgrade().map_or_else(|| none.clone(), |console| console.offer()))
    }

    pub(super) fn pick(self: &Rc<Self>, pick: Pick) {
        let key = self.server_key.get_untracked();
        match pick {
            Pick::Settings => dialogs::open_vm_settings_dialog(&self.state, key, self.vm_id.clone()),
            Pick::Exit => {
                let _ = self.window.close();
            }
            Pick::CtrlAltDelete => self.press_ctrl_alt_delete(),
            Pick::Act(action) => self.act(action),
            Pick::Share => self.share(),
            Pick::EjectDisc(number) => self.set_disc(number, None),
            Pick::CaptureDrive(number, device) => self.set_disc(number, Some(device)),
            Pick::InsertDisc(number) => {
                let drives = self.media.get_untracked().dvd_drives;
                let current = drives.get(number).map(|drive| drive.host_resource_path.clone());
                self.browse(ISO_FILES, &current.unwrap_or_default(), move |console, file| {
                    console.set_disc(number, Some(file));
                });
            }
            Pick::EjectFloppy => self.set_floppy(None),
            Pick::InsertFloppy => {
                let current = self.media.get_untracked().floppy.unwrap_or_default();
                self.browse(FLOPPY_FILES, &current, |console, file| console.set_floppy(Some(file)));
            }
            Pick::TypeClipboard => self.type_clipboard(),
            Pick::CopyScreen => self.copy_screen(),
            Pick::FullScreen => {
                let is_on = self.is_full_screen.get_untracked();
                let _ = self.set_full_screen(!is_on);
            }
            Pick::Toolbar => self.set_toolbar(!self.shows_toolbar.get_untracked()),
            Pick::Enhanced => self.set_enhanced(!self.is_enhanced.get_untracked()),
            Pick::SessionSettings => self.edit_options(),
            Pick::Zoom(zoom) => self.set_zoom(zoom),
            Pick::CustomZoom => self.ask_for_zoom(),
            Pick::Help => self.show_keys(),
            Pick::About => self.state.report_failure(dialogs::open_about_dialog(&self.state)),
        }
    }

    fn browse(self: &Rc<Self>, kind: PathKind, current: &str, picked: impl FnOnce(&Rc<Self>, String) + 'static) {
        let place = HostPlace {
            server_key: self.server_key.get_untracked(),
            other_host: None,
        };
        let this = Rc::downgrade(self);
        // A captured drive of the host has no path to start from.
        let current = if current.contains(['\\', '/']) && !current.contains("Msvm_") {
            current
        } else {
            ""
        };
        let shown = open_host_browser(&self.state, place, kind, current, move |file| {
            if let Some(console) = this.upgrade() {
                picked(&console, file);
            }
        });
        self.state.report_failure(shown);
    }

    fn set_disc(self: &Rc<Self>, number: usize, source: Option<String>) {
        let drives = self.media.get_untracked().dvd_drives;
        let Some(drive) = drives.get(number).map(|drive| drive.drive_path.clone()) else {
            return;
        };
        let id = self.vm_id.clone();
        let (label, done) = if source.is_some() {
            ("Inserting the disc…", "The disc is inserted.")
        } else {
            ("Ejecting the disc…", "The disc is ejected.")
        };
        self.run(label, done, move |client| {
            Box::pin(async move { client.set_dvd_media(&id, &drive, source.as_deref()).await })
        });
    }

    fn set_floppy(self: &Rc<Self>, file: Option<String>) {
        let id = self.vm_id.clone();
        let (label, done) = if file.is_some() {
            ("Inserting the floppy disk…", "The floppy disk is inserted.")
        } else {
            ("Ejecting the floppy disk…", "The floppy disk is ejected.")
        };
        self.run(label, done, move |client| {
            Box::pin(async move { client.set_floppy_media(&id, file.as_deref()).await })
        });
    }

    fn ask_for_zoom(self: &Rc<Self>) {
        use hvmanager_core::{MAX_ZOOM, MIN_ZOOM};

        struct Draft {
            console: std::rc::Weak<Console>,
            percent: u32,
        }

        let dialog = form::Dialog {
            title: "Custom Zoom Level".to_owned(),
            size: (400.0, 220.0),
            accept: "OK",
            is_danger: false,
            finishes_early: false,
            pages: vec![form::Page::new("Zoom", |form: &form::Form<Draft>| {
                let percent = form.draft().percent;
                form.number(
                    "Size of the desktop, in percent:",
                    percent.into(),
                    u64::from(MIN_ZOOM)..=u64::from(MAX_ZOOM),
                    |draft, value| draft.percent = u32::try_from(value).unwrap_or(100),
                )?;
                Ok(())
            })],
            submit: |form| {
                let (console, percent) = {
                    let draft = form.draft();
                    (draft.console.upgrade(), draft.percent)
                };
                form.close();
                if let Some(console) = console {
                    console.set_zoom(Some(percent));
                }
            },
        };
        let draft = Draft {
            console: Rc::downgrade(self),
            percent: self.zoom.get_untracked().unwrap_or(100),
        };
        self.state
            .report_failure(form::open_dialog(&self.state, "", dialog, draft));
    }

    fn show_keys(&self) {
        let preferences = self.state.preferences.borrow();
        let release = preferences.vmconnect_release_key.clone();
        let keys = preferences.keyboard_mode.label().to_lowercase();
        drop(preferences);
        let dialog = form::Dialog {
            title: "Keys of the Console".to_owned(),
            size: (560.0, 420.0),
            accept: "Close",
            is_danger: false,
            finishes_early: false,
            pages: vec![form::Page::new("Keys", |form: &form::Form<(String, String)>| {
                let (release, keys) = form.draft().clone();
                form.fact("Ctrl+Alt+End:", "Ctrl+Alt+Delete in the virtual machine")?;
                form.fact("Ctrl+Alt+Break:", "Full screen, and back to the window")?;
                form.fact(
                    &format!("{release}:"),
                    "Gives the mouse back to this computer, when the guest has no integration services",
                )?;
                form.fact("Windows key combinations:", &format!("Go {keys}"))?;
                form.note(
                    "The menus have the other keys. They work while the keyboard is not in the screen of the virtual machine: click the toolbar first.",
                )?;
                form.note("The settings of Hyper-V choose where the Windows key combinations go, and how the mouse is released.")
            })],
            submit: form::Form::close,
        };
        let shown = form::open_dialog(&self.state, "", dialog, (release, keys));
        self.state.report_failure(shown);
    }
}

#[cfg(test)]
mod tests {
    use hvmanager_core::{ControllerKind, DriveKind, EnhancedSession, HostDevice};

    use super::*;

    fn offer() -> Offer {
        Offer {
            machine: Some(Machine {
                name: "vm".to_owned(),
                server: "host".to_owned(),
                state: VmState::Running,
                state_label: "Running".to_owned(),
                generation: 1,
                enhanced: EnhancedSession::Ready,
                is_shielded: false,
                actions: vec![VmAction::TurnOff, VmAction::Pause, VmAction::Settings],
                task: None,
                can_share: false,
            }),
            phase: Phase::Connected,
            is_enhanced: false,
            media: ConsoleMedia::default(),
            zoom: None,
            shows_toolbar: true,
            is_full_screen: false,
            names_checkpoints: true,
        }
    }

    #[test]
    fn what_needs_a_session_is_off_without_one() {
        let mut offer = offer();
        let picks = [
            Pick::CtrlAltDelete,
            Pick::TypeClipboard,
            Pick::CopyScreen,
            Pick::FullScreen,
        ];
        assert!(picks.iter().all(|pick| offer.is_enabled(pick)));
        assert!(offer.is_enabled(&Pick::Zoom(None)));
        offer.phase = Phase::Connecting;
        assert!(!picks.iter().any(|pick| offer.is_enabled(pick)));
    }

    #[test]
    fn an_enhanced_session_has_no_zoom() {
        let mut offer = offer();
        offer.is_enhanced = true;
        assert!(!offer.is_enabled(&Pick::CustomZoom));
        assert!(offer.is_enabled(&Pick::Enhanced));
        if let Some(machine) = &mut offer.machine {
            machine.is_shielded = true;
        }
        assert!(!offer.is_enabled(&Pick::Enhanced));
    }

    #[test]
    fn one_item_starts_and_turns_off() {
        let mut offer = offer();
        assert_eq!(offer.toggled(VmAction::Start, VmAction::TurnOff), VmAction::TurnOff);
        if let Some(machine) = &mut offer.machine {
            machine.actions = vec![VmAction::Start];
        }
        assert_eq!(offer.toggled(VmAction::Start, VmAction::TurnOff), VmAction::Start);
    }

    #[test]
    fn a_drive_offers_to_release_what_it_uses() {
        let mut offer = offer();
        let device = HostDevice {
            id: "device".to_owned(),
            name: "D:".to_owned(),
        };
        offer.media = ConsoleMedia {
            dvd_drives: vec![VmDriveAttachment {
                drive_path: String::new(),
                media_path: None,
                kind: DriveKind::DvdDrive,
                controller_kind: ControllerKind::Ide,
                controller_number: 1,
                controller_location: 0,
                host_resource_path: "device".to_owned(),
                iops_reservation: 0,
                iops_limit: 0,
            }],
            floppy: Some(String::new()),
            host_dvd_drives: vec![device],
        };
        let mut bar = Bar::default();
        assert_eq!(offer.media(&mut bar).len(), 2);
        // Eject, insert, the drive of the host, and the floppy drive.
        assert_eq!(
            bar.picks,
            [
                Pick::EjectDisc(0),
                Pick::InsertDisc(0),
                Pick::EjectDisc(0),
                Pick::InsertFloppy
            ]
        );
    }
}
