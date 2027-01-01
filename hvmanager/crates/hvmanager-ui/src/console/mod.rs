//! The window with the console of a virtual machine.
//!
//! A [`Console`] follows its virtual machine: it connects when there is something to see, changes to an enhanced session
//! when the guest is ready for one, comes back after the guest restarts or the network fails, and goes along when the
//! virtual machine moves to another host.

mod input;
mod launch;
mod menu;
mod options;
mod platform;
mod screen;
mod session;
mod view;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use hvmanager_core::{
    ConsoleMedia, ConsolePulse, EnhancedSession, Follower, Question, SHARE_EXTENSION, VmAction, VmState, VmSummary,
    VmTask,
};
use rustolonia::pixel_surface::PixelSurface;
use rustolonia::{FileTypeFilter, PixelPoint, ReactiveScope, Result, SaveFilePickerOptions, Signal, Window};

use self::input::Held;
pub use self::launch::{Start, explain, launch, parse};
use self::screen::Screen;
use self::session::Link;
use self::view::View;
use crate::backend::Lane;
use crate::commands;
use crate::dialogs::form::{Dialog, Form, Page, open_dialog};
use crate::state::{AppState, ServerEntry, set_changed};
use crate::theme;

/// How often to ask the host whether the virtual machine changed.
const PULSE: Duration = Duration::from_secs(2);
/// How many pulses go by until everything is read again.
const FULL_PULSE: u32 = 5;
/// How many pulses a virtual machine that moved has to appear on its new host.
const MOVE_PULSES: u32 = 10;
/// How long a message stays.
const MESSAGE_TIME: Duration = Duration::from_secs(5);
/// How far each window is from the one before, in pixels.
const CASCADE: i32 = 20;

thread_local! {
    /// The open consoles.
    static CONSOLES: RefCell<BTreeMap<u64, Rc<Console>>> = const { RefCell::new(BTreeMap::new()) };
}

/// How a console opens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Opening {
    /// Ask for the settings of the enhanced session also when some are saved.
    pub edits_options: bool,
    /// How many windows were opened before this one, for its place.
    pub number: Option<u16>,
}

/// What the console is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// The virtual machine has no screen now.
    Waiting,
    Connecting,
    Connected,
    /// For the nth time.
    Reconnecting(u32),
    /// Until the user wants to connect again.
    Stopped(String),
    /// The virtual machine is not there anymore.
    Gone(String),
}

/// What the window depends on of a virtual machine: not what changes all the time.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Machine {
    name: String,
    server: String,
    state: VmState,
    state_label: String,
    generation: u8,
    enhanced: EnhancedSession,
    is_shielded: bool,
    actions: Vec<VmAction>,
    task: Option<VmTask>,
    can_share: bool,
}

impl Machine {
    fn new(server: &ServerEntry, vm: &VmSummary) -> Self {
        let caption = server.host_info.as_ref().map(|info| info.os_caption.as_str());
        let is_client = caption.is_some_and(|caption| !caption.contains("Server"));
        Self {
            name: vm.name.clone(),
            server: server.config.label().to_owned(),
            state: vm.state,
            state_label: vm.state_label(),
            generation: vm.generation,
            enhanced: vm.enhanced_session,
            is_shielded: vm.is_shielded,
            actions: VmAction::ALL.into_iter().filter(|action| vm.allows(*action)).collect(),
            task: vm.task.clone(),
            can_share: is_client && server.config.is_local(),
        }
    }

    fn allows(&self, action: VmAction) -> bool {
        self.actions.contains(&action)
    }

    /// Whether there is a screen to look at.
    const fn has_screen(&self) -> bool {
        use VmState as S;
        !matches!(
            self.state,
            S::Unknown | S::Off | S::Saved | S::FastSaved | S::Hibernated | S::Starting | S::Servicing | S::Other(_)
        )
    }

    fn can_be_enhanced(&self) -> bool {
        self.is_shielded || (self.state.is_running() && self.enhanced == EnhancedSession::Ready)
    }
}

/// What is known of the virtual machine.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Presence {
    /// There is no connection to its host at the moment.
    Unknown,
    Absent,
    There(Box<Machine>),
}

struct Console {
    id: u64,
    state: AppState,
    vm_id: String,
    window: Window,
    surface: PixelSurface,
    view: View,
    screen: Screen,
    link: RefCell<Link>,
    held: RefCell<Held>,

    /// The host, which changes when the virtual machine moves.
    server_key: Signal<String>,
    /// As it was when it was there last.
    machine: Signal<Option<Machine>>,
    phase: Signal<Phase>,
    /// Whether the session is, or will be, an enhanced one.
    is_enhanced: Signal<bool>,
    media: Signal<ConsoleMedia>,
    message: Signal<String>,
    zoom: Signal<Option<u32>>,
    shows_toolbar: Signal<bool>,
    is_full_screen: Signal<bool>,
    /// What proved the identity of the host.
    security: Signal<Option<String>>,
    has_mouse: Signal<bool>,
    has_keyboard: Signal<bool>,

    messages: Cell<u64>,
    pulse: Cell<Option<ConsolePulse>>,
    /// How many pulses the virtual machine may still be absent.
    patience: Cell<u32>,
    reactive: Cell<Option<ReactiveScope>>,
}

/// Open the console of a virtual machine, or bring it to the front when it is open.
pub fn open(state: &AppState, server_key: &str, vm_id: &str, opening: Opening) -> Result<()> {
    let is_same = |console: &&Rc<Console>| {
        console.vm_id.eq_ignore_ascii_case(vm_id) && console.server_key.get_untracked() == server_key
    };
    let known = CONSOLES.with_borrow(|consoles| consoles.values().find(is_same).cloned());
    if let Some(console) = known {
        if opening.edits_options {
            console.edit_options();
        }
        return console.window.activate();
    }
    let (console, reactive) = ReactiveScope::with_new(|| Console::build(state, server_key, vm_id, opening));
    console?.reactive.set(Some(reactive));
    Ok(())
}

fn with_console<T>(id: u64, run: impl FnOnce(&Rc<Console>) -> T) -> Option<T> {
    // The console can open or close others.
    let console = CONSOLES.with_borrow(|consoles| consoles.get(&id).cloned());
    console.as_ref().map(run)
}

impl Console {
    fn build(state: &AppState, server_key: &str, vm_id: &str, opening: Opening) -> Result<Rc<Self>> {
        let scope = &state.scope;
        let id = CONSOLES.with_borrow(|consoles| consoles.last_key_value().map_or(0, |(id, _)| id + 1));
        let surface = scope.create_pixel_surface(move |event| {
            let result = with_console(id, |console| console.on_input(event));
            result.unwrap_or(Ok(false))
        })?;
        let window = Window::new()?;
        theme::apply_app_icon(&window);
        let preferences = state.preferences.borrow().console.clone();
        let prefers_enhanced = state.preferences.borrow().prefer_enhanced_session;
        let console = Rc::new(Self {
            id,
            state: state.clone(),
            vm_id: vm_id.to_owned(),
            view: View::new(state, &window, &surface)?,
            window,
            surface,
            screen: Screen::new(),
            link: RefCell::new(Link::new(prefers_enhanced, opening.edits_options)),
            held: RefCell::default(),
            server_key: scope.signal(server_key.to_owned()),
            machine: scope.signal(None),
            phase: scope.signal(Phase::Waiting),
            is_enhanced: scope.signal(false),
            media: scope.signal(ConsoleMedia::default()),
            message: scope.signal(String::new()),
            zoom: scope.signal(preferences.zoom),
            shows_toolbar: scope.signal(preferences.shows_toolbar),
            is_full_screen: scope.signal(false),
            security: scope.signal(None),
            has_mouse: scope.signal(false),
            has_keyboard: scope.signal(false),
            messages: Cell::new(0),
            pulse: Cell::new(None),
            patience: Cell::new(0),
            reactive: Cell::new(None),
        });
        CONSOLES.with_borrow_mut(|consoles| consoles.insert(id, Rc::clone(&console)));
        let shown = console.show(preferences.position, opening);
        if shown.is_err() {
            CONSOLES.with_borrow_mut(|consoles| consoles.remove(&id));
        }
        shown?;
        Ok(console)
    }

    fn show(self: &Rc<Self>, position: Option<(i32, i32)>, opening: Opening) -> Result<()> {
        self.fill_view()?;
        self.attach_menu()?;
        self.attach_window()?;
        self.fit_window()?;
        if let Some((x, y)) = position.filter(|position| self.is_on_a_screen(*position)) {
            let others = CONSOLES.with_borrow(BTreeMap::len).saturating_sub(1);
            let number = i32::try_from(others).unwrap_or(0) + opening.number.map_or(0, i32::from);
            let offset = CASCADE * (number % 10);
            self.window
                .set_window_startup_location(rustolonia::WindowStartupLocation::Manual)?;
            self.window.set_position(PixelPoint::new(x + offset, y + offset))?;
        }
        self.state.scope.mount(self.window.clone())?;
        self.follow_machine()?;
        self.keep_pulse();
        self.read_media();
        Ok(())
    }

    fn is_on_a_screen(&self, (x, y): (i32, i32)) -> bool {
        let screens = platform::screens(self.handle());
        let has = |screen: &platform::Screen| {
            (screen.left..screen.left + i32::from(screen.width)).contains(&x)
                && (screen.top..screen.top + i32::from(screen.height)).contains(&y)
        };
        screens.is_empty() || screens.iter().any(has)
    }

    fn attach_window(self: &Rc<Self>) -> Result<()> {
        let scope = &self.state.scope;
        let window = &self.window;
        window.on_activated(scope, self.handler(Self::update_capture))?;
        window.on_deactivated(scope, self.handler(Self::update_capture))?;
        window.on_scaling_changed(
            scope,
            self.handler(|console| {
                let _ = console.fit_window();
            }),
        )?;
        let control = self.surface.control();
        let changed = self.handler(Self::update_capture);
        control.on_got_focus(scope, move |_| changed(()))?;
        control.on_lost_focus(scope, self.handler(Self::update_capture))?;
        let id = self.id;
        window.on_closing(scope, move |_| {
            with_console(id, |console| console.remember_position());
        })?;
        window.on_closed(scope, move |()| {
            let closed = CONSOLES.with_borrow_mut(|consoles| consoles.remove(&id));
            if let Some(console) = closed {
                console.close();
            }
        })
    }

    /// What an event does, as long as the window is open.
    fn handler(self: &Rc<Self>, run: impl Fn(&Rc<Self>) + 'static) -> impl Fn(()) + 'static {
        let this = Rc::downgrade(self);
        move |()| {
            if let Some(console) = this.upgrade() {
                run(&console);
            }
        }
    }

    fn close(&self) {
        self.held.take();
        self.link.borrow_mut().close();
        let _ = self.surface.detach();
        if let Some(reactive) = self.reactive.take() {
            reactive.dispose();
        }
    }

    /// Of the native window, or zero.
    fn handle(&self) -> isize {
        self.state.scope.platform_handle(&self.window).unwrap_or(0)
    }

    fn remember_position(&self) {
        if self.is_full_screen.get_untracked() {
            return;
        }
        if let Ok(position) = self.window.position() {
            let position = Some((position.x, position.y));
            if self.state.preferences.borrow().console.position != position {
                self.state
                    .change_preferences(|preferences| preferences.console.position = position);
            }
        }
    }

    /// Show a message for a while.
    fn inform(self: &Rc<Self>, text: impl Into<String>) {
        let number = self.messages.get() + 1;
        self.messages.set(number);
        self.message.set(text.into());
        let (this, scope) = (Rc::downgrade(self), self.state.scope.clone());
        let _ = self.state.scope.spawn_local(async move {
            let _ = scope.delay_async(MESSAGE_TIME).await;
            if let Some(console) = this.upgrade()
                && console.messages.get() == number
            {
                console.message.set(String::new());
            }
        });
    }

    // ---------------------------------------------------------------------
    // The virtual machine
    // ---------------------------------------------------------------------

    /// Tracked.
    fn presence(&self) -> Presence {
        let key = self.server_key.get();
        self.state.servers.with(|servers| {
            let server = servers.iter().find(|server| server.key == key);
            let Some(server) = server.filter(|server| server.status.is_connected() && server.is_service_running())
            else {
                return Presence::Unknown;
            };
            let vm = server.vms.iter().find(|vm| vm.id.eq_ignore_ascii_case(&self.vm_id));
            vm.map_or(Presence::Absent, |vm| {
                Presence::There(Box::new(Machine::new(server, vm)))
            })
        })
    }

    fn follow_machine(self: &Rc<Self>) -> Result<()> {
        let scope = &self.state.scope;
        let presence = {
            let this = Rc::downgrade(self);
            scope.memo(move || this.upgrade().map_or(Presence::Unknown, |console| console.presence()))
        };
        let (changed, mut changes) = tokio::sync::mpsc::unbounded_channel();
        scope.effect(move || {
            let _ = changed.send(presence.get());
            Ok(())
        })?;
        // What follows changes other signals, which an effect should not.
        let this = Rc::downgrade(self);
        scope.spawn_local(async move {
            while let Some(presence) = changes.recv().await {
                let Some(console) = this.upgrade() else { break };
                match presence {
                    Presence::Unknown => {}
                    Presence::Absent => console.on_absent(),
                    Presence::There(machine) => console.on_machine(*machine)?,
                }
            }
            Ok(())
        })
    }

    fn on_machine(self: &Rc<Self>, machine: Machine) -> Result<()> {
        self.patience.set(0);
        self.window
            .set_title(format!("{} on {}", machine.name, machine.server))?;
        set_changed(self.machine, Some(machine));
        self.adapt();
        Ok(())
    }

    fn on_absent(self: &Rc<Self>) {
        if self.patience.get() > 0 || matches!(self.phase.get_untracked(), Phase::Gone(_)) {
            return;
        }
        let Some(machine) = self.machine.get_untracked() else {
            self.end("There is no such virtual machine on the server.".to_owned());
            return;
        };
        let was_moving = machine.task.as_ref().is_some_and(|task| task.is_move);
        let (id, name) = (self.vm_id.clone(), machine.name.clone());
        let this = Rc::downgrade(self);
        self.state.run_quietly(
            &self.server_key.get_untracked(),
            move |client| {
                Box::pin(async move {
                    let host = client.moved_to(&id, &name).await?;
                    Ok(host.map(|host| client.config_for(&host)))
                })
            },
            move |_, result| {
                let Some(console) = this.upgrade() else { return };
                // It may be back meanwhile.
                if !matches!(console.presence(), Presence::Absent) {
                    return;
                }
                match result {
                    Ok(Some(config)) => console.follow_move(config),
                    _ if was_moving => console.end(format!("{} moved to another host.", machine.name)),
                    _ => console.end(format!("{} was deleted.", machine.name)),
                }
            },
        );
    }

    fn end(self: &Rc<Self>, message: String) {
        self.close_session();
        self.phase.set(Phase::Gone(message));
    }

    fn follow_move(self: &Rc<Self>, config: hvmanager_core::ServerConnectionConfig) {
        self.close_session();
        self.phase.set(Phase::Waiting);
        self.link.borrow_mut().facts = None;
        self.patience.set(MOVE_PULSES);
        self.inform(format!("Following the virtual machine to {}…", config.label()));
        let this = Rc::downgrade(self);
        let key = self.state.connect_for_console(config, move |_, result| {
            if let (Some(console), Err(err)) = (this.upgrade(), result) {
                console.end(format!("The virtual machine moved to another host. {err}"));
            }
        });
        self.server_key.set(key);
    }

    /// Ask the host from time to time whether something changed.
    fn keep_pulse(self: &Rc<Self>) {
        let (this, scope) = (Rc::downgrade(self), self.state.scope.clone());
        let _ = self.state.scope.spawn_local(async move {
            let mut count = 0_u32;
            loop {
                if scope.delay_async(PULSE).await.is_err() {
                    return;
                }
                let Some(console) = this.upgrade() else { return };
                count = count.wrapping_add(1);
                console.beat(count.is_multiple_of(FULL_PULSE));
            }
        });
    }

    fn beat(self: &Rc<Self>, is_full: bool) {
        use crate::state::ServerStatus;

        if matches!(self.phase.get_untracked(), Phase::Gone(_)) {
            return;
        }
        let key = self.server_key.get_untracked();
        let status = self.state.server(&key).map(|server| server.status);
        match status {
            Some(ServerStatus::Connected { .. }) => {}
            Some(ServerStatus::Lost(_)) if is_full => return self.state.connect_server(&key),
            _ => return,
        }
        if self.patience.get() > 0 {
            self.patience.set(self.patience.get() - 1);
            self.state.refresh_server(&key);
            if self.patience.get() == 0 {
                self.on_absent();
            }
            return;
        }
        if is_full {
            self.read_media();
            self.state.refresh_server(&key);
            return;
        }
        let id = self.vm_id.clone();
        let this = Rc::downgrade(self);
        self.state.run_quietly(
            &key,
            |client| Box::pin(async move { client.console_pulse(&id).await }),
            move |state, result| {
                // When the connection is lost, the next complete reading tells.
                if let (Some(console), Ok(pulse)) = (this.upgrade(), result)
                    && console.pulse.replace(Some(pulse)) != Some(pulse)
                {
                    state.refresh_server(&console.server_key.get_untracked());
                }
            },
        );
    }

    fn read_media(self: &Rc<Self>) {
        let id = self.vm_id.clone();
        let this = Rc::downgrade(self);
        self.state.run_quietly(
            &self.server_key.get_untracked(),
            |client| Box::pin(async move { client.console_media(&id).await }),
            move |_, result| match (this.upgrade(), result) {
                (Some(console), Ok(media)) => set_changed(console.media, media),
                (_, Err(err)) => tracing::debug!(%err, "Cannot read the drives of the virtual machine"),
                _ => {}
            },
        );
    }

    /// The virtual machine as the host told it last.
    fn summary(&self) -> Option<VmSummary> {
        let server = self.state.server(&self.server_key.get_untracked())?;
        let mut vms = server.vms.into_iter();
        vms.find(|vm| vm.id.eq_ignore_ascii_case(&self.vm_id))
    }

    // ---------------------------------------------------------------------
    // Commands
    // ---------------------------------------------------------------------

    fn act(self: &Rc<Self>, action: VmAction) {
        if action == VmAction::Checkpoint {
            self.take_checkpoint();
        } else {
            commands::run_on_machine(&self.state, &self.server_key.get_untracked(), &self.vm_id, action);
        }
    }

    fn take_checkpoint(&self) {
        let Some(vm) = self.summary() else { return };
        let key = self.server_key.get_untracked();
        if !self.state.asks(Question::NameCheckpoint) {
            commands::take_checkpoint(&self.state, &key, &vm, None);
            return;
        }
        let dialog = Dialog {
            title: "Checkpoint Name".to_owned(),
            size: (480.0, 260.0),
            accept: "Take Checkpoint",
            is_danger: false,
            finishes_early: false,
            pages: vec![Page::new("Name", render_checkpoint_name)],
            submit: submit_checkpoint_name,
        };
        let draft = CheckpointName {
            vm,
            name: String::new(),
            never_asks: false,
        };
        self.state.report_failure(open_dialog(&self.state, &key, dialog, draft));
    }

    fn type_clipboard(self: &Rc<Self>) {
        let this = Rc::downgrade(self);
        let _ = self.state.scope.spawn_local(async move {
            let Some(console) = this.upgrade() else { return };
            let text = console.state.scope.clipboard_text_on(&console.window).await;
            match text {
                Ok(Some(text)) if !text.is_empty() => console.type_text(text),
                Ok(_) => console.inform("There is no text on the clipboard."),
                Err(err) => console.inform(format!("Cannot read the clipboard: {err}")),
            }
        });
    }

    fn type_text(self: &Rc<Self>, text: String) {
        let id = self.vm_id.clone();
        self.run("Typing the text…", "The text is typed.", |client| {
            Box::pin(async move { client.type_text(&id, &text).await })
        });
    }

    fn press_ctrl_alt_delete(self: &Rc<Self>) {
        if self.is_enhanced.get_untracked() {
            self.with_input(input::press_ctrl_alt_delete);
            return;
        }
        let id = self.vm_id.clone();
        self.run("Pressing Ctrl+Alt+Delete…", "", |client| {
            Box::pin(async move { client.type_ctrl_alt_delete(&id).await })
        });
    }

    /// Put a picture of the screen on the clipboard. The host makes it, so that it is complete in any session.
    fn copy_screen(self: &Rc<Self>) {
        let (id, size) = (self.vm_id.clone(), self.screen.desktop.get());
        let this = Rc::downgrade(self);
        self.state.run(
            &self.server_key.get_untracked(),
            Lane::Shared,
            "Reading the screen…",
            move |client| Box::pin(async move { client.vm_picture(&id, size).await }),
            move |state, result| {
                let Some(console) = this.upgrade() else { return };
                let picture = match result {
                    Ok(Some(picture)) => picture,
                    Ok(None) => return console.inform("The host has no picture of the screen."),
                    Err(err) => return state.report_error(format!("Cannot read the screen: {err}")),
                };
                match platform::copy_picture(picture.width, picture.height, &picture.rgba) {
                    Ok(None) => console.inform("The screen is on the clipboard."),
                    Ok(Some(file)) => {
                        let data = rustolonia::ClipboardData::new().with_path(&file);
                        match state.scope.clipboard_write(&console.window, &data) {
                            Ok(_) => console.inform("The screen is on the clipboard."),
                            Err(err) => state.report_error(format!("Cannot use the clipboard: {err}")),
                        }
                    }
                    Err(err) => state.report_error(format!("Cannot use the clipboard: {err}")),
                }
            },
        );
    }

    /// Run a short operation on the virtual machine.
    fn run<W>(self: &Rc<Self>, label: &str, done: &'static str, work: W)
    where
        W: for<'a> FnOnce(&'a mut hvmanager_core::HyperVClient) -> crate::backend::ClientFuture<'a, ()>
            + Send
            + 'static,
    {
        let this = Rc::downgrade(self);
        self.state.follow_operation(
            &self.server_key.get_untracked(),
            Lane::Shared,
            label,
            work,
            move |state, result| match (this.upgrade(), result) {
                (_, Err((what, err))) => state.report_error(format!("{what}: {err}")),
                (Some(console), Ok(())) => {
                    console.inform(done);
                    console.read_media();
                }
                _ => {}
            },
        );
    }

    fn share(self: &Rc<Self>) {
        let Some(machine) = self.machine.get_untracked() else {
            return;
        };
        let options = SaveFilePickerOptions::new()
            .title("Share Virtual Machine")
            .suggested_file_name(format!("{}.{SHARE_EXTENSION}", machine.name))
            .default_extension(SHARE_EXTENSION)
            .show_overwrite_prompt(true)
            .file_type(FileTypeFilter::new("Shared virtual machines").with_extension(SHARE_EXTENSION));
        let this = Rc::downgrade(self);
        let _ = self.state.scope.spawn_local(async move {
            let Some(console) = this.upgrade() else { return };
            let picked = console.state.scope.save_file_on(&console.window, &options).await;
            match picked {
                Ok(outcome) => {
                    if let Some(path) = outcome.first().and_then(|item| item.local_path()) {
                        console.share_to(path.to_owned(), &machine.name);
                    }
                }
                Err(err) => console.state.report_error(format!("Cannot pick a file: {err}")),
            }
        });
    }

    fn share_to(self: &Rc<Self>, file: std::path::PathBuf, name: &str) {
        let (steps, mut shown) = tokio::sync::mpsc::unbounded_channel();
        let follower = Follower::new(move |text| {
            let _ = steps.send(text);
        });
        let this = Rc::downgrade(self);
        let _ = self.state.scope.spawn_local(async move {
            while let Some(text) = shown.recv().await {
                let Some(console) = this.upgrade() else { return };
                console.inform(text);
            }
        });
        let id = self.vm_id.clone();
        let done = format!("{name} is in {}.", file.display());
        let this = Rc::downgrade(self);
        self.state.follow_operation(
            &self.server_key.get_untracked(),
            Lane::Dedicated,
            format!("Sharing {name}…"),
            move |client| Box::pin(async move { client.share_vm(&id, &file, &follower).await }),
            move |state, result| match result {
                Ok(()) => {
                    state.status_text.set(done.clone());
                    if let Some(console) = this.upgrade() {
                        console.inform(done);
                    }
                }
                Err((what, err)) => state.report_error(format!("{what}: {err}")),
            },
        );
    }

    fn set_zoom(&self, zoom: Option<u32>) {
        self.zoom.set(zoom);
        self.state
            .change_preferences(|preferences| preferences.console.zoom = zoom);
        let _ = self.fit_window();
    }

    fn set_toolbar(&self, is_shown: bool) {
        self.shows_toolbar.set(is_shown);
        self.state
            .change_preferences(|preferences| preferences.console.shows_toolbar = is_shown);
    }
}

struct CheckpointName {
    vm: VmSummary,
    name: String,
    never_asks: bool,
}

fn render_checkpoint_name(form: &Form<CheckpointName>) -> Result<()> {
    let (name, never_asks) = {
        let draft = form.draft();
        (draft.name.clone(), draft.never_asks)
    };
    let text = form.text("Name:", &name, |draft, value| draft.name = value)?;
    text.set_placeholder_text("The name of the virtual machine and the time")?;
    form.check(
        "Always use the name that the host gives, without asking",
        never_asks,
        |draft, value| draft.never_asks = value,
    )?;
    Ok(())
}

fn submit_checkpoint_name(form: &Form<CheckpointName>) {
    let (vm, name, never_asks) = {
        let draft = form.draft();
        (draft.vm.clone(), draft.name.trim().to_owned(), draft.never_asks)
    };
    if never_asks {
        form.state.change_preferences(|preferences| {
            preferences.hidden_questions.insert(Question::NameCheckpoint);
        });
    }
    form.close();
    let name = Some(name).filter(|name| !name.is_empty());
    commands::take_checkpoint(&form.state, &form.server_key, &vm, name);
}

#[cfg(test)]
mod tests {
    use hvmanager_core::{HostInfo, ServerConnectionConfig};

    use super::*;

    fn machine(state: VmState) -> Machine {
        let mut server = ServerEntry::new(ServerConnectionConfig::local());
        server.host_info = Some(HostInfo {
            os_caption: "Microsoft Windows 11 Pro".to_owned(),
            ..HostInfo::default()
        });
        let vm = VmSummary {
            state,
            enhanced_session: EnhancedSession::Ready,
            ..VmSummary::default()
        };
        Machine::new(&server, &vm)
    }

    #[test]
    fn a_machine_has_a_screen_while_it_runs() {
        for state in [VmState::Running, VmState::Paused, VmState::Saving] {
            assert!(machine(state).has_screen());
        }
        for state in [VmState::Off, VmState::Saved, VmState::Starting] {
            assert!(!machine(state).has_screen());
        }
    }

    #[test]
    fn a_paused_guest_takes_no_enhanced_session() {
        assert!(machine(VmState::Running).can_be_enhanced());
        assert!(!machine(VmState::Paused).can_be_enhanced());
    }

    #[test]
    fn only_a_client_of_this_computer_shares() {
        assert!(machine(VmState::Running).can_share);
        let mut server = ServerEntry::new(ServerConnectionConfig::local());
        server.host_info = Some(HostInfo {
            os_caption: "Microsoft Windows Server 2025 Datacenter".to_owned(),
            ..HostInfo::default()
        });
        assert!(!Machine::new(&server, &VmSummary::default()).can_share);
    }
}
