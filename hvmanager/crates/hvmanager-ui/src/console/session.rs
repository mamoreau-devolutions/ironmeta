//! When a console connects, in which way, and what it does when a session ends.

use std::rc::Rc;
use std::time::{Duration, Instant};

use hvmanager_core::{ConsoleFacts, Question, SessionOptions};
use hvmanager_rdp::{Close, End, Input, Mode, Session, SessionEvent, SessionRequest};
use rustolonia::Result;

use super::{Console, Phase, options, platform};
use crate::dialogs::{Answer, open_question};

/// How often to connect again by itself.
const RETRIES: u32 = 5;
const RETRY_PAUSE: Duration = Duration::from_secs(2);
/// A session that lasted this long was a good one: what fails after it starts to count again.
const GOOD_SESSION: Duration = Duration::from_secs(30);
/// Why there is no session when the user leaves it to somebody else.
const TAKEN: &str = "Somebody else is connected to this virtual machine.";

/// The connection of a console with the screen of its virtual machine.
pub struct Link {
    session: Option<Session>,
    /// Of the session, so that what comes late from the one before does nothing.
    number: u64,
    pub facts: Option<ConsoleFacts>,
    /// Those of the enhanced sessions, once they are known.
    options: Option<SessionOptions>,
    wants_enhanced: bool,
    /// Ask for the options even when they are known.
    edits_options: bool,
    is_asking: bool,
    /// Ask before somebody else is disconnected. Not when this window was connected a moment ago: the host may not have
    /// noticed yet that it is not anymore.
    checks_others: bool,
    /// The host accepted this user once, so that trying again does not lock the account.
    is_proven: bool,
    retries: u32,
    connected_at: Option<Instant>,
    is_logged_on: bool,
    /// The guest cannot change the size of the desktop.
    has_fixed_size: bool,
}

impl Link {
    pub const fn new(wants_enhanced: bool, edits_options: bool) -> Self {
        Self {
            session: None,
            number: 0,
            facts: None,
            options: None,
            wants_enhanced,
            edits_options,
            is_asking: false,
            checks_others: true,
            is_proven: false,
            retries: 0,
            connected_at: None,
            is_logged_on: false,
            has_fixed_size: false,
        }
    }

    pub fn close(&mut self) {
        self.number += 1;
        self.session = None;
        self.connected_at = None;
        self.is_logged_on = false;
        self.has_fixed_size = false;
    }
}

/// What to do after the end of a session.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Nothing,
    /// At once. The sentence is for the user.
    Basic(Option<String>),
    /// In a moment, because something may have to start again.
    Retry(String),
    Stop(String),
    CloseWindow,
}

/// `is_proven`: a session worked before in this window.
fn after(end: End, is_enhanced: bool, is_proven: bool) -> Next {
    match end {
        End::Closed(Close::Here) => Next::Nothing,
        End::Closed(Close::TakenOver) => Next::Stop("Somebody else connected to this virtual machine.".to_owned()),
        End::Closed(Close::Disconnected) if is_enhanced => Next::CloseWindow,
        End::Closed(Close::LoggedOff) if is_enhanced => Next::Basic(None),
        End::Closed(Close::Disconnected | Close::LoggedOff) => Next::Retry("The host closed the session.".to_owned()),
        End::Closed(Close::GuestStops) => Next::Retry("The guest stopped or restarted.".to_owned()),
        End::Closed(Close::Other(reason)) => Next::Retry(format!("The session was closed: {reason}")),
        End::NotConnected(reason) if is_enhanced => {
            Next::Basic(Some(format!("The enhanced session did not start: {reason}")))
        }
        End::NotConnected(reason) if is_proven => Next::Retry(format!("Cannot connect: {reason}")),
        End::NotConnected(reason) => Next::Stop(format!("Cannot connect: {reason}")),
        End::Lost(reason) => Next::Retry(format!("The connection was lost: {reason}")),
    }
}

impl Console {
    /// Use the keyboard and the mouse of the session, if there is one.
    pub(super) fn with_input<T>(&self, run: impl FnOnce(&mut Input) -> T) -> Option<T> {
        // Windows can report a key while something else has it.
        let mut link = self.link.try_borrow_mut().ok()?;
        link.session.as_mut().map(|session| run(&mut session.input))
    }

    pub(super) fn is_connected(&self) -> bool {
        self.phase.get_untracked() == Phase::Connected
    }

    pub(super) fn can_resize_session(&self) -> bool {
        let link = self.link.borrow();
        self.is_enhanced.get_untracked() && link.is_logged_on && !link.has_fixed_size
    }

    pub(super) fn covers_all_screens(&self) -> bool {
        let link = self.link.borrow();
        let options = link.options.as_ref();
        self.is_enhanced.get_untracked() && options.is_some_and(|options| options.all_monitors)
    }

    pub(super) fn window_size_of_session(&self) -> (u16, u16) {
        let link = self.link.borrow();
        let options = link.options.as_ref().filter(|options| !options.full_screen);
        options.map_or((1024, 768), |options| (options.width, options.height))
    }

    /// End the session, with its picture.
    pub(super) fn close_session(self: &Rc<Self>) {
        // What a session drops can call the window.
        let old = {
            let mut link = self.link.borrow_mut();
            let old = link.session.take();
            link.close();
            old
        };
        drop(old);
        self.held.borrow_mut().release_mouse();
        self.has_mouse.set(false);
        self.security.set(None);
        self.update_capture();
        let _ = self.clear_screen();
    }

    /// Do what the state of the virtual machine asks for, after it changed.
    pub(super) fn adapt(self: &Rc<Self>) {
        let Some(machine) = self.machine.get_untracked() else {
            return;
        };
        let phase = self.phase.get_untracked();
        if !machine.has_screen() {
            if phase != Phase::Waiting {
                self.close_session();
                self.link.borrow_mut().retries = 0;
                self.phase.set(Phase::Waiting);
                let _ = self.set_full_screen(false);
            }
            return;
        }
        let is_enhanced = self.is_enhanced.get_untracked();
        match phase {
            Phase::Waiting | Phase::Gone(_) => self.connect(),
            // A guest that is paused does not answer, but its screen is still there.
            Phase::Connected if is_enhanced && machine.state.is_paused() && !machine.is_shielded => self.connect(),
            Phase::Connected if !is_enhanced && machine.can_be_enhanced() && self.link.borrow().wants_enhanced => {
                self.connect();
            }
            _ => {}
        }
    }

    /// The user wants to connect again.
    pub(super) fn reconnect(self: &Rc<Self>) {
        {
            let mut link = self.link.borrow_mut();
            link.retries = 0;
            link.is_proven = false;
        }
        self.connect();
    }

    /// The user changes between the two kinds of sessions.
    pub(super) fn set_enhanced(self: &Rc<Self>, is_enhanced: bool) {
        self.link.borrow_mut().wants_enhanced = is_enhanced;
        self.connect();
    }

    /// Connect again after the user has changed the options of the enhanced session.
    pub(super) fn edit_options(self: &Rc<Self>) {
        {
            let mut link = self.link.borrow_mut();
            link.edits_options = true;
            link.wants_enhanced = true;
        }
        self.connect();
    }

    /// Start a session in the way that suits the virtual machine now, in place of the one that there is.
    fn connect(self: &Rc<Self>) {
        let Some(machine) = self.machine.get_untracked().filter(super::Machine::has_screen) else {
            return;
        };
        let (facts, wants_enhanced, needs_options, checks_others) = {
            let link = self.link.borrow();
            if link.is_asking {
                return;
            }
            let needs_options = link.edits_options || (link.options.is_none() && !self.has_saved_options());
            (link.facts, link.wants_enhanced, needs_options, link.checks_others)
        };
        let Some(facts) = facts else {
            self.read_facts();
            return;
        };
        let is_enhanced = machine.can_be_enhanced() && (wants_enhanced || machine.is_shielded);
        if is_enhanced && needs_options {
            self.ask_for_options(facts);
        } else if is_enhanced {
            let options = self.known_options();
            self.link.borrow_mut().options = Some(options.clone());
            let desktop = self.first_desktop(&options);
            self.open_session(Mode::Enhanced(options, desktop), facts);
        } else if checks_others {
            self.look_for_others(facts);
        } else {
            self.open_session(Mode::Basic, facts);
        }
    }

    fn read_facts(self: &Rc<Self>) {
        self.phase.set(Phase::Connecting);
        let id = self.vm_id.clone();
        let this = Rc::downgrade(self);
        self.state.run_quietly(
            &self.server_key.get_untracked(),
            |client| Box::pin(async move { client.console_facts(&id).await }),
            move |_, result| {
                let Some(console) = this.upgrade() else { return };
                match result {
                    Ok(facts) => {
                        console.link.borrow_mut().facts = Some(facts);
                        console.connect_or_wait();
                    }
                    Err(err) => console
                        .phase
                        .set(Phase::Stopped(format!("Cannot read the virtual machine: {err}"))),
                }
            },
        );
    }

    /// Connect, unless the virtual machine stopped while something else was done.
    fn connect_or_wait(self: &Rc<Self>) {
        let machine = self.machine.get_untracked();
        if machine.is_some_and(|machine| machine.has_screen()) {
            self.connect();
        } else {
            self.phase.set(Phase::Waiting);
        }
    }

    fn has_saved_options(&self) -> bool {
        self.state.preferences.borrow().sessions.contains_key(&self.vm_id)
    }

    fn known_options(&self) -> SessionOptions {
        if let Some(options) = &self.link.borrow().options {
            return options.clone();
        }
        let preferences = self.state.preferences.borrow();
        preferences.sessions.get(&self.vm_id).cloned().unwrap_or_default()
    }

    fn ask_for_options(self: &Rc<Self>, facts: ConsoleFacts) {
        self.link.borrow_mut().is_asking = true;
        if !self.is_connected() {
            self.phase.set(Phase::Connecting);
        }
        let this = Rc::downgrade(self);
        let request = options::Request {
            vm_id: self.vm_id.clone(),
            title: self.title(),
            options: self.known_options(),
            keeps: self.has_saved_options(),
            uses_hyperv_socket: facts.uses_hyperv_socket,
            screens: platform::screens(self.handle()),
        };
        let shown = options::open(&self.state, request, move |answer| {
            if let Some(console) = this.upgrade() {
                console.on_options(answer);
            }
        });
        if shown.is_err() {
            self.link.borrow_mut().is_asking = false;
        }
        self.state.report_failure(shown);
    }

    fn title(&self) -> String {
        let machine = self.machine.get_untracked();
        machine.map_or_else(String::new, |machine| machine.name)
    }

    /// `None` when the user does not want an enhanced session after all.
    fn on_options(self: &Rc<Self>, answer: Option<SessionOptions>) {
        let is_shielded = self.machine.get_untracked().is_some_and(|machine| machine.is_shielded);
        let has_session = {
            let mut link = self.link.borrow_mut();
            link.is_asking = false;
            link.edits_options = false;
            let is_cancelled = answer.is_none();
            if is_cancelled && link.session.is_none() {
                link.wants_enhanced = false;
            }
            if answer.is_some() {
                link.options = answer;
            } else if link.session.is_some() {
                // The session that there is goes on.
                link.wants_enhanced = self.is_enhanced.get_untracked();
                return;
            }
            link.session.is_some()
        };
        if is_shielded && !has_session && self.link.borrow().options.is_none() {
            let text = "A shielded virtual machine only has enhanced sessions.";
            self.phase.set(Phase::Stopped(text.to_owned()));
            return;
        }
        self.connect_or_wait();
    }

    /// Only one person at a time can look at the basic console.
    fn look_for_others(self: &Rc<Self>, facts: ConsoleFacts) {
        self.phase.set(Phase::Connecting);
        let id = self.vm_id.clone();
        let this = Rc::downgrade(self);
        self.state.run_quietly(
            &self.server_key.get_untracked(),
            |client| Box::pin(async move { client.is_console_in_use(&id).await }),
            move |state, result| {
                let Some(console) = this.upgrade() else { return };
                // When the host does not tell, the other one is disconnected.
                if result.unwrap_or(false) && state.asks(Question::TakeConsoleOver) {
                    console.ask_to_take_over(facts);
                } else {
                    console.link.borrow_mut().checks_others = false;
                    console.connect_or_wait();
                }
            },
        );
    }

    fn ask_to_take_over(self: &Rc<Self>, facts: ConsoleFacts) {
        self.phase.set(Phase::Stopped(TAKEN.to_owned()));
        let this = Rc::downgrade(self);
        let answer = Answer::new("Connect", move |_| {
            if let Some(console) = this.upgrade() {
                console.link.borrow_mut().checks_others = false;
                let machine = console.machine.get_untracked();
                if machine.is_some_and(|machine| machine.has_screen()) {
                    console.open_session(Mode::Basic, facts);
                }
            }
        });
        let text = format!(
            "Somebody else is connected to {}. Connecting to it disconnects them.",
            self.title()
        );
        let question = Some(Question::TakeConsoleOver);
        let shown = open_question(&self.state, "Connect", &text, question, vec![answer]);
        self.state.report_failure(shown);
    }

    fn open_session(self: &Rc<Self>, mode: Mode, facts: ConsoleFacts) {
        let Some(server) = self.state.server(&self.server_key.get_untracked()) else {
            return;
        };
        self.close_session();
        self.phase.set(Phase::Connecting);
        let is_enhanced = mode.is_enhanced();
        if self.is_enhanced.get_untracked() != is_enhanced {
            self.is_enhanced.set(is_enhanced);
            if !is_enhanced {
                let _ = self.set_full_screen(false);
                let _ = self.fit_window();
            }
        }
        if let Mode::Enhanced(options, desktop) = &mode {
            let size = (options.width, options.height);
            if !options.full_screen {
                let _ = self.open_to_size(size);
            }
            let _ = self.set_desktop((desktop.width, desktop.height));
        }
        let handle = self.handle();
        let request = SessionRequest {
            server: server.config,
            port: facts.port,
            vm_id: self.vm_id.clone(),
            mode,
            window: (handle != 0).then_some(handle),
            keyboard_layout: platform::keyboard_layout(),
        };
        let (session, mut events) = match Session::open(&request) {
            Ok(opened) => opened,
            Err(err) => return self.phase.set(Phase::Stopped(err)),
        };
        let number = {
            let mut link = self.link.borrow_mut();
            link.session = Some(session);
            link.number += 1;
            link.number
        };
        let this = Rc::downgrade(self);
        let _ = self.state.scope.spawn_local(async move {
            while let Some(event) = events.recv().await {
                let Some(console) = this.upgrade() else { break };
                if console.link.borrow().number != number {
                    break;
                }
                console.on_event(event)?;
            }
            Ok(())
        });
    }

    fn on_event(self: &Rc<Self>, event: SessionEvent) -> Result<()> {
        match event {
            SessionEvent::Authenticated { certificate, kerberos } => {
                self.security.set(Some(security_text(certificate, kerberos).to_owned()));
            }
            SessionEvent::Connected => {
                {
                    let mut link = self.link.borrow_mut();
                    link.connected_at = Some(Instant::now());
                    link.is_proven = true;
                    link.checks_others = false;
                }
                self.phase.set(Phase::Connected);
                self.surface.focus()?;
                self.update_capture();
            }
            SessionEvent::RelativeMouse(is_relative) => self.set_relative_mouse(is_relative),
            SessionEvent::Resized(width, height) => self.set_desktop((width, height))?,
            SessionEvent::LoggedOn => {
                self.link.borrow_mut().is_logged_on = true;
                let options = self.known_options();
                if self.is_enhanced.get_untracked() && options.full_screen {
                    self.set_full_screen(true)?;
                }
                self.ask_for_size();
            }
            SessionEvent::Frame(frame) => self.draw(&frame)?,
            SessionEvent::Pointer(shape) => self.set_pointer(shape)?,
            SessionEvent::PointerMoved(x, y) => self.move_pointer((x, y))?,
            SessionEvent::FixedSize => self.link.borrow_mut().has_fixed_size = true,
            SessionEvent::Reconnecting(attempt) => self.phase.set(Phase::Reconnecting(attempt)),
            SessionEvent::Ended(end) => self.on_end(end),
        }
        Ok(())
    }

    fn on_end(self: &Rc<Self>, end: End) {
        tracing::info!(?end, "The session ended");
        let is_taken = end == End::Closed(Close::TakenOver);
        let is_enhanced = self.is_enhanced.get_untracked();
        let is_proven = {
            let mut link = self.link.borrow_mut();
            if link.connected_at.is_some_and(|start| start.elapsed() > GOOD_SESSION) {
                link.retries = 0;
            }
            link.checks_others = is_taken;
            link.is_proven
        };
        let next = after(end, is_enhanced, is_proven);
        self.close_session();
        match next {
            Next::Nothing => {}
            Next::CloseWindow => {
                let _ = self.window.close();
            }
            Next::Stop(reason) => self.stop(reason),
            Next::Basic(text) => self.go_basic(text),
            Next::Retry(reason) => self.retry(reason),
        }
    }

    fn stop(self: &Rc<Self>, reason: String) {
        self.phase.set(Phase::Stopped(reason));
        let _ = self.set_full_screen(false);
    }

    fn go_basic(self: &Rc<Self>, text: Option<String>) {
        if self.machine.get_untracked().is_some_and(|machine| machine.is_shielded) {
            self.stop(text.unwrap_or_else(|| "The session ended.".to_owned()));
            return;
        }
        if let Some(text) = text {
            self.inform(text);
        }
        {
            let mut link = self.link.borrow_mut();
            link.wants_enhanced = false;
            link.retries = 0;
        }
        self.phase.set(Phase::Connecting);
        self.connect_or_wait();
    }

    /// Connect again in a moment.
    fn retry(self: &Rc<Self>, reason: String) {
        let retries = {
            let mut link = self.link.borrow_mut();
            link.retries += 1;
            link.retries
        };
        if retries > RETRIES {
            if self.is_enhanced.get_untracked() {
                self.go_basic(Some(reason));
            } else {
                self.stop(reason);
            }
            return;
        }
        self.phase.set(Phase::Reconnecting(retries));
        let number = self.link.borrow().number;
        let (this, scope) = (Rc::downgrade(self), self.state.scope.clone());
        self.state.refresh_server(&self.server_key.get_untracked());
        let _ = self.state.scope.spawn_local(async move {
            let _ = scope.delay_async(RETRY_PAUSE).await;
            if let Some(console) = this.upgrade()
                && console.link.borrow().number == number
                && matches!(console.phase.get_untracked(), Phase::Reconnecting(_))
            {
                console.connect_or_wait();
            }
        });
    }
}

const fn security_text(certificate: bool, kerberos: bool) -> &'static str {
    match (certificate, kerberos) {
        (true, true) => "A certificate and Kerberos prove the identity of the host.",
        (true, false) => "A certificate proves the identity of the host.",
        (false, true) => "Kerberos proves the identity of the host.",
        (false, false) => "Nothing proves the identity of the host, but the connection is encrypted.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wrong_password_is_not_sent_again() {
        let refused = || End::NotConnected("refused".to_owned());
        assert!(matches!(after(refused(), false, false), Next::Stop(_)));
        assert!(matches!(after(refused(), false, true), Next::Retry(_)));
        assert!(matches!(after(refused(), true, false), Next::Basic(Some(_))));
    }

    #[test]
    fn what_the_user_of_the_guest_does_decides() {
        assert_eq!(after(End::Closed(Close::Disconnected), true, true), Next::CloseWindow);
        assert_eq!(after(End::Closed(Close::LoggedOff), true, true), Next::Basic(None));
        assert!(matches!(
            after(End::Closed(Close::TakenOver), false, true),
            Next::Stop(_)
        ));
        assert!(matches!(
            after(End::Closed(Close::GuestStops), true, true),
            Next::Retry(_)
        ));
        assert_eq!(after(End::Closed(Close::Here), true, true), Next::Nothing);
    }
}
