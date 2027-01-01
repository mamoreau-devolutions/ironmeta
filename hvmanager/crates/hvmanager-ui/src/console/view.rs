//! The controls of the window around the screen of the virtual machine.

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use hvmanager_core::{VmAction, VmState};
use rustolonia::pixel_surface::PixelSurface;
use rustolonia::{
    Border, Button, Color, Dock, DockPanel, Grid, HorizontalAlignment, Orientation, Result, ScrollViewer, Separator,
    StackPanel, TextAlignment, TextBlock, TextWrapping, Thickness, ToolTip, VerticalAlignment, Window, WindowState,
    color,
};

use super::menu::Pick;
use super::{Console, Machine, Phase};
use crate::state::AppState;
use crate::{app_window, icons, theme};

/// What is behind the screen of the guest.
const BACKGROUND: u32 = 0xFF14_1418;
/// How long the bar of the full screen stays when the pointer does not go there.
const BAR_TIME: Duration = Duration::from_secs(3);
/// Where the pointer shows the bar, and where it is far enough to hide it.
const BAR_EDGE: f64 = 2.0;
const BAR_END: f64 = 48.0;

/// A button of the toolbar: its icon, its tooltip and its color.
type Shown = (&'static str, &'static str, Option<Color>);

const TOOLS: [Option<(Pick, Shown)>; 17] = {
    use VmAction as A;
    [
        Some((
            Pick::CtrlAltDelete,
            (icons::KEYBOARD, "Ctrl+Alt+Delete (Ctrl+Alt+End)", None),
        )),
        None,
        Some((Pick::Act(A::Start), (icons::PLAY, "Start", Some(theme::SUCCESS)))),
        Some((Pick::Act(A::TurnOff), (icons::STOP, "Turn Off", Some(theme::DANGER)))),
        Some((Pick::Act(A::ShutDown), (icons::POWER, "Shut Down", None))),
        Some((Pick::Act(A::Save), (icons::SAVE, "Save", None))),
        None,
        Some((Pick::Act(A::Pause), (icons::PAUSE, "Pause", Some(theme::WARNING)))),
        Some((Pick::Act(A::Resume), (icons::PLAY, "Resume", Some(theme::SUCCESS)))),
        Some((Pick::Act(A::Reset), (icons::RESET, "Reset", Some(theme::DANGER)))),
        None,
        Some((Pick::Act(A::Checkpoint), (icons::CHECKPOINT, "Checkpoint", None))),
        Some((Pick::Act(A::Revert), (icons::REVERT, "Revert", Some(theme::WARNING)))),
        None,
        Some((Pick::Enhanced, (icons::ENHANCED, "Enhanced Session", None))),
        Some((Pick::FullScreen, (icons::CONNECT_CONSOLE, "Full Screen", None))),
        Some((Pick::Share, (icons::SHARE, "Share", None))),
    ]
};

pub struct View {
    /// Around the screen.
    pub scroller: ScrollViewer,
    /// At the top of the full screen.
    bar: Border,
    is_bar_pinned: Cell<bool>,
    /// Until when the bar stays, wherever the pointer is.
    bar_end: Cell<Option<Instant>>,
    error_banner: Border,
}

impl View {
    pub fn new(state: &AppState, window: &Window, surface: &PixelSurface) -> Result<Self> {
        surface.set_background(Some(BACKGROUND))?;
        let control = surface.control();
        control.set_automation_properties_name("Screen of the virtual machine")?;
        let scroller = ScrollViewer::new()?;
        scroller.set_content(control)?;
        window.set_title("Virtual Machine Connection")?;
        Ok(Self {
            scroller,
            bar: Border::new()?,
            is_bar_pinned: Cell::new(false),
            bar_end: Cell::new(None),
            error_banner: app_window::build_error_banner(state)?,
        })
    }
}

/// What the window says while there is no screen to show.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Notice {
    title: String,
    hint: String,
    offer: Option<(&'static str, Remedy)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Remedy {
    Start,
    Connect,
    Close,
}

fn notice(phase: &Phase, machine: Option<&Machine>) -> Option<Notice> {
    let plain = |title: &str, hint: &str| Notice {
        title: title.to_owned(),
        hint: hint.to_owned(),
        offer: None,
    };
    Some(match phase {
        Phase::Connected => return None,
        Phase::Connecting => plain("Connecting…", ""),
        Phase::Reconnecting(attempt) => plain("Connecting again…", &format!("Attempt {attempt}")),
        Phase::Stopped(reason) => Notice {
            offer: Some(("Connect", Remedy::Connect)),
            ..plain("Not connected", reason)
        },
        Phase::Gone(reason) => Notice {
            offer: Some(("Close", Remedy::Close)),
            ..plain("The virtual machine is not here anymore", reason)
        },
        Phase::Waiting => {
            let Some(machine) = machine else {
                return Some(plain("Reading the virtual machine…", ""));
            };
            let (title, hint) = match machine.state {
                VmState::Off => ("is off", "Start it to see its screen."),
                VmState::Saved | VmState::FastSaved => ("is saved", "Start it to go on where it was."),
                VmState::Hibernated => ("is hibernated", "Start it to go on where it was."),
                VmState::Starting => ("starts…", ""),
                _ => ("has no screen at the moment", ""),
            };
            Notice {
                offer: machine.allows(VmAction::Start).then_some(("Start", Remedy::Start)),
                ..plain(&format!("{} {title}", machine.name), hint)
            }
        }
    })
}

impl Console {
    /// Put everything in the window. What changes follows the signals of the console.
    pub(super) fn fill_view(self: &Rc<Self>) -> Result<()> {
        let scope = &self.state.scope;
        let root = DockPanel::new()?;
        let menu_bar = scope.native_menu_bar_el().build(scope)?;
        DockPanel::set_dock(&menu_bar, Dock::Top)?;
        root.children()?.add(&menu_bar)?;
        let toolbar = self.build_toolbar()?;
        DockPanel::set_dock(&toolbar, Dock::Top)?;
        root.children()?.add(&toolbar)?;
        DockPanel::set_dock(&self.view.error_banner, Dock::Top)?;
        root.children()?.add(&self.view.error_banner)?;
        let status = self.build_status()?;
        DockPanel::set_dock(&status, Dock::Bottom)?;
        root.children()?.add(&status)?;

        let center = Grid::new()?;
        center.children()?.add(&self.view.scroller)?;
        center.children()?.add(self.build_notice()?)?;
        self.fill_bar()?;
        center.children()?.add(&self.view.bar)?;
        root.children()?.add(center)?;
        self.window.set_content(&root)?;

        let (is_full, shows_toolbar) = (self.is_full_screen, self.shows_toolbar);
        scope.effect(move || {
            let is_windowed = !is_full.get();
            menu_bar.set_visible(is_windowed)?;
            status.set_visible(is_windowed)?;
            toolbar.set_visible(is_windowed && shows_toolbar.get())
        })?;
        Ok(())
    }

    /// A button with an icon only.
    fn tool(self: &Rc<Self>, (icon, label, tint): Shown, clicked: impl Fn(&Rc<Self>) + 'static) -> Result<Button> {
        let scope = &self.state.scope;
        let button = Button::new()?;
        button.classes()?.add("toolbar")?;
        button.set_content(&icons::icon_el(icon, 16.0, tint).build(scope)?)?;
        ToolTip::set_tip(&button, label)?;
        button.set_automation_properties_name(label)?;
        // The keyboard stays in the screen of the virtual machine.
        button.set_focusable(false)?;
        let clicked = self.handler(clicked);
        button.on_click(scope, clicked)?;
        Ok(button)
    }

    fn build_toolbar(self: &Rc<Self>) -> Result<Border> {
        use VmAction as A;
        let scope = &self.state.scope;
        let strip = StackPanel::new()?;
        strip.set_orientation(Orientation::Horizontal)?;
        strip.set_spacing(2.0)?;
        let offer = self.offers();
        for tool in TOOLS {
            let Some((pick, shown)) = tool else {
                let separator = Separator::new()?;
                separator.set_width(1.0)?;
                separator.set_height(18.0)?;
                separator.set_background(color!("#80808050"))?;
                separator.set_margin(Thickness::symmetric(4.0, 0.0))?;
                strip.children()?.add(separator)?;
                continue;
            };
            let clicked = pick.clone();
            let button = self.tool(shown, move |console| console.pick(clicked.clone()))?;
            strip.children()?.add(&button)?;
            scope.effect(move || {
                let offer = offer.get();
                let is_enabled = offer.is_enabled(&pick);
                button.set_enabled(is_enabled)?;
                // The colors of the icons do not tell.
                button.set_opacity(if is_enabled { 1.0 } else { 0.35 })?;
                match pick {
                    Pick::Act(action @ (A::Pause | A::Resume)) => {
                        button.set_visible(offer.toggled(A::Pause, A::Resume) == action)
                    }
                    Pick::Enhanced => {
                        let is_on = offer.is_enhanced;
                        ToolTip::set_tip(
                            &button,
                            if is_on {
                                "Change to a basic session"
                            } else {
                                "Change to an enhanced session"
                            },
                        )?;
                        button.set_background(if is_on {
                            color!("#0067c040")
                        } else {
                            color!("#00000000")
                        })
                    }
                    Pick::Share => button.set_visible(offer.can_share()),
                    _ => Ok(()),
                }
            })?;
        }
        let border = Border::new()?;
        border.classes()?.add("toolbar-strip")?;
        border.set_child(&strip)?;
        Ok(border)
    }

    /// What the virtual machine does, what was done, and what the session holds.
    fn build_status(self: &Rc<Self>) -> Result<Border> {
        let scope = &self.state.scope;
        let row = DockPanel::new()?;
        let marks = StackPanel::new()?;
        marks.set_orientation(Orientation::Horizontal)?;
        marks.set_spacing(8.0)?;
        DockPanel::set_dock(&marks, Dock::Right)?;
        row.children()?.add(&marks)?;
        for (icon, signal, text) in [
            (icons::MOUSE, self.has_mouse, "The virtual machine has the mouse"),
            (
                icons::KEYBOARD,
                self.has_keyboard,
                "The virtual machine gets the Windows key combinations",
            ),
        ] {
            let mark = self.mark(icon, text)?;
            marks.children()?.add(&mark)?;
            scope.effect(move || mark.set_visible(signal.get()))?;
        }
        {
            let (mark, security) = (self.mark(icons::LOCK, "")?, self.security);
            marks.children()?.add(&mark)?;
            scope.effect(move || {
                let text = security.get();
                mark.set_visible(text.is_some())?;
                ToolTip::set_tip(&mark, text.unwrap_or_default())
            })?;
        }

        let state_text = TextBlock::new()?;
        state_text.classes()?.add("muted")?;
        state_text.set_margin(Thickness::new(0.0, 0.0, 16.0, 0.0))?;
        DockPanel::set_dock(&state_text, Dock::Left)?;
        row.children()?.add(&state_text)?;
        let message_text = TextBlock::new()?;
        message_text.classes()?.add("muted")?;
        message_text.set_text_trimming("CharacterEllipsis")?;
        row.children()?.add(&message_text)?;
        {
            let machine = self.machine;
            scope.effect(move || {
                let label = machine.get().map_or_else(String::new, |machine| state_line(&machine));
                state_text.set_text(label)
            })?;
        }
        {
            let (machine, message, mouse) = (self.machine, self.message, self.has_mouse);
            let state = self.state.clone();
            scope.effect(move || {
                let machine = machine.get();
                let name = machine.as_ref().map_or("", |machine| machine.name.as_str());
                let running = state.activities.get().into_iter().map(|(_, label)| label).rev();
                let running = running
                    .into_iter()
                    .find(|label| !name.is_empty() && label.contains(name));
                let task = machine.as_ref().and_then(|machine| machine.task.as_ref());
                let message = message.get();
                let has_mouse = mouse.get();
                let text = if !message.is_empty() {
                    message
                } else if let Some(task) = task {
                    task.label()
                } else if let Some(running) = running {
                    running
                } else if has_mouse {
                    let key = state.preferences.borrow().vmconnect_release_key.clone();
                    format!("Press {key} to release the mouse")
                } else {
                    String::new()
                };
                message_text.set_text(text)
            })?;
        }
        let border = Border::new()?;
        border.classes()?.add("status-bar")?;
        border.set_child(&row)?;
        Ok(border)
    }

    fn mark(&self, icon: &'static str, text: &str) -> Result<Border> {
        let mark = Border::new()?;
        // Without a color, the pointer is only on the lines of the icon.
        mark.set_background(color!("#00000000"))?;
        mark.set_child(&icons::icon_el(icon, 14.0, Some(theme::MUTED)).build(&self.state.scope)?)?;
        mark.set_automation_properties_name(text)?;
        ToolTip::set_tip(&mark, text)?;
        Ok(mark)
    }

    fn build_notice(self: &Rc<Self>) -> Result<Border> {
        let scope = &self.state.scope;
        let title = TextBlock::new()?;
        title.set_font_size(20.0)?;
        title.set_foreground(color!("#f0f0f0"))?;
        let hint = TextBlock::new()?;
        hint.set_foreground(color!("#b8b8c0"))?;
        for text in [&title, &hint] {
            text.set_text_wrapping(TextWrapping::Wrap)?;
            text.set_text_alignment(TextAlignment::Center)?;
            text.set_max_width(560.0)?;
        }
        let button = Button::new()?;
        button.classes()?.add("primary")?;
        button.set_horizontal_alignment(HorizontalAlignment::Center)?;
        let panel = StackPanel::new()?;
        panel.set_orientation(Orientation::Vertical)?;
        panel.set_spacing(12.0)?;
        panel.set_vertical_alignment(VerticalAlignment::Center)?;
        panel.set_margin(Thickness::uniform(24.0))?;
        panel.children()?.add(&title)?;
        panel.children()?.add(&hint)?;
        panel.children()?.add(&button)?;
        let border = Border::new()?;
        border.set_background(color!("#141418"))?;
        border.set_child(&panel)?;

        let (phase, machine) = (self.phase, self.machine);
        let shown = scope.memo(move || notice(&phase.get(), machine.get().as_ref()));
        {
            let clicked = self.handler(move |console| {
                let remedy = shown.get_untracked().and_then(|notice| notice.offer);
                match remedy {
                    Some((_, Remedy::Start)) => console.act(VmAction::Start),
                    Some((_, Remedy::Connect)) => console.reconnect(),
                    Some((_, Remedy::Close)) => {
                        let _ = console.window.close();
                    }
                    None => {}
                }
            });
            button.on_click(scope, clicked)?;
        }
        {
            let border = border.clone();
            scope.effect(move || {
                let notice = shown.get();
                border.set_visible(notice.is_some())?;
                let Some(notice) = notice else { return Ok(()) };
                title.set_text(&notice.title)?;
                hint.set_visible(!notice.hint.is_empty())?;
                hint.set_text(&notice.hint)?;
                button.set_visible(notice.offer.is_some())?;
                if let Some((label, _)) = notice.offer {
                    button.set_content(label)?;
                }
                Ok(())
            })?;
        }
        Ok(border)
    }

    // ---------------------------------------------------------------------
    // The bar of the full screen
    // ---------------------------------------------------------------------

    fn fill_bar(self: &Rc<Self>) -> Result<()> {
        let scope = &self.state.scope;
        let row = StackPanel::new()?;
        row.set_orientation(Orientation::Horizontal)?;
        row.set_spacing(4.0)?;
        let light = Some(color!("#f0f0f0"));
        let pin = self.tool((icons::PIN, "Keep this bar here", light), |console| {
            let is_pinned = !console.view.is_bar_pinned.get();
            console.view.is_bar_pinned.set(is_pinned);
        })?;
        {
            let (button, this) = (pin.clone(), Rc::downgrade(self));
            pin.on_click(scope, move |()| {
                let is_pinned = this.upgrade().is_some_and(|console| console.view.is_bar_pinned.get());
                button.set_background(if is_pinned {
                    color!("#ffffff40")
                } else {
                    color!("#00000000")
                })
            })?;
        }
        row.children()?.add(pin)?;
        let name = TextBlock::new()?;
        name.set_foreground(color!("#f0f0f0"))?;
        name.set_vertical_alignment(VerticalAlignment::Center)?;
        name.set_margin(Thickness::symmetric(24.0, 0.0))?;
        row.children()?.add(&name)?;
        {
            let machine = self.machine;
            scope.effect(move || {
                name.set_text(
                    machine
                        .get()
                        .map_or_else(String::new, |machine| format!("{} on {}", machine.name, machine.server)),
                )
            })?;
        }
        row.children()?
            .add(self.tool((icons::MINIMIZE, "Minimize", light), |console| {
                let _ = console.window.set_window_state(WindowState::Minimized);
            })?)?;
        row.children()?
            .add(self.tool((icons::RESTORE, "Leave Full Screen", light), |console| {
                let _ = console.set_full_screen(false);
            })?)?;
        row.children()?
            .add(self.tool((icons::CLOSE, "Close", light), |console| {
                let _ = console.window.close();
            })?)?;
        let bar = &self.view.bar;
        bar.set_background(color!("#1f4e79"))?;
        bar.set_padding(Thickness::symmetric(8.0, 2.0))?;
        bar.set_horizontal_alignment(HorizontalAlignment::Center)?;
        bar.set_vertical_alignment(VerticalAlignment::Top)?;
        bar.set_child(&row)?;
        bar.set_visible(false)?;
        let (this, is_full) = (Rc::downgrade(self), self.is_full_screen);
        scope.effect(move || {
            if !is_full.get()
                && let Some(console) = this.upgrade()
            {
                console.view.bar.set_visible(false)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Show the bar for a moment.
    pub(super) fn show_bar(self: &Rc<Self>) {
        let _ = self.view.bar.set_visible(true);
        self.view.bar_end.set(Instant::now().checked_add(BAR_TIME));
        let (this, scope) = (Rc::downgrade(self), self.state.scope.clone());
        let _ = self.state.scope.spawn_local(async move {
            let _ = scope.delay_async(BAR_TIME).await;
            if let Some(console) = this.upgrade()
                && !console.view.bar.is_pointer_over().unwrap_or(false)
            {
                console.hide_bar();
            }
        });
    }

    fn hide_bar(&self) {
        let stays = self.view.bar_end.get().is_some_and(|end| Instant::now() < end);
        if !stays && !self.view.is_bar_pinned.get() {
            let _ = self.view.bar.set_visible(false);
        }
    }

    /// The pointer is at this height of the screen.
    pub(super) fn watch_bar(&self, y: f64) {
        let is_visible = self.view.bar.is_visible().unwrap_or(false);
        if y <= BAR_EDGE && !is_visible {
            let _ = self.view.bar.set_visible(true);
        } else if y > BAR_END && is_visible {
            self.hide_bar();
        }
    }
}

fn state_line(machine: &Machine) -> String {
    if machine.task.as_ref().is_some_and(|task| task.is_move) {
        "Status: Moving to another host".to_owned()
    } else {
        format!("Status: {}", machine.state_label)
    }
}

#[cfg(test)]
mod tests {
    use hvmanager_core::{EnhancedSession, VmTask};

    use super::*;

    fn machine(state: VmState) -> Machine {
        Machine {
            name: "vm".to_owned(),
            server: "host".to_owned(),
            state,
            state_label: state.label().to_owned(),
            generation: 2,
            enhanced: EnhancedSession::Unknown,
            is_shielded: false,
            actions: vec![VmAction::Start],
            task: None,
            can_share: false,
        }
    }

    #[test]
    fn what_is_wrong_comes_with_a_remedy() {
        let off = notice(&Phase::Waiting, Some(&machine(VmState::Off))).expect("notice");
        assert_eq!(off.title, "vm is off");
        assert_eq!(off.offer, Some(("Start", Remedy::Start)));
        let stopped = notice(&Phase::Stopped("reason".to_owned()), None).expect("notice");
        assert_eq!(stopped.offer, Some(("Connect", Remedy::Connect)));
        assert_eq!(notice(&Phase::Connected, None), None);
    }

    #[test]
    fn a_move_is_the_state_to_show() {
        let mut machine = machine(VmState::Running);
        assert_eq!(state_line(&machine), "Status: Running");
        machine.task = Some(VmTask {
            is_move: true,
            ..VmTask::default()
        });
        assert_eq!(state_line(&machine), "Status: Moving to another host");
    }
}
