//! Dialogs and wizards made of pages of labelled controls that edit a draft.
//!
//! A [`Dialog`] with one page is a plain dialog; with several it is a wizard with a list of steps. The window stays
//! open while its operation runs and shows why it failed, so that nothing has to be typed again.

use std::cell::{Cell, OnceCell, Ref, RefCell, RefMut};
use std::rc::Rc;

use hvmanager_core::{Follower, HyperVClient};
use rustolonia::{
    AppScope, AsControl, AutomationProperties, Border, Button, CheckBox, CivilDate, CivilTime, ComboBox, ComboBoxItem,
    ControlList, DatePicker, Decimal, Dock, DockPanel, FontWeight, Grid, HorizontalAlignment, NumericUpDown,
    Orientation, RadioButton, Result, ScrollViewer, Signal, StackPanel, TextBlock, TextBox, TextWrapping, Thickness,
    TimePicker, VerticalAlignment, Window,
};

use super::browse::{HostPlace, PathKind, open_host_browser};
use crate::backend::{ClientFuture, Lane};
use crate::state::AppState;
use crate::theme;

/// The label of a button, and what it does.
pub type Command<'a, D> = (&'a str, Box<dyn Fn(&Form<D>)>);

/// One page of a [`Dialog`].
pub struct Page<D: 'static> {
    pub title: &'static str,
    pub render: fn(&Form<D>) -> Result<()>,
    /// Why the next page cannot be shown yet.
    pub problem: fn(&D) -> Option<String>,
    pub is_shown: fn(&D) -> bool,
    /// Work to do before the next page, which ends with [`Form::go_on`].
    pub work: Option<fn(&Form<D>)>,
}

impl<D: 'static> Clone for Page<D> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<D: 'static> Copy for Page<D> {}

impl<D: 'static> Page<D> {
    pub const fn new(title: &'static str, render: fn(&Form<D>) -> Result<()>) -> Self {
        Self {
            title,
            render,
            problem: |_| None,
            is_shown: |_| true,
            work: None,
        }
    }

    #[must_use]
    pub const fn checked(mut self, problem: fn(&D) -> Option<String>) -> Self {
        self.problem = problem;
        self
    }

    #[must_use]
    pub const fn shown_if(mut self, is_shown: fn(&D) -> bool) -> Self {
        self.is_shown = is_shown;
        self
    }

    /// Do some work before the next page, or before the end when it is the last one.
    #[must_use]
    pub const fn then(mut self, work: fn(&Form<D>)) -> Self {
        self.work = Some(work);
        self
    }
}

/// Description of a dialog or wizard.
pub struct Dialog<D: 'static> {
    pub title: String,
    pub size: (f64, f64),
    /// Label of the button that runs `submit`.
    pub accept: &'static str,
    pub is_danger: bool,
    /// Whether a wizard has a "Finish" button on every page, for those whose other pages have usable values.
    pub finishes_early: bool,
    pub pages: Vec<Page<D>>,
    /// Starts the operation, usually with [`Form::submit`].
    pub submit: fn(&Form<D>),
}

/// Goes to the page with this title, or after the current one when there is none.
type Navigate = Box<dyn Fn(Option<&'static str>)>;

/// The open dialog: its draft, and the page that controls are added to.
pub struct Form<D: 'static> {
    pub state: AppState,
    pub server_key: Rc<str>,
    pub window: Window,
    draft: Rc<RefCell<D>>,
    children: ControlList,
    revision: Signal<u64>,
    is_running: Signal<bool>,
    message: Signal<Option<Message>>,
    /// Whether the controls that are added now can be used.
    is_editable: Rc<Cell<bool>>,
    /// The operation that runs, when it can be cancelled.
    follower: Rc<RefCell<Option<Follower>>>,
    navigate: Rc<OnceCell<Navigate>>,
    closing: Rc<RefCell<Closing<D>>>,
    /// The host that has the paths that are added now, when it is not the server.
    other_host: Rc<RefCell<Option<String>>>,
}

/// What to do once the window is closed and nothing runs any more.
struct Closing<D: 'static> {
    is_closed: bool,
    work: Option<fn(&Form<D>)>,
}

#[derive(Clone)]
struct Message {
    text: String,
    is_error: bool,
}

impl<D: 'static> Clone for Form<D> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            server_key: Rc::clone(&self.server_key),
            window: self.window.clone(),
            draft: Rc::clone(&self.draft),
            children: self.children.clone(),
            revision: self.revision,
            is_running: self.is_running,
            message: self.message,
            is_editable: Rc::clone(&self.is_editable),
            follower: Rc::clone(&self.follower),
            navigate: Rc::clone(&self.navigate),
            closing: Rc::clone(&self.closing),
            other_host: Rc::clone(&self.other_host),
        }
    }
}

/// Open a dialog. The returned form can still change the draft, for what is loaded later.
pub fn open_dialog<D: 'static>(state: &AppState, server_key: &str, dialog: Dialog<D>, draft: D) -> Result<Form<D>> {
    let scope = state.scope.clone();
    let (form, page) = Form::new(state, server_key, &dialog.title, dialog.size, draft)?;
    let step = scope.signal(0usize);
    let pages: Rc<[Page<D>]> = dialog.pages.into();
    let is_wizard = pages.len() > 1;

    let previous = Button::new()?;
    previous.set_content("< Previous")?;
    previous.set_visible(is_wizard)?;
    {
        let (form, pages) = (form.clone(), Rc::clone(&pages));
        previous.on_click(&scope, move |()| {
            let shown = shown_before(&pages, &form.draft(), step.get_untracked());
            if let Some(index) = shown {
                form.message.set(None);
                step.set(index);
            }
        })?;
    }

    let accept = Button::new()?;
    accept
        .classes()?
        .add(if dialog.is_danger { "danger" } else { "primary" })?;
    accept.set_content(dialog.accept)?;
    {
        let (form, pages) = (form.clone(), Rc::clone(&pages));
        accept.on_click(&scope, move |()| {
            let page = pages.get(step.get_untracked());
            let problem = page.and_then(|page| (page.problem)(&form.draft()));
            if let Some(problem) = problem {
                form.show_error(problem);
                return;
            }
            form.message.set(None);
            match page.and_then(|page| page.work) {
                Some(work) => work(&form),
                None => form.go_on(),
            }
        })?;
    }
    {
        let (this, pages, submit) = (form.clone(), Rc::clone(&pages), dialog.submit);
        let navigate: Navigate = Box::new(move |title| {
            let next = match title {
                Some(title) => pages.iter().position(|page| page.title == title),
                None => shown_after(&pages, &this.draft(), step.get_untracked()),
            };
            match next {
                Some(index) => step.set(index),
                None => submit(&this),
            }
        });
        let _ = form.navigate.set(navigate);
    }

    let finishes_early = is_wizard && dialog.finishes_early;
    let finish = Button::new()?;
    finish.set_content(dialog.accept)?;
    finish.set_visible(finishes_early)?;
    {
        let (form, pages, submit) = (form.clone(), Rc::clone(&pages), dialog.submit);
        finish.on_click(&scope, move |()| {
            let problem = {
                let draft = form.draft();
                let mut shown = pages.iter().enumerate().filter(|(_, page)| (page.is_shown)(&draft));
                shown.find_map(|(index, page)| Some((index, (page.problem)(&draft)?)))
            };
            if let Some((index, problem)) = problem {
                step.set(index);
                form.show_error(problem);
                return;
            }
            form.message.set(None);
            submit(&form);
        })?;
    }

    let cancel = Button::new()?;
    cancel.set_content("Cancel")?;
    cancel.set_visible(dialog.accept != "Close")?;
    {
        let form = form.clone();
        cancel.on_click(&scope, move |()| {
            if !form.cancel_operation() {
                form.close();
            }
        })?;
    }
    let footer = form.footer(&[&previous, &accept, &finish, &cancel])?;

    let rail = StackPanel::new()?;
    rail.set_orientation(Orientation::Vertical)?;
    rail.set_margin(Thickness::uniform(14.0))?;
    rail.set_spacing(6.0)?;
    let rail_border = Border::new()?;
    rail_border.classes()?.add("pane")?;
    rail_border.set_child(&rail)?;
    rail_border.set_visible(is_wizard)?;

    let body = Grid::new()?;
    body.set_column_definitions(if is_wizard { "210,*" } else { "0,*" })?;
    Grid::set_column(&rail_border, 0)?;
    Grid::set_column(&page, 1)?;
    body.children()?.add(&rail_border)?;
    body.children()?.add(&page)?;

    // The page, drawn again on another step or when a choice changes what it shows.
    {
        let (form, pages) = (form.clone(), Rc::clone(&pages));
        let (previous, accept, accept_label) = (previous.clone(), accept.clone(), dialog.accept);
        let finish = finish.clone();
        scope.effect(move || {
            let index = step.get();
            form.begin_page()?;
            {
                let draft = form.draft();
                previous.set_enabled(shown_before(&pages, &draft, index).is_some())?;
                let is_last = shown_after(&pages, &draft, index).is_none();
                accept.set_content(if is_last { accept_label } else { "Next >" })?;
                finish.set_visible(finishes_early && !is_last)?;
                if is_wizard {
                    draw_rail(&rail.children()?, &pages, &draft, index)?;
                }
            }
            if let Some(page) = pages.get(index) {
                if is_wizard {
                    form.title(page.title)?;
                }
                (page.render)(&form)?;
            }
            Ok(())
        })?;
    }
    form.disable_while_running(&accept)?;
    form.disable_while_running(&finish)?;
    form.disable_while_running(&previous)?;
    form.show(&footer, &body)?;
    Ok(form)
}

fn shown_before<D: 'static>(pages: &[Page<D>], draft: &D, index: usize) -> Option<usize> {
    let before = pages.get(..index)?;
    before.iter().rposition(|page| (page.is_shown)(draft))
}

fn shown_after<D: 'static>(pages: &[Page<D>], draft: &D, index: usize) -> Option<usize> {
    let after = pages.get(index + 1..)?;
    after
        .iter()
        .position(|page| (page.is_shown)(draft))
        .map(|offset| index + 1 + offset)
}

fn draw_rail<D: 'static>(rail: &ControlList, pages: &[Page<D>], draft: &D, current: usize) -> Result<()> {
    rail.clear()?;
    let shown = pages.iter().enumerate().filter(|(_, page)| (page.is_shown)(draft));
    for (number, (index, page)) in shown.enumerate() {
        let label = TextBlock::new()?;
        label.set_text(format!("{}. {}", number + 1, page.title))?;
        label.set_text_wrapping(TextWrapping::Wrap)?;
        if index == current {
            label.set_font_weight(FontWeight::DemiBold)?;
            label.set_foreground(theme::ACCENT)?;
        } else {
            label.classes()?.add("muted")?;
        }
        rail.add(label)?;
    }
    Ok(())
}

impl<D: 'static> Form<D> {
    /// A window with a page, not shown yet. The second value is the control that scrolls the page.
    pub(super) fn new(
        state: &AppState,
        server_key: &str,
        title: &str,
        size: (f64, f64),
        draft: D,
    ) -> Result<(Self, ScrollViewer)> {
        let scope = &state.scope;
        let window = Window::new()?;
        theme::apply_app_icon(&window);
        window.set_title(title)?;
        window.set_width(size.0)?;
        window.set_height(size.1)?;
        let panel = StackPanel::new()?;
        panel.set_orientation(Orientation::Vertical)?;
        panel.set_margin(Thickness::uniform(20.0))?;
        panel.set_spacing(8.0)?;
        let scroller = ScrollViewer::new()?;
        scroller.set_content(&panel)?;
        let form = Self {
            state: state.clone(),
            server_key: Rc::from(server_key),
            window,
            draft: Rc::new(RefCell::new(draft)),
            children: panel.children()?,
            revision: scope.signal(0),
            is_running: scope.signal(false),
            message: scope.signal(None),
            is_editable: Rc::new(Cell::new(true)),
            follower: Rc::default(),
            navigate: Rc::default(),
            closing: Rc::new(RefCell::new(Closing {
                is_closed: false,
                work: None,
            })),
            other_host: Rc::default(),
        };
        Ok((form, scroller))
    }

    /// The bottom bar: messages at the left, buttons at the right.
    pub(super) fn footer(&self, buttons: &[&Button]) -> Result<Border> {
        let row = StackPanel::new()?;
        row.set_orientation(Orientation::Horizontal)?;
        row.set_spacing(8.0)?;
        for button in buttons {
            row.children()?.add(*button)?;
        }
        DockPanel::set_dock(&row, Dock::Right)?;
        let text = TextBlock::new()?;
        text.set_text_wrapping(TextWrapping::Wrap)?;
        text.set_vertical_alignment(VerticalAlignment::Center)?;
        text.set_margin(Thickness::new(0.0, 0.0, 12.0, 0.0))?;
        let panel = DockPanel::new()?;
        panel.set_margin(Thickness::uniform(12.0))?;
        panel.children()?.add(&row)?;
        panel.children()?.add(&text)?;
        let border = Border::new()?;
        border.classes()?.add("status-bar")?;
        border.set_child(&panel)?;
        DockPanel::set_dock(&border, Dock::Bottom)?;

        let message = self.message;
        self.scope().effect(move || {
            let current = message.get();
            text.set_text(current.as_ref().map_or("", |message| message.text.as_str()))?;
            text.set_foreground(if current.is_some_and(|message| message.is_error) {
                theme::DANGER
            } else {
                theme::MUTED
            })
        })?;
        Ok(border)
    }

    pub(super) fn disable_while_running(&self, button: &Button) -> Result<()> {
        let (is_running, button) = (self.is_running, button.clone());
        self.scope().effect(move || button.set_enabled(!is_running.get()))?;
        Ok(())
    }

    pub(super) fn show(&self, footer: &Border, body: &Grid) -> Result<()> {
        let root = DockPanel::new()?;
        root.children()?.add(footer)?;
        root.children()?.add(body)?;
        self.window.set_content(&root)?;
        self.scope().mount(self.window.clone())
    }

    /// Empty the page before it is drawn again. Tracked: an effect that calls this runs again on [`Self::redraw`].
    pub(super) fn begin_page(&self) -> Result<()> {
        self.revision.get();
        self.is_editable.set(true);
        self.browse_on(None);
        self.children.clear()
    }

    /// Whether the inputs and buttons that the page adds from now on can be used, for what cannot change at the moment.
    pub fn set_editable(&self, is_editable: bool) {
        self.is_editable.set(is_editable);
    }

    /// The host that has the paths that the page adds from now on, when it is not the server of the dialog.
    pub fn browse_on(&self, other_host: Option<String>) {
        *self.other_host.borrow_mut() = other_host;
    }

    pub fn is_editable(&self) -> bool {
        self.is_editable.get()
    }

    pub(super) fn clear_message(&self) {
        self.message.set(None);
    }

    pub fn draft(&self) -> Ref<'_, D> {
        self.draft.borrow()
    }

    pub fn draft_mut(&self) -> RefMut<'_, D> {
        self.draft.borrow_mut()
    }

    pub fn scope(&self) -> &AppScope {
        &self.state.scope
    }

    /// Change the draft and draw the page again.
    pub fn change(&self, change: impl FnOnce(&mut D)) {
        change(&mut self.draft_mut());
        self.redraw();
    }

    pub fn redraw(&self) {
        self.revision.update(|revision| *revision += 1);
    }

    pub fn close(&self) {
        let _ = self.window.close();
    }

    pub fn show_error(&self, text: impl Into<String>) {
        self.message.set(Some(Message {
            text: text.into(),
            is_error: true,
        }));
    }

    pub fn show_message(&self, text: impl Into<String>) {
        self.message.set(Some(Message {
            text: text.into(),
            is_error: false,
        }));
    }

    /// Run the operation of the dialog, then close it and refresh the host. A failure is shown in the dialog.
    pub fn submit<W>(&self, lane: Lane, label: impl Into<String>, done: impl Into<String>, work: W)
    where
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, ()> + Send + 'static,
    {
        self.submit_then(lane, label, done, work, |form, ()| form.close());
    }

    /// As [`Self::submit`], for a dialog that stays open or goes on with what the operation returns.
    pub fn submit_then<T, W>(
        &self,
        lane: Lane,
        label: impl Into<String>,
        done: impl Into<String>,
        work: W,
        then: impl FnOnce(&Self, T) + 'static,
    ) where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, T> + Send + 'static,
    {
        let label = label.into();
        let done = done.into();
        let form = self.clone();
        self.is_running.set(true);
        self.show_message(label.clone());
        self.state
            .run(&self.server_key, lane, label, work, move |state, result| {
                form.is_running.set(false);
                match result {
                    Ok(value) => {
                        form.show_message(done.clone());
                        state.status_text.set(done);
                        state.refresh_server(&form.server_key);
                        then(&form, value);
                    }
                    Err(err) => {
                        form.show_error(err.to_string());
                        // The dialog may have been closed meanwhile.
                        state.status_text.set(err.to_string());
                    }
                }
            });
    }

    /// As [`Self::submit_then`], for an operation that tells how far it is and can be cancelled. `then` gets its failure
    /// too, after it was shown.
    pub fn submit_followed<T, W>(
        &self,
        label: impl Into<String>,
        work: W,
        then: impl FnOnce(&Self, hvmanager_core::Result<T>) + 'static,
    ) where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient, Follower) -> ClientFuture<'a, T> + Send + 'static,
    {
        let (steps_tx, mut steps_rx) = tokio::sync::mpsc::unbounded_channel();
        let follower = Follower::new(move |text| {
            let _ = steps_tx.send(text);
        });
        *self.follower.borrow_mut() = Some(follower.clone());
        self.is_running.set(true);
        let label = label.into();
        self.show_message(label.clone());

        let form = self.clone();
        let following = self.scope().spawn_local(async move {
            while let Some(text) = steps_rx.recv().await {
                // The last steps can arrive after the end.
                if form.follower.borrow().is_some() {
                    form.show_message(text);
                }
            }
        });
        if let Err(err) = following {
            self.state.report_error(format!("Cannot follow the operation: {err}"));
        }

        let form = self.clone();
        self.state.run(
            &self.server_key,
            Lane::Dedicated,
            label,
            move |client| work(client, follower),
            move |state, result| {
                form.follower.borrow_mut().take();
                form.is_running.set(false);
                form.message.set(None);
                if let Err(err) = &result
                    && form.closing.borrow().is_closed
                {
                    state.status_text.set(err.to_string());
                }
                if let Err(err) = &result {
                    form.show_error(err.to_string());
                }
                state.refresh_server(&form.server_key);
                then(&form, result);
                form.end_if_closed();
            },
        );
    }

    /// Prepare the next page of a wizard, with the buttons disabled meanwhile. A failure is shown in the dialog.
    pub fn prepare<T, W>(&self, label: impl Into<String>, work: W, then: impl FnOnce(&Self, T) + 'static)
    where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, T> + Send + 'static,
    {
        let label = label.into();
        let form = self.clone();
        self.is_running.set(true);
        self.show_message(label.clone());
        self.state
            .run(&self.server_key, Lane::Shared, label, work, move |_, result| {
                form.is_running.set(false);
                form.message.set(None);
                match result {
                    Ok(value) => then(&form, value),
                    Err(err) => form.show_error(err.to_string()),
                }
                form.end_if_closed();
            });
    }

    /// Do some work once the window is closed, after what runs at that moment has ended: an operation that can be
    /// cancelled is.
    pub fn when_closed(&self, work: fn(&Self)) -> Result<()> {
        self.closing.borrow_mut().work = Some(work);
        let form = self.clone();
        self.window.on_closed(self.scope(), move |()| {
            form.closing.borrow_mut().is_closed = true;
            form.cancel_operation();
            form.end_if_closed();
        })
    }

    /// For those that said what to do [once closed](Self::when_closed).
    pub fn is_closed(&self) -> bool {
        self.closing.borrow().is_closed
    }

    fn end_if_closed(&self) {
        if self.is_running.get_untracked() || !self.closing.borrow().is_closed {
            return;
        }
        let work = self.closing.borrow_mut().work.take();
        if let Some(work) = work {
            work(self);
        }
    }

    /// Cancel the operation that runs; `false` when none can be.
    fn cancel_operation(&self) -> bool {
        let follower = self.follower.borrow().clone();
        let Some(follower) = follower else { return false };
        follower.cancel();
        self.show_message("Cancelling…");
        true
    }

    /// Go to the next page, or finish.
    pub fn go_on(&self) {
        if let Some(navigate) = self.navigate.get() {
            navigate(None);
        }
    }

    /// Go to the page with this title.
    pub fn go_to(&self, title: &'static str) {
        if let Some(navigate) = self.navigate.get() {
            navigate(Some(title));
        }
    }

    /// Show that something runs that the dialog does not start itself, until [`Self::end`].
    pub fn begin(&self, label: impl Into<String>) {
        self.is_running.set(true);
        self.show_message(label);
    }

    pub fn end(&self) {
        self.is_running.set(false);
        self.message.set(None);
    }

    /// Load something for the dialog; a failure is shown in it.
    pub fn load<T, W>(&self, label: impl Into<String>, work: W, loaded: impl FnOnce(&Self, T) + 'static)
    where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, T> + Send + 'static,
    {
        let label = label.into();
        let form = self.clone();
        self.show_message(label.clone());
        self.state.run(
            &self.server_key,
            Lane::Shared,
            label,
            work,
            move |_, result| match result {
                Ok(value) => {
                    form.message.set(None);
                    loaded(&form, value);
                }
                Err(err) => form.show_error(err.to_string()),
            },
        );
    }

    /// Put text on the clipboard.
    pub fn copy(&self, text: String) {
        let form = self.clone();
        self.state.copy_text(&self.window, text, move |result| match result {
            Ok(()) => form.show_message("Copied."),
            Err(err) => form.show_error(format!("The clipboard cannot be used: {err}")),
        });
    }

    // ---------------------------------------------------------------------
    // Text
    // ---------------------------------------------------------------------

    pub fn add(&self, control: impl AsControl) -> Result<()> {
        self.children.add(control)
    }

    pub fn title(&self, text: &str) -> Result<()> {
        self.styled_text(text, "dialog-title")
    }

    pub fn heading(&self, text: &str) -> Result<()> {
        let block = TextBlock::new()?;
        block.classes()?.add("section-heading")?;
        block.set_margin(Thickness::new(0.0, 8.0, 0.0, 0.0))?;
        block.set_text(text)?;
        self.add(block)
    }

    pub fn note(&self, text: &str) -> Result<()> {
        self.styled_text(text, "muted")
    }

    pub fn paragraph(&self, text: &str) -> Result<()> {
        let block = TextBlock::new()?;
        block.set_text(text)?;
        block.set_text_wrapping(TextWrapping::Wrap)?;
        self.add(block)
    }

    pub fn warning(&self, text: &str) -> Result<()> {
        let block = TextBlock::new()?;
        block.set_text(format!("⚠ {text}"))?;
        block.set_foreground(theme::WARNING)?;
        block.set_text_wrapping(TextWrapping::Wrap)?;
        self.add(block)
    }

    fn styled_text(&self, text: &str, class: &str) -> Result<()> {
        let block = TextBlock::new()?;
        block.classes()?.add(class)?;
        block.set_text(text)?;
        block.set_text_wrapping(TextWrapping::Wrap)?;
        self.add(block)
    }

    /// A name and its value, for summaries.
    pub fn fact(&self, name: &str, value: &str) -> Result<()> {
        self.live_fact(name, value).map(drop)
    }

    /// As [`Self::fact`], with the control of the value, for one that follows an input of the page.
    pub fn live_fact(&self, name: &str, value: &str) -> Result<TextBlock> {
        let row = Grid::new()?;
        row.set_column_definitions("190,*")?;
        let name_block = TextBlock::new()?;
        name_block.classes()?.add("muted")?;
        name_block.set_text(name)?;
        let value_block = TextBlock::new()?;
        value_block.set_text(if value.trim().is_empty() { "—" } else { value })?;
        value_block.set_text_wrapping(TextWrapping::Wrap)?;
        Grid::set_column(&value_block, 1)?;
        row.children()?.add(name_block)?;
        row.children()?.add(&value_block)?;
        self.add(row)?;
        Ok(value_block)
    }

    // ---------------------------------------------------------------------
    // Input. Each control writes its value to the draft with `set`.
    // ---------------------------------------------------------------------

    fn label(&self, text: &str) -> Result<()> {
        let block = TextBlock::new()?;
        block.set_text(text)?;
        block.set_text_wrapping(TextWrapping::Wrap)?;
        self.add(block)
    }

    pub fn text(&self, label: &str, value: &str, set: impl Fn(&mut D, String) + 'static) -> Result<TextBox> {
        self.label(label)?;
        let input = self.text_box(value, set)?;
        AutomationProperties::set_name(&input, label)?;
        self.add(&input)?;
        Ok(input)
    }

    pub fn multiline(&self, label: &str, value: &str, set: impl Fn(&mut D, String) + 'static) -> Result<()> {
        let input = self.text(label, value, set)?;
        input.set_accepts_return(true)?;
        input.set_text_wrapping(TextWrapping::Wrap)?;
        input.set_height(90.0)
    }

    /// A text box that is not added to the page yet.
    pub fn text_box(&self, value: &str, set: impl Fn(&mut D, String) + 'static) -> Result<TextBox> {
        let input = TextBox::new()?;
        input.set_enabled(self.is_editable())?;
        input.set_text(value)?;
        let (form, source) = (self.clone(), input.clone());
        input.on_text_changed(self.scope(), move |_| {
            let text = source.text().ok().flatten().unwrap_or_default();
            set(&mut form.draft_mut(), text);
        })?;
        Ok(input)
    }

    /// A path on the host with a "Browse" button.
    pub fn path(&self, label: &str, value: &str, kind: PathKind, set: impl Fn(&mut D, String) + 'static) -> Result<()> {
        self.label(label)?;
        let row = DockPanel::new()?;
        let browse = Button::new()?;
        browse.set_content("Browse…")?;
        browse.set_enabled(self.is_editable())?;
        browse.set_margin(Thickness::new(8.0, 0.0, 0.0, 0.0))?;
        DockPanel::set_dock(&browse, Dock::Right)?;
        let input = self.text_box(value, set)?;
        AutomationProperties::set_name(&input, label)?;
        {
            let (form, input) = (self.clone(), input.clone());
            let place = HostPlace {
                server_key: self.server_key.to_string(),
                other_host: self.other_host.borrow().clone(),
            };
            browse.on_click(self.scope(), move |()| {
                let current = input.text().ok().flatten().unwrap_or_default();
                let target = input.clone();
                // Setting the text changes the draft.
                open_host_browser(&form.state, place.clone(), kind, &current, move |path| {
                    let _ = target.set_text(path);
                })
            })?;
        }
        row.children()?.add(browse)?;
        row.children()?.add(input)?;
        self.add(row)
    }

    pub fn check(&self, label: &str, is_checked: bool, set: impl Fn(&mut D, bool) + 'static) -> Result<CheckBox> {
        self.check_box(label, is_checked, move |form, value| set(&mut form.draft_mut(), value))
    }

    /// A check box that other controls of the page depend on.
    pub fn toggle(&self, label: &str, is_checked: bool, set: impl Fn(&mut D, bool) + 'static) -> Result<()> {
        self.check_box(label, is_checked, move |form, value| {
            form.change(|draft| set(draft, value));
        })?;
        Ok(())
    }

    pub fn check_box(
        &self,
        label: &str,
        is_checked: bool,
        changed: impl Fn(&Self, bool) + 'static,
    ) -> Result<CheckBox> {
        let input = CheckBox::new()?;
        input.set_enabled(self.is_editable())?;
        input.set_content(label)?;
        input.set_checked(Some(is_checked))?;
        let (form, source) = (self.clone(), input.clone());
        input.on_is_checked_changed(self.scope(), move |()| {
            changed(&form, source.is_checked().ok().flatten() == Some(true));
        })?;
        self.add(&input)?;
        Ok(input)
    }

    /// Exclusive choices; picking one draws the page again.
    pub fn choices<T: Clone + PartialEq + 'static>(
        &self,
        options: &[(T, &str)],
        current: &T,
        set: impl Fn(&mut D, T) + 'static,
    ) -> Result<()> {
        let set = Rc::new(set);
        for (value, label) in options {
            let input = RadioButton::new()?;
            input.set_enabled(self.is_editable())?;
            input.set_content(*label)?;
            input.set_checked(Some(value == current))?;
            let (form, value, set) = (self.clone(), value.clone(), Rc::clone(&set));
            input.on_click(self.scope(), move |()| {
                let (value, set) = (value.clone(), Rc::clone(&set));
                form.change(|draft| set(draft, value));
            })?;
            self.add(input)?;
        }
        Ok(())
    }

    /// A drop-down list. `current` is the selected position.
    pub fn select(
        &self,
        label: &str,
        options: &[String],
        current: Option<usize>,
        changed: impl Fn(&Self, usize) + 'static,
    ) -> Result<ComboBox> {
        if !label.is_empty() {
            self.label(label)?;
        }
        let input = ComboBox::new()?;
        input.set_enabled(self.is_editable())?;
        AutomationProperties::set_name(&input, label)?;
        input.set_horizontal_alignment(HorizontalAlignment::Stretch)?;
        for option in options {
            let item = ComboBoxItem::new()?;
            item.set_content(option)?;
            input.items()?.add(item)?;
        }
        input.set_selected_index(current.and_then(|index| i32::try_from(index).ok()).unwrap_or(-1))?;
        let (form, source) = (self.clone(), input.clone());
        input.on_selection_changed(self.scope(), move |_| {
            if let Ok(index) = usize::try_from(source.selected_index().unwrap_or(-1)) {
                changed(&form, index);
            }
        })?;
        self.add(&input)?;
        Ok(input)
    }

    /// A number within `range`.
    pub fn number(
        &self,
        label: &str,
        value: u64,
        range: std::ops::RangeInclusive<u64>,
        set: impl Fn(&mut D, u64) + 'static,
    ) -> Result<NumericUpDown> {
        let row = Grid::new()?;
        row.set_column_definitions("*,190")?;
        let text = TextBlock::new()?;
        text.set_text(label)?;
        text.set_text_wrapping(TextWrapping::Wrap)?;
        text.set_vertical_alignment(VerticalAlignment::Center)?;
        let input = NumericUpDown::new()?;
        input.set_enabled(self.is_editable())?;
        AutomationProperties::set_name(&input, label)?;
        let decimal = |value: u64| Decimal::from_i64(i64::try_from(value).unwrap_or(i64::MAX));
        input.set_minimum(decimal(*range.start()))?;
        input.set_maximum(decimal(*range.end()))?;
        input.set_format_string("0")?;
        input.set_value(Some(decimal(value)))?;
        let (form, source) = (self.clone(), input.clone());
        input.on_value_changed(self.scope(), move |_| {
            // Empty while the user types; keep the last number then.
            if let Ok(Some(value)) = source.value() {
                let whole = value.mantissa() / 10i128.pow(u32::from(value.scale()));
                if let Ok(whole) = u64::try_from(whole) {
                    set(&mut form.draft_mut(), whole);
                }
            }
        })?;
        Grid::set_column(&input, 1)?;
        row.children()?.add(text)?;
        row.children()?.add(&input)?;
        self.add(row)?;
        Ok(input)
    }

    pub fn date_time(
        &self,
        label: &str,
        value: (CivilDate, CivilTime),
        set: impl Fn(&mut D, CivilDate, CivilTime) + 'static,
    ) -> Result<()> {
        self.label(label)?;
        let row = StackPanel::new()?;
        row.set_orientation(Orientation::Horizontal)?;
        row.set_spacing(8.0)?;
        let date = DatePicker::new()?;
        date.set_selected_date(value.0)?;
        let time = TimePicker::new()?;
        time.set_selected_time(value.1)?;
        let update = {
            let (form, date, time) = (self.clone(), date.clone(), time.clone());
            Rc::new(move || {
                if let (Ok(Some(date)), Ok(Some(time))) = (date.selected_date(), time.selected_time()) {
                    set(&mut form.draft_mut(), date, time);
                }
            })
        };
        let update_time = Rc::clone(&update);
        date.on_selected_date_changed(self.scope(), move |_| update())?;
        time.on_selected_time_changed(self.scope(), move |_| update_time())?;
        row.children()?.add(date)?;
        row.children()?.add(time)?;
        self.add(row)
    }

    pub fn time(&self, label: &str, value: CivilTime, set: impl Fn(&mut D, CivilTime) + 'static) -> Result<()> {
        self.label(label)?;
        let input = TimePicker::new()?;
        input.set_enabled(self.is_editable())?;
        AutomationProperties::set_name(&input, label)?;
        input.set_selected_time(value)?;
        let (form, source) = (self.clone(), input.clone());
        input.on_selected_time_changed(self.scope(), move |_| {
            if let Ok(Some(time)) = source.selected_time() {
                set(&mut form.draft_mut(), time);
            }
        })?;
        self.add(input)
    }

    /// A row of buttons.
    pub fn buttons(&self, buttons: Vec<Command<'_, D>>) -> Result<()> {
        let row = StackPanel::new()?;
        row.set_orientation(Orientation::Horizontal)?;
        row.set_spacing(8.0)?;
        for (label, clicked) in buttons {
            let button = Button::new()?;
            button.set_enabled(self.is_editable())?;
            button.set_content(label)?;
            let form = self.clone();
            button.on_click(self.scope(), move |()| clicked(&form))?;
            row.children()?.add(button)?;
        }
        self.add(row)
    }

    /// A text with buttons at its right, for lists whose items can be edited or removed.
    pub fn item(&self, text: &str, buttons: Vec<Command<'_, D>>) -> Result<()> {
        let row = DockPanel::new()?;
        let tools = StackPanel::new()?;
        tools.set_orientation(Orientation::Horizontal)?;
        tools.set_spacing(6.0)?;
        DockPanel::set_dock(&tools, Dock::Right)?;
        for (label, clicked) in buttons {
            let button = Button::new()?;
            button.set_enabled(self.is_editable())?;
            button.set_content(label)?;
            let form = self.clone();
            button.on_click(self.scope(), move |()| clicked(&form))?;
            tools.children()?.add(button)?;
        }
        let block = TextBlock::new()?;
        block.set_text(text)?;
        block.set_text_wrapping(TextWrapping::Wrap)?;
        block.set_vertical_alignment(VerticalAlignment::Center)?;
        row.children()?.add(tools)?;
        row.children()?.add(block)?;
        self.add(row)
    }
}
