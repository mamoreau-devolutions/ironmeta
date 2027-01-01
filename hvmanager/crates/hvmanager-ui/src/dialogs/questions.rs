//! Short questions, with the choice not to ask them again, and the prompt for a name.

use std::rc::Rc;

use hvmanager_core::Question;
use rustolonia::{
    AutomationProperties, Button, CheckBox, HorizontalAlignment, KeyModifiers, NavigationMethod, Orientation, Result,
    SizeToContent, StackPanel, TextBlock, TextBox, TextWrapping, Thickness, Window, WindowStartupLocation,
};

use crate::state::AppState;
use crate::theme;

const MARGIN: f64 = 20.0;

/// A button that answers a question, and what it does.
pub struct Answer {
    label: &'static str,
    is_danger: bool,
    then: Box<dyn FnOnce(&AppState)>,
}

impl Answer {
    pub fn new(label: &'static str, then: impl FnOnce(&AppState) + 'static) -> Self {
        Self {
            label,
            is_danger: false,
            then: Box::new(then),
        }
    }

    pub fn danger(label: &'static str, then: impl FnOnce(&AppState) + 'static) -> Self {
        Self {
            is_danger: true,
            ..Self::new(label, then)
        }
    }
}

/// Ask a question, which the answer "Cancel" closes. With `hides`, the user can choose not to be asked again: the
/// caller checks [`AppState::asks`] first.
pub fn open_question(
    state: &AppState,
    title: &str,
    text: &str,
    hides: Option<Question>,
    answers: Vec<Answer>,
) -> Result<()> {
    let scope = &state.scope;
    let (window, body) = small_window(title)?;
    let message = TextBlock::new()?;
    message.set_text(text)?;
    message.set_text_wrapping(TextWrapping::Wrap)?;
    body.children()?.add(message)?;

    let never_again = CheckBox::new()?;
    if hides.is_some() {
        let is_question = !answers.is_empty();
        never_again.set_content(if is_question {
            "Do not ask again"
        } else {
            "Do not show again"
        })?;
        body.children()?.add(&never_again)?;
    }
    let hide = {
        let state = state.clone();
        Rc::new(move || {
            if let Some(question) = hides
                && never_again.is_checked().ok().flatten() == Some(true)
            {
                state.change_preferences(|preferences| {
                    preferences.hidden_questions.insert(question);
                });
            }
        })
    };

    let buttons = button_row(&body)?;
    let is_information = answers.is_empty();
    for (index, answer) in answers.into_iter().enumerate() {
        let button = Button::new()?;
        button
            .classes()?
            .add(if answer.is_danger { "danger" } else { "primary" })?;
        button.set_content(answer.label)?;
        button.set_default(index == 0)?;
        let (state, window, hide) = (state.clone(), window.clone(), Rc::clone(&hide));
        let mut then = Some(answer.then);
        button.on_click(scope, move |()| {
            let _ = window.close();
            // A second click can come before the window is closed.
            if let Some(then) = then.take() {
                hide();
                then(&state);
            }
        })?;
        buttons.children()?.add(button)?;
    }
    let close = close_button(state, &window, if is_information { "OK" } else { "Cancel" })?;
    if is_information {
        close.set_default(true)?;
        close.on_click(scope, move |()| hide())?;
    }
    buttons.children()?.add(close)?;
    scope.mount(window)
}

/// Ask for confirmation of something that cannot be hidden.
pub fn open_confirm_dialog(
    state: &AppState,
    title: &str,
    message: &str,
    confirm_label: &'static str,
    danger: bool,
    on_confirm: impl FnOnce() + 'static,
) -> Result<()> {
    let answer = Answer {
        label: confirm_label,
        is_danger: danger,
        then: Box::new(move |_| on_confirm()),
    };
    open_question(state, title, message, None, vec![answer])
}

impl AppState {
    pub fn asks(&self, question: Question) -> bool {
        !self.preferences.borrow().hidden_questions.contains(&question)
    }

    /// Do `then` once the user agrees, or now when the question is hidden.
    pub fn confirm(&self, question: Question, title: &'static str, text: &str, then: impl FnOnce(&Self) + 'static) {
        if self.asks(question) {
            let answers = vec![Answer::danger(title, then)];
            self.report_failure(open_question(self, title, text, Some(question), answers));
        } else {
            then(self);
        }
    }

    /// Tell something that the user can choose not to be told again.
    pub fn inform(&self, information: Question, title: &str, text: &str) {
        if self.asks(information) {
            self.report_failure(open_question(self, title, text, Some(information), Vec::new()));
        }
    }
}

/// Ask for a text of one line.
pub fn open_prompt_dialog(
    state: &AppState,
    title: &str,
    label: &str,
    initial_value: &str,
    ok_label: &str,
    on_submit: impl Fn(String) + 'static,
) -> Result<()> {
    let scope = &state.scope;
    let (window, body) = small_window(title)?;
    let caption = TextBlock::new()?;
    caption.set_text(label)?;
    caption.set_text_wrapping(TextWrapping::Wrap)?;
    body.children()?.add(caption)?;
    let input = TextBox::new()?;
    input.set_text(initial_value)?;
    AutomationProperties::set_name(&input, label)?;
    body.children()?.add(&input)?;

    let buttons = button_row(&body)?;
    let accept = Button::new()?;
    accept.classes()?.add("primary")?;
    accept.set_content(ok_label)?;
    accept.set_default(true)?;
    {
        let (window, input) = (window.clone(), input.clone());
        accept.on_click(scope, move |()| {
            let text = input.text().ok().flatten().unwrap_or_default().trim().to_owned();
            if !text.is_empty() {
                let _ = window.close();
                on_submit(text);
            }
        })?;
    }
    buttons.children()?.add(accept)?;
    buttons.children()?.add(close_button(state, &window, "Cancel")?)?;
    window.on_opened(scope, move |()| {
        let _ = input.focus_with_navigation_method_and_key_modifiers(NavigationMethod::Unspecified, KeyModifiers::NONE);
        input.select_all()
    })?;
    scope.mount(window)
}

/// A window that is as high as its content.
fn small_window(title: &str) -> Result<(Window, StackPanel)> {
    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(title)?;
    window.set_width(480.0)?;
    window.set_size_to_content(SizeToContent::HEIGHT)?;
    window.set_can_resize(false)?;
    window.set_window_startup_location(WindowStartupLocation::CenterScreen)?;
    let body = StackPanel::new()?;
    body.set_orientation(Orientation::Vertical)?;
    body.set_margin(Thickness::uniform(MARGIN))?;
    body.set_spacing(14.0)?;
    window.set_content(&body)?;
    Ok((window, body))
}

fn button_row(body: &StackPanel) -> Result<StackPanel> {
    let row = StackPanel::new()?;
    row.set_orientation(Orientation::Horizontal)?;
    row.set_horizontal_alignment(HorizontalAlignment::Right)?;
    row.set_spacing(8.0)?;
    body.children()?.add(&row)?;
    Ok(row)
}

fn close_button(state: &AppState, window: &Window, label: &str) -> Result<Button> {
    let button = Button::new()?;
    button.set_content(label)?;
    button.set_cancel(true)?;
    let window = window.clone();
    button.on_click(&state.scope, move |()| window.close())?;
    Ok(button)
}
