//! Settings dialogs: a list of sections at the left, the page of the selected one at the right.

use rustolonia::{
    Border, Button, FontWeight, Grid, HorizontalAlignment, Orientation, Result, ScrollViewer, Signal, StackPanel,
    TextBlock, Thickness,
};

use super::form::Form;
use crate::icons;
use crate::state::AppState;

/// Room for text in the list; longer text is cut.
const TEXT_WIDTH: f64 = 210.0;

/// A line of the list. Without key it is the heading of the lines below.
pub struct Section<K> {
    pub key: Option<K>,
    pub title: String,
    /// The current value, in short.
    pub summary: String,
    pub icon: &'static str,
    pub depth: u8,
}

impl<K> Section<K> {
    pub fn group(title: impl Into<String>) -> Self {
        Self {
            key: None,
            title: title.into(),
            summary: String::new(),
            icon: icons::SETTINGS,
            depth: 0,
        }
    }

    pub fn new(key: K, icon: &'static str, title: impl Into<String>) -> Self {
        Self {
            key: Some(key),
            title: title.into(),
            summary: String::new(),
            icon,
            depth: 0,
        }
    }

    #[must_use]
    pub fn summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = summary.into();
        self
    }

    #[must_use]
    pub const fn nested(mut self, depth: u8) -> Self {
        self.depth = depth;
        self
    }
}

/// Fills the bar above the page.
type Toolbar<D> = fn(&Form<D>, &StackPanel) -> Result<()>;

pub struct SectionDialog<D: 'static, K: 'static> {
    pub title: String,
    pub size: (f64, f64),
    pub sections: fn(&D) -> Vec<Section<K>>,
    pub render: fn(&Form<D>, &K) -> Result<()>,
    /// What keeps the settings from being saved, and where.
    pub problem: fn(&D) -> Option<(K, String)>,
    /// Save. The dialog is to be closed when the second argument is true.
    pub save: fn(&Form<D>, bool),
    /// Controls above the list and the page, drawn again with them.
    pub toolbar: Option<Toolbar<D>>,
}

/// Open a settings dialog on the section `initial`.
pub fn open_sections<D, K>(
    state: &AppState,
    server_key: &str,
    dialog: SectionDialog<D, K>,
    draft: D,
    initial: K,
) -> Result<(Form<D>, Signal<K>)>
where
    D: 'static,
    K: Clone + PartialEq + 'static,
{
    let scope = state.scope.clone();
    let (form, page) = Form::new(state, server_key, &dialog.title, dialog.size, draft)?;
    let selected = scope.signal(initial);
    let (problem, save) = (dialog.problem, dialog.save);

    let accept = |label: &str, closes: bool| -> Result<Button> {
        let button = Button::new()?;
        button.set_content(label)?;
        let form_ref = form.clone();
        button.on_click(&scope, move |()| {
            let found = problem(&form_ref.draft());
            if let Some((section, text)) = found {
                selected.set(section);
                form_ref.show_error(text);
                return;
            }
            form_ref.clear_message();
            save(&form_ref, closes);
        })?;
        form.disable_while_running(&button)?;
        Ok(button)
    };
    let ok = accept("OK", true)?;
    ok.classes()?.add("primary")?;
    let apply = accept("Apply", false)?;
    let cancel = Button::new()?;
    cancel.set_content("Cancel")?;
    {
        let form = form.clone();
        cancel.on_click(&scope, move |()| form.close())?;
    }
    let footer = form.footer(&[&ok, &apply, &cancel])?;

    let list = StackPanel::new()?;
    list.set_orientation(Orientation::Vertical)?;
    list.set_margin(Thickness::uniform(8.0))?;
    list.set_spacing(1.0)?;
    let list_scroller = ScrollViewer::new()?;
    list_scroller.set_content(&list)?;
    let list_border = Border::new()?;
    list_border.classes()?.add("pane")?;
    list_border.set_child(&list_scroller)?;
    let toolbar = StackPanel::new()?;
    toolbar.set_orientation(Orientation::Horizontal)?;
    toolbar.set_spacing(8.0)?;
    toolbar.set_margin(Thickness::new(12.0, 8.0, 12.0, 8.0))?;
    toolbar.set_visible(dialog.toolbar.is_some())?;
    Grid::set_column_span(&toolbar, 2)?;
    let body = Grid::new()?;
    body.set_column_definitions("280,*")?;
    body.set_row_definitions("Auto,*")?;
    Grid::set_row(&list_border, 1)?;
    Grid::set_row(&page, 1)?;
    body.children()?.add(&toolbar)?;
    Grid::set_column(&list_border, 0)?;
    Grid::set_column(&page, 1)?;
    body.children()?.add(&list_border)?;
    body.children()?.add(&page)?;

    {
        let form = form.clone();
        let (sections, render, tools) = (dialog.sections, dialog.render, dialog.toolbar);
        scope.effect(move || {
            let mut current = selected.get();
            form.begin_page()?;
            let lines = sections(&form.draft());
            // The section of a device that was removed: go to the first one.
            if !lines.iter().any(|line| line.key.as_ref() == Some(&current))
                && let Some(first) = lines.iter().find_map(|line| line.key.clone())
            {
                current = first;
            }
            let children = list.children()?;
            children.clear()?;
            for line in &lines {
                children.add(section_line(&form, line, &current, selected)?)?;
            }
            if let Some(tools) = tools {
                toolbar.children()?.clear()?;
                tools(&form, &toolbar)?;
            }
            render(&form, &current)
        })?;
    }
    form.show(&footer, &body)?;
    Ok((form, selected))
}

fn section_line<D, K>(form: &Form<D>, line: &Section<K>, current: &K, selected: Signal<K>) -> Result<Button>
where
    D: 'static,
    K: Clone + PartialEq + 'static,
{
    let button = Button::new()?;
    button.set_horizontal_alignment(HorizontalAlignment::Stretch)?;
    button.set_horizontal_content_alignment(HorizontalAlignment::Left)?;
    let title = TextBlock::new()?;
    title.set_text(&line.title)?;
    title.set_text_trimming("CharacterEllipsis")?;
    title.set_max_width(TEXT_WIDTH)?;
    let Some(key) = &line.key else {
        title.classes()?.add("section-heading")?;
        button.classes()?.add("nav-item")?;
        button.set_hit_test_visible(false)?;
        button.set_focusable(false)?;
        button.set_content(&title)?;
        return Ok(button);
    };
    let is_current = key == current;
    button
        .classes()?
        .add(if is_current { "nav-item-selected" } else { "nav-item" })?;
    if is_current {
        title.set_font_weight(FontWeight::DemiBold)?;
    }
    let text = StackPanel::new()?;
    text.set_orientation(Orientation::Vertical)?;
    text.children()?.add(&title)?;
    if !line.summary.is_empty() {
        let summary = TextBlock::new()?;
        summary.classes()?.add("muted")?;
        summary.set_text(&line.summary)?;
        summary.set_text_trimming("CharacterEllipsis")?;
        summary.set_max_width(TEXT_WIDTH - f64::from(line.depth) * 16.0)?;
        text.children()?.add(summary)?;
    }
    let row = StackPanel::new()?;
    row.set_orientation(Orientation::Horizontal)?;
    row.set_spacing(8.0)?;
    row.set_margin(Thickness::new(f64::from(line.depth) * 16.0, 0.0, 0.0, 0.0))?;
    row.children()?
        .add(icons::icon_el(line.icon, 15.0, None).build(form.scope())?)?;
    row.children()?.add(text)?;
    button.set_content(&row)?;
    let (key, form) = (key.clone(), form.clone());
    button.on_click(&form.scope().clone(), move |()| {
        form.clear_message();
        selected.set(key.clone());
    })?;
    Ok(button)
}
