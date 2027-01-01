//! Shows the commands of [`crate::commands`] as menus, buttons and the Actions pane.

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::{ThemePreference, VmAction};
use rustolonia::{
    AppScope, Border, Button, Color, ContextMenu, Dock, DockPanel, HorizontalAlignment, Key, MenuItem, NativeMenuItem,
    Orientation, Result, ScrollViewer, Separator, Shortcut, StackPanel, TextBlock, Thickness, ToolTip,
    VerticalAlignment, Window,
};

use crate::commands::{self, Act, Command, Section, ServerAction, Target};
use crate::state::AppState;
use crate::{dialogs, icons, theme};

const REPLICATION: &str = "Replication";

/// Commands as a menu has them: those of replication are together in a menu of their own when there are several.
enum Entry<'a> {
    Separator,
    Command(&'a Command),
    Submenu(&'static str, Vec<&'a Command>),
}

fn entries(commands: &[Command]) -> Vec<Entry<'_>> {
    let (replication, others): (Vec<_>, Vec<_>) = commands
        .iter()
        .partition(|command| matches!(command.act, Act::Replication(_)));
    let mut entries = Vec::new();
    let mut group = None;
    for command in others {
        if group.is_some_and(|group| group != command.group) {
            entries.push(Entry::Separator);
        }
        group = Some(command.group);
        entries.push(Entry::Command(command));
    }
    if !replication.is_empty() && !entries.is_empty() {
        entries.push(Entry::Separator);
    }
    match replication.as_slice() {
        [] => {}
        [only] => entries.push(Entry::Command(only)),
        _ => entries.push(Entry::Submenu(REPLICATION, replication)),
    }
    entries
}

/// Run a command on the selection, when it is offered now.
pub fn run_offered(state: &AppState, section: fn(&AppState) -> Option<Section>, act: Act) {
    if let Some(section) = section(state)
        && section.commands.iter().any(|command| command.act == act)
    {
        commands::run(state, &section.target, act);
    }
}

// ---------------------------------------------------------------------------
// Context menus
// ---------------------------------------------------------------------------

/// A context menu that is filled when it opens.
pub fn context_menu(state: &AppState, sections: impl Fn(&AppState) -> Vec<Section> + 'static) -> Result<ContextMenu> {
    let menu = ContextMenu::new()?;
    let (state, this) = (state.clone(), menu.clone());
    menu.on_opening(&state.scope.clone(), move |event| {
        let items = this.items()?;
        items.clear()?;
        for section in sections(&state) {
            if !items.is_empty()? && !section.commands.is_empty() {
                items.add(Separator::new()?)?;
            }
            for entry in entries(&section.commands) {
                match entry {
                    Entry::Separator => items.add(Separator::new()?)?,
                    Entry::Command(command) => items.add(menu_item(&state, &section.target, command)?)?,
                    Entry::Submenu(label, commands) => {
                        let submenu = MenuItem::new()?;
                        submenu.set_header(label)?;
                        for command in commands {
                            submenu.items()?.add(menu_item(&state, &section.target, command)?)?;
                        }
                        items.add(submenu)?;
                    }
                }
            }
        }
        event.cancel = items.is_empty()?;
        Ok(())
    })?;
    Ok(menu)
}

fn menu_item(state: &AppState, target: &Target, command: &Command) -> Result<MenuItem> {
    let item = MenuItem::new()?;
    item.set_header(command.label)?;
    let icon = icons::icon_el(command.icon, 13.0, command.tint).build(&state.scope)?;
    item.set_icon(&icon)?;
    let (this, target, act) = (state.clone(), target.clone(), command.act);
    item.on_click(&state.scope, move |()| commands::run(&this, &target, act))?;
    Ok(item)
}

/// A menu with a single item.
pub fn small_menu(scope: &AppScope, label: &str, run: impl Fn() + 'static) -> Result<ContextMenu> {
    let item = MenuItem::new()?;
    item.set_header(label)?;
    item.on_click(scope, move |()| run())?;
    let menu = ContextMenu::new()?;
    menu.items()?.add(item)?;
    Ok(menu)
}

// ---------------------------------------------------------------------------
// Menu bar
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Pick {
    Run(Rc<Target>, Act),
    ConnectToServer,
    Exit,
    Columns,
    RefreshByItself,
    Theme(ThemePreference),
    About,
}

/// The items of the menu bar with what each does: the number of an item is its place in the list, from one.
#[derive(Default)]
struct Bar {
    picks: Vec<Pick>,
}

impl Bar {
    fn number(&mut self, pick: Pick) -> u32 {
        self.picks.push(pick);
        u32::try_from(self.picks.len()).unwrap_or(u32::MAX)
    }

    fn item(&mut self, label: &str, pick: Pick) -> NativeMenuItem {
        NativeMenuItem::command(self.number(pick), label)
    }

    fn command(&mut self, target: &Rc<Target>, command: &Command) -> NativeMenuItem {
        // An underscore marks an access key.
        let label = command.label.replace('_', "__");
        let item = self.item(&label, Pick::Run(Rc::clone(target), command.act));
        match shortcut(command.act) {
            Some(shortcut) => item.shortcut(shortcut),
            None => item,
        }
    }

    fn section(&mut self, section: &Section) -> Vec<NativeMenuItem> {
        let target = Rc::new(section.target.clone());
        let mut items = Vec::new();
        for entry in entries(&section.commands) {
            items.push(match entry {
                Entry::Separator => NativeMenuItem::separator(),
                Entry::Command(command) => self.command(&target, command),
                Entry::Submenu(label, commands) => {
                    let commands = commands.into_iter();
                    let items = commands.map(|command| self.command(&target, command));
                    NativeMenuItem::submenu(label, items.collect())
                }
            });
        }
        items
    }
}

/// Shortcuts of the whole window: those of a list, such as Delete, are handled there.
const fn shortcut(act: Act) -> Option<Shortcut> {
    match act {
        Act::Server(ServerAction::NewMachine) => Some(Shortcut::primary(Key::N)),
        Act::Server(ServerAction::Refresh) => Some(Shortcut::key(Key::F5)),
        Act::Vm(VmAction::Start) => Some(Shortcut::primary(Key::S)),
        Act::Vm(VmAction::TurnOff) => Some(Shortcut::primary_shift(Key::S)),
        Act::Vm(VmAction::ShutDown) => Some(Shortcut::primary(Key::D)),
        _ => None,
    }
}

/// What the menu bar depends on. Tracked.
#[derive(Clone, PartialEq)]
struct BarContent {
    server: Option<Section>,
    vms: Option<Section>,
    checkpoint: Option<Section>,
    refreshes_itself: bool,
    theme: ThemePreference,
}

impl BarContent {
    fn read(state: &AppState) -> Self {
        Self {
            server: state.active_server().as_ref().map(commands::server_section),
            vms: commands::vm_section(state),
            checkpoint: commands::checkpoint_section(state),
            refreshes_itself: state.is_refreshing_itself.get(),
            theme: state.theme_pref.get(),
        }
    }

    fn items(&self, bar: &mut Bar) -> Vec<NativeMenuItem> {
        let connect = bar
            .item("_Connect to Server…", Pick::ConnectToServer)
            .shortcut(Shortcut::primary_shift(Key::C));
        let exit = bar.item("E_xit", Pick::Exit).shortcut(Shortcut::primary(Key::Q));
        let mut menus = vec![NativeMenuItem::submenu(
            "_File",
            vec![connect, NativeMenuItem::separator(), exit],
        )];
        for (label, section) in [
            ("_Action", &self.server),
            ("Virtual _Machine", &self.vms),
            ("Chec_kpoint", &self.checkpoint),
        ] {
            if let Some(section) = section.as_ref().filter(|section| !section.commands.is_empty()) {
                menus.push(NativeMenuItem::submenu(label, bar.section(section)));
            }
        }
        let mut view = vec![
            bar.item("_Add/Remove Columns…", Pick::Columns),
            NativeMenuItem::check(
                bar.number(Pick::RefreshByItself),
                "_Refresh Automatically",
                self.refreshes_itself,
            ),
            NativeMenuItem::separator(),
        ];
        for (theme, label) in [
            (ThemePreference::System, "Theme of the _System"),
            (ThemePreference::Light, "_Light Theme"),
            (ThemePreference::Dark, "_Dark Theme"),
        ] {
            view.push(NativeMenuItem::radio(
                bar.number(Pick::Theme(theme)),
                label,
                self.theme == theme,
            ));
        }
        menus.push(NativeMenuItem::submenu("_View", view));
        let about = bar.item("_About Hyper-V Manager…", Pick::About);
        menus.push(NativeMenuItem::submenu("_Help", vec![about]));
        menus
    }
}

pub fn attach_menu_bar(state: &AppState, window: &Window) -> Result<()> {
    let scope = &state.scope;
    let bar = Rc::new(RefCell::new(Bar::default()));
    let menu = {
        let (state, bar) = (state.clone(), Rc::clone(&bar));
        scope.create_native_menu(move |number| {
            let index = usize::try_from(number).ok().and_then(|number| number.checked_sub(1));
            let pick = index.and_then(|index| bar.borrow().picks.get(index).cloned());
            if let Some(pick) = pick {
                run_pick(&state, pick);
            }
        })?
    };
    scope.set_window_menu(window, Some(&menu))?;
    let content = {
        let state = state.clone();
        scope.memo(move || BarContent::read(&state))
    };
    scope.effect(move || {
        let mut new = Bar::default();
        let items = content.get().items(&mut new);
        *bar.borrow_mut() = new;
        menu.set_items(&items)
    })?;
    Ok(())
}

fn run_pick(state: &AppState, pick: Pick) {
    match pick {
        Pick::Run(target, act) => commands::run(state, &target, act),
        Pick::ConnectToServer => state.report_failure(dialogs::open_connect_server_dialog(state, None)),
        Pick::Exit => {
            let _ = state.scope.shutdown();
        }
        Pick::Columns => state.report_failure(dialogs::open_columns_dialog(state)),
        Pick::RefreshByItself => state.is_refreshing_itself.update(|is_on| *is_on = !*is_on),
        Pick::Theme(theme) => state.set_theme(theme),
        Pick::About => state.report_failure(dialogs::open_about_dialog(state)),
    }
}

// ---------------------------------------------------------------------------
// Toolbar
// ---------------------------------------------------------------------------

/// The commands that have a button of the toolbar at all times.
const TOOLBAR: [(Act, &str, &str); 11] = [
    (Act::Server(ServerAction::Refresh), "Refresh", icons::REFRESH),
    (Act::Server(ServerAction::NewMachine), "New", icons::PLUS),
    (Act::Vm(VmAction::Connect), "Connect", icons::CONNECT_CONSOLE),
    (Act::Vm(VmAction::Settings), "Settings", icons::SETTINGS),
    (Act::Vm(VmAction::Start), "Start", icons::PLAY),
    (Act::Vm(VmAction::ShutDown), "Shut Down", icons::POWER),
    (Act::Vm(VmAction::TurnOff), "Turn Off", icons::STOP),
    (Act::Vm(VmAction::Save), "Save", icons::SAVE),
    (Act::Vm(VmAction::Pause), "Pause", icons::PAUSE),
    (Act::Vm(VmAction::Resume), "Resume", icons::PLAY),
    (Act::Vm(VmAction::Checkpoint), "Checkpoint", icons::CHECKPOINT),
];

fn active_server_section(state: &AppState) -> Option<Section> {
    state.active_server().as_ref().map(commands::server_section)
}

pub fn build_toolbar(state: &AppState) -> Result<Border> {
    let scope = &state.scope;
    let strip = StackPanel::new()?;
    strip.set_orientation(Orientation::Horizontal)?;
    strip.set_spacing(4.0)?;
    {
        let this = state.clone();
        let connect = icon_button(
            scope,
            "toolbar",
            (icons::SERVER, "Connect to Server…", Some(theme::ACCENT)),
            move || this.report_failure(dialogs::open_connect_server_dialog(&this, None)),
        )?;
        strip.children()?.add(connect)?;
    }
    for (act, label, icon) in TOOLBAR {
        let section = match act {
            Act::Server(_) => active_server_section,
            _ => commands::vm_section,
        };
        let this = state.clone();
        let button = icon_button(scope, "toolbar", (icon, label, None), move || {
            run_offered(&this, section, act);
        })?;
        strip.children()?.add(&button)?;
        let this = state.clone();
        let is_offered = scope.memo(move || {
            section(&this).is_some_and(|section| section.commands.iter().any(|command| command.act == act))
        });
        scope.effect(move || button.set_enabled(is_offered.get()))?;
    }
    let border = Border::new()?;
    border.classes()?.add("toolbar-strip")?;
    border.set_child(&strip)?;
    Ok(border)
}

pub fn icon_button(
    scope: &AppScope,
    class: &str,
    (icon, label, tint): (&'static str, &str, Option<Color>),
    clicked: impl Fn() + 'static,
) -> Result<Button> {
    let button = Button::new()?;
    button.classes()?.add(class)?;
    let row = DockPanel::new()?;
    let icon = icons::icon_el(icon, 14.0, tint).build(scope)?;
    DockPanel::set_dock(&icon, Dock::Left)?;
    row.children()?.add(icon)?;
    let text = TextBlock::new()?;
    text.set_text(label)?;
    text.set_vertical_alignment(VerticalAlignment::Center)?;
    text.set_text_trimming("CharacterEllipsis")?;
    text.set_font_size(12.5)?;
    text.set_margin(Thickness::new(6.0, 0.0, 0.0, 0.0))?;
    row.children()?.add(text)?;
    button.set_content(&row)?;
    button.set_automation_properties_name(label)?;
    button.on_click(scope, move |()| clicked())?;
    Ok(button)
}

// ---------------------------------------------------------------------------
// Actions pane
// ---------------------------------------------------------------------------

pub fn build_actions_pane(state: &AppState) -> Result<Border> {
    let scope = &state.scope;
    let panel = StackPanel::new()?;
    panel.set_orientation(Orientation::Vertical)?;
    panel.set_margin(Thickness::uniform(8.0))?;
    panel.set_spacing(2.0)?;
    let sections = {
        let state = state.clone();
        scope.memo(move || {
            let sections = [
                active_server_section(&state),
                commands::vm_section(&state),
                commands::checkpoint_section(&state),
            ];
            sections.into_iter().flatten().collect::<Vec<_>>()
        })
    };
    {
        let (state, children) = (state.clone(), panel.children()?);
        scope.effect(move || {
            children.clear()?;
            for section in sections.get() {
                children.add(section_heading(&section.title)?)?;
                for command in &section.commands {
                    let (this, target, act) = (state.clone(), section.target.clone(), command.act);
                    let shown = (command.icon, command.label, command.tint);
                    let button = icon_button(&state.scope, "action-item", shown, move || {
                        commands::run(&this, &target, act);
                    })?;
                    button.set_horizontal_alignment(HorizontalAlignment::Stretch)?;
                    button.set_horizontal_content_alignment(HorizontalAlignment::Left)?;
                    children.add(button)?;
                }
            }
            Ok(())
        })?;
    }

    let header = pane_header("Actions")?;
    DockPanel::set_dock(&header, Dock::Top)?;
    let scroller = ScrollViewer::new()?;
    scroller.set_content(&panel)?;
    let dock = DockPanel::new()?;
    dock.children()?.add(header)?;
    dock.children()?.add(scroller)?;
    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&dock)?;
    Ok(border)
}

fn section_heading(title: &str) -> Result<TextBlock> {
    let heading = TextBlock::new()?;
    heading.classes()?.add("section-heading")?;
    heading.set_text(title)?;
    heading.set_text_trimming("CharacterEllipsis")?;
    heading.set_margin(Thickness::new(8.0, 8.0, 0.0, 2.0))?;
    ToolTip::set_tip(&heading, title)?;
    Ok(heading)
}

pub fn pane_header(title: &str) -> Result<Border> {
    let text = TextBlock::new()?;
    text.classes()?.add("pane-title")?;
    text.set_text(title)?;
    let border = Border::new()?;
    border.classes()?.add("pane-header")?;
    border.set_child(&text)?;
    Ok(border)
}

#[cfg(test)]
mod tests {
    use hvmanager_core::{ReplicationAction, VmSummary};

    use super::*;

    fn command(act: Act, group: u8) -> Command {
        Command {
            act,
            label: "",
            icon: "",
            tint: None,
            group,
        }
    }

    #[test]
    fn replication_has_its_own_menu_when_it_offers_several_commands() {
        let start = command(Act::Vm(VmAction::Start), 1);
        let enable = command(Act::Replication(ReplicationAction::Enable), 9);
        let health = command(Act::Replication(ReplicationAction::ViewHealth), 9);
        let one = [start.clone(), enable.clone()];
        assert!(matches!(
            entries(&one).as_slice(),
            [Entry::Command(_), Entry::Separator, Entry::Command(_)]
        ));
        let several = [start, enable, health];
        assert!(matches!(
            entries(&several).as_slice(),
            [Entry::Command(_), Entry::Separator, Entry::Submenu(REPLICATION, commands)] if commands.len() == 2
        ));
    }

    #[test]
    fn items_of_the_menu_bar_find_what_they_do() {
        let vms = [VmSummary::default()];
        let section = Section {
            title: String::new(),
            target: Target::vm("host", &vms[0].id),
            commands: vec![
                command(Act::Vm(VmAction::Start), 0),
                command(Act::Vm(VmAction::Save), 1),
            ],
        };
        let mut bar = Bar::default();
        let items = bar.section(&section);
        assert_eq!(items.len(), 3);
        assert!(matches!(
            bar.picks.as_slice(),
            [Pick::Run(..), Pick::Run(_, Act::Vm(VmAction::Save))]
        ));
    }
}
