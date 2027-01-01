//! The main window: the servers, the virtual machines with their checkpoints and details, and the actions.

use std::time::Duration;

use rustolonia::{
    Border, Button, Dock, DockPanel, FontWeight, Grid, GridResizeBehavior, GridResizeDirection, GridSplitter,
    HorizontalAlignment, Orientation, Result, ScrollViewer, StackPanel, TextBlock, TextWrapping, Thickness, ToolTip,
    VerticalAlignment, Window,
};

use crate::state::{AppState, ServerEntry, ServerStatus};
use crate::{checkpoint_tree, commands, details_pane, icons, menus, theme, vm_list};

/// The shortest time between two refreshes that the application does by itself.
const SHORTEST_INTERVAL_SECS: u32 = 5;
const SPLITTER: f64 = 5.0;

pub fn build_main_window(state: &AppState) -> Result<()> {
    let scope = &state.scope;
    let root = DockPanel::new()?;
    let menu_bar = scope.native_menu_bar_el().build(scope)?;
    DockPanel::set_dock(&menu_bar, Dock::Top)?;
    root.children()?.add(menu_bar)?;
    for (bar, dock) in [
        (menus::build_toolbar(state)?, Dock::Top),
        (build_error_banner(state)?, Dock::Top),
        (build_status_bar(state)?, Dock::Bottom),
    ] {
        DockPanel::set_dock(&bar, dock)?;
        root.children()?.add(bar)?;
    }
    root.children()?.add(build_workspace(state)?)?;

    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title("Hyper-V Manager")?;
    window.set_width(1440.0)?;
    window.set_height(860.0)?;
    window.set_content(&root)?;
    menus::attach_menu_bar(state, &window)?;
    scope.mount(window)?;
    refresh_regularly(state)
}

fn refresh_regularly(state: &AppState) -> Result<()> {
    let state = state.clone();
    state.scope.clone().spawn_local(async move {
        loop {
            let seconds = state.preferences.borrow().refresh_interval_secs;
            let pause = Duration::from_secs(u64::from(seconds.max(SHORTEST_INTERVAL_SECS)));
            if state.scope.delay_async(pause).await.is_err() {
                // The application is closing.
                break;
            }
            state.refresh_on_timer();
        }
    })?;
    Ok(())
}

fn build_workspace(state: &AppState) -> Result<Grid> {
    let center = Grid::new()?;
    center.set_row_definitions("2*,Auto,1*,Auto,230")?;
    let panes = [
        vm_list::build_vm_list(state)?,
        checkpoint_tree::build_checkpoints_pane(state)?,
        details_pane::build_details_pane(state)?,
    ];
    for (pane, row) in panes.into_iter().zip([0, 2, 4]) {
        Grid::set_row(&pane, row)?;
        center.children()?.add(pane)?;
    }
    for row in [1, 3] {
        let splitter = splitter(GridResizeDirection::Rows)?;
        splitter.set_height(SPLITTER)?;
        splitter.set_horizontal_alignment(HorizontalAlignment::Stretch)?;
        Grid::set_row(&splitter, row)?;
        center.children()?.add(splitter)?;
    }

    let workspace = Grid::new()?;
    workspace.set_column_definitions("235,Auto,*,Auto,250")?;
    let servers = build_server_pane(state)?;
    workspace.children()?.add(servers)?;
    Grid::set_column(&center, 2)?;
    workspace.children()?.add(center)?;
    let actions = menus::build_actions_pane(state)?;
    Grid::set_column(&actions, 4)?;
    workspace.children()?.add(actions)?;
    for column in [1, 3] {
        let splitter = splitter(GridResizeDirection::Columns)?;
        splitter.set_width(SPLITTER)?;
        splitter.set_vertical_alignment(VerticalAlignment::Stretch)?;
        Grid::set_column(&splitter, column)?;
        workspace.children()?.add(splitter)?;
    }
    Ok(workspace)
}

/// It is in a track of its own, between the two that it resizes.
fn splitter(direction: GridResizeDirection) -> Result<GridSplitter> {
    let splitter = GridSplitter::new()?;
    splitter.set_resize_direction(direction)?;
    splitter.set_resize_behavior(GridResizeBehavior::PreviousAndNext)?;
    splitter.set_background(rustolonia::color!("#00000000"))?;
    Ok(splitter)
}

// ---------------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------------

/// What the list shows of a server. It is drawn again only when this changes, so that its menu stays open.
#[derive(Debug, Clone, PartialEq)]
struct ServerRow {
    key: String,
    label: String,
    status: ServerStatus,
    summary: String,
    is_selected: bool,
}

impl ServerRow {
    fn new(server: &ServerEntry, selected: Option<&str>) -> Self {
        let summary = match &server.status {
            ServerStatus::Connected { .. } if !server.is_service_running() => "The service is stopped".to_owned(),
            ServerStatus::Connected { .. } => {
                let running = server.vms.iter().filter(|vm| vm.state.is_running()).count();
                format!("{} virtual machines, {running} running", server.vms.len())
            }
            ServerStatus::Connecting => "Connecting…".to_owned(),
            ServerStatus::Disconnected => "Not connected".to_owned(),
            ServerStatus::Failed(_) => "Cannot connect".to_owned(),
            ServerStatus::Lost(_) => "Connection lost".to_owned(),
        };
        Self {
            key: server.key.clone(),
            label: server.config.label().to_owned(),
            status: server.status.clone(),
            summary,
            is_selected: selected == Some(server.key.as_str()),
        }
    }

    fn build(&self, state: &AppState) -> Result<Button> {
        let scope = &state.scope;
        let button = Button::new()?;
        button.classes()?.add(if self.is_selected {
            "nav-item-selected"
        } else {
            "nav-item"
        })?;
        button.set_horizontal_alignment(HorizontalAlignment::Stretch)?;
        button.set_horizontal_content_alignment(HorizontalAlignment::Left)?;
        button.set_automation_properties_name(&self.label)?;

        let tint = match &self.status {
            ServerStatus::Connected { .. } => theme::SUCCESS,
            ServerStatus::Connecting => theme::WARNING,
            ServerStatus::Failed(_) | ServerStatus::Lost(_) => theme::DANGER,
            ServerStatus::Disconnected => theme::MUTED,
        };
        let title = StackPanel::new()?;
        title.set_orientation(Orientation::Horizontal)?;
        title.set_spacing(6.0)?;
        title
            .children()?
            .add(icons::icon_el(icons::SERVER, 14.0, Some(tint)).build(scope)?)?;
        let label = TextBlock::new()?;
        label.set_text(&self.label)?;
        if self.is_selected {
            label.set_font_weight(FontWeight::DemiBold)?;
        }
        title.children()?.add(label)?;
        let summary = TextBlock::new()?;
        summary.classes()?.add("muted")?;
        summary.set_margin(Thickness::new(20.0, 0.0, 0.0, 0.0))?;
        summary.set_text(&self.summary)?;
        let content = StackPanel::new()?;
        content.set_orientation(Orientation::Vertical)?;
        content.set_spacing(2.0)?;
        content.children()?.add(title)?;
        content.children()?.add(summary)?;
        button.set_content(&content)?;
        if let ServerStatus::Failed(reason) | ServerStatus::Lost(reason) = &self.status {
            ToolTip::set_tip(&button, reason)?;
        }

        {
            let (state, key) = (state.clone(), self.key.clone());
            button.on_click(scope, move |()| state.select_server(&key))?;
        }
        let key = self.key.clone();
        button.set_context_menu(Some(&menus::context_menu(state, move |state| {
            // The commands of the menu are those of the server that was clicked.
            state
                .server(&key)
                .as_ref()
                .map(commands::server_section)
                .into_iter()
                .collect()
        })?))?;
        Ok(button)
    }
}

fn build_server_pane(state: &AppState) -> Result<Border> {
    let scope = &state.scope;
    let panel = StackPanel::new()?;
    panel.set_orientation(Orientation::Vertical)?;
    panel.set_margin(Thickness::uniform(6.0))?;
    panel.set_spacing(2.0)?;
    let rows = {
        let state = state.clone();
        scope.memo(move || {
            let selected = state.selected_server_key.get();
            let servers = state.servers.get();
            let row = |server| ServerRow::new(server, selected.as_deref());
            let listed = servers.iter().filter(|server| server.is_listed);
            listed.map(row).collect::<Vec<_>>()
        })
    };
    {
        let (state, children) = (state.clone(), panel.children()?);
        scope.effect(move || {
            children.clear()?;
            let rows = rows.get();
            if rows.is_empty() {
                let empty = TextBlock::new()?;
                empty.classes()?.add("muted")?;
                empty.set_margin(Thickness::uniform(8.0))?;
                empty.set_text("There are no servers. Choose \u{201c}Connect to Server…\u{201d} to add one.")?;
                empty.set_text_wrapping(TextWrapping::Wrap)?;
                children.add(empty)?;
            }
            for row in rows {
                children.add(row.build(&state)?)?;
            }
            Ok(())
        })?;
    }

    let header = menus::pane_header("Servers")?;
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

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

pub fn build_error_banner(state: &AppState) -> Result<Border> {
    let scope = &state.scope;
    let banner = state.error_banner;
    let dismiss = Button::new()?;
    dismiss.set_content("Dismiss")?;
    dismiss.on_click(scope, move |()| banner.set(None))?;
    DockPanel::set_dock(&dismiss, Dock::Right)?;
    let text = TextBlock::new()?;
    text.set_foreground(theme::DANGER)?;
    text.set_text_wrapping(TextWrapping::Wrap)?;
    text.set_vertical_alignment(VerticalAlignment::Center)?;
    let row = DockPanel::new()?;
    row.children()?.add(dismiss)?;
    row.children()?.add(&text)?;
    let border = Border::new()?;
    border.classes()?.add("error-banner")?;
    border.set_margin(Thickness::symmetric(8.0, 4.0))?;
    border.set_child(&row)?;
    {
        let border = border.clone();
        scope.effect(move || {
            let message = banner.get();
            border.set_visible(message.is_some())?;
            text.set_text(message.unwrap_or_default())
        })?;
    }
    Ok(border)
}

/// What runs, or what ran last, and what the host is.
fn build_status_bar(state: &AppState) -> Result<Border> {
    let scope = &state.scope;
    let host = TextBlock::new()?;
    host.classes()?.add("muted")?;
    DockPanel::set_dock(&host, Dock::Right)?;
    let status = TextBlock::new()?;
    status.classes()?.add("muted")?;
    status.set_text_trimming("CharacterEllipsis")?;
    let row = DockPanel::new()?;
    row.children()?.add(&host)?;
    row.children()?.add(&status)?;
    {
        let state = state.clone();
        scope.effect(move || {
            let labels: Vec<String> = state.activities.get().into_iter().map(|(_, label)| label).collect();
            let last = state.status_text.get();
            status.set_text(status_line(&labels, last))
        })?;
    }
    {
        let state = state.clone();
        scope.effect(move || {
            let info = state.active_server().and_then(|server| server.host_info);
            host.set_text(info.map_or_else(String::new, |info| {
                format!(
                    "{}   {}   {} processors   {} GB of memory",
                    info.transport_label,
                    info.os_caption,
                    info.logical_processors,
                    info.total_memory_mb / 1024,
                )
            }))
        })?;
    }
    let border = Border::new()?;
    border.classes()?.add("status-bar")?;
    border.set_child(&row)?;
    Ok(border)
}

fn status_line(running: &[String], last: String) -> String {
    match running {
        [] => last,
        [only] => only.clone(),
        [.., newest] => format!("{newest} ({} operations run)", running.len()),
    }
}

#[cfg(test)]
mod tests {
    use hvmanager_core::ServerConnectionConfig;

    use super::*;

    #[test]
    fn the_status_bar_tells_what_runs_first() {
        let running = ["Starting a…".to_owned(), "Starting b…".to_owned()];
        assert_eq!(status_line(&[], "Ready".to_owned()), "Ready");
        assert_eq!(status_line(&running[..1], "Ready".to_owned()), "Starting a…");
        assert_eq!(
            status_line(&running, "Ready".to_owned()),
            "Starting b… (2 operations run)"
        );
    }

    #[test]
    fn a_server_tells_how_it_is() {
        let mut server = ServerEntry::new(ServerConnectionConfig::local());
        let row = ServerRow::new(&server, Some(&server.key));
        assert!(row.is_selected);
        assert_eq!(row.summary, "Not connected");
        server.status = ServerStatus::Connected {
            transport: String::new(),
        };
        let row = ServerRow::new(&server, None);
        assert!(!row.is_selected);
        assert_eq!(row.summary, "0 virtual machines, 0 running");
    }
}
