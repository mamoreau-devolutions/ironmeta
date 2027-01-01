//! The list of virtual machines, and its columns.

use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::rc::Rc;

use hvmanager_core::format::{format_memory_mb, format_uptime};
use hvmanager_core::{VmAction, VmState, VmSummary, VmTask};
use rustolonia::{
    AppScope, Border, Button, Color, Dock, DockPanel, Grid, GridResizeBehavior, GridResizeDirection, GridSplitter,
    GridTracks, HorizontalAlignment, Key, KeyModifiers, ListBox, ListBoxItem, Orientation, Result, SelectionMode,
    StackPanel, TextBlock, TextBox, TextWrapping, Thickness, ToolTip, VerticalAlignment,
};

use crate::commands::{self, run_on_machine};
use crate::state::{AppState, ServerStatus};
use crate::{dialogs, icons, menus, theme};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VmColumn {
    Name,
    State,
    CpuUsage,
    AssignedMemory,
    Uptime,
    Status,
    ConfigurationVersion,
    Generation,
    ReplicationHealth,
    GuestOs,
    IpAddresses,
}

impl VmColumn {
    pub const ALL: [Self; 11] = [
        Self::Name,
        Self::State,
        Self::CpuUsage,
        Self::AssignedMemory,
        Self::Uptime,
        Self::Status,
        Self::ConfigurationVersion,
        Self::Generation,
        Self::ReplicationHealth,
        Self::GuestOs,
        Self::IpAddresses,
    ];

    pub const DEFAULT: [Self; 7] = [
        Self::Name,
        Self::State,
        Self::CpuUsage,
        Self::AssignedMemory,
        Self::Uptime,
        Self::Status,
        Self::ConfigurationVersion,
    ];

    /// Its name in the preferences.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::State => "State",
            Self::CpuUsage => "CpuUsage",
            Self::AssignedMemory => "AssignedMemory",
            Self::Uptime => "Uptime",
            Self::Status => "Status",
            Self::ConfigurationVersion => "ConfigurationVersion",
            Self::Generation => "Generation",
            Self::ReplicationHealth => "ReplicationHealth",
            Self::GuestOs => "GuestOs",
            Self::IpAddresses => "IpAddresses",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|column| column.key() == key)
    }

    /// The columns of the preferences, which always have the name.
    pub fn from_keys(keys: &[String]) -> Vec<Self> {
        let mut columns = Vec::new();
        for column in keys.iter().filter_map(|key| Self::from_key(key)) {
            if !columns.contains(&column) {
                columns.push(column);
            }
        }
        if columns.is_empty() {
            return Self::DEFAULT.to_vec();
        }
        if !columns.contains(&Self::Name) {
            columns.insert(0, Self::Name);
        }
        columns
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::State => "State",
            Self::CpuUsage => "CPU Usage",
            Self::AssignedMemory => "Assigned Memory",
            Self::Uptime => "Uptime",
            Self::Status => "Status",
            Self::ConfigurationVersion => "Configuration Version",
            Self::Generation => "Generation",
            Self::ReplicationHealth => "Replication Health",
            Self::GuestOs => "Operating System",
            Self::IpAddresses => "IP Addresses",
        }
    }

    /// Its width at first, in thousandths of the width of an average column.
    const fn default_width(self) -> u32 {
        match self {
            Self::Name => 2300,
            Self::State => 1100,
            Self::CpuUsage => 850,
            Self::AssignedMemory => 1150,
            Self::Uptime => 1000,
            Self::Status => 1500,
            Self::ConfigurationVersion => 1250,
            Self::Generation => 850,
            Self::ReplicationHealth => 1250,
            Self::GuestOs => 1600,
            Self::IpAddresses => 1500,
        }
    }

    pub fn compare(self, a: &VmSummary, b: &VmSummary) -> Ordering {
        match self {
            Self::CpuUsage => a.cpu_usage.cmp(&b.cpu_usage),
            Self::AssignedMemory => a.assigned_memory_mb.cmp(&b.assigned_memory_mb),
            Self::Uptime => a.uptime.cmp(&b.uptime),
            Self::ConfigurationVersion => version_of(a).cmp(&version_of(b)),
            Self::Generation => a.generation.cmp(&b.generation),
            Self::IpAddresses => a.ip_addresses.first().cmp(&b.ip_addresses.first()),
            _ => self.text(a).to_lowercase().cmp(&self.text(b).to_lowercase()),
        }
    }

    /// What its cell says about a virtual machine.
    pub fn text(self, vm: &VmSummary) -> String {
        // One that does not run uses nothing.
        let if_used = |text: String| if vm.state.uses_host() { text } else { String::new() };
        match self {
            Self::Name => vm.name.clone(),
            Self::State => vm.state_label(),
            Self::CpuUsage => if_used(format!("{}%", vm.cpu_usage)),
            Self::AssignedMemory => if_used(format_memory_mb(vm.assigned_memory_mb)),
            Self::Uptime => if_used(format_uptime(vm.uptime)),
            Self::Status => vm.task.as_ref().map_or_else(|| vm.status.clone(), VmTask::label),
            Self::ConfigurationVersion => vm.configuration_version.clone(),
            Self::Generation => vm.generation.to_string(),
            Self::ReplicationHealth if vm.replication.is_enabled() => {
                vm.replication.relationship.health.label().to_owned()
            }
            Self::ReplicationHealth => String::new(),
            Self::GuestOs => vm.guest_os.clone(),
            Self::IpAddresses => {
                let addresses: Vec<String> = vm.ip_addresses.iter().map(ToString::to_string).collect();
                addresses.join(", ")
            }
        }
    }
}

/// `9.0` comes before `10.0`.
fn version_of(vm: &VmSummary) -> Vec<u32> {
    let parts = vm.configuration_version.split('.');
    parts.map(|part| part.parse().unwrap_or_default()).collect()
}

/// The columns with their widths.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Layout(Vec<(VmColumn, u32)>);

impl Layout {
    fn new(columns: &[VmColumn], widths: &BTreeMap<String, u32>) -> Self {
        let width = |column: VmColumn| {
            widths
                .get(column.key())
                .copied()
                .filter(|width| *width > 0)
                .unwrap_or_else(|| column.default_width())
        };
        Self(columns.iter().map(|column| (*column, width(*column))).collect())
    }

    fn tracks(&self) -> String {
        let tracks: Vec<String> = self.0.iter().map(|(_, width)| format!("{width}*")).collect();
        tracks.join(",")
    }

    /// The widths after the user moved a separator: the whole keeps its width, so that a column that is added later
    /// has a place.
    fn resized(&self, tracks: &GridTracks) -> BTreeMap<String, u32> {
        let weights: Vec<f64> = tracks
            .iter()
            .map(|track| track.length.to_string().trim_end_matches('*').parse().unwrap_or(1.0))
            .collect();
        let all: f64 = weights.iter().sum();
        let whole: u32 = self.0.iter().map(|(_, width)| width).sum();
        let columns = self.0.iter().map(|(column, _)| column.key().to_owned());
        let scaled = weights.into_iter().map(|weight| {
            let width = weight / all.max(f64::EPSILON) * f64::from(whole);
            width.round().clamp(1.0, f64::from(u32::MAX)) as u32
        });
        columns.zip(scaled).collect()
    }
}

pub fn build_vm_list(state: &AppState) -> Result<Border> {
    let scope = &state.scope;
    let layout = {
        let state = state.clone();
        scope.memo(move || Layout::new(&state.columns.get(), &state.column_widths.get()))
    };

    let title_bar = title_bar(state)?;
    DockPanel::set_dock(&title_bar, Dock::Top)?;

    let header = Border::new()?;
    header.classes()?.add("list-header")?;
    {
        let state = state.clone();
        let menu = menus::small_menu(scope, "Add/Remove Columns…", move || {
            state.report_failure(dialogs::open_columns_dialog(&state));
        })?;
        header.set_context_menu(Some(&menu))?;
    }
    DockPanel::set_dock(&header, Dock::Top)?;
    {
        let state = state.clone();
        let header = header.clone();
        scope.effect(move || header.set_child(&header_row(&state, &layout.get())?))?;
    }

    let list = ListBox::new()?;
    list.set_selection_mode(SelectionMode::MULTIPLE)?;
    list.set_automation_properties_name("Virtual Machines")?;
    list.set_background(rustolonia::color!("#00000000"))?;
    list.set_padding(Thickness::symmetric(0.0, 2.0))?;
    list.set_context_menu(Some(&menus::context_menu(state, |state| {
        commands::vm_section(state).into_iter().collect()
    })?))?;

    let rows = Rc::new(Rows {
        state: state.clone(),
        list: list.clone(),
        shown: RefCell::default(),
        is_updating: Cell::new(false),
    });
    {
        let rows = Rc::clone(&rows);
        list.on_selection_changed(scope, move |_| rows.report_selection())?;
    }
    {
        let state = state.clone();
        scope.effect(move || rows.update(state.visible_vms(), &layout.get()))?;
    }

    let notice = TextBlock::new()?;
    notice.classes()?.add("muted")?;
    notice.set_margin(Thickness::uniform(14.0))?;
    notice.set_text_wrapping(TextWrapping::Wrap)?;
    notice.set_vertical_alignment(VerticalAlignment::Top)?;
    {
        let (state, notice) = (state.clone(), notice.clone());
        scope.effect(move || {
            let text = reason_to_be_empty(&state);
            notice.set_visible(text.is_some())?;
            notice.set_text(text.unwrap_or_default())
        })?;
    }
    let body = Grid::new()?;
    body.children()?.add(list)?;
    body.children()?.add(notice)?;

    let dock = DockPanel::new()?;
    dock.children()?.add(title_bar)?;
    dock.children()?.add(header)?;
    dock.children()?.add(body)?;
    let border = Border::new()?;
    border.classes()?.add("pane")?;
    border.set_child(&dock)?;
    Ok(border)
}

/// Why the list has no rows. Tracked.
fn reason_to_be_empty(state: &AppState) -> Option<String> {
    let Some(server) = state.active_server() else {
        return Some("Connect to a server to see its virtual machines.".to_owned());
    };
    match &server.status {
        ServerStatus::Disconnected => Some("Not connected to this server.".to_owned()),
        ServerStatus::Connecting => Some("Connecting…".to_owned()),
        ServerStatus::Failed(reason) => Some(format!("Cannot connect to this server. {reason}")),
        ServerStatus::Lost(reason) => Some(format!("The connection to this server was lost. {reason}")),
        ServerStatus::Connected { .. } if !server.is_service_running() => Some(
            "The Virtual Machine Management service does not run on this server. Start it to manage its virtual machines."
                .to_owned(),
        ),
        ServerStatus::Connected { .. } if server.vms.is_empty() => {
            Some("There are no virtual machines on this server.".to_owned())
        }
        ServerStatus::Connected { .. } => state
            .visible_vms()
            .is_empty()
            .then(|| "No virtual machine has this text.".to_owned()),
    }
}

fn title_bar(state: &AppState) -> Result<Border> {
    let scope = &state.scope;
    let columns = Button::new()?;
    columns.classes()?.add("toolbar")?;
    columns.set_content("Columns…")?;
    {
        let state = state.clone();
        columns.on_click(scope, move |()| {
            state.report_failure(dialogs::open_columns_dialog(&state));
        })?;
    }
    let filter = TextBox::new()?;
    filter.set_placeholder_text("Filter virtual machines")?;
    filter.set_width(210.0)?;
    {
        let (text, source) = (state.filter_text, filter.clone());
        filter.on_text_changed(scope, move |_| {
            text.set(source.text().ok().flatten().unwrap_or_default());
        })?;
    }
    let tools = StackPanel::new()?;
    tools.set_orientation(Orientation::Horizontal)?;
    tools.set_spacing(6.0)?;
    tools.children()?.add(filter)?;
    tools.children()?.add(columns)?;
    DockPanel::set_dock(&tools, Dock::Right)?;

    let title = TextBlock::new()?;
    title.classes()?.add("pane-title")?;
    title.set_vertical_alignment(VerticalAlignment::Center)?;
    title.set_text("Virtual Machines")?;
    let row = DockPanel::new()?;
    row.children()?.add(tools)?;
    row.children()?.add(title)?;
    let border = Border::new()?;
    border.classes()?.add("pane-header")?;
    border.set_child(&row)?;
    Ok(border)
}

/// The names of the columns: a click sorts, and the separators can be moved.
fn header_row(state: &AppState, layout: &Layout) -> Result<Grid> {
    let scope = &state.scope;
    let sorted_by = state.sort_column.get();
    let arrow = if state.sorts_descending.get() { "▼" } else { "▲" };
    let row = Grid::new()?;
    row.set_column_definitions(layout.tracks().as_str())?;
    row.set_margin(Thickness::symmetric(ROW_PADDING, 0.0))?;
    let last = layout.0.len().saturating_sub(1);
    for (index, (column, _)) in layout.0.iter().enumerate() {
        let (column, place) = (*column, track(index));
        let button = Button::new()?;
        button.classes()?.add("col-header")?;
        button.set_horizontal_alignment(HorizontalAlignment::Stretch)?;
        button.set_horizontal_content_alignment(HorizontalAlignment::Left)?;
        let label = TextBlock::new()?;
        label.classes()?.add("col-header")?;
        label.set_text(if column == sorted_by {
            format!("{} {arrow}", column.label())
        } else {
            column.label().to_owned()
        })?;
        label.set_text_trimming("CharacterEllipsis")?;
        button.set_content(&label)?;
        {
            let state = state.clone();
            button.on_click(scope, move |()| state.sort_by(column))?;
        }
        Grid::set_column(&button, place)?;
        row.children()?.add(button)?;

        if index < last {
            let splitter = GridSplitter::new()?;
            splitter.set_width(4.0)?;
            splitter.set_horizontal_alignment(HorizontalAlignment::Right)?;
            splitter.set_resize_direction(GridResizeDirection::Columns)?;
            splitter.set_resize_behavior(GridResizeBehavior::CurrentAndNext)?;
            splitter.set_background(rustolonia::color!("#80808030"))?;
            let (state, source, layout) = (state.clone(), row.clone(), layout.clone());
            splitter.on_drag_completed(scope, move |_| {
                state.set_column_widths(layout.resized(&source.column_definitions()?));
                Ok(())
            })?;
            Grid::set_column(&splitter, place)?;
            row.children()?.add(splitter)?;
        }
    }
    Ok(row)
}

const ROW_PADDING: f64 = 10.0;

fn track(index: usize) -> i32 {
    i32::try_from(index).unwrap_or(i32::MAX)
}

/// The rows, which keep their controls while the same virtual machines are listed: the selection, the focus and the
/// scroll position stay.
struct Rows {
    state: AppState,
    list: ListBox,
    shown: RefCell<Shown>,
    /// Whether changes of the selection come from here and not from the user.
    is_updating: Cell<bool>,
}

#[derive(Default)]
struct Shown {
    layout: Option<Layout>,
    vms: Vec<VmSummary>,
    items: Vec<ListBoxItem>,
}

impl Rows {
    fn update(&self, vms: Vec<VmSummary>, layout: &Layout) -> Result<()> {
        let is_same_list = {
            let shown = self.shown.borrow();
            let ids = |vms: &[VmSummary]| vms.iter().map(|vm| vm.id.clone()).collect::<Vec<_>>();
            ids(&shown.vms) == ids(&vms)
        };
        if is_same_list {
            self.redraw(vms, layout)
        } else {
            self.rebuild(vms, layout)
        }
    }

    /// Change the rows of the virtual machines that changed.
    fn redraw(&self, vms: Vec<VmSummary>, layout: &Layout) -> Result<()> {
        let mut shown = self.shown.borrow_mut();
        let is_new_layout = shown.layout.as_ref() != Some(layout);
        for ((item, old), new) in shown.items.iter().zip(&shown.vms).zip(&vms) {
            if is_new_layout || old != new {
                fill(&self.state.scope, item, new, layout)?;
            }
        }
        shown.layout = Some(layout.clone());
        shown.vms = vms;
        Ok(())
    }

    fn rebuild(&self, vms: Vec<VmSummary>, layout: &Layout) -> Result<()> {
        let selected = self.state.selected_vm_ids.get_untracked();
        let mut items = Vec::with_capacity(vms.len());
        for vm in &vms {
            let item = self.item(vm)?;
            fill(&self.state.scope, &item, vm, layout)?;
            items.push(item);
        }
        self.is_updating.set(true);
        let filled = self.show(&items, &vms, &selected);
        self.is_updating.set(false);
        *self.shown.borrow_mut() = Shown {
            layout: Some(layout.clone()),
            vms,
            items,
        };
        filled?;
        // Those that the filter hides are not selected anymore.
        self.report_selection();
        Ok(())
    }

    fn show(&self, items: &[ListBoxItem], vms: &[VmSummary], selected: &[String]) -> Result<()> {
        let list = self.list.items()?;
        list.clear()?;
        for (item, vm) in items.iter().zip(vms) {
            list.add(item)?;
            if selected.contains(&vm.id) {
                item.set_selected(true)?;
            }
        }
        Ok(())
    }

    fn item(&self, vm: &VmSummary) -> Result<ListBoxItem> {
        let scope = &self.state.scope;
        let item = ListBoxItem::new()?;
        item.set_horizontal_content_alignment(HorizontalAlignment::Stretch)?;
        item.set_padding(Thickness::symmetric(ROW_PADDING, 5.0))?;
        {
            let (state, id) = (self.state.clone(), vm.id.clone());
            item.on_double_tapped(scope, move |()| run_on_selected(&state, &id, VmAction::Connect))?;
        }
        let (state, id) = (self.state.clone(), vm.id.clone());
        item.on_key_down(scope, move |event| {
            let Some(action) = action_of(event.key, event.key_modifiers) else {
                return;
            };
            event.handled = true;
            match action {
                // For the whole selection.
                VmAction::Delete => menus::run_offered(&state, commands::vm_section, commands::Act::Vm(action)),
                _ => run_on_selected(&state, &id, action),
            }
        })?;
        Ok(item)
    }

    fn report_selection(&self) {
        if self.is_updating.get() {
            return;
        }
        let ids = {
            let shown = self.shown.borrow();
            let rows = shown.items.iter().zip(&shown.vms);
            rows.filter(|(item, _)| item.is_selected().unwrap_or_default())
                .map(|(_, vm)| vm.id.clone())
                .collect()
        };
        self.state.select_vms(ids);
    }
}

fn run_on_selected(state: &AppState, vm_id: &str, action: VmAction) {
    if let Some(key) = state.selected_server_key.get_untracked() {
        run_on_machine(state, &key, vm_id, action);
    }
}

fn action_of(key: Key, modifiers: KeyModifiers) -> Option<VmAction> {
    match key {
        Key::Return if modifiers.contains(KeyModifiers::ALT) => Some(VmAction::Settings),
        Key::Return if modifiers == KeyModifiers::NONE => Some(VmAction::Connect),
        Key::Delete => Some(VmAction::Delete),
        Key::F2 => Some(VmAction::Rename),
        _ => None,
    }
}

fn fill(scope: &AppScope, item: &ListBoxItem, vm: &VmSummary, layout: &Layout) -> Result<()> {
    item.set_automation_properties_name(format!("{}, {}", vm.name, vm.state_label()))?;
    let row = Grid::new()?;
    row.set_column_definitions(layout.tracks().as_str())?;
    for (index, (column, _)) in layout.0.iter().enumerate() {
        let text = TextBlock::new()?;
        let value = column.text(vm);
        text.set_text(&value)?;
        text.set_font_size(12.5)?;
        text.set_vertical_alignment(VerticalAlignment::Center)?;
        text.set_text_trimming("CharacterEllipsis")?;
        text.set_margin(Thickness::new(0.0, 0.0, 8.0, 0.0))?;
        if *column == VmColumn::Status && !value.is_empty() {
            // It is long when something is wrong.
            ToolTip::set_tip(&text, &value)?;
        }
        let place = track(index);
        match column {
            VmColumn::Name => {
                let icon = icons::icon_el(icons::VM, 14.0, Some(state_color(vm))).build(scope)?;
                DockPanel::set_dock(&icon, Dock::Left)?;
                let cell = DockPanel::new()?;
                text.set_margin(Thickness::symmetric(6.0, 0.0))?;
                cell.children()?.add(icon)?;
                cell.children()?.add(text)?;
                Grid::set_column(&cell, place)?;
                row.children()?.add(cell)?;
            }
            _ => {
                if *column == VmColumn::State {
                    text.set_foreground(state_color(vm))?;
                }
                Grid::set_column(&text, place)?;
                row.children()?.add(text)?;
            }
        }
    }
    item.set_content(&row)
}

fn state_color(vm: &VmSummary) -> Color {
    match vm.state {
        _ if vm.is_critical() => theme::DANGER,
        VmState::Running => theme::SUCCESS,
        VmState::Off | VmState::Unknown => theme::MUTED,
        VmState::Saved | VmState::FastSaved | VmState::Hibernated => theme::ACCENT,
        _ => theme::WARNING,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn columns_come_from_the_preferences_in_their_order() {
        let keys = |keys: &[&str]| keys.iter().map(|key| (*key).to_owned()).collect::<Vec<_>>();
        assert_eq!(VmColumn::from_keys(&[]), VmColumn::DEFAULT);
        assert_eq!(
            VmColumn::from_keys(&keys(&["State", "Name", "Gone", "State"])),
            [VmColumn::State, VmColumn::Name]
        );
        assert_eq!(
            VmColumn::from_keys(&keys(&["Uptime"])),
            [VmColumn::Name, VmColumn::Uptime]
        );
        for column in VmColumn::ALL {
            assert_eq!(VmColumn::from_key(column.key()), Some(column));
        }
    }

    #[test]
    fn a_machine_that_is_off_uses_nothing() {
        let mut vm = VmSummary {
            state: VmState::Running,
            cpu_usage: 3,
            uptime: Duration::from_secs(61),
            ..VmSummary::default()
        };
        assert_eq!(VmColumn::CpuUsage.text(&vm), "3%");
        assert_eq!(VmColumn::Uptime.text(&vm), "00:01:01");
        vm.state = VmState::Off;
        assert_eq!(VmColumn::CpuUsage.text(&vm), "");
        assert_eq!(VmColumn::Uptime.text(&vm), "");
    }

    #[test]
    fn versions_are_compared_as_numbers() {
        let vm = |version: &str| VmSummary {
            configuration_version: version.to_owned(),
            ..VmSummary::default()
        };
        let column = VmColumn::ConfigurationVersion;
        assert_eq!(column.compare(&vm("9.0"), &vm("10.0")), Ordering::Less);
    }

    #[test]
    fn resized_columns_keep_the_width_of_the_whole() {
        let layout = Layout(vec![(VmColumn::Name, 2000), (VmColumn::State, 1000)]);
        let tracks: GridTracks = "150*,450*".parse().expect("tracks");
        let widths = layout.resized(&tracks);
        assert_eq!(widths["Name"], 750);
        assert_eq!(widths["State"], 2250);
        assert_eq!(
            Layout::new(&[VmColumn::State, VmColumn::Uptime], &widths).tracks(),
            "2250*,1000*"
        );
    }
}
