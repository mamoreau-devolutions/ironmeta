//! File and folder browser of a host. It works over WMI, so that a remote host is browsed just like the local one.

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::format::format_bytes;
use hvmanager_core::{HostDrive, HostFile, HyperVClient, host_file_name, host_join, host_parent_folder};
use rustolonia::{
    AutomationProperties, Border, Button, Dock, DockPanel, Grid, HorizontalAlignment, ListBox, ListBoxItem,
    Orientation, Result, StackPanel, TextBlock, TextBox, Thickness, VerticalAlignment, Window,
};

use crate::backend::{ClientFuture, Lane};
use crate::icons;
use crate::state::AppState;
use crate::theme;

/// What a path is picked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Folder,
    /// An existing file with one of these extensions, or any file when there are none.
    Open(&'static [&'static str]),
    /// A file to create, with this extension.
    Save(&'static str),
}

pub const VHD_FILES: PathKind = PathKind::Open(&["vhdx", "vhd", "avhdx", "avhd", "vhds"]);
pub const ISO_FILES: PathKind = PathKind::Open(&["iso"]);
pub const FLOPPY_FILES: PathKind = PathKind::Open(&["vfd"]);

impl PathKind {
    const fn title(self) -> &'static str {
        match self {
            Self::Folder => "Select Folder",
            Self::Open(_) => "Open File",
            Self::Save(_) => "Save File",
        }
    }

    const fn accept_label(self) -> &'static str {
        match self {
            Self::Folder => "Select Folder",
            Self::Open(_) => "Open",
            Self::Save(_) => "Save",
        }
    }

    const fn extensions(&self) -> &[&'static str] {
        match self {
            Self::Folder => &[],
            Self::Open(extensions) => extensions,
            Self::Save(extension) => std::slice::from_ref(extension),
        }
    }
}

/// What the list shows: the drives, or a folder.
#[derive(Default)]
struct Listing {
    /// Empty for the list of drives.
    folder: String,
    entries: Vec<HostFile>,
}

type Picked = Box<dyn FnOnce(String)>;

/// The host to browse.
#[derive(Clone)]
pub struct HostPlace {
    pub server_key: String,
    /// Another host, which is reached with the account of the server.
    pub other_host: Option<String>,
}

impl HostPlace {
    fn read<T, W>(
        &self,
        state: &AppState,
        label: impl Into<String>,
        work: W,
        done: impl FnOnce(hvmanager_core::Result<T>) + 'static,
    ) where
        T: Send + 'static,
        W: for<'a> FnOnce(&'a mut HyperVClient) -> ClientFuture<'a, T> + Send + 'static,
    {
        let other = self.other_host.clone();
        state.run(
            &self.server_key,
            Lane::Shared,
            label,
            move |client| {
                Box::pin(async move {
                    let Some(other) = other else {
                        return work(client).await;
                    };
                    let mut other = client.connect_other(&other).await?;
                    let result = work(&mut other).await;
                    let _ = other.close().await;
                    result
                })
            },
            move |_, result| done(result),
        );
    }
}

struct Browser {
    state: AppState,
    place: HostPlace,
    kind: PathKind,
    window: Window,
    listing: RefCell<Listing>,
    list: ListBox,
    location: TextBox,
    name: TextBox,
    message: TextBlock,
    picked: RefCell<Option<Picked>>,
}

/// Let the user pick a path of the host. `current` is where to start.
pub fn open_host_browser(
    state: &AppState,
    place: HostPlace,
    kind: PathKind,
    current: &str,
    picked: impl FnOnce(String) + 'static,
) -> Result<()> {
    let scope = state.scope.clone();
    let window = Window::new()?;
    theme::apply_app_icon(&window);
    window.set_title(kind.title())?;
    window.set_width(640.0)?;
    window.set_height(500.0)?;

    let up = button("Up")?;
    let go = button("Go")?;
    let drives = button("Drives")?;
    let top_tools = StackPanel::new()?;
    top_tools.set_orientation(Orientation::Horizontal)?;
    top_tools.set_spacing(6.0)?;
    top_tools.set_margin(Thickness::new(8.0, 0.0, 0.0, 0.0))?;
    for tool in [&go, &up, &drives] {
        top_tools.children()?.add(tool)?;
    }
    DockPanel::set_dock(&top_tools, Dock::Right)?;
    let location = TextBox::new()?;
    let top = DockPanel::new()?;
    top.set_margin(Thickness::uniform(12.0))?;
    top.children()?.add(&top_tools)?;
    top.children()?.add(&location)?;
    DockPanel::set_dock(&top, Dock::Top)?;

    let accept = button(kind.accept_label())?;
    accept.classes()?.add("primary")?;
    let cancel = button("Cancel")?;
    let bottom_tools = StackPanel::new()?;
    bottom_tools.set_orientation(Orientation::Horizontal)?;
    bottom_tools.set_horizontal_alignment(HorizontalAlignment::Right)?;
    bottom_tools.set_spacing(8.0)?;
    bottom_tools.children()?.add(&accept)?;
    bottom_tools.children()?.add(&cancel)?;
    DockPanel::set_dock(&bottom_tools, Dock::Right)?;
    let name = TextBox::new()?;
    name.set_margin(Thickness::new(0.0, 0.0, 8.0, 0.0))?;
    name.set_placeholder_text("File name")?;
    name.set_visible(kind != PathKind::Folder)?;
    let message = TextBlock::new()?;
    message.classes()?.add("muted")?;
    message.set_vertical_alignment(VerticalAlignment::Center)?;
    DockPanel::set_dock(&message, Dock::Top)?;
    let bottom = DockPanel::new()?;
    bottom.set_margin(Thickness::uniform(12.0))?;
    bottom.children()?.add(&message)?;
    bottom.children()?.add(&bottom_tools)?;
    bottom.children()?.add(&name)?;
    let bottom_border = Border::new()?;
    bottom_border.classes()?.add("status-bar")?;
    bottom_border.set_child(&bottom)?;
    DockPanel::set_dock(&bottom_border, Dock::Bottom)?;

    let list = ListBox::new()?;
    let root = DockPanel::new()?;
    root.children()?.add(&top)?;
    root.children()?.add(&bottom_border)?;
    root.children()?.add(&list)?;
    window.set_content(&root)?;

    let browser = Rc::new(Browser {
        state: state.clone(),
        place,
        kind,
        window: window.clone(),
        listing: RefCell::default(),
        list,
        location,
        name,
        message,
        picked: RefCell::new(Some(Box::new(picked))),
    });

    let this = Rc::clone(&browser);
    go.on_click(&scope, move |()| {
        let folder = this.location.text().ok().flatten().unwrap_or_default();
        this.show(folder.trim());
    })?;
    let this = Rc::clone(&browser);
    up.on_click(&scope, move |()| {
        let parent = host_parent_folder(&this.listing.borrow().folder)
            .unwrap_or_default()
            .to_owned();
        this.show(&parent);
    })?;
    let this = Rc::clone(&browser);
    drives.on_click(&scope, move |()| this.show(""))?;
    let this = Rc::clone(&browser);
    browser.list.on_selection_changed(&scope, move |_| {
        if let Some(entry) = this.selected().filter(|entry| !entry.is_folder) {
            let _ = this.name.set_text(entry.name());
        }
    })?;
    let this = Rc::clone(&browser);
    browser.list.on_double_tapped(&scope, move |_| match this.selected() {
        Some(entry) if entry.is_folder => this.show(&entry.path),
        Some(_) => this.accept(),
        None => {}
    })?;
    let this = Rc::clone(&browser);
    accept.on_click(&scope, move |()| this.accept())?;
    let this = Rc::clone(&browser);
    cancel.on_click(&scope, move |()| {
        let _ = this.window.close();
    })?;

    let current = current.trim();
    let start = match kind {
        PathKind::Folder => current,
        PathKind::Open(_) | PathKind::Save(_) => {
            if !current.is_empty() {
                browser.name.set_text(host_file_name(current))?;
            }
            host_parent_folder(current).unwrap_or_default()
        }
    };
    scope.mount(window)?;
    browser.show(start);
    Ok(())
}

impl Browser {
    /// Show a folder, or the drives when it is empty.
    fn show(self: &Rc<Self>, folder: &str) {
        let _ = self.message.set_text("Loading…");
        let this = Rc::clone(self);
        let folder = folder.to_owned();
        if folder.is_empty() {
            self.place.read(
                &self.state,
                "Reading the drives…",
                |client| Box::pin(client.list_drives()),
                move |result| this.loaded(folder, result.map(|drives| drives.iter().map(drive_entry).collect())),
            );
            return;
        }
        let (kind, path) = (self.kind, folder.clone());
        self.place.read(
            &self.state,
            format!("Reading {folder}…"),
            move |client| {
                Box::pin(async move {
                    let mut entries = client.list_folder(&path, kind.extensions()).await?;
                    if kind == PathKind::Folder {
                        entries.retain(|entry| entry.is_folder);
                    }
                    Ok(entries)
                })
            },
            move |result| this.loaded(folder, result),
        );
    }

    fn loaded(&self, folder: String, result: hvmanager_core::Result<Vec<HostFile>>) {
        let entries = match result {
            Ok(entries) => entries,
            Err(err) => {
                let _ = self.message.set_text(err.to_string());
                return;
            }
        };
        let _ = self.location.set_text(&folder);
        let _ = self.message.set_text(format!("{} items", entries.len()));
        *self.listing.borrow_mut() = Listing { folder, entries };
        let _ = self.draw();
    }

    fn draw(&self) -> Result<()> {
        let items = self.list.items()?;
        items.clear()?;
        for entry in &self.listing.borrow().entries {
            let row = Grid::new()?;
            row.set_column_definitions("26,*,90,150")?;
            let icon = if entry.is_folder { icons::FOLDER } else { icons::FILE };
            let icon = icons::icon_el(icon, 13.0, Some(theme::MUTED)).build(&self.state.scope)?;
            icon.set_horizontal_alignment(HorizontalAlignment::Left)?;
            row.children()?.add(icon)?;
            let size = if entry.is_folder {
                String::new()
            } else {
                format_bytes(entry.size_bytes)
            };
            let details = [(entry.name().to_owned(), 1), (size, 2), (entry.modified.clone(), 3)];
            for (text, column) in details {
                let block = TextBlock::new()?;
                block.set_text(text)?;
                block.set_text_trimming("CharacterEllipsis")?;
                block.set_margin(Thickness::new(0.0, 0.0, 10.0, 0.0))?;
                Grid::set_column(&block, column)?;
                row.children()?.add(block)?;
            }
            let item = ListBoxItem::new()?;
            AutomationProperties::set_name(&item, entry.name())?;
            item.set_padding(Thickness::symmetric(8.0, 3.0))?;
            item.set_content(&row)?;
            items.add(item)?;
        }
        Ok(())
    }

    fn selected(&self) -> Option<HostFile> {
        let index = usize::try_from(self.list.selected_index().ok()?).ok()?;
        self.listing.borrow().entries.get(index).cloned()
    }

    fn accept(self: &Rc<Self>) {
        let selected = self.selected();
        let path = match self.kind {
            PathKind::Folder => selected.map_or_else(|| self.listing.borrow().folder.clone(), |entry| entry.path),
            PathKind::Open(_) | PathKind::Save(_) => {
                let name = self.name.text().ok().flatten().unwrap_or_default();
                let name = name.trim();
                if name.is_empty() {
                    // The button opens the selected folder when no file is named.
                    if let Some(folder) = selected.filter(|entry| entry.is_folder) {
                        self.show(&folder.path);
                    }
                    return;
                }
                if name.contains(['\\', '/']) {
                    name.to_owned()
                } else if self.listing.borrow().folder.is_empty() {
                    let _ = self.message.set_text("Open a folder first.");
                    return;
                } else {
                    host_join(&self.listing.borrow().folder, &with_extension(name, self.kind))
                }
            }
        };
        if path.is_empty() {
            let _ = self.message.set_text("Select a folder.");
            return;
        }
        let picked = self.picked.borrow_mut().take();
        if let Some(picked) = picked {
            picked(path);
        }
        let _ = self.window.close();
    }
}

fn drive_entry(drive: &HostDrive) -> HostFile {
    HostFile {
        path: format!("{}\\", drive.name),
        is_folder: true,
        size_bytes: drive.size_bytes,
        // The last column says how much room there is.
        modified: format!("{} free", format_bytes(drive.free_bytes)),
    }
}

/// Files to create get the extension they need when the user typed none.
fn with_extension(name: &str, kind: PathKind) -> String {
    match kind {
        PathKind::Save(extension) if !name.to_lowercase().ends_with(&format!(".{extension}")) => {
            format!("{name}.{extension}")
        }
        _ => name.to_owned(),
    }
}

fn button(label: &str) -> Result<Button> {
    let button = Button::new()?;
    button.set_content(label)?;
    Ok(button)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_files_get_their_extension() {
        assert_eq!(with_extension("disk", PathKind::Save("vhdx")), "disk.vhdx");
        assert_eq!(with_extension("disk.VHDX", PathKind::Save("vhdx")), "disk.VHDX");
        assert_eq!(with_extension("disk", ISO_FILES), "disk");
    }
}
