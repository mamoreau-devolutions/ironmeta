//! Quick Create: a virtual machine from the gallery, an installation image or a virtual hard disk, on one page.

use hvmanager_core::format::format_bytes;
use hvmanager_core::{
    DEFAULT_SWITCH, Follower, Gallery, GalleryImage, HyperVClient, QuickCreateSpec, SecureBootSetup, VirtualSwitchType,
    VmSettingsHost,
};
use rustolonia::{
    AutomationProperties, Dock, DockPanel, Image, Orientation, RadioButton, Result, StackPanel, TextBlock, TextWrapping,
};

use super::browse::PathKind;
use super::form::{Dialog, Form, Page, open_dialog};
use super::{open_switch_manager_dialog, open_vm_settings_dialog};
use crate::backend::Lane;
use crate::console;
use crate::state::AppState;

const SOURCES: PathKind = PathKind::Open(&["iso", "vhdx", "vhd"]);
/// The template for systems whose loader Microsoft signed for others, such as Linux distributions.
const OTHER_SYSTEMS_TEMPLATE: &str = "272E7447-90A4-4563-A4B9-8E4AB00526CE";
const MAX_NAME_LENGTH: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guest {
    Windows,
    /// Secure Boot with the certificate for other systems.
    Linux,
    Unsigned,
}

/// What a virtual machine is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Gallery,
    File,
}

/// How far the gallery is read.
enum GalleryState {
    /// The server is another computer.
    Missing,
    Loading,
    Ready(Gallery),
    Failed(String),
}

struct QuickDraft {
    host: VmSettingsHost,
    name: String,
    origin: Origin,
    gallery: GalleryState,
    /// Position of an image in the gallery.
    image: usize,
    source: String,
    guest: Guest,
    switch: Option<String>,
    shows_more: bool,
    generation: u8,
    memory_mb: u64,
    processors: u32,
    disk_size_gb: u64,
}

impl QuickDraft {
    fn new(host: VmSettingsHost, has_gallery: bool) -> Self {
        let switches = &host.switches;
        let switch = switches
            .iter()
            .find(|switch| switch.id.eq_ignore_ascii_case(DEFAULT_SWITCH))
            .or_else(|| {
                let mut switches = switches.iter();
                switches.find(|switch| switch.switch_type == VirtualSwitchType::External)
            })
            .or(switches.first())
            .map(|switch| switch.id.clone());
        let (smallest, largest) = host.memory_range_mb;
        Self {
            name: "New Virtual Machine".to_owned(),
            origin: if has_gallery { Origin::Gallery } else { Origin::File },
            gallery: if has_gallery {
                GalleryState::Loading
            } else {
                GalleryState::Missing
            },
            image: 0,
            source: String::new(),
            guest: Guest::Windows,
            switch,
            shows_more: false,
            generation: 2,
            memory_mb: 4096.clamp(smallest, largest.max(smallest)),
            processors: (host.logical_processors / 2).max(1),
            disk_size_gb: 127,
            host,
        }
    }

    fn spec(&self) -> QuickCreateSpec {
        QuickCreateSpec {
            name: self.name.trim().to_owned(),
            generation: self.generation,
            processors: Some(self.processors),
            startup_memory_mb: self.memory_mb,
            switch_id: self.switch.clone(),
            source: self.source.trim().to_owned(),
            disk_size_gb: self.disk_size_gb,
            secure_boot: match self.guest {
                Guest::Windows => SecureBootSetup::Default,
                Guest::Linux => SecureBootSetup::Template(OTHER_SYSTEMS_TEMPLATE.to_owned()),
                Guest::Unsigned => SecureBootSetup::Off,
            },
            ..QuickCreateSpec::default()
        }
    }

    /// The image that is chosen, when it is one of the gallery.
    fn gallery_image(&self) -> Option<&GalleryImage> {
        match &self.gallery {
            GalleryState::Ready(gallery) if self.origin == Origin::Gallery => gallery.images.get(self.image),
            _ => None,
        }
    }
}

/// Read what the host offers, then open the dialog.
pub fn open_quick_create_dialog(state: &AppState, server_key: &str) -> Result<()> {
    let key = server_key.to_owned();
    state.run(
        server_key,
        Lane::Shared,
        "Reading what the server offers…",
        |client| Box::pin(async move { client.vm_settings_host().await }),
        move |state, result| match result {
            Ok(host) => {
                if let Err(err) = show(state, &key, host) {
                    state.report_error(err.to_string());
                }
            }
            Err(err) => state.report_error(err.to_string()),
        },
    );
    Ok(())
}

fn show(state: &AppState, server_key: &str, host: VmSettingsHost) -> Result<()> {
    let has_gallery = state.server(server_key).is_some_and(|server| server.config.is_local());
    let dialog = Dialog {
        title: format!("Quick Create — {}", host.name),
        size: (680.0, 720.0),
        accept: "Create Virtual Machine",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Quick Create", render).checked(problem)],
        submit: create,
    };
    let form = open_dialog(state, server_key, dialog, QuickDraft::new(host, has_gallery))?;
    if has_gallery {
        read_gallery(&form);
    }
    Ok(())
}

fn read_gallery(form: &Form<QuickDraft>) {
    let dialog = form.clone();
    form.state.run(
        &form.server_key,
        Lane::Dedicated,
        "Reading the gallery…",
        |client| Box::pin(async move { client.gallery().await }),
        move |_, result| {
            let mut draft = dialog.draft_mut();
            draft.gallery = match result {
                Ok(gallery) => GalleryState::Ready(gallery),
                Err(err) => GalleryState::Failed(err.to_string()),
            };
            let is_shown = draft.origin == Origin::Gallery;
            drop(draft);
            // Drawing the page again would take the keyboard from a field.
            if is_shown {
                dialog.redraw();
            }
        },
    );
}

fn problem(draft: &QuickDraft) -> Option<String> {
    let source = draft.source.trim().to_ascii_lowercase();
    let problem = if draft.name.trim().is_empty() {
        "Enter the name of the virtual machine."
    } else if draft.name.trim().chars().count() > MAX_NAME_LENGTH {
        "The name is too long."
    } else if draft.origin == Origin::Gallery && draft.gallery_image().is_none() {
        "Choose an image of the gallery, or a file of the server."
    } else if draft.origin == Origin::File
        && !source.is_empty()
        && ![".iso", ".vhdx", ".vhd"].iter().any(|end| source.ends_with(end))
    {
        "The installation source is an image (.iso) or a virtual hard disk (.vhdx, .vhd)."
    } else {
        return None;
    };
    Some(problem.to_owned())
}

fn render(form: &Form<QuickDraft>) -> Result<()> {
    let (name, origin, has_gallery, shows_more) = {
        let draft = form.draft();
        let has_gallery = !matches!(draft.gallery, GalleryState::Missing);
        (draft.name.clone(), draft.origin, has_gallery, draft.shows_more)
    };
    form.title("Quick Create")?;
    form.text("Name:", &name, |draft, value| draft.name = value)?;
    if has_gallery {
        form.choices(
            &[
                (Origin::Gallery, "From the gallery"),
                (Origin::File, "From a file of this computer"),
            ],
            &origin,
            |draft, value| draft.origin = value,
        )?;
    }
    match origin {
        Origin::Gallery => gallery(form)?,
        Origin::File => file(form)?,
    }
    network(form)?;
    form.toggle("More options", shows_more, |draft, value| draft.shows_more = value)?;
    if shows_more {
        more_options(form)?;
    }
    Ok(())
}

fn gallery(form: &Form<QuickDraft>) -> Result<()> {
    form.heading("Gallery")?;
    let (images, chosen, free_bytes, problems) = {
        let draft = form.draft();
        match &draft.gallery {
            GalleryState::Ready(gallery) => (
                gallery.images.clone(),
                draft.image,
                gallery.free_bytes,
                gallery.problems.clone(),
            ),
            GalleryState::Failed(problem) => (Vec::new(), 0, None, vec![problem.clone()]),
            GalleryState::Loading | GalleryState::Missing => return form.note("Reading the gallery…"),
        }
    };
    for (index, image) in images.iter().enumerate() {
        form.add(image_row(form, index, image, index == chosen)?)?;
    }
    if images.is_empty() {
        form.note("The gallery has no image for this computer.")?;
    }
    for problem in problems {
        form.warning(&problem)?;
    }
    if images.is_empty() {
        return form.buttons(vec![(
            "Read Again",
            Box::new(|form| {
                form.change(|draft| draft.gallery = GalleryState::Loading);
                read_gallery(form);
            }),
        )]);
    }
    match images.get(chosen) {
        Some(image) => image_facts(form, image, free_bytes),
        None => Ok(()),
    }
}

/// A choice with the picture of its publisher.
fn image_row(form: &Form<QuickDraft>, index: usize, image: &GalleryImage, is_chosen: bool) -> Result<DockPanel> {
    let row = DockPanel::new()?;
    if let Some(picture) = &image.picture {
        let view = Image::new()?;
        view.set_source(picture.local_path().display().to_string())?;
        view.set_width(32.0)?;
        view.set_height(32.0)?;
        DockPanel::set_dock(&view, Dock::Right)?;
        row.children()?.add(view)?;
    }
    let texts = StackPanel::new()?;
    texts.set_orientation(Orientation::Vertical)?;
    for (text, class) in [(&image.name, None), (&image.publisher, Some("muted"))] {
        let block = TextBlock::new()?;
        block.set_text(text)?;
        block.set_text_wrapping(TextWrapping::Wrap)?;
        if let Some(class) = class {
            block.classes()?.add(class)?;
        }
        texts.children()?.add(block)?;
    }
    let choice = RadioButton::new()?;
    choice.set_enabled(form.is_editable())?;
    choice.set_checked(Some(is_chosen))?;
    choice.set_content(&texts)?;
    AutomationProperties::set_name(&choice, &image.name)?;
    let form = form.clone();
    choice.on_click(&form.scope().clone(), move |()| {
        form.change(|draft| draft.image = index)
    })?;
    row.children()?.add(choice)?;
    Ok(row)
}

fn image_facts(form: &Form<QuickDraft>, image: &GalleryImage, free_bytes: Option<u64>) -> Result<()> {
    form.heading(&image.name)?;
    form.paragraph(image.description.trim())?;
    // The date without the time.
    let updated = image.updated.split('T').next().unwrap_or_default();
    let size = format_bytes(image.disk.size_bytes);
    let facts = [
        ("Version", image.version.as_str()),
        ("Language", &image.locale),
        ("Updated", updated),
    ];
    let details = image
        .details
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()));
    for (name, value) in facts.into_iter().chain(details) {
        if !value.is_empty() {
            form.fact(name, value)?;
        }
    }
    if image.disk.size_bytes > 0 {
        form.fact("Download", &size)?;
    }
    if let Some(free) = free_bytes
        && free < image.needed_bytes()
    {
        form.warning(&format!(
            "It needs about {}, and the drive of the virtual hard disks has {} left.",
            format_bytes(image.needed_bytes()),
            format_bytes(free)
        ))?;
    }
    form.note(
        "The download stays in the folder for temporary files: the next virtual machine of this image needs no other.",
    )
}

fn file(form: &Form<QuickDraft>) -> Result<()> {
    let (source, guest, generation) = {
        let draft = form.draft();
        (draft.source.clone(), draft.guest, draft.generation)
    };
    form.path("Installation source:", &source, SOURCES, |draft, value| {
        draft.source = value
    })?;
    form.note("An image to install from (.iso), or a virtual hard disk that holds a system (.vhdx, .vhd): it is copied, and stays as it is.")?;
    if generation == 2 {
        form.heading("Operating system")?;
        form.choices(
            &[
                (Guest::Windows, "Windows: Secure Boot for Windows"),
                (Guest::Linux, "Linux or another signed system: Secure Boot for them"),
                (Guest::Unsigned, "A system that is not signed: no Secure Boot"),
            ],
            &guest,
            |draft, value| draft.guest = value,
        )?;
    }
    Ok(())
}

fn network(form: &Form<QuickDraft>) -> Result<()> {
    let (switches, current) = {
        let draft = form.draft();
        (draft.host.switches.clone(), draft.switch.clone())
    };
    form.heading("Network")?;
    if switches.is_empty() {
        form.note("The server has no virtual switch: the virtual machine would have no network.")?;
        return form.buttons(vec![
            (
                "Virtual Switch Manager…",
                Box::new(|form| open_switch_manager_dialog(&form.state, form.server_key.to_string())),
            ),
            (
                "Look Again",
                Box::new(|form| {
                    form.load(
                        "Reading what the server offers…",
                        |client| Box::pin(async move { client.vm_settings_host().await }),
                        |form, host| {
                            form.change(|draft| {
                                let switch = QuickDraft::new(host.clone(), false).switch;
                                draft.host = host;
                                draft.switch = switch;
                            });
                        },
                    );
                }),
            ),
        ]);
    }
    let mut names = vec!["Not connected".to_owned()];
    names.extend(switches.iter().map(|switch| switch.name.clone()));
    let selected = switches
        .iter()
        .position(|switch| Some(&switch.id) == current.as_ref())
        .map_or(0, |index| index + 1);
    form.select("Virtual switch:", &names, Some(selected), move |form, index| {
        let switch = index.checked_sub(1).and_then(|index| switches.get(index));
        form.draft_mut().switch = switch.map(|switch| switch.id.clone());
    })?;
    Ok(())
}

fn more_options(form: &Form<QuickDraft>) -> Result<()> {
    let (is_file, generation, memory, range, processors, most_processors, disk) = {
        let draft = form.draft();
        (
            draft.origin == Origin::File,
            draft.generation,
            draft.memory_mb,
            draft.host.memory_range_mb,
            draft.processors,
            draft.host.logical_processors.max(1),
            draft.disk_size_gb,
        )
    };
    if is_file {
        form.choices(
            &[(2, "Generation 2"), (1, "Generation 1")],
            &generation,
            |draft, value| {
                draft.generation = value;
            },
        )?;
    }
    form.number("Memory at startup (MB):", memory, range.0..=range.1, |draft, value| {
        draft.memory_mb = value;
    })?;
    form.number(
        "Virtual processors:",
        u64::from(processors),
        1..=u64::from(most_processors),
        |draft, value| draft.processors = u32::try_from(value).unwrap_or(1),
    )?;
    if is_file {
        form.number("Size of a new disk (GB):", disk, 1..=64 * 1024, |draft, value| {
            draft.disk_size_gb = value;
        })?;
    }
    Ok(())
}

/// A virtual machine that was just created.
struct Created {
    id: String,
    name: String,
}

fn show_created(form: &Form<QuickDraft>, created: Created) -> Result<()> {
    let dialog = Dialog {
        title: "Quick Create".to_owned(),
        size: (560.0, 280.0),
        accept: "Close",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Created", created_page)],
        submit: Form::close,
    };
    open_dialog(&form.state, &form.server_key, dialog, created)?;
    Ok(())
}

fn created_page(form: &Form<Created>) -> Result<()> {
    let name = form.draft().name.clone();
    form.title("The virtual machine is created")?;
    form.paragraph(&format!(
        "{name} is ready. Connect to it to start it, and to set up its operating system."
    ))?;
    form.buttons(vec![
        (
            "Connect…",
            Box::new(|form| {
                let id = form.draft().id.clone();
                let shown = console::open(&form.state, &form.server_key, &id, console::Opening::default());
                form.state.report_failure(shown);
                form.close();
            }),
        ),
        (
            "Edit Settings…",
            Box::new(|form| {
                let id = form.draft().id.clone();
                open_vm_settings_dialog(&form.state, form.server_key.to_string(), id);
                form.close();
            }),
        ),
    ])
}

async fn make(
    client: &mut HyperVClient,
    image: Option<GalleryImage>,
    spec: QuickCreateSpec,
    follower: Follower,
) -> hvmanager_core::Result<String> {
    match image {
        Some(image) => client.create_from_gallery(&image, &spec, &follower).await,
        None => client.quick_create_vm(&spec).await,
    }
}

fn create(form: &Form<QuickDraft>) {
    let (spec, image) = {
        let draft = form.draft();
        (draft.spec(), draft.gallery_image().cloned())
    };
    form.submit_followed(
        format!("Creating {}…", spec.name),
        move |client, follower| Box::pin(make(client, image, spec, follower)),
        |form, created| {
            // The failure is shown already.
            let Ok(id) = created else { return };
            form.state.select_vms(vec![id.clone()]);
            let name = form.draft().name.trim().to_owned();
            form.state.status_text.set(format!("Created {name}."));
            if let Err(err) = show_created(form, Created { id, name }) {
                form.state.report_error(err.to_string());
            }
            form.close();
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use hvmanager_core::VirtualSwitchInfo;

    #[test]
    fn the_default_switch_is_chosen_first() {
        let switch = |id: &str, switch_type| VirtualSwitchInfo {
            id: id.to_owned(),
            switch_type,
            ..Default::default()
        };
        let mut host = VmSettingsHost {
            memory_range_mb: (32, 65536),
            switches: vec![
                switch("a", VirtualSwitchType::Internal),
                switch("b", VirtualSwitchType::External),
            ],
            ..Default::default()
        };
        assert_eq!(QuickDraft::new(host.clone(), false).switch.as_deref(), Some("b"));
        host.switches.push(switch(
            &DEFAULT_SWITCH.to_ascii_lowercase(),
            VirtualSwitchType::Internal,
        ));
        let draft = QuickDraft::new(host, false);
        assert_eq!(draft.switch, Some(DEFAULT_SWITCH.to_ascii_lowercase()));
    }

    #[test]
    fn the_gallery_needs_an_image() {
        let host = VmSettingsHost {
            memory_range_mb: (32, 65536),
            ..Default::default()
        };
        let mut draft = QuickDraft::new(host, true);
        assert!(problem(&draft).is_some());
        draft.gallery = GalleryState::Ready(Gallery {
            images: vec![GalleryImage::default()],
            ..Gallery::default()
        });
        assert!(problem(&draft).is_none() && draft.gallery_image().is_some());
        draft.origin = Origin::File;
        assert!(problem(&draft).is_none() && draft.gallery_image().is_none());
    }
}
