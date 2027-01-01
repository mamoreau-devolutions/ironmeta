//! New Virtual Hard Disk Wizard.

use std::rc::Rc;

use hvmanager_core::format::format_bytes;
use hvmanager_core::{NewVhdContent, NewVhdSpec, PhysicalDisk, VhdFormat, VhdType, host_join};
use rustolonia::Result;

use super::browse::{PathKind, VHD_FILES};
use super::form::{Dialog, Form, Page, open_dialog};
use crate::backend::Lane;
use crate::state::AppState;

const GB: u64 = 1024 * 1024 * 1024;

/// What the disk is made for, which limits its format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewDiskUse {
    Any,
    HardDrive,
    SharedDrive,
}

impl NewDiskUse {
    const fn accepts(self, format: VhdFormat) -> bool {
        match self {
            Self::Any => true,
            Self::HardDrive => !matches!(format, VhdFormat::Vhds),
            Self::SharedDrive => !matches!(format, VhdFormat::Vhd),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    Blank,
    PhysicalDisk,
    VirtualDisk,
}

struct NewVhdDraft {
    using: NewDiskUse,
    format: VhdFormat,
    disk_type: VhdType,
    name: String,
    folder: String,
    content: Content,
    size_gb: u64,
    /// The disks of the host, once they are read.
    disks: Option<Vec<PhysicalDisk>>,
    physical_disk: String,
    source_path: String,
    parent_path: String,
    created: Rc<dyn Fn(String)>,
}

impl NewVhdDraft {
    fn path(&self) -> String {
        host_join(self.folder.trim(), self.name.trim())
    }

    /// Whether the disk can be a differencing one.
    fn can_differ(&self) -> bool {
        self.format != VhdFormat::Vhds && self.using != NewDiskUse::SharedDrive
    }

    /// Keep the extension that the format asks for.
    fn set_format(&mut self, format: VhdFormat) {
        self.name = with_extension(&self.name, format);
        self.format = format;
        if !self.can_differ() && self.disk_type == VhdType::Differencing {
            self.disk_type = VhdType::Dynamic;
        }
        self.size_gb = self.size_gb.min(format.max_size_gb());
    }

    fn spec(&self) -> NewVhdSpec {
        let content = match (self.disk_type, self.content) {
            (VhdType::Differencing, _) => NewVhdContent::Differences {
                parent_path: self.parent_path.trim().to_owned(),
            },
            (_, Content::Blank) => NewVhdContent::Blank {
                size_bytes: self.size_gb * GB,
            },
            (_, Content::PhysicalDisk) => NewVhdContent::Copy {
                source_path: self.physical_disk.clone(),
            },
            (_, Content::VirtualDisk) => NewVhdContent::Copy {
                source_path: self.source_path.trim().to_owned(),
            },
        };
        NewVhdSpec {
            path: self.path(),
            format: self.format,
            disk_type: self.disk_type,
            content,
        }
    }
}

/// The name with the extension of a format in place of the one of another format.
pub(super) fn with_extension(name: &str, format: VhdFormat) -> String {
    let name = name.trim();
    let stem = match name.rsplit_once('.') {
        Some((stem, extension))
            if VhdFormat::ALL
                .iter()
                .any(|format| extension.eq_ignore_ascii_case(format.extension())) =>
        {
            stem
        }
        _ => name,
    };
    if stem.is_empty() {
        return String::new();
    }
    format!("{stem}.{}", format.extension())
}

/// Open the wizard. `created` gets the path of the new disk.
pub fn open_new_vhd_wizard(
    state: &AppState,
    server_key: &str,
    using: NewDiskUse,
    created: impl Fn(String) + 'static,
) -> Result<()> {
    let format = if using == NewDiskUse::SharedDrive {
        VhdFormat::Vhds
    } else {
        VhdFormat::Vhdx
    };
    let dialog = Dialog {
        title: "New Virtual Hard Disk Wizard".to_owned(),
        size: (820.0, 560.0),
        accept: "Finish",
        is_danger: false,
        finishes_early: true,
        pages: vec![
            Page::new("Disk Format", format_page),
            Page::new("Disk Type", type_page),
            Page::new("Name and Location", location_page).checked(location_problem),
            Page::new("Parent Disk", parent_page)
                .checked(|draft| {
                    let is_missing = draft.parent_path.trim().is_empty();
                    is_missing.then(|| "Enter the path of the parent disk.".to_owned())
                })
                .shown_if(|draft| draft.disk_type == VhdType::Differencing),
            Page::new("Content", content_page)
                .checked(content_problem)
                .shown_if(|draft| draft.disk_type != VhdType::Differencing),
            Page::new("Summary", summary_page),
        ],
        submit: create,
    };
    let draft = NewVhdDraft {
        using,
        format,
        disk_type: VhdType::Dynamic,
        name: with_extension("New Virtual Hard Disk", format),
        folder: String::new(),
        content: Content::Blank,
        size_gb: 127,
        disks: None,
        physical_disk: String::new(),
        source_path: String::new(),
        parent_path: String::new(),
        created: Rc::new(created),
    };
    let form = open_dialog(state, server_key, dialog, draft)?;
    form.load(
        "Reading the settings of the server…",
        |client| Box::pin(async move { client.host_settings().await }),
        |form, settings| {
            form.change(|draft| {
                if draft.folder.is_empty() {
                    draft.folder = settings.default_vhd_path;
                }
            });
        },
    );
    Ok(())
}

pub(super) const fn format_note(format: VhdFormat) -> &'static str {
    match format {
        VhdFormat::Vhd => "Up to 2,040 GB. Older versions of Windows and other hypervisors read it.",
        VhdFormat::Vhdx => {
            "Up to 64 TB. It survives a power failure better and suits disks with large sectors. Needs Windows 8 or Windows Server 2012."
        }
        VhdFormat::Vhds => {
            "For disks that the virtual machines of a guest cluster share. They can be backed up and resized from the server. Needs Windows 10 or Windows Server 2016."
        }
    }
}

pub(super) const fn type_note(disk_type: VhdType) -> &'static str {
    match disk_type {
        VhdType::Fixed => {
            "The file has its full size from the start. Best for applications with much disk activity; it takes longer to create."
        }
        VhdType::Dynamic => "The file is small and grows as data is written. Best for most virtual machines.",
        VhdType::Differencing => {
            "The file only holds the changes to another disk, the parent, which must not change any more."
        }
    }
}

fn format_page(form: &Form<NewVhdDraft>) -> Result<()> {
    let (using, current) = {
        let draft = form.draft();
        (draft.using, draft.format)
    };
    for format in VhdFormat::ALL {
        if using.accepts(format) {
            form.choices(&[(format, format.label())], &current, NewVhdDraft::set_format)?;
            form.note(format_note(format))?;
        }
    }
    Ok(())
}

fn type_page(form: &Form<NewVhdDraft>) -> Result<()> {
    let (can_differ, current) = {
        let draft = form.draft();
        (draft.can_differ(), draft.disk_type)
    };
    for disk_type in [VhdType::Fixed, VhdType::Dynamic, VhdType::Differencing] {
        if disk_type != VhdType::Differencing || can_differ {
            form.choices(&[(disk_type, disk_type.label())], &current, |draft, value| {
                draft.disk_type = value;
            })?;
            form.note(type_note(disk_type))?;
        }
    }
    Ok(())
}

fn location_page(form: &Form<NewVhdDraft>) -> Result<()> {
    let (name, folder) = {
        let draft = form.draft();
        (draft.name.clone(), draft.folder.clone())
    };
    form.text("Name of the file:", &name, |draft, value| draft.name = value)?;
    form.path("Folder:", &folder, PathKind::Folder, |draft, value| {
        draft.folder = value
    })
}

fn location_problem(draft: &NewVhdDraft) -> Option<String> {
    let problem = if draft.name.trim().is_empty() {
        "Enter the name of the file."
    } else if draft.name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        r#"The name of a file cannot have any of \ / : * ? " < > |"#
    } else if draft.folder.trim().is_empty() {
        "Enter the folder of the file."
    } else {
        return extension_problem(draft.name.trim(), draft.format);
    };
    Some(problem.to_owned())
}

pub(super) fn extension_problem(path: &str, format: VhdFormat) -> Option<String> {
    let has_extension = path
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case(format.extension()));
    (!has_extension).then(|| format!("The name must end with .{} for this format.", format.extension()))
}

fn parent_page(form: &Form<NewVhdDraft>) -> Result<()> {
    form.note("The new disk starts with the content of this one, and keeps the changes. The parent must have the same format.")?;
    let parent = form.draft().parent_path.clone();
    form.path("Parent disk:", &parent, VHD_FILES, |draft, value| {
        draft.parent_path = value
    })
}

fn content_page(form: &Form<NewVhdDraft>) -> Result<()> {
    let (content, size_gb, largest, source, disks, physical_disk) = {
        let draft = form.draft();
        (
            draft.content,
            draft.size_gb,
            draft.format.max_size_gb(),
            draft.source_path.clone(),
            draft.disks.clone(),
            draft.physical_disk.clone(),
        )
    };
    form.choices(
        &[
            (Content::Blank, "A blank disk"),
            (Content::PhysicalDisk, "A copy of a physical disk of the server"),
            (Content::VirtualDisk, "A copy of a virtual hard disk"),
        ],
        &content,
        |draft, value| draft.content = value,
    )?;
    match content {
        Content::Blank => {
            form.number("Size (GB):", size_gb, 1..=largest, |draft, value| draft.size_gb = value)?;
            form.note(&format!("At most {largest} GB in this format."))
        }
        Content::VirtualDisk => form.path("Disk to copy:", &source, VHD_FILES, |draft, value| {
            draft.source_path = value;
        }),
        Content::PhysicalDisk => physical_disks(form, disks, &physical_disk),
    }
}

fn physical_disks(form: &Form<NewVhdDraft>, disks: Option<Vec<PhysicalDisk>>, current: &str) -> Result<()> {
    let Some(disks) = disks else {
        form.load(
            "Reading the disks of the server…",
            |client| Box::pin(async move { client.list_physical_disks().await }),
            |form, disks| {
                form.change(|draft| {
                    if let Some(first) = disks.first() {
                        draft.physical_disk.clone_from(&first.path);
                    }
                    draft.disks = Some(disks);
                });
            },
        );
        return Ok(());
    };
    if disks.is_empty() {
        return form.warning("The server shows no disk to this account. Only administrators can see them.");
    }
    let options: Vec<(String, String)> = disks
        .iter()
        .map(|disk| {
            let label = format!("{} — {}, {}", disk.path, disk.name, format_bytes(disk.size_bytes));
            (disk.path.clone(), label)
        })
        .collect();
    let options: Vec<(String, &str)> = options
        .iter()
        .map(|(path, label)| (path.clone(), label.as_str()))
        .collect();
    form.choices(&options, &current.to_owned(), |draft, value| {
        draft.physical_disk = value
    })?;
    form.note("The copy is only consistent when nothing writes to the disk meanwhile.")
}

fn content_problem(draft: &NewVhdDraft) -> Option<String> {
    let problem = match draft.content {
        Content::PhysicalDisk if draft.physical_disk.is_empty() => "Choose the disk to copy.",
        Content::VirtualDisk if draft.source_path.trim().is_empty() => "Enter the path of the disk to copy.",
        _ => return None,
    };
    Some(problem.to_owned())
}

fn summary_page(form: &Form<NewVhdDraft>) -> Result<()> {
    let spec = form.draft().spec();
    form.note("The wizard will create this virtual hard disk.")?;
    form.fact("Format:", spec.format.label())?;
    form.fact("Type:", spec.disk_type.label())?;
    form.fact("File:", &spec.path)?;
    match &spec.content {
        NewVhdContent::Blank { size_bytes } => form.fact("Size:", &format_bytes(*size_bytes)),
        NewVhdContent::Differences { parent_path } => form.fact("Parent:", parent_path),
        NewVhdContent::Copy { source_path } => form.fact("Copy of:", source_path),
    }
}

fn create(form: &Form<NewVhdDraft>) {
    let spec = form.draft().spec();
    let path = spec.path.clone();
    form.submit_then(
        Lane::Dedicated,
        format!("Creating {path}…"),
        format!("Created {path}."),
        move |client| Box::pin(async move { client.create_vhd(&spec).await }),
        move |form, ()| {
            let created = Rc::clone(&form.draft().created);
            created(path);
            form.close();
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_extension_follows_the_format() {
        assert_eq!(with_extension("disk", VhdFormat::Vhdx), "disk.vhdx");
        assert_eq!(with_extension("disk.VHDX", VhdFormat::Vhd), "disk.vhd");
        assert_eq!(with_extension("disk.v2", VhdFormat::Vhds), "disk.v2.vhds");
        assert_eq!(with_extension(" ", VhdFormat::Vhd), "");
        assert_eq!(extension_problem(r"C:\a.vhdx", VhdFormat::Vhdx), None);
        assert!(extension_problem(r"C:\a.vhdx", VhdFormat::Vhd).is_some());
    }
}
