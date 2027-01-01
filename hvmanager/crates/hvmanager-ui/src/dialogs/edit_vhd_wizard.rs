//! Edit Virtual Hard Disk Wizard.

use hvmanager_core::format::format_bytes;
use hvmanager_core::{EditVhdOperation, VhdAction, VhdFormat, VhdType, VirtualHardDiskInfo};
use rustolonia::Result;

use super::browse::{PathKind, VHD_FILES};
use super::form::{Dialog, Form, Page, open_dialog};
use super::inspect_vhd::describe;
use super::new_vhd_wizard::{extension_problem, format_note, type_note, with_extension};
use crate::backend::Lane;
use crate::state::AppState;

const GB: u64 = 1024 * 1024 * 1024;

struct EditVhdDraft {
    path: String,
    /// What `path` is, once it is read.
    info: Option<VirtualHardDiskInfo>,
    action: Option<VhdAction>,
    size_gb: u64,
    /// Whether a merge goes to a new disk and not to the parent.
    merges_to_new: bool,
    format: VhdFormat,
    disk_type: VhdType,
    destination: String,
    parent: String,
    ignores_mismatch: bool,
}

impl EditVhdDraft {
    fn info(&self) -> Option<&VirtualHardDiskInfo> {
        let info = self.info.as_ref()?;
        info.path.eq_ignore_ascii_case(self.path.trim()).then_some(info)
    }

    fn set_info(&mut self, info: VirtualHardDiskInfo) {
        self.path.clone_from(&info.path);
        self.format = if info.format == VhdFormat::Vhd {
            VhdFormat::Vhdx
        } else {
            VhdFormat::Vhd
        };
        self.disk_type = info.disk_type;
        self.parent.clone_from(&info.parent_path);
        self.destination.clear();
        self.merges_to_new = false;
        self.ignores_mismatch = false;
        self.action = None;
        if let Some(action) = info.actions().first() {
            self.set_action(*action, &info);
        }
        self.info = Some(info);
    }

    fn set_action(&mut self, action: VhdAction, info: &VirtualHardDiskInfo) {
        self.action = Some(action);
        match action {
            VhdAction::Expand => self.size_gb = info.expand_range_gb().0,
            VhdAction::Shrink => self.size_gb = info.shrink_range_gb().map_or(1, |(smallest, _)| smallest),
            // The merged disk stands by itself.
            VhdAction::Merge => self.disk_type = VhdType::Dynamic,
            VhdAction::Convert => self.disk_type = info.disk_type,
            VhdAction::Compact | VhdAction::Reconnect => {}
        }
    }

    /// Whether the operation writes a new file.
    fn makes_disk(&self) -> bool {
        self.action == Some(VhdAction::Convert) || (self.action == Some(VhdAction::Merge) && self.merges_to_new)
    }

    fn operation(&self) -> Option<EditVhdOperation> {
        let info = self.info()?;
        let path = info.path.clone();
        Some(match self.action? {
            _ if self.makes_disk() => EditVhdOperation::Convert {
                source_path: path,
                destination_path: self.destination.trim().to_owned(),
                format: self.format,
                disk_type: self.disk_type,
                parent_path: self.parent.trim().to_owned(),
            },
            VhdAction::Compact => EditVhdOperation::Compact {
                path,
                format: info.format,
            },
            VhdAction::Expand | VhdAction::Shrink => EditVhdOperation::Resize {
                path,
                new_size_bytes: self.size_gb * GB,
            },
            VhdAction::Merge | VhdAction::Convert => EditVhdOperation::MergeToParent {
                path,
                parent_path: info.parent_path.clone(),
            },
            VhdAction::Reconnect => EditVhdOperation::Reconnect {
                path,
                parent_path: self.parent.trim().to_owned(),
                ignores_mismatch: self.ignores_mismatch,
            },
        })
    }
}

/// Open the wizard for a disk, or for one to choose when `path` is empty.
pub fn open_edit_vhd_wizard(state: &AppState, server_key: &str, path: &str) -> Result<()> {
    let dialog = Dialog {
        title: "Edit Virtual Hard Disk Wizard".to_owned(),
        size: (840.0, 600.0),
        accept: "Finish",
        is_danger: false,
        finishes_early: false,
        pages: vec![
            Page::new("Virtual Hard Disk", disk_page).checked(|draft| {
                let is_missing = draft.path.trim().is_empty();
                is_missing.then(|| "Enter the path of a virtual hard disk.".to_owned())
            }),
            Page::new("Action", action_page).checked(action_problem),
            Page::new("Options", options_page)
                .checked(options_problem)
                .shown_if(|draft| draft.action.is_some_and(|action| action != VhdAction::Compact)),
            Page::new("Summary", summary_page),
        ],
        submit: edit,
    };
    let draft = EditVhdDraft {
        path: path.trim().to_owned(),
        info: None,
        action: None,
        size_gb: 1,
        merges_to_new: false,
        format: VhdFormat::Vhdx,
        disk_type: VhdType::Dynamic,
        destination: String::new(),
        parent: String::new(),
        ignores_mismatch: false,
    };
    open_dialog(state, server_key, dialog, draft)?;
    Ok(())
}

fn disk_page(form: &Form<EditVhdDraft>) -> Result<()> {
    let path = form.draft().path.clone();
    form.path("File:", &path, VHD_FILES, |draft, value| draft.path = value)?;
    form.warning(
        "Do not edit a disk that has checkpoints or that is the parent of differencing disks: they would be lost. Nor one that is replicated, or that a virtual machine uses in a chain.",
    )
}

const fn action_label(action: VhdAction) -> (&'static str, &'static str) {
    match action {
        VhdAction::Compact => (
            "Compact",
            "Makes the file smaller, by dropping the space that the guest freed. The size of the disk stays the same.",
        ),
        VhdAction::Convert => (
            "Convert",
            "Copies the disk to another one with another format or type. The disk stays as it is.",
        ),
        VhdAction::Expand => (
            "Expand",
            "Makes the disk larger. The guest must extend its partitions afterwards.",
        ),
        VhdAction::Shrink => (
            "Shrink",
            "Makes the disk smaller, by the space after its last partition.",
        ),
        VhdAction::Merge => (
            "Merge",
            "Puts the changes that a differencing disk holds together with its parent, in the parent or in a new disk.",
        ),
        VhdAction::Reconnect => ("Reconnect", "Tells the disk where its parent is now."),
    }
}

fn action_page(form: &Form<EditVhdDraft>) -> Result<()> {
    let (path, info, current) = {
        let draft = form.draft();
        (draft.path.trim().to_owned(), draft.info().cloned(), draft.action)
    };
    let Some(info) = info else {
        form.draft_mut().action = None;
        let asked = path.clone();
        form.load(
            "Reading the virtual hard disk…",
            move |client| Box::pin(async move { client.inspect_vhd(&path).await }),
            move |form, info| {
                // The user may have gone back to another path meanwhile.
                if form.draft().path.trim() == asked {
                    form.change(|draft| draft.set_info(info));
                }
            },
        );
        return Ok(());
    };
    let actions = info.actions();
    if actions.is_empty() {
        form.warning("Nothing can be done with this disk while it is in use.")?;
    }
    for action in actions {
        let (label, note) = action_label(action);
        let info = info.clone();
        form.choices(&[(Some(action), label)], &current, move |draft, _| {
            draft.set_action(action, &info);
        })?;
        form.note(note)?;
    }
    form.heading("The disk")?;
    describe(form, &info)
}

fn action_problem(draft: &EditVhdDraft) -> Option<String> {
    if draft.info().is_none() {
        return Some("The disk was not read.".to_owned());
    }
    draft
        .action
        .is_none()
        .then(|| "Nothing can be done with this disk.".to_owned())
}

fn options_page(form: &Form<EditVhdDraft>) -> Result<()> {
    let (info, action, size_gb) = {
        let draft = form.draft();
        (draft.info().cloned(), draft.action, draft.size_gb)
    };
    let (Some(info), Some(action)) = (info, action) else {
        return Ok(());
    };
    match action {
        VhdAction::Compact => Ok(()),
        VhdAction::Convert => new_disk(form, &info),
        VhdAction::Expand => {
            let (smallest, largest) = info.expand_range_gb();
            form.fact("Current size:", &format_bytes(info.max_internal_size_bytes))?;
            form.number("New size (GB):", size_gb, smallest..=largest, |draft, value| {
                draft.size_gb = value;
            })?;
            form.note(&format!("From {smallest} to {largest} GB."))
        }
        VhdAction::Shrink => {
            let (smallest, largest) = info.shrink_range_gb().unwrap_or((1, 1));
            form.fact("Current size:", &format_bytes(info.max_internal_size_bytes))?;
            form.number("New size (GB):", size_gb, smallest..=largest, |draft, value| {
                draft.size_gb = value;
            })?;
            form.note(&format!("From {smallest} to {largest} GB."))
        }
        VhdAction::Merge => {
            let merges_to_new = form.draft().merges_to_new;
            form.choices(
                &[(false, "To the parent disk"), (true, "To a new disk")],
                &merges_to_new,
                |draft, value| draft.merges_to_new = value,
            )?;
            if merges_to_new {
                return new_disk(form, &info);
            }
            form.fact("Parent disk:", &info.parent_path)?;
            form.warning("The parent takes the changes, and this disk is deleted. Other disks with the same parent stop working.")
        }
        VhdAction::Reconnect => {
            let (parent, ignores_mismatch) = {
                let draft = form.draft();
                (draft.parent.clone(), draft.ignores_mismatch)
            };
            form.path("Parent disk:", &parent, VHD_FILES, |draft, value| draft.parent = value)?;
            form.check(
                "Accept a parent that does not match the one that the disk was made from",
                ignores_mismatch,
                |draft, value| draft.ignores_mismatch = value,
            )?;
            form.warning("With another parent, or one that changed, the data on the disk can be damaged. Accept it only when you know that the content is the same.")
        }
    }
}

/// The format, the type and the file of a new disk.
fn new_disk(form: &Form<EditVhdDraft>, info: &VirtualHardDiskInfo) -> Result<()> {
    let (format, disk_type, destination, parent, is_merge) = {
        let draft = form.draft();
        (
            draft.format,
            draft.disk_type,
            draft.destination.clone(),
            draft.parent.clone(),
            draft.action == Some(VhdAction::Merge),
        )
    };
    form.heading("Format")?;
    for option in [VhdFormat::Vhd, VhdFormat::Vhdx] {
        form.choices(&[(option, option.label())], &format, |draft, value| {
            draft.format = value;
            draft.destination = with_extension(&draft.destination, value);
        })?;
        form.note(format_note(option))?;
    }
    form.heading("Type")?;
    let mut types = vec![VhdType::Fixed, VhdType::Dynamic];
    if info.disk_type == VhdType::Differencing && !is_merge {
        types.push(VhdType::Differencing);
    }
    for option in types {
        form.choices(&[(option, option.label())], &disk_type, |draft, value| {
            draft.disk_type = value;
        })?;
        form.note(type_note(option))?;
    }
    form.heading("File")?;
    form.path(
        "New disk:",
        &destination,
        PathKind::Save(format.extension()),
        |draft, value| draft.destination = value,
    )?;
    if disk_type == VhdType::Differencing {
        form.path("Parent of the new disk:", &parent, VHD_FILES, |draft, value| {
            draft.parent = value;
        })?;
        form.note("It must have the same content as the parent of this disk, and the format of the new one.")?;
    }
    Ok(())
}

fn options_problem(draft: &EditVhdDraft) -> Option<String> {
    let needs_parent =
        draft.action == Some(VhdAction::Reconnect) || (draft.makes_disk() && draft.disk_type == VhdType::Differencing);
    if needs_parent && draft.parent.trim().is_empty() {
        return Some("Enter the path of the parent disk.".to_owned());
    }
    if !draft.makes_disk() {
        return None;
    }
    let destination = draft.destination.trim();
    if destination.is_empty() {
        return Some("Enter the path of the new disk.".to_owned());
    }
    if destination.eq_ignore_ascii_case(draft.path.trim()) {
        return Some("The new disk needs another file.".to_owned());
    }
    extension_problem(destination, draft.format)
}

fn summary_page(form: &Form<EditVhdDraft>) -> Result<()> {
    let (operation, action) = {
        let draft = form.draft();
        (draft.operation(), draft.action)
    };
    let (Some(operation), Some(action)) = (operation, action) else {
        return Ok(());
    };
    form.note("The wizard will do this.")?;
    form.fact("Action:", action_label(action).0)?;
    match &operation {
        EditVhdOperation::Compact { path, .. } => form.fact("Disk:", path),
        EditVhdOperation::Resize { path, new_size_bytes } => {
            form.fact("Disk:", path)?;
            form.fact("New size:", &format_bytes(*new_size_bytes))
        }
        EditVhdOperation::Convert {
            source_path,
            destination_path,
            format,
            disk_type,
            parent_path,
        } => {
            form.fact("Disk:", source_path)?;
            form.fact("New disk:", destination_path)?;
            form.fact("Format:", format.label())?;
            form.fact("Type:", disk_type.label())?;
            if *disk_type == VhdType::Differencing {
                form.fact("Parent of the new disk:", parent_path)?;
            }
            Ok(())
        }
        EditVhdOperation::MergeToParent { path, parent_path } => {
            form.fact("Disk, which is deleted:", path)?;
            form.fact("Parent, which takes the changes:", parent_path)
        }
        EditVhdOperation::Reconnect {
            path,
            parent_path,
            ignores_mismatch,
        } => {
            form.fact("Disk:", path)?;
            form.fact("Parent:", parent_path)?;
            form.fact(
                "Accept a parent that does not match:",
                if *ignores_mismatch { "Yes" } else { "No" },
            )
        }
    }
}

fn edit(form: &Form<EditVhdDraft>) {
    let Some(operation) = form.draft().operation() else {
        form.show_error("The disk was not read.");
        return;
    };
    let path = form.draft().path.clone();
    form.submit(
        Lane::Dedicated,
        format!("Editing {path}…"),
        format!("The virtual hard disk {path} was edited."),
        move |client| Box::pin(async move { client.edit_vhd(&operation).await }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft(info: VirtualHardDiskInfo) -> EditVhdDraft {
        let mut draft = EditVhdDraft {
            path: String::new(),
            info: None,
            action: None,
            size_gb: 1,
            merges_to_new: false,
            format: VhdFormat::Vhdx,
            disk_type: VhdType::Dynamic,
            destination: String::new(),
            parent: String::new(),
            ignores_mismatch: false,
        };
        draft.set_info(info);
        draft
    }

    #[test]
    fn a_merge_goes_to_the_parent_or_to_a_disk_that_stands_alone() {
        let info = VirtualHardDiskInfo {
            path: r"C:\child.vhdx".to_owned(),
            parent_path: r"C:\parent.vhdx".to_owned(),
            disk_type: VhdType::Differencing,
            max_internal_size_bytes: GB,
            ..Default::default()
        };
        let mut draft = draft(info.clone());
        draft.set_action(VhdAction::Merge, &info);
        assert!(matches!(
            draft.operation(),
            Some(EditVhdOperation::MergeToParent { .. })
        ));
        draft.merges_to_new = true;
        draft.destination = r"C:\merged.vhd".to_owned();
        assert_eq!(options_problem(&draft), None);
        let Some(EditVhdOperation::Convert { disk_type, .. }) = draft.operation() else {
            panic!("a merge to a new disk is a conversion");
        };
        assert_eq!(disk_type, VhdType::Dynamic);
    }

    #[test]
    fn another_path_needs_to_be_read_again() {
        let mut draft = draft(VirtualHardDiskInfo {
            path: r"C:\a.vhdx".to_owned(),
            ..Default::default()
        });
        assert!(draft.info().is_some());
        draft.path = r"C:\b.vhdx".to_owned();
        assert!(draft.info().is_none());
        assert!(draft.operation().is_none());
        assert!(action_problem(&draft).is_some());
    }
}
