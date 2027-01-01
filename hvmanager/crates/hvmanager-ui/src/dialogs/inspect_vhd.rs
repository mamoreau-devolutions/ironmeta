//! What a virtual hard disk is.

use hvmanager_core::format::format_bytes;
use hvmanager_core::{VirtualHardDiskInfo, host_file_name};
use rustolonia::Result;

use super::browse::{HostPlace, VHD_FILES, open_host_browser};
use super::form::{Dialog, Form, Page, open_dialog};
use crate::state::AppState;

struct InspectDraft {
    /// The disk to look at next.
    path: String,
    info: Option<VirtualHardDiskInfo>,
}

/// Show what `path` is, or ask for a disk when it is empty.
pub fn open_inspect_vhd_dialog(state: &AppState, server_key: &str, path: &str) -> Result<()> {
    if path.trim().is_empty() {
        let (state, key) = (state.clone(), server_key.to_owned());
        let place = HostPlace {
            server_key: server_key.to_owned(),
            other_host: None,
        };
        return open_host_browser(&state.clone(), place, VHD_FILES, "", move |path| {
            let _ = open_inspect_vhd_dialog(&state, &key, &path);
        });
    }
    let dialog = Dialog {
        title: "Inspect Virtual Hard Disk".to_owned(),
        size: (640.0, 560.0),
        accept: "Close",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Virtual Hard Disk", render)],
        submit: Form::close,
    };
    let draft = InspectDraft {
        path: path.trim().to_owned(),
        info: None,
    };
    let form = open_dialog(state, server_key, dialog, draft)?;
    inspect(&form);
    Ok(())
}

fn inspect(form: &Form<InspectDraft>) {
    let path = form.draft().path.trim().to_owned();
    form.load(
        "Reading the virtual hard disk…",
        move |client| Box::pin(async move { client.inspect_vhd(&path).await }),
        |form, info| form.change(|draft| draft.info = Some(info)),
    );
}

fn render(form: &Form<InspectDraft>) -> Result<()> {
    let (path, info) = {
        let draft = form.draft();
        (draft.path.clone(), draft.info.clone())
    };
    form.title(host_file_name(&path))?;
    if let Some(info) = &info {
        describe(form, info)?;
        if !info.parent_path.is_empty() {
            let parent = info.parent_path.clone();
            form.buttons(vec![(
                "Inspect Parent",
                Box::new(move |form| {
                    form.draft_mut().path.clone_from(&parent);
                    inspect(form);
                }),
            )])?;
        }
    }
    form.heading("Another disk")?;
    form.path("File:", &path, VHD_FILES, |draft, value| draft.path = value)?;
    form.buttons(vec![("Inspect", Box::new(inspect))])
}

/// The facts about a disk, for this dialog and the Edit wizard.
pub(super) fn describe<D>(form: &Form<D>, info: &VirtualHardDiskInfo) -> Result<()> {
    form.fact("Path:", &info.path)?;
    form.fact("Format:", info.format.label())?;
    form.fact("Type:", info.disk_type.label())?;
    form.fact("Current file size:", &format_bytes(info.file_size_bytes))?;
    form.fact("Maximum disk size:", &format_bytes(info.max_internal_size_bytes))?;
    if let Some(smallest) = info.min_internal_size_bytes {
        form.fact("Smallest size to shrink to:", &format_bytes(smallest))?;
    }
    if info.block_size_bytes != 0 {
        form.fact("Block size:", &format_bytes(u64::from(info.block_size_bytes)))?;
    }
    form.fact(
        "Logical and physical sectors:",
        &format!("{} and {} bytes", info.logical_sector_size, info.physical_sector_size),
    )?;
    if let Some(percent) = info.fragmentation_percent {
        form.fact("Fragmentation:", &format!("{percent} %"))?;
    }
    if !info.parent_path.is_empty() {
        form.fact("Parent:", &info.parent_path)?;
    }
    form.fact("In use:", if info.in_use { "Yes" } else { "No" })?;
    if let Some(problem) = &info.chain_problem {
        form.warning(&format!("The disk cannot be read with its parents. {problem}"))?;
    }
    Ok(())
}
