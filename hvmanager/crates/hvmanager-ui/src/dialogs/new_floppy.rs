//! New Virtual Floppy Disk dialog.

use hvmanager_core::host_join;
use rustolonia::Result;

use super::browse::PathKind;
use super::form::{Dialog, Form, Page, open_dialog};
use crate::backend::Lane;
use crate::state::AppState;

/// Ask for a path, and create a blank diskette there.
pub fn open_new_floppy_dialog(state: &AppState, server_key: &str) -> Result<()> {
    let dialog = Dialog {
        title: "New Virtual Floppy Disk".to_owned(),
        size: (600.0, 280.0),
        accept: "Create",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Virtual Floppy Disk", render).checked(problem)],
        submit: create,
    };
    let form = open_dialog(state, server_key, dialog, String::new())?;
    form.load(
        "Reading the settings of the server…",
        |client| Box::pin(async move { client.host_settings().await }),
        |form, settings| {
            form.change(|path| {
                if path.is_empty() {
                    *path = host_join(&settings.default_vhd_path, "New Virtual Floppy Disk.vfd");
                }
            });
        },
    );
    Ok(())
}

fn render(form: &Form<String>) -> Result<()> {
    form.note("Creates a blank diskette of 1.44 MB on the server.")?;
    let path = form.draft().clone();
    form.path("File:", &path, PathKind::Save("vfd"), |path, value| *path = value)
}

#[expect(clippy::ptr_arg, reason = "the type of the draft")]
fn problem(path: &String) -> Option<String> {
    let has_extension = path
        .trim()
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("vfd"));
    (!has_extension).then(|| "Enter a path that ends with .vfd.".to_owned())
}

fn create(form: &Form<String>) {
    let path = form.draft().trim().to_owned();
    form.submit(
        Lane::Shared,
        format!("Creating {path}…"),
        format!("Created {path}."),
        move |client| Box::pin(async move { client.create_virtual_floppy_disk(&path).await }),
    );
}
