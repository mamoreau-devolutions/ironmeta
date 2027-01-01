//! What the application is.

use rustolonia::Result;

use super::form::{Dialog, Form, Page, open_dialog};
use crate::state::AppState;

pub fn open_about_dialog(state: &AppState) -> Result<()> {
    let dialog = Dialog {
        title: "About Hyper-V Manager".to_owned(),
        size: (480.0, 300.0),
        accept: "Close",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("About", |form: &Form<()>| {
            form.title("Hyper-V Manager")?;
            form.fact("Version:", env!("CARGO_PKG_VERSION"))?;
            form.paragraph("Manages the virtual machines of Hyper-V hosts, from any operating system.")?;
            form.note("Made with Rustolonia, ironwmi and IronRDP.")
        })],
        submit: Form::close,
    };
    open_dialog(state, "", dialog, ())?;
    Ok(())
}
