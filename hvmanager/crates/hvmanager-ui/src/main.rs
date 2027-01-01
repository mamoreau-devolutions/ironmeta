//! Hyper-V Manager for any operating system: a Rustolonia UI over WMI, with IronRDP for the console.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![expect(unreachable_pub, reason = "binary crate internal modules")]

mod app_window;
mod backend;
mod checkpoint_tree;
mod commands;
mod console;
mod credentials;
mod details_pane;
mod dialogs;
mod icons;
mod menus;
mod state;
mod theme;
mod vm_list;

use std::time::Duration;

use hvmanager_core::AppPreferences;
use rustolonia::{App, Result};
use tracing_subscriber::EnvFilter;

use crate::backend::BackendHandle;
use crate::console::Start;
use crate::state::AppState;

fn main() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("hvmanager=info".parse().unwrap_or_default()))
        .try_init();

    let start = console::parse(std::env::args().skip(1));

    // For the WMI connections and the RDP sessions.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("hvmanager-tokio")
        .build()
        .map_err(|err| rustolonia::Error::Load(format!("Cannot start the Tokio runtime: {err}")))?;
    let handle = runtime.handle().clone();

    let preferences = AppPreferences::load().unwrap_or_default();
    let app = App::load_from_env()?.with_application_name("Hyper-V Manager")?;
    let result = app.run_with_styles(theme::build_stylesheet(), move |scope| {
        let _ = scope.set_requested_theme_variant(theme::variant_of(preferences.theme));
        let state = AppState::new(scope, BackendHandle::new(handle), preferences);
        match start {
            Start::Manager => {
                app_window::build_main_window(&state)?;
                state.connect_initial_servers();
            }
            Start::Console(target) => console::launch(&state, target)?,
            Start::Explain(text) => console::explain(&state, &text)?,
        }

        // For smoke tests.
        let exit_after = std::env::var("HVMANAGER_EXIT_AFTER_MS").ok();
        if let Some(pause) = exit_after.and_then(|value| value.parse().ok()) {
            let scope = scope.clone();
            scope.clone().spawn_local(async move {
                let _ = scope.delay_async(Duration::from_millis(pause)).await;
                let _ = scope.shutdown();
            })?;
        }
        Ok(())
    });
    drop(runtime);
    result
}
