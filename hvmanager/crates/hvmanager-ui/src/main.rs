//! Hyper-V Manager (`hvmanager`) — Cross-platform clean-room Rust port built with Rustolonia, ironwmi, and IronRDP.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![expect(unreachable_pub, reason = "binary crate internal modules")]

mod app_window;
mod backend;
mod dialogs;
mod icons;
mod state;
mod theme;
mod vm_console;

use std::cell::RefCell;
use std::rc::Rc;

use hvmanager_core::{AppPreferences, ThemePreference};
use rustolonia::{App, Result, ThemeVariant};
use tracing_subscriber::EnvFilter;

use crate::backend::{BackendHandle, UiEvent};
use crate::state::AppState;

fn main() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("hvmanager=info".parse().unwrap_or_default()))
        .try_init();

    // Dedicated multi-threaded Tokio runtime for async WMI (ironwmi) and RDP (IronRDP) sessions.
    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("hvmanager-tokio")
        .build()
        .map_err(|err| rustolonia::Error::Load(format!("Failed to initialize Tokio runtime: {err}")))?;
    let rt_handle = tokio_rt.handle().clone();

    let prefs = AppPreferences::load().unwrap_or_default();
    let initial_theme = theme_variant_for(prefs.theme);

    let app = App::load_from_env()?.with_application_name("Hyper-V Manager")?;

    let run_res = app.run_with_styles(theme::build_stylesheet(), move |scope| {
        let _ = scope.set_requested_theme_variant(initial_theme);

        // Bridge background Tokio UiEvents back onto the Rustolonia UI thread.
        let state_slot: Rc<RefCell<Option<AppState>>> = Rc::new(RefCell::new(None));
        let state_for_events = Rc::clone(&state_slot);
        let ui_sender = scope.channel(move |event: UiEvent| {
            if let Some(st) = state_for_events.borrow().as_ref() {
                st.handle_event(event);
            }
        });

        let backend = BackendHandle::spawn(rt_handle.clone(), ui_sender);
        let state = AppState::new(scope, backend, prefs);
        *state_slot.borrow_mut() = Some(state.clone());

        app_window::build_main_window(&state)?;
        state.connect_initial_servers();

        // Optional automated smoke exit (`HVMANAGER_EXIT_AFTER_MS`) for headless/CI verification.
        if let Some(ms) = std::env::var("HVMANAGER_EXIT_AFTER_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            let exit_scope = scope.clone();
            scope.spawn_local(async move {
                let _ = exit_scope.delay_async(std::time::Duration::from_millis(ms)).await;
                let _ = exit_scope.shutdown();
            })?;
        }

        Ok(())
    });

    drop(tokio_rt);
    run_res
}

const fn theme_variant_for(pref: ThemePreference) -> ThemeVariant {
    match pref {
        ThemePreference::System => ThemeVariant::Default,
        ThemePreference::Light => ThemeVariant::Light,
        ThemePreference::Dark => ThemeVariant::Dark,
    }
}
