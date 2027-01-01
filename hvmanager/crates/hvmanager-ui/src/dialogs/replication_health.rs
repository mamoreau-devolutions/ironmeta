//! The Replication Health window: state, statistics and problems of each link of a virtual machine.

use hvmanager_core::format::format_bytes;
use hvmanager_core::{Question, ReplicationHealth, ReplicationHealthReport, ReplicationLink, VmSummary};
use rustolonia::{FileTypeFilter, Result, SaveFilePickerOptions};

use super::form::{Dialog, Form, Page, open_dialog};
use super::open_events_dialog;
use crate::state::AppState;

struct HealthDraft {
    vm_id: String,
    report: Option<ReplicationHealthReport>,
    link: ReplicationLink,
}

pub fn open_replication_health(state: &AppState, server_key: &str, vm: &VmSummary) {
    let opened = open_dialog(
        state,
        server_key,
        Dialog {
            title: format!("Replication Health of {}", vm.name),
            size: (640.0, 620.0),
            accept: "Close",
            is_danger: false,
            finishes_early: false,
            pages: vec![Page::new("Health", health_page)],
            submit: Form::close,
        },
        HealthDraft {
            vm_id: vm.id.clone(),
            report: None,
            link: ReplicationLink::Primary,
        },
    );
    match opened {
        Ok(form) => reload(&form),
        Err(err) => state.report_error(err.to_string()),
    }
}

fn reload(form: &Form<HealthDraft>) {
    let vm_id = form.draft().vm_id.clone();
    form.load(
        "Reading the replication health…",
        move |client| Box::pin(async move { client.replication_health(&vm_id).await }),
        |form, report| form.change(|draft| draft.report = Some(report)),
    );
}

fn health_page(form: &Form<HealthDraft>) -> Result<()> {
    let draft = form.draft();
    let Some(report) = &draft.report else {
        return form.note("Loading…");
    };
    let health = match (&report.extended, draft.link) {
        (Some(extended), ReplicationLink::Extended) => extended,
        _ => &report.primary,
    };
    if report.extended.is_some() {
        form.choices(
            &[
                (ReplicationLink::Primary, "Replication from the primary server"),
                (ReplicationLink::Extended, "Extended replication to a third server"),
            ],
            &draft.link,
            |draft, value| draft.link = value,
        )?;
    }

    let relationship = &health.relationship;
    form.fact("Role:", report.mode.label())?;
    form.fact("State:", relationship.state.label())?;
    form.fact("Health:", relationship.health.label())?;
    form.fact("Primary server:", &health.primary_server)?;
    form.fact("Replica server:", &health.replica_server)?;
    form.fact("Last replication:", &relationship.last_replication_time)?;
    if report.mode.is_replica() {
        form.fact("Last change applied:", &relationship.last_apply_time)?;
        form.fact("Last test failover:", &health.statistics.last_test_failover_time)?;
    }

    if relationship.health != ReplicationHealth::Normal || !health.issues.is_empty() {
        form.heading("Problems")?;
        if health.issues.is_empty() {
            form.note("Hyper-V reports no details. The event logs may have more.")?;
        }
        for issue in &health.issues {
            form.warning(issue)?;
        }
    }

    let stats = &health.statistics;
    form.heading("Statistics")?;
    form.fact("From:", &stats.start_time)?;
    form.fact("To:", &stats.end_time)?;
    form.fact("Average size:", &format_bytes(stats.average_size_bytes))?;
    form.fact("Largest size:", &format_bytes(stats.max_size_bytes))?;
    form.fact("Average latency:", &format_latency(stats.average_latency_secs))?;
    form.fact("Largest latency:", &format_latency(stats.max_latency_secs))?;
    form.fact(
        "Replications:",
        &format!("{} of {} succeeded", stats.successful, stats.expected()),
    )?;
    form.fact("Errors:", &stats.errors().to_string())?;
    form.fact("Waiting to be sent:", &format_bytes(stats.pending_size_bytes))?;

    form.buttons(vec![
        ("Refresh", Box::new(reload)),
        ("Reset Statistics…", Box::new(reset)),
        ("Save As…", Box::new(save)),
        (
            "View Events…",
            Box::new(|form: &Form<HealthDraft>| {
                form.state
                    .report_failure(open_events_dialog(&form.state, &form.server_key));
            }),
        ),
    ])
}

fn format_latency(seconds: u32) -> String {
    match seconds {
        0..60 => format!("{seconds} s"),
        _ => format!("{} min {} s", seconds / 60, seconds % 60),
    }
}

fn reset(form: &Form<HealthDraft>) {
    let this = form.clone();
    form.state.confirm(
        Question::ResetReplicationStatistics,
        "Reset Statistics",
        "Start counting again from now? The statistics so far are lost.",
        move |_| {
            let (vm_id, link) = {
                let draft = this.draft();
                (draft.vm_id.clone(), draft.link)
            };
            this.load(
                "Resetting the statistics…",
                move |client| Box::pin(async move { client.reset_replication_statistics(&vm_id, link).await }),
                |form, ()| reload(form),
            );
        },
    );
}

/// Save the report as comma-separated values on this computer.
fn save(form: &Form<HealthDraft>) {
    let Some((name, csv)) = ({
        let draft = form.draft();
        draft
            .report
            .as_ref()
            .map(|report| (format!("{} replication.csv", report.vm_name), report.to_csv(draft.link)))
    }) else {
        return;
    };
    let this = form.clone();
    let _ = form.scope().spawn_local(async move {
        let options = SaveFilePickerOptions::new()
            .title("Save Replication Health")
            .suggested_file_name(name)
            .default_extension("csv")
            .file_type(FileTypeFilter::new("Comma-separated values").with_extension("csv"));
        let picked = this.scope().save_file_picker(&this.window, &options)?.await?;
        let Some(path) = picked.first().and_then(|item| item.local_path()) else {
            return Ok(());
        };
        match std::fs::write(path, csv) {
            Ok(()) => this.show_message(format!("Saved to {}.", path.display())),
            Err(err) => this.show_error(format!("Cannot save the report: {err}")),
        }
        Ok::<(), rustolonia::Error>(())
    });
}
