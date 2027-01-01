//! What the host is doing, and what it logged.

use hvmanager_core::{HostEventLogEntry, HostEvents, HyperVJobInfo};
use rustolonia::{Result, TextBlock};

use super::form::{Command, Dialog, Form, Page, open_dialog};
use crate::state::AppState;
use crate::theme;

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

/// `None` until the host answers.
type Jobs = Option<Vec<HyperVJobInfo>>;

pub fn open_jobs_dialog(state: &AppState, server_key: &str) -> Result<()> {
    let dialog = Dialog {
        title: "Jobs".to_owned(),
        size: (720.0, 540.0),
        accept: "Close",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Jobs", render_jobs)],
        submit: Form::close,
    };
    load_jobs(&open_dialog(state, server_key, dialog, None)?);
    Ok(())
}

fn load_jobs(form: &Form<Jobs>) {
    form.load(
        "Reading the jobs…",
        |client| Box::pin(async move { client.list_jobs().await }),
        |form, jobs| form.change(|draft| *draft = Some(jobs)),
    );
}

fn render_jobs(form: &Form<Jobs>) -> Result<()> {
    let Some(jobs) = form.draft().clone() else {
        return Ok(());
    };
    form.buttons(vec![("Refresh", Box::new(load_jobs))])?;
    if jobs.is_empty() {
        form.note("The host is doing nothing, and did nothing in the last minutes.")?;
    }
    for job in jobs {
        let title = format!("{} — {}, {} %", job.name, job.state_label, job.percent_complete);
        let mut buttons: Vec<Command<'_, Jobs>> = Vec::new();
        if job.cancellable && job.is_running() {
            let path = job.path.clone();
            buttons.push(("Cancel", Box::new(move |form| cancel(form, path.clone()))));
        }
        form.item(&title, buttons)?;
        let started = Some(job.start_time.as_str()).filter(|time| !time.is_empty());
        if let Some(started) = started {
            form.note(&format!("Started {started}"))?;
        }
        if !job.description.is_empty() && job.description != job.name {
            form.note(&job.description)?;
        }
        if job.error_code != 0 {
            form.warning(&format!("Error {}: {}", job.error_code, job.error_description))?;
        }
    }
    Ok(())
}

fn cancel(form: &Form<Jobs>, path: String) {
    form.load(
        "Cancelling the job…",
        move |client| Box::pin(async move { client.cancel_job(&path).await }),
        |form, ()| load_jobs(form),
    );
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

const EVENTS: usize = 200;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Level {
    #[default]
    All,
    Errors,
    Warnings,
    Information,
}

impl Level {
    const ALL: [Self; 4] = [Self::All, Self::Errors, Self::Warnings, Self::Information];

    const fn label(self) -> &'static str {
        match self {
            Self::All => "All events",
            Self::Errors => "Errors",
            Self::Warnings => "Warnings",
            Self::Information => "Information",
        }
    }

    fn of(event: &HostEventLogEntry) -> Self {
        match event.event_type.to_ascii_lowercase().as_str() {
            "error" | "critical" => Self::Errors,
            "warning" => Self::Warnings,
            _ => Self::Information,
        }
    }
}

#[derive(Default)]
struct EventsDraft {
    events: Option<HostEvents>,
    level: Level,
    /// What the text of an event has.
    search: String,
}

impl EventsDraft {
    fn shown(&self) -> impl Iterator<Item = &HostEventLogEntry> {
        let wanted = self.search.trim().to_lowercase();
        self.events
            .iter()
            .flat_map(|events| &events.events)
            .filter(move |event| {
                let has_level = self.level == Level::All || Level::of(event) == self.level;
                let text = format!(
                    "{} {} {} {}",
                    event.event_code, event.source_name, event.log_file, event.message
                );
                has_level && text.to_lowercase().contains(&wanted)
            })
    }
}

pub fn open_events_dialog(state: &AppState, server_key: &str) -> Result<()> {
    let dialog = Dialog {
        title: "Hyper-V Events".to_owned(),
        size: (860.0, 620.0),
        accept: "Close",
        is_danger: false,
        finishes_early: false,
        pages: vec![Page::new("Events", render_events)],
        submit: Form::close,
    };
    load_events(&open_dialog(state, server_key, dialog, EventsDraft::default())?);
    Ok(())
}

fn load_events(form: &Form<EventsDraft>) {
    form.load(
        "Reading the events…",
        |client| Box::pin(async move { client.list_hyperv_events(EVENTS).await }),
        |form, events| form.change(|draft| draft.events = Some(events)),
    );
}

fn render_events(form: &Form<EventsDraft>) -> Result<()> {
    let (level, search, classic_reason) = {
        let draft = form.draft();
        let Some(events) = &draft.events else {
            return Ok(());
        };
        (draft.level, draft.search.clone(), events.classic_reason.clone())
    };
    match classic_reason {
        None => form.note("The events that Hyper-V logged on the host in the last seven days, in all its logs.")?,
        Some(reason) => form.warning(&format!(
            "Only the System log was read: the event log service of the host could not be reached ({reason}). \
             On the host, enable the firewall rules \"Remote Event Log Management\"."
        ))?,
    }
    form.select(
        "Level:",
        &Level::ALL.map(|level| level.label().to_owned()),
        Level::ALL.iter().position(|other| *other == level),
        move |form, index| {
            if let Some(chosen) = Level::ALL.get(index).copied()
                && chosen != level
            {
                form.change(|draft| draft.level = chosen);
            }
        },
    )?;
    form.text("Text, source or number:", &search, |draft, value| draft.search = value)?;
    form.buttons(vec![
        ("Search", Box::new(Form::redraw)),
        ("Refresh", Box::new(load_events)),
    ])?;
    let draft = form.draft();
    let mut is_empty = true;
    for event in draft.shown() {
        is_empty = false;
        let title = TextBlock::new()?;
        title.set_text(format!(
            "{} — {} {}, {} ({})",
            event.time_generated, event.source_name, event.event_code, event.event_type, event.log_file
        ))?;
        match Level::of(event) {
            Level::Errors => title.set_foreground(theme::DANGER)?,
            Level::Warnings => title.set_foreground(theme::WARNING)?,
            _ => {}
        }
        form.add(title)?;
        form.note(&event.message)?;
    }
    if is_empty {
        form.note("There is no such event.")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_searched_by_level_and_text() {
        let event = |kind: &str, code: u32, message: &str| HostEventLogEntry {
            record_number: 0,
            log_file: String::new(),
            source_name: "VMMS".to_owned(),
            event_code: code,
            event_type: kind.to_owned(),
            time_generated: String::new(),
            message: message.to_owned(),
        };
        let mut draft = EventsDraft {
            events: Some(HostEvents {
                events: vec![event("Critical", 7, "Disk gone"), event("Information", 8, "Started")],
                classic_reason: None,
            }),
            ..EventsDraft::default()
        };
        assert_eq!(draft.shown().count(), 2);
        draft.level = Level::Errors;
        assert_eq!(draft.shown().count(), 1);
        draft.search = "started".to_owned();
        assert_eq!(draft.shown().count(), 0);
        draft.level = Level::All;
        assert_eq!(draft.shown().next().map(|event| event.event_code), Some(8));
    }
}
