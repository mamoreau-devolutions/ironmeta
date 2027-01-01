//! Name, services, checkpoints, and what the virtual machine does when its server starts and stops.

use hvmanager_core::{AutoStartAction, AutoStopAction, CheckpointPolicy, Edit};
use rustolonia::Result;

use super::{VmForm, begin, small, why_not};
use crate::dialogs::browse::PathKind;

pub(super) fn name(form: &VmForm) -> Result<()> {
    begin(form, "Name", Edit::Name)?;
    let settings = form.draft().wanted.clone();
    form.text("Name:", &settings.name, |draft, value| draft.wanted.name = value)?;
    if settings.is_checkpoint {
        form.fact("Taken:", &settings.creation_time)?;
    } else {
        form.fact("Generation:", &settings.generation.to_string())?;
        form.fact("Configuration version:", &settings.version)?;
    }
    form.multiline("Notes:", &settings.notes, |draft, value| draft.wanted.notes = value)
}

pub(super) fn integration_services(form: &VmForm) -> Result<()> {
    begin(form, "Integration Services", Edit::IntegrationServices)?;
    form.note("Services that Hyper-V offers to the guest. Its operating system must support them too.")?;
    let services = form.draft().wanted.integration_services.clone();
    for (index, service) in services.iter().enumerate() {
        form.check(&service.display_name, service.enabled, move |draft, value| {
            if let Some(service) = draft.wanted.integration_services.get_mut(index) {
                service.enabled = value;
            }
        })?;
    }
    Ok(())
}

pub(super) fn checkpoints(form: &VmForm) -> Result<()> {
    begin(form, "Checkpoints", Edit::CheckpointPolicy)?;
    let settings = form.draft().wanted.clone();
    let policy = settings.checkpoint_policy;
    form.toggle(
        "Enable checkpoints",
        policy != CheckpointPolicy::Disabled,
        |draft, value| {
            draft.wanted.checkpoint_policy = if value {
                CheckpointPolicy::default()
            } else {
                CheckpointPolicy::Disabled
            };
        },
    )?;
    if policy != CheckpointPolicy::Disabled {
        let is_standard = policy == CheckpointPolicy::Standard;
        form.choices(
            &[
                (
                    false,
                    "Production: consistent data, made with the backup services of the guest",
                ),
                (true, "Standard: with the memory and the running programs"),
            ],
            &is_standard,
            |draft, value| {
                draft.wanted.checkpoint_policy = if value {
                    CheckpointPolicy::Standard
                } else {
                    CheckpointPolicy::default()
                };
            },
        )?;
        if !is_standard {
            form.check(
                "Make a standard checkpoint when the guest cannot make a production one",
                policy == CheckpointPolicy::ProductionOrStandard,
                |draft, value| {
                    draft.wanted.checkpoint_policy = if value {
                        CheckpointPolicy::ProductionOrStandard
                    } else {
                        CheckpointPolicy::ProductionOnly
                    };
                },
            )?;
        }
        form.check(
            "Make a checkpoint automatically when the virtual machine starts",
            settings.has_automatic_checkpoints,
            |draft, value| draft.wanted.has_automatic_checkpoints = value,
        )?;
    }
    form.heading("Files")?;
    let reason = why_not(&settings, Edit::CheckpointFolder);
    if !settings.is_checkpoint
        && let Some(reason) = &reason
    {
        form.note(reason)?;
    }
    form.set_editable(reason.is_none());
    form.path(
        "Folder for the configuration and the saved state of checkpoints:",
        &settings.checkpoint_folder,
        PathKind::Folder,
        |draft, value| draft.wanted.checkpoint_folder = value,
    )
}

pub(super) fn smart_paging(form: &VmForm) -> Result<()> {
    begin(form, "Smart Paging", Edit::SmartPaging)?;
    form.note("When a virtual machine with dynamic memory restarts and the server is short of memory, Hyper-V pages to a file for a while.")?;
    let folder = form.draft().wanted.smart_paging_folder.clone();
    form.path("Folder for the file:", &folder, PathKind::Folder, |draft, value| {
        draft.wanted.smart_paging_folder = value;
    })
}

pub(super) fn start_action(form: &VmForm) -> Result<()> {
    begin(form, "Automatic Start", Edit::StartAction)?;
    form.note("What to do with the virtual machine when the server starts.")?;
    let (action, delay) = {
        let settings = &form.draft().wanted;
        (settings.start_action, settings.start_delay_secs)
    };
    let options = [
        AutoStartAction::Nothing,
        AutoStartAction::StartIfRunning,
        AutoStartAction::AlwaysStart,
    ]
    .map(|action| (action, action.label()));
    form.choices(&options, &action, |draft, value| draft.wanted.start_action = value)?;
    if action != AutoStartAction::Nothing {
        form.heading("Delay")?;
        form.number(
            "Seconds to wait before it starts:",
            u64::from(delay),
            0..=1_000_000_000,
            |draft, value| draft.wanted.start_delay_secs = small(value),
        )?;
        form.note("Different delays keep the virtual machines from competing for the server when it starts.")?;
    }
    Ok(())
}

pub(super) fn stop_action(form: &VmForm) -> Result<()> {
    begin(form, "Automatic Stop", Edit::StopAction)?;
    form.note("What to do with the virtual machine when the server shuts down.")?;
    let action = form.draft().wanted.stop_action;
    let options = [AutoStopAction::Save, AutoStopAction::TurnOff, AutoStopAction::ShutDown]
        .map(|action| (action, action.label()));
    form.choices(&options, &action, |draft, value| draft.wanted.stop_action = value)?;
    match action {
        AutoStopAction::Save => {
            form.note("While the virtual machine runs, Hyper-V keeps disk space free for all of its memory.")
        }
        AutoStopAction::TurnOff => form.warning("The guest loses what it did not write to its disks."),
        AutoStopAction::ShutDown => form.note("Needs the shutdown integration service in the guest."),
    }
}
