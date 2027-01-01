//! Settings of a replication that is set up already.

use hvmanager_core::{
    Edit, ReplicationAuthentication, ReplicationLink, ReplicationMode, ReplicationSettings, VmReplicationDetails,
};
use rustolonia::{CivilTime, Result};

use super::{VmDraft, VmForm, begin};
use crate::dialogs::replication::{certificate_choice, interval_label};

fn settings_of(details: &mut VmReplicationDetails, link: ReplicationLink) -> Option<&mut ReplicationSettings> {
    match link {
        ReplicationLink::Primary => Some(&mut details.settings),
        ReplicationLink::Extended => details.extended_settings.as_mut(),
    }
}

fn on_link<T>(
    link: ReplicationLink,
    change: impl Fn(&mut ReplicationSettings, T) + 'static,
) -> impl Fn(&mut VmDraft, T) + 'static {
    move |draft, value| {
        let details = draft.wanted.replication.as_mut();
        if let Some(settings) = details.and_then(|details| settings_of(details, link)) {
            change(settings, value);
        }
    }
}

/// The page of a link, and its settings. Only the server that sends the changes can edit them.
fn open(form: &VmForm, title: &str, link: ReplicationLink) -> Result<Option<ReplicationSettings>> {
    begin(form, title, Edit::Replication)?;
    let Some(mut details) = form.draft().wanted.replication.clone() else {
        return Ok(None);
    };
    let is_sender = match link {
        ReplicationLink::Primary => details.info.mode == ReplicationMode::Primary,
        ReplicationLink::Extended => details.info.mode == ReplicationMode::Replica,
    };
    if !is_sender {
        form.note("These settings can only change on the server that sends the changes.")?;
        form.set_editable(false);
    }
    Ok(settings_of(&mut details, link).cloned())
}

pub(super) fn connection(form: &VmForm, link: ReplicationLink) -> Result<()> {
    let Some(settings) = open(form, "Replication", link)? else {
        return Ok(());
    };
    form.fact("Primary server:", &settings.primary_server)?;
    form.fact("Replica server:", &settings.replica_server)?;
    form.number(
        "Port of the Replica server:",
        u64::from(settings.replica_port),
        1..=65535,
        on_link(link, |settings, value| {
            settings.replica_port = u16::try_from(value).unwrap_or(u16::MAX);
        }),
    )?;
    form.heading("Authentication")?;
    form.choices(
        &[
            (
                ReplicationAuthentication::Kerberos,
                "Kerberos, over HTTP: the data is not encrypted",
            ),
            (
                ReplicationAuthentication::Certificate,
                "Certificates, over HTTPS: the data is encrypted",
            ),
        ],
        &settings.authentication,
        on_link(link, |settings, value: ReplicationAuthentication| {
            // Follow the default port, but keep one that was chosen.
            if settings.replica_port == settings.authentication.default_port() {
                settings.replica_port = value.default_port();
            }
            settings.authentication = value;
        }),
    )?;
    if settings.authentication == ReplicationAuthentication::Certificate {
        certificates(form, link, &settings.certificate_thumbprint)?;
    }
    form.heading("Transfer")?;
    let options = ReplicationSettings::INTERVALS_SECS.map(|seconds| (seconds, interval_label(seconds)));
    form.note("How often the changes are sent:")?;
    form.choices(
        &options,
        &settings.interval_secs,
        on_link(link, |settings, value| settings.interval_secs = value),
    )?;
    form.check(
        "Compress the data sent over the network",
        settings.compression,
        on_link(link, |settings, value| settings.compression = value),
    )?;
    form.check(
        "Connect directly, without the proxy server of this host",
        settings.bypass_proxy,
        on_link(link, |settings, value| settings.bypass_proxy = value),
    )?;
    Ok(())
}

fn certificates(form: &VmForm, link: ReplicationLink, current: &str) -> Result<()> {
    if !form.is_editable() {
        return form.fact("Certificate:", current);
    }
    let known = form.draft().certificates.clone();
    if let Some(known) = known {
        return certificate_choice(
            form,
            &known,
            current,
            on_link(link, |settings, thumbprint| {
                settings.certificate_thumbprint = thumbprint
            }),
        );
    }
    form.fact("Certificate:", current)?;
    form.load(
        "Reading the certificates of the server…",
        |client| Box::pin(async move { client.replication_certificates().await }),
        |form, certificates| form.change(|draft| draft.certificates = Some(certificates)),
    );
    Ok(())
}

pub(super) fn disks(form: &VmForm) -> Result<()> {
    form.title("Replicated Virtual Hard Disks")?;
    form.note("The disks to replicate are chosen when replication is enabled. To change them, remove the replication and enable it again.")?;
    let Some(details) = form.draft().saved.replication.clone() else {
        return Ok(());
    };
    let (included, excluded): (Vec<_>, Vec<_>) = details.disks.iter().partition(|disk| {
        let included = details.settings.included_disks.iter();
        included
            .into_iter()
            .any(|path| path.eq_ignore_ascii_case(&disk.setting_path))
    });
    for (title, disks) in [("Replicated", included), ("Not replicated", excluded)] {
        form.heading(title)?;
        if disks.is_empty() {
            form.note("None")?;
        }
        for disk in disks {
            form.paragraph(&disk.file_path)?;
        }
    }
    Ok(())
}

pub(super) fn recovery_points(form: &VmForm, link: ReplicationLink) -> Result<()> {
    let Some(settings) = open(form, "Recovery Points", link)? else {
        return Ok(());
    };
    form.note("A failover starts from a recovery point. Older ones help when a problem was replicated too, and take room on the Replica server.")?;
    let keeps_more = settings.recovery_history != 0;
    form.choices(
        &[
            (false, "Keep only the latest recovery point"),
            (true, "Keep more recovery points, one for each hour"),
        ],
        &keeps_more,
        on_link(link, |settings, value: bool| {
            settings.recovery_history = if value { 4 } else { 0 };
            if !value {
                settings.app_consistent_interval_hours = 0;
            }
        }),
    )?;
    if !keeps_more {
        return Ok(());
    }
    form.number(
        "Hours to keep:",
        u64::from(settings.recovery_history),
        1..=u64::from(ReplicationSettings::MAX_RECOVERY_HISTORY),
        on_link(link, |settings, value| {
            settings.recovery_history = u16::try_from(value).unwrap_or(1);
        }),
    )?;
    // They are made on the primary server only.
    if link == ReplicationLink::Extended {
        return Ok(());
    }
    let is_consistent = settings.app_consistent_interval_hours != 0;
    form.toggle(
        "Also make application-consistent recovery points, with the Volume Shadow Copy Service of the guest",
        is_consistent,
        on_link(link, |settings, value: bool| {
            settings.app_consistent_interval_hours = if value { 4 } else { 0 };
        }),
    )?;
    if is_consistent {
        form.number(
            "Hours between them:",
            u64::from(settings.app_consistent_interval_hours),
            1..=u64::from(ReplicationSettings::MAX_APP_CONSISTENT_INTERVAL_HOURS),
            on_link(link, |settings, value| {
                settings.app_consistent_interval_hours = u16::try_from(value).unwrap_or(1);
            }),
        )?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resynchronization {
    Manual,
    Always,
    Window,
}

/// The last minute of a day: a window from midnight to it is the whole day.
const LAST_MINUTE: u16 = 23 * 60 + 59;

impl Resynchronization {
    const fn of(settings: &ReplicationSettings) -> Self {
        if !settings.auto_resynchronize {
            Self::Manual
        } else if settings.auto_resynchronize_start_mins == 0 && settings.auto_resynchronize_end_mins >= LAST_MINUTE {
            Self::Always
        } else {
            Self::Window
        }
    }
}

fn clock(minutes: u16) -> CivilTime {
    let hour = u8::try_from(minutes / 60 % 24).unwrap_or(0);
    let minute = u8::try_from(minutes % 60).unwrap_or(0);
    CivilTime::hm(hour, minute).unwrap_or(crate::dialogs::replication::MIDNIGHT)
}

fn minutes(time: CivilTime) -> u16 {
    u16::from(time.hour()) * 60 + u16::from(time.minute())
}

pub(super) fn resynchronization(form: &VmForm, link: ReplicationLink) -> Result<()> {
    let Some(settings) = open(form, "Resynchronization", link)? else {
        return Ok(());
    };
    form.note("After some failures both copies must be compared in full, which takes long and loads the disks and the network. Choose when this starts.")?;
    let current = Resynchronization::of(&settings);
    form.choices(
        &[
            (Resynchronization::Manual, "Only when \"Resume Replication\" is used"),
            (Resynchronization::Always, "Automatically, at any time"),
            (Resynchronization::Window, "Automatically, between these hours:"),
        ],
        &current,
        on_link(link, |settings, value| {
            settings.auto_resynchronize = value != Resynchronization::Manual;
            let (start, end) = if value == Resynchronization::Window {
                (18 * 60 + 30, 6 * 60)
            } else {
                (0, LAST_MINUTE)
            };
            settings.auto_resynchronize_start_mins = start;
            settings.auto_resynchronize_end_mins = end;
        }),
    )?;
    if current == Resynchronization::Window {
        form.time(
            "From:",
            clock(settings.auto_resynchronize_start_mins),
            on_link(link, |settings, time| {
                settings.auto_resynchronize_start_mins = minutes(time);
            }),
        )?;
        form.time(
            "To:",
            clock(settings.auto_resynchronize_end_mins),
            on_link(link, |settings, time| {
                settings.auto_resynchronize_end_mins = minutes(time);
            }),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_is_kept_in_minutes() {
        assert_eq!(minutes(clock(18 * 60 + 30)), 18 * 60 + 30);
        let mut settings = ReplicationSettings {
            auto_resynchronize: true,
            auto_resynchronize_start_mins: 0,
            auto_resynchronize_end_mins: LAST_MINUTE,
            ..Default::default()
        };
        assert_eq!(Resynchronization::of(&settings), Resynchronization::Always);
        settings.auto_resynchronize_end_mins = 360;
        assert_eq!(Resynchronization::of(&settings), Resynchronization::Window);
    }
}
