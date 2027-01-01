//! Hyper-V Replica: the wizard, the failover dialogs, and what each operation of the menu does.

use hvmanager_core::{
    EnableReplicationSpec, HostCertificate, HostTime, InitialReplicationMethod, InitialReplicationSpec,
    PlannedFailoverSpec, PlannedFailoverStep, RecoveryPoint, ReplicableDisk, ReplicationAction,
    ReplicationAuthentication, ReplicationKind, ReplicationLink, ReplicationSettings, ReplicationState,
    ReplicationWizardKind, VmReplicationDetails, VmSummary,
};
use rustolonia::{CivilDate, CivilTime, Result};

use super::browse::PathKind;
use super::form::{Dialog, Form, Page, open_dialog};
use super::open_confirm_dialog;
use super::replication_health::open_replication_health;
use crate::backend::Lane;
use crate::state::AppState;

/// Do an operation of the Replication menu, after the questions that it needs.
pub fn open_replication_action(
    state: &AppState,
    server_key: &str,
    vm: &VmSummary,
    action: ReplicationAction,
) -> Result<()> {
    use ReplicationAction as Action;
    let name = &vm.name;
    match action {
        Action::Enable => {
            open_wizard(state, server_key, vm, ReplicationWizardKind::Enable);
            Ok(())
        }
        Action::Extend => {
            open_wizard(state, server_key, vm, ReplicationWizardKind::Extend);
            Ok(())
        }
        Action::Reverse => {
            open_wizard(state, server_key, vm, ReplicationWizardKind::Reverse);
            Ok(())
        }
        Action::StartInitialReplication => open_initial_replication(state, server_key, vm),
        Action::ImportInitialReplica => open_import_initial_replica(state, server_key, vm),
        Action::PlannedFailover => open_planned_failover(state, server_key, vm),
        Action::Failover => open_failover(state, server_key, vm, false),
        Action::TestFailover => open_failover(state, server_key, vm, true),
        Action::ViewHealth => {
            open_replication_health(state, server_key, vm);
            Ok(())
        }
        Action::Resume(link) if link_state(vm, link) == ReplicationState::ResynchronizationRequired => {
            open_resynchronize(state, server_key, vm)
        }
        Action::Remove => open_remove(state, server_key, vm),
        Action::CommitFailover => confirm(
            state,
            server_key,
            vm,
            action,
            &format!(
                "Remove the recovery points of '{name}'? The failover becomes final: it can no longer be cancelled, and no other recovery point can be chosen."
            ),
        ),
        Action::CancelFailover => confirm(
            state,
            server_key,
            vm,
            action,
            &format!(
                "Cancel the failover of '{name}'? Everything that changed in it since the failover is lost, and it waits for changes of the primary server again."
            ),
        ),
        Action::StopTestFailover => confirm(
            state,
            server_key,
            vm,
            action,
            &format!(
                "Stop testing? The test virtual machine of '{name}' is turned off and deleted. The replica itself stays."
            ),
        ),
        Action::StopInitialReplication(_) => confirm(
            state,
            server_key,
            vm,
            action,
            &format!("Cancel the initial replication of '{name}'? What was already sent is sent again next time."),
        ),
        Action::ContinueWithExtendedReplica => confirm(
            state,
            server_key,
            vm,
            action,
            &format!(
                "Replicate '{name}' to '{}' from now on? This server becomes its primary, and the link to '{}' is removed.",
                vm.replication.extended_replica_server, vm.replication.primary_server
            ),
        ),
        Action::Pause(_)
        | Action::Resume(_)
        | Action::StopResynchronization(_)
        | Action::StopDiskUpdate
        | Action::CancelPlannedFailover => {
            run_action(state, server_key, vm, action);
            Ok(())
        }
    }
}

fn link_state(vm: &VmSummary, link: ReplicationLink) -> ReplicationState {
    match link {
        ReplicationLink::Primary => vm.replication.relationship.state,
        ReplicationLink::Extended => vm
            .replication
            .extended
            .as_ref()
            .map(|link| link.state)
            .unwrap_or_default(),
    }
}

/// The operations as a list of buttons, for the menu bar whose items are fixed.
pub fn open_replication_menu(state: &AppState, server_key: &str, vm: &VmSummary) -> Result<()> {
    open_dialog(
        state,
        server_key,
        Dialog {
            title: format!("Replication of {}", vm.name),
            size: (420.0, 420.0),
            accept: "Close",
            is_danger: false,
            finishes_early: false,
            pages: vec![Page::new("Replication", |form: &Form<VmSummary>| {
                let vm = form.draft().clone();
                form.fact("Role:", vm.replication.mode.label())?;
                form.fact("State:", vm.replication.relationship.state.label())?;
                let actions = vm
                    .replication
                    .available_actions(vm.state == hvmanager_core::VmState::Paused);
                if actions.is_empty() {
                    form.note("Nothing can be done now.")?;
                }
                for action in actions {
                    let vm = vm.clone();
                    form.buttons(vec![(
                        action.label(),
                        Box::new(move |form| {
                            let _ = open_replication_action(&form.state, &form.server_key, &vm, action);
                            form.close();
                        }),
                    )])?;
                }
                Ok(())
            })],
            submit: Form::close,
        },
        vm.clone(),
    )?;
    Ok(())
}

fn confirm(
    state: &AppState,
    server_key: &str,
    vm: &VmSummary,
    action: ReplicationAction,
    question: &str,
) -> Result<()> {
    let (st, key, target) = (state.clone(), server_key.to_owned(), vm.clone());
    let title = action.label().trim_end_matches('…');
    open_confirm_dialog(state, title, question, title, true, move || {
        run_action(&st, &key, &target, action);
    })
}

fn run_action(state: &AppState, server_key: &str, vm: &VmSummary, action: ReplicationAction) {
    let title = action.label().trim_end_matches('…');
    let vm_id = vm.id.clone();
    state.run_operation(
        server_key,
        Lane::Dedicated,
        format!("{title}: {}…", vm.name),
        format!("{title}: {} succeeded.", vm.name),
        move |client| Box::pin(async move { client.replication_action(&vm_id, action).await }),
    );
}

// -------------------------------------------------------------------------
// Schedules
// -------------------------------------------------------------------------

fn date_time_of(time: HostTime) -> (CivilDate, CivilTime) {
    let date = CivilDate::ymd(i32::from(time.year), time.month, time.day);
    let clock = CivilTime::hm(time.hour, time.minute);
    (
        date.or_else(|| CivilDate::ymd(2000, 1, 1)).unwrap_or(FALLBACK_DATE),
        clock.unwrap_or(MIDNIGHT),
    )
}

const FALLBACK_DATE: CivilDate = match CivilDate::ymd(2000, 1, 1) {
    Some(date) => date,
    None => panic!("a valid date"),
};
pub(super) const MIDNIGHT: CivilTime = match CivilTime::hm(0, 0) {
    Some(time) => time,
    None => panic!("a valid time"),
};

fn host_time_of(date: CivilDate, time: CivilTime, utc_offset_mins: i16) -> HostTime {
    HostTime {
        year: u16::try_from(date.year()).unwrap_or(0),
        month: date.month(),
        day: date.day(),
        hour: time.hour(),
        minute: time.minute(),
        utc_offset_mins,
    }
}

/// When to start something that takes long: now, or at a time of the host's clock.
#[derive(Clone, Default)]
struct Schedule {
    is_later: bool,
    now: HostTime,
    start: HostTime,
}

impl Schedule {
    fn new(now: HostTime) -> Self {
        Self {
            is_later: false,
            now,
            start: now,
        }
    }

    fn problem(&self) -> Option<String> {
        if !self.is_later {
            return None;
        }
        if !self.start.is_after(self.now) {
            return Some("The start time is in the past.".to_owned());
        }
        // Hyper-V accepts a week at most.
        let days = days_since_epoch(self.start) - days_since_epoch(self.now);
        (days > 7).then(|| "The start time must be within the next seven days.".to_owned())
    }

    fn to_dmtf(&self) -> Option<String> {
        self.is_later.then(|| self.start.to_dmtf())
    }

    fn label(&self) -> String {
        if self.is_later {
            format!("On {} (time of the server)", self.start)
        } else {
            "Immediately".to_owned()
        }
    }

    fn set_start(&mut self, date: CivilDate, time: CivilTime) {
        self.start = host_time_of(date, time, self.now.utc_offset_mins);
    }
}

/// Day number of a civil date (proleptic Gregorian).
fn days_since_epoch(time: HostTime) -> i64 {
    let month = i64::from(time.month);
    let year = i64::from(time.year) - i64::from(month <= 2);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + i64::from(time.day) - 1;
    365 * year + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + day_of_year
}

/// Draws the schedule of a draft that has one.
fn schedule_controls<D: HasSchedule + 'static>(form: &Form<D>) -> Result<()> {
    let schedule = form.draft().schedule().clone();
    form.heading("Start")?;
    form.choices(
        &[(false, "Immediately"), (true, "At a scheduled time")],
        &schedule.is_later,
        |draft, value| draft.schedule_mut().is_later = value,
    )?;
    if schedule.is_later {
        form.date_time(
            "Date and time on the server:",
            date_time_of(schedule.start),
            |draft, date, time| draft.schedule_mut().set_start(date, time),
        )?;
    }
    Ok(())
}

trait HasSchedule {
    fn schedule(&self) -> &Schedule;
    fn schedule_mut(&mut self) -> &mut Schedule;
}

// -------------------------------------------------------------------------
// Wizard
// -------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum InitialMethod {
    #[default]
    Network,
    Media,
    Existing,
}

struct WizardDraft {
    vm_id: String,
    vm_name: String,
    kind: ReplicationWizardKind,
    settings: ReplicationSettings,
    disks: Vec<ReplicableDisk>,
    certificates: Vec<HostCertificate>,
    keeps_recovery_points: bool,
    makes_consistent_points: bool,
    /// An extended link cannot be faster than the one that feeds it, nor use 30 seconds.
    min_interval_secs: u16,
    /// Nothing is missing on the other side of a planned failover.
    needs_initial: bool,
    method: InitialMethod,
    export_path: String,
    schedule: Schedule,
}

impl HasSchedule for WizardDraft {
    fn schedule(&self) -> &Schedule {
        &self.schedule
    }

    fn schedule_mut(&mut self) -> &mut Schedule {
        &mut self.schedule
    }
}

impl WizardDraft {
    fn new(
        kind: ReplicationWizardKind,
        details: VmReplicationDetails,
        certificates: Vec<HostCertificate>,
        now: HostTime,
    ) -> Self {
        let mut settings = details.settings;
        let min_interval_secs = match kind {
            ReplicationWizardKind::Extend => settings.interval_secs.max(300),
            ReplicationWizardKind::Enable | ReplicationWizardKind::Reverse => 30,
        };
        let all_disks = || details.disks.iter().map(|disk| disk.setting_path.clone()).collect();
        match kind {
            ReplicationWizardKind::Enable => settings.included_disks = all_disks(),
            ReplicationWizardKind::Extend => {
                settings.link = ReplicationLink::Extended;
                settings.replica_server.clear();
                settings.replica_host.clear();
                settings.included_disks = all_disks();
                settings.app_consistent_interval_hours = 0;
                settings.interval_secs = min_interval_secs;
            }
            ReplicationWizardKind::Reverse => {
                // The former primary becomes the replica.
                settings.replica_server = std::mem::take(&mut settings.primary_server);
                settings.replica_host = std::mem::take(&mut settings.primary_host);
                settings.included_disks = all_disks();
            }
        }
        Self {
            vm_id: details.vm_id,
            vm_name: details.vm_name,
            kind,
            keeps_recovery_points: settings.recovery_history > 0,
            makes_consistent_points: settings.app_consistent_interval_hours > 0,
            needs_initial: !(kind == ReplicationWizardKind::Reverse
                && details.info.relationship.failed_over_kind == ReplicationKind::Planned),
            min_interval_secs,
            settings,
            disks: details.disks,
            certificates,
            method: InitialMethod::default(),
            export_path: String::new(),
            schedule: Schedule::new(now),
        }
    }

    fn spec(&self) -> EnableReplicationSpec {
        let mut settings = self.settings.clone();
        if !self.keeps_recovery_points {
            settings.recovery_history = 0;
        }
        if !self.makes_consistent_points || !self.keeps_recovery_points {
            settings.app_consistent_interval_hours = 0;
        }
        EnableReplicationSpec {
            vm_id: self.vm_id.clone(),
            kind: self.kind,
            settings,
            initial: self.needs_initial.then(|| InitialReplicationSpec {
                method: self.initial_method(),
                start_time: self.start_time(),
            }),
        }
    }

    fn initial_method(&self) -> InitialReplicationMethod {
        match self.method {
            InitialMethod::Network => InitialReplicationMethod::OverNetwork,
            InitialMethod::Media => InitialReplicationMethod::ExternalMedia {
                export_path: self.export_path.trim().to_owned(),
            },
            InitialMethod::Existing => InitialReplicationMethod::ExistingReplica,
        }
    }

    /// An export starts at once.
    fn start_time(&self) -> Option<String> {
        (self.method != InitialMethod::Media)
            .then(|| self.schedule.to_dmtf())
            .flatten()
    }

    fn initial_problem(&self) -> Option<String> {
        if self.method == InitialMethod::Media {
            return self
                .export_path
                .trim()
                .is_empty()
                .then(|| "Enter the folder to export the initial copy to.".to_owned());
        }
        self.schedule.problem()
    }

    fn method_label(&self) -> String {
        match self.method {
            InitialMethod::Network => "Over the network".to_owned(),
            InitialMethod::Media => format!("Export to {}", self.export_path.trim()),
            InitialMethod::Existing => "From the copy that the Replica server already has".to_owned(),
        }
    }
}

fn open_wizard(state: &AppState, server_key: &str, vm: &VmSummary, kind: ReplicationWizardKind) {
    let vm_id = vm.id.clone();
    let key = server_key.to_owned();
    state.run(
        server_key,
        Lane::Shared,
        format!("Reading the replication settings of {}…", vm.name),
        move |client| {
            Box::pin(async move {
                let details = client.replication_details(&vm_id).await?;
                // Only certificate authentication needs them.
                let certificates = client.replication_certificates().await.unwrap_or_default();
                let now = client.host_time().await?;
                Ok(WizardDraft::new(kind, details, certificates, now))
            })
        },
        move |state, result| match result {
            Ok(draft) => {
                if let Err(err) = show_wizard(state, &key, draft) {
                    state.report_error(err.to_string());
                }
            }
            Err(err) => state.report_error(err.to_string()),
        },
    );
}

fn show_wizard(state: &AppState, server_key: &str, draft: WizardDraft) -> Result<()> {
    let verb = match draft.kind {
        ReplicationWizardKind::Enable => "Enable",
        ReplicationWizardKind::Extend => "Extend",
        ReplicationWizardKind::Reverse => "Reverse",
    };
    open_dialog(
        state,
        server_key,
        Dialog {
            title: format!("{verb} Replication of {}", draft.vm_name),
            size: (760.0, 560.0),
            accept: "Finish",
            is_danger: false,
            finishes_early: false,
            pages: vec![
                Page::new("Replica Server", server_page).checked(|draft| {
                    draft
                        .settings
                        .replica_server
                        .trim()
                        .is_empty()
                        .then(|| "Enter the name of the Replica server.".to_owned())
                }),
                Page::new("Connection", connection_page).checked(connection_problem),
                Page::new("Virtual Hard Disks", disks_page)
                    .shown_if(|draft| draft.kind == ReplicationWizardKind::Enable)
                    .checked(|draft| draft.settings.problem()),
                Page::new("Replication Frequency", frequency_page),
                Page::new("Recovery Points", recovery_points_page),
                Page::new("Initial Replication", initial_page)
                    .shown_if(|draft| draft.needs_initial)
                    .checked(WizardDraft::initial_problem),
                Page::new("Summary", summary_page).checked(|draft| draft.spec().settings.problem()),
            ],
            submit: |form| {
                let spec = form.draft().spec();
                form.submit(
                    Lane::Dedicated,
                    "Setting up the replication…",
                    "Replication is set up.",
                    move |client| Box::pin(async move { client.enable_replication(&spec).await }),
                );
            },
        },
        draft,
    )?;
    Ok(())
}

fn server_page(form: &Form<WizardDraft>) -> Result<()> {
    let (kind, server) = {
        let draft = form.draft();
        (draft.kind, draft.settings.replica_server.clone())
    };
    form.note(match kind {
        ReplicationWizardKind::Enable => {
            "The Replica server receives the changes of the virtual machine, and can run it when this server fails."
        }
        ReplicationWizardKind::Extend => "A third server that receives the changes from this Replica server.",
        ReplicationWizardKind::Reverse => {
            "The server that receives the changes from now on: usually the former primary."
        }
    })?;
    form.text("Replica server:", &server, |draft, value| {
        draft.settings.replica_server = value;
    })?;
    form.note("The name must be the one in the server's certificate or Kerberos account. For a cluster, enter the name of its Replica Broker.")
}

fn connection_problem(draft: &WizardDraft) -> Option<String> {
    let settings = &draft.settings;
    if settings.replica_port == 0 {
        return Some("The port must be between 1 and 65535.".to_owned());
    }
    (settings.authentication == ReplicationAuthentication::Certificate && settings.certificate_thumbprint.is_empty())
        .then(|| "Select a certificate.".to_owned())
}

fn connection_page(form: &Form<WizardDraft>) -> Result<()> {
    let (settings, certificates) = {
        let draft = form.draft();
        (draft.settings.clone(), draft.certificates.clone())
    };
    form.fact("Replica server:", &settings.replica_server)?;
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
        |draft, value| {
            let settings = &mut draft.settings;
            // Follow the default port, but keep one that was chosen.
            if settings.replica_port == settings.authentication.default_port() {
                settings.replica_port = value.default_port();
            }
            settings.authentication = value;
        },
    )?;
    form.number(
        "Port of the Replica server:",
        u64::from(settings.replica_port),
        1..=65535,
        |draft, value| draft.settings.replica_port = u16::try_from(value).unwrap_or(u16::MAX),
    )?;
    if settings.authentication == ReplicationAuthentication::Certificate {
        certificate_choice(
            form,
            &certificates,
            &settings.certificate_thumbprint,
            |draft, thumbprint| {
                draft.settings.certificate_thumbprint = thumbprint;
            },
        )?;
    }
    form.check(
        "Compress the data sent over the network",
        settings.compression,
        |draft, value| draft.settings.compression = value,
    )?;
    form.check(
        "Connect directly, without the proxy server of this host",
        settings.bypass_proxy,
        |draft, value| draft.settings.bypass_proxy = value,
    )?;
    form.buttons(vec![(
        "Test Connection",
        Box::new(|form| {
            if let Some(problem) = connection_problem(&form.draft()) {
                form.show_error(problem);
                return;
            }
            let settings = form.draft().settings.clone();
            form.load(
                "Connecting to the Replica server…",
                move |client| Box::pin(async move { client.test_replication_connection(&settings).await }),
                |form, ()| form.show_message("The Replica server accepts this server."),
            );
        }),
    )])
}

/// A list of the host's certificates that can authenticate replication.
pub(super) fn certificate_choice<D: 'static>(
    form: &Form<D>,
    certificates: &[HostCertificate],
    current: &str,
    set: impl Fn(&mut D, String) + 'static,
) -> Result<()> {
    if certificates.is_empty() {
        form.warning(
            "No certificate of this server can be used. It needs one in its personal store with its private key, for client and server authentication, issued to the name of the server.",
        )?;
        return Ok(());
    }
    let labels: Vec<String> = certificates
        .iter()
        .map(|certificate| {
            format!(
                "{} — issued by {}, valid until {}",
                certificate.subject, certificate.issuer, certificate.not_after
            )
        })
        .collect();
    let selected = certificates
        .iter()
        .position(|certificate| certificate.thumbprint.eq_ignore_ascii_case(current));
    let thumbprints: Vec<String> = certificates
        .iter()
        .map(|certificate| certificate.thumbprint.clone())
        .collect();
    form.select("Certificate:", &labels, selected, move |form, index| {
        if let Some(thumbprint) = thumbprints.get(index) {
            set(&mut form.draft_mut(), thumbprint.clone());
        }
    })?;
    if selected.is_none() && !current.is_empty() {
        form.warning(&format!(
            "The certificate in use, {current}, is not among the usable certificates of this server."
        ))?;
    }
    Ok(())
}

fn disks_page(form: &Form<WizardDraft>) -> Result<()> {
    form.note("Clear the disks that the replica can do without, such as one that only has a paging file. A failover without a disk that the system needs does not start.")?;
    disk_choice(
        form,
        |draft| (draft.disks.clone(), draft.settings.included_disks.clone()),
        |draft| &mut draft.settings.included_disks,
    )
}

/// Check boxes for the disks to replicate.
pub(super) fn disk_choice<D: 'static>(
    form: &Form<D>,
    get: fn(&D) -> (Vec<ReplicableDisk>, Vec<String>),
    included: fn(&mut D) -> &mut Vec<String>,
) -> Result<()> {
    let (disks, selected) = get(&form.draft());
    if disks.is_empty() {
        form.warning("This virtual machine has no virtual hard disk that can be replicated.")?;
    }
    for disk in disks {
        let is_included = selected
            .iter()
            .any(|path| path.eq_ignore_ascii_case(&disk.setting_path));
        form.check_box(&disk.file_path, is_included, move |form, value| {
            let mut draft = form.draft_mut();
            let list = included(&mut draft);
            list.retain(|path| !path.eq_ignore_ascii_case(&disk.setting_path));
            if value {
                list.push(disk.setting_path.clone());
            }
        })?;
    }
    Ok(())
}

pub(super) const fn interval_label(seconds: u16) -> &'static str {
    match seconds {
        30 => "30 seconds",
        900 => "15 minutes",
        _ => "5 minutes",
    }
}

fn frequency_page(form: &Form<WizardDraft>) -> Result<()> {
    let (minimum, interval) = {
        let draft = form.draft();
        (draft.min_interval_secs, draft.settings.interval_secs)
    };
    form.note("How often the changes are sent. What changed since the last time is lost in an unplanned failover.")?;
    let options: Vec<(u16, &str)> = ReplicationSettings::INTERVALS_SECS
        .into_iter()
        .filter(|seconds| *seconds >= minimum)
        .map(|seconds| (seconds, interval_label(seconds)))
        .collect();
    form.choices(&options, &interval, |draft, value| draft.settings.interval_secs = value)
}

fn recovery_points_page(form: &Form<WizardDraft>) -> Result<()> {
    let (kind, settings, keeps, consistent) = {
        let draft = form.draft();
        (
            draft.kind,
            draft.settings.clone(),
            draft.keeps_recovery_points,
            draft.makes_consistent_points,
        )
    };
    form.note("A failover starts from a recovery point. Older ones help when a problem was replicated too, and take room on the Replica server.")?;
    form.choices(
        &[
            (false, "Keep only the latest recovery point"),
            (true, "Keep more recovery points, one for each hour"),
        ],
        &keeps,
        |draft, value| {
            draft.keeps_recovery_points = value;
            if value && draft.settings.recovery_history == 0 {
                draft.settings.recovery_history = 4;
            }
        },
    )?;
    if !keeps {
        return Ok(());
    }
    form.number(
        "Hours to keep:",
        u64::from(settings.recovery_history),
        1..=u64::from(ReplicationSettings::MAX_RECOVERY_HISTORY),
        |draft, value| draft.settings.recovery_history = u16::try_from(value).unwrap_or(1),
    )?;
    // They are made on the primary server only.
    if kind == ReplicationWizardKind::Extend {
        return Ok(());
    }
    form.toggle(
        "Also make application-consistent recovery points, with the Volume Shadow Copy Service of the guest",
        consistent,
        |draft, value| {
            draft.makes_consistent_points = value;
            if value && draft.settings.app_consistent_interval_hours == 0 {
                draft.settings.app_consistent_interval_hours = 4;
            }
        },
    )?;
    if consistent {
        form.number(
            "Hours between them:",
            u64::from(settings.app_consistent_interval_hours),
            1..=u64::from(ReplicationSettings::MAX_APP_CONSISTENT_INTERVAL_HOURS),
            |draft, value| draft.settings.app_consistent_interval_hours = u16::try_from(value).unwrap_or(1),
        )?;
    }
    Ok(())
}

fn initial_page(form: &Form<WizardDraft>) -> Result<()> {
    form.note("The Replica server needs a full copy of the selected disks before it can receive changes.")?;
    initial_controls(form)
}

fn initial_controls(form: &Form<WizardDraft>) -> Result<()> {
    let (method, export_path) = {
        let draft = form.draft();
        (draft.method, draft.export_path.clone())
    };
    form.choices(
        &[
            (InitialMethod::Network, "Send it over the network"),
            (
                InitialMethod::Media,
                "Export it to a folder, to carry it on an external drive",
            ),
            (
                InitialMethod::Existing,
                "Use a copy of the virtual machine that is on the Replica server already",
            ),
        ],
        &method,
        |draft, value| draft.method = value,
    )?;
    match method {
        InitialMethod::Media => {
            form.path("Export to:", &export_path, PathKind::Folder, |draft, value| {
                draft.export_path = value
            })?;
            form.note("Then use \"Import Initial Replica\" on the Replica server.")
        }
        InitialMethod::Existing => {
            form.note("Restore a backup of the virtual machine there first, turned off and with the same identifier. Only the differences are sent.")?;
            schedule_controls(form)
        }
        InitialMethod::Network => schedule_controls(form),
    }
}

fn summary_page(form: &Form<WizardDraft>) -> Result<()> {
    let draft = form.draft();
    let spec = draft.spec();
    let settings = &spec.settings;
    form.fact("Virtual machine:", &draft.vm_name)?;
    form.fact(
        "Replica server:",
        &format!("{}, port {}", settings.replica_server.trim(), settings.replica_port),
    )?;
    form.fact("Authentication:", settings.authentication.label())?;
    if settings.authentication == ReplicationAuthentication::Certificate {
        form.fact("Certificate:", &settings.certificate_thumbprint)?;
    }
    form.fact("Compression:", if settings.compression { "On" } else { "Off" })?;
    form.fact("Frequency:", interval_label(settings.interval_secs))?;
    form.fact(
        "Recovery points:",
        &match settings.recovery_history {
            0 => "The latest only".to_owned(),
            hours => format!("The latest and {hours} hourly"),
        },
    )?;
    if settings.app_consistent_interval_hours > 0 {
        form.fact(
            "Application-consistent:",
            &format!("Every {} hours", settings.app_consistent_interval_hours),
        )?;
    }
    for disk in &draft.disks {
        let is_included = settings
            .included_disks
            .iter()
            .any(|path| path.eq_ignore_ascii_case(&disk.setting_path));
        form.fact(
            if is_included {
                "Replicated disk:"
            } else {
                "Not replicated:"
            },
            &disk.file_path,
        )?;
    }
    if draft.needs_initial {
        form.fact("Initial copy:", &draft.method_label())?;
        if draft.method != InitialMethod::Media {
            form.fact("Start:", &draft.schedule.label())?;
        }
    } else {
        form.note("After a planned failover both servers have the same data: nothing has to be copied first.")?;
    }
    Ok(())
}

// -------------------------------------------------------------------------
// Dialogs
// -------------------------------------------------------------------------

/// Start the initial replication of a relationship that exists already.
fn open_initial_replication(state: &AppState, server_key: &str, vm: &VmSummary) -> Result<()> {
    let vm_id = vm.id.clone();
    let key = server_key.to_owned();
    state.run(
        server_key,
        Lane::Shared,
        "Reading the replication settings…",
        move |client| {
            Box::pin(async move {
                let details = client.replication_details(&vm_id).await?;
                let now = client.host_time().await?;
                Ok(WizardDraft::new(
                    ReplicationWizardKind::Enable,
                    details,
                    Vec::new(),
                    now,
                ))
            })
        },
        move |state, result| {
            let shown = result.map_err(|err| err.to_string()).and_then(|draft| {
                open_dialog(
                    state,
                    &key,
                    Dialog {
                        title: format!("Start Initial Replication of {}", draft.vm_name),
                        size: (560.0, 460.0),
                        accept: "Start",
                        is_danger: false,
                        finishes_early: false,
                        pages: vec![
                            Page::new("Initial Replication", initial_page).checked(WizardDraft::initial_problem),
                        ],
                        submit: |form| {
                            let (vm_id, spec) = {
                                let draft = form.draft();
                                let spec = InitialReplicationSpec {
                                    method: draft.initial_method(),
                                    start_time: draft.start_time(),
                                };
                                (draft.vm_id.clone(), spec)
                            };
                            form.submit(
                                Lane::Dedicated,
                                "Starting the initial replication…",
                                "The initial replication is started or scheduled.",
                                move |client| {
                                    Box::pin(async move { client.start_initial_replication(&vm_id, &spec).await })
                                },
                            );
                        },
                    },
                    draft,
                )
                .map_err(|err| err.to_string())
            });
            if let Err(err) = shown {
                state.report_error(err);
            }
        },
    );
    Ok(())
}

fn open_import_initial_replica(state: &AppState, server_key: &str, vm: &VmSummary) -> Result<()> {
    open_dialog(
        state,
        server_key,
        Dialog {
            title: format!("Import Initial Replica of {}", vm.name),
            size: (560.0, 260.0),
            accept: "Import",
            is_danger: false,
            finishes_early: false,
            pages: vec![
                Page::new("Import", |form: &Form<(String, String)>| {
                    form.note("Select the folder that the primary server exported, once it is copied to this server.")?;
                    let folder = form.draft().1.clone();
                    form.path("Folder:", &folder, PathKind::Folder, |draft, value| draft.1 = value)
                })
                .checked(|(_, folder)| {
                    folder
                        .trim()
                        .is_empty()
                        .then(|| "Enter the folder that holds the initial copy.".to_owned())
                }),
            ],
            submit: |form| {
                let (vm_id, folder) = form.draft().clone();
                form.submit(
                    Lane::Dedicated,
                    "Importing the initial copy…",
                    "The initial copy is imported.",
                    move |client| Box::pin(async move { client.import_initial_replica(&vm_id, &folder).await }),
                );
            },
        },
        (vm.id.clone(), String::new()),
    )?;
    Ok(())
}

struct ResyncDraft {
    vm_id: String,
    schedule: Schedule,
}

impl HasSchedule for ResyncDraft {
    fn schedule(&self) -> &Schedule {
        &self.schedule
    }

    fn schedule_mut(&mut self) -> &mut Schedule {
        &mut self.schedule
    }
}

fn open_resynchronize(state: &AppState, server_key: &str, vm: &VmSummary) -> Result<()> {
    let form = open_dialog(
        state,
        server_key,
        Dialog {
            title: format!("Resynchronize {}", vm.name),
            size: (540.0, 380.0),
            accept: "Resynchronize",
            is_danger: false,
            finishes_early: false,
            pages: vec![
                Page::new("Resynchronize", |form: &Form<ResyncDraft>| {
                    form.note("Replication cannot go on from where it stopped. Resynchronizing compares the disks of both servers block by block and sends the differences, which takes long and loads their disks.")?;
                    schedule_controls(form)
                })
                .checked(|draft| draft.schedule.problem()),
            ],
            submit: |form| {
                let (vm_id, start) = {
                    let draft = form.draft();
                    (draft.vm_id.clone(), draft.schedule.to_dmtf())
                };
                form.submit(
                    Lane::Dedicated,
                    "Starting the resynchronization…",
                    "The resynchronization is started or scheduled.",
                    move |client| Box::pin(async move { client.resynchronize(&vm_id, start.as_deref()).await }),
                );
            },
        },
        ResyncDraft {
            vm_id: vm.id.clone(),
            schedule: Schedule::default(),
        },
    )?;
    form.load(
        "Reading the clock of the server…",
        |client| Box::pin(client.host_time()),
        |form, now| form.change(|draft| draft.schedule = Schedule::new(now)),
    );
    Ok(())
}

struct FailoverDraft {
    vm_id: String,
    is_test: bool,
    points: Vec<RecoveryPoint>,
    /// Position in `points`; the first is the latest.
    selected: usize,
}

fn open_failover(state: &AppState, server_key: &str, vm: &VmSummary, is_test: bool) -> Result<()> {
    let vm_id = vm.id.clone();
    let form = open_dialog(
        state,
        server_key,
        Dialog {
            title: format!("{} of {}", if is_test { "Test Failover" } else { "Failover" }, vm.name),
            size: (560.0, 340.0),
            accept: if is_test { "Test Failover" } else { "Fail Over" },
            is_danger: !is_test,
            finishes_early: false,
            pages: vec![Page::new("Failover", failover_page)],
            submit: |form| {
                let (vm_id, is_test, point) = {
                    let draft = form.draft();
                    let point = draft.points.get(draft.selected).map(|point| point.path.clone());
                    (draft.vm_id.clone(), draft.is_test, point)
                };
                let (label, done) = if is_test {
                    (
                        "Creating the test virtual machine…",
                        "The test virtual machine is created.",
                    )
                } else {
                    ("Failing over…", "The virtual machine failed over to this server.")
                };
                form.submit(Lane::Dedicated, label, done, move |client| {
                    Box::pin(async move {
                        if is_test {
                            client.test_failover(&vm_id, point.as_deref()).await
                        } else {
                            client.failover(&vm_id, point.as_deref()).await
                        }
                    })
                });
            },
        },
        FailoverDraft {
            vm_id: vm_id.clone(),
            is_test,
            points: Vec::new(),
            selected: 0,
        },
    )?;
    form.load(
        "Reading the recovery points…",
        move |client| Box::pin(async move { client.replication_details(&vm_id).await }),
        |form, details| form.change(|draft| draft.points = details.recovery_points),
    );
    Ok(())
}

fn failover_page(form: &Form<FailoverDraft>) -> Result<()> {
    let draft = form.draft();
    if draft.is_test {
        form.note("Creates a separate virtual machine from a recovery point, to check that it works. The replication goes on. Use \"Stop Test Failover\" to delete it.")?;
    } else {
        form.warning("Use a failover only when the primary virtual machine is lost: what was not replicated yet is lost with it. When it still runs, use a planned failover on the primary server.")?;
        form.note("The virtual machine starts on this server once it failed over.")?;
    }
    let labels: Vec<String> = draft
        .points
        .iter()
        .enumerate()
        .map(|(index, point)| {
            let latest = if index == 0 { "Latest: " } else { "" };
            format!("{latest}{} — {}", point.creation_time, point.kind.label())
        })
        .collect();
    if labels.is_empty() {
        form.note("The latest recovery point is used.")
    } else {
        form.select("Recovery point:", &labels, Some(draft.selected), |form, index| {
            form.draft_mut().selected = index;
        })?;
        Ok(())
    }
}

struct PlannedFailoverDraft {
    spec: PlannedFailoverSpec,
    /// The step that runs, or the last one when it failed.
    step: Option<PlannedFailoverStep>,
}

fn open_planned_failover(state: &AppState, server_key: &str, vm: &VmSummary) -> Result<()> {
    open_dialog(
        state,
        server_key,
        Dialog {
            title: format!("Planned Failover of {}", vm.name),
            size: (560.0, 460.0),
            accept: "Fail Over",
            is_danger: false,
            finishes_early: false,
            pages: vec![Page::new("Planned Failover", planned_failover_page)],
            submit: |form| {
                let spec = form.draft().spec.clone();
                let this = form.clone();
                let progress = form
                    .scope()
                    .channel(move |step: PlannedFailoverStep| this.change(|draft| draft.step = Some(step)));
                form.submit(
                    Lane::Dedicated,
                    "Failing over…",
                    "The virtual machine failed over to the Replica server.",
                    move |client| {
                        Box::pin(async move {
                            client
                                .planned_failover(&spec, move |step| {
                                    let _ = progress.send(step);
                                })
                                .await
                        })
                    },
                );
            },
        },
        PlannedFailoverDraft {
            spec: PlannedFailoverSpec {
                vm_id: vm.id.clone(),
                reverse_replication: true,
                start_vm: true,
            },
            step: None,
        },
    )?;
    Ok(())
}

fn planned_failover_page(form: &Form<PlannedFailoverDraft>) -> Result<()> {
    let (spec, step) = {
        let draft = form.draft();
        (draft.spec.clone(), draft.step)
    };
    form.note("Moves the virtual machine to the Replica server without losing anything. It must be turned off first.")?;
    form.toggle(
        "Reverse the replication direction after the failover",
        spec.reverse_replication,
        |draft, value| draft.spec.reverse_replication = value,
    )?;
    form.toggle(
        "Start the virtual machine on the Replica server",
        spec.start_vm,
        |draft, value| draft.spec.start_vm = value,
    )?;
    form.heading("Steps")?;
    let position = |step| PlannedFailoverStep::ALL.iter().position(|other| *other == step);
    let current = step.and_then(position);
    for (index, step) in PlannedFailoverStep::ALL.into_iter().enumerate() {
        if !step.is_needed(&spec) {
            continue;
        }
        let mark = match current {
            Some(current) if index < current => "✓",
            Some(current) if index == current => ">",
            _ => "○",
        };
        form.paragraph(&format!("{mark}  {}", step.label()))?;
    }
    Ok(())
}

fn open_remove(state: &AppState, server_key: &str, vm: &VmSummary) -> Result<()> {
    if !vm.replication.is_extended() {
        return confirm(
            state,
            server_key,
            vm,
            ReplicationAction::Remove,
            &format!(
                "Remove the replication of '{}'? Its recovery points are deleted. The virtual machine itself stays, on the other server too, where replication has to be removed as well.",
                vm.name
            ),
        );
    }
    open_dialog(
        state,
        server_key,
        Dialog {
            title: format!("Remove Replication of {}", vm.name),
            size: (540.0, 280.0),
            accept: "Remove",
            is_danger: true,
            finishes_early: false,
            pages: vec![Page::new("Remove", |form: &Form<(String, bool)>| {
                let only_extended = form.draft().1;
                form.note("Two replications use this virtual machine: the one that it receives, and the one that it sends to a third server.")?;
                form.choices(
                    &[(true, "Remove only the extended replication"), (false, "Remove both")],
                    &only_extended,
                    |draft, value| draft.1 = value,
                )
            })],
            submit: |form| {
                let (vm_id, only_extended) = form.draft().clone();
                form.submit(
                    Lane::Dedicated,
                    "Removing the replication…",
                    "The replication is removed.",
                    move |client| {
                        Box::pin(async move {
                            if only_extended {
                                client.remove_replication(&vm_id, ReplicationLink::Extended).await
                            } else {
                                client.remove_all_replication(&vm_id).await
                            }
                        })
                    },
                );
            },
        },
        (vm.id.clone(), true),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(year: u16, month: u8, day: u8, hour: u8) -> HostTime {
        HostTime {
            year,
            month,
            day,
            hour,
            minute: 0,
            utc_offset_mins: 0,
        }
    }

    #[test]
    fn schedules_are_in_the_next_seven_days() {
        let schedule = |start| Schedule {
            is_later: true,
            now: at(2026, 12, 31, 12),
            start,
        };
        assert!(schedule(at(2026, 12, 31, 11)).problem().is_some());
        assert!(schedule(at(2027, 1, 1, 0)).problem().is_none());
        assert!(schedule(at(2027, 1, 7, 12)).problem().is_none());
        assert!(schedule(at(2027, 1, 8, 12)).problem().is_some());
        assert_eq!(Schedule::new(at(2026, 12, 31, 12)).problem(), None);
    }

    #[test]
    fn reversing_swaps_the_servers_and_a_planned_failover_needs_no_copy() {
        let mut details = VmReplicationDetails::default();
        details.settings.primary_server = "a".to_owned();
        details.settings.replica_server = "b".to_owned();
        details.info.relationship.failed_over_kind = ReplicationKind::Planned;
        let draft = WizardDraft::new(ReplicationWizardKind::Reverse, details, Vec::new(), at(2027, 1, 1, 0));
        assert_eq!(draft.settings.replica_server, "a");
        assert!(draft.spec().initial.is_none());
    }

    #[test]
    fn options_that_are_off_are_not_sent() {
        let mut details = VmReplicationDetails::default();
        details.settings.recovery_history = 5;
        details.settings.app_consistent_interval_hours = 2;
        let mut draft = WizardDraft::new(ReplicationWizardKind::Enable, details, Vec::new(), at(2027, 1, 1, 0));
        assert_eq!(draft.spec().settings.app_consistent_interval_hours, 2);
        draft.keeps_recovery_points = false;
        let settings = draft.spec().settings;
        assert_eq!(
            (settings.recovery_history, settings.app_consistent_interval_hours),
            (0, 0)
        );
    }
}
