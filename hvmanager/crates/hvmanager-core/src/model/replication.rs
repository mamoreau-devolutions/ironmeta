//! Hyper-V Replica: states, settings, statistics, and which operations a virtual machine accepts.

use std::fmt;

/// The connection point that authorizes every primary server.
pub const ANY_PRIMARY_SERVER: &str = "*";

/// Trust group of an authorization entry that names none.
pub const DEFAULT_TRUST_GROUP: &str = "DEFAULT";

/// Role of a virtual machine in Hyper-V Replica (`Msvm_ComputerSystem.ReplicationMode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReplicationMode {
    #[default]
    None,
    Primary,
    Replica,
    TestReplica,
    ExtendedReplica,
}

impl ReplicationMode {
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::Primary,
            2 => Self::Replica,
            3 => Self::TestReplica,
            4 => Self::ExtendedReplica,
            _ => Self::None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "Not enabled",
            Self::Primary => "Primary",
            Self::Replica => "Replica",
            Self::TestReplica => "Test replica",
            Self::ExtendedReplica => "Extended replica",
        }
    }

    /// Whether the virtual machine receives its changes from another server.
    pub const fn is_replica(self) -> bool {
        matches!(self, Self::Replica | Self::ExtendedReplica)
    }
}

impl fmt::Display for ReplicationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// State of a replication relationship (`Msvm_ReplicationRelationship.ReplicationState`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReplicationState {
    #[default]
    Disabled,
    ReadyForInitialReplication,
    InitialReplicationInProgress,
    Replicating,
    SyncedReplicationComplete,
    FailedOver,
    FailoverCommitted,
    Suspended,
    Critical,
    ResynchronizationRequired,
    Resynchronizing,
    ResynchronizationSuspended,
    FailoverInProgress,
    FailbackInProgress,
    FailbackComplete,
    DiskUpdateInProgress,
    DiskUpdateCritical,
    Unknown,
    RepurposeInProgress,
    PreparedForSyncReplication,
    PreparedForGroupReverseReplication,
    FireDrillInProgress,
}

impl ReplicationState {
    pub const fn from_code(code: u16) -> Self {
        match code {
            0 => Self::Disabled,
            1 => Self::ReadyForInitialReplication,
            2 => Self::InitialReplicationInProgress,
            3 => Self::Replicating,
            4 => Self::SyncedReplicationComplete,
            5 => Self::FailedOver,
            6 => Self::FailoverCommitted,
            7 => Self::Suspended,
            8 => Self::Critical,
            9 => Self::ResynchronizationRequired,
            10 => Self::Resynchronizing,
            11 => Self::ResynchronizationSuspended,
            12 => Self::FailoverInProgress,
            13 => Self::FailbackInProgress,
            14 => Self::FailbackComplete,
            15 => Self::DiskUpdateInProgress,
            16 => Self::DiskUpdateCritical,
            18 => Self::RepurposeInProgress,
            19 => Self::PreparedForSyncReplication,
            20 => Self::PreparedForGroupReverseReplication,
            21 => Self::FireDrillInProgress,
            _ => Self::Unknown,
        }
    }

    /// The value that `RequestReplicationStateChangeEx` takes, for the states that a client may request.
    pub const fn request_code(self) -> Option<u16> {
        match self {
            Self::ReadyForInitialReplication => Some(1),
            Self::InitialReplicationInProgress => Some(2),
            Self::Replicating => Some(3),
            Self::SyncedReplicationComplete => Some(4),
            Self::Suspended => Some(7),
            Self::ResynchronizationRequired => Some(9),
            Self::DiskUpdateInProgress => Some(15),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Not enabled",
            Self::ReadyForInitialReplication => "Ready for initial replication",
            Self::InitialReplicationInProgress => "Initial replication in progress",
            Self::Replicating => "Replication enabled",
            Self::SyncedReplicationComplete => "Prepared for planned failover",
            Self::FailedOver => "Failover complete",
            Self::FailoverCommitted => "Failover complete, recovery points removed",
            Self::Suspended => "Paused",
            Self::Critical => "Stopped by an error",
            Self::ResynchronizationRequired => "Resynchronization required",
            Self::Resynchronizing => "Resynchronizing",
            Self::ResynchronizationSuspended => "Resynchronization paused",
            Self::FailoverInProgress => "Failover in progress",
            Self::FailbackInProgress => "Failback in progress",
            Self::FailbackComplete => "Failback complete",
            Self::DiskUpdateInProgress => "Disk update in progress",
            Self::DiskUpdateCritical => "Disk update stopped by an error",
            Self::Unknown => "Unknown",
            Self::RepurposeInProgress => "Existing replica being reused",
            Self::PreparedForSyncReplication => "Prepared for synchronous replication",
            Self::PreparedForGroupReverseReplication => "Prepared for group reverse replication",
            Self::FireDrillInProgress => "Failover drill in progress",
        }
    }
}

impl fmt::Display for ReplicationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Health of a replication relationship.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReplicationHealth {
    #[default]
    NotApplicable,
    Normal,
    Warning,
    Critical,
}

impl ReplicationHealth {
    pub const fn from_code(code: u32) -> Self {
        match code {
            1 => Self::Normal,
            2 => Self::Warning,
            3 => Self::Critical,
            _ => Self::NotApplicable,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::NotApplicable => "Not applicable",
            Self::Normal => "Normal",
            Self::Warning => "Warning",
            Self::Critical => "Critical",
        }
    }
}

impl fmt::Display for ReplicationHealth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Which of the two relationships of a virtual machine: a replica can itself replicate to a third server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ReplicationLink {
    #[default]
    Primary,
    Extended,
}

impl ReplicationLink {
    /// The end of the `InstanceID` of this link's relationship and settings.
    pub const fn instance_suffix(self) -> &'static str {
        match self {
            Self::Primary => "\\0",
            Self::Extended => "\\1",
        }
    }
}

/// How changes were sent (`Msvm_ReplicationRelationship.LastReplicationType`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ReplicationKind {
    #[default]
    None,
    Regular,
    ApplicationConsistent,
    Planned,
}

impl ReplicationKind {
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::Regular,
            2 => Self::ApplicationConsistent,
            3 => Self::Planned,
            _ => Self::None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Regular => "Regular",
            Self::ApplicationConsistent => "Application-consistent",
            Self::Planned => "Planned",
        }
    }
}

/// One replication relationship of a virtual machine (`Msvm_ReplicationRelationship`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicationRelationship {
    pub link: ReplicationLink,
    pub state: ReplicationState,
    pub health: ReplicationHealth,
    /// Empty until the first replication completes.
    pub last_replication_time: String,
    pub last_apply_time: String,
    pub last_app_consistent_time: String,
    pub last_kind: ReplicationKind,
    pub failed_over_kind: ReplicationKind,
}

/// How the primary server authenticates to the replica server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ReplicationAuthentication {
    #[default]
    Kerberos,
    Certificate,
}

impl ReplicationAuthentication {
    pub const fn from_code(code: u16) -> Self {
        match code {
            2 => Self::Certificate,
            _ => Self::Kerberos,
        }
    }

    pub const fn code(self) -> u16 {
        match self {
            Self::Kerberos => 1,
            Self::Certificate => 2,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Kerberos => "Kerberos (HTTP)",
            Self::Certificate => "Certificate (HTTPS)",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Kerberos => 80,
            Self::Certificate => 443,
        }
    }
}

/// Settings of one replication link (`Msvm_ReplicationSettingData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationSettings {
    pub link: ReplicationLink,
    pub primary_server: String,
    /// The host that runs the primary: differs from `primary_server` behind a cluster's replica broker.
    pub primary_host: String,
    pub replica_server: String,
    pub replica_host: String,
    pub replica_port: u16,
    pub authentication: ReplicationAuthentication,
    pub certificate_thumbprint: String,
    pub bypass_proxy: bool,
    pub compression: bool,
    /// Seconds between two replications: `30`, `300` or `900`.
    pub interval_secs: u16,
    /// Additional hourly recovery points; `0` keeps the latest only.
    pub recovery_history: u16,
    /// Hours between application-consistent recovery points; `0` for none.
    pub app_consistent_interval_hours: u16,
    /// WMI paths of the virtual hard disks that are replicated.
    pub included_disks: Vec<String>,
    pub auto_resynchronize: bool,
    /// Start of the daily window for automatic resynchronization, in minutes since midnight.
    pub auto_resynchronize_start_mins: u16,
    /// End of that window, in minutes since midnight.
    pub auto_resynchronize_end_mins: u16,
    pub replicate_host_kvp: bool,
}

impl Default for ReplicationSettings {
    fn default() -> Self {
        Self {
            link: ReplicationLink::Primary,
            primary_server: String::new(),
            primary_host: String::new(),
            replica_server: String::new(),
            replica_host: String::new(),
            replica_port: 80,
            authentication: ReplicationAuthentication::Kerberos,
            certificate_thumbprint: String::new(),
            bypass_proxy: false,
            compression: true,
            interval_secs: 300,
            recovery_history: 0,
            app_consistent_interval_hours: 0,
            included_disks: Vec::new(),
            auto_resynchronize: false,
            auto_resynchronize_start_mins: 18 * 60 + 30,
            auto_resynchronize_end_mins: 6 * 60,
            replicate_host_kvp: true,
        }
    }
}

impl ReplicationSettings {
    /// Replication intervals that Hyper-V accepts, in seconds.
    pub const INTERVALS_SECS: [u16; 3] = [30, 300, 900];
    pub const MAX_RECOVERY_HISTORY: u16 = 24;
    pub const MAX_APP_CONSISTENT_INTERVAL_HOURS: u16 = 12;

    /// A reason why Hyper-V would refuse the settings.
    pub fn problem(&self) -> Option<String> {
        if self.replica_server.trim().is_empty() {
            return Some("Enter the name of the Replica server.".to_owned());
        }
        if self.replica_port == 0 {
            return Some("The Replica server port must be between 1 and 65535.".to_owned());
        }
        if self.authentication == ReplicationAuthentication::Certificate
            && self.certificate_thumbprint.trim().is_empty()
        {
            return Some("Certificate-based authentication needs a certificate.".to_owned());
        }
        if !Self::INTERVALS_SECS.contains(&self.interval_secs) {
            return Some("The replication frequency must be 30 seconds, 5 minutes or 15 minutes.".to_owned());
        }
        if self.recovery_history > Self::MAX_RECOVERY_HISTORY {
            return Some(format!(
                "Keep at most {} additional recovery points.",
                Self::MAX_RECOVERY_HISTORY
            ));
        }
        if self.app_consistent_interval_hours > Self::MAX_APP_CONSISTENT_INTERVAL_HOURS {
            return Some(format!(
                "Application-consistent recovery points can be at most {} hours apart.",
                Self::MAX_APP_CONSISTENT_INTERVAL_HOURS
            ));
        }
        if self.included_disks.is_empty() {
            return Some("Select at least one virtual hard disk to replicate.".to_owned());
        }
        None
    }
}

/// Replication summary of a virtual machine for the details pane and the action list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmReplicationInfo {
    pub mode: ReplicationMode,
    pub relationship: ReplicationRelationship,
    /// The relationship with a third server, when this replica is extended.
    pub extended: Option<ReplicationRelationship>,
    pub primary_server: String,
    pub replica_server: String,
    pub extended_replica_server: String,
    /// The test replica created by a test failover in progress.
    pub test_replica_id: Option<String>,
}

impl VmReplicationInfo {
    pub fn is_enabled(&self) -> bool {
        self.mode != ReplicationMode::None
    }

    pub fn is_extended(&self) -> bool {
        self.extended_state() != ReplicationState::Disabled
    }

    fn extended_state(&self) -> ReplicationState {
        self.extended
            .as_ref()
            .map_or(ReplicationState::Disabled, |link| link.state)
    }

    /// The operations that the virtual machine accepts now, in menu order.
    pub fn available_actions(&self, vm_is_paused: bool) -> Vec<ReplicationAction> {
        use ReplicationAction as Action;
        use ReplicationLink::Primary;

        let mut actions = Vec::new();
        match self.mode {
            ReplicationMode::None => {
                if self.relationship.state == ReplicationState::Critical {
                    actions.extend([Action::Resume(Primary), Action::Remove]);
                } else if !vm_is_paused {
                    actions.push(Action::Enable);
                }
                return actions;
            }
            ReplicationMode::TestReplica => return actions,
            ReplicationMode::Primary => self.add_primary_actions(vm_is_paused, &mut actions),
            ReplicationMode::Replica | ReplicationMode::ExtendedReplica => {
                self.add_replica_actions(&mut actions);
                if self.is_extended() {
                    self.add_extended_actions(vm_is_paused, &mut actions);
                }
            }
        }
        actions.extend([Action::ViewHealth, Action::Remove]);
        actions
    }

    fn add_primary_actions(&self, vm_is_paused: bool, actions: &mut Vec<ReplicationAction>) {
        use ReplicationAction as Action;
        use ReplicationLink::Primary;
        use ReplicationState as State;

        let state = self.relationship.state;
        match state {
            State::ReadyForInitialReplication if !vm_is_paused => actions.push(Action::StartInitialReplication),
            State::InitialReplicationInProgress => actions.push(Action::Pause(Primary)),
            State::Resynchronizing => {
                actions.extend([Action::Pause(Primary), Action::StopResynchronization(Primary)]);
            }
            State::Replicating => actions.extend([Action::PlannedFailover, Action::Pause(Primary)]),
            State::SyncedReplicationComplete => actions.push(Action::CancelPlannedFailover),
            State::Suspended
            | State::Critical
            | State::ResynchronizationRequired
            | State::ResynchronizationSuspended => actions.push(Action::Resume(Primary)),
            State::DiskUpdateInProgress => actions.push(Action::StopDiskUpdate),
            State::DiskUpdateCritical => actions.extend([Action::Resume(Primary), Action::StopDiskUpdate]),
            _ => {}
        }
        if self.relationship.last_replication_time.is_empty()
            && !matches!(state, State::ReadyForInitialReplication | State::DiskUpdateInProgress)
        {
            actions.push(Action::StopInitialReplication(Primary));
        }
    }

    fn add_replica_actions(&self, actions: &mut Vec<ReplicationAction>) {
        use ReplicationAction as Action;
        use ReplicationLink::Primary;
        use ReplicationState as State;

        let has_replicated = !self.relationship.last_replication_time.is_empty();
        let is_testing = self.test_replica_id.is_some();
        let can_extend = self.mode == ReplicationMode::Replica && !self.is_extended();
        let test = if is_testing {
            Action::StopTestFailover
        } else {
            Action::TestFailover
        };
        match self.relationship.state {
            State::InitialReplicationInProgress => {
                actions.extend([Action::ImportInitialReplica, Action::Pause(Primary)]);
            }
            State::DiskUpdateInProgress if has_replicated => {
                actions.push(Action::Failover);
                if is_testing {
                    actions.push(Action::StopTestFailover);
                }
            }
            State::Replicating => {
                actions.extend([Action::Failover, test, Action::Pause(Primary)]);
                if can_extend {
                    actions.push(Action::Extend);
                }
            }
            State::Suspended | State::Critical => {
                if has_replicated {
                    actions.extend([Action::Failover, test]);
                }
                actions.push(Action::Resume(Primary));
                if has_replicated && can_extend {
                    actions.push(Action::Extend);
                }
            }
            State::ResynchronizationSuspended => {
                actions.push(Action::Failover);
                if is_testing {
                    actions.push(Action::StopTestFailover);
                }
                actions.push(Action::Resume(Primary));
            }
            State::Resynchronizing => actions.extend([Action::Failover, Action::Pause(Primary)]),
            State::FailoverInProgress => actions.push(Action::CancelFailover),
            State::FailedOver => {
                actions.extend([Action::Reverse, Action::CommitFailover, Action::CancelFailover]);
            }
            State::FailoverCommitted => actions.push(Action::Reverse),
            _ => {}
        }
    }

    fn add_extended_actions(&self, vm_is_paused: bool, actions: &mut Vec<ReplicationAction>) {
        use ReplicationAction as Action;
        use ReplicationLink::Extended;
        use ReplicationState as State;

        let state = self.relationship.state;
        let extended = self.extended_state();
        // After a failover the replica can become the primary of the extended replica.
        let can_take_over = matches!(state, State::FailedOver | State::FailoverCommitted)
            && !matches!(extended, State::Resynchronizing | State::InitialReplicationInProgress);
        if can_take_over {
            actions.push(Action::ContinueWithExtendedReplica);
        }
        match extended {
            State::ReadyForInitialReplication
                if !vm_is_paused && matches!(state, State::Replicating | State::Suspended) =>
            {
                actions.push(Action::StartInitialReplication);
            }
            State::InitialReplicationInProgress => actions.push(Action::Pause(Extended)),
            State::Resynchronizing => {
                actions.extend([Action::Pause(Extended), Action::StopResynchronization(Extended)]);
            }
            State::Replicating if !can_take_over => actions.push(Action::Pause(Extended)),
            State::Suspended | State::Critical | State::ResynchronizationSuspended | State::DiskUpdateCritical
                if !can_take_over =>
            {
                actions.push(Action::Resume(Extended));
            }
            State::ResynchronizationRequired
                if !can_take_over
                    && !matches!(
                        state,
                        State::ResynchronizationSuspended | State::Resynchronizing | State::DiskUpdateInProgress
                    ) =>
            {
                actions.push(Action::Resume(Extended));
            }
            _ => {}
        }
        let has_replicated = self
            .extended
            .as_ref()
            .is_some_and(|link| !link.last_replication_time.is_empty());
        if !has_replicated
            && !matches!(
                extended,
                State::ReadyForInitialReplication | State::DiskUpdateInProgress
            )
        {
            actions.push(Action::StopInitialReplication(Extended));
        }
    }
}

/// An operation of the Replication menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReplicationAction {
    Enable,
    Extend,
    StartInitialReplication,
    StopInitialReplication(ReplicationLink),
    ImportInitialReplica,
    Pause(ReplicationLink),
    Resume(ReplicationLink),
    StopResynchronization(ReplicationLink),
    StopDiskUpdate,
    PlannedFailover,
    CancelPlannedFailover,
    Failover,
    TestFailover,
    StopTestFailover,
    CommitFailover,
    CancelFailover,
    Reverse,
    /// Make this failed-over replica the primary of its extended replica.
    ContinueWithExtendedReplica,
    ViewHealth,
    Remove,
}

impl ReplicationAction {
    pub const fn label(self) -> &'static str {
        use ReplicationLink::{Extended, Primary};
        match self {
            Self::Enable => "Enable Replication…",
            Self::Extend => "Extend Replication…",
            Self::StartInitialReplication => "Start Initial Replication…",
            Self::StopInitialReplication(_) => "Cancel Initial Replication",
            Self::ImportInitialReplica => "Import Initial Replica…",
            Self::Pause(Primary) => "Pause Replication",
            Self::Pause(Extended) => "Pause Extended Replication",
            Self::Resume(Primary) => "Resume Replication",
            Self::Resume(Extended) | Self::ContinueWithExtendedReplica => "Resume Extended Replication",
            Self::StopResynchronization(_) => "Stop Resynchronization",
            Self::StopDiskUpdate => "Stop Disk Update",
            Self::PlannedFailover => "Planned Failover…",
            Self::CancelPlannedFailover => "Cancel Planned Failover",
            Self::Failover => "Failover…",
            Self::TestFailover => "Test Failover…",
            Self::StopTestFailover => "Stop Test Failover",
            Self::CommitFailover => "Remove Recovery Points…",
            Self::CancelFailover => "Cancel Failover",
            Self::Reverse => "Reverse Replication…",
            Self::ViewHealth => "View Replication Health…",
            Self::Remove => "Remove Replication…",
        }
    }
}

/// A virtual hard disk that can be replicated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicableDisk {
    /// WMI path, as in [`ReplicationSettings::included_disks`].
    pub setting_path: String,
    pub file_path: String,
}

/// What a recovery point holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPointKind {
    Standard,
    ApplicationConsistent,
    /// Made by a planned failover: nothing of the primary is missing.
    PlannedFailover,
}

impl RecoveryPointKind {
    pub fn from_system_type(system_type: &str) -> Option<Self> {
        match system_type.strip_prefix("Microsoft:Hyper-V:Snapshot:Replica:")? {
            "Standard" => Some(Self::Standard),
            "ApplicationConsistent" => Some(Self::ApplicationConsistent),
            "PlannedFailover" => Some(Self::PlannedFailover),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::ApplicationConsistent => "Application-consistent",
            Self::PlannedFailover => "Planned failover",
        }
    }
}

/// A recovery point of a replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPoint {
    /// WMI path of the snapshot settings.
    pub path: String,
    pub creation_time: String,
    pub kind: RecoveryPointKind,
}

/// Everything that the replication dialogs show about a virtual machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmReplicationDetails {
    pub vm_id: String,
    pub vm_name: String,
    pub info: VmReplicationInfo,
    pub settings: ReplicationSettings,
    pub extended_settings: Option<ReplicationSettings>,
    pub disks: Vec<ReplicableDisk>,
    /// Newest first.
    pub recovery_points: Vec<RecoveryPoint>,
}

/// How the first copy of the disks reaches the replica server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum InitialReplicationMethod {
    #[default]
    OverNetwork,
    /// Export to a folder, for [`ReplicationAction::ImportInitialReplica`] on the replica server.
    ExternalMedia { export_path: String },
    /// The replica server already has a copy of the virtual machine, a restored backup for instance.
    ExistingReplica,
}

impl InitialReplicationMethod {
    pub const fn code(&self) -> u16 {
        match self {
            Self::OverNetwork => 1,
            Self::ExternalMedia { .. } => 2,
            Self::ExistingReplica => 3,
        }
    }
}

/// When and how to start the initial replication.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitialReplicationSpec {
    pub method: InitialReplicationMethod,
    /// DMTF date and time; `None` starts now.
    pub start_time: Option<String>,
}

/// What the replication wizard does once its settings are known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ReplicationWizardKind {
    #[default]
    Enable,
    Extend,
    Reverse,
}

/// Specification of the replication wizard: enable, extend or reverse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableReplicationSpec {
    pub vm_id: String,
    pub kind: ReplicationWizardKind,
    pub settings: ReplicationSettings,
    /// `None` leaves the initial replication to be started later.
    pub initial: Option<InitialReplicationSpec>,
}

/// Counters of one replication link since they were last reset (`Msvm_ReplicationStatistics`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicationStatistics {
    pub start_time: String,
    pub end_time: String,
    pub successful: u32,
    pub missed: u32,
    pub failed: u32,
    pub network_failures: u32,
    pub app_consistent_failures: u32,
    pub average_size_bytes: u64,
    pub max_size_bytes: u64,
    pub pending_size_bytes: u64,
    pub average_latency_secs: u32,
    pub max_latency_secs: u32,
    pub last_test_failover_time: String,
}

impl ReplicationStatistics {
    /// Replications that were due in the period.
    pub const fn expected(&self) -> u32 {
        self.successful.saturating_add(self.missed)
    }

    /// Errors of all kinds in the period.
    pub const fn errors(&self) -> u32 {
        self.failed
            .saturating_add(self.network_failures)
            .saturating_add(self.app_consistent_failures)
    }
}

/// Health of one replication link.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicationLinkHealth {
    pub relationship: ReplicationRelationship,
    pub primary_server: String,
    pub replica_server: String,
    pub statistics: ReplicationStatistics,
    /// Messages of Hyper-V about what is wrong.
    pub issues: Vec<String>,
}

/// Health of a virtual machine's replication, for the Replication Health window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicationHealthReport {
    pub vm_id: String,
    pub vm_name: String,
    pub mode: ReplicationMode,
    pub primary: ReplicationLinkHealth,
    pub extended: Option<ReplicationLinkHealth>,
}

impl ReplicationHealthReport {
    /// The report of a link as comma-separated values, for "Save As".
    pub fn to_csv(&self, link: ReplicationLink) -> String {
        let health = match link {
            ReplicationLink::Primary => &self.primary,
            ReplicationLink::Extended => self.extended.as_ref().unwrap_or(&self.primary),
        };
        let stats = &health.statistics;
        let mut rows: Vec<(&str, String)> = vec![
            ("Virtual machine", self.vm_name.clone()),
            ("Replication type", self.mode.to_string()),
            ("Replication state", health.relationship.state.to_string()),
            ("Replication health", health.relationship.health.to_string()),
            ("Primary server", health.primary_server.clone()),
            ("Replica server", health.replica_server.clone()),
            ("Statistics from", stats.start_time.clone()),
            ("Statistics to", stats.end_time.clone()),
            ("Average size (bytes)", stats.average_size_bytes.to_string()),
            ("Maximum size (bytes)", stats.max_size_bytes.to_string()),
            ("Average latency (seconds)", stats.average_latency_secs.to_string()),
            ("Maximum latency (seconds)", stats.max_latency_secs.to_string()),
            ("Successful replications", stats.successful.to_string()),
            ("Expected replications", stats.expected().to_string()),
            ("Errors", stats.errors().to_string()),
            ("Pending data (bytes)", stats.pending_size_bytes.to_string()),
            ("Last replication", health.relationship.last_replication_time.clone()),
        ];
        if self.mode.is_replica() {
            rows.push(("Last test failover", stats.last_test_failover_time.clone()));
        }
        rows.extend(health.issues.iter().map(|issue| ("Issue", issue.clone())));

        let mut csv = String::new();
        for (name, value) in rows {
            csv.push_str(&csv_field(name));
            csv.push(',');
            csv.push_str(&csv_field(&value));
            csv.push_str("\r\n");
        }
        csv
    }
}

fn csv_field(value: &str) -> String {
    if value.contains(['"', ',', '\r', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

/// Hyper-V Replica configuration of a host (`Msvm_ReplicationServiceSettingData` and its authorization entries).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostReplicationSettings {
    pub setting_path: String,
    pub recovery_server_enabled: bool,
    pub kerberos_http_enabled: bool,
    pub http_port: u16,
    pub cert_https_enabled: bool,
    pub https_port: u16,
    pub cert_thumbprint: String,
    /// Accept every authenticated server: Hyper-V keeps that as an entry for [`ANY_PRIMARY_SERVER`].
    pub allow_any_authenticated_server: bool,
    /// Where the replicas of any server are stored.
    pub default_storage_location: String,
}

impl HostReplicationSettings {
    /// A reason why the settings cannot be saved. `entries` are the servers authorized one by one.
    pub fn problem(&self, entries: &[ReplicationAuthEntry]) -> Option<&'static str> {
        if !self.recovery_server_enabled {
            return None;
        }
        if !self.kerberos_http_enabled && !self.cert_https_enabled {
            return Some("Select at least one authentication type for the Replica server.");
        }
        if (self.kerberos_http_enabled && self.http_port == 0) || (self.cert_https_enabled && self.https_port == 0) {
            return Some("Replica server ports must be between 1 and 65535.");
        }
        if self.kerberos_http_enabled && self.cert_https_enabled && self.http_port == self.https_port {
            return Some("Kerberos and certificate-based authentication need different ports.");
        }
        if self.cert_https_enabled && self.cert_thumbprint.trim().is_empty() {
            return Some("Select a certificate for certificate-based authentication.");
        }
        if self.allow_any_authenticated_server {
            if self.default_storage_location.trim().is_empty() {
                return Some("Enter the default location for Replica files.");
            }
        } else if entries.is_empty() {
            return Some("Authorize at least one primary server, or allow any authenticated server.");
        }
        None
    }

    /// The `AllowedAuthenticationType` of the settings: a set of [`ReplicationAuthentication`] codes.
    pub const fn authentication_code(&self) -> u16 {
        match (self.kerberos_http_enabled, self.cert_https_enabled) {
            (true, true) => 3,
            (false, true) => 2,
            (true, false) => 1,
            (false, false) => 0,
        }
    }

    /// Whether a primary that authenticates so could replicate here.
    pub const fn accepts(&self, authentication: ReplicationAuthentication) -> bool {
        match authentication {
            ReplicationAuthentication::Kerberos => self.kerberos_http_enabled,
            ReplicationAuthentication::Certificate => self.cert_https_enabled,
        }
    }
}

/// A primary server that may replicate to this host (`Msvm_ReplicationAuthorizationSettingData`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicationAuthEntry {
    pub path: String,
    /// A server name, or `*.domain` for all the servers of a domain.
    pub allowed_primary_server: String,
    pub storage_location: String,
    pub trust_group: String,
}

impl ReplicationAuthEntry {
    /// Whether the entry authorizes `server`.
    pub fn allows(&self, server: &str) -> bool {
        let allowed = self.allowed_primary_server.trim();
        if allowed == ANY_PRIMARY_SERVER || allowed.eq_ignore_ascii_case(server) {
            return true;
        }
        allowed.strip_prefix('*').is_some_and(|suffix| {
            suffix.starts_with('.')
                && server.len() > suffix.len()
                && server
                    .get(server.len() - suffix.len()..)
                    .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
        })
    }
}

/// A certificate of the host's personal store, for certificate-based replication.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCertificate {
    pub thumbprint: String,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
}

/// Options of a planned failover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFailoverSpec {
    pub vm_id: String,
    /// Replicate back to this server once the replica has taken over.
    pub reverse_replication: bool,
    /// Start the virtual machine on the replica server.
    pub start_vm: bool,
}

/// A step of a planned failover, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlannedFailoverStep {
    CheckVmIsOff,
    CheckReplicaIsNotExtended,
    CheckReverseConfiguration,
    SendPendingChanges,
    FailOver,
    ReverseReplication,
    StartVm,
}

impl PlannedFailoverStep {
    pub const ALL: [Self; 7] = [
        Self::CheckVmIsOff,
        Self::CheckReplicaIsNotExtended,
        Self::CheckReverseConfiguration,
        Self::SendPendingChanges,
        Self::FailOver,
        Self::ReverseReplication,
        Self::StartVm,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::CheckVmIsOff => "Check that the virtual machine is turned off",
            Self::CheckReplicaIsNotExtended => "Check that the replica is not extended to another server",
            Self::CheckReverseConfiguration => "Check that this server accepts reverse replication",
            Self::SendPendingChanges => "Send the changes not yet replicated",
            Self::FailOver => "Fail over to the Replica server",
            Self::ReverseReplication => "Reverse the replication direction",
            Self::StartVm => "Start the virtual machine on the Replica server",
        }
    }

    pub const fn is_needed(self, spec: &PlannedFailoverSpec) -> bool {
        match self {
            Self::CheckReplicaIsNotExtended | Self::CheckReverseConfiguration | Self::ReverseReplication => {
                spec.reverse_replication
            }
            Self::StartVm => spec.start_vm,
            Self::CheckVmIsOff | Self::SendPendingChanges | Self::FailOver => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOME_TIME: &str = "2026-12-31 10:00:00";

    fn info(mode: ReplicationMode, state: ReplicationState) -> VmReplicationInfo {
        VmReplicationInfo {
            mode,
            relationship: ReplicationRelationship {
                state,
                last_replication_time: SOME_TIME.to_owned(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn requestable_states_match_the_wmi_value_map() {
        for code in [1, 2, 3, 4, 7, 9] {
            assert_eq!(ReplicationState::from_code(code).request_code(), Some(code));
        }
        assert_eq!(ReplicationState::FailedOver.request_code(), None);
    }

    #[test]
    fn a_vm_without_replication_can_only_enable_it() {
        let vm = VmReplicationInfo::default();
        assert_eq!(vm.available_actions(false), [ReplicationAction::Enable]);
        assert!(vm.available_actions(true).is_empty());
    }

    #[test]
    fn a_replicating_primary_can_only_fail_over_as_planned() {
        assert_eq!(
            info(ReplicationMode::Primary, ReplicationState::Replicating).available_actions(false),
            [
                ReplicationAction::PlannedFailover,
                ReplicationAction::Pause(ReplicationLink::Primary),
                ReplicationAction::ViewHealth,
                ReplicationAction::Remove,
            ]
        );
    }

    #[test]
    fn a_test_failover_in_progress_can_be_stopped_and_not_started_again() {
        let mut replica = info(ReplicationMode::Replica, ReplicationState::Replicating);
        assert!(
            replica
                .available_actions(false)
                .contains(&ReplicationAction::TestFailover)
        );
        replica.test_replica_id = Some("test".to_owned());
        let actions = replica.available_actions(false);
        assert!(actions.contains(&ReplicationAction::StopTestFailover));
        assert!(!actions.contains(&ReplicationAction::TestFailover));
    }

    #[test]
    fn an_extended_replica_that_failed_over_can_continue_with_the_third_server() {
        let mut replica = info(ReplicationMode::Replica, ReplicationState::FailedOver);
        replica.extended = Some(ReplicationRelationship {
            link: ReplicationLink::Extended,
            state: ReplicationState::Replicating,
            last_replication_time: SOME_TIME.to_owned(),
            ..Default::default()
        });
        let actions = replica.available_actions(false);
        assert!(actions.contains(&ReplicationAction::ContinueWithExtendedReplica));
        assert!(!actions.contains(&ReplicationAction::Pause(ReplicationLink::Extended)));
        assert!(!actions.contains(&ReplicationAction::Extend));
    }

    #[test]
    fn authorization_entries_match_names_and_domains() {
        let entry = |name: &str| ReplicationAuthEntry {
            allowed_primary_server: name.to_owned(),
            ..Default::default()
        };
        assert!(entry("*").allows("hv1.corp.local"));
        assert!(entry("HV1.corp.local").allows("hv1.CORP.local"));
        assert!(entry("*.corp.local").allows("hv1.corp.local"));
        assert!(!entry("*.corp.local").allows("corp.local"));
        assert!(!entry("*.corp.local").allows("hv1.evilcorp.local"));
        assert!(!entry("hv2.corp.local").allows("hv1.corp.local"));
    }

    #[test]
    fn replica_server_settings_are_checked_only_when_enabled() {
        let mut settings = HostReplicationSettings::default();
        assert_eq!(settings.problem(&[]), None);
        settings.recovery_server_enabled = true;
        assert!(settings.problem(&[]).is_some());
        settings.kerberos_http_enabled = true;
        settings.http_port = 80;
        settings.allow_any_authenticated_server = true;
        assert!(settings.problem(&[]).is_some());
        settings.default_storage_location = "D:\\Replica".to_owned();
        assert_eq!(settings.problem(&[]), None);
        settings.cert_https_enabled = true;
        settings.cert_thumbprint = "00".to_owned();
        settings.https_port = 80;
        assert!(settings.problem(&[]).is_some());
    }

    #[test]
    fn csv_reports_quote_what_needs_it() {
        let report = ReplicationHealthReport {
            vm_name: "web, \"front\"".to_owned(),
            mode: ReplicationMode::Replica,
            ..Default::default()
        };
        let csv = report.to_csv(ReplicationLink::Primary);
        assert!(csv.starts_with("Virtual machine,\"web, \"\"front\"\"\"\r\n"));
        assert!(csv.contains("Last test failover,"));
    }

    #[test]
    fn recovery_point_kinds_come_from_the_system_type() {
        assert_eq!(
            RecoveryPointKind::from_system_type("Microsoft:Hyper-V:Snapshot:Replica:PlannedFailover"),
            Some(RecoveryPointKind::PlannedFailover)
        );
        assert_eq!(
            RecoveryPointKind::from_system_type("Microsoft:Hyper-V:Snapshot:Realized"),
            None
        );
    }
}
