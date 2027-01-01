//! Hyper-V Replica: relationships, failovers, statistics and the Replica server configuration of a host.

use std::collections::BTreeMap;
use std::time::Duration;

use ironwmi::wmio::CimValue;
use ironwmi::{MachineAction, Row};
use picky::hash::HashAlgorithm;
use picky::oids;
use picky::x509::Cert;
use picky::x509::extension::ExtensionView;

use tracing::{debug, warn};

use super::{
    HyperVClient, REPLICATION_SERVICE, SummaryKey, array_strings, extract_cim_xml_prop, extract_cim_xml_u64,
    full_object_path, relative_object_path, row_bool, row_path, state_of,
};
use crate::error::{HvError, Result};
use crate::format::{format_dmtf_interval_seconds, format_optional_datetime, parse_wmi_interval_seconds};
use crate::model::{
    ANY_PRIMARY_SERVER, DEFAULT_TRUST_GROUP, EnableReplicationSpec, HostCertificate, HostReplicationSettings,
    InitialReplicationMethod, InitialReplicationSpec, PlannedFailoverSpec, PlannedFailoverStep, RecoveryPoint,
    RecoveryPointKind, ReplicableDisk, ReplicationAction, ReplicationAuthEntry, ReplicationAuthentication,
    ReplicationHealth, ReplicationHealthReport, ReplicationKind, ReplicationLink, ReplicationLinkHealth,
    ReplicationMode, ReplicationRelationship, ReplicationSettings, ReplicationState, ReplicationStatistics,
    ReplicationWizardKind, VmReplicationDetails, VmReplicationInfo, VmState,
};

/// `Msvm_ConcreteJob.JobType` of a failover.
const FAILOVER_JOB: u16 = 97;

/// How long to wait for the other server of a relationship, when what it says is only a precaution.
const PEER_CHECK_TIMEOUT: Duration = Duration::from_secs(20);

/// The namespace of failover clusters, on their nodes only.
const CLUSTER_NS: &str = "root\\MSCluster";
/// The type of the cluster resource of a Hyper-V Replica Broker.
const BROKER_RESOURCE_TYPE: &str = "Virtual Machine Replication Broker";

impl HyperVClient {
    /// The Hyper-V Replica Broker of the failover cluster of this host: the name of its role, which is also the name that
    /// other servers replicate to. `None` for a host that is not in a cluster, or whose cluster has none.
    pub async fn replica_broker(&mut self) -> Option<String> {
        let query = format!("SELECT Name, OwnerGroup FROM MSCluster_Resource WHERE Type = '{BROKER_RESOURCE_TYPE}'");
        let rows = match self.wmi.query_in(CLUSTER_NS, &query).await {
            Ok(rows) => rows,
            Err(err) => {
                debug!(%err, "No failover cluster");
                return None;
            }
        };
        let broker = rows.first()?;
        let role = broker.text("OwnerGroup").trim().to_owned();
        if role.is_empty() {
            return Some(broker.text("Name").to_owned());
        }
        // The network name of the role is what the other servers reach.
        let query = format!(
            "SELECT PrivateProperties FROM MSCluster_Resource WHERE Type = 'Network Name' AND OwnerGroup = '{}'",
            role.replace('\'', "\\'")
        );
        let names = self.wmi.query_in(CLUSTER_NS, &query).await.unwrap_or_default();
        let dns_name = names
            .iter()
            .filter_map(|row| row.object("PrivateProperties"))
            .map(|properties| properties.text("DnsName").trim().to_owned())
            .find(|name| !name.is_empty());
        Some(dns_name.unwrap_or(role))
    }

    // ---------------------------------------------------------------------
    // Reading
    // ---------------------------------------------------------------------

    /// Replication summary of every virtual machine of the host, by identifier.
    pub(super) async fn replication_summaries(&mut self) -> Result<BTreeMap<SummaryKey, VmReplicationInfo>> {
        let mut summaries: BTreeMap<SummaryKey, VmReplicationInfo> = BTreeMap::new();
        for row in self
            .wmi
            .query("SELECT Name, ReplicationMode FROM Msvm_ComputerSystem")
            .await?
        {
            summaries.insert(
                row.text("Name").to_ascii_uppercase(),
                VmReplicationInfo {
                    mode: ReplicationMode::from_code(row.number("ReplicationMode")),
                    ..Default::default()
                },
            );
        }
        for row in self.wmi.query("SELECT * FROM Msvm_ReplicationRelationship").await? {
            let Some(info) = instance_vm_id(row.text("InstanceID")).and_then(|id| summaries.get_mut(&id)) else {
                continue;
            };
            set_relationship(info, relationship_from_row(&row));
        }
        if summaries.values().any(|info| info.mode == ReplicationMode::TestReplica) {
            for (replica, test) in self.test_replicas().await? {
                if let Some(info) = summaries.get_mut(&replica) {
                    info.test_replica_id = Some(test);
                }
            }
        }
        Ok(summaries)
    }

    /// Identifiers of the replicas that have a test replica, with that of the test replica.
    async fn test_replicas(&mut self) -> Result<Vec<(String, String)>> {
        let rows = self.wmi.query("SELECT * FROM Msvm_ReplicaSystemDependency").await?;
        let modes: BTreeMap<String, ReplicationMode> = self
            .wmi
            .query("SELECT Name, ReplicationMode FROM Msvm_ComputerSystem")
            .await?
            .iter()
            .map(|row| {
                (
                    row.text("Name").to_ascii_uppercase(),
                    ReplicationMode::from_code(row.number("ReplicationMode")),
                )
            })
            .collect();
        let is_test = |id: &String| modes.get(id) == Some(&ReplicationMode::TestReplica);
        Ok(rows
            .iter()
            .filter_map(|row| {
                let ends = ["Antecedent", "Dependent"]
                    .map(|name| row.reference(name).and_then(|path| system_id_of_path(&path)));
                let [Some(a), Some(b)] = ends else { return None };
                // The mode tells which end is the test replica: the other one must never be taken for it.
                match (is_test(&a), is_test(&b)) {
                    (true, false) => Some((b, a)),
                    (false, true) => Some((a, b)),
                    _ => None,
                }
            })
            .collect())
    }

    /// Replication summary of a virtual machine.
    pub async fn vm_replication_info(&mut self, vm_id: &str) -> Result<VmReplicationInfo> {
        let id = vm_id.to_ascii_uppercase();
        let rows = self
            .wmi
            .query(&format!(
                "SELECT Name, ReplicationMode FROM Msvm_ComputerSystem WHERE Name='{id}'"
            ))
            .await?;
        let Some(vm) = rows.first() else {
            return Ok(VmReplicationInfo::default());
        };
        let mut info = VmReplicationInfo {
            mode: ReplicationMode::from_code(vm.number("ReplicationMode")),
            ..Default::default()
        };
        for row in self.replication_rows("Msvm_ReplicationRelationship", &id).await? {
            set_relationship(&mut info, relationship_from_row(&row));
        }
        if info.is_enabled() {
            for row in self.replication_rows("Msvm_ReplicationSettingData", &id).await? {
                let settings = settings_from_row(&row);
                match settings.link {
                    ReplicationLink::Primary => {
                        info.primary_server = settings.primary_server;
                        info.replica_server = settings.replica_server;
                    }
                    ReplicationLink::Extended => info.extended_replica_server = settings.replica_server,
                }
            }
        }
        if info.mode.is_replica() {
            info.test_replica_id = self
                .test_replicas()
                .await?
                .into_iter()
                .find_map(|(replica, test)| (replica == id).then_some(test));
        }
        Ok(info)
    }

    /// What the replication dialogs need to know about a virtual machine.
    pub async fn replication_details(&mut self, vm_id: &str) -> Result<VmReplicationDetails> {
        let vm = self.require_vm(vm_id).await?;
        let id = vm.id.to_ascii_uppercase();
        let info = self.vm_replication_info(vm_id).await?;

        let mut settings = ReplicationSettings::default();
        let mut extended_settings = None;
        for row in self.replication_rows("Msvm_ReplicationSettingData", &id).await? {
            let link_settings = settings_from_row(&row);
            match link_settings.link {
                ReplicationLink::Primary => settings = link_settings,
                ReplicationLink::Extended => extended_settings = Some(link_settings),
            }
        }

        let disks = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%' \
                 AND ResourceSubType='Microsoft:Hyper-V:Virtual Hard Disk'"
            ))
            .await?
            .iter()
            // Hyper-V refuses to replicate shared disks.
            .filter(|row| !row_bool(row, "PersistentReservationsSupported"))
            .filter_map(|row| {
                Some(ReplicableDisk {
                    setting_path: full_object_path(row)?,
                    file_path: array_strings(row, "HostResource").into_iter().next()?,
                })
            })
            .collect();

        let mut points: Vec<(String, RecoveryPoint)> = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{id}'"
            ))
            .await?
            .iter()
            .filter_map(|row| {
                let point = RecoveryPoint {
                    path: row.path()?.to_owned(),
                    creation_time: format_optional_datetime(row.text("CreationTime")),
                    kind: RecoveryPointKind::from_system_type(row.text("VirtualSystemType"))?,
                };
                Some((point.creation_time.clone(), point))
            })
            .collect();
        points.sort_by(|(a, _), (b, _)| b.cmp(a));

        Ok(VmReplicationDetails {
            vm_id: vm.id,
            vm_name: vm.name,
            info,
            settings,
            extended_settings,
            disks,
            recovery_points: points.into_iter().map(|(_, point)| point).collect(),
        })
    }

    /// Statistics and health messages of a virtual machine's replication links.
    pub async fn replication_health(&mut self, vm_id: &str) -> Result<ReplicationHealthReport> {
        let vm = self.require_vm(vm_id).await?;
        let details = self.replication_details(vm_id).await?;
        let info = details.info;
        let mut report = ReplicationHealthReport {
            vm_id: vm.id,
            vm_name: vm.name,
            mode: info.mode,
            primary: ReplicationLinkHealth {
                relationship: info.relationship.clone(),
                primary_server: info.primary_server.clone(),
                replica_server: info.replica_server.clone(),
                ..Default::default()
            },
            extended: None,
        };
        if !info.is_enabled() {
            return Ok(report);
        }
        (report.primary.statistics, report.primary.issues) =
            self.link_statistics(vm_id, ReplicationLink::Primary).await?;
        if info.is_extended()
            && let Some(relationship) = info.extended
        {
            let (statistics, issues) = self.link_statistics(vm_id, ReplicationLink::Extended).await?;
            report.extended = Some(ReplicationLinkHealth {
                relationship,
                // The replica server is the primary of the extended replica.
                primary_server: info.replica_server,
                replica_server: info.extended_replica_server,
                statistics,
                issues,
            });
        }
        Ok(report)
    }

    async fn link_statistics(
        &mut self,
        vm_id: &str,
        link: ReplicationLink,
    ) -> Result<(ReplicationStatistics, Vec<String>)> {
        let vm = self.require_vm(vm_id).await?;
        let relationship = self.relationship_xml(vm_id, link).await?;
        let service = self.singleton_service(REPLICATION_SERVICE).await?;
        let output = self
            .run_job(
                &service,
                "GetReplicationStatisticsEx",
                &[
                    ("ComputerSystem", CimValue::Reference(vm.path)),
                    ("ReplicationRelationship", CimValue::String(relationship)),
                ],
            )
            .await?;
        let statistics = array_strings(&output, "ReplicationStatistics")
            .iter()
            .rev()
            .find(|xml| !xml.is_empty())
            .map(|xml| parse_statistics(xml))
            .unwrap_or_default();
        let issues = array_strings(&output, "ReplicationHealthIssues")
            .iter()
            .filter_map(|xml| extract_cim_xml_prop(xml, "Message"))
            .filter(|message| !message.trim().is_empty())
            .collect();
        Ok((statistics, issues))
    }

    /// Forget the statistics of a link and start counting again.
    pub async fn reset_replication_statistics(&mut self, vm_id: &str, link: ReplicationLink) -> Result<()> {
        let relationship = self.relationship_xml(vm_id, link).await?;
        self.replication_call(
            vm_id,
            "ResetReplicationStatisticsEx",
            vec![("ReplicationRelationship", CimValue::String(relationship))],
        )
        .await
    }

    /// Certificates of the host's personal store that can authenticate replication both ways.
    pub async fn replication_certificates(&mut self) -> Result<Vec<HostCertificate>> {
        let service = self.singleton_service(REPLICATION_SERVICE).await?;
        let output = self.run_job(&service, "GetSystemCertificates", &[]).await?;
        Ok(array_strings(&output, "EncodedCertificates")
            .iter()
            .filter_map(|encoded| parse_certificate(encoded))
            .collect())
    }

    // ---------------------------------------------------------------------
    // Enabling, changing and removing
    // ---------------------------------------------------------------------

    /// Check that the replica server answers and accepts this server.
    pub async fn test_replication_connection(&mut self, settings: &ReplicationSettings) -> Result<()> {
        let service = self.singleton_service(REPLICATION_SERVICE).await?;
        self.run_job(
            &service,
            "TestReplicationConnection",
            &[
                (
                    "RecoveryConnectionPoint",
                    CimValue::String(settings.replica_server.trim().to_owned()),
                ),
                ("RecoveryServerPortNumber", CimValue::Uint16(settings.replica_port)),
                ("AuthenticationType", CimValue::Uint16(settings.authentication.code())),
                (
                    "CertificateThumbPrint",
                    CimValue::String(settings.certificate_thumbprint.trim().to_owned()),
                ),
                ("BypassProxyServer", CimValue::Boolean(settings.bypass_proxy)),
            ],
        )
        .await?;
        Ok(())
    }

    /// Run the replication wizard: enable replication, extend it to a third server, or reverse it after a failover.
    pub async fn enable_replication(&mut self, spec: &EnableReplicationSpec) -> Result<()> {
        if let Some(problem) = spec.settings.problem() {
            return Err(HvError::InvalidInput(problem));
        }
        let info = self.vm_replication_info(&spec.vm_id).await?;
        let link = match spec.kind {
            ReplicationWizardKind::Extend => ReplicationLink::Extended,
            ReplicationWizardKind::Enable | ReplicationWizardKind::Reverse => ReplicationLink::Primary,
        };
        let is_reversing_planned = info.relationship.failed_over_kind == ReplicationKind::Planned;
        let already_created = match link {
            ReplicationLink::Primary => info.relationship.state,
            ReplicationLink::Extended => info.extended.as_ref().map_or(ReplicationState::Disabled, |r| r.state),
        } == ReplicationState::ReadyForInitialReplication;

        // The relationship may be left from an attempt whose initial replication failed.
        if !already_created {
            if spec.kind == ReplicationWizardKind::Reverse && info.is_extended() {
                self.remove_replication(&spec.vm_id, ReplicationLink::Extended).await?;
            }
            let xml = self
                .replication_settings_xml(&spec.vm_id, link, &spec.settings, spec.kind)
                .await?;
            let method = match spec.kind {
                ReplicationWizardKind::Reverse => "ReverseReplicationRelationship",
                ReplicationWizardKind::Enable | ReplicationWizardKind::Extend => "CreateReplicationRelationship",
            };
            self.replication_call(
                &spec.vm_id,
                method,
                vec![("ReplicationSettingData", CimValue::String(xml))],
            )
            .await?;
        }

        // Nothing is missing on the other side of a planned failover.
        if spec.kind == ReplicationWizardKind::Reverse && is_reversing_planned {
            return Ok(());
        }
        if let Some(initial) = &spec.initial {
            self.start_initial_replication(&spec.vm_id, initial).await?;
        }
        Ok(())
    }

    /// Change the settings of a replication link.
    pub async fn modify_replication_settings(&mut self, vm_id: &str, settings: &ReplicationSettings) -> Result<()> {
        if let Some(problem) = settings.problem() {
            return Err(HvError::InvalidInput(problem));
        }
        let xml = self
            .replication_settings_xml(vm_id, settings.link, settings, ReplicationWizardKind::Enable)
            .await?;
        self.replication_call(
            vm_id,
            "ModifyReplicationSettings",
            vec![("ReplicationSettingData", CimValue::String(xml))],
        )
        .await
    }

    /// Send the first copy of the disks.
    pub async fn start_initial_replication(&mut self, vm_id: &str, spec: &InitialReplicationSpec) -> Result<()> {
        let mut arguments = vec![("InitialReplicationType", CimValue::Uint16(spec.method.code()))];
        if let InitialReplicationMethod::ExternalMedia { export_path } = &spec.method {
            if export_path.trim().is_empty() {
                return Err(HvError::InvalidInput(
                    "Enter the folder to export the initial copy to.".to_owned(),
                ));
            }
            arguments.push((
                "InitialReplicationExportLocation",
                CimValue::String(export_path.trim().to_owned()),
            ));
        }
        if let Some(start_time) = &spec.start_time {
            arguments.push(("StartTime", CimValue::DateTime(start_time.clone())));
        }
        self.start_replication_job(vm_id, "StartReplication", arguments).await
    }

    /// Import on the replica server the first copy that was exported to a folder.
    pub async fn import_initial_replica(&mut self, vm_id: &str, folder: &str) -> Result<()> {
        if folder.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "Enter the folder that holds the initial copy.".to_owned(),
            ));
        }
        self.replication_call(
            vm_id,
            "ImportInitialReplica",
            vec![(
                "InitialReplicationImportLocation",
                CimValue::String(folder.trim().to_owned()),
            )],
        )
        .await
    }

    /// Compare the disks of both servers and send the differences. `start_time` is a DMTF date and time; `None` is now.
    pub async fn resynchronize(&mut self, vm_id: &str, start_time: Option<&str>) -> Result<()> {
        let arguments = start_time
            .map(|time| ("StartTime", CimValue::DateTime(time.to_owned())))
            .into_iter()
            .collect();
        self.start_replication_job(vm_id, "Resynchronize", arguments).await
    }

    /// Remove one replication link of a virtual machine.
    pub async fn remove_replication(&mut self, vm_id: &str, link: ReplicationLink) -> Result<()> {
        let relationship = self.relationship_xml(vm_id, link).await?;
        self.replication_call(
            vm_id,
            "RemoveReplicationRelationshipEx",
            vec![("ReplicationRelationship", CimValue::String(relationship))],
        )
        .await
    }

    /// Remove all the replication links of a virtual machine, the extended one first.
    pub async fn remove_all_replication(&mut self, vm_id: &str) -> Result<()> {
        if self.vm_replication_info(vm_id).await?.is_extended() {
            self.remove_replication(vm_id, ReplicationLink::Extended).await?;
        }
        self.remove_replication(vm_id, ReplicationLink::Primary).await
    }

    // ---------------------------------------------------------------------
    // Operations
    // ---------------------------------------------------------------------

    /// Run an operation that needs nothing but a confirmation. Those of the wizards and dialogs have their own functions.
    pub async fn replication_action(&mut self, vm_id: &str, action: ReplicationAction) -> Result<()> {
        use ReplicationAction as Action;
        match action {
            Action::StopInitialReplication(link) => {
                self.request_replication_state(vm_id, link, ReplicationState::ReadyForInitialReplication)
                    .await
            }
            Action::Pause(link) => {
                self.request_replication_state(vm_id, link, ReplicationState::Suspended)
                    .await
            }
            Action::Resume(link) => {
                let info = self.vm_replication_info(vm_id).await?;
                let target = match link_state(&info, link) {
                    ReplicationState::DiskUpdateCritical => ReplicationState::DiskUpdateInProgress,
                    _ => ReplicationState::Replicating,
                };
                self.request_replication_state(vm_id, link, target).await
            }
            Action::StopResynchronization(link) => {
                self.request_replication_state(vm_id, link, ReplicationState::ResynchronizationRequired)
                    .await
            }
            Action::StopDiskUpdate => {
                let info = self.vm_replication_info(vm_id).await?;
                let target = if info.relationship.last_replication_time.is_empty() {
                    ReplicationState::ReadyForInitialReplication
                } else {
                    ReplicationState::Replicating
                };
                self.request_replication_state(vm_id, ReplicationLink::Primary, target)
                    .await
            }
            Action::CancelPlannedFailover => {
                self.request_replication_state(vm_id, ReplicationLink::Primary, ReplicationState::Replicating)
                    .await
            }
            Action::StopTestFailover => self.stop_test_failover(vm_id).await,
            Action::CommitFailover => self.replication_call(vm_id, "CommitFailover", Vec::new()).await,
            Action::CancelFailover => self.cancel_failover(vm_id).await,
            Action::ContinueWithExtendedReplica => self.continue_with_extended_replica(vm_id).await,
            Action::Remove => self.remove_all_replication(vm_id).await,
            Action::Enable
            | Action::Extend
            | Action::StartInitialReplication
            | Action::ImportInitialReplica
            | Action::PlannedFailover
            | Action::Failover
            | Action::TestFailover
            | Action::Reverse
            | Action::ViewHealth => Err(HvError::InvalidInput(format!(
                "\"{}\" needs more than a confirmation.",
                action.label()
            ))),
        }
    }

    /// Ask for a new state of a replication link.
    async fn request_replication_state(
        &mut self,
        vm_id: &str,
        link: ReplicationLink,
        state: ReplicationState,
    ) -> Result<()> {
        let code = state
            .request_code()
            .ok_or_else(|| HvError::InvalidInput(format!("The state \"{state}\" cannot be requested.")))?;
        let vm = self.require_vm(vm_id).await?;
        let relationship = self.relationship_xml(vm_id, link).await?;
        self.run_job(
            &vm.path,
            "RequestReplicationStateChangeEx",
            &[
                ("ReplicationRelationship", CimValue::String(relationship)),
                ("RequestedState", CimValue::Uint16(code)),
            ],
        )
        .await?;
        Ok(())
    }

    /// Create a test replica from the latest recovery point or `recovery_point`, a WMI path.
    pub async fn test_failover(&mut self, vm_id: &str, recovery_point: Option<&str>) -> Result<()> {
        self.replication_call(vm_id, "TestReplicaSystem", snapshot_argument(recovery_point))
            .await
    }

    /// Turn off and delete the test replica of a virtual machine. The replica itself is left alone.
    pub async fn stop_test_failover(&mut self, vm_id: &str) -> Result<()> {
        let id = vm_id.to_ascii_uppercase();
        let test_id = self
            .test_replicas()
            .await?
            .into_iter()
            .find_map(|(replica, test)| (replica == id).then_some(test))
            .ok_or_else(|| HvError::NotFound {
                kind: "Test replica",
                id: id.clone(),
            })?;
        if test_id == id {
            return Err(HvError::InvalidInput(
                "The test replica is the replica itself: nothing was deleted.".to_owned(),
            ));
        }
        self.turn_off_if_needed(&test_id).await?;
        self.vm_delete(&test_id).await
    }

    /// Bring the replica online without the primary, from the latest recovery point or `recovery_point`, a WMI path.
    pub async fn failover(&mut self, vm_id: &str, recovery_point: Option<&str>) -> Result<()> {
        let details = self.replication_details(vm_id).await?;
        let primary_host = &details.settings.primary_host;
        // Two copies of a machine must not run together. The primary is often unreachable: that is what a failover is for.
        if self.is_running_on(primary_host, vm_id).await {
            return Err(HvError::InvalidInput(format!(
                "The virtual machine still runs on the primary server '{primary_host}'. Turn it off first, or use a planned failover."
            )));
        }
        if details.info.test_replica_id.is_some() {
            self.stop_test_failover(vm_id).await?;
        }
        // The recovery points can be applied only once the replica is no longer paused or resynchronizing. Resuming a paused
        // resynchronization starts it again, which a second request then stops.
        for _ in 0..2 {
            let state = self.vm_replication_info(vm_id).await?.relationship.state;
            if !matches!(
                state,
                ReplicationState::Resynchronizing
                    | ReplicationState::Suspended
                    | ReplicationState::ResynchronizationSuspended
            ) {
                break;
            }
            self.request_replication_state(vm_id, ReplicationLink::Primary, ReplicationState::Replicating)
                .await?;
        }
        self.replication_call(vm_id, "InitiateFailover", snapshot_argument(recovery_point))
            .await?;
        self.vm_power_action(vm_id, MachineAction::Start).await
    }

    /// Return a failed-over replica to replicating, dropping what changed since the failover.
    async fn cancel_failover(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let jobs = self
            .wmi
            .query(&format!(
                "ASSOCIATORS OF {{{}}} WHERE AssocClass=Msvm_AffectedJobElement ResultClass=Msvm_ConcreteJob",
                relative_object_path(&vm.path)
            ))
            .await
            .unwrap_or_default();
        let running = jobs
            .iter()
            .find(|job| job.number::<u16>("JobType") == FAILOVER_JOB && matches!(job.number::<u16>("JobState"), 2..=6));
        if let Some(job) = running {
            let path = row_path(job)?;
            return self.cancel_job(&path).await;
        }
        self.turn_off_if_needed(vm_id).await?;
        self.replication_call(vm_id, "RevertFailover", Vec::new()).await
    }

    /// Make a replica that failed over the primary of its extended replica.
    async fn continue_with_extended_replica(&mut self, vm_id: &str) -> Result<()> {
        let info = self.vm_replication_info(vm_id).await?;
        let extended_state = link_state(&info, ReplicationLink::Extended);
        if info.relationship.failed_over_kind == ReplicationKind::Planned {
            if matches!(extended_state, ReplicationState::Suspended | ReplicationState::Critical) {
                self.request_replication_state(vm_id, ReplicationLink::Extended, ReplicationState::Replicating)
                    .await?;
            }
            let info = self.vm_replication_info(vm_id).await?;
            if link_state(&info, ReplicationLink::Extended) == ReplicationState::Replicating {
                self.request_replication_state(
                    vm_id,
                    ReplicationLink::Extended,
                    ReplicationState::SyncedReplicationComplete,
                )
                .await?;
            }
        }
        if info.relationship.state == ReplicationState::FailedOver {
            self.replication_call(vm_id, "CommitFailover", Vec::new()).await?;
        }
        let relationship = self.relationship_xml(vm_id, ReplicationLink::Extended).await?;
        self.replication_call(
            vm_id,
            "ChangeReplicationModeToPrimary",
            vec![("ReplicationRelationship", CimValue::String(relationship))],
        )
        .await?;
        let info = self.vm_replication_info(vm_id).await?;
        if info.relationship.state == ReplicationState::ResynchronizationRequired {
            self.resynchronize(vm_id, None).await?;
        }
        Ok(())
    }

    /// Fail over without losing data, from the primary server. `on_step` is called as each step starts.
    ///
    /// The replica server does the second half: this connects to it with the credentials of this connection.
    pub async fn planned_failover(
        &mut self,
        spec: &PlannedFailoverSpec,
        mut on_step: impl FnMut(PlannedFailoverStep) + Send,
    ) -> Result<()> {
        let vm_id = spec.vm_id.as_str();
        let details = self.replication_details(vm_id).await?;
        if details.info.mode != ReplicationMode::Primary {
            return Err(HvError::InvalidInput(
                "A planned failover starts on the primary server.".to_owned(),
            ));
        }

        on_step(PlannedFailoverStep::CheckVmIsOff);
        if self.vm_state(vm_id).await? != VmState::Off {
            return Err(HvError::InvalidInput(
                "Turn off the virtual machine before a planned failover.".to_owned(),
            ));
        }

        let replica_host = if details.settings.replica_host.is_empty() {
            details.settings.replica_server.clone()
        } else {
            details.settings.replica_host.clone()
        };
        if spec.reverse_replication {
            on_step(PlannedFailoverStep::CheckReplicaIsNotExtended);
            let mut replica = Self::connect(self.config.for_host(&replica_host)).await?;
            if replica.vm_replication_info(vm_id).await?.is_extended() {
                return Err(HvError::InvalidInput(
                    "The replica is extended to a third server: replication cannot be reversed automatically."
                        .to_owned(),
                ));
            }
            on_step(PlannedFailoverStep::CheckReverseConfiguration);
            self.authorize_reverse_replication(vm_id, &details.settings).await?;
        }

        on_step(PlannedFailoverStep::SendPendingChanges);
        if details.info.relationship.state != ReplicationState::SyncedReplicationComplete {
            self.request_replication_state(
                vm_id,
                ReplicationLink::Primary,
                ReplicationState::SyncedReplicationComplete,
            )
            .await?;
        }

        on_step(PlannedFailoverStep::FailOver);
        let mut replica = Self::connect(self.config.for_host(&replica_host)).await?;
        if replica.vm_replication_info(vm_id).await?.test_replica_id.is_some() {
            replica.stop_test_failover(vm_id).await?;
        }
        replica.replication_call(vm_id, "InitiateFailover", Vec::new()).await?;

        if spec.reverse_replication {
            on_step(PlannedFailoverStep::ReverseReplication);
            replica.reverse_to_former_primary(vm_id).await?;
        }
        if spec.start_vm {
            on_step(PlannedFailoverStep::StartVm);
            replica.vm_power_action(vm_id, MachineAction::Start).await?;
        }
        Ok(())
    }

    /// Check that this host can become the replica of `vm_id`, and record where its files go.
    async fn authorize_reverse_replication(&mut self, vm_id: &str, settings: &ReplicationSettings) -> Result<()> {
        let (host, entries) = self.replica_server_settings().await?;
        if !host.recovery_server_enabled {
            return Err(HvError::InvalidInput(
                "This server is not enabled as a Replica server. Enable it in Hyper-V Settings to reverse replication."
                    .to_owned(),
            ));
        }
        if !host.accepts(settings.authentication) {
            return Err(HvError::InvalidInput(format!(
                "This server does not accept {} as a Replica server.",
                settings.authentication.label()
            )));
        }
        let replica_server = settings.replica_server.as_str();
        let mut candidates = entries;
        if host.allow_any_authenticated_server {
            candidates.push(ReplicationAuthEntry {
                path: String::new(),
                allowed_primary_server: ANY_PRIMARY_SERVER.to_owned(),
                storage_location: host.default_storage_location,
                trust_group: DEFAULT_TRUST_GROUP.to_owned(),
            });
        }
        let entry = candidates
            .iter()
            .find(|entry| entry.allows(replica_server) || entry.allows(&settings.replica_host))
            .ok_or_else(|| {
                HvError::InvalidInput(format!(
                    "This server does not authorize '{replica_server}' to replicate to it."
                ))
            })?;
        let xml = self.authorization_xml(entry).await?;
        self.replication_call(
            vm_id,
            "SetAuthorizationEntry",
            vec![("AuthorizationEntry", CimValue::String(xml))],
        )
        .await
    }

    /// Replicate a machine that failed over here back to the server that it came from.
    async fn reverse_to_former_primary(&mut self, vm_id: &str) -> Result<()> {
        let mut settings = self.replication_details(vm_id).await?.settings;
        settings.replica_server = settings.primary_server.clone();
        if settings.authentication == ReplicationAuthentication::Certificate {
            settings.certificate_thumbprint = self.replica_server_settings().await?.0.cert_thumbprint;
        }
        let xml = self
            .replication_settings_xml(
                vm_id,
                ReplicationLink::Primary,
                &settings,
                ReplicationWizardKind::Reverse,
            )
            .await?;
        self.replication_call(
            vm_id,
            "ReverseReplicationRelationship",
            vec![("ReplicationSettingData", CimValue::String(xml))],
        )
        .await
    }

    /// Whether the virtual machine runs on `host`; false when that cannot be found out.
    async fn is_running_on(&mut self, host: &str, vm_id: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        let config = self.config.for_host(host);
        let check = async {
            let mut peer = Self::connect(config).await?;
            peer.vm_state(vm_id).await
        };
        match tokio::time::timeout(PEER_CHECK_TIMEOUT, check).await {
            Ok(Ok(state)) => state != VmState::Off,
            Ok(Err(err)) => {
                debug!(%err, "Cannot read the state of the primary virtual machine");
                false
            }
            Err(_) => false,
        }
    }

    async fn vm_state(&mut self, vm_id: &str) -> Result<VmState> {
        let vm = self.require_vm(vm_id).await?;
        Ok(state_of(&vm))
    }

    async fn turn_off_if_needed(&mut self, vm_id: &str) -> Result<()> {
        if self.vm_state(vm_id).await? != VmState::Off {
            self.vm_power_action(vm_id, MachineAction::TurnOff).await?;
        }
        Ok(())
    }

    /// Call a method of the replication service about a virtual machine.
    async fn replication_call(
        &mut self,
        vm_id: &str,
        method: &str,
        mut arguments: Vec<(&str, CimValue)>,
    ) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let service = self.singleton_service(REPLICATION_SERVICE).await?;
        arguments.insert(0, ("ComputerSystem", CimValue::Reference(vm.path)));
        self.run_job(&service, method, &arguments).await?;
        Ok(())
    }

    /// As [`Self::replication_call`], for what copies whole disks: it goes on after this returns.
    async fn start_replication_job(
        &mut self,
        vm_id: &str,
        method: &str,
        mut arguments: Vec<(&str, CimValue)>,
    ) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let service = self.singleton_service(REPLICATION_SERVICE).await?;
        arguments.insert(0, ("ComputerSystem", CimValue::Reference(vm.path)));
        self.start_job(&service, method, &arguments).await
    }

    /// The instances of a replication class that belong to a virtual machine: one per link.
    async fn replication_rows(&mut self, class: &str, vm_id: &str) -> Result<Vec<Row>> {
        Ok(self
            .wmi
            .query(&format!(
                "SELECT * FROM {class} WHERE InstanceID LIKE 'Microsoft:{vm_id}%'"
            ))
            .await?)
    }

    async fn replication_row(&mut self, class: &'static str, vm_id: &str, link: ReplicationLink) -> Result<Row> {
        let id = vm_id.to_ascii_uppercase();
        self.replication_rows(class, &id)
            .await?
            .into_iter()
            .find(|row| row.text("InstanceID").ends_with(link.instance_suffix()))
            .ok_or(HvError::NotFound { kind: class, id })
    }

    async fn relationship_xml(&mut self, vm_id: &str, link: ReplicationLink) -> Result<String> {
        let row = self
            .replication_row("Msvm_ReplicationRelationship", vm_id, link)
            .await?;
        Ok(self.wmi.row_cim_xml(&row, &[]).await?)
    }

    async fn replication_settings_xml(
        &mut self,
        vm_id: &str,
        link: ReplicationLink,
        settings: &ReplicationSettings,
        kind: ReplicationWizardKind,
    ) -> Result<String> {
        let current = match self.replication_row("Msvm_ReplicationSettingData", vm_id, link).await {
            Ok(row) => row,
            // The settings of the extended link appear with the link: those of the other one are the closest there is.
            Err(HvError::NotFound { .. }) if link == ReplicationLink::Extended => {
                self.replication_row("Msvm_ReplicationSettingData", vm_id, ReplicationLink::Primary)
                    .await?
            }
            Err(err) => return Err(err),
        };
        let text = |value: &str| CimValue::String(value.trim().to_owned());
        let interval = |minutes: u16| CimValue::DateTime(format_dmtf_interval_seconds(u32::from(minutes) * 60));
        let mut changes = vec![
            ("RecoveryConnectionPoint", text(&settings.replica_server)),
            ("RecoveryServerPortNumber", CimValue::Uint16(settings.replica_port)),
            ("AuthenticationType", CimValue::Uint16(settings.authentication.code())),
            (
                "CertificateThumbPrint",
                match settings.authentication {
                    ReplicationAuthentication::Certificate => text(&settings.certificate_thumbprint),
                    ReplicationAuthentication::Kerberos => text(""),
                },
            ),
            ("BypassProxyServer", CimValue::Boolean(settings.bypass_proxy)),
            ("CompressionEnabled", CimValue::Boolean(settings.compression)),
            ("ReplicationInterval", CimValue::Uint16(settings.interval_secs)),
            ("RecoveryHistory", CimValue::Uint16(settings.recovery_history)),
            (
                "ApplicationConsistentSnapshotInterval",
                CimValue::Uint16(settings.app_consistent_interval_hours),
            ),
            (
                "IncludedDisks",
                CimValue::Array(settings.included_disks.iter().cloned().map(CimValue::String).collect()),
            ),
            (
                "AutoResynchronizeEnabled",
                CimValue::Boolean(settings.auto_resynchronize),
            ),
            (
                "AutoResynchronizeIntervalStart",
                interval(settings.auto_resynchronize_start_mins),
            ),
            (
                "AutoResynchronizeIntervalEnd",
                interval(settings.auto_resynchronize_end_mins),
            ),
            ("ReplicateHostKvpItems", CimValue::Boolean(settings.replicate_host_kvp)),
        ];
        if kind == ReplicationWizardKind::Enable && link == ReplicationLink::Primary {
            changes.push((
                "EnableWriteOrderPreservationAcrossDisks",
                CimValue::Boolean(settings.included_disks.len() > 1),
            ));
        }
        Ok(self.wmi.row_cim_xml(&current, &changes).await?)
    }

    // ---------------------------------------------------------------------
    // Replica server configuration
    // ---------------------------------------------------------------------

    /// How this host accepts replicas, and the servers authorized one by one.
    pub(super) async fn replica_server_settings(
        &mut self,
    ) -> Result<(HostReplicationSettings, Vec<ReplicationAuthEntry>)> {
        let mut settings = HostReplicationSettings::default();
        let rows = self
            .wmi
            .query("SELECT * FROM Msvm_ReplicationServiceSettingData")
            .await?;
        if let Some(row) = rows.first() {
            let allowed: u16 = row.number("AllowedAuthenticationType");
            settings.setting_path = row_path(row)?;
            settings.recovery_server_enabled = row_bool(row, "RecoveryServerEnabled");
            settings.kerberos_http_enabled = allowed & 1 != 0;
            settings.http_port = row.number("HttpPort");
            settings.cert_https_enabled = allowed & 2 != 0;
            settings.https_port = row.number("HttpsPort");
            row.text("CertificateThumbPrint")
                .clone_into(&mut settings.cert_thumbprint);
        }
        let mut entries: Vec<ReplicationAuthEntry> = self
            .wmi
            .query("SELECT * FROM Msvm_ReplicationAuthorizationSettingData")
            .await?
            .iter()
            .map(|row| ReplicationAuthEntry {
                path: row.path().unwrap_or_default().to_owned(),
                allowed_primary_server: row.text("AllowedPrimaryHostSystem").to_owned(),
                storage_location: row.text("ReplicaStorageLocation").to_owned(),
                trust_group: row.text("TrustGroup").to_owned(),
            })
            .collect();
        if let Some(index) = entries
            .iter()
            .position(|entry| entry.allowed_primary_server == ANY_PRIMARY_SERVER)
        {
            settings.allow_any_authenticated_server = true;
            settings.default_storage_location = entries.remove(index).storage_location;
        }
        Ok((settings, entries))
    }

    /// Save how this host accepts replicas. `entries` replace those authorized one by one.
    pub(super) async fn save_replica_server_settings(
        &mut self,
        settings: &HostReplicationSettings,
        entries: &[ReplicationAuthEntry],
    ) -> Result<()> {
        if let Some(problem) = settings.problem(entries) {
            return Err(HvError::InvalidInput(problem.to_owned()));
        }
        let (current, current_entries) = self.replica_server_settings().await?;
        if settings.recovery_server_enabled {
            self.save_authorization(settings, entries, &current, &current_entries)
                .await?;
        }
        if *settings == current {
            return Ok(());
        }
        let row = self.wmi.get(&settings.setting_path).await?;
        let xml = self
            .wmi
            .row_cim_xml(
                &row,
                &[
                    (
                        "RecoveryServerEnabled",
                        CimValue::Boolean(settings.recovery_server_enabled),
                    ),
                    (
                        "AllowedAuthenticationType",
                        CimValue::Uint16(settings.authentication_code()),
                    ),
                    ("HttpPort", CimValue::Uint16(settings.http_port)),
                    ("HttpsPort", CimValue::Uint16(settings.https_port)),
                    (
                        "CertificateThumbPrint",
                        CimValue::String(settings.cert_thumbprint.trim().to_owned()),
                    ),
                ],
            )
            .await?;
        let service = self.singleton_service(REPLICATION_SERVICE).await?;
        self.run_job(
            &service,
            "ModifyServiceSettings",
            &[("SettingData", CimValue::String(xml))],
        )
        .await?;
        Ok(())
    }

    async fn save_authorization(
        &mut self,
        settings: &HostReplicationSettings,
        entries: &[ReplicationAuthEntry],
        current: &HostReplicationSettings,
        current_entries: &[ReplicationAuthEntry],
    ) -> Result<()> {
        let any_entry = ReplicationAuthEntry {
            allowed_primary_server: ANY_PRIMARY_SERVER.to_owned(),
            storage_location: settings.default_storage_location.clone(),
            ..Default::default()
        };
        let mut existing = current_entries.to_vec();
        if current.allow_any_authenticated_server {
            existing.push(ReplicationAuthEntry {
                allowed_primary_server: ANY_PRIMARY_SERVER.to_owned(),
                storage_location: current.default_storage_location.clone(),
                ..Default::default()
            });
        }
        // Hyper-V has either one entry for every server or entries for some.
        let wanted = if settings.allow_any_authenticated_server {
            std::slice::from_ref(&any_entry)
        } else {
            entries
        };
        let changes = authorization_changes(&existing, wanted);
        let service = self.singleton_service(REPLICATION_SERVICE).await?;
        for server in changes.removed {
            self.run_job(
                &service,
                "RemoveAuthorizationEntry",
                &[("AllowedPrimaryHostSystem", CimValue::String(server))],
            )
            .await?;
        }
        for (method, changed) in [
            ("ModifyAuthorizationEntry", changes.modified),
            ("AddAuthorizationEntry", changes.added),
        ] {
            for entry in changed {
                let xml = self.authorization_xml(&entry).await?;
                self.run_job(&service, method, &[("AuthorizationEntry", CimValue::String(xml))])
                    .await?;
            }
        }
        Ok(())
    }

    async fn authorization_xml(&mut self, entry: &ReplicationAuthEntry) -> Result<String> {
        let trust_group = match entry.trust_group.trim() {
            "" => DEFAULT_TRUST_GROUP,
            group => group,
        };
        Ok(self
            .wmi
            .cim_xml(
                "Msvm_ReplicationAuthorizationSettingData",
                &[
                    (
                        "AllowedPrimaryHostSystem",
                        CimValue::String(entry.allowed_primary_server.trim().to_owned()),
                    ),
                    (
                        "ReplicaStorageLocation",
                        CimValue::String(entry.storage_location.trim().to_owned()),
                    ),
                    ("TrustGroup", CimValue::String(trust_group.to_owned())),
                ],
            )
            .await?)
    }
}

/// What to change in the authorization entries of a host.
#[derive(Debug, Default, PartialEq, Eq)]
struct AuthorizationChanges {
    removed: Vec<String>,
    modified: Vec<ReplicationAuthEntry>,
    added: Vec<ReplicationAuthEntry>,
}

fn authorization_changes(existing: &[ReplicationAuthEntry], wanted: &[ReplicationAuthEntry]) -> AuthorizationChanges {
    let same_server = |a: &ReplicationAuthEntry, b: &ReplicationAuthEntry| {
        a.allowed_primary_server
            .trim()
            .eq_ignore_ascii_case(b.allowed_primary_server.trim())
    };
    let mut changes = AuthorizationChanges {
        removed: existing
            .iter()
            .filter(|old| !wanted.iter().any(|new| same_server(old, new)))
            .map(|old| old.allowed_primary_server.clone())
            .collect(),
        ..Default::default()
    };
    for new in wanted {
        match existing.iter().find(|old| same_server(old, new)) {
            None => changes.added.push(new.clone()),
            Some(old) => {
                let keeps_group = new.trust_group.trim().is_empty() || old.trust_group == new.trust_group;
                if old.storage_location != new.storage_location || !keeps_group {
                    changes.modified.push(new.clone());
                }
            }
        }
    }
    changes
}

fn snapshot_argument(recovery_point: Option<&str>) -> Vec<(&'static str, CimValue)> {
    recovery_point
        .map(|path| ("SnapshotSettingData", CimValue::Reference(path.to_owned())))
        .into_iter()
        .collect()
}

fn link_state(info: &VmReplicationInfo, link: ReplicationLink) -> ReplicationState {
    match link {
        ReplicationLink::Primary => info.relationship.state,
        ReplicationLink::Extended => info
            .extended
            .as_ref()
            .map_or(ReplicationState::Disabled, |relationship| relationship.state),
    }
}

fn set_relationship(info: &mut VmReplicationInfo, relationship: ReplicationRelationship) {
    match relationship.link {
        ReplicationLink::Primary => info.relationship = relationship,
        ReplicationLink::Extended => info.extended = Some(relationship),
    }
}

fn link_of_instance(instance_id: &str) -> ReplicationLink {
    if instance_id.ends_with(ReplicationLink::Extended.instance_suffix()) {
        ReplicationLink::Extended
    } else {
        ReplicationLink::Primary
    }
}

/// The virtual machine of an `InstanceID` such as `Microsoft:<GUID>\HVR\0`.
fn instance_vm_id(instance_id: &str) -> Option<String> {
    let id = instance_id.strip_prefix("Microsoft:")?.split('\\').next()?;
    Some(id.to_ascii_uppercase())
}

/// The `Name` key of a path to an `Msvm_ComputerSystem`.
fn system_id_of_path(path: &str) -> Option<String> {
    let start = path.rfind("Name=\"")? + "Name=\"".len();
    let end = path[start..].find('"')?;
    Some(path[start..start + end].to_ascii_uppercase())
}

fn relationship_from_row(row: &Row) -> ReplicationRelationship {
    ReplicationRelationship {
        link: link_of_instance(row.text("InstanceID")),
        state: ReplicationState::from_code(row.number("ReplicationState")),
        health: ReplicationHealth::from_code(row.number("ReplicationHealth")),
        last_replication_time: format_optional_datetime(row.text("LastReplicationTime")),
        last_apply_time: format_optional_datetime(row.text("LastApplyTime")),
        last_app_consistent_time: format_optional_datetime(row.text("LastApplicationConsistentReplicationTime")),
        last_kind: ReplicationKind::from_code(row.number("LastReplicationType")),
        failed_over_kind: ReplicationKind::from_code(row.number("FailedOverReplicationType")),
    }
}

fn settings_from_row(row: &Row) -> ReplicationSettings {
    let minutes = |name: &str| u16::try_from(parse_wmi_interval_seconds(row.text(name)) / 60).unwrap_or(0);
    let authentication = ReplicationAuthentication::from_code(row.number("AuthenticationType"));
    let port: u16 = row.number("RecoveryServerPortNumber");
    let interval: u16 = row.number("ReplicationInterval");
    ReplicationSettings {
        link: link_of_instance(row.text("InstanceID")),
        primary_server: row.text("PrimaryConnectionPoint").to_owned(),
        primary_host: row.text("PrimaryHostSystem").to_owned(),
        replica_server: row.text("RecoveryConnectionPoint").to_owned(),
        replica_host: row.text("RecoveryHostSystem").to_owned(),
        replica_port: if port == 0 { authentication.default_port() } else { port },
        authentication,
        certificate_thumbprint: row.text("CertificateThumbPrint").to_owned(),
        bypass_proxy: row_bool(row, "BypassProxyServer"),
        compression: row_bool(row, "CompressionEnabled"),
        interval_secs: if interval == 0 { 300 } else { interval },
        recovery_history: row.number("RecoveryHistory"),
        app_consistent_interval_hours: row.number("ApplicationConsistentSnapshotInterval"),
        included_disks: array_strings(row, "IncludedDisks"),
        auto_resynchronize: row_bool(row, "AutoResynchronizeEnabled"),
        auto_resynchronize_start_mins: minutes("AutoResynchronizeIntervalStart"),
        auto_resynchronize_end_mins: minutes("AutoResynchronizeIntervalEnd"),
        replicate_host_kvp: row_bool(row, "ReplicateHostKvpItems"),
    }
}

fn parse_statistics(xml: &str) -> ReplicationStatistics {
    let count = |name: &str| {
        extract_cim_xml_u64(xml, name)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(0)
    };
    // The size and the latency are totals for the period.
    let average = |name: &str| {
        let successful = extract_cim_xml_u64(xml, "ReplicationSuccessCount").unwrap_or(0);
        let total = extract_cim_xml_u64(xml, name).unwrap_or(0);
        total.checked_div(successful).unwrap_or(0)
    };
    let time = |name: &str| format_optional_datetime(&extract_cim_xml_prop(xml, name).unwrap_or_default());
    ReplicationStatistics {
        start_time: time("StartStatisticTime"),
        end_time: time("EndStatisticTime"),
        successful: count("ReplicationSuccessCount"),
        missed: count("ReplicationMissCount"),
        failed: count("ReplicationFailureCount"),
        network_failures: count("NetworkFailureCount"),
        app_consistent_failures: count("ApplicationConsistentSnapshotFailureCount"),
        average_size_bytes: average("ReplicationSize"),
        max_size_bytes: extract_cim_xml_u64(xml, "MaxReplicationSize").unwrap_or(0),
        pending_size_bytes: extract_cim_xml_u64(xml, "PendingReplicationSize").unwrap_or(0),
        average_latency_secs: u32::try_from(average("ReplicationLatency")).unwrap_or(u32::MAX),
        max_latency_secs: count("MaxReplicationLatency"),
        last_test_failover_time: time("LastTestFailoverTime"),
    }
}

/// A certificate as `GetSystemCertificates` gives it (DER in base64), if it can authenticate a client and a server.
fn parse_certificate(encoded: &str) -> Option<HostCertificate> {
    let der = decode_base64(encoded)?;
    let cert = match Cert::from_der(&der) {
        Ok(cert) => cert,
        Err(err) => {
            warn!(%err, "Cannot read a certificate of the host");
            return None;
        }
    };
    let usages: Option<Vec<String>> = cert.extensions().iter().find_map(|extension| {
        let ExtensionView::ExtendedKeyUsage(usage) = extension.extn_value() else {
            return None;
        };
        Some(usage.iter().map(|oid| Into::<String>::into(&oid.0)).collect())
    });
    if let Some(usages) = usages {
        let allows = |oid: &str| usages.iter().any(|usage| usage == oid);
        let any = allows(oids::KP_ANY_EXTENDED_KEY_USAGE);
        if !any && !(allows(oids::KP_CLIENT_AUTH) && allows(oids::KP_SERVER_AUTH)) {
            return None;
        }
    }
    let not_after = cert.valid_not_after();
    Some(HostCertificate {
        thumbprint: HashAlgorithm::SHA1
            .digest(&der)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect(),
        subject: cert.subject_name().to_string(),
        issuer: cert.issuer_name().to_string(),
        not_after: format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            not_after.year(),
            not_after.month(),
            not_after.day(),
            not_after.hour(),
            not_after.minute(),
            not_after.second()
        ),
    })
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(compact).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(server: &str, location: &str) -> ReplicationAuthEntry {
        ReplicationAuthEntry {
            allowed_primary_server: server.to_owned(),
            storage_location: location.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn authorization_changes_touch_only_what_differs() {
        let existing = [entry("a", "D:\\A"), entry("b", "D:\\B"), entry("c", "D:\\C")];
        let wanted = [entry("A", "D:\\A"), entry("b", "E:\\B"), entry("d", "D:\\D")];
        assert_eq!(
            authorization_changes(&existing, &wanted),
            AuthorizationChanges {
                removed: vec!["c".to_owned()],
                modified: vec![entry("b", "E:\\B")],
                added: vec![entry("d", "D:\\D")],
            }
        );
    }

    #[test]
    fn statistics_come_from_the_properties_that_wmi_has() {
        let xml = r#"<INSTANCE CLASSNAME="Msvm_ReplicationStatistics">
            <PROPERTY NAME="LastTestFailoverTime" TYPE="datetime"><VALUE>16010101000000.000000-000</VALUE></PROPERTY>
            <PROPERTY NAME="MaxReplicationSize" TYPE="uint64"><VALUE>4096</VALUE></PROPERTY>
            <PROPERTY NAME="NetworkFailureCount" TYPE="uint32"><VALUE>1</VALUE></PROPERTY>
            <PROPERTY NAME="ReplicationLatency" TYPE="uint32"><VALUE>21</VALUE></PROPERTY>
            <PROPERTY NAME="ReplicationMissCount" TYPE="uint32"><VALUE>2</VALUE></PROPERTY>
            <PROPERTY NAME="ReplicationSize" TYPE="uint64"><VALUE>6144</VALUE></PROPERTY>
            <PROPERTY NAME="ReplicationSuccessCount" TYPE="uint32"><VALUE>3</VALUE></PROPERTY>
        </INSTANCE>"#;
        let stats = parse_statistics(xml);
        assert_eq!(stats.successful, 3);
        assert_eq!(stats.expected(), 5);
        assert_eq!(stats.errors(), 1);
        assert_eq!(stats.average_size_bytes, 2048);
        assert_eq!(stats.max_size_bytes, 4096);
        assert_eq!(stats.average_latency_secs, 7);
        assert_eq!(stats.last_test_failover_time, "");
    }

    #[test]
    fn identifiers_come_out_of_instances_and_paths() {
        let id = "018BA120-B018-4B4B-8892-7C3DAAD7DFBA";
        let instance = format!("Microsoft:{id}\\HVR\\1");
        assert_eq!(instance_vm_id(&instance).as_deref(), Some(id));
        assert_eq!(link_of_instance(&instance), ReplicationLink::Extended);
        assert_eq!(
            system_id_of_path(&format!(
                r#"root\virtualization\v2:Msvm_ComputerSystem.CreationClassName="Msvm_ComputerSystem",Name="{id}""#
            ))
            .as_deref(),
            Some(id)
        );
    }
}
