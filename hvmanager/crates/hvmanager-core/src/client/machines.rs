//! The list of virtual machines, what changes their state, and their checkpoints.

use std::collections::BTreeMap;
use std::time::Duration;

use ironwmi::wmio::CimValue;
use ironwmi::{Checkpoint, MachineAction, Row};
use tracing::warn;

use super::settings::instance_id;
use super::{
    HyperVClient, REALIZED_SYSTEM, VM_MANAGEMENT_SERVICE, heartbeat_label, notes, operational_status_label,
    parse_generation, row_bool, state_of,
};
use crate::error::{HvError, Result};
use crate::format::format_dmtf_datetime;
use crate::model::{
    CheckpointNode, CheckpointPolicy, CheckpointTaken, CurrentCheckpoint, VmState, VmSummary, is_replica_kind,
};

const SNAPSHOT_SERVICE: &str = "Msvm_VirtualSystemSnapshotService";
const SNAPSHOT_TYPE: &str = "Microsoft:Hyper-V:Snapshot:";
/// The settings that the host gives to new virtual machines.
const DEFAULT_SETTINGS: &str = r"Microsoft:Definition\VirtualSystem\Default";
/// `SnapshotType` of the checkpoint that is taken at a start.
const AUTOMATIC_SNAPSHOT: u16 = 34818;
/// How long a guest may take to shut down, with the updates that it installs, before nobody waits for it anymore.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(30 * 60);

/// What the list needs of the settings of a virtual machine and of its checkpoints.
#[derive(Default)]
struct VmFacts {
    generation: u8,
    version: String,
    notes: String,
    /// `InstanceID` of the checkpoint that it continues from.
    parent: String,
    checkpoint_policy: CheckpointPolicy,
    has_automatic_checkpoints: bool,
    checkpoints: Vec<CurrentCheckpoint>,
    has_saved_checkpoint: bool,
}

impl HyperVClient {
    /// Retrieve summary rows for all virtual machines on this host.
    pub async fn list_vms(&mut self) -> Result<Vec<VmSummary>> {
        let summaries = self.wmi.hyperv().summaries().await?;
        let mut addresses = self.wmi.hyperv().addresses().await.unwrap_or_default();
        let (default_version, mut facts) = self.vm_facts().await?;
        let production = self.production_checkpoint_guests().await;

        // The list is worth showing without these.
        let mut replications = self.replication_summaries().await.unwrap_or_else(|err| {
            warn!(%err, "Cannot read the replication states");
            BTreeMap::new()
        });
        let mut sessions = self.session_facts().await.unwrap_or_else(|err| {
            warn!(%err, "Cannot read which virtual machines take enhanced sessions");
            BTreeMap::new()
        });
        let mut tasks = self.vm_tasks().await.unwrap_or_else(|err| {
            warn!(%err, "Cannot read the operations that run");
            BTreeMap::new()
        });

        let mut list = Vec::with_capacity(summaries.len());
        for summary in summaries {
            let id = summary.id.to_ascii_uppercase();
            let facts = facts.remove(&id).unwrap_or_default();
            let session = sessions.remove(&id).unwrap_or_default();
            let state = VmState::from_cim(summary.state);
            let mut vm = VmSummary {
                name: summary.name,
                state,
                processor_count: summary.processors,
                cpu_usage: summary.processor_load,
                assigned_memory_mb: summary.memory,
                uptime: summary.uptime,
                guest_os: summary.system,
                ip_addresses: addresses.remove(&id).unwrap_or_default(),
                creation_time: format_dmtf_datetime(summary.row.text("CreationTime")),
                heartbeat: heartbeat_label(summary.row.number("Heartbeat")).to_owned(),
                generation: facts.generation,
                is_upgradable: is_older(&facts.version, &default_version),
                configuration_version: facts.version,
                notes: facts.notes,
                checkpoint_count: facts.checkpoints.len(),
                current_checkpoint: facts.checkpoints.into_iter().find(|it| it.id == facts.parent),
                checkpoint_policy: facts.checkpoint_policy,
                has_automatic_checkpoints: facts.has_automatic_checkpoints,
                can_make_production_checkpoint: state.is_off() || (state.is_running() && production.contains(&id)),
                has_saved_state: state.is_saved() || facts.has_saved_checkpoint,
                replication: replications.remove(&id).unwrap_or_default(),
                enhanced_session: session.enhanced,
                is_shielded: session.is_shielded,
                task: tasks.remove(&id),
                operational_status: summary.status,
                status: String::new(),
                id: summary.id,
            };
            if !vm.is_healthy() {
                vm.status = status_text(&vm.operational_status, &summary.status_descriptions);
            }
            list.push(vm);
        }
        list.sort_by_key(|vm| vm.name.to_lowercase());
        Ok(list)
    }

    /// The version that the host gives to new configurations, and the facts by identifier of virtual machine.
    async fn vm_facts(&mut self) -> Result<(String, BTreeMap<String, VmFacts>)> {
        const CLASS: &str = "Msvm_VirtualSystemSettingData";
        const PROPERTIES: &str = "InstanceID, ElementName, VirtualSystemType, VirtualSystemIdentifier, VirtualSystemSubType, \
             Version, Notes, Parent, IsSaved, IsAutomaticSnapshot, AutomaticSnapshotsEnabled, UserSnapshotType";

        let rows = match self.wmi.query(&format!("SELECT {PROPERTIES} FROM {CLASS}")).await {
            Ok(rows) => rows,
            // Older hosts do not have all of them, which is an error.
            Err(_) => self.wmi.query(&format!("SELECT * FROM {CLASS}")).await?,
        };
        let mut default_version = String::new();
        let mut facts: BTreeMap<String, VmFacts> = BTreeMap::new();
        for row in rows {
            if row.text("InstanceID").eq_ignore_ascii_case(DEFAULT_SETTINGS) {
                row.text("Version").clone_into(&mut default_version);
                continue;
            }
            let id = row.text("VirtualSystemIdentifier").to_ascii_uppercase();
            if id.is_empty() {
                continue;
            }
            let of_vm = facts.entry(id).or_default();
            let kind = row.text("VirtualSystemType");
            if kind == REALIZED_SYSTEM {
                of_vm.generation = parse_generation(row.text("VirtualSystemSubType"));
                row.text("Version").clone_into(&mut of_vm.version);
                of_vm.notes = notes(&row);
                of_vm.parent = instance_id(row.text("Parent"));
                of_vm.checkpoint_policy = CheckpointPolicy::from_cim(row.number("UserSnapshotType"));
                of_vm.has_automatic_checkpoints = row_bool(&row, "AutomaticSnapshotsEnabled");
            } else if let Some(kind) = kind.strip_prefix(SNAPSHOT_TYPE)
                && !is_replica_kind(kind)
            {
                of_vm.has_saved_checkpoint |= row_bool(&row, "IsSaved");
                of_vm.checkpoints.push(current_checkpoint(&row));
            }
        }
        Ok((default_version, facts))
    }

    /// The virtual machines that run whose guest can prepare its disks for a production checkpoint.
    async fn production_checkpoint_guests(&mut self) -> Vec<String> {
        const WORKS: [u64; 2] = [2, 3];
        let query = "SELECT SystemName, OperationalStatus FROM Msvm_VssComponent";
        let rows = self.wmi.query(query).await.unwrap_or_else(|err| {
            warn!(%err, "Cannot read which guests can make production checkpoints");
            Vec::new()
        });
        let works = |row: &Row| {
            let Some(CimValue::Array(codes)) = row.get("OperationalStatus") else {
                return false;
            };
            codes
                .first()
                .and_then(CimValue::as_u64)
                .is_some_and(|code| WORKS.contains(&code))
        };
        let rows = rows.iter().filter(|row| works(row));
        rows.map(|row| row.text("SystemName").to_ascii_uppercase()).collect()
    }

    // ---------------------------------------------------------------------
    // State
    // ---------------------------------------------------------------------

    /// Save, pause, resume or reset a virtual machine.
    pub async fn vm_power_action(&mut self, vm_id: &str, action: MachineAction) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        self.wmi.hyperv().request(&vm, action, |_| {}).await?;
        Ok(())
    }

    /// Start a virtual machine. One that takes automatic checkpoints gets one first, in place of the last.
    ///
    /// With `reverts`, one that continues from an automatic checkpoint goes back to it instead.
    pub async fn vm_start(&mut self, vm_id: &str, reverts: bool) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        if state_of(&vm).is_off() {
            let settings = self.realized_vssd(vm_id).await?;
            let policy = CheckpointPolicy::from_cim(settings.number("UserSnapshotType"));
            if row_bool(&settings, "AutomaticSnapshotsEnabled") && policy != CheckpointPolicy::Disabled {
                self.prepare_automatic_checkpoint(&vm, reverts).await?;
            }
        }
        self.vm_power_action(vm_id, MachineAction::Start).await
    }

    async fn prepare_automatic_checkpoint(&mut self, vm: &ironwmi::VirtualMachine, reverts: bool) -> Result<()> {
        match self.current_checkpoint(vm).await? {
            // The user's own checkpoint does the same.
            Some(current) if !current.is_automatic => return Ok(()),
            Some(current) if reverts => {
                self.wmi.hyperv().apply_checkpoint(&current, |_| {}).await?;
                return Ok(());
            }
            Some(current) => self.wmi.hyperv().delete_checkpoint(&current, false, |_| {}).await?,
            None => {}
        }
        let service = self.singleton_service(SNAPSHOT_SERVICE).await?;
        let arguments = [
            ("AffectedSystem", CimValue::Reference(vm.path.clone())),
            ("SnapshotSettings", CimValue::String(String::new())),
            ("SnapshotType", CimValue::Uint16(AUTOMATIC_SNAPSHOT)),
        ];
        self.run_job(&service, "CreateSnapshot", &arguments).await?;
        Ok(())
    }

    async fn current_checkpoint(&mut self, vm: &ironwmi::VirtualMachine) -> Result<Option<Checkpoint>> {
        let checkpoints = self.wmi.hyperv().checkpoints(vm).await?;
        Ok(checkpoints.into_iter().find(|checkpoint| checkpoint.is_current))
    }

    /// The checkpoint that its last start took, which is of no use once it is off.
    async fn automatic_checkpoint(&mut self, vm: &ironwmi::VirtualMachine) -> Result<Option<Checkpoint>> {
        let current = self.current_checkpoint(vm).await?;
        Ok(current.filter(|checkpoint| checkpoint.is_automatic))
    }

    /// Cut the power of a virtual machine, and delete the checkpoint that its start took.
    pub async fn vm_turn_off(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let automatic = self.automatic_checkpoint(&vm).await?;
        self.vm_power_action(vm_id, MachineAction::TurnOff).await?;
        if let Some(checkpoint) = automatic {
            self.wmi.hyperv().delete_checkpoint(&checkpoint, false, |_| {}).await?;
        }
        Ok(())
    }

    /// Ask the guest to shut down, wait until it has, and delete the checkpoint that its start took.
    ///
    /// # Errors
    ///
    /// [`HvError::is_guest_locked`] when it only does it with `force`, which ends the programs of who is signed in.
    pub async fn vm_shut_down(&mut self, vm_id: &str, force: bool, reason: &str) -> Result<()> {
        const INTERVAL: Duration = Duration::from_secs(2);

        let vm = self.require_vm(vm_id).await?;
        let automatic = self.automatic_checkpoint(&vm).await?;
        self.wmi.hyperv().shut_down(&vm, force, reason).await?;
        let wait = async {
            loop {
                let state = state_of(&self.require_vm(vm_id).await?);
                if state.is_off() {
                    return Ok::<_, HvError>(());
                }
                tokio::time::sleep(INTERVAL).await;
            }
        };
        match tokio::time::timeout(SHUTDOWN_LIMIT, wait).await {
            Ok(result) => result?,
            // A program or a user can stop a shutdown.
            Err(_) => return Ok(()),
        }
        if let Some(checkpoint) = automatic {
            self.wmi.hyperv().delete_checkpoint(&checkpoint, false, |_| {}).await?;
        }
        Ok(())
    }

    /// Ask the guest to restart.
    ///
    /// # Errors
    ///
    /// As [`HyperVClient::vm_shut_down`].
    pub async fn vm_restart_guest(&mut self, vm_id: &str, force: bool, reason: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        self.wmi.hyperv().restart(&vm, force, reason).await?;
        Ok(())
    }

    /// Discard a VM's saved state (transitions Saved -> Off).
    pub async fn vm_delete_saved_state(&mut self, vm_id: &str) -> Result<()> {
        self.vm_power_action(vm_id, MachineAction::TurnOff).await
    }

    /// Permanently delete a virtual machine definition (virtual hard disk files remain on disk).
    pub async fn vm_delete(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [("AffectedSystem", CimValue::Reference(vm.path))];
        self.run_job(&service, "DestroySystem", &arguments).await?;
        Ok(())
    }

    pub async fn vm_rename(&mut self, vm_id: &str, new_name: &str) -> Result<()> {
        let name = new_name.trim();
        if name.is_empty() {
            return Err(HvError::InvalidInput(
                "Enter a name for the virtual machine.".to_owned(),
            ));
        }
        let settings = self.realized_vssd(vm_id).await?;
        let changes = [("ElementName", CimValue::String(name.to_owned()))];
        let xml = self.wmi.row_cim_xml(&settings, &changes).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [("SystemSettings", CimValue::String(xml))];
        self.run_job(&service, "ModifySystemSettings", &arguments).await?;
        Ok(())
    }

    /// Upgrade the configuration to the newest version of the host. Its saved states, which have the format of the old one,
    /// are lost.
    pub async fn vm_upgrade_version(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        if state_of(&vm).is_saved() {
            self.vm_delete_saved_state(vm_id).await?;
        }
        let checkpoints = self.wmi.hyperv().checkpoints(&vm).await?;
        let saved: Vec<_> = checkpoints
            .into_iter()
            .filter(|checkpoint| row_bool(&checkpoint.row, "IsSaved"))
            .collect();
        if !saved.is_empty() {
            let service = self.singleton_service(SNAPSHOT_SERVICE).await?;
            for checkpoint in saved {
                let arguments = [("SnapshotSettingData", CimValue::Reference(checkpoint.path))];
                self.run_job(&service, "ClearSnapshotState", &arguments).await?;
            }
        }
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [("ComputerSystem", CimValue::Reference(vm.path))];
        self.run_job(&service, "UpgradeSystemVersion", &arguments).await?;
        Ok(())
    }

    // ---------------------------------------------------------------------
    // Checkpoints
    // ---------------------------------------------------------------------

    /// List checkpoints for a VM in hierarchical tree order.
    pub async fn list_checkpoints(&mut self, vm_id: &str) -> Result<Vec<CheckpointNode>> {
        let Some(vm) = self.wmi.hyperv().machine(vm_id).await? else {
            return Ok(Vec::new());
        };
        let checkpoints = self.wmi.hyperv().checkpoints(&vm).await?;
        let mut nodes: Vec<CheckpointNode> = Checkpoint::tree(&checkpoints)
            .into_iter()
            .map(|(depth, checkpoint)| checkpoint_node(depth, checkpoint))
            .collect();
        // Each is before its children.
        let depths: Vec<usize> = nodes.iter().map(|node| node.depth).collect();
        for (node, next) in nodes.iter_mut().zip(depths.into_iter().skip(1)) {
            node.has_children = next > node.depth;
        }
        Ok(nodes)
    }

    /// Take a checkpoint. Without `name`, Hyper-V names it.
    pub async fn create_checkpoint(
        &mut self,
        vm_id: &str,
        name: Option<&str>,
    ) -> Result<(CheckpointNode, CheckpointTaken)> {
        let vm = self.require_vm(vm_id).await?;
        let settings = self.realized_vssd(vm_id).await?;
        let policy = CheckpointPolicy::from_cim(settings.number("UserSnapshotType"));
        let taken = if !state_of(&vm).is_running() {
            CheckpointTaken::Normal
        } else {
            let is_ready = self
                .production_checkpoint_guests()
                .await
                .contains(&vm_id.to_ascii_uppercase());
            match policy {
                CheckpointPolicy::ProductionOrStandard if !is_ready => CheckpointTaken::StandardInstead,
                CheckpointPolicy::ProductionOrStandard | CheckpointPolicy::ProductionOnly => {
                    CheckpointTaken::Production
                }
                CheckpointPolicy::Standard | CheckpointPolicy::Disabled => CheckpointTaken::Normal,
            }
        };
        let checkpoint = self.wmi.hyperv().create_checkpoint(&vm, name, |_| {}).await?;
        let node = CheckpointNode {
            is_current: true,
            ..checkpoint_node(0, &checkpoint)
        };
        Ok((node, taken))
    }

    /// Put a virtual machine back in the state of a checkpoint. One that runs is saved first, and runs again after if the
    /// checkpoint holds the memory of a system that ran. With `takes_checkpoint`, its present state gets a checkpoint.
    pub async fn apply_checkpoint(&mut self, vm_id: &str, checkpoint_id: &str, takes_checkpoint: bool) -> Result<()> {
        let checkpoint = self.find_checkpoint(vm_id, checkpoint_id).await?;
        if takes_checkpoint {
            self.create_checkpoint(vm_id, None).await?;
        }
        let was = state_of(&self.require_vm(vm_id).await?);
        if !was.is_off() && !was.is_saved() {
            self.vm_power_action(vm_id, MachineAction::Save).await?;
        }
        self.wmi.hyperv().apply_checkpoint(&checkpoint, |_| {}).await?;
        self.start_again(vm_id, was).await?;
        Ok(())
    }

    /// Put a virtual machine back in the state of the checkpoint that it continues from. One taken at a start is deleted
    /// after that: the next start takes another.
    pub async fn revert_to_current_checkpoint(&mut self, vm_id: &str) -> Result<()> {
        let vm = self.require_vm(vm_id).await?;
        let current = self.current_checkpoint(&vm).await?.ok_or_else(|| HvError::NotFound {
            kind: "Current checkpoint",
            id: vm_id.to_owned(),
        })?;
        let was = state_of(&vm);
        if !was.is_off() {
            self.vm_power_action(vm_id, MachineAction::TurnOff).await?;
        }
        self.wmi.hyperv().apply_checkpoint(&current, |_| {}).await?;
        let is_started = self.start_again(vm_id, was).await?;
        if current.is_automatic && !is_started {
            self.wmi.hyperv().delete_checkpoint(&current, false, |_| {}).await?;
        }
        Ok(())
    }

    /// Resume a virtual machine that ran before a checkpoint was applied, if it has a saved state to resume.
    async fn start_again(&mut self, vm_id: &str, was: VmState) -> Result<bool> {
        let is_saved = state_of(&self.require_vm(vm_id).await?).is_saved();
        let starts = was.is_running() && is_saved;
        if starts {
            self.vm_power_action(vm_id, MachineAction::Start).await?;
        }
        Ok(starts)
    }

    /// Delete a checkpoint, optionally deleting its entire child subtree.
    pub async fn delete_checkpoint(&mut self, vm_id: &str, checkpoint_id: &str, delete_subtree: bool) -> Result<()> {
        let checkpoint = self.find_checkpoint(vm_id, checkpoint_id).await?;
        self.wmi
            .hyperv()
            .delete_checkpoint(&checkpoint, delete_subtree, |_| {})
            .await?;
        Ok(())
    }

    pub async fn rename_checkpoint(&mut self, vm_id: &str, checkpoint_id: &str, new_name: &str) -> Result<()> {
        let name = new_name.trim();
        if name.is_empty() {
            return Err(HvError::InvalidInput("Enter a name for the checkpoint.".to_owned()));
        }
        let checkpoint = self.find_checkpoint(vm_id, checkpoint_id).await?;
        self.wmi.hyperv().rename_checkpoint(&checkpoint, name, |_| {}).await?;
        Ok(())
    }
}

fn checkpoint_node(depth: usize, checkpoint: &Checkpoint) -> CheckpointNode {
    let kind = checkpoint.row.text("VirtualSystemType");
    CheckpointNode {
        id: checkpoint.id.clone(),
        path: checkpoint.path.clone(),
        name: checkpoint.name.clone(),
        parent_id: checkpoint.parent.clone(),
        depth,
        is_current: checkpoint.is_current,
        is_automatic: checkpoint.is_automatic,
        kind: kind.strip_prefix(SNAPSHOT_TYPE).unwrap_or(kind).to_owned(),
        has_children: false,
        version: checkpoint.row.text("Version").to_owned(),
        creation_time: format_dmtf_datetime(checkpoint.row.text("CreationTime")),
        notes: notes(&checkpoint.row),
    }
}

fn current_checkpoint(row: &Row) -> CurrentCheckpoint {
    CurrentCheckpoint {
        id: row.text("InstanceID").to_owned(),
        name: row.text("ElementName").to_owned(),
        is_automatic: row_bool(row, "IsAutomaticSnapshot"),
    }
}

/// What is wrong with a virtual machine. The second status says more than the first.
fn status_text(codes: &[u16], descriptions: &[String]) -> String {
    let mut texts = descriptions.iter().take(2).rev().filter(|text| !text.trim().is_empty());
    texts.next().cloned().unwrap_or_else(|| {
        let code = codes.first().copied().unwrap_or_default();
        operational_status_label(code).to_owned()
    })
}

/// Whether a version such as `9.0` comes before another.
fn is_older(version: &str, other: &str) -> bool {
    let read = |text: &str| -> Option<(u32, u32)> {
        let (major, minor) = text.trim().split_once('.').unwrap_or((text.trim(), "0"));
        Some((major.parse().ok()?, minor.parse().ok()?))
    };
    match (read(version), read(other)) {
        (Some(version), Some(other)) => version < other,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert!(is_older("9.3", "12.0"));
        assert!(is_older("11.1", "11.2"));
        assert!(!is_older("12.0", "12.0"));
        assert!(!is_older("", "12.0"));
    }

    #[test]
    fn the_second_status_comes_first() {
        let texts = ["Critical".to_owned(), "No storage".to_owned()];
        assert_eq!(status_text(&[16, 32795], &texts), "No storage");
        assert_eq!(status_text(&[16], &texts[..1]), "Critical");
        assert_eq!(status_text(&[3], &[]), "Degraded");
    }
}
