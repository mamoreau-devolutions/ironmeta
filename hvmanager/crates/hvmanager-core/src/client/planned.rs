//! Planned virtual machines: those of an import or a move that the host does not run yet.

use ironwmi::Row;
use ironwmi::wmio::CimValue;
use tracing::warn;

use super::jobs::JobMessage;
use super::settings::{Changes, parent_instance_id, string_array};
use super::{
    DISABLED, ENABLED, HyperVClient, REALIZED_SYSTEM, VM_MANAGEMENT_SERVICE, first_string_in_array, row_bool, row_path,
};
use crate::error::{HvError, Result};
use crate::follow::Follower;
use crate::model::{
    DEFINITIONS_FOLDER, Fix, MemorySettings, PlannedProblem, PlannedVm, ProblemKind, VmFolders, VmSettingsHost,
    host_join,
};

const PLANNED_SYSTEM: &str = "Microsoft:Hyper-V:System:Planned";
const MISSING_CHECKPOINT: &str = "Microsoft:Hyper-V:Snapshot:Missing";
const SNAPSHOT_SERVICE: &str = "Msvm_VirtualSystemSnapshotService";
const COLLECTION_SERVICE: &str = "Msvm_CollectionManagementService";
/// `RequestedState` of a virtual machine that is turned off.
const TURN_OFF: u16 = 3;
const MAX_WEIGHT: u32 = 10_000;
const FULL_PROCESSOR: u64 = 100_000;

impl HyperVClient {
    /// The settings of a planned virtual machine, then those of its checkpoints.
    pub(super) async fn planned_settings(&mut self, vm_id: &str) -> Result<Vec<Row>> {
        let query = format!(
            "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{vm_id}' AND VirtualSystemType<>'{REALIZED_SYSTEM}'"
        );
        let mut rows = self.wmi.query(&query).await?;
        rows.sort_by_key(|row| row.text("VirtualSystemType") != PLANNED_SYSTEM);
        if rows
            .first()
            .is_none_or(|row| row.text("VirtualSystemType") != PLANNED_SYSTEM)
        {
            return Err(HvError::NotFound {
                kind: "Planned virtual machine",
                id: vm_id.to_owned(),
            });
        }
        Ok(rows)
    }

    async fn planned_system(&mut self, vm_id: &str) -> Result<Option<String>> {
        let query = format!("SELECT * FROM Msvm_PlannedComputerSystem WHERE Name='{vm_id}'");
        let rows = self.wmi.query(&query).await?;
        rows.first().map(row_path).transpose()
    }

    async fn require_planned(&mut self, vm_id: &str) -> Result<String> {
        self.planned_system(vm_id).await?.ok_or_else(|| HvError::NotFound {
            kind: "Planned virtual machine",
            id: vm_id.to_owned(),
        })
    }

    pub async fn planned_vm(&mut self, vm_id: &str) -> Result<PlannedVm> {
        let settings = self.planned_settings(vm_id).await?;
        let mut vm = PlannedVm {
            id: vm_id.to_ascii_uppercase(),
            ..Default::default()
        };
        for row in &settings {
            match row.text("VirtualSystemType") {
                PLANNED_SYSTEM => {
                    row.text("ElementName").clone_into(&mut vm.name);
                    vm.folders = folders_of(row);
                }
                MISSING_CHECKPOINT => vm.missing_checkpoints.push(row.text("ElementName").to_owned()),
                _ => {}
            }
            vm.has_disks |= self.has_disks(row.text("InstanceID")).await?;
        }
        Ok(vm)
    }

    async fn has_disks(&mut self, instance: &str) -> Result<bool> {
        let query = format!(
            "SELECT InstanceID FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE '{instance}%' AND ResourceSubType='{}'",
            super::settings::subtype::HARD_DISK
        );
        Ok(!self.wmi.query(&query).await?.is_empty())
    }

    /// Drop a planned virtual machine. Its files are left alone; there may be no such virtual machine.
    pub async fn discard_planned_vm(&mut self, vm_id: &str) -> Result<()> {
        if let Some(system) = self.planned_system(vm_id).await? {
            let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
            let arguments = [("AffectedSystem", CimValue::Reference(system))];
            self.run_job(&service, "DestroySystem", &arguments).await?;
        }
        Ok(())
    }

    pub async fn set_planned_folders(&mut self, vm_id: &str, folders: &VmFolders) -> Result<()> {
        if let Some(problem) = folders.problem() {
            return Err(HvError::InvalidInput(problem));
        }
        let settings = self.planned_settings(vm_id).await?;
        let Some(system) = settings.first() else {
            return Ok(());
        };
        if folders_of(system) == *folders {
            return Ok(());
        }
        let path = row_path(system)?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        self.modify_system(&service, &path, &folder_changes(folders)).await
    }

    /// Look for the missing checkpoints in a folder.
    pub async fn import_checkpoints(&mut self, vm_id: &str, folder: &str) -> Result<()> {
        let system = self.require_planned(vm_id).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [
            ("PlannedSystem", CimValue::Reference(system)),
            ("SnapshotFolder", CimValue::String(folder.trim().to_owned())),
        ];
        self.run_job(&service, "ImportSnapshotDefinitions", &arguments).await?;
        Ok(())
    }

    /// Go on without the checkpoints that were not found.
    pub async fn remove_missing_checkpoints(&mut self, vm_id: &str) -> Result<()> {
        let service = self.singleton_service(SNAPSHOT_SERVICE).await?;
        // One that was removed can take others along.
        while let Some(path) = self.missing_checkpoint(vm_id).await? {
            let arguments = [("AffectedSnapshot", CimValue::Reference(path.clone()))];
            self.run_job(&service, "DestroySnapshot", &arguments).await?;
            if self.missing_checkpoint(vm_id).await? == Some(path) {
                return Err(HvError::OperationFailed {
                    operation: "DestroySnapshot".to_owned(),
                    code: 0,
                    message: "The checkpoint is still there.".to_owned(),
                });
            }
        }
        Ok(())
    }

    async fn missing_checkpoint(&mut self, vm_id: &str) -> Result<Option<String>> {
        let settings = self.planned_settings(vm_id).await?;
        let mut missing = settings
            .iter()
            .filter(|row| row.text("VirtualSystemType") == MISSING_CHECKPOINT);
        missing.next().map(row_path).transpose()
    }

    /// What stops the host from running a planned virtual machine, with a proposed answer for each problem.
    pub async fn check_planned_vm(&mut self, vm_id: &str) -> Result<(Vec<PlannedProblem>, VmSettingsHost)> {
        let host = self.vm_settings_host().await?;
        let system = self.require_planned(vm_id).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [("PlannedSystem", CimValue::Reference(system))];
        let job = self
            .follow_job(
                &service,
                "ValidatePlannedSystem",
                &arguments,
                "Checking",
                &Follower::default(),
            )
            .await?;
        if let Some(error) = job.error
            && job.messages.is_empty()
        {
            return Err(error);
        }
        let problems = self.planned_problems(vm_id, job.messages, &host).await?;
        Ok((problems, host))
    }

    /// One problem for each device that the messages of a check are about.
    pub(super) async fn planned_problems(
        &mut self,
        vm_id: &str,
        messages: Vec<JobMessage>,
        host: &VmSettingsHost,
    ) -> Result<Vec<PlannedProblem>> {
        let settings = self.planned_settings(vm_id).await?;
        let mut groups: Vec<(ProblemKind, String, Vec<JobMessage>)> = Vec::new();
        for message in messages {
            let kind = ProblemKind::from_message(message.id);
            let group = groups
                .iter_mut()
                .find(|(known, source, _)| *known == kind && *source == message.source);
            match group {
                Some((_, _, group)) => group.push(message),
                None => groups.push((kind, message.source.clone(), vec![message])),
            }
        }
        let mut problems = Vec::new();
        for (kind, source, messages) in groups {
            // The device can be gone, or never have been one.
            let device = if source.is_empty() {
                None
            } else {
                self.wmi.get(&source).await.ok()
            };
            let owner = owner_of(&settings, device.as_ref(), &source);
            let fix = propose_fix(kind, device.as_ref(), owner, &messages, host);
            problems.push(PlannedProblem {
                source,
                owner: owner.map_or("", |row| row.text("ElementName")).to_owned(),
                messages: messages.into_iter().map(|message| message.text).collect(),
                fix,
            });
        }
        Ok(problems)
    }

    /// Carry out the answers to the problems.
    pub async fn fix_planned_vm(&mut self, vm_id: &str, problems: &[PlannedProblem]) -> Result<()> {
        for problem in problems {
            self.fix_problem(vm_id, problem).await?;
        }
        Ok(())
    }

    async fn fix_problem(&mut self, vm_id: &str, problem: &PlannedProblem) -> Result<()> {
        let source = problem.source.as_str();
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        match &problem.fix {
            Fix::DiscardSavedState { is_accepted } => {
                if !is_accepted {
                    return Err(HvError::InvalidInput("The saved state is not discarded.".to_owned()));
                }
                self.discard_state_of(vm_id, source).await
            }
            Fix::Checkpoints { removes: true, .. } => self.remove_missing_checkpoints(vm_id).await,
            Fix::Checkpoints { folder, .. } => self.import_checkpoints(vm_id, folder).await,
            Fix::Disk { removes: true, .. } | Fix::FibreChannel { removes: true, .. } => {
                self.discard_state_of(vm_id, source).await?;
                let row = self.wmi.get(source).await?;
                let drive = parent_path(&row);
                self.remove_resource_settings(&service, vec![row_path(&row)?]).await?;
                // The drive or adapter that held it is of no use without it.
                if let Some(drive) = drive {
                    self.remove_resource_settings(&service, vec![drive]).await?;
                }
                Ok(())
            }
            Fix::Disk { file, pool, .. } => {
                let changes = vec![
                    ("HostResource", string_array(file.trim())),
                    ("PoolID", CimValue::String(pool.clone())),
                ];
                self.modify_device(&service, source, &changes).await
            }
            Fix::FibreChannel { pool, .. } => {
                self.discard_state_of(vm_id, source).await?;
                let changes = vec![("PoolID", CimValue::String(pool.clone()))];
                self.modify_device(&service, source, &changes).await
            }
            Fix::Processors { count, pool } => {
                self.discard_state_of(vm_id, source).await?;
                let row = self.wmi.get(source).await?;
                let limit: u64 = row.number("Limit");
                let limit = if limit == 0 { FULL_PROCESSOR } else { limit }.min(FULL_PROCESSOR);
                let changes = vec![
                    ("VirtualQuantity", CimValue::Uint64(u64::from(*count))),
                    ("PoolID", CimValue::String(pool.clone())),
                    ("Limit", CimValue::Uint64(limit)),
                    (
                        "Reservation",
                        CimValue::Uint64(row.number::<u64>("Reservation").min(limit)),
                    ),
                    (
                        "Weight",
                        CimValue::Uint32(row.number::<u32>("Weight").clamp(1, MAX_WEIGHT)),
                    ),
                ];
                self.modify_device(&service, source, &changes).await
            }
            Fix::Memory { settings, pool } => {
                self.discard_state_of(vm_id, source).await?;
                self.fix_memory(&service, vm_id, source, settings, pool).await
            }
            Fix::Network { switch, pool } => {
                let switch = if switch.is_empty() {
                    String::new()
                } else {
                    self.switch_path(switch).await?
                };
                let is_connected = !switch.is_empty() || !pool.is_empty();
                let changes = vec![
                    ("HostResource", string_array(&switch)),
                    ("PoolID", CimValue::String(pool.clone())),
                    (
                        "EnabledState",
                        CimValue::Uint16(if is_connected { ENABLED } else { DISABLED }),
                    ),
                ];
                self.modify_device(&service, source, &changes).await
            }
            Fix::Folders(folders) => self.set_planned_folders(vm_id, folders).await,
            Fix::Groups { ids, .. } => {
                let system = self.require_planned(vm_id).await?;
                let service = self.singleton_service(COLLECTION_SERVICE).await?;
                for id in ids {
                    let arguments = [
                        ("CollectionId", CimValue::String(id.clone())),
                        ("Member", CimValue::Reference(system.clone())),
                    ];
                    self.run_job(&service, "RemoveMemberById", &arguments).await?;
                }
                Ok(())
            }
            Fix::None => Err(HvError::InvalidInput(problem.messages.join(" "))),
        }
    }

    async fn fix_memory(
        &mut self,
        service: &str,
        vm_id: &str,
        source: &str,
        settings: &MemorySettings,
        pool: &str,
    ) -> Result<()> {
        if settings.is_dynamic {
            // Dynamic memory and a virtual NUMA topology exclude each other.
            let systems = self.planned_settings(vm_id).await?;
            let device = self.wmi.get(source).await?;
            if let Some(system) = owner_of(&systems, Some(&device), source)
                && row_bool(system, "VirtualNumaEnabled")
            {
                let path = row_path(system)?;
                let changes = vec![("VirtualNumaEnabled", CimValue::Boolean(false))];
                self.modify_system(service, &path, &changes).await?;
            }
        }
        // Without dynamic memory there is only one quantity.
        let (minimum, maximum) = if settings.is_dynamic {
            (settings.minimum_mb, settings.maximum_mb)
        } else {
            (settings.startup_mb, settings.startup_mb)
        };
        let changes = vec![
            ("DynamicMemoryEnabled", CimValue::Boolean(settings.is_dynamic)),
            ("VirtualQuantity", CimValue::Uint64(settings.startup_mb)),
            ("Reservation", CimValue::Uint64(minimum)),
            ("Limit", CimValue::Uint64(maximum)),
            ("TargetMemoryBuffer", CimValue::Uint32(settings.buffer_percent)),
            ("Weight", CimValue::Uint32(settings.weight.min(MAX_WEIGHT))),
            ("PoolID", CimValue::String(pool.to_owned())),
        ];
        self.modify_device(service, source, &changes).await
    }

    /// Discard the saved state, if there is one, of the virtual machine or checkpoint that `source` is a part of.
    async fn discard_state_of(&mut self, vm_id: &str, source: &str) -> Result<()> {
        let settings = self.planned_settings(vm_id).await?;
        let device = self.wmi.get(source).await.ok();
        let Some(owner) = owner_of(&settings, device.as_ref(), source).filter(|row| row_bool(row, "IsSaved")) else {
            return Ok(());
        };
        if owner.text("VirtualSystemType") == PLANNED_SYSTEM {
            let system = self.require_planned(vm_id).await?;
            let arguments = [("RequestedState", CimValue::Uint16(TURN_OFF))];
            self.run_job(&system, "RequestStateChange", &arguments).await?;
        } else {
            let path = row_path(owner)?;
            let service = self.singleton_service(SNAPSHOT_SERVICE).await?;
            let arguments = [("SnapshotSettingData", CimValue::Reference(path))];
            self.run_job(&service, "ClearSnapshotState", &arguments).await?;
        }
        Ok(())
    }

    /// Make a planned virtual machine a real one.
    pub(super) async fn realize_planned_vm(&mut self, vm_id: &str, follower: &Follower) -> Result<()> {
        let system = self.require_planned(vm_id).await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [("PlannedSystem", CimValue::Reference(system))];
        self.follow_job(
            &service,
            "RealizePlannedSystem",
            &arguments,
            "Importing the virtual machine",
            follower,
        )
        .await?
        .into_result()?;
        Ok(())
    }

    /// Delete the files of a saved state that was discarded, which older hosts leave in the folder of the virtual machine.
    pub async fn delete_saved_state_files(&mut self, vm_id: &str, folder: &str) {
        let folder = host_join(&host_join(folder, DEFINITIONS_FOLDER), vm_id);
        for extension in ["bin", "vsv"] {
            let file = host_join(&folder, &format!("{vm_id}.{extension}"));
            if matches!(self.file_exists(&file).await, Ok(true))
                && let Err(err) = self.delete_host_file(&file).await
            {
                warn!(%err, file, "Cannot delete a file of the saved state");
            }
        }
    }
}

/// The settings that a device belongs to; those of the virtual machine when nothing tells.
fn owner_of<'a>(settings: &'a [Row], device: Option<&Row>, source: &str) -> Option<&'a Row> {
    let instance = device.map_or(source, |row| row.text("InstanceID"));
    settings
        .iter()
        .find(|row| {
            let id = row.text("InstanceID");
            !id.is_empty() && instance.to_ascii_uppercase().contains(&id.to_ascii_uppercase())
        })
        .or_else(|| settings.first())
}

fn folders_of(system: &Row) -> VmFolders {
    VmFolders {
        configuration: system.text("ConfigurationDataRoot").to_owned(),
        checkpoints: system.text("SnapshotDataRoot").to_owned(),
        smart_paging: system.text("SwapFileDataRoot").to_owned(),
    }
}

pub(super) fn folder_changes(folders: &VmFolders) -> Changes {
    let text = |folder: &str| CimValue::String(folder.trim().to_owned());
    vec![
        ("ConfigurationDataRoot", text(&folders.configuration)),
        ("SnapshotDataRoot", text(&folders.checkpoints)),
        ("SwapFileDataRoot", text(&folders.smart_paging)),
    ]
}

fn parent_path(row: &Row) -> Option<String> {
    (!parent_instance_id(row).is_empty()).then(|| row.text("Parent").to_owned())
}

fn propose_fix(
    kind: ProblemKind,
    device: Option<&Row>,
    owner: Option<&Row>,
    messages: &[JobMessage],
    host: &VmSettingsHost,
) -> Fix {
    /// Where the message about a group has the identifier of the group.
    const GROUP_ARGUMENT: usize = 3;

    match (kind, device) {
        (ProblemKind::SavedState, _) => Fix::DiscardSavedState { is_accepted: false },
        (ProblemKind::Checkpoints, _) => Fix::Checkpoints {
            folder: String::new(),
            removes: false,
        },
        (ProblemKind::Disk, Some(device)) => Fix::Disk {
            file: first_string_in_array(device, "HostResource").unwrap_or_default(),
            pool: String::new(),
            removes: false,
        },
        (ProblemKind::Processors, Some(device)) => Fix::Processors {
            count: device
                .number::<u32>("VirtualQuantity")
                .clamp(1, host.logical_processors.max(1)),
            pool: String::new(),
        },
        (ProblemKind::Memory, Some(device)) => {
            let (least, most) = host.memory_range_mb;
            // Hyper-V wants an even number of megabytes.
            let fit = |megabytes: u64| (megabytes & !1).clamp(least.min(most), most.max(least));
            let startup_mb = fit(device.number("VirtualQuantity"));
            Fix::Memory {
                settings: MemorySettings {
                    path: String::new(),
                    is_dynamic: row_bool(device, "DynamicMemoryEnabled"),
                    startup_mb,
                    minimum_mb: fit(device.number("Reservation")).min(startup_mb),
                    maximum_mb: fit(device.number("Limit")).max(startup_mb),
                    buffer_percent: device.number::<u32>("TargetMemoryBuffer").min(host.max_buffer_percent),
                    weight: device.number("Weight"),
                },
                pool: String::new(),
            }
        }
        (ProblemKind::Network, Some(_)) => Fix::Network {
            switch: String::new(),
            pool: String::new(),
        },
        (ProblemKind::FibreChannel, Some(_)) => Fix::FibreChannel {
            pool: String::new(),
            removes: false,
        },
        (ProblemKind::Folders, _) => Fix::Folders(owner.map(folders_of).unwrap_or_default()),
        (ProblemKind::Groups, _) => Fix::Groups {
            ids: messages
                .iter()
                .filter_map(|message| message.arguments.get(GROUP_ARGUMENT).cloned())
                .collect(),
            is_accepted: false,
        },
        _ => Fix::None,
    }
}
