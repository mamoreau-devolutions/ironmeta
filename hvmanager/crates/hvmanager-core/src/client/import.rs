//! Exporting and importing virtual machines.
//!
//! An import first makes a planned virtual machine, which the host keeps apart: its folders, checkpoints and disks are
//! settled there (see [`super::planned`]), and it becomes a real one at the end.

use std::collections::BTreeMap;

use ironwmi::Row;
use ironwmi::wmio::CimValue;
use tracing::warn;

use super::settings::subtype;
use super::{
    DEFINITION_SKIPPED, HyperVClient, IMAGE_MANAGEMENT_SERVICE, VM_MANAGEMENT_SERVICE, extract_cim_xml_prop,
    extract_guid, first_string_in_array, full_object_path, row_bool, row_path,
};
use crate::error::{HvError, Result};
use crate::follow::Follower;
use crate::format::format_dmtf_datetime;
use crate::model::{
    DEFINITION_EXTENSIONS, DEFINITIONS_FOLDER, DiskCopy, DiskLink, DiskPlan, EditVhdOperation, ExportContent,
    ExportSpec, HostFile, ImportKind, PlannedVm, VmDefinition, VmFolders, host_file_name, host_join,
    host_parent_folder,
};

/// `CopySnapshotConfiguration` of an export.
const ALL_CHECKPOINTS: u8 = 0;
const NO_CHECKPOINT: u8 = 1;
const ONE_CHECKPOINT: u8 = 2;

impl HyperVClient {
    /// Export a virtual machine, or one of its checkpoints, to a folder of the host.
    pub async fn export_vm(&mut self, spec: &ExportSpec, follower: &Follower) -> Result<()> {
        let folder = spec.folder.trim();
        if folder.is_empty() {
            return Err(HvError::InvalidInput("Enter the folder of the export.".to_owned()));
        }
        let vm = self.require_vm(&spec.vm_id).await?;
        let has_own_folder = spec.content != ExportContent::MachineOnly;
        let mut settings = vec![
            ("CopyVmRuntimeInformation", CimValue::Boolean(true)),
            ("CopyVmStorage", CimValue::Boolean(true)),
            ("CreateVmExportSubdirectory", CimValue::Boolean(has_own_folder)),
        ];
        match &spec.content {
            ExportContent::Everything => {
                settings.push(("CopySnapshotConfiguration", CimValue::Uint8(ALL_CHECKPOINTS)));
            }
            ExportContent::MachineOnly => {
                settings.push(("CopySnapshotConfiguration", CimValue::Uint8(NO_CHECKPOINT)));
            }
            ExportContent::Checkpoint(id) => {
                let checkpoint = self.find_checkpoint(&spec.vm_id, id).await?;
                let row = self.wmi.get(&checkpoint.path).await?;
                let path = full_object_path(&row).unwrap_or(checkpoint.path);
                settings.push(("CopySnapshotConfiguration", CimValue::Uint8(ONE_CHECKPOINT)));
                settings.push(("SnapshotVirtualSystem", CimValue::String(path)));
            }
        }
        let xml = self
            .wmi
            .cim_xml("Msvm_VirtualSystemExportSettingData", &settings)
            .await?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [
            ("ComputerSystem", CimValue::Reference(vm.path)),
            ("ExportDirectory", CimValue::String(folder.to_owned())),
            ("ExportSettingData", CimValue::String(xml)),
        ];
        self.follow_job(&service, "ExportSystemDefinition", &arguments, "Exporting", follower)
            .await?
            .into_result()?;
        Ok(())
    }

    /// The virtual machines that were exported to a folder. `path` can also name one definition file.
    pub async fn find_vm_definitions(&mut self, path: &str) -> Result<Vec<VmDefinition>> {
        let path = path.trim();
        let is_file = host_file_name(path)
            .rsplit_once('.')
            .is_some_and(|(_, extension)| is_definition(extension));
        if is_file {
            return self.read_definitions(vec![path.to_owned()]).await;
        }
        let folders = [path.to_owned(), host_join(path, DEFINITIONS_FOLDER)];
        let mut error = None;
        for folder in folders {
            let entries = match self.list_folder(&folder, &DEFINITION_EXTENSIONS).await {
                Ok(entries) => entries,
                Err(err) => {
                    error.get_or_insert(err);
                    continue;
                }
            };
            let files: Vec<HostFile> = entries.into_iter().filter(|entry| !entry.is_folder).collect();
            if files.is_empty() {
                continue;
            }
            let found = self
                .read_definitions(files.into_iter().map(|file| file.path).collect())
                .await?;
            if !found.is_empty() {
                return Ok(found);
            }
        }
        match error {
            Some(error) => Err(error),
            None => Ok(Vec::new()),
        }
    }

    async fn read_definitions(&mut self, files: Vec<String>) -> Result<Vec<VmDefinition>> {
        match self.definition_summaries(&files).await {
            // One file that is not a virtual machine fails them all.
            Err(HvError::OperationFailed {
                code: DEFINITION_SKIPPED,
                ..
            }) if files.len() > 1 => {}
            read => return read,
        }
        let mut found = Vec::new();
        for file in files {
            match self.definition_summaries(std::slice::from_ref(&file)).await {
                Ok(definitions) => found.extend(definitions),
                Err(err) => warn!(%err, file, "Not the definition of a virtual machine"),
            }
        }
        Ok(found)
    }

    async fn definition_summaries(&mut self, files: &[String]) -> Result<Vec<VmDefinition>> {
        const METHOD: &str = "GetDefinitionFileSummaryInformation";

        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let names = files.iter().cloned().map(CimValue::String).collect();
        let output = self
            .wmi
            .invoke(&service, METHOD, &[("DefinitionFiles", CimValue::Array(names))])
            .await?;
        super::check_return(&output, METHOD)?;
        // They come in the order of the files.
        let summaries = output.objects("SummaryInformation").iter();
        let definitions = files.iter().zip(summaries).map(|(file, summary)| VmDefinition {
            path: file.clone(),
            name: summary.text("ElementName").to_owned(),
            created: format_dmtf_datetime(summary.text("CreationTime")),
        });
        Ok(definitions.collect())
    }

    /// Make a planned virtual machine from a definition. It stays until [`Self::realize_import`] or
    /// [`Self::discard_planned_vm`].
    pub async fn plan_import(&mut self, definition: &str, kind: ImportKind) -> Result<PlannedVm> {
        let definition = definition.trim();
        if kind != ImportKind::Copy {
            // One that an import without end left would be in the way.
            let id = VmDefinition::original_id(definition).to_owned();
            self.discard_planned_vm(&id).await?;
        }
        let checkpoints = VmDefinition::checkpoints_folder(definition).unwrap_or_default();
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [
            ("SystemDefinitionFile", CimValue::String(definition.to_owned())),
            ("SnapshotFolder", CimValue::String(checkpoints)),
            (
                "GenerateNewSystemIdentifier",
                CimValue::Boolean(kind == ImportKind::Copy),
            ),
        ];
        let output = self.run_job(&service, "ImportSystemDefinition", &arguments).await?;
        let id = output
            .reference("ImportedSystem")
            .as_deref()
            .and_then(extract_guid)
            .map(str::to_ascii_uppercase)
            .ok_or_else(|| HvError::OperationFailed {
                operation: "ImportSystemDefinition".to_owned(),
                code: 0,
                message: "Hyper-V does not tell which virtual machine it prepared.".to_owned(),
            })?;
        let folder = match kind {
            ImportKind::InPlace => VmDefinition::export_folder(definition).to_owned(),
            ImportKind::Restore | ImportKind::Copy => self.host_settings().await?.default_vm_path,
        };
        let prepared = async {
            self.set_planned_folders(&id, &VmFolders::in_one(&folder)).await?;
            self.planned_vm(&id).await
        }
        .await;
        if prepared.is_err()
            && let Err(err) = self.discard_planned_vm(&id).await
        {
            warn!(%err, "Cannot drop the planned virtual machine");
        }
        prepared
    }

    /// Settle which files the disks of a planned virtual machine get. They are looked for in `source`, then, with
    /// `falls_back`, where the virtual machine had them; with a `destination` they are copied there.
    pub async fn plan_disks(
        &mut self,
        vm_id: &str,
        source: &str,
        destination: Option<&str>,
        falls_back: bool,
    ) -> Result<DiskPlan> {
        let mut plan = DiskPlan::default();
        // What was found for each file name or path, as checkpoints share their parents.
        let mut known: BTreeMap<String, (String, String)> = BTreeMap::new();
        for disk in self.planned_disks(vm_id).await? {
            let Some(original) = first_string_in_array(&disk, "HostResource").filter(|path| !path.is_empty()) else {
                continue;
            };
            let is_shared = row_bool(&disk, "PersistentReservationsSupported");
            if is_shared {
                continue;
            }
            let found = self
                .plan_disk(&original, source, destination, falls_back, &mut plan, &mut known)
                .await?;
            match found {
                Some((source, destination)) => plan.links.push(DiskLink {
                    device: row_path(&disk)?,
                    source,
                    destination,
                }),
                None => plan.missing.push(original),
            }
        }
        Ok(plan)
    }

    /// Find a disk and the disks that it depends on, and add the copies that they need, parents first.
    async fn plan_disk(
        &mut self,
        original: &str,
        source: &str,
        destination: Option<&str>,
        falls_back: bool,
        plan: &mut DiskPlan,
        known: &mut BTreeMap<String, (String, String)>,
    ) -> Result<Option<(String, String)>> {
        let mut chain: Vec<(String, String)> = Vec::new();
        let mut shared_parent = None;
        let mut wanted = original.to_owned();
        let mut folder = source.trim().to_owned();
        loop {
            let key = wanted.to_lowercase();
            if let Some(found) = known.get(&key) {
                shared_parent = Some(found.clone());
                break;
            }
            let mut places = Vec::new();
            if !folder.is_empty() {
                places.push(host_join(&folder, host_file_name(&wanted)));
            }
            // A parent can always be where its child says that it is.
            if (falls_back || !chain.is_empty()) && !places.iter().any(|place| place.eq_ignore_ascii_case(&wanted)) {
                places.push(wanted.clone());
            }
            let mut found = None;
            for place in places {
                if let Some(parent) = self.disk_parent(&place).await? {
                    found = Some((place, parent));
                    break;
                }
            }
            let Some((file, parent)) = found else {
                if chain.is_empty() {
                    return Ok(None);
                }
                // The host tells about a parent that is missing when it checks the virtual machine.
                break;
            };
            host_parent_folder(&file).unwrap_or_default().clone_into(&mut folder);
            chain.push((key, file));
            match parent {
                // A file that is its own ancestor would never end.
                Some(parent) if chain.iter().all(|(key, _)| *key != parent.to_lowercase()) => wanted = parent,
                _ => break,
            }
        }
        let mut parent = shared_parent.map(|(_, destination)| destination);
        let mut last = None;
        for (key, file) in chain.into_iter().rev() {
            let target = match destination {
                Some(folder) => host_join(folder, host_file_name(&file)),
                None => file.clone(),
            };
            // A disk can be found under the name that the checkpoints have and under the one that a child has.
            let is_planned = plan.copies.iter().any(|copy| copy.source.eq_ignore_ascii_case(&file));
            if !is_planned && !target.eq_ignore_ascii_case(&file) {
                plan.copies.push(DiskCopy {
                    source: file.clone(),
                    destination: target.clone(),
                    parent: parent.take(),
                });
            }
            parent = Some(target.clone());
            known.insert(file.to_lowercase(), (file.clone(), target.clone()));
            known.insert(key, (file.clone(), target.clone()));
            last = Some((file, target));
        }
        Ok(last.or_else(|| known.get(&original.to_lowercase()).cloned()))
    }

    /// The parent of a virtual hard disk; the outer `None` when there is no such file.
    async fn disk_parent(&mut self, path: &str) -> Result<Option<Option<String>>> {
        let service = self.singleton_service(IMAGE_MANAGEMENT_SERVICE).await?;
        let output = self
            .wmi
            .invoke(
                &service,
                "GetVirtualHardDiskSettingData",
                &[("Path", CimValue::String(path.to_owned()))],
            )
            .await?;
        if output.return_value() != Some(0) {
            // A disk whose parent is missing is not readable either.
            let is_there = matches!(self.file_exists(path).await, Ok(true));
            return Ok(is_there.then_some(None));
        }
        let parent = extract_cim_xml_prop(output.text("SettingData"), "ParentPath");
        Ok(Some(parent.filter(|parent| !parent.is_empty())))
    }

    /// Point the disks of a planned virtual machine to the files that were found, or to their copies.
    pub async fn link_disks(&mut self, plan: &DiskPlan, to_copies: bool) -> Result<()> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        for link in &plan.links {
            let file = if to_copies { &link.destination } else { &link.source };
            let row = self.wmi.get(&link.device).await?;
            let current = first_string_in_array(&row, "HostResource").unwrap_or_default();
            if current.eq_ignore_ascii_case(file) {
                continue;
            }
            let resource = CimValue::Array(vec![CimValue::String(file.clone())]);
            self.modify_device(&service, &link.device, &vec![("HostResource", resource)])
                .await?;
        }
        Ok(())
    }

    /// Copy the disks and make the planned virtual machine a real one. After a failure, or when it is cancelled, the
    /// copies are deleted and the planned virtual machine is as before.
    pub async fn realize_import(&mut self, vm_id: &str, plan: &DiskPlan, follower: &Follower) -> Result<()> {
        if let Some(copy) = plan.conflict() {
            return Err(HvError::InvalidInput(format!(
                "Two disks have the name {}. Import them from different folders.",
                host_file_name(&copy.source)
            )));
        }
        for copy in &plan.copies {
            if self.file_exists(&copy.destination).await? {
                return Err(HvError::InvalidInput(format!(
                    "{} already exists. Choose another folder for the disks.",
                    copy.destination
                )));
            }
        }
        let mut copied = Vec::new();
        let result = self.copy_and_realize(vm_id, plan, &mut copied, follower).await;
        if result.is_err() {
            for file in copied {
                if let Err(err) = self.delete_host_file(file).await {
                    warn!(%err, file, "Cannot delete the copy of a disk");
                }
            }
            if !plan.copies.is_empty()
                && let Err(err) = self.link_disks(plan, false).await
            {
                warn!(%err, "Cannot point the planned virtual machine back to its disks");
            }
        }
        result
    }

    async fn copy_and_realize<'a>(
        &mut self,
        vm_id: &str,
        plan: &'a DiskPlan,
        copied: &mut Vec<&'a str>,
        follower: &Follower,
    ) -> Result<()> {
        let count = plan.copies.len();
        for (index, copy) in plan.copies.iter().enumerate() {
            let label = format!("Copying {} ({} of {count})", host_file_name(&copy.source), index + 1);
            // Something may be there even when the copy fails.
            copied.push(&copy.destination);
            self.copy_large_file(&copy.source, &copy.destination, &label, follower)
                .await?;
        }
        for copy in &plan.copies {
            let Some(parent) = &copy.parent else { continue };
            let current = self.disk_parent(&copy.destination).await?.flatten();
            if current.is_none_or(|current| !current.eq_ignore_ascii_case(parent)) {
                self.edit_vhd(&EditVhdOperation::Reconnect {
                    path: copy.destination.clone(),
                    parent_path: parent.clone(),
                    ignores_mismatch: false,
                })
                .await?;
            }
        }
        if !plan.copies.is_empty() {
            self.link_disks(plan, true).await?;
        }
        self.realize_planned_vm(vm_id, follower).await
    }

    /// The virtual hard disks of a planned virtual machine and of its checkpoints.
    async fn planned_disks(&mut self, vm_id: &str) -> Result<Vec<Row>> {
        let mut disks = Vec::new();
        for settings in self.planned_settings(vm_id).await? {
            let id = settings.text("InstanceID").to_owned();
            let query = format!(
                "SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE '{id}%' AND ResourceSubType='{}'",
                subtype::HARD_DISK
            );
            disks.extend(self.wmi.query(&query).await?);
        }
        Ok(disks)
    }
}

fn is_definition(extension: &str) -> bool {
    DEFINITION_EXTENSIONS
        .iter()
        .any(|known| extension.eq_ignore_ascii_case(known))
}
