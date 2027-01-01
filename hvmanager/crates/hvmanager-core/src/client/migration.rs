//! Moving virtual machines to another host, or their files to other folders, with `Msvm_VirtualSystemMigrationService`.
//!
//! A move to another host has two parts: the other host prepares a planned virtual machine, whose problems are solved
//! there (see [`super::planned`]), then the virtual machine moves into it.

use std::collections::BTreeSet;

use ironwmi::Row;
use ironwmi::wmio::CimValue;
use tracing::warn;

use super::planned::folder_changes;
use super::settings::subtype;
use super::{
    CIMV2_NS, HyperVClient, MIGRATION_SERVICE, REALIZED_SYSTEM, VM_MANAGEMENT_SERVICE, array_strings,
    extract_cim_xml_prop, first_string_in_array, row_bool, row_path,
};
use crate::error::{HvError, Result};
use crate::follow::Follower;
use crate::model::{
    ItemMove, MoveDestination, MoveFiles, MoveItem, MoveItemKind, MoveOutcome, MoveSource, MoveSpec, PlannedProblem,
    VmFolders, VmState, host_file_name, host_join,
};

/// `MigrationType` of `Msvm_VirtualSystemMigrationSettingData`.
mod kind {
    pub(super) const VM: u16 = 32768;
    pub(super) const STORAGE: u16 = 32769;
    pub(super) const PLANNED_VM: u16 = 32770;
    pub(super) const VM_AND_STORAGE: u16 = 32771;
}

/// `TransportType`.
const TCP: u16 = 5;
const SMB: u16 = 32768;
/// `Win32_OperatingSystem.ProductType` of Windows for clients.
const CLIENT_PRODUCT: u32 = 1;
/// The message for a folder of the configuration that the host cannot make.
const CONFIGURATION_FOLDER_FAILED: u32 = 13000;

/// What the methods of the migration service take.
struct Migration {
    service: String,
    system: String,
    host: String,
    settings: Vec<(&'static str, CimValue)>,
    new_system: Option<String>,
    new_disks: Vec<CimValue>,
}

impl HyperVClient {
    /// What can move of a virtual machine.
    pub async fn move_source(&mut self, vm_id: &str) -> Result<MoveSource> {
        let vm = self.require_vm(vm_id).await?;
        let systems = self
            .wmi
            .query_in(CIMV2_NS, "SELECT * FROM Win32_OperatingSystem")
            .await?;
        let is_client = systems
            .first()
            .is_some_and(|row| row.number::<u32>("ProductType") == CLIENT_PRODUCT);
        let summaries = self.wmi.hyperv().summaries().await?;
        let summary = summaries.iter().find(|summary| summary.id.eq_ignore_ascii_case(vm_id));
        let mut source = MoveSource {
            vm_id: vm_id.to_ascii_uppercase(),
            vm_name: vm.name.clone(),
            state: VmState::from_cim(vm.state),
            is_paging: summary.is_some_and(|summary| row_bool(&summary.row, "SwapFilesInUse")),
            can_migrate: !is_client,
            is_migration_enabled: self.migration_settings().await?.is_enabled,
            disk_pools: self.disk_pools().await?,
            ..Default::default()
        };

        let query = format!("SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{vm_id}'");
        let mut systems = self.wmi.query(&query).await?;
        systems.sort_by_key(|row| row.text("VirtualSystemType") != REALIZED_SYSTEM);
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        // A disk is under the first machine or checkpoint that has it.
        let mut seen = BTreeSet::new();
        let mut folders = None;
        let (mut machine_bytes, mut checkpoint_bytes) = (0u64, 0u64);
        for system in &systems {
            let is_current = system.text("VirtualSystemType") == REALIZED_SYSTEM;
            let arguments = [("Vssd", CimValue::Reference(row_path(system)?))];
            let size = self.wmi.invoke(&service, "GetSizeOfSystemFiles", &arguments).await?;
            let size: u64 = size.number("Size");
            if is_current {
                machine_bytes = machine_bytes.saturating_add(size);
                folders = Some(system);
            } else {
                checkpoint_bytes = checkpoint_bytes.saturating_add(size);
            }
            self.add_disks(system, is_current, &mut source, &mut seen).await?;
        }
        let folder = |name: &str| folders.map_or("", |row| row.text(name)).to_owned();
        for (kind, name, size_bytes) in [
            (MoveItemKind::Configuration, "ConfigurationDataRoot", machine_bytes),
            (MoveItemKind::Checkpoints, "SnapshotDataRoot", checkpoint_bytes),
            (MoveItemKind::SmartPaging, "SwapFileDataRoot", 0),
        ] {
            source.items.push(MoveItem {
                kind,
                path: folder(name),
                size_bytes,
                ..Default::default()
            });
        }
        Ok(source)
    }

    async fn add_disks(
        &mut self,
        system: &Row,
        is_current: bool,
        source: &mut MoveSource,
        seen: &mut BTreeSet<String>,
    ) -> Result<()> {
        let id = system.text("InstanceID");
        let query = format!(
            "SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE '{id}%' AND ResourceSubType='{}'",
            subtype::HARD_DISK
        );
        let disks = self.wmi.query(&query).await?;
        let profile_disks = if is_current && !disks.is_empty() {
            self.profile_disks(id).await?
        } else {
            BTreeSet::new()
        };
        for disk in disks {
            let Some(mut path) = first_string_in_array(&disk, "HostResource").filter(|path| !path.is_empty()) else {
                continue;
            };
            if row_bool(&disk, "PersistentReservationsSupported") {
                source.has_shared_disks = true;
                continue;
            }
            if profile_disks.contains(&super::settings::parent_instance_id(&disk).to_ascii_uppercase()) {
                source.has_profile_disks = true;
                continue;
            }
            // The files between a checkpoint and the disk that it was taken from follow that disk. The ancestors of the
            // disk itself are someone else's files, which only move when asked for.
            let mut chain = Vec::new();
            let mut size_bytes = 0u64;
            let mut owner: Option<String> = None;
            while seen.insert(path.to_lowercase()) {
                let Ok(info) = self.inspect_vhd(&path).await else {
                    // The disk is missing: what is known of it is its path.
                    owner.get_or_insert(path);
                    break;
                };
                if owner.is_some() {
                    chain.push(MoveItem {
                        kind: MoveItemKind::ParentDisk,
                        name: host_file_name(&path).to_owned(),
                        path: path.clone(),
                        size_bytes: info.file_size_bytes,
                        ..Default::default()
                    });
                } else {
                    size_bytes = size_bytes.saturating_add(info.file_size_bytes);
                    if !is_automatic(&path) {
                        owner = Some(path.clone());
                    }
                }
                if info.parent_path.is_empty() {
                    break;
                }
                path = info.parent_path;
            }
            let Some(owner) = owner else { continue };
            source.items.extend(chain.into_iter().rev());
            source.items.push(MoveItem {
                kind: if is_current {
                    MoveItemKind::Disk
                } else {
                    MoveItemKind::CheckpointDisk
                },
                device: row_path(&disk)?,
                name: host_file_name(&owner).to_owned(),
                path: first_string_in_array(&disk, "HostResource").unwrap_or_default(),
                size_bytes,
                pool: disk.text("PoolID").to_owned(),
            });
        }
        Ok(())
    }

    /// The drives with a user profile of Remote Desktop Services, which marks them in the data that the host gives to
    /// the integration services.
    async fn profile_disks(&mut self, id: &str) -> Result<BTreeSet<String>> {
        let rows = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_KvpExchangeComponentSettingData WHERE InstanceID LIKE '{id}%'"
            ))
            .await?;
        let marks: Vec<String> = rows
            .iter()
            .flat_map(|row| array_strings(row, "HostOnlyItems"))
            .filter_map(|xml| extract_cim_xml_prop(&xml, "Name"))
            .collect();
        let mut marked = BTreeSet::new();
        if marks.is_empty() {
            return Ok(marked);
        }
        let devices = self
            .wmi
            .query(&format!(
                "SELECT * FROM Msvm_ResourceAllocationSettingData WHERE InstanceID LIKE '{id}%'"
            ))
            .await?;
        let of_kind = |kind: &'static str| devices.iter().filter(move |row| row.text("ResourceSubType") == kind);
        for drive in of_kind(subtype::DISK_DRIVE) {
            let controller = super::settings::parent_instance_id(drive);
            let is_parent = |row: &&Row| row.text("InstanceID").eq_ignore_ascii_case(&controller);
            let location = drive.text("AddressOnParent");
            let mark = if let Some(index) = of_kind(subtype::SCSI).position(|row| is_parent(&row)) {
                format!("DisableVhdMoveSCSI_{index}_Location_{location}")
            } else if let Some(ide) = of_kind(subtype::IDE).find(is_parent) {
                format!("DisableVhdMoveIDE_{}_Location_{location}", ide.text("Address"))
            } else {
                continue;
            };
            if marks.iter().any(|known| known.eq_ignore_ascii_case(&mark)) {
                marked.insert(drive.text("InstanceID").to_ascii_uppercase());
            }
        }
        Ok(marked)
    }

    async fn disk_pools(&mut self) -> Result<Vec<String>> {
        let query = format!(
            "SELECT * FROM Msvm_ResourcePool WHERE ResourceSubType='{}'",
            subtype::HARD_DISK
        );
        let rows = self.wmi.query(&query).await?;
        let pools = rows.iter().filter(|row| !row_bool(row, "Primordial"));
        Ok(pools.map(|row| row.text("PoolID").to_owned()).collect())
    }

    async fn migration_settings(&mut self) -> Result<MigrationOptions> {
        let rows = self
            .wmi
            .query("SELECT * FROM Msvm_VirtualSystemMigrationServiceSettingData")
            .await?;
        Ok(rows
            .first()
            .map_or_else(MigrationOptions::default, |row| MigrationOptions {
                is_enabled: row_bool(row, "EnableVirtualSystemMigration"),
                uses_smb: row_bool(row, "EnableSmbTransport"),
                uses_compression: row_bool(row, "EnableCompression"),
            }))
    }

    /// Connect to another host with the account of this one.
    pub async fn connect_other(&mut self, host: &str) -> Result<Self> {
        Self::connect(self.config.for_host(host)).await
    }

    /// Check that another host accepts virtual machines.
    pub async fn move_destination(&mut self, host: &str) -> Result<MoveDestination> {
        let host = host.trim();
        if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
            return Err(HvError::InvalidInput(
                "Enter the name of the other server. Hyper-V does not accept an address here.".to_owned(),
            ));
        }
        let ours = self.migration_settings().await?;
        let mut other = self.connect_other(host).await?;
        let read = other.read_destination(host, &ours).await;
        if let Err(err) = other.close().await {
            warn!(%err, "Cannot close the connection to the other host");
        }
        read
    }

    async fn read_destination(&mut self, host: &str, ours: &MigrationOptions) -> Result<MoveDestination> {
        let theirs = self.migration_settings().await?;
        if !theirs.is_enabled {
            return Err(HvError::InvalidInput(format!(
                "{host} does not accept live migrations. Turn them on in its Hyper-V settings."
            )));
        }
        let services = self.wmi.query(&format!("SELECT * FROM {MIGRATION_SERVICE}")).await?;
        let addresses = services
            .first()
            .map(|row| array_strings(row, "MigrationServiceListenerIPAddressList"))
            .unwrap_or_default();
        if addresses.is_empty() {
            return Err(HvError::InvalidInput(format!(
                "{host} has no network for live migrations. Choose one in its Hyper-V settings."
            )));
        }
        let computers = self
            .wmi
            .query_in(CIMV2_NS, "SELECT * FROM Win32_ComputerSystem")
            .await?;
        let name = computers.first().map(|row| {
            let name = super::non_empty(row.text("DNSHostName"), row.text("Name"));
            if row_bool(row, "PartOfDomain") {
                format!("{name}.{}", row.text("Domain"))
            } else {
                name
            }
        });
        Ok(MoveDestination {
            host: host.to_owned(),
            name: name.unwrap_or_else(|| host.to_owned()),
            addresses,
            uses_smb: ours.uses_smb && theirs.uses_smb,
            uses_compression: ours.uses_compression && theirs.uses_compression,
            disk_pools: self.disk_pools().await?,
            drives: self.list_drives().await?,
        })
    }

    /// Move a virtual machine or its files.
    ///
    /// A move to another host that stops on problems keeps what it prepared there: call this again with the `answers` to
    /// them, or [`Self::discard_move`].
    pub async fn move_vm(
        &mut self,
        spec: &MoveSpec,
        answers: &[PlannedProblem],
        follower: &Follower,
    ) -> Result<MoveOutcome> {
        if let Some(problem) = spec.problem() {
            return Err(HvError::InvalidInput(problem.to_owned()));
        }
        let migration = self.prepare_move(spec).await?;
        let Some(destination) = &spec.destination else {
            let arguments = self.move_arguments(&migration, kind::STORAGE, None, true).await?;
            self.follow_job(
                &migration.service,
                "MigrateVirtualSystemToHost",
                &arguments,
                "Moving",
                follower,
            )
            .await?
            .into_result()?;
            return Ok(MoveOutcome::Moved);
        };
        let mut other = self.connect_other(&destination.host).await?;
        let moved = self.move_to_host(spec, &migration, answers, &mut other, follower).await;
        if let Err(err) = other.close().await {
            warn!(%err, "Cannot close the connection to the other host");
        }
        moved
    }

    async fn move_to_host(
        &mut self,
        spec: &MoveSpec,
        migration: &Migration,
        answers: &[PlannedProblem],
        other: &mut Self,
        follower: &Follower,
    ) -> Result<MoveOutcome> {
        let vm_id = &spec.source.vm_id;
        let is_prepared = !answers.is_empty();
        if is_prepared {
            follower.report("Solving the problems…");
            other.fix_planned_vm(vm_id, answers).await?;
        } else {
            other.discard_planned_vm(vm_id).await?;
            let mut arguments = self.move_arguments(migration, kind::PLANNED_VM, None, true).await?;
            arguments.retain(|(name, _)| *name != "NewResourceSettingData");
            let job = self
                .follow_job(
                    &migration.service,
                    "MigrateVirtualSystemToHost",
                    &arguments,
                    "Preparing the other server",
                    follower,
                )
                .await?;
            if let Some(error) = job.error {
                let mut messages = job.messages.iter();
                if messages.any(|message| message.id == CONFIGURATION_FOLDER_FAILED) {
                    let item = |kind| {
                        let mut items = spec.source.items.iter();
                        let item = items.find(|item| item.kind == kind);
                        item.map(|item| item.path.clone()).unwrap_or_default()
                    };
                    let folders = spec.folders.clone().unwrap_or_else(|| VmFolders {
                        configuration: item(MoveItemKind::Configuration),
                        checkpoints: item(MoveItemKind::Checkpoints),
                        smart_paging: item(MoveItemKind::SmartPaging),
                    });
                    return Ok(MoveOutcome::Folders {
                        folders,
                        message: error.to_string(),
                    });
                }
                return Err(error);
            }
        }

        let kind = if spec.files == MoveFiles::Stay {
            kind::VM
        } else {
            kind::VM_AND_STORAGE
        };
        let arguments = self.move_arguments(migration, kind, Some(vm_id), true).await?;
        let checked = self
            .follow_job(
                &migration.service,
                "CheckVirtualSystemIsMigratable",
                &arguments,
                "Checking the other server",
                follower,
            )
            .await?;
        let moved = if checked.error.is_some() {
            checked
        } else {
            // The answers are in the planned virtual machine: the settings of the source must not replace them.
            let arguments = self.move_arguments(migration, kind, Some(vm_id), !is_prepared).await?;
            self.follow_job(
                &migration.service,
                "MigrateVirtualSystemToHost",
                &arguments,
                "Moving",
                follower,
            )
            .await?
        };
        let Some(error) = moved.error else {
            return Ok(MoveOutcome::Moved);
        };
        if moved.messages.is_empty() || matches!(error, HvError::Cancelled) {
            other.discard_planned_vm(vm_id).await?;
            return Err(error);
        }
        let host = other.vm_settings_host().await?;
        let problems = other.planned_problems(vm_id, moved.messages, &host).await?;
        Ok(MoveOutcome::Problems(problems, Box::new(host)))
    }

    /// Drop what a move that stopped on problems prepared on the other host.
    pub async fn discard_move(&mut self, destination: &MoveDestination, vm_id: &str) -> Result<()> {
        let mut other = self.connect_other(&destination.host).await?;
        let discarded = other.discard_planned_vm(vm_id).await;
        if let Err(err) = other.close().await {
            warn!(%err, "Cannot close the connection to the other host");
        }
        discarded
    }

    async fn prepare_move(&mut self, spec: &MoveSpec) -> Result<Migration> {
        let vm = self.require_vm(&spec.source.vm_id).await?;
        let moves = spec.moves();
        let mut migration = Migration {
            service: self.singleton_service(MIGRATION_SERVICE).await?,
            system: vm.path,
            host: String::new(),
            settings: Vec::new(),
            new_system: self.moved_system(spec, &moves).await?,
            new_disks: Vec::new(),
        };
        let mut parents = Vec::new();
        for moved in &moves {
            if !moved.item.kind.is_disk() {
                continue;
            }
            let path = host_join(&moved.folder, host_file_name(&moved.item.path));
            if moved.item.kind == MoveItemKind::ParentDisk {
                let properties = [
                    ("VhdSourcePath", CimValue::String(moved.item.path.clone())),
                    ("VhdDestinationPath", CimValue::String(path)),
                ];
                let xml = self.wmi.cim_xml("Msvm_MoveUnmanagedVhd", &properties).await?;
                parents.push(CimValue::String(xml));
            } else {
                let xml = self.moved_disk(&moved.item, &path, &moved.pool).await?;
                migration.new_disks.push(xml);
            }
        }
        if !parents.is_empty() {
            migration.settings.push(("UnmanagedVhds", CimValue::Array(parents)));
        }
        if let Some(destination) = &spec.destination {
            if spec.files == MoveFiles::HostFolders {
                // A disk without path gets one from the other host.
                for item in &spec.source.items {
                    if matches!(item.kind, MoveItemKind::Disk | MoveItemKind::CheckpointDisk) {
                        let xml = self.moved_disk(item, "", &item.pool).await?;
                        migration.new_disks.push(xml);
                    }
                }
            }
            migration.host.clone_from(&destination.name);
            let addresses = destination.addresses.iter().cloned().map(CimValue::String).collect();
            migration.settings.extend([
                (
                    "TransportType",
                    CimValue::Uint16(if destination.uses_smb { SMB } else { TCP }),
                ),
                ("DestinationIPAddressList", CimValue::Array(addresses)),
                ("EnableCompression", CimValue::Boolean(destination.uses_compression)),
            ]);
        }
        Ok(migration)
    }

    async fn moved_disk(&mut self, item: &MoveItem, path: &str, pool: &str) -> Result<CimValue> {
        let row = self.wmi.get(&item.device).await?;
        let changes = [
            ("HostResource", CimValue::Array(vec![CimValue::String(path.to_owned())])),
            ("PoolID", CimValue::String(pool.to_owned())),
        ];
        Ok(CimValue::String(self.wmi.row_cim_xml(&row, &changes).await?))
    }

    /// The settings of the virtual machine with its new folders; `None` when it keeps them all.
    async fn moved_system(&mut self, spec: &MoveSpec, moves: &[ItemMove]) -> Result<Option<String>> {
        if spec.files == MoveFiles::Stay && spec.folders.is_none() {
            return Ok(None);
        }
        let row = self.realized_vssd(&spec.source.vm_id).await?;
        let changes = match &spec.folders {
            Some(folders) => folder_changes(folders),
            None => moves
                .iter()
                .filter_map(|moved| {
                    let name = match moved.item.kind {
                        MoveItemKind::Configuration => "ConfigurationDataRoot",
                        MoveItemKind::Checkpoints => "SnapshotDataRoot",
                        MoveItemKind::SmartPaging => "SwapFileDataRoot",
                        _ => return None,
                    };
                    Some((name, CimValue::String(moved.folder.trim().to_owned())))
                })
                .collect(),
        };
        Ok(Some(self.wmi.row_cim_xml(&row, &changes).await?))
    }

    async fn move_arguments(
        &mut self,
        migration: &Migration,
        kind: u16,
        planned_vm: Option<&str>,
        with_system: bool,
    ) -> Result<Vec<(&'static str, CimValue)>> {
        let mut settings = migration.settings.clone();
        settings.push(("MigrationType", CimValue::Uint16(kind)));
        if let Some(id) = planned_vm {
            settings.push(("DestinationPlannedVirtualSystemId", CimValue::String(id.to_owned())));
        }
        let xml = self
            .wmi
            .cim_xml("Msvm_VirtualSystemMigrationSettingData", &settings)
            .await?;
        let mut arguments = vec![
            ("ComputerSystem", CimValue::Reference(migration.system.clone())),
            ("MigrationSettingData", CimValue::String(xml)),
        ];
        if !migration.host.is_empty() {
            arguments.push(("DestinationHost", CimValue::String(migration.host.clone())));
        }
        if with_system && let Some(system) = &migration.new_system {
            arguments.push(("NewSystemSettingData", CimValue::String(system.clone())));
        }
        if !migration.new_disks.is_empty() {
            arguments.push(("NewResourceSettingData", CimValue::Array(migration.new_disks.clone())));
        }
        Ok(arguments)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct MigrationOptions {
    is_enabled: bool,
    uses_smb: bool,
    uses_compression: bool,
}

/// Whether Hyper-V made this file for a checkpoint.
fn is_automatic(path: &str) -> bool {
    let extension = path.rsplit_once('.').map_or("", |(_, extension)| extension);
    extension.eq_ignore_ascii_case("avhdx") || extension.eq_ignore_ascii_case("avhd")
}
