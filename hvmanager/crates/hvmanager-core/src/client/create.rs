//! Making virtual machines.

use ironwmi::wmio::CimValue;
use tracing::warn;

use super::console::HYPERV_SOCKET;
use super::{HyperVClient, VM_MANAGEMENT_SERVICE, extract_guid, row_path};
use crate::error::{HvError, Result};
use crate::model::{
    BiosBootDevice, BootEntry, BootEntryKind, BootSource, ControllerKind, DiskDriveKind, DriveMedia, InstallSource,
    NewVhdContent, NewVhdSpec, NewVmDisk, NewVmSpec, QuickCreateSpec, SecureBootSetup, VhdFormat, VhdType, VmSettings,
    VmSettingsHost, file_name_of, host_join,
};

const GB: u64 = 1024 * 1024 * 1024;

impl HyperVClient {
    /// Create a virtual machine. Returns its identifier. Nothing is left of it when a step fails.
    pub async fn create_vm(&mut self, spec: &NewVmSpec) -> Result<String> {
        check(spec)?;
        let id = self.define_vm(spec).await?;
        let mut has_new_disk = false;
        let configured = self.configure_new_vm(&id, spec, &mut has_new_disk).await;
        let Err(err) = configured else {
            return Ok(id);
        };
        if let Err(err) = self.vm_delete(&id).await {
            warn!(%err, "Cannot delete the virtual machine that could not be configured");
        }
        if has_new_disk
            && let NewVmDisk::New { path, .. } | NewVmDisk::Copy { path, .. } = &spec.disk
            && let Err(err) = self.delete_host_file(path).await
        {
            warn!(%err, "Cannot delete the virtual hard disk of the virtual machine that could not be configured");
        }
        Err(err)
    }

    /// Create a virtual machine from an image or from a copy of a virtual hard disk.
    pub async fn quick_create_vm(&mut self, spec: &QuickCreateSpec) -> Result<String> {
        let source = spec.source.trim();
        let extension = source
            .rsplit_once('.')
            .map(|(_, extension)| extension.to_ascii_lowercase());
        let is_disk = matches!(extension.as_deref(), Some("vhd" | "vhdx"));
        if !source.is_empty() && !is_disk && extension.as_deref() != Some("iso") {
            return Err(HvError::InvalidInput(
                "The installation source is an image (.iso) or a virtual hard disk (.vhdx, .vhd).".to_owned(),
            ));
        }
        let folder = self.host_settings().await?.default_vhd_path;
        let path = self.free_file_name(&folder, &file_name_of(&spec.name), "vhdx").await?;
        self.create_vm(&NewVmSpec {
            name: spec.name.clone(),
            store_path: None,
            generation: spec.generation,
            processors: spec.processors,
            startup_memory_mb: spec.startup_memory_mb,
            dynamic_memory: true,
            switch_id: spec.switch_id.clone(),
            disk: if is_disk {
                NewVmDisk::Copy {
                    source: source.to_owned(),
                    path,
                }
            } else {
                NewVmDisk::New {
                    path,
                    size_gb: spec.disk_size_gb,
                }
            },
            installation: if is_disk || source.is_empty() {
                InstallSource::Later
            } else {
                InstallSource::Image(source.to_owned())
            },
            secure_boot: spec.secure_boot.clone(),
            uses_hyperv_socket: spec.uses_hyperv_socket,
            boot_source: spec.boot_source.clone(),
        })
        .await
    }

    /// A path in `folder` that no file has.
    async fn free_file_name(&mut self, folder: &str, name: &str, extension: &str) -> Result<String> {
        let mut path = host_join(folder, &format!("{name}.{extension}"));
        let mut number = 2u32;
        while self.file_exists(&path).await? {
            path = host_join(folder, &format!("{name} ({number}).{extension}"));
            number += 1;
        }
        Ok(path)
    }

    async fn define_vm(&mut self, spec: &NewVmSpec) -> Result<String> {
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let subtype = format!("Microsoft:Hyper-V:SubType:{}", spec.generation);
        let mut properties = vec![
            ("ElementName", CimValue::String(spec.name.trim().to_owned())),
            ("VirtualSystemSubType", CimValue::String(subtype)),
        ];
        if spec.uses_hyperv_socket {
            properties.push(("EnhancedSessionTransportType", CimValue::Uint16(HYPERV_SOCKET)));
        }
        if let Some(store) = spec.store_path.as_deref().filter(|path| !path.trim().is_empty()) {
            let folder = host_join(store.trim(), &file_name_of(&spec.name));
            for root in ["ConfigurationDataRoot", "SnapshotDataRoot", "SwapFileDataRoot"] {
                properties.push((root, CimValue::String(folder.clone())));
            }
        }
        let xml = self.wmi.cim_xml("Msvm_VirtualSystemSettingData", &properties).await?;
        let arguments = [("SystemSettings", CimValue::String(xml))];
        let output = self.run_job(&service, "DefineSystem", &arguments).await?;
        let system = output.reference("ResultingSystem");
        let id = system.as_deref().and_then(extract_guid);
        id.map(str::to_ascii_uppercase).ok_or_else(|| HvError::OperationFailed {
            operation: "DefineSystem".to_owned(),
            code: 0,
            message: "Hyper-V does not tell which virtual machine it created.".to_owned(),
        })
    }

    async fn configure_new_vm(&mut self, id: &str, spec: &NewVmSpec, has_new_disk: &mut bool) -> Result<()> {
        let (mut saved, host) = self.vm_settings(id, None).await?;
        let mut wanted = saved.clone();
        apply(spec, &mut wanted, &host);
        if let Some((_, problem)) = wanted.problem(&saved, &host) {
            return Err(HvError::InvalidInput(problem));
        }
        let new_disk = match &spec.disk {
            NewVmDisk::New { path, size_gb } => {
                let size_bytes = size_gb.saturating_mul(GB);
                Some((path, NewVhdContent::Blank { size_bytes }))
            }
            NewVmDisk::Copy { source, path } => {
                let source_path = source.trim().to_owned();
                Some((path, NewVhdContent::Copy { source_path }))
            }
            NewVmDisk::Existing { .. } | NewVmDisk::None => None,
        };
        if let Some((path, content)) = new_disk {
            let disk = NewVhdSpec {
                path: path.trim().to_owned(),
                format: VhdFormat::Vhdx,
                disk_type: VhdType::Dynamic,
                content,
            };
            self.create_vhd(&disk).await?;
            *has_new_disk = true;
        }
        self.save_vm_settings(&mut saved, &mut wanted).await?;

        // The firmware lists the devices once they exist.
        if spec.generation == 2 && first_boot_device(spec).is_some() {
            let (mut saved, _) = self.vm_settings(id, None).await?;
            let mut wanted = saved.clone();
            start_from(spec, &mut wanted);
            self.save_vm_settings(&mut saved, &mut wanted).await?;
        }
        match &spec.boot_source {
            Some(source) if spec.generation == 2 => self.add_boot_source(id, source).await,
            _ => Ok(()),
        }
    }

    /// Add an entry to the boot order.
    async fn add_boot_source(&mut self, id: &str, source: &BootSource) -> Result<()> {
        // The management service of Hyper-V crashes when there is none.
        if source.device_path.trim().is_empty() {
            return Err(HvError::InvalidInput(
                "What the virtual machine starts from has no firmware path.".to_owned(),
            ));
        }
        let text = |text: &str| CimValue::String(text.to_owned());
        let properties = [
            ("BootSourceType", CimValue::Uint32(source.kind)),
            ("OtherLocation", text(&source.location)),
            ("FirmwareDevicePath", text(&source.device_path)),
            ("BootSourceDescription", text(&source.description)),
        ];
        let xml = self.wmi.cim_xml("Msvm_BootSourceSettingData", &properties).await?;
        let system = row_path(&self.realized_vssd(id).await?)?;
        let service = self.singleton_service(VM_MANAGEMENT_SERVICE).await?;
        let arguments = [
            ("AffectedConfiguration", CimValue::Reference(system)),
            ("BootSourceSettings", CimValue::Array(vec![CimValue::String(xml)])),
        ];
        self.run_job(&service, "AddBootSourceSettings", &arguments).await?;
        Ok(())
    }
}

fn check(spec: &NewVmSpec) -> Result<()> {
    let is_first_only = matches!(spec.installation, InstallSource::HostDvd(_) | InstallSource::Floppy(_));
    let problem = if spec.name.trim().is_empty() {
        "Enter the name of the virtual machine."
    } else if !matches!(spec.generation, 1 | 2) {
        "A virtual machine is of generation 1 or 2."
    } else if spec.generation == 2 && is_first_only {
        "The second generation has no access to the DVD drives of the server, and no diskette drive."
    } else {
        return Ok(());
    };
    Err(HvError::InvalidInput(problem.to_owned()))
}

/// Put what `spec` asks for in the settings that Hyper-V gave to the virtual machine.
fn apply(spec: &NewVmSpec, settings: &mut VmSettings, host: &VmSettingsHost) {
    let is_second = spec.generation == 2;
    settings.processor.count = spec.processors.unwrap_or(host.logical_processors / 2).max(1);
    let memory = &mut settings.memory;
    memory.startup_mb = spec.startup_memory_mb;
    memory.is_dynamic = spec.dynamic_memory;
    memory.minimum_mb = memory.minimum_mb.min(memory.startup_mb);
    memory.maximum_mb = memory.maximum_mb.max(memory.startup_mb);
    if is_second {
        match &spec.secure_boot {
            SecureBootSetup::Default => {}
            SecureBootSetup::Off => settings.security.has_secure_boot = false,
            SecureBootSetup::Template(template) => {
                settings.security.has_secure_boot = true;
                settings.security.secure_boot_template.clone_from(template);
            }
        }
    }

    // Only a legacy adapter starts the first generation from the network.
    let is_legacy = !is_second && spec.installation == InstallSource::Network;
    let adapter = settings.add_network_adapter(is_legacy);
    if let (Some(adapter), Some(switch)) = (settings.network_adapter_mut(&adapter), &spec.switch_id) {
        adapter.switch.clone_from(switch);
    }

    let of_kind = |settings: &VmSettings, kind: ControllerKind| -> Vec<String> {
        let controllers = settings.controllers.iter();
        controllers
            .filter(|controller| controller.kind == kind)
            .map(|controller| controller.id.clone())
            .collect()
    };
    let scsi = match of_kind(settings, ControllerKind::Scsi).into_iter().next() {
        Some(id) => id,
        None => settings.add_scsi_controller(),
    };
    let (for_disk, for_dvd) = if is_second {
        (scsi.clone(), scsi)
    } else {
        let mut ide = of_kind(settings, ControllerKind::Ide).into_iter();
        (ide.next().unwrap_or_default(), ide.next().unwrap_or_default())
    };
    if let NewVmDisk::New { path, .. } | NewVmDisk::Copy { path, .. } | NewVmDisk::Existing { path } = &spec.disk {
        let media = DriveMedia::File(path.trim().to_owned());
        add_drive(settings, &for_disk, DiskDriveKind::HardDisk, media);
    }
    let dvd = match &spec.installation {
        InstallSource::Image(path) => Some(DriveMedia::File(path.trim().to_owned())),
        InstallSource::HostDvd(id) => Some(DriveMedia::Physical(id.clone())),
        // The first generation always gets a DVD drive.
        _ if !is_second => Some(DriveMedia::None),
        _ => None,
    };
    if let Some(media) = dvd {
        add_drive(settings, &for_dvd, DiskDriveKind::Dvd, media);
    }
    if let InstallSource::Floppy(path) = &spec.installation {
        path.trim().clone_into(&mut settings.floppy);
    }
    if !is_second {
        start_from(spec, settings);
    }
}

fn add_drive(settings: &mut VmSettings, controller: &str, kind: DiskDriveKind, media: DriveMedia) {
    let id = settings.add_drive(controller, kind);
    if let Some(drive) = id.and_then(|id| settings.drive_mut(&id)) {
        drive.media = media;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstDevice {
    HardDisk,
    Dvd,
    Floppy,
    Network,
}

/// What the virtual machine starts from, when it is not what Hyper-V chooses.
fn first_boot_device(spec: &NewVmSpec) -> Option<FirstDevice> {
    match &spec.installation {
        InstallSource::Image(_) | InstallSource::HostDvd(_) => Some(FirstDevice::Dvd),
        InstallSource::Floppy(_) => Some(FirstDevice::Floppy),
        InstallSource::Network => Some(FirstDevice::Network),
        InstallSource::Later if matches!(spec.disk, NewVmDisk::Existing { .. } | NewVmDisk::Copy { .. }) => {
            Some(FirstDevice::HardDisk)
        }
        InstallSource::Later => None,
    }
}

/// Move the device of the installation to the start of the boot order.
fn start_from(spec: &NewVmSpec, settings: &mut VmSettings) {
    let Some(first) = first_boot_device(spec) else {
        return;
    };
    if spec.generation == 1 {
        let device = match first {
            FirstDevice::Floppy => BiosBootDevice::FLOPPY,
            FirstDevice::Dvd => BiosBootDevice::CD,
            FirstDevice::HardDisk => BiosBootDevice::HARD_DRIVE,
            FirstDevice::Network => BiosBootDevice::NETWORK,
        };
        settings.bios_boot_order.sort_by_key(|other| *other != device);
        return;
    }
    let is_first = |entry: &BootEntry| match first {
        FirstDevice::Network => entry.kind == BootEntryKind::Network,
        FirstDevice::Dvd | FirstDevice::HardDisk => settings
            .drive(entry.device_id())
            .is_some_and(|drive| drive.is_dvd() == (first == FirstDevice::Dvd)),
        FirstDevice::Floppy => false,
    };
    let (mut order, others): (Vec<_>, Vec<_>) = settings.boot_order.iter().cloned().partition(is_first);
    order.extend(others);
    settings.boot_order = order;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Controller;

    fn new_settings(generation: u8) -> VmSettings {
        let controller = |id: &str| Controller {
            id: id.to_owned(),
            path: id.to_owned(),
            kind: ControllerKind::Ide,
        };
        VmSettings {
            generation,
            controllers: if generation == 1 {
                vec![controller("ide0"), controller("ide1")]
            } else {
                Vec::new()
            },
            bios_boot_order: vec![
                BiosBootDevice::CD,
                BiosBootDevice::HARD_DRIVE,
                BiosBootDevice::NETWORK,
                BiosBootDevice::FLOPPY,
            ],
            ..Default::default()
        }
    }

    #[test]
    fn the_first_generation_installs_over_a_legacy_adapter() {
        let spec = NewVmSpec {
            generation: 1,
            installation: InstallSource::Network,
            disk: NewVmDisk::Existing {
                path: r"C:\a.vhdx".to_owned(),
            },
            ..Default::default()
        };
        let mut settings = new_settings(1);
        apply(&spec, &mut settings, &VmSettingsHost::default());
        assert!(settings.network_adapters[0].is_legacy);
        assert_eq!(settings.bios_boot_order[0], BiosBootDevice::NETWORK);
        assert_eq!(settings.bios_boot_order[1], BiosBootDevice::CD);
        assert_eq!(settings.drives_of("ide0").len(), 1);
        assert!(settings.drives_of("ide1")[0].is_dvd());
        assert_eq!(settings.processor.count, 1);
    }

    #[test]
    fn the_second_generation_has_everything_on_one_controller() {
        let spec = NewVmSpec {
            generation: 2,
            installation: InstallSource::Image(r"C:\setup.iso".to_owned()),
            disk: NewVmDisk::New {
                path: r"C:\a.vhdx".to_owned(),
                size_gb: 1,
            },
            ..Default::default()
        };
        let mut settings = new_settings(2);
        apply(&spec, &mut settings, &VmSettingsHost::default());
        assert_eq!(settings.controllers.len(), 1);
        let locations: Vec<_> = settings
            .drives
            .iter()
            .map(|drive| (drive.is_dvd(), drive.location))
            .collect();
        assert_eq!(locations, [(false, 0), (true, 1)]);

        // As the firmware lists them afterwards.
        let entry = |device: &str| BootEntry {
            instance_id: format!(r"{device}\B"),
            kind: BootEntryKind::Drive,
            ..Default::default()
        };
        settings.boot_order = settings.drives.iter().map(|drive| entry(&drive.id)).collect();
        start_from(&spec, &mut settings);
        assert_eq!(settings.boot_order[0].device_id(), settings.drives[1].id);
    }

    #[test]
    fn a_floppy_needs_the_first_generation() {
        let spec = NewVmSpec {
            name: "a".to_owned(),
            generation: 2,
            installation: InstallSource::Floppy(r"C:\a.vfd".to_owned()),
            ..Default::default()
        };
        assert!(check(&spec).is_err());
    }
}
