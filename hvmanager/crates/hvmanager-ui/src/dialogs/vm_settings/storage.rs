//! Controllers, the drives on them, and the diskette drive.

use hvmanager_core::{
    ControllerKind, DiskDriveKind, Drive, DriveMedia, Edit, HostDevice, SettingsPage, VmSettings, VmSettingsHost,
};
use rustolonia::Result;

use super::{VmDraft, VmForm, begin, go};
use crate::dialogs::browse::{FLOPPY_FILES, ISO_FILES, VHD_FILES};
use crate::dialogs::edit_vhd_wizard::open_edit_vhd_wizard;
use crate::dialogs::form::Form;
use crate::dialogs::inspect_vhd::open_inspect_vhd_dialog;
use crate::dialogs::new_vhd_wizard::{NewDiskUse, open_new_vhd_wizard};

fn on_drive<T>(id: &str, change: impl Fn(&mut Drive, T) + 'static) -> impl Fn(&mut VmDraft, T) + 'static {
    let id = id.to_owned();
    move |draft, value| {
        if let Some(drive) = draft.wanted.drive_mut(&id) {
            change(drive, value);
        }
    }
}

/// A button that removes a device, and goes to the page of what it was on.
pub(super) fn remove_button(form: &VmForm, id: &str, next: SettingsPage) -> Result<()> {
    let id = id.to_owned();
    form.buttons(vec![(
        "Remove",
        Box::new(move |form| {
            form.draft_mut().wanted.remove_device(&id);
            go(form, next.clone());
        }),
    )])
}

pub(super) fn controller(form: &VmForm, id: &str) -> Result<()> {
    let (settings, new_drive) = {
        let draft = form.draft();
        (draft.wanted.clone(), draft.new_drive)
    };
    let Some(controller) = settings.controller(id).cloned() else {
        return Ok(());
    };
    let is_scsi = controller.kind == ControllerKind::Scsi;
    begin(
        form,
        &settings.controller_name(id),
        if is_scsi { Edit::ScsiDrive } else { Edit::IdeDrive },
    )?;
    let drives = settings.drives_of(id);
    form.fact(
        "Locations in use:",
        &format!("{} of {}", drives.len(), controller.locations()),
    )?;
    if is_scsi && settings.generation == 1 {
        form.note(
            "The first generation does not start from a SCSI controller: its system disk needs an IDE controller.",
        )?;
    }
    form.heading("Add a drive")?;
    let kinds = [DiskDriveKind::HardDisk, DiskDriveKind::Dvd, DiskDriveKind::SharedDisk];
    let options: Vec<(DiskDriveKind, &str)> = kinds
        .into_iter()
        .filter(|kind| settings.accepts(&controller, *kind))
        .map(|kind| (kind, kind.label()))
        .collect();
    let current = if settings.accepts(&controller, new_drive) {
        new_drive
    } else {
        DiskDriveKind::HardDisk
    };
    let is_full = settings.free_locations(&controller, "").is_empty();
    if is_full {
        form.warning("The controller has no free location.")?;
    }
    form.set_editable(form.is_editable() && !is_full);
    form.choices(&options, &current, |draft, value| draft.new_drive = value)?;
    if current == DiskDriveKind::SharedDisk {
        form.note(
            "A shared drive is a virtual hard disk that the virtual machines of a guest cluster use at the same time.",
        )?;
    }
    let target = id.to_owned();
    form.buttons(vec![(
        "Add",
        Box::new(move |form| {
            let added = form.draft_mut().wanted.add_drive(&target, current);
            if let Some(id) = added {
                go(form, SettingsPage::Drive(id));
            }
        }),
    )])?;
    if is_scsi {
        form.heading("Remove the controller")?;
        form.note("Its drives go with it. The files of the virtual hard disks stay.")?;
        form.set_editable(settings.allows(Edit::Hardware));
        remove_button(form, id, SettingsPage::AddHardware)?;
    }
    Ok(())
}

/// The controller and the location of a drive.
fn place(form: &VmForm, settings: &VmSettings, drive: &Drive) -> Result<()> {
    let controllers: Vec<_> = settings
        .controllers
        .iter()
        .filter(|controller| controller.id == drive.controller || settings.accepts(controller, drive.kind))
        .cloned()
        .collect();
    let names: Vec<String> = controllers
        .iter()
        .map(|controller| settings.controller_name(&controller.id))
        .collect();
    let selected = controllers
        .iter()
        .position(|controller| controller.id == drive.controller);
    let Some(current) = selected.map(|index| controllers[index].clone()) else {
        return Ok(());
    };
    let id = drive.id.clone();
    form.select("Controller:", &names, selected, move |form, index| {
        let Some(target) = controllers.get(index) else {
            return;
        };
        form.change(|draft| {
            // The same location when it is free there.
            let free = draft.wanted.free_locations(target, &id);
            let Some(drive) = draft.wanted.drive_mut(&id) else {
                return;
            };
            if let Some(location) = free
                .iter()
                .find(|location| **location == drive.location)
                .or(free.first())
            {
                drive.location = *location;
                drive.controller.clone_from(&target.id);
            }
        });
    })?;
    let free = settings.free_locations(&current, &drive.id);
    let locations: Vec<String> = (0..current.locations())
        .map(|location| {
            if free.contains(&location) {
                location.to_string()
            } else {
                format!("{location} (in use)")
            }
        })
        .collect();
    let id = drive.id.clone();
    form.select(
        "Location:",
        &locations,
        usize::try_from(drive.location).ok(),
        move |form, index| {
            if let (Some(drive), Ok(location)) = (form.draft_mut().wanted.drive_mut(&id), u32::try_from(index)) {
                drive.location = location;
            }
        },
    )?;
    Ok(())
}

pub(super) fn drive(form: &VmForm, id: &str) -> Result<()> {
    let (settings, host) = {
        let draft = form.draft();
        (draft.wanted.clone(), draft.host.clone())
    };
    let Some(drive) = settings.drive(id).cloned() else {
        return Ok(());
    };
    let is_scsi = settings
        .controller(&drive.controller)
        .is_some_and(|controller| controller.kind == ControllerKind::Scsi);
    begin(
        form,
        drive.kind.label(),
        if is_scsi { Edit::ScsiDrive } else { Edit::IdeDrive },
    )?;
    let is_movable = form.is_editable();
    if drive.kind == DiskDriveKind::KeyStorage {
        form.note("Holds the key with which the guest encrypts its disks. It has no file.")?;
        place(form, &settings, &drive)?;
        return remove_button(form, id, SettingsPage::Security);
    }
    place(form, &settings, &drive)?;
    if drive.kind == DiskDriveKind::HardDisk {
        form.note("A system that is installed on this disk may not start from another place.")?;
    }
    form.heading("Media")?;
    if drive.is_dvd() {
        form.set_editable(settings.allows(Edit::DvdMedia));
        dvd_media(form, &settings, &host, &drive)?;
    } else {
        disk_media(form, &settings, &host, &drive)?;
    }
    form.set_editable(is_movable);
    form.heading("Remove")?;
    form.note(if drive.is_dvd() {
        "Removes the drive from the virtual machine. The image file stays."
    } else {
        "Disconnects the disk from the virtual machine. Its file stays."
    })?;
    remove_button(form, id, SettingsPage::Controller(drive.controller))
}

/// A list of drives of the host. The current one stays in it when the host does not show it any more.
fn device_choice(form: &VmForm, label: &str, drive: &Drive, devices: &[HostDevice], current: &str) -> Result<()> {
    let mut devices = devices.to_vec();
    let mut selected = devices
        .iter()
        .position(|device| device.id.eq_ignore_ascii_case(current));
    if selected.is_none() && !current.is_empty() {
        selected = Some(devices.len());
        devices.push(HostDevice {
            id: current.to_owned(),
            name: "The drive in use, not available now".to_owned(),
        });
    }
    let names: Vec<String> = devices.iter().map(|device| device.name.clone()).collect();
    let id = drive.id.clone();
    form.select(label, &names, selected, move |form, index| {
        if let (Some(drive), Some(device)) = (form.draft_mut().wanted.drive_mut(&id), devices.get(index)) {
            drive.media = DriveMedia::Physical(device.id.clone());
        }
    })?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MediaKind {
    None,
    File,
    Physical,
}

impl MediaKind {
    const fn of(media: &DriveMedia) -> Self {
        match media {
            DriveMedia::None => Self::None,
            DriveMedia::File(_) => Self::File,
            DriveMedia::Physical(_) => Self::Physical,
        }
    }

    fn empty(self, devices: &[HostDevice]) -> DriveMedia {
        match self {
            Self::None => DriveMedia::None,
            Self::File => DriveMedia::File(String::new()),
            Self::Physical => DriveMedia::Physical(devices.first().map(|device| device.id.clone()).unwrap_or_default()),
        }
    }
}

fn dvd_media(form: &VmForm, settings: &VmSettings, host: &VmSettingsHost, drive: &Drive) -> Result<()> {
    let kind = MediaKind::of(&drive.media);
    let mut options = vec![(MediaKind::None, "None"), (MediaKind::File, "Image file (.iso)")];
    // The second generation has no access to the DVD drives of the host.
    if settings.generation == 1 && (!host.dvd_drives.is_empty() || kind == MediaKind::Physical) {
        options.push((MediaKind::Physical, "DVD drive of the server"));
    }
    let devices = host.dvd_drives.clone();
    form.choices(
        &options,
        &kind,
        on_drive(&drive.id, move |drive, value: MediaKind| {
            if MediaKind::of(&drive.media) != value {
                drive.media = value.empty(&devices);
            }
        }),
    )?;
    match &drive.media {
        DriveMedia::None => Ok(()),
        DriveMedia::File(file) => form.path(
            "Image file:",
            file,
            ISO_FILES,
            on_drive(&drive.id, |drive, value| drive.media = DriveMedia::File(value)),
        ),
        DriveMedia::Physical(current) => device_choice(form, "Drive:", drive, &host.dvd_drives, current),
    }
}

fn disk_media(form: &VmForm, settings: &VmSettings, host: &VmSettingsHost, drive: &Drive) -> Result<()> {
    let is_shared = drive.kind == DiskDriveKind::SharedDisk;
    let kind = match MediaKind::of(&drive.media) {
        MediaKind::None => MediaKind::File,
        kind => kind,
    };
    if !is_shared {
        let devices = host.disks.clone();
        form.choices(
            &[
                (MediaKind::File, "Virtual hard disk"),
                (MediaKind::Physical, "Physical hard disk"),
            ],
            &kind,
            on_drive(&drive.id, move |drive, value: MediaKind| {
                if MediaKind::of(&drive.media) != value {
                    drive.media = if value == MediaKind::File {
                        DriveMedia::None
                    } else {
                        value.empty(&devices)
                    };
                }
            }),
        )?;
    }
    if let DriveMedia::Physical(current) = &drive.media {
        device_choice(form, "Disk:", drive, &host.disks, current)?;
        return form
            .note("Only the disks that are offline on the server are listed. Its Disk Management takes them offline.");
    }

    pool_choice(form, host, drive)?;
    form.path(
        "File of the virtual hard disk:",
        drive.file().unwrap_or_default(),
        VHD_FILES,
        on_drive(&drive.id, |drive, value: String| {
            drive.media = if value.trim().is_empty() {
                DriveMedia::None
            } else {
                DriveMedia::File(value)
            };
        }),
    )?;
    let id = drive.id.clone();
    form.buttons(vec![(
        "New…",
        Box::new(move |form| {
            let (target, id) = (form.clone(), id.clone());
            let created = move |path: String| {
                target.change(|draft| on_drive(&id, |drive, path| drive.media = DriveMedia::File(path))(draft, path));
            };
            let using = if is_shared {
                NewDiskUse::SharedDrive
            } else {
                NewDiskUse::HardDrive
            };
            let _ = open_new_vhd_wizard(&form.state, &form.server_key, using, created);
        }),
    )])?;
    // Looking at the file changes nothing in the settings.
    form.set_editable(true);
    let id = drive.id.clone();
    let mut tools: Vec<crate::dialogs::form::Command<'_, VmDraft>> = vec![(
        "Inspect…",
        Box::new(move |form| {
            with_file(form, &id, |form, path| {
                let _ = open_inspect_vhd_dialog(&form.state, &form.server_key, &path);
            });
        }),
    )];
    if !settings.has_checkpoints && !settings.is_checkpoint {
        let id = drive.id.clone();
        tools.push((
            "Edit…",
            Box::new(move |form| {
                with_file(form, &id, |form, path| {
                    let _ = open_edit_vhd_wizard(&form.state, &form.server_key, &path);
                });
            }),
        ));
    }
    form.buttons(tools)?;
    if settings.has_checkpoints {
        form.note("The disk cannot be edited while the virtual machine has checkpoints: they depend on it.")?;
    }
    if !drive.quality_policy.is_empty() {
        form.note("A storage quality of service policy applies to this disk.")?;
    }
    if settings
        .replication
        .as_ref()
        .is_some_and(|details| details.info.is_enabled())
        && drive.path.is_empty()
    {
        form.warning(
            "This disk will not be replicated: the disks to replicate are chosen when replication is set up.",
        )?;
    }
    Ok(())
}

fn with_file(form: &VmForm, id: &str, open: impl Fn(&Form<VmDraft>, String)) {
    let file = form
        .draft()
        .wanted
        .drive(id)
        .and_then(|drive| drive.file().map(str::to_owned));
    match file.filter(|file| !file.is_empty()) {
        Some(file) => open(form, file),
        None => form.show_error("Enter the path of a virtual hard disk."),
    }
}

/// The resource pool of a disk, when the host has some or the disk is in one.
fn pool_choice(form: &VmForm, host: &VmSettingsHost, drive: &Drive) -> Result<()> {
    let id = drive.id.clone();
    pool_list(
        form,
        &host.pools_of(VmSettingsHost::DISK_POOL),
        &drive.pool,
        move |form, pool| {
            if let Some(drive) = form.draft_mut().wanted.drive_mut(&id) {
                drive.pool = pool;
            }
        },
    )
}

pub(in crate::dialogs) fn pool_list<D: 'static>(
    form: &Form<D>,
    pools: &[&str],
    current: &str,
    set: impl Fn(&Form<D>, String) + 'static,
) -> Result<()> {
    if pools.is_empty() && current.is_empty() {
        return Ok(());
    }
    let mut pools: Vec<String> = std::iter::once(String::new())
        .chain(pools.iter().map(|pool| (*pool).to_owned()))
        .collect();
    let is_known = pools.iter().any(|pool| pool == current);
    if !is_known {
        pools.push(current.to_owned());
    }
    let names: Vec<String> = pools
        .iter()
        .map(|pool| {
            if pool.is_empty() {
                "None".to_owned()
            } else {
                pool.clone()
            }
        })
        .collect();
    let selected = pools.iter().position(|pool| pool == current);
    form.select("Resource pool:", &names, selected, move |form, index| {
        if let Some(pool) = pools.get(index) {
            set(form, pool.clone());
        }
    })?;
    if !is_known {
        form.warning(&format!("The resource pool {current} was renamed or deleted."))?;
    }
    Ok(())
}

pub(super) fn quality(form: &VmForm, id: &str) -> Result<()> {
    begin(form, "Quality of Service", Edit::DriveQuality)?;
    let Some(drive) = form.draft().wanted.drive(id).cloned() else {
        return Ok(());
    };
    if matches!(drive.media, DriveMedia::Physical(_)) {
        return form.note("The speed of a physical disk cannot be managed.");
    }
    if !drive.quality_policy.is_empty() {
        form.note("A storage administrator manages the speed of this disk with a policy.")?;
        form.fact("Policy:", &drive.quality_policy)?;
        form.note("Remove a policy that is not the right one, then ask for another.")?;
        let id = drive.id.clone();
        form.buttons(vec![(
            "Remove Policy",
            Box::new(move |form| {
                form.change(|draft| on_drive(&id, |drive, ()| drive.quality_policy.clear())(draft, ()));
            }),
        )])?;
        form.set_editable(false);
    }
    let is_managed = drive.min_iops != 0 || drive.max_iops != 0;
    form.toggle(
        "Manage the speed of this disk",
        is_managed,
        on_drive(&drive.id, |drive, value| {
            const FIRST_LIMIT: u64 = 500;

            drive.min_iops = 0;
            drive.max_iops = if value { FIRST_LIMIT } else { 0 };
        }),
    )?;
    if !is_managed {
        return Ok(());
    }
    form.number(
        "Minimum (operations per second):",
        drive.min_iops,
        0..=1_000_000_000,
        on_drive(&drive.id, |drive, value| drive.min_iops = value),
    )?;
    form.number(
        "Maximum (operations per second):",
        drive.max_iops,
        0..=1_000_000_000,
        on_drive(&drive.id, |drive, value| drive.max_iops = value),
    )?;
    form.note("An operation is 8 KB or less: larger ones count as several. 0 sets no minimum or no maximum. Below the minimum the server only raises an event.")
}

pub(super) fn floppy(form: &VmForm) -> Result<()> {
    begin(form, "Diskette Drive", Edit::FloppyMedia)?;
    let floppy = form.draft().wanted.floppy.clone();
    form.note("Virtual floppy disk file (.vfd) in the drive. Leave it empty for none.")?;
    form.path("File:", &floppy, FLOPPY_FILES, |draft, value| {
        draft.wanted.floppy = value
    })?;
    form.buttons(vec![(
        "Eject",
        Box::new(|form| form.change(|draft| draft.wanted.floppy.clear())),
    )])
}
