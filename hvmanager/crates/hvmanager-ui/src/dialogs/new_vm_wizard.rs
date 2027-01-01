//! New Virtual Machine Wizard.

use hvmanager_core::{
    HostSettings, InstallSource, NewVmDisk, NewVmSpec, SecureBootSetup, VmSettingsHost, file_name_of, host_join,
};
use rustolonia::Result;

use super::browse::{FLOPPY_FILES, ISO_FILES, PathKind, VHD_FILES};
use super::form::{Dialog, Form, Page, open_dialog};
use crate::backend::Lane;
use crate::state::AppState;

const MAX_DISK_GB: u64 = 64 * 1024;
const DEFAULT_MEMORY_MB: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiskChoice {
    New,
    Existing,
    Later,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallChoice {
    Later,
    Image,
    HostDvd,
    Floppy,
    Network,
}

struct NewVmDraft {
    host: VmSettingsHost,
    default_vhd_path: String,
    name: String,
    has_own_folder: bool,
    folder: String,
    generation: u8,
    memory_mb: u64,
    has_dynamic_memory: bool,
    switch: Option<String>,
    disk: DiskChoice,
    /// Name and folder of the new disk; `None` while they follow those of the virtual machine.
    disk_name: Option<String>,
    disk_folder: Option<String>,
    disk_size_gb: u64,
    existing_disk: String,
    install: InstallChoice,
    image: String,
    host_dvd: String,
    floppy: String,
}

impl NewVmDraft {
    fn new(host: VmSettingsHost, settings: HostSettings) -> Self {
        let (smallest, largest) = host.memory_range_mb;
        Self {
            memory_mb: DEFAULT_MEMORY_MB.clamp(smallest, largest.max(smallest)),
            host_dvd: host
                .dvd_drives
                .first()
                .map(|drive| drive.id.clone())
                .unwrap_or_default(),
            host,
            default_vhd_path: settings.default_vhd_path,
            name: "New Virtual Machine".to_owned(),
            has_own_folder: false,
            folder: settings.default_vm_path,
            generation: 1,
            has_dynamic_memory: false,
            switch: None,
            disk: DiskChoice::New,
            disk_name: None,
            disk_folder: None,
            disk_size_gb: 127,
            existing_disk: String::new(),
            install: InstallChoice::Later,
            image: String::new(),
            floppy: String::new(),
        }
    }

    fn disk_name(&self) -> String {
        let name = &self.disk_name;
        name.clone()
            .unwrap_or_else(|| format!("{}.vhdx", file_name_of(&self.name)))
    }

    fn disk_folder(&self) -> String {
        if let Some(folder) = &self.disk_folder {
            return folder.clone();
        }
        if self.has_own_folder {
            let folder = host_join(self.folder.trim(), &file_name_of(&self.name));
            return host_join(&folder, "Virtual Hard Disks");
        }
        self.default_vhd_path.clone()
    }

    /// The choice, when the generation and the network still allow it.
    fn install(&self) -> InstallChoice {
        if self.disk != DiskChoice::New || !self.install_choices().contains(&self.install) {
            return InstallChoice::Later;
        }
        self.install
    }

    fn install_choices(&self) -> Vec<InstallChoice> {
        let mut choices = vec![InstallChoice::Later, InstallChoice::Image];
        if self.generation == 1 {
            if !self.host.dvd_drives.is_empty() {
                choices.push(InstallChoice::HostDvd);
            }
            choices.push(InstallChoice::Floppy);
        }
        if self.switch.is_some() {
            choices.push(InstallChoice::Network);
        }
        choices
    }

    fn spec(&self) -> NewVmSpec {
        NewVmSpec {
            name: self.name.trim().to_owned(),
            store_path: self.has_own_folder.then(|| self.folder.trim().to_owned()),
            generation: self.generation,
            processors: None,
            startup_memory_mb: self.memory_mb,
            dynamic_memory: self.has_dynamic_memory,
            switch_id: self.switch.clone(),
            disk: match self.disk {
                DiskChoice::New => NewVmDisk::New {
                    path: host_join(self.disk_folder().trim(), self.disk_name().trim()),
                    size_gb: self.disk_size_gb,
                },
                DiskChoice::Existing => NewVmDisk::Existing {
                    path: self.existing_disk.trim().to_owned(),
                },
                DiskChoice::Later => NewVmDisk::None,
            },
            installation: match self.install() {
                InstallChoice::Later => InstallSource::Later,
                InstallChoice::Image => InstallSource::Image(self.image.trim().to_owned()),
                InstallChoice::HostDvd => InstallSource::HostDvd(self.host_dvd.clone()),
                InstallChoice::Floppy => InstallSource::Floppy(self.floppy.trim().to_owned()),
                InstallChoice::Network => InstallSource::Network,
            },
            secure_boot: SecureBootSetup::Default,
            ..NewVmSpec::default()
        }
    }

    fn switch_name(&self) -> &str {
        let switch = self.switch.as_ref();
        let switch = switch.and_then(|id| self.host.switches.iter().find(|switch| switch.id == *id));
        switch.map_or("Not connected", |switch| switch.name.as_str())
    }
}

/// Read what the host offers, then open the wizard.
pub fn open_new_vm_wizard(state: &AppState, server_key: &str) -> Result<()> {
    let key = server_key.to_owned();
    state.run(
        server_key,
        Lane::Shared,
        "Reading what the server offers…",
        |client| Box::pin(async move { Ok((client.vm_settings_host().await?, client.host_settings().await?)) }),
        move |state, result| match result {
            Ok((host, settings)) => {
                if let Err(err) = show(state, &key, NewVmDraft::new(host, settings)) {
                    state.report_error(err.to_string());
                }
            }
            Err(err) => state.report_error(err.to_string()),
        },
    );
    Ok(())
}

fn show(state: &AppState, server_key: &str, draft: NewVmDraft) -> Result<()> {
    let dialog = Dialog {
        title: format!("New Virtual Machine Wizard — {}", draft.host.name),
        size: (860.0, 580.0),
        accept: "Finish",
        is_danger: false,
        finishes_early: true,
        pages: vec![
            Page::new("Name and Location", name_page).checked(name_problem),
            Page::new("Generation", generation_page),
            Page::new("Memory", memory_page),
            Page::new("Network", network_page),
            Page::new("Virtual Hard Disk", disk_page).checked(disk_problem),
            Page::new("Installation", install_page)
                .checked(install_problem)
                .shown_if(|draft| draft.disk == DiskChoice::New),
            Page::new("Summary", summary_page),
        ],
        submit: create,
    };
    open_dialog(state, server_key, dialog, draft)?;
    Ok(())
}

fn name_page(form: &Form<NewVmDraft>) -> Result<()> {
    let (name, has_own_folder, folder) = {
        let draft = form.draft();
        (draft.name.clone(), draft.has_own_folder, draft.folder.clone())
    };
    form.note("Choose a name that tells what the virtual machine is for. \"Finish\" creates it with the usual values for the pages that follow.")?;
    form.text("Name:", &name, |draft, value| draft.name = value)?;
    form.toggle(
        "Store the virtual machine in another folder",
        has_own_folder,
        |draft, value| {
            draft.has_own_folder = value;
        },
    )?;
    if has_own_folder {
        form.path("Folder:", &folder, PathKind::Folder, |draft, value| {
            draft.folder = value
        })?;
        form.note("The virtual machine gets a folder with its name there. Checkpoints go to it too: choose a disk with enough room.")?;
    } else {
        form.fact("Folder:", &folder)?;
    }
    Ok(())
}

fn name_problem(draft: &NewVmDraft) -> Option<String> {
    let problem = if draft.name.trim().is_empty() {
        "Enter the name of the virtual machine."
    } else if draft.has_own_folder && draft.folder.trim().is_empty() {
        "Enter the folder of the virtual machine."
    } else {
        return None;
    };
    Some(problem.to_owned())
}

fn generation_page(form: &Form<NewVmDraft>) -> Result<()> {
    let current = form.draft().generation;
    let set = |draft: &mut NewVmDraft, value| draft.generation = value;
    form.choices(&[(1, "Generation 1")], &current, set)?;
    form.note("With a BIOS and IDE disks, as in earlier versions of Hyper-V. For 32-bit systems and old ones.")?;
    form.choices(&[(2, "Generation 2")], &current, set)?;
    form.note("With UEFI firmware, Secure Boot and SCSI disks. The guest must be a 64-bit system that supports it.")?;
    form.warning("The generation cannot change later.")
}

fn memory_page(form: &Form<NewVmDraft>) -> Result<()> {
    let (memory, is_dynamic, (smallest, largest)) = {
        let draft = form.draft();
        (draft.memory_mb, draft.has_dynamic_memory, draft.host.memory_range_mb)
    };
    form.note("More memory than the least that the operating system asks for makes it faster.")?;
    form.number("Memory at startup (MB):", memory, smallest..=largest, |draft, value| {
        draft.memory_mb = value;
    })?;
    form.note(&format!("From {smallest} to {largest} MB."))?;
    form.check("Use dynamic memory", is_dynamic, |draft, value| {
        draft.has_dynamic_memory = value;
    })?;
    form.note("The virtual machine then gets more or less memory as its guest needs it.")
}

fn network_page(form: &Form<NewVmDraft>) -> Result<()> {
    let (switches, current) = {
        let draft = form.draft();
        (draft.host.switches.clone(), draft.switch.clone())
    };
    form.note("The virtual machine gets one network adapter. It can be connected to a virtual switch now or later.")?;
    let mut names = vec!["Not connected".to_owned()];
    names.extend(switches.iter().map(|switch| switch.name.clone()));
    let selected = switches
        .iter()
        .position(|switch| Some(&switch.id) == current.as_ref())
        .map_or(0, |index| index + 1);
    form.select("Connection:", &names, Some(selected), move |form, index| {
        let switch = index.checked_sub(1).and_then(|index| switches.get(index));
        form.draft_mut().switch = switch.map(|switch| switch.id.clone());
    })?;
    Ok(())
}

fn disk_page(form: &Form<NewVmDraft>) -> Result<()> {
    let (choice, name, folder, size, existing) = {
        let draft = form.draft();
        (
            draft.disk,
            draft.disk_name(),
            draft.disk_folder(),
            draft.disk_size_gb,
            draft.existing_disk.clone(),
        )
    };
    let set = |draft: &mut NewVmDraft, value| draft.disk = value;
    form.choices(&[(DiskChoice::New, "Create a virtual hard disk")], &choice, set)?;
    if choice == DiskChoice::New {
        form.note(
            "A VHDX file that grows as data is written. The New Virtual Hard Disk Wizard makes the other types.",
        )?;
        form.text("Name of the file:", &name, |draft, value| draft.disk_name = Some(value))?;
        form.path("Folder:", &folder, PathKind::Folder, |draft, value| {
            draft.disk_folder = Some(value);
        })?;
        form.number("Size (GB, 64 TB at most):", size, 1..=MAX_DISK_GB, |draft, value| {
            draft.disk_size_gb = value;
        })?;
    }
    form.choices(
        &[(DiskChoice::Existing, "Use a virtual hard disk that exists")],
        &choice,
        set,
    )?;
    if choice == DiskChoice::Existing {
        form.path("File:", &existing, VHD_FILES, |draft, value| {
            draft.existing_disk = value
        })?;
    }
    form.choices(&[(DiskChoice::Later, "Attach a virtual hard disk later")], &choice, set)
}

fn disk_problem(draft: &NewVmDraft) -> Option<String> {
    let has_extension = |path: &str, extensions: &[&str]| {
        path.trim().rsplit_once('.').is_some_and(|(_, extension)| {
            extensions
                .iter()
                .any(|expected| extension.eq_ignore_ascii_case(expected))
        })
    };
    let problem = match draft.disk {
        DiskChoice::New if !has_extension(&draft.disk_name(), &["vhdx"]) => "The name of the disk must end with .vhdx.",
        DiskChoice::New if draft.disk_folder().trim().is_empty() => "Enter the folder of the disk.",
        DiskChoice::Existing if draft.generation == 2 && !has_extension(&draft.existing_disk, &["vhdx", "avhdx"]) => {
            "The second generation needs a VHDX file."
        }
        DiskChoice::Existing if !has_extension(&draft.existing_disk, &["vhdx", "vhd", "avhdx", "avhd"]) => {
            "Choose a virtual hard disk (.vhdx or .vhd)."
        }
        _ => return None,
    };
    Some(problem.to_owned())
}

fn install_page(form: &Form<NewVmDraft>) -> Result<()> {
    let (choices, current, image, drives, drive, floppy, generation) = {
        let draft = form.draft();
        (
            draft.install_choices(),
            draft.install(),
            draft.image.clone(),
            draft.host.dvd_drives.clone(),
            draft.host_dvd.clone(),
            draft.floppy.clone(),
            draft.generation,
        )
    };
    form.note("The virtual machine starts from the installation media that you choose here.")?;
    for choice in &choices {
        let label = match choice {
            InstallChoice::Later => "Install an operating system later",
            InstallChoice::Image => "Install from an image file (.iso)",
            InstallChoice::HostDvd => "Install from a DVD drive of the server",
            InstallChoice::Floppy => "Install from a virtual floppy disk (.vfd)",
            InstallChoice::Network => "Install over the network",
        };
        form.choices(&[(*choice, label)], &current, |draft, value| draft.install = value)?;
        if *choice != current {
            continue;
        }
        match choice {
            InstallChoice::Image => form.path("Image file:", &image, ISO_FILES, |draft, value| draft.image = value)?,
            InstallChoice::Floppy => {
                form.path("Floppy disk:", &floppy, FLOPPY_FILES, |draft, value| {
                    draft.floppy = value
                })?;
            }
            InstallChoice::HostDvd => {
                let names: Vec<String> = drives.iter().map(|drive| drive.name.clone()).collect();
                let selected = drives.iter().position(|other| other.id == drive);
                let drives = drives.clone();
                form.select("Drive:", &names, selected, move |form, index| {
                    if let Some(drive) = drives.get(index) {
                        form.draft_mut().host_dvd.clone_from(&drive.id);
                    }
                })?;
            }
            InstallChoice::Network if generation == 1 => {
                form.note("The virtual machine gets a legacy network adapter: only that one can start it.")?;
            }
            InstallChoice::Network | InstallChoice::Later => {}
        }
    }
    if !choices.contains(&InstallChoice::Network) {
        form.note("To install over the network, connect the network adapter first.")?;
    }
    Ok(())
}

fn install_problem(draft: &NewVmDraft) -> Option<String> {
    let problem = match draft.install() {
        InstallChoice::Image if !draft.image.trim().to_ascii_lowercase().ends_with(".iso") => {
            "Choose an image file (.iso)."
        }
        InstallChoice::Floppy if !draft.floppy.trim().to_ascii_lowercase().ends_with(".vfd") => {
            "Choose a virtual floppy disk (.vfd)."
        }
        _ => return None,
    };
    Some(problem.to_owned())
}

fn summary_page(form: &Form<NewVmDraft>) -> Result<()> {
    let (spec, switch) = {
        let draft = form.draft();
        (draft.spec(), draft.switch_name().to_owned())
    };
    form.note("The wizard will create this virtual machine.")?;
    form.fact("Name:", &spec.name)?;
    if let Some(folder) = &spec.store_path {
        form.fact("Folder:", folder)?;
    }
    form.fact("Generation:", &spec.generation.to_string())?;
    let dynamic = if spec.dynamic_memory { ", dynamic" } else { "" };
    form.fact("Memory:", &format!("{} MB{dynamic}", spec.startup_memory_mb))?;
    form.fact("Network:", &switch)?;
    let disk = match &spec.disk {
        NewVmDisk::New { path, size_gb } => format!("{path} (new, {size_gb} GB)"),
        NewVmDisk::Existing { path } | NewVmDisk::Copy { path, .. } => path.clone(),
        NewVmDisk::None => "None".to_owned(),
    };
    form.fact("Virtual hard disk:", &disk)?;
    let source = match &spec.installation {
        InstallSource::Later => "Installed later",
        InstallSource::Image(path) | InstallSource::Floppy(path) => path,
        InstallSource::HostDvd(_) => "From a DVD drive of the server",
        InstallSource::Network => "Over the network",
    };
    form.fact("Operating system:", source)
}

fn create(form: &Form<NewVmDraft>) {
    let spec = form.draft().spec();
    let name = spec.name.clone();
    form.submit_then(
        Lane::Dedicated,
        format!("Creating {name}…"),
        format!("Created {name}."),
        move |client| Box::pin(async move { client.create_vm(&spec).await }),
        |form, id| {
            form.state.select_vms(vec![id]);
            form.close();
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> NewVmDraft {
        let host = VmSettingsHost {
            memory_range_mb: (32, 1024),
            ..Default::default()
        };
        let settings = HostSettings {
            default_vhd_path: r"D:\VHD".to_owned(),
            default_vm_path: r"D:\VM".to_owned(),
            ..Default::default()
        };
        NewVmDraft::new(host, settings)
    }

    #[test]
    fn the_disk_follows_the_virtual_machine_until_it_is_edited() {
        let mut draft = draft();
        draft.name = "a:b".to_owned();
        assert_eq!(draft.disk_name(), "a_b.vhdx");
        assert_eq!(draft.disk_folder(), r"D:\VHD");
        draft.has_own_folder = true;
        assert_eq!(draft.disk_folder(), r"D:\VM\a_b\Virtual Hard Disks");
        draft.disk_name = Some("mine.vhdx".to_owned());
        draft.name = "c".to_owned();
        assert_eq!(draft.disk_name(), "mine.vhdx");
        assert_eq!(draft.memory_mb, 1024);
    }

    #[test]
    fn an_installation_that_is_no_longer_possible_is_dropped() {
        let mut draft = draft();
        draft.install = InstallChoice::Floppy;
        assert_eq!(draft.install(), InstallChoice::Floppy);
        draft.generation = 2;
        assert_eq!(draft.spec().installation, InstallSource::Later);
        draft.install = InstallChoice::Network;
        assert_eq!(draft.install(), InstallChoice::Later);
        draft.switch = Some("a".to_owned());
        assert_eq!(draft.spec().installation, InstallSource::Network);
        draft.disk = DiskChoice::Later;
        assert_eq!(draft.spec().installation, InstallSource::Later);
    }

    #[test]
    fn the_second_generation_refuses_old_disks() {
        let mut draft = draft();
        draft.disk = DiskChoice::Existing;
        draft.existing_disk = r"C:\a.vhd".to_owned();
        assert_eq!(disk_problem(&draft), None);
        draft.generation = 2;
        assert!(disk_problem(&draft).is_some());
    }
}
