//! Exporting and importing virtual machines, and what has to be solved before a host accepts one.

use super::{MemorySettings, VmSettingsHost, file_name_of, host_file_name, host_join, host_parent_folder};

/// Name that Hyper-V gives to the folder of the definitions in an export.
pub const DEFINITIONS_FOLDER: &str = "Virtual Machines";
pub const CHECKPOINTS_FOLDER: &str = "Snapshots";
pub const DISKS_FOLDER: &str = "Virtual Hard Disks";

/// Extensions of the files that define a virtual machine.
pub const DEFINITION_EXTENSIONS: [&str; 3] = ["vmcx", "xml", "exp"];

/// A virtual machine that a folder holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmDefinition {
    /// The definition file.
    pub path: String,
    pub name: String,
    pub created: String,
}

impl VmDefinition {
    /// The folder of the export: that of the definition, or its parent when the definition is in a folder that
    /// Hyper-V names.
    pub fn export_folder(path: &str) -> &str {
        let folder = host_parent_folder(path).unwrap_or_default();
        if host_file_name(folder).eq_ignore_ascii_case(DEFINITIONS_FOLDER) {
            return host_parent_folder(folder).unwrap_or(folder);
        }
        folder
    }

    /// Where the checkpoints of an exported virtual machine are; `None` when the folder is not laid out as an export.
    pub fn checkpoints_folder(path: &str) -> Option<String> {
        let folder = host_parent_folder(path)?;
        host_file_name(folder)
            .eq_ignore_ascii_case(DEFINITIONS_FOLDER)
            .then(|| host_join(Self::export_folder(path), CHECKPOINTS_FOLDER))
    }

    /// The identifier that the virtual machine had, which is the name of its file.
    pub fn original_id(path: &str) -> &str {
        let name = host_file_name(path);
        name.rsplit_once('.').map_or(name, |(stem, _)| stem)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImportKind {
    /// Use the files where they are, and keep the identifier.
    #[default]
    InPlace,
    /// Copy the files, and keep the identifier.
    Restore,
    /// Copy the files, and give a new identifier.
    Copy,
}

impl ImportKind {
    pub const ALL: [Self; 3] = [Self::InPlace, Self::Restore, Self::Copy];

    pub const fn label(self) -> &'static str {
        match self {
            Self::InPlace => "Register the virtual machine where it is",
            Self::Restore => "Restore the virtual machine",
            Self::Copy => "Copy the virtual machine",
        }
    }

    pub const fn note(self) -> &'static str {
        match self {
            Self::InPlace => "Its files stay in this folder, and it keeps its identifier.",
            Self::Restore => "Its files are copied, and it keeps its identifier.",
            Self::Copy => {
                "Its files are copied, and it gets a new identifier. Choose this to import the same files more than once."
            }
        }
    }
}

/// Where the files of a virtual machine are, except its disks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmFolders {
    pub configuration: String,
    pub checkpoints: String,
    pub smart_paging: String,
}

impl VmFolders {
    pub fn in_one(folder: &str) -> Self {
        let folder = folder.trim().to_owned();
        Self {
            configuration: folder.clone(),
            checkpoints: folder.clone(),
            smart_paging: folder,
        }
    }

    pub fn problem(&self) -> Option<String> {
        let folders = [&self.configuration, &self.checkpoints, &self.smart_paging];
        let is_missing = folders.iter().any(|folder| folder.trim().is_empty());
        is_missing
            .then(|| "Enter a folder for the configuration, the checkpoints and the smart paging file.".to_owned())
    }
}

/// A virtual machine that the host prepares, which can still be changed or dropped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlannedVm {
    pub id: String,
    pub name: String,
    pub folders: VmFolders,
    /// Names of the checkpoints whose files were not found.
    pub missing_checkpoints: Vec<String>,
    pub has_disks: bool,
}

/// A file that an import copies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskCopy {
    pub source: String,
    pub destination: String,
    /// The disk that this one holds the changes of, as it is after the copy.
    pub parent: Option<String>,
}

/// A disk of a virtual machine or checkpoint, and the file that it gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskLink {
    /// WMI path of the disk.
    pub device: String,
    pub source: String,
    pub destination: String,
}

/// What an import does with the disks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskPlan {
    pub links: Vec<DiskLink>,
    pub copies: Vec<DiskCopy>,
    /// Names of the disks that are neither in the folder nor where the virtual machine had them.
    pub missing: Vec<String>,
}

impl DiskPlan {
    /// The copies that end in the same file.
    pub fn conflict(&self) -> Option<&DiskCopy> {
        self.copies.iter().enumerate().find_map(|(index, copy)| {
            let mut others = self.copies.iter().take(index);
            others
                .any(|other| other.destination.eq_ignore_ascii_case(&copy.destination))
                .then_some(copy)
        })
    }
}

/// Something that stops a host from running a planned virtual machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedProblem {
    /// WMI path of the device or settings that it is about.
    pub source: String,
    /// The virtual machine or checkpoint that it is in.
    pub owner: String,
    /// What the host says.
    pub messages: Vec<String>,
    pub fix: Fix,
}

/// The answer to a [`PlannedProblem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    /// The host cannot resume the saved state.
    DiscardSavedState {
        is_accepted: bool,
    },
    Checkpoints {
        folder: String,
        removes: bool,
    },
    Disk {
        file: String,
        pool: String,
        removes: bool,
    },
    Processors {
        count: u32,
        pool: String,
    },
    Memory {
        settings: MemorySettings,
        pool: String,
    },
    /// Both empty for no connection.
    Network {
        switch: String,
        pool: String,
    },
    FibreChannel {
        pool: String,
        removes: bool,
    },
    Folders(VmFolders),
    Groups {
        ids: Vec<String>,
        is_accepted: bool,
    },
    /// Only possible outside of the import.
    None,
}

/// The kinds of [`PlannedProblem`], from the numbers of the messages of Hyper-V.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemKind {
    SavedState,
    Checkpoints,
    Disk,
    Processors,
    Memory,
    Network,
    FibreChannel,
    Folders,
    Groups,
    Other,
}

impl ProblemKind {
    pub const fn from_message(id: u32) -> Self {
        match id {
            21016 | 24002 | 24004 | 24006 | 24008 | 25014 | 40004 | 40006 => Self::SavedState,
            40002 => Self::Checkpoints,
            40008 | 40010 | 12638 | 27106 | 32900 | 32906 | 32908 => Self::Disk,
            14390 | 14400 | 14410 | 14420 | 14424 => Self::Processors,
            40012..=40040 | 23134 => Self::Memory,
            33010 | 33012 | 33014 => Self::Network,
            32172 | 32173 => Self::FibreChannel,
            13000 | 16350 | 16352 => Self::Folders,
            40046 => Self::Groups,
            _ => Self::Other,
        }
    }
}

impl PlannedProblem {
    pub const fn title(&self) -> &'static str {
        match &self.fix {
            Fix::DiscardSavedState { .. } => "Saved state",
            Fix::Checkpoints { .. } => "Checkpoints",
            Fix::Disk { .. } => "Disk",
            Fix::Processors { .. } => "Processors",
            Fix::Memory { .. } => "Memory",
            Fix::Network { .. } => "Network connection",
            Fix::FibreChannel { .. } => "Fibre Channel adapter",
            Fix::Folders(_) => "Folders",
            Fix::Groups { .. } => "Groups",
            Fix::None => "Cannot be solved here",
        }
    }

    /// Why the answer cannot be used.
    pub fn problem(&self, host: &VmSettingsHost) -> Option<String> {
        let text = match &self.fix {
            Fix::DiscardSavedState { is_accepted } if !is_accepted => {
                "Discard the saved state, or cancel and start the virtual machine where it was saved."
            }
            Fix::Checkpoints { folder, removes } if !removes && folder.trim().is_empty() => {
                "Enter the folder of the checkpoints, or remove them."
            }
            Fix::Disk { file, removes, .. } if !removes && file.trim().is_empty() => {
                "Choose a file for the disk, or remove the disk."
            }
            Fix::Processors { count, .. } if *count == 0 || *count > host.logical_processors => {
                return Some(format!(
                    "The virtual machine can have from 1 to {} processors on this server.",
                    host.logical_processors
                ));
            }
            Fix::Memory { settings, .. } => {
                let (least, most) = host.memory_range_mb;
                let is_ordered =
                    settings.minimum_mb <= settings.startup_mb && settings.startup_mb <= settings.maximum_mb;
                if settings.startup_mb < least || settings.startup_mb > most {
                    return Some(format!("The startup memory is from {least} to {most} MB."));
                }
                if !settings.is_dynamic || is_ordered {
                    return None;
                }
                "The startup memory is between the minimum and the maximum."
            }
            Fix::FibreChannel { pool, removes } if !removes && pool.is_empty() => {
                "Choose a resource pool for the Fibre Channel adapter, or remove the adapter."
            }
            Fix::Folders(folders) => return folders.problem(),
            Fix::Groups { is_accepted, .. } if !is_accepted => "Leave the groups that this server does not have.",
            Fix::None => "The server does not accept the virtual machine as it is.",
            _ => return None,
        };
        Some(text.to_owned())
    }
}

/// The checkpoints that an export takes along.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportContent {
    /// The virtual machine with all its checkpoints.
    Everything,
    /// The virtual machine as it is now, directly in the folder.
    MachineOnly,
    /// A checkpoint alone, as a virtual machine.
    Checkpoint(String),
}

/// An export. It gets a folder with the name of the virtual machine, except for [`ExportContent::MachineOnly`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSpec {
    pub vm_id: String,
    pub folder: String,
    pub content: ExportContent,
}

impl ExportSpec {
    /// The folder that the export makes.
    pub fn result_folder(folder: &str, vm_name: &str) -> String {
        host_join(folder, &file_name_of(vm_name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_are_found_from_their_definition() {
        let path = r"D:\Exports\web\Virtual Machines\0F.vmcx";
        assert_eq!(VmDefinition::export_folder(path), r"D:\Exports\web");
        assert_eq!(
            VmDefinition::checkpoints_folder(path).as_deref(),
            Some(r"D:\Exports\web\Snapshots")
        );
        assert_eq!(VmDefinition::original_id(path), "0F");
        let path = r"D:\web\0F.vmcx";
        assert_eq!(VmDefinition::export_folder(path), r"D:\web");
        assert_eq!(VmDefinition::checkpoints_folder(path), None);
    }

    #[test]
    fn two_disks_cannot_end_in_the_same_file() {
        let copy = |source: &str, destination: &str| DiskCopy {
            source: source.to_owned(),
            destination: destination.to_owned(),
            parent: None,
        };
        let mut plan = DiskPlan {
            copies: vec![copy(r"C:\a\x.vhdx", r"D:\x.vhdx"), copy(r"C:\b\y.vhdx", r"D:\y.vhdx")],
            ..Default::default()
        };
        assert_eq!(plan.conflict(), None);
        plan.copies.push(copy(r"C:\b\X.vhdx", r"D:\X.vhdx"));
        assert_eq!(plan.conflict().map(|copy| copy.source.as_str()), Some(r"C:\b\X.vhdx"));
    }

    #[test]
    fn answers_are_checked_against_the_host() {
        let host = VmSettingsHost {
            logical_processors: 4,
            memory_range_mb: (32, 1000),
            ..Default::default()
        };
        let problem = |fix: Fix| {
            let problem = PlannedProblem {
                source: String::new(),
                owner: String::new(),
                messages: Vec::new(),
                fix,
            };
            problem.problem(&host).is_some()
        };
        let processors = |count| Fix::Processors {
            count,
            pool: String::new(),
        };
        assert!(problem(processors(0)) && problem(processors(5)) && !problem(processors(4)));
        let memory = |is_dynamic| Fix::Memory {
            settings: MemorySettings {
                is_dynamic,
                startup_mb: 512,
                minimum_mb: 600,
                maximum_mb: 1000,
                ..Default::default()
            },
            pool: String::new(),
        };
        assert!(problem(memory(true)) && !problem(memory(false)));
        assert!(problem(Fix::None));
        let disk = |file: &str, removes| Fix::Disk {
            file: file.to_owned(),
            pool: String::new(),
            removes,
        };
        assert!(problem(disk("", false)) && !problem(disk("", true)) && !problem(disk("a", false)));
    }

    #[test]
    fn messages_tell_what_has_to_be_solved() {
        assert_eq!(ProblemKind::from_message(33012), ProblemKind::Network);
        assert_eq!(ProblemKind::from_message(40010), ProblemKind::Disk);
        assert_eq!(ProblemKind::from_message(32928), ProblemKind::Other);
    }
}
