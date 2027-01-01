//! Moving virtual machines to another host, or their files to other folders.

use super::{
    DISKS_FOLDER, HostDrive, PlannedProblem, VmFolders, VmSettingsHost, VmState, host_join, host_parent_folder,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MoveItemKind {
    /// A virtual hard disk that the virtual machine uses now.
    #[default]
    Disk,
    /// A virtual hard disk that only a checkpoint uses.
    CheckpointDisk,
    /// A disk that others hold the changes of; it has no device of its own.
    ParentDisk,
    Configuration,
    Checkpoints,
    SmartPaging,
}

impl MoveItemKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disk => "Virtual hard disk",
            Self::CheckpointDisk => "Virtual hard disk of a checkpoint",
            Self::ParentDisk => "Parent of a virtual hard disk",
            Self::Configuration => "Configuration",
            Self::Checkpoints => "Checkpoints",
            Self::SmartPaging => "Smart paging file",
        }
    }

    pub const fn is_disk(self) -> bool {
        matches!(self, Self::Disk | Self::CheckpointDisk | Self::ParentDisk)
    }
}

/// A part of a virtual machine that can be moved on its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MoveItem {
    pub kind: MoveItemKind,
    /// WMI path of a disk.
    pub device: String,
    /// Name of a disk: that of its file without the changes since the checkpoints.
    pub name: String,
    /// File of a disk, as it is now; folder of the rest.
    pub path: String,
    /// `0` when it is not known.
    pub size_bytes: u64,
    /// Resource pool of a disk.
    pub pool: String,
}

impl MoveItem {
    pub fn folder(&self) -> &str {
        if self.kind.is_disk() {
            host_parent_folder(&self.path).unwrap_or_default()
        } else {
            &self.path
        }
    }

    pub fn label(&self) -> String {
        if self.kind.is_disk() {
            format!("{}: {}", self.kind.label(), self.name)
        } else {
            self.kind.label().to_owned()
        }
    }
}

/// What the Move Wizard has to know about a virtual machine and its host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MoveSource {
    pub vm_id: String,
    pub vm_name: String,
    pub state: VmState,
    pub items: Vec<MoveItem>,
    /// Whether the virtual machine has disks that other machines share, which stay where they are.
    pub has_shared_disks: bool,
    /// Whether it has disks that hold user profiles, which Remote Desktop Services keeps in place.
    pub has_profile_disks: bool,
    /// The smart paging file cannot move while it is used.
    pub is_paging: bool,
    /// Whether the host can send virtual machines to other hosts at all: Windows clients cannot.
    pub can_migrate: bool,
    /// Whether live migrations are turned on.
    pub is_migration_enabled: bool,
    pub disk_pools: Vec<String>,
}

impl MoveSource {
    /// Disks in resource pools need a place of their own.
    pub fn uses_pools(&self) -> bool {
        self.items.iter().any(|item| !item.pool.is_empty())
    }

    pub fn size_bytes(&self) -> u64 {
        self.items.iter().map(|item| item.size_bytes).sum()
    }
}

/// The host that a virtual machine moves to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MoveDestination {
    /// As it was typed, to connect to.
    pub host: String,
    /// Its full name, for the host that sends the virtual machine.
    pub name: String,
    /// Where it accepts migrations.
    pub addresses: Vec<String>,
    pub uses_smb: bool,
    pub uses_compression: bool,
    pub disk_pools: Vec<String>,
    pub drives: Vec<HostDrive>,
}

impl MoveDestination {
    pub const fn method(&self) -> &'static str {
        if self.uses_smb {
            "SMB"
        } else if self.uses_compression {
            "TCP/IP with compression"
        } else {
            "TCP/IP"
        }
    }
}

/// An item with the folder that it gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemMove {
    pub item: MoveItem,
    pub folder: String,
    pub pool: String,
}

impl ItemMove {
    fn changes(&self) -> bool {
        let same = |a: &str, b: &str| a.trim_end_matches('\\').eq_ignore_ascii_case(b.trim_end_matches('\\'));
        !same(self.folder.trim(), self.item.folder()) || self.pool != self.item.pool
    }
}

/// Where the files go.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MoveFiles {
    /// Nowhere: the other host reaches them where they are.
    Stay,
    /// To the folders that the other host has for them.
    #[default]
    HostFolders,
    OneFolder(String),
    Items(Vec<ItemMove>),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MoveSpec {
    pub source: MoveSource,
    /// `None` to move the files only.
    pub destination: Option<MoveDestination>,
    pub files: MoveFiles,
    /// Folders of the virtual machine that the other host could not make, and what to use in their place.
    pub folders: Option<VmFolders>,
}

impl MoveSpec {
    /// What moves, and where.
    pub fn moves(&self) -> Vec<ItemMove> {
        let is_local = self.destination.is_none();
        let can_move = |item: &MoveItem| !(is_local && self.source.is_paging && item.kind == MoveItemKind::SmartPaging);
        let mut moves: Vec<ItemMove> = match &self.files {
            MoveFiles::Stay | MoveFiles::HostFolders => Vec::new(),
            MoveFiles::OneFolder(folder) => {
                let folder = folder.trim();
                let items = self.source.items.iter();
                // The parents follow their disks.
                items
                    .filter(|item| item.kind != MoveItemKind::ParentDisk)
                    .map(|item| ItemMove {
                        item: item.clone(),
                        folder: if item.kind.is_disk() {
                            host_join(folder, DISKS_FOLDER)
                        } else {
                            folder.to_owned()
                        },
                        pool: String::new(),
                    })
                    .collect()
            }
            MoveFiles::Items(moves) => moves.clone(),
        };
        // On another host, the same folder is another place.
        moves.retain(|moved| can_move(&moved.item) && (!is_local || moved.changes()));
        moves
    }

    pub fn problem(&self) -> Option<&'static str> {
        let moves = self.moves();
        let is_missing = match &self.files {
            MoveFiles::OneFolder(folder) => folder.trim().is_empty(),
            MoveFiles::Items(moves) => moves.iter().any(|moved| moved.folder.trim().is_empty()),
            MoveFiles::Stay | MoveFiles::HostFolders => false,
        };
        if is_missing {
            return Some("Enter the new folder.");
        }
        (self.destination.is_none() && moves.is_empty()).then_some("Everything is already there: nothing would move.")
    }
}

/// How an attempt to move a virtual machine ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveOutcome {
    Moved,
    /// The other host has a planned virtual machine, with problems to solve before the move can go on.
    Problems(Vec<PlannedProblem>, Box<VmSettingsHost>),
    /// The other host could not make the folders of the virtual machine.
    Folders {
        folders: VmFolders,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> MoveSource {
        let item = |kind, path: &str| MoveItem {
            kind,
            path: path.to_owned(),
            ..Default::default()
        };
        MoveSource {
            items: vec![
                item(MoveItemKind::Disk, r"C:\VMs\Virtual Hard Disks\web_1.avhdx"),
                item(MoveItemKind::ParentDisk, r"D:\Base\base.vhdx"),
                item(MoveItemKind::Configuration, r"C:\VMs"),
                item(MoveItemKind::Checkpoints, r"C:\Checkpoints"),
                item(MoveItemKind::SmartPaging, r"C:\Paging"),
            ],
            is_paging: true,
            ..Default::default()
        }
    }

    #[test]
    fn one_folder_only_moves_what_is_elsewhere() {
        let mut spec = MoveSpec {
            source: source(),
            files: MoveFiles::OneFolder("c:\\vms\\".to_owned()),
            ..Default::default()
        };
        let moved = |spec: &MoveSpec| -> Vec<MoveItemKind> {
            let moves = spec.moves();
            moves.into_iter().map(|moved| moved.item.kind).collect()
        };
        assert_eq!(moved(&spec), [MoveItemKind::Checkpoints]);
        assert_eq!(spec.problem(), None);
        spec.source.is_paging = false;
        assert_eq!(moved(&spec), [MoveItemKind::Checkpoints, MoveItemKind::SmartPaging]);

        // All is to be made on another host.
        spec.destination = Some(MoveDestination::default());
        assert_eq!(moved(&spec).len(), 4);
        assert_eq!(spec.moves()[0].folder, r"c:\vms\Virtual Hard Disks");
    }

    #[test]
    fn a_move_to_the_same_place_is_refused() {
        let source = source();
        let moved = ItemMove {
            item: source.items[0].clone(),
            folder: r"C:\VMs\Virtual Hard Disks\".to_owned(),
            pool: String::new(),
        };
        let mut spec = MoveSpec {
            source,
            files: MoveFiles::Items(vec![moved.clone()]),
            ..Default::default()
        };
        assert!(spec.problem().is_some());
        spec.files = MoveFiles::Items(vec![ItemMove {
            folder: String::new(),
            ..moved.clone()
        }]);
        assert!(spec.problem().is_some());
        spec.files = MoveFiles::Items(vec![ItemMove {
            pool: "fast".to_owned(),
            ..moved
        }]);
        assert_eq!(spec.problem(), None);
    }
}
