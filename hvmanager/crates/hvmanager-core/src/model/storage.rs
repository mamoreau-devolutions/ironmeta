//! Virtual hard disk files: what they are, how they are made and what can be done to them.

use serde::{Deserialize, Serialize};

const GB: u64 = 1024 * 1024 * 1024;

/// Virtual hard disk format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VhdFormat {
    Vhd = 2,
    #[default]
    Vhdx = 3,
    Vhds = 4,
}

impl VhdFormat {
    pub const ALL: [Self; 3] = [Self::Vhdx, Self::Vhd, Self::Vhds];

    pub const fn from_cim(v: u16) -> Self {
        match v {
            2 => Self::Vhd,
            4 => Self::Vhds,
            _ => Self::Vhdx,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Vhd => "VHD",
            Self::Vhdx => "VHDX",
            Self::Vhds => "VHD Set (VHDS)",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Vhd => "vhd",
            Self::Vhdx => "vhdx",
            Self::Vhds => "vhds",
        }
    }

    /// The largest disk that the format holds.
    pub const fn max_size_gb(self) -> u64 {
        match self {
            Self::Vhd => 2040,
            Self::Vhdx | Self::Vhds => 64 * 1024,
        }
    }
}

/// Virtual hard disk allocation type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VhdType {
    Fixed = 2,
    #[default]
    Dynamic = 3,
    Differencing = 4,
}

impl VhdType {
    pub const fn from_cim(v: u16) -> Self {
        match v {
            2 => Self::Fixed,
            4 => Self::Differencing,
            _ => Self::Dynamic,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Fixed => "Fixed size",
            Self::Dynamic => "Dynamically expanding",
            Self::Differencing => "Differencing",
        }
    }
}

/// What the Inspect dialog and the Edit wizard know about a virtual hard disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtualHardDiskInfo {
    pub path: String,
    pub format: VhdFormat,
    pub disk_type: VhdType,
    pub max_internal_size_bytes: u64,
    pub file_size_bytes: u64,
    /// The size to which the disk can shrink: after its last partition. `None` when it does not tell.
    pub min_internal_size_bytes: Option<u64>,
    pub parent_path: String,
    pub block_size_bytes: u32,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub fragmentation_percent: Option<u32>,
    pub in_use: bool,
    /// Why the disk cannot be read through its parents: one is missing, or is not the one it was made from.
    pub chain_problem: Option<String>,
}

/// An action of the Edit wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdAction {
    Compact,
    Convert,
    Expand,
    Shrink,
    Merge,
    Reconnect,
}

impl VirtualHardDiskInfo {
    /// What Hyper-V can do with the disk as it is.
    pub fn actions(&self) -> Vec<VhdAction> {
        if self.chain_problem.is_some() {
            return vec![VhdAction::Reconnect];
        }
        let is_differencing = self.disk_type == VhdType::Differencing;
        let is_vhd = self.format == VhdFormat::Vhd;
        let is_set = self.format == VhdFormat::Vhds;
        let mut actions = Vec::new();
        if !self.in_use {
            actions.push(VhdAction::Compact);
            if !is_set {
                actions.push(VhdAction::Convert);
            }
        }
        if self.max_internal_size_bytes < self.format.max_size_gb() * GB
            && !(is_vhd && (is_differencing || self.in_use))
        {
            actions.push(VhdAction::Expand);
        }
        if self.shrink_range_gb().is_some() {
            actions.push(VhdAction::Shrink);
        }
        if is_differencing && !is_set {
            actions.push(VhdAction::Merge);
        }
        actions
    }

    /// Sizes that the disk can grow to.
    pub fn expand_range_gb(&self) -> (u64, u64) {
        let largest = self.format.max_size_gb();
        ((self.max_internal_size_bytes / GB + 1).min(largest), largest)
    }

    /// Sizes that the disk can shrink to.
    pub fn shrink_range_gb(&self) -> Option<(u64, u64)> {
        if self.format == VhdFormat::Vhd {
            return None;
        }
        let smallest = self.min_internal_size_bytes?.div_ceil(GB).max(1);
        let largest = self.max_internal_size_bytes.checked_sub(1)? / GB;
        (smallest <= largest).then_some((smallest, largest))
    }
}

/// What a new virtual hard disk holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewVhdContent {
    Blank {
        size_bytes: u64,
    },
    /// The changes to another disk.
    Differences {
        parent_path: String,
    },
    /// A copy of a virtual hard disk, or of a disk of the host such as `\\.\PHYSICALDRIVE1`.
    Copy {
        source_path: String,
    },
}

/// Specification submitted by the New Virtual Hard Disk Wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVhdSpec {
    pub path: String,
    pub format: VhdFormat,
    /// Fixed or dynamic. Differencing disks take the type of their content.
    pub disk_type: VhdType,
    pub content: NewVhdContent,
}

/// Operation submitted by the Edit Virtual Hard Disk Wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditVhdOperation {
    Compact {
        path: String,
        format: VhdFormat,
    },
    /// Expand or shrink.
    Resize {
        path: String,
        new_size_bytes: u64,
    },
    /// Copy to a new disk. The copy of a differencing disk has the content of its parents too, unless it is a
    /// differencing disk as well.
    Convert {
        source_path: String,
        destination_path: String,
        format: VhdFormat,
        disk_type: VhdType,
        /// The parent of the copy, when it is a differencing disk.
        parent_path: String,
    },
    /// Write the changes of a differencing disk to its parent, and delete it.
    MergeToParent {
        path: String,
        parent_path: String,
    },
    Reconnect {
        path: String,
        parent_path: String,
        /// Accept a parent that is not the one that the disk was made from.
        ignores_mismatch: bool,
    },
}

/// A disk of the host whose content can be copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalDisk {
    /// `\\.\PHYSICALDRIVE0`.
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk() -> VirtualHardDiskInfo {
        VirtualHardDiskInfo {
            max_internal_size_bytes: 10 * GB,
            min_internal_size_bytes: Some(3 * GB + 1),
            ..Default::default()
        }
    }

    #[test]
    fn sizes_stay_within_the_content_and_the_format() {
        assert_eq!(disk().shrink_range_gb(), Some((4, 9)));
        assert_eq!(disk().expand_range_gb(), (11, 65536));
        let full = VirtualHardDiskInfo {
            min_internal_size_bytes: Some(10 * GB),
            ..disk()
        };
        assert_eq!(full.shrink_range_gb(), None);
        let fraction = VirtualHardDiskInfo {
            max_internal_size_bytes: 10 * GB + 1,
            ..full
        };
        assert_eq!(fraction.shrink_range_gb(), Some((10, 10)));
    }

    #[test]
    fn actions_depend_on_the_disk() {
        use VhdAction::{Compact, Convert, Expand, Merge, Reconnect, Shrink};

        assert_eq!(disk().actions(), [Compact, Convert, Expand, Shrink]);
        let used = VirtualHardDiskInfo { in_use: true, ..disk() };
        assert_eq!(used.actions(), [Expand, Shrink]);
        let old = VirtualHardDiskInfo {
            format: VhdFormat::Vhd,
            disk_type: VhdType::Differencing,
            ..disk()
        };
        assert_eq!(old.actions(), [Compact, Convert, Merge]);
        let broken = VirtualHardDiskInfo {
            chain_problem: Some("missing".to_owned()),
            ..old
        };
        assert_eq!(broken.actions(), [Reconnect]);
    }
}
