//! What the New Virtual Machine Wizard and Quick Create make.

use super::BootSource;

/// What Quick Create asks for. The rest is as the host has it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuickCreateSpec {
    pub name: String,
    pub generation: u8,
    pub processors: Option<u32>,
    pub startup_memory_mb: u64,
    pub switch_id: Option<String>,
    /// An image to install from, or a virtual hard disk to copy; may be empty.
    pub source: String,
    /// Size of the disk when `source` is not one.
    pub disk_size_gb: u64,
    pub secure_boot: SecureBootSetup,
    /// Whether enhanced sessions go through a Hyper-V socket, as Linux has them.
    pub uses_hyperv_socket: bool,
    /// Another thing to start from than the source.
    pub boot_source: Option<BootSource>,
}

/// A new virtual machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewVmSpec {
    pub name: String,
    /// Folder in which the virtual machine gets a folder of its own; `None` for the default one of the host.
    pub store_path: Option<String>,
    pub generation: u8,
    /// `None` for half of those of the host.
    pub processors: Option<u32>,
    pub startup_memory_mb: u64,
    pub dynamic_memory: bool,
    pub switch_id: Option<String>,
    pub disk: NewVmDisk,
    pub installation: InstallSource,
    pub secure_boot: SecureBootSetup,
    /// Whether enhanced sessions go through a Hyper-V socket, as Linux has them.
    pub uses_hyperv_socket: bool,
    /// Another thing to start from than `installation`, for the second generation.
    pub boot_source: Option<BootSource>,
}

/// The first hard disk of a new virtual machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NewVmDisk {
    /// Make a dynamically expanding VHDX file.
    New {
        path: String,
        size_gb: u64,
    },
    Existing {
        path: String,
    },
    /// Make a copy of another disk.
    Copy {
        source: String,
        path: String,
    },
    #[default]
    None,
}

/// Where the operating system of a new virtual machine is installed from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum InstallSource {
    #[default]
    Later,
    Image(String),
    /// A DVD drive of the host, for the first generation.
    HostDvd(String),
    /// A virtual floppy disk, for the first generation.
    Floppy(String),
    Network,
}

/// Secure Boot of a new virtual machine of the second generation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SecureBootSetup {
    /// As the host sets it up.
    #[default]
    Default,
    Off,
    /// Identifier of the template.
    Template(String),
}

/// The name of a virtual machine as part of a path.
pub fn file_name_of(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .map(|character| match character {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            character if character.is_control() => '_',
            character => character,
        })
        .collect();
    // Windows drops them from the end of names.
    cleaned.trim_end_matches(['.', ' ']).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_become_valid_file_names() {
        assert_eq!(file_name_of(" a:b?c. "), "a_b_c");
        assert_eq!(file_name_of("Web 1.2"), "Web 1.2");
    }
}
