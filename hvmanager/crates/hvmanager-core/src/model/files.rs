//! Drives, folders and files of a host, as its file browser shows them.

/// A drive of a host (`Win32_LogicalDisk`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostDrive {
    /// Drive letter with its colon, such as `C:`.
    pub name: String,
    pub label: String,
    pub free_bytes: u64,
    pub size_bytes: u64,
}

/// An entry of a folder on a host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFile {
    pub path: String,
    pub is_folder: bool,
    pub size_bytes: u64,
    pub modified: String,
}

impl HostFile {
    pub fn name(&self) -> &str {
        host_file_name(&self.path)
    }
}

/// The last component of a Windows path, whatever the system this runs on.
pub fn host_file_name(path: &str) -> &str {
    let path = path.trim_end_matches(['\\', '/']);
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// The folder of a Windows path; `None` for the root of a drive or of a network share.
pub fn host_parent_folder(path: &str) -> Option<&str> {
    let path = path.trim_end_matches(['\\', '/']);
    let (parent, _) = path.rsplit_once(['\\', '/'])?;
    if let Some(share) = parent.strip_prefix(r"\\") {
        return share.contains('\\').then_some(parent);
    }
    if parent.is_empty() {
        return None;
    }
    // `C:` alone is the current folder of the drive, not its root.
    if parent.ends_with(':') {
        return path.get(..=parent.len());
    }
    Some(parent)
}

/// Join a folder of a host and a file name.
pub fn host_join(folder: &str, name: &str) -> String {
    let folder = folder.trim().trim_end_matches(['\\', '/']);
    format!("{folder}\\{}", name.trim_start_matches(['\\', '/']))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths_split_and_join_on_every_system() {
        assert_eq!(host_file_name(r"C:\VMs\web.vhdx"), "web.vhdx");
        assert_eq!(host_parent_folder(r"C:\VMs\web.vhdx"), Some(r"C:\VMs"));
        assert_eq!(host_parent_folder(r"C:\VMs"), Some("C:\\"));
        assert_eq!(host_parent_folder("C:\\"), None);
        assert_eq!(host_parent_folder(r"\\nas\share\a"), Some(r"\\nas\share"));
        assert_eq!(host_parent_folder(r"\\nas\share"), None);
        assert_eq!(host_join("C:\\", "VMs"), r"C:\VMs");
        assert_eq!(host_join(r"C:\VMs", "web.vhdx"), r"C:\VMs\web.vhdx");
    }
}
