//! What an open asks for and what it returns, shared by the drivers: open options, metadata, change notifications.

use std::time::SystemTime;

use ironsmb_pdu::CreateResponse;
use ironsmb_pdu::fscc::{
    AccessMask, CreateDisposition, CreateOptions, FileAttributes, FileNetworkOpenInformation, FileNotifyInformation,
    FileTime, OplockLevel, ShareAccess,
};
use ironsmb_pdu::oplock::{LeaseKey, LeaseState};

/// How to open a file or directory, in the style of [`std::fs::OpenOptions`].
#[derive(Debug, Clone)]
pub struct OpenOptions {
    pub access: AccessMask,
    pub share: ShareAccess,
    pub disposition: CreateDisposition,
    pub options: CreateOptions,
    pub attributes: FileAttributes,
    /// Oplock to ask for ([`OpenOptions::oplock`]).
    pub oplock: OplockLevel,
    /// Lease to ask for ([`OpenOptions::lease`]), which takes precedence over `oplock` when the server supports
    /// leases.
    pub lease: Option<(LeaseKey, LeaseState)>,
    /// Asks for a durable handle ([`OpenOptions::durable`]).
    pub durable: bool,
    /// Asks for a persistent handle ([`OpenOptions::persistent`]).
    pub persistent: bool,
    /// Lease of the parent directory held by this client ([`OpenOptions::parent_lease_key`]).
    pub parent_lease: Option<LeaseKey>,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenOptions {
    /// Opens an existing file for nothing but attributes; add access with the builder methods.
    pub fn new() -> Self {
        Self {
            access: AccessMask::FILE_READ_ATTRIBUTES | AccessMask::SYNCHRONIZE,
            share: ShareAccess::READ | ShareAccess::WRITE | ShareAccess::DELETE,
            disposition: CreateDisposition::OPEN,
            options: CreateOptions::empty(),
            attributes: FileAttributes::empty(),
            oplock: OplockLevel::NONE,
            lease: None,
            durable: false,
            persistent: false,
            parent_lease: None,
        }
    }

    /// Names the lease this client holds on the parent directory (`ParentLeaseKey`, SMB 3.x): changes made
    /// through this open do not break it ([MS-SMB2] 3.2.4.3.8). Only sent with a lease request. The Tokio client
    /// fills it in on its own when an open of the parent directory on the same tree holds a lease.
    pub fn parent_lease_key(mut self, key: LeaseKey) -> Self {
        self.parent_lease = Some(key);
        self
    }

    /// Asks for a durable handle: one the server keeps for a while when the connection breaks, so that
    /// `Tree::reconnect` can reopen it on a new connection ([MS-SMB2] 3.2.4.3.5). Servers only make durable
    /// the opens that hold a batch oplock or a lease with handle caching: ask for one too.
    /// `File::durable_handle` tells whether the server granted it.
    pub fn durable(mut self, durable: bool) -> Self {
        self.durable = durable;
        self
    }

    /// Asks for a persistent handle ([MS-SMB2] 3.2.4.3.5): a durable handle that needs no oplock or lease, on a
    /// continuously available share (`Tree::is_continuously_available`) of a server that grants them (SMB 3.x,
    /// `ConnectionInfo::supports_persistent_handles`). Elsewhere it asks for a plain durable handle.
    pub fn persistent(mut self, persistent: bool) -> Self {
        self.persistent = persistent;
        self
    }

    /// Asks for an oplock: `BATCH`, `EXCLUSIVE` or `II`. The server may grant less; see `File::caching`.
    pub fn oplock(mut self, level: OplockLevel) -> Self {
        self.oplock = level;
        self
    }

    /// Asks for a lease with a new random key, which every open made with these options shares. Leases need
    /// SMB 2.1 or later and a server that supports them; otherwise the `oplock` is asked for instead.
    pub fn lease(self, state: LeaseState) -> Self {
        self.lease_with_key(new_lease_key(), state)
    }

    /// Asks for a lease with the given key: opens of a file with the same key share one lease.
    pub fn lease_with_key(mut self, key: LeaseKey, state: LeaseState) -> Self {
        self.lease = Some((key, state));
        self
    }

    /// The target of a copy by the server ([`ServerCopy`](crate::ServerCopy)), which nobody else opens meanwhile: a
    /// file is not copied onto itself.
    pub fn copy_target(replace_if_exists: bool) -> Self {
        let options = Self::new()
            .read(true)
            .write(true)
            .directory(false)
            .share(ShareAccess::empty());
        if replace_if_exists {
            options.create(true).truncate(true)
        } else {
            options.create_new(true)
        }
    }

    /// Read access (data, attributes and extended attributes).
    pub fn read(mut self, read: bool) -> Self {
        let rights = AccessMask::FILE_READ_DATA | AccessMask::FILE_READ_EA | AccessMask::READ_CONTROL;
        self.access.set(rights, read);
        self
    }

    /// Write access (data, append, attributes and extended attributes).
    pub fn write(mut self, write: bool) -> Self {
        let rights = AccessMask::FILE_WRITE_DATA
            | AccessMask::FILE_APPEND_DATA
            | AccessMask::FILE_WRITE_ATTRIBUTES
            | AccessMask::FILE_WRITE_EA;
        self.access.set(rights, write);
        self
    }

    /// Asks for these rights too, such as [`AccessMask::WRITE_DAC`] to change the access control list.
    pub fn access(mut self, rights: AccessMask) -> Self {
        self.access |= rights;
        self
    }

    /// Delete access (needed to rename or delete).
    pub fn delete(mut self, delete: bool) -> Self {
        self.access.set(AccessMask::DELETE, delete);
        self
    }

    /// Creates the file when it does not exist.
    pub fn create(mut self, create: bool) -> Self {
        if create {
            self.disposition = match self.disposition {
                CreateDisposition::OVERWRITE | CreateDisposition::OVERWRITE_IF => CreateDisposition::OVERWRITE_IF,
                CreateDisposition::CREATE => CreateDisposition::CREATE,
                _ => CreateDisposition::OPEN_IF,
            };
        }
        self
    }

    /// Fails when the file exists.
    pub fn create_new(mut self, create_new: bool) -> Self {
        if create_new {
            self.disposition = CreateDisposition::CREATE;
        }
        self
    }

    /// Truncates the file when it exists. Changes nothing after [`OpenOptions::create_new`]: no file exists then.
    pub fn truncate(mut self, truncate: bool) -> Self {
        if truncate {
            self.disposition = match self.disposition {
                CreateDisposition::CREATE => CreateDisposition::CREATE,
                CreateDisposition::OPEN_IF | CreateDisposition::OVERWRITE_IF => CreateDisposition::OVERWRITE_IF,
                _ => CreateDisposition::OVERWRITE,
            };
        }
        self
    }

    /// Opens (or creates) a directory instead of a file.
    pub fn directory(mut self, directory: bool) -> Self {
        self.options.set(CreateOptions::DIRECTORY_FILE, directory);
        self.options.set(CreateOptions::NON_DIRECTORY_FILE, !directory);
        self
    }

    /// Opens a symbolic link, a junction or another reparse point itself, not what it leads to. Changes nothing for
    /// other files.
    pub fn link(mut self, link: bool) -> Self {
        self.options.set(CreateOptions::OPEN_REPARSE_POINT, link);
        self
    }

    /// Deletes the file or directory when the last handle closes.
    pub fn delete_on_close(mut self, delete: bool) -> Self {
        self.options.set(CreateOptions::DELETE_ON_CLOSE, delete);
        if delete {
            self.access |= AccessMask::DELETE;
        }
        self
    }

    pub fn share(mut self, share: ShareAccess) -> Self {
        self.share = share;
        self
    }
}

/// Changes reported by one CHANGE_NOTIFY ([`File::change_notify`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DirectoryChanges {
    pub changes: Vec<FileNotifyInformation>,
    /// More changes happened than the server could report (`STATUS_NOTIFY_ENUM_DIR`): list the directory
    /// again to find out what changed.
    pub overflow: bool,
}

/// Attributes, times and size of a file or directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub change_time: FileTime,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub attributes: FileAttributes,
}

impl Metadata {
    pub fn is_dir(&self) -> bool {
        self.attributes.contains(FileAttributes::DIRECTORY)
    }

    pub fn is_file(&self) -> bool {
        !self.is_dir()
    }

    /// Size in bytes.
    pub fn len(&self) -> u64 {
        self.end_of_file
    }

    pub fn is_empty(&self) -> bool {
        self.end_of_file == 0
    }

    pub fn modified(&self) -> Option<SystemTime> {
        self.last_write_time.to_system_time()
    }

    pub fn created(&self) -> Option<SystemTime> {
        self.creation_time.to_system_time()
    }

    pub fn accessed(&self) -> Option<SystemTime> {
        self.last_access_time.to_system_time()
    }
}

impl From<&CreateResponse> for Metadata {
    fn from(r: &CreateResponse) -> Self {
        Self {
            creation_time: r.creation_time,
            last_access_time: r.last_access_time,
            last_write_time: r.last_write_time,
            change_time: r.change_time,
            allocation_size: r.allocation_size,
            end_of_file: r.end_of_file,
            attributes: r.file_attributes,
        }
    }
}

impl From<FileNetworkOpenInformation> for Metadata {
    fn from(i: FileNetworkOpenInformation) -> Self {
        Self {
            creation_time: i.creation_time,
            last_access_time: i.last_access_time,
            last_write_time: i.last_write_time,
            change_time: i.change_time,
            allocation_size: i.allocation_size,
            end_of_file: i.end_of_file,
            attributes: i.file_attributes,
        }
    }
}

/// A new random lease key (or `CreateGuid`).
pub fn new_lease_key() -> LeaseKey {
    let mut key = [0u8; 16];
    // Without a random generator, keys only need to differ between the client's files.
    if getrandom::fill(&mut key).is_err() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        key[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispositions() {
        let disposition = |options: OpenOptions| options.disposition;
        let new = OpenOptions::new;
        assert_eq!(disposition(new().create(true)), CreateDisposition::OPEN_IF);
        assert_eq!(disposition(new().truncate(true)), CreateDisposition::OVERWRITE);
        for both in [new().create(true).truncate(true), new().truncate(true).create(true)] {
            assert_eq!(disposition(both), CreateDisposition::OVERWRITE_IF);
        }
        // A new file is never an existing one emptied, whatever the order.
        for exclusive in [
            new().create_new(true).truncate(true),
            new().truncate(true).create_new(true),
            new().create_new(true).create(true).truncate(true),
        ] {
            assert_eq!(disposition(exclusive), CreateDisposition::CREATE);
        }
    }
}
