//! Security descriptors ([MS-DTYP] 2.4.6) of the files. The server keeps and returns them, but does not enforce them.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ironsmb_pdu::fscc::SecurityInformation;

use crate::fs::{file_key, rename_keys};

const HEADER_SIZE: usize = 20;
const DACL_PRESENT: u16 = 0x0004;
const SACL_PRESENT: u16 = 0x0010;
const SELF_RELATIVE: u16 = 0x8000;
/// Present, inherited automatically, and protected from inheritance.
const DACL_CONTROL: u16 = DACL_PRESENT | 0x0400 | 0x1000;
const SACL_CONTROL: u16 = SACL_PRESENT | 0x0800 | 0x2000;

/// `BUILTIN\Administrators`.
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
/// An access control list that allows everything to everyone.
const EVERYONE: [u8; 28] = [
    2, 0, 28, 0, 1, 0, 0, 0, 0, 0, 20, 0, 0xFF, 0x01, 0x1F, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecurityDescriptor {
    control: u16,
    owner: Vec<u8>,
    group: Vec<u8>,
    /// Empty when it is absent or null; `control` tells which.
    dacl: Vec<u8>,
    sacl: Vec<u8>,
}

/// What a file has until something else is set.
impl Default for SecurityDescriptor {
    fn default() -> Self {
        Self {
            control: DACL_PRESENT,
            owner: ADMINISTRATORS.to_vec(),
            group: ADMINISTRATORS.to_vec(),
            dacl: EVERYONE.to_vec(),
            sacl: Vec::new(),
        }
    }
}

impl SecurityDescriptor {
    /// Reads a self-relative descriptor, or `None` when it is not a valid one.
    pub(crate) fn decode(data: &[u8]) -> Option<Self> {
        let (&header, _) = data.split_first_chunk::<HEADER_SIZE>()?;
        let control = u16::from_le_bytes([header[2], header[3]]);
        if header[0] != 1 || control & SELF_RELATIVE == 0 {
            return None;
        }
        let part = |field: usize, length_of: fn(&[u8; 8]) -> usize| -> Option<Vec<u8>> {
            let offset = header.get(field..)?.first_chunk().copied().map(u32::from_le_bytes)?;
            let offset = usize::try_from(offset).ok()?;
            if offset == 0 {
                return Some(Vec::new());
            }
            let rest = data.get(offset..).filter(|_| offset >= HEADER_SIZE)?;
            let length = length_of(rest.first_chunk()?);
            rest.get(..length).filter(|part| part.len() >= 8).map(<[u8]>::to_vec)
        };
        let (owner, group) = (part(4, sid_length)?, part(8, sid_length)?);
        let (sacl, dacl) = (part(12, acl_length)?, part(16, acl_length)?);
        let when = |present: u16, list: Vec<u8>| if control & present != 0 { list } else { Vec::new() };
        Some(Self {
            control: control & (DACL_CONTROL | SACL_CONTROL),
            owner,
            group,
            dacl: when(DACL_PRESENT, dacl),
            sacl: when(SACL_PRESENT, sacl),
        })
    }

    /// The parts asked for, as a self-relative descriptor.
    pub(crate) fn encode(&self, parts: SecurityInformation) -> Vec<u8> {
        let mut control = SELF_RELATIVE;
        if parts.contains(SecurityInformation::DACL) {
            control |= self.control & DACL_CONTROL;
        }
        if parts.contains(SecurityInformation::SACL) {
            control |= self.control & SACL_CONTROL;
        }
        let mut offsets = Vec::with_capacity(16);
        let mut body = Vec::new();
        for (part, value) in [
            (SecurityInformation::OWNER, &self.owner),
            (SecurityInformation::GROUP, &self.group),
            (SecurityInformation::SACL, &self.sacl),
            (SecurityInformation::DACL, &self.dacl),
        ] {
            let offset = if parts.contains(part) && !value.is_empty() {
                let offset = HEADER_SIZE + body.len();
                body.extend_from_slice(value);
                u32::try_from(offset).unwrap_or(0)
            } else {
                0
            };
            offsets.extend_from_slice(&offset.to_le_bytes());
        }
        let mut out = vec![1, 0];
        out.extend_from_slice(&control.to_le_bytes());
        out.extend_from_slice(&offsets);
        out.extend_from_slice(&body);
        out
    }

    /// This descriptor with the `parts` of another, or `None` when it lacks an owner or a group to set.
    pub(crate) fn with(mut self, parts: SecurityInformation, other: Self) -> Option<Self> {
        if parts.contains(SecurityInformation::OWNER) {
            self.owner = other.owner;
        }
        if parts.contains(SecurityInformation::GROUP) {
            self.group = other.group;
        }
        if parts.contains(SecurityInformation::DACL) {
            self.dacl = other.dacl;
            self.control = self.control & !DACL_CONTROL | other.control & DACL_CONTROL;
        }
        if parts.contains(SecurityInformation::SACL) {
            self.sacl = other.sacl;
            self.control = self.control & !SACL_CONTROL | other.control & SACL_CONTROL;
        }
        (!self.owner.is_empty() && !self.group.is_empty()).then_some(self)
    }
}

/// The length of a SID from its header, or 0.
fn sid_length(header: &[u8; 8]) -> usize {
    if header[0] == 1 && header[1] <= 15 {
        8 + 4 * usize::from(header[1])
    } else {
        0
    }
}

fn acl_length(header: &[u8; 8]) -> usize {
    if matches!(header[0], 2 | 4) {
        usize::from(u16::from_le_bytes([header[2], header[3]]))
    } else {
        0
    }
}

/// The descriptors that clients set, by [`file_key`].
#[derive(Debug, Default)]
pub(crate) struct SecurityTable {
    files: Mutex<HashMap<PathBuf, SecurityDescriptor>>,
}

impl SecurityTable {
    fn files(&self) -> MutexGuard<'_, HashMap<PathBuf, SecurityDescriptor>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn get(&self, path: &Path) -> SecurityDescriptor {
        self.files().get(&file_key(path)).cloned().unwrap_or_default()
    }

    pub(crate) fn set(&self, path: &Path, descriptor: SecurityDescriptor) {
        self.files().insert(file_key(path), descriptor);
    }

    /// For a new file, which has nothing from a deleted one.
    pub(crate) fn forget(&self, path: &Path) {
        self.files().remove(&file_key(path));
    }

    pub(crate) fn renamed(&self, source: &Path, target: &Path) {
        let mut files = self.files();
        if file_key(source) != file_key(target) {
            files.remove(&file_key(target));
        }
        rename_keys(&mut files, source, target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptors_round_trip_and_never_panic() {
        let everything = SecurityInformation::OWNER | SecurityInformation::GROUP | SecurityInformation::DACL;
        let default = SecurityDescriptor::default();
        let encoded = default.encode(everything);
        assert_eq!(SecurityDescriptor::decode(&encoded), Some(default));
        for length in 0..encoded.len() {
            assert_eq!(SecurityDescriptor::decode(&encoded[..length]), None, "{length} bytes");
        }
        for index in 0..encoded.len() {
            for value in [0, 1, 0x7F, 0xFF] {
                let mut wrong = encoded.clone();
                wrong[index] = value;
                if let Some(decoded) = SecurityDescriptor::decode(&wrong) {
                    assert!(decoded.encode(everything).len() <= 2 * encoded.len());
                }
            }
        }
    }
}
