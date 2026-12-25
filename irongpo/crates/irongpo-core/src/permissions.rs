use std::collections::HashSet;

use crate::access::{APPLY_GROUP_POLICY, Sid, acl};
use crate::{Error, Guid, Result};

/// Who has a policy, and who may do what with it: its security descriptor in the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permissions {
    /// Missing when the descriptor was read without it.
    pub owner: Option<Sid>,
    /// Whether there is a list at all. Without one, everybody may do everything.
    pub has_list: bool,
    /// The entries, in their order.
    pub entries: Vec<PermissionEntry>,
    /// How many entries of a kind that is not known are in the list, and not in `entries`.
    pub unknown_entries: usize,
}

/// One entry of the access list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PermissionEntry {
    pub sid: Sid,
    pub is_allow: bool,
    /// The rights, as in an `ACCESS_MASK`.
    pub mask: u32,
    /// The extended right, property or class that the entry is for, when it is not for all.
    pub object: Option<Guid>,
    /// Whether it comes from the container above.
    pub is_inherited: bool,
    /// Whether it is only for objects below, and not for the policy.
    pub is_inherit_only: bool,
    /// Whether it has a condition, which only a domain controller can evaluate.
    pub has_condition: bool,
}

/// What an account may do with a policy, as the tools of Windows name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PermissionLevel {
    /// Less than to read it.
    None,
    Read,
    /// To change the settings.
    Edit,
    /// To change the settings and the security, and to delete it.
    Full,
}

/// All entries for one account together.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccountPermission {
    pub sid: Sid,
    pub level: PermissionLevel,
    /// Whether the policy applies to it: to read it and "Apply Group Policy".
    pub applies: bool,
    /// Whether there is more to it: an entry that denies, one with a condition, or one for something else.
    pub is_custom: bool,
}

const READ: u32 = 0x0002_0014;
const EDIT: u32 = READ | 0x23;
const FULL: u32 = EDIT | 0x000D_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const CONTROL_ACCESS: u32 = 0x100;

impl Permissions {
    /// Whether another descriptor says the same. The directory puts the entries in its own order, which says nothing among those
    /// that allow, or among those that deny.
    pub fn is_same_as(&self, other: &Self) -> bool {
        let runs = |permissions: &Self| -> Vec<HashSet<PermissionEntry>> {
            let runs = permissions.entries.chunk_by(|a, b| a.is_allow == b.is_allow);
            runs.map(|run| run.iter().cloned().collect()).collect()
        };
        self.owner == other.owner
            && self.has_list == other.has_list
            && self.unknown_entries == other.unknown_entries
            && runs(self) == runs(other)
    }

    /// Reads a security descriptor.
    pub fn parse(descriptor: &[u8]) -> Result<Self> {
        Self::read(descriptor).ok_or_else(|| Error::malformed("security descriptor", "it cannot be read"))
    }

    fn read(descriptor: &[u8]) -> Option<Self> {
        const INHERIT_ONLY: u8 = 0x08;
        const INHERITED: u8 = 0x10;

        let (list, owner) = acl(descriptor)?;
        let mut permissions = Self {
            owner,
            has_list: list.is_some(),
            entries: Vec::new(),
            unknown_entries: 0,
        };
        for entry in list.into_iter().flatten() {
            let entry = entry?;
            match entry.form {
                Some(form) => {
                    let body = entry.body(form)?;
                    permissions.entries.push(PermissionEntry {
                        sid: body.sid,
                        is_allow: form.is_grant,
                        mask: body.mask,
                        object: body.object,
                        is_inherited: entry.flags & INHERITED != 0,
                        is_inherit_only: entry.flags & INHERIT_ONLY != 0,
                        has_condition: form.has_condition,
                    });
                }
                None if entry.is_audit() => {}
                None => permissions.unknown_entries += 1,
            }
        }
        Some(permissions)
    }

    /// What each account may do, in the order of its first entry. Those of the groups of an account are not added to it.
    pub fn accounts(&self) -> Vec<AccountPermission> {
        let mut accounts: Vec<(&Sid, u32, bool, bool)> = Vec::new();
        for entry in self.entries.iter().filter(|entry| !entry.is_inherit_only) {
            let at = accounts
                .iter()
                .position(|(sid, ..)| **sid == entry.sid)
                .unwrap_or_else(|| {
                    accounts.push((&entry.sid, 0, false, false));
                    accounts.len() - 1
                });
            let Some((_, mask, can_apply, is_custom)) = accounts.get_mut(at) else {
                continue;
            };
            if !entry.is_allow || entry.has_condition {
                *is_custom = true;
                continue;
            }
            match entry.object {
                None => {
                    *mask |= entry.mask;
                    *can_apply |= entry.mask & (CONTROL_ACCESS | GENERIC_ALL) != 0;
                }
                Some(APPLY_GROUP_POLICY) => *can_apply |= entry.mask & CONTROL_ACCESS != 0,
                Some(_) => *is_custom = true,
            }
        }
        accounts
            .into_iter()
            .map(|(sid, mask, can_apply, is_custom)| {
                let has = |rights: u32| mask & rights == rights || mask & GENERIC_ALL != 0;
                let level = if has(FULL) {
                    PermissionLevel::Full
                } else if has(EDIT) {
                    PermissionLevel::Edit
                } else if has(READ) || mask & GENERIC_READ != 0 {
                    PermissionLevel::Read
                } else {
                    PermissionLevel::None
                };
                AccountPermission {
                    sid: sid.clone(),
                    level,
                    applies: can_apply && level != PermissionLevel::None,
                    is_custom,
                }
            })
            .collect()
    }
}
