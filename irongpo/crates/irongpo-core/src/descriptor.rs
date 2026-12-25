//! Security descriptors to write: that of a policy with other permissions, and that of its folder.

use std::collections::BTreeMap;

use crate::access::{APPLY_GROUP_POLICY, Sid, acl, group};
use crate::{Error, Guid, PermissionLevel, Permissions, Result};

const INHERITED: u8 = 0x10;
const INHERIT_ONLY: u8 = 0x08;
const TO_CONTAINERS: u8 = 0x02;
const TO_FILES: u8 = 0x01;

const DACL_PRESENT: u16 = 0x0004;
const DACL_DEFAULTED: u16 = 0x0008;
const DACL_AUTO_INHERIT_REQUEST: u16 = 0x0100;
const DACL_AUTO_INHERITED: u16 = 0x0400;
const DACL_PROTECTED: u16 = 0x1000;
const SELF_RELATIVE: u16 = 0x8000;

fn error(reason: &str) -> Error {
    Error::not_writable("security descriptor", reason)
}

fn entry(kind: u8, flags: u8, contents: &[u8]) -> Result<Vec<u8>> {
    let size = u16::try_from(contents.len() + 4).map_err(|_| error("an entry is too long"))?;
    Ok([&[kind, flags], &size.to_le_bytes()[..], contents].concat())
}

fn descriptor(control: u16, owner: Option<&Sid>, group: Option<&Sid>, entries: &[Vec<u8>]) -> Result<Vec<u8>> {
    const HEADER: usize = 20;

    let too_long = |_| error("the list is too long");
    let list = entries.concat();
    let (owner, group) = (owner.map(Sid::to_bytes), group.map(Sid::to_bytes));
    let mut parts = Vec::new();
    let mut place = |part: &[u8]| {
        let offset = u32::try_from(HEADER + parts.len()).unwrap_or(0);
        parts.extend_from_slice(part);
        offset.to_le_bytes()
    };
    let owner_at = owner.map_or([0; 4], |sid| place(&sid));
    let group_at = group.map_or([0; 4], |sid| place(&sid));
    // Revision 4 is that of a list with entries for objects.
    let mut acl = vec![4, 0];
    acl.extend(u16::try_from(list.len() + 8).map_err(too_long)?.to_le_bytes());
    acl.extend(u16::try_from(entries.len()).map_err(too_long)?.to_le_bytes());
    acl.extend([0, 0]);
    acl.extend(list);
    let list_at = place(&acl);
    let [low, high] = (control | DACL_PRESENT | SELF_RELATIVE).to_le_bytes();
    Ok([&[1, 0, low, high], &owner_at[..], &group_at, &[0; 4], &list_at, &parts].concat())
}

/// The descriptor of a policy with other permissions for one account. All other entries stay as they are, byte by byte.
pub(crate) fn set_permission(
    from: &[u8],
    account: &Sid,
    permission: Option<(PermissionLevel, bool)>,
) -> Result<Vec<u8>> {
    let malformed = || Error::malformed("security descriptor", "it cannot be read");
    let (Some(list), owner) = acl(from).ok_or_else(malformed)? else {
        return Err(error("there is no list, and everybody may do everything"));
    };
    let mut entries = Vec::new();
    // After the entries that deny, and before those from above.
    let mut at = 0;
    for item in list {
        let item = item.ok_or_else(malformed)?;
        if let Some(form) = item.form {
            let body = item.body(form).ok_or_else(malformed)?;
            if body.sid == *account && item.flags & INHERITED == 0 {
                continue;
            }
        }
        entries.push(entry(item.kind, item.flags, item.contents)?);
        if item.flags & INHERITED == 0 && item.form.is_some_and(|form| !form.is_grant) {
            at = entries.len();
        }
    }
    let sid = account.to_bytes();
    let new = match permission {
        None => Vec::new(),
        Some((PermissionLevel::None, _)) => return Err(error("a level that cannot even read")),
        Some((level, applies)) => {
            let mask: u32 = match level {
                PermissionLevel::Full => 0x000F_00FF,
                PermissionLevel::Edit => 0x0002_00B7,
                PermissionLevel::Read | PermissionLevel::None => 0x0002_0094,
            };
            let mut new = vec![entry(0, TO_CONTAINERS, &[&mask.to_le_bytes()[..], &sid].concat())?];
            if applies {
                let apply = [
                    &0x100_u32.to_le_bytes()[..],
                    &1_u32.to_le_bytes(),
                    &APPLY_GROUP_POLICY.to_le_bytes(),
                    &sid,
                ];
                new.push(entry(5, TO_CONTAINERS, &apply.concat())?);
            }
            new
        }
    };
    entries.splice(at..at, new);
    let control = u16::from_le_bytes([from.get(2).copied().unwrap_or(0), from.get(3).copied().unwrap_or(0)]);
    let kept = control & (DACL_DEFAULTED | DACL_AUTO_INHERITED | DACL_PROTECTED);
    descriptor(kept, owner.as_ref(), group(from).as_ref(), &entries)
}

/// The access list of a backup with other accounts, for a policy that has the descriptor `now`, or for a new one. The directory
/// gives a new one its owner, and the entries from above.
pub(crate) fn with_accounts(
    backup: &[u8],
    now: Option<&[u8]>,
    mut map: impl FnMut(&Sid) -> Result<Sid>,
) -> Result<Vec<u8>> {
    let malformed = || Error::malformed("security descriptor", "it cannot be read");
    let list = |descriptor| match acl(descriptor).ok_or_else(malformed)? {
        (Some(list), owner) => Ok((list, owner)),
        (None, _) => Err(error("there is no list, and everybody may do everything")),
    };
    let control = u16::from_le_bytes([backup.get(2).copied().unwrap_or(0), backup.get(3).copied().unwrap_or(0)]);
    let is_protected = control & DACL_PROTECTED != 0;
    let mut entries = Vec::new();
    for item in list(backup)?.0 {
        let item = item.ok_or_else(malformed)?;
        if item.flags & INHERITED != 0 && !is_protected {
            continue;
        }
        let contents = match item.form {
            None => item.contents.to_vec(),
            Some(form) => {
                let body = item.body(form).ok_or_else(malformed)?;
                let mut at = 4;
                if form.has_object {
                    let objects = item.contents.get(4).copied().unwrap_or(0) & 3;
                    at += 4 + 16 * usize::try_from(objects.count_ones()).unwrap_or(0);
                }
                let before = item.contents.get(..at).ok_or_else(malformed)?;
                let after = item
                    .contents
                    .get(at + body.sid.to_bytes().len()..)
                    .ok_or_else(malformed)?;
                [before, &map(&body.sid)?.to_bytes(), after].concat()
            }
        };
        entries.push(entry(item.kind, item.flags, &contents)?);
    }
    let Some(now) = now else {
        return descriptor(control & DACL_PROTECTED, None, None, &entries);
    };
    let (list, owner) = list(now)?;
    if !is_protected {
        for item in list {
            let item = item.ok_or_else(malformed)?;
            if item.flags & INHERITED != 0 {
                entries.push(entry(item.kind, item.flags, item.contents)?);
            }
        }
    }
    let kept = control & (DACL_PROTECTED | DACL_AUTO_INHERITED);
    descriptor(kept, owner.as_ref(), group(now).as_ref(), &entries)
}

/// What the access list of the policy in the directory is for in SYSVOL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SysvolItem {
    /// The folder of the policy.
    Root,
    /// A folder in it.
    Folder,
    File,
}

/// The descriptor for the folder of a policy, or for something in it, that goes with the one of its object: who may read, change
/// or delete the object may do the same with the files. It has only an access list.
pub fn sysvol_descriptor(policy: &[u8], item: SysvolItem) -> Result<Vec<u8>> {
    let malformed = || Error::malformed("security descriptor", "it cannot be read");
    let (Some(list), _) = acl(policy).ok_or_else(malformed)? else {
        return Err(error("there is no list, and everybody may do everything"));
    };
    // "Pre-Windows 2000 Compatible Access" is for old programs that read the directory, and "Creator Owner" is nobody yet.
    let old_programs: Sid = "S-1-5-32-554".parse()?;
    let creator: Sid = "S-1-3-0".parse()?;
    let mut entries = Vec::new();
    for item_of_policy in list {
        let source = item_of_policy.ok_or_else(malformed)?;
        let Some(form) = source.form else { continue };
        // Entries for one right or property say nothing about files.
        if form.has_object || form.has_condition {
            continue;
        }
        let body = source.body(form).ok_or_else(malformed)?;
        let is_creator = body.sid == creator;
        let mask = file_mask(body.mask);
        if body.sid == old_programs || mask == 0 {
            continue;
        }
        let mut flags = match item {
            SysvolItem::File if is_creator => continue,
            SysvolItem::File => INHERITED,
            SysvolItem::Folder => TO_FILES | TO_CONTAINERS | INHERITED,
            SysvolItem::Root => TO_FILES | TO_CONTAINERS,
        };
        // One that is only for what is below the object is only for what is below the folder.
        if is_creator || (item == SysvolItem::Root && source.flags & INHERIT_ONLY != 0) {
            flags |= INHERIT_ONLY;
        }
        let kind = u8::from(!form.is_grant);
        entries.push(entry(
            kind,
            flags,
            &[&mask.to_le_bytes()[..], &body.sid.to_bytes()].concat(),
        )?);
    }
    let control = match item {
        SysvolItem::Root => DACL_PROTECTED,
        SysvolItem::Folder | SysvolItem::File => DACL_AUTO_INHERIT_REQUEST | DACL_AUTO_INHERITED,
    };
    descriptor(control, None, None, &entries)
}

/// Whether two descriptors say the same. The directory may write one in another way than it got it.
pub fn is_same_security(a: &[u8], b: &[u8]) -> bool {
    a == b || matches!((Permissions::parse(a), Permissions::parse(b)), (Ok(a), Ok(b)) if a.is_same_as(&b))
}

/// Whether the folder of a policy gives the same accounts the same rights as [`sysvol_descriptor`]. An interrupted change of
/// permissions, or another tool, makes them differ.
pub fn is_sysvol_in_step(policy: &[u8], folder: &[u8]) -> Result<bool> {
    let rights = |descriptor: &[u8]| -> Result<BTreeMap<(String, bool, bool), u32>> {
        let mut rights = BTreeMap::new();
        for entry in Permissions::parse(descriptor)?.entries {
            // Whoever may read or change a file may also wait for it, which some lists do not say.
            let mask = entry.mask & !0x0010_0000;
            *rights
                .entry((entry.sid.to_string(), entry.is_allow, entry.is_inherit_only))
                .or_insert(0) |= mask;
        }
        Ok(rights)
    };
    Ok(rights(&sysvol_descriptor(policy, SysvolItem::Root)?)? == rights(folder)?)
}

/// The rights on a file for those on an object.
const fn file_mask(mask: u32) -> u32 {
    const CREATE_CHILD: u32 = 0x01;
    const DELETE_CHILD: u32 = 0x02;
    const LIST_AND_READ: u32 = 0x14;
    const WRITE_PROPERTY: u32 = 0x20;
    const STANDARD: u32 = 0x000F_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;

    let mut file = mask & STANDARD;
    if mask & LIST_AND_READ == LIST_AND_READ || mask & GENERIC_READ != 0 {
        // Read, with the attributes, and execute.
        file |= 0x0010_00A9;
    }
    if mask & WRITE_PROPERTY != 0 {
        file |= 0x0010_0116;
    }
    if mask & CREATE_CHILD != 0 {
        file |= 0x06;
    }
    if mask & DELETE_CHILD != 0 {
        file |= 0x40;
    }
    if mask & GENERIC_ALL != 0 {
        file |= 0x001F_01FF;
    }
    file
}

impl Sid {
    /// The bytes, as in the attribute `objectSid`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![1, u8::try_from(self.parts.len()).unwrap_or(u8::MAX)];
        bytes.extend(self.authority.to_be_bytes().into_iter().skip(2));
        bytes.extend(self.parts.iter().flat_map(|part| part.to_le_bytes()));
        bytes
    }

    /// Whether the computers of a domain are in this group: everybody, those who have logged in, or "Domain Computers".
    pub(crate) fn has_all_computers(&self) -> bool {
        match (self.authority, self.parts.as_slice()) {
            (1, [0]) | (5, [11]) => true,
            (5, [21, _, _, _, last]) => *last == 515,
            _ => false,
        }
    }
}

impl Guid {
    /// The bytes that a security descriptor has.
    pub const fn to_le_bytes(self) -> [u8; 16] {
        // The same exchange of bytes goes both ways.
        Self::from_le_bytes(self.to_bytes()).to_bytes()
    }
}
