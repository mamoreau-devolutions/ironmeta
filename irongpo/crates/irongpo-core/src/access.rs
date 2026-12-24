use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use crate::{Error, Guid, Result};

/// The security identifier of an account or a group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sid {
    authority: u64,
    parts: Vec<u32>,
}

impl Sid {
    /// Reads one from the start of `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let [1, count, a, b, c, d, e, f, rest @ ..] = bytes else {
            return None;
        };
        let (parts, _) = rest.get(..4 * usize::from(*count))?.as_chunks::<4>();
        if parts.len() > 15 {
            return None;
        }
        Some(Self {
            authority: u64::from_be_bytes([0, 0, *a, *b, *c, *d, *e, *f]),
            parts: parts.iter().map(|part| u32::from_le_bytes(*part)).collect(),
        })
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S-1-{}", self.authority)?;
        self.parts.iter().try_for_each(|part| write!(f, "-{part}"))
    }
}

impl FromStr for Sid {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let error = || Error::malformed("SID", format!("{text:?}"));
        let mut numbers = text.strip_prefix("S-1-").ok_or_else(error)?.split('-');
        let authority: u64 = numbers.next().and_then(|n| n.parse().ok()).ok_or_else(error)?;
        let parts: Vec<u32> = numbers
            .map(str::parse)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| error())?;
        if parts.len() > 15 || authority >> 48 != 0 {
            return Err(error());
        }
        Ok(Self { authority, parts })
    }
}

/// What an account needs to get a policy. It needs both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Right {
    /// To read the attributes of the policy.
    Read,
    /// The extended right "Apply Group Policy".
    Apply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    Granted,
    /// An entry denies it to the account or to one of its groups.
    Denied,
    /// No entry grants it.
    NotGranted,
    /// An entry that decides has a condition, which only a domain controller can evaluate, or cannot be read.
    NotEvaluated,
}

const APPLY_GROUP_POLICY: Guid = Guid::new(0xEDACFD8F_FFB3_11D1_B41D_00A0C968F939);

/// Checks the access list of a security descriptor for an account with these SIDs: its own, those of its groups, and those
/// that everybody has, such as `S-1-1-0` and `S-1-5-11`.
pub fn check_access(descriptor: &[u8], sids: &HashSet<Sid>, right: Right) -> Access {
    evaluate(descriptor, sids, right).unwrap_or(Access::NotEvaluated)
}

/// `None` for a descriptor that cannot be read.
fn evaluate(descriptor: &[u8], sids: &HashSet<Sid>, right: Right) -> Option<Access> {
    const DACL_PRESENT: u16 = 0x0004;
    const SELF_RELATIVE: u16 = 0x8000;
    const INHERIT_ONLY: u8 = 0x08;

    let [1, _, control @ ..] = descriptor.get(..20)? else {
        return None;
    };
    let control = u16::from_le_bytes(*control.first_chunk()?);
    if control & SELF_RELATIVE == 0 {
        return None;
    }
    let offset = usize::try_from(u32::from_le_bytes(*descriptor.chunk_at(16)?)).ok()?;
    if control & DACL_PRESENT == 0 || offset == 0 {
        // Without a list, everybody may do everything.
        return Some(Access::Granted);
    }
    let list = descriptor.get(offset..)?;
    let size = usize::from(u16::from_le_bytes(*list.chunk_at(2)?));
    let count = u16::from_le_bytes(*list.chunk_at(4)?);
    let mut entries = list.get(8..size)?;

    // Entries that cannot be evaluated: one that may grant, and one that may deny.
    let (mut may_grant, mut may_deny) = (false, false);
    for _ in 0..count {
        let [kind, flags, size @ ..] = entries.get(..4)? else {
            return None;
        };
        let size = usize::from(u16::from_le_bytes(*size.first_chunk()?));
        let (entry, rest) = entries.split_at_checked(size)?;
        entries = rest;
        if flags & INHERIT_ONLY != 0 {
            continue;
        }
        let (is_grant, has_object, has_condition) = match kind {
            0x00 => (true, false, false),
            0x01 => (false, false, false),
            0x05 => (true, true, false),
            0x06 => (false, true, false),
            0x09 => (true, false, true),
            0x0A => (false, false, true),
            0x0B => (true, true, true),
            0x0C => (false, true, true),
            // They audit, and decide nothing.
            0x02 | 0x07 | 0x0D | 0x0F => continue,
            _ => {
                (may_grant, may_deny) = (true, true);
                continue;
            }
        };
        if !matches(entry.get(4..)?, has_object, sids, right)? {
            continue;
        }
        match (is_grant, has_condition) {
            (true, true) => may_grant = true,
            (false, true) => may_deny = true,
            (true, false) if may_deny => return Some(Access::NotEvaluated),
            (true, false) => return Some(Access::Granted),
            (false, false) if may_grant => return Some(Access::NotEvaluated),
            (false, false) => return Some(Access::Denied),
        }
    }
    Some(if may_grant {
        Access::NotEvaluated
    } else {
        Access::NotGranted
    })
}

/// Whether an entry is about this right and one of these SIDs. It starts at its access mask.
fn matches(entry: &[u8], has_object: bool, sids: &HashSet<Sid>, right: Right) -> Option<bool> {
    const READ_PROPERTY: u32 = 0x10;
    const CONTROL_ACCESS: u32 = 0x100;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;

    let mask = u32::from_le_bytes(*entry.first_chunk()?);
    let mut rest = entry.get(4..)?;
    let mut object = None;
    if has_object {
        let flags = u32::from_le_bytes(*rest.first_chunk()?);
        rest = rest.get(4..)?;
        if flags & 1 != 0 {
            object = Some(Guid::from_le_bytes(*rest.first_chunk()?));
            rest = rest.get(16..)?;
        }
        if flags & 2 != 0 {
            rest = rest.get(16..)?;
        }
    }
    let is_right = match right {
        // One for a property or a set of them does not make the policy readable.
        Right::Read => mask & (READ_PROPERTY | GENERIC_READ | GENERIC_ALL) != 0 && object.is_none(),
        Right::Apply => {
            mask & (CONTROL_ACCESS | GENERIC_ALL) != 0 && object.is_none_or(|object| object == APPLY_GROUP_POLICY)
        }
    };
    Some(is_right && sids.contains(&Sid::from_bytes(rest)?))
}

trait Chunk {
    /// `N` bytes at an offset.
    fn chunk_at<const N: usize>(&self, offset: usize) -> Option<&[u8; N]>;
}

impl Chunk for [u8] {
    fn chunk_at<const N: usize>(&self, offset: usize) -> Option<&[u8; N]> {
        self.get(offset..)?.first_chunk()
    }
}
