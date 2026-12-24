use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use crate::{Error, Guid, Result};

/// The security identifier of an account or a group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sid {
    pub(crate) authority: u64,
    pub(crate) parts: Vec<u32>,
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

pub(crate) const APPLY_GROUP_POLICY: Guid = Guid::new(0xEDACFD8F_FFB3_11D1_B41D_00A0C968F939);

/// Checks the access list of a security descriptor for an account with these SIDs: its own, those of its groups, and those
/// that everybody has, such as `S-1-1-0` and `S-1-5-11`.
pub fn check_access(descriptor: &[u8], sids: &HashSet<Sid>, right: Right) -> Access {
    evaluate(descriptor, sids, right).unwrap_or(Access::NotEvaluated)
}

/// `None` for a descriptor that cannot be read.
fn evaluate(descriptor: &[u8], sids: &HashSet<Sid>, right: Right) -> Option<Access> {
    const INHERIT_ONLY: u8 = 0x08;

    let (Some(list), _) = acl(descriptor)? else {
        // Without a list, everybody may do everything.
        return Some(Access::Granted);
    };
    // Entries that cannot be evaluated: one that may grant, and one that may deny.
    let (mut may_grant, mut may_deny) = (false, false);
    for entry in list {
        let entry = entry?;
        if entry.flags & INHERIT_ONLY != 0 {
            continue;
        }
        let Some(form) = entry.form else {
            if !entry.is_audit() {
                (may_grant, may_deny) = (true, true);
            }
            continue;
        };
        let body = entry.body(form)?;
        if !body.is_for(right) || !sids.contains(&body.sid) {
            continue;
        }
        match (form.is_grant, form.has_condition) {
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

/// What the type of an entry says.
#[derive(Clone, Copy)]
pub(crate) struct Form {
    pub(crate) is_grant: bool,
    pub(crate) has_object: bool,
    pub(crate) has_condition: bool,
}

/// An entry of an access list.
pub(crate) struct Entry<'a> {
    pub(crate) kind: u8,
    pub(crate) flags: u8,
    /// `None` for one that neither grants nor denies, or is not known.
    pub(crate) form: Option<Form>,
    /// From the access mask on.
    pub(crate) contents: &'a [u8],
}

pub(crate) struct Body {
    pub(crate) mask: u32,
    pub(crate) object: Option<Guid>,
    pub(crate) sid: Sid,
}

impl Entry<'_> {
    /// Whether it only audits, and decides nothing.
    pub(crate) const fn is_audit(&self) -> bool {
        matches!(self.kind, 0x02 | 0x07 | 0x0D | 0x0F)
    }

    pub(crate) fn body(&self, form: Form) -> Option<Body> {
        let mask = u32::from_le_bytes(*self.contents.first_chunk()?);
        let mut rest = self.contents.get(4..)?;
        let mut object = None;
        if form.has_object {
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
        let sid = Sid::from_bytes(rest)?;
        Some(Body { mask, object, sid })
    }
}

impl Body {
    fn is_for(&self, right: Right) -> bool {
        const READ_PROPERTY: u32 = 0x10;
        const CONTROL_ACCESS: u32 = 0x100;
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_ALL: u32 = 0x1000_0000;

        match right {
            // One for a property or a set of them does not make the policy readable.
            Right::Read => self.mask & (READ_PROPERTY | GENERIC_READ | GENERIC_ALL) != 0 && self.object.is_none(),
            Right::Apply => {
                self.mask & (CONTROL_ACCESS | GENERIC_ALL) != 0
                    && self.object.is_none_or(|object| object == APPLY_GROUP_POLICY)
            }
        }
    }
}

/// The entries of an access list. One that cannot be read is `None`, and the last.
pub(crate) struct Entries<'a> {
    bytes: &'a [u8],
    left: u16,
}

impl<'a> Iterator for Entries<'a> {
    type Item = Option<Entry<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        let entry = self.read();
        if entry.is_none() {
            self.left = 0;
        }
        Some(entry)
    }
}

impl<'a> Entries<'a> {
    fn read(&mut self) -> Option<Entry<'a>> {
        let [kind, flags, size @ ..] = *self.bytes.first_chunk::<4>()?;
        let (entry, rest) = self.bytes.split_at_checked(usize::from(u16::from_le_bytes(size)))?;
        self.bytes = rest;
        let form = |is_grant, has_object, has_condition| {
            Some(Form {
                is_grant,
                has_object,
                has_condition,
            })
        };
        Some(Entry {
            kind,
            flags,
            form: match kind {
                0x00 => form(true, false, false),
                0x01 => form(false, false, false),
                0x05 => form(true, true, false),
                0x06 => form(false, true, false),
                0x09 => form(true, false, true),
                0x0A => form(false, false, true),
                0x0B => form(true, true, true),
                0x0C => form(false, true, true),
                _ => None,
            },
            contents: entry.get(4..)?,
        })
    }
}

/// The access list of a self-relative security descriptor, if it has one, and its owner.
pub(crate) fn acl(descriptor: &[u8]) -> Option<(Option<Entries<'_>>, Option<Sid>)> {
    const DACL_PRESENT: u16 = 0x0004;
    const SELF_RELATIVE: u16 = 0x8000;

    let header = descriptor.first_chunk::<20>()?;
    let control = u16::from_le_bytes(*header.chunk_at(2)?);
    if header.first() != Some(&1) || control & SELF_RELATIVE == 0 {
        return None;
    }
    let part = |at| {
        let offset = usize::try_from(u32::from_le_bytes(*header.chunk_at(at)?)).ok()?;
        Some((offset != 0).then_some(offset))
    };
    let owner = match part(4)? {
        Some(offset) => Some(Sid::from_bytes(descriptor.get(offset..)?)?),
        None => None,
    };
    let list = match part(16)? {
        Some(offset) if control & DACL_PRESENT != 0 => {
            let list = descriptor.get(offset..)?;
            let size = usize::from(u16::from_le_bytes(*list.chunk_at(2)?));
            Some(Entries {
                bytes: list.get(8..size)?,
                left: u16::from_le_bytes(*list.chunk_at(4)?),
            })
        }
        _ => None,
    };
    Some((list, owner))
}

/// The group of a self-relative security descriptor.
pub(crate) fn group(descriptor: &[u8]) -> Option<Sid> {
    let offset = u32::from_le_bytes(*descriptor.chunk_at(8)?);
    let offset = usize::try_from(offset).ok().filter(|offset| *offset != 0)?;
    Sid::from_bytes(descriptor.get(offset..)?)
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
