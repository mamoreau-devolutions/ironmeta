//! Who may administer a CA.

use core::ops::BitOr;

use ironmsrpc_ndr::RpcSid;

/// Rights on a CA (3.1.1.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CaRights(pub u32);

impl CaRights {
    /// "Manage CA": its settings, its templates and its CRLs.
    pub const ADMINISTRATOR: Self = Self(0x1);
    /// "Issue and Manage Certificates": approve, deny and revoke.
    pub const OFFICER: Self = Self(0x2);
    pub const AUDITOR: Self = Self(0x4);
    /// Backs up and restores.
    pub const OPERATOR: Self = Self(0x8);
    /// Reads the database.
    pub const READ: Self = Self(0x100);
    /// Asks for certificates.
    pub const ENROLL: Self = Self(0x200);

    pub const fn contains(self, rights: Self) -> bool {
        self.0 & rights.0 == rights.0
    }
}

impl BitOr for CaRights {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// An entry that allows or denies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaAce {
    pub sid: RpcSid,
    pub allowed: bool,
    pub rights: CaRights,
}

/// The permissions of a CA, from its security descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaPermissions {
    /// In their order: the first about a right and an account decides. `None` without a DACL, which lets everyone do
    /// everything.
    pub entries: Option<Vec<CaAce>>,
    /// Whether there are also entries that deny something under a condition or for an object, which are not in `entries`.
    /// A CA should have none.
    pub is_uncertain: bool,
}

impl CaPermissions {
    /// Reads a self-relative security descriptor. `None` when it is malformed.
    pub fn from_security_descriptor(descriptor: &[u8]) -> Option<Self> {
        const INHERIT_ONLY: u8 = 0x08;
        let Some(aces) = dacl(descriptor)? else {
            return Some(Self {
                entries: None,
                is_uncertain: false,
            });
        };
        let mut entries = Vec::new();
        let mut is_uncertain = false;
        for ace in aces {
            if ace.flags & INHERIT_ONLY != 0 {
                continue;
            }
            let allowed = match ace.kind {
                0 => true,
                1 => false,
                // ACCESS_DENIED_OBJECT_ACE, ACCESS_DENIED_CALLBACK_ACE and ACCESS_DENIED_CALLBACK_OBJECT_ACE
                6 | 10 | 12 => {
                    is_uncertain = true;
                    continue;
                }
                // Without the others, which allow or audit, nobody gets too many rights.
                _ => continue,
            };
            entries.push(CaAce {
                sid: RpcSid::from_bytes(ace.body)?,
                allowed,
                rights: CaRights(ace.mask),
            });
        }
        Some(Self {
            entries: Some(entries),
            is_uncertain,
        })
    }

    /// What an account may do: `sids` are its own and those of its groups, `S-1-1-0` and `S-1-5-11` among them.
    ///
    /// `None` when it [is uncertain](Self::is_uncertain): the account may have fewer rights than the entries say.
    pub fn rights_of(&self, sids: &[RpcSid]) -> Option<CaRights> {
        if self.is_uncertain {
            return None;
        }
        let Some(entries) = &self.entries else {
            return Some(CaRights(u32::MAX));
        };
        let (mut allowed, mut denied) = (0, 0);
        for entry in entries.iter().filter(|entry| sids.contains(&entry.sid)) {
            if entry.allowed {
                allowed |= entry.rights.0 & !denied;
            } else {
                denied |= entry.rights.0 & !allowed;
            }
        }
        Some(CaRights(allowed))
    }
}

struct Ace<'a> {
    kind: u8,
    flags: u8,
    mask: u32,
    /// From the SID.
    body: &'a [u8],
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn offset_at(descriptor: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32_at(descriptor, at)?).ok()
}

/// The entries of the DACL; `Some(None)` without a DACL.
fn dacl(descriptor: &[u8]) -> Option<Option<Vec<Ace<'_>>>> {
    const DACL_PRESENT: u16 = 0x4;
    let offset = offset_at(descriptor, 16)?;
    if u16_at(descriptor, 2)? & DACL_PRESENT == 0 || offset == 0 {
        return Some(None);
    }
    let acl = descriptor.get(offset..)?;
    let mut left = acl.get(8..usize::from(u16_at(acl, 2)?))?;
    let mut aces = Vec::new();
    for _ in 0..u16_at(acl, 4)? {
        let [kind, flags, size0, size1] = *left.first_chunk()?;
        let (ace, rest) = left.split_at_checked(usize::from(u16::from_le_bytes([size0, size1])))?;
        aces.push(Ace {
            kind,
            flags,
            mask: u32_at(ace, 4)?,
            body: ace.get(8..)?,
        });
        left = rest;
    }
    Some(Some(aces))
}

/// The length of the self-relative security descriptor at the start of `bytes`.
fn descriptor_length(bytes: &[u8]) -> Option<usize> {
    let mut length = 20;
    for (field, is_sid) in [(4, true), (8, true), (12, false), (16, false)] {
        let offset = offset_at(bytes, field)?;
        if offset != 0 {
            let part = bytes.get(offset..)?;
            let size = if is_sid {
                8 + usize::from(*part.get(1)?) * 4
            } else {
                usize::from(u16_at(part, 2)?)
            };
            length = length.max(offset.checked_add(size)?);
        }
    }
    (length <= bytes.len()).then_some(length)
}

/// What an officer or an enrollment agent may do, for whom and with which template (2.2.1.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictedAce {
    /// The officer or the agent.
    pub sid: RpcSid,
    pub allowed: bool,
    /// The accounts and groups whose requests it is about.
    pub subjects: Vec<RpcSid>,
    /// The `cn` of a template, or its object identifier. `None` for all of them.
    pub template: Option<String>,
}

/// The limits of the officers and of the enrollment agents of a CA.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OfficerRights {
    /// `None` when officers are not limited.
    pub officers: Option<Vec<RestrictedAce>>,
    /// `None` when enrollment agents are not limited.
    pub enrollment_agents: Option<Vec<RestrictedAce>>,
}

impl OfficerRights {
    /// Reads the answer of `GetOfficerRights`. `None` when it is malformed.
    pub fn read(enabled: bool, bytes: &[u8]) -> Option<Self> {
        let mut left = bytes;
        let mut take = || {
            let (descriptor, rest) = left.split_at_checked(descriptor_length(left)?)?;
            left = rest;
            restricted(descriptor)
        };
        let officers = if enabled { Some(take()?) } else { None };
        // Older servers do not know the limits of agents, and end here.
        let Some((flag, rest)) = left.split_first_chunk() else {
            return left.is_empty().then_some(Self {
                officers,
                enrollment_agents: None,
            });
        };
        let enrollment_agents = if u32::from_le_bytes(*flag) != 0 {
            Some(restricted(rest.get(..descriptor_length(rest)?)?)?)
        } else {
            None
        };
        Some(Self {
            officers,
            enrollment_agents,
        })
    }
}

fn restricted(descriptor: &[u8]) -> Option<Vec<RestrictedAce>> {
    let mut entries = Vec::new();
    for ace in dacl(descriptor)?.unwrap_or_default() {
        let allowed = match ace.kind {
            // ACCESS_ALLOWED_CALLBACK_ACE and ACCESS_DENIED_CALLBACK_ACE
            9 => true,
            10 => false,
            _ => continue,
        };
        let (sid, mut left) = take_sid(ace.body)?;
        let count = u32_at(left, 0)?;
        left = left.get(4..)?;
        let mut subjects = Vec::new();
        for _ in 0..count {
            let (subject, rest) = take_sid(left)?;
            subjects.push(subject);
            left = rest;
        }
        let units = left.as_chunks::<2>().0.iter().map(|unit| u16::from_le_bytes(*unit));
        let units: Vec<_> = units.take_while(|unit| *unit != 0).collect();
        entries.push(RestrictedAce {
            sid,
            allowed,
            subjects,
            template: (!units.is_empty()).then(|| String::from_utf16_lossy(&units)),
        });
    }
    Some(entries)
}

fn take_sid(bytes: &[u8]) -> Option<(RpcSid, &[u8])> {
    let (sid, rest) = bytes.split_at_checked(8 + usize::from(*bytes.get(1)?) * 4)?;
    Some((RpcSid::from_bytes(sid)?, rest))
}
