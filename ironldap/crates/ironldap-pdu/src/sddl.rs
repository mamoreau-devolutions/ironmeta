//! The SDDL text of security descriptors and SIDs ([MS-DTYP] 2.5.1), as Windows writes them: for reading the
//! `nTSecurityDescriptor` a domain controller returns.
//!
//! [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/

use crate::ad::{guid_string, sid_string};

/// The SDDL aliases of well-known SIDs that do not depend on a domain ([MS-DTYP] 2.5.1.1).
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
const SID_ALIASES: &[(&str, &str)] = &[
    ("S-1-1-0", "WD"),
    ("S-1-3-0", "CO"),
    ("S-1-3-1", "CG"),
    ("S-1-3-4", "OW"),
    ("S-1-5-2", "NU"),
    ("S-1-5-4", "IU"),
    ("S-1-5-6", "SU"),
    ("S-1-5-7", "AN"),
    ("S-1-5-9", "ED"),
    ("S-1-5-10", "PS"),
    ("S-1-5-11", "AU"),
    ("S-1-5-12", "RC"),
    ("S-1-5-18", "SY"),
    ("S-1-5-19", "LS"),
    ("S-1-5-20", "NS"),
    ("S-1-5-32-544", "BA"),
    ("S-1-5-32-545", "BU"),
    ("S-1-5-32-546", "BG"),
    ("S-1-5-32-547", "PU"),
    ("S-1-5-32-548", "AO"),
    ("S-1-5-32-549", "SO"),
    ("S-1-5-32-550", "PO"),
    ("S-1-5-32-551", "BO"),
    ("S-1-5-32-552", "RE"),
    ("S-1-5-32-554", "RU"),
    ("S-1-5-32-555", "RD"),
    ("S-1-5-32-556", "NO"),
    ("S-1-5-32-558", "MU"),
    ("S-1-5-32-559", "LU"),
    ("S-1-5-32-568", "IS"),
    ("S-1-5-32-569", "CY"),
    ("S-1-5-32-573", "ER"),
    ("S-1-5-32-574", "CD"),
    ("S-1-5-32-575", "RA"),
    ("S-1-5-32-576", "ES"),
    ("S-1-5-32-577", "MS"),
    ("S-1-5-32-578", "HA"),
    ("S-1-5-32-579", "AA"),
    ("S-1-5-32-580", "RM"),
    ("S-1-5-33", "WR"),
    ("S-1-5-80-0", "SS"),
    ("S-1-5-84-0-0-0-0-0", "UD"),
    ("S-1-15-2-1", "AC"),
    ("S-1-16-4096", "LW"),
    ("S-1-16-8192", "ME"),
    ("S-1-16-8448", "MP"),
    ("S-1-16-12288", "HI"),
    ("S-1-16-16384", "SI"),
];

/// The access rights letters of directory objects ([MS-DTYP] 2.5.1.1, [MS-ADTS] 5.1.3.2), in the order Windows
/// writes them.
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
const RIGHTS: &[(u32, &str)] = &[
    (0x8000_0000, "GR"),
    (0x4000_0000, "GW"),
    (0x2000_0000, "GX"),
    (0x1000_0000, "GA"),
    (0x0000_0001, "CC"),
    (0x0000_0002, "DC"),
    (0x0000_0004, "LC"),
    (0x0000_0008, "SW"),
    (0x0000_0010, "RP"),
    (0x0000_0020, "WP"),
    (0x0000_0040, "DT"),
    (0x0000_0080, "LO"),
    (0x0000_0100, "CR"),
    (0x0001_0000, "SD"),
    (0x0002_0000, "RC"),
    (0x0004_0000, "WD"),
    (0x0008_0000, "WO"),
];

/// The rights of a mandatory label ACE.
const LABEL_RIGHTS: &[(u32, &str)] = &[(0x1, "NW"), (0x2, "NR"), (0x4, "NX")];

/// The ACE flags, in the order Windows writes them.
const ACE_FLAGS: &[(u8, &str)] = &[
    (0x01, "OI"),
    (0x02, "CI"),
    (0x04, "NP"),
    (0x08, "IO"),
    (0x10, "ID"),
    (0x40, "SA"),
    (0x80, "FA"),
];

/// The SDDL of a SID: its alias when it has one, such as `BA`, else its `S-1-…` string; `None` when the bytes
/// are not a SID.
pub fn sid(sid: &[u8]) -> Option<String> {
    let text = sid_string(sid)?;
    Some(match SID_ALIASES.iter().find(|(s, _)| *s == text) {
        Some((_, alias)) => (*alias).to_owned(),
        None => text,
    })
}

/// The SDDL of a self-relative `SECURITY_DESCRIPTOR` ([MS-DTYP] 2.4.6), such as
/// `O:DAG:DAD:AI(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;SY)…`; `None` when it is malformed or holds an ACE SDDL cannot
/// write (a callback ACE's condition, an unknown type).
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
pub fn security_descriptor(descriptor: &[u8]) -> Option<String> {
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_SACL_PRESENT: u16 = 0x0010;
    const SE_SELF_RELATIVE: u16 = 0x8000;
    const HEADER_LEN: usize = 20;
    descriptor.get(..HEADER_LEN)?;
    let u32_at = |at: usize| -> Option<usize> {
        let bytes: [u8; 4] = descriptor.get(at..at + 4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(bytes)).ok()
    };
    let control = u16::from_le_bytes(descriptor.get(2..4)?.try_into().ok()?);
    if control & SE_SELF_RELATIVE == 0 {
        return None;
    }
    let sid_at = |at: usize| -> Option<String> { sid(descriptor.get(at..)?.get(..sid_length(descriptor, at)?)?) };

    let mut text = String::new();
    for (prefix, at) in [("O:", 4), ("G:", 8)] {
        let offset = u32_at(at)?;
        if offset != 0 {
            text.push_str(prefix);
            text.push_str(&sid_at(offset)?);
        }
    }
    // The DACL, then the SACL: the present bit, the protected, auto-inherited and auto-inherit-request bits.
    for (prefix, at, present, protected, inherited, request) in [
        ("D:", 16, SE_DACL_PRESENT, 0x1000, 0x0400, 0x0100),
        ("S:", 12, SE_SACL_PRESENT, 0x2000, 0x0800, 0x0200),
    ] {
        if control & present == 0 {
            continue;
        }
        text.push_str(prefix);
        for (bit, flag) in [(protected, "P"), (inherited, "AI"), (request, "AR")] {
            if control & bit != 0 {
                text.push_str(flag);
            }
        }
        let offset = u32_at(at)?;
        if offset == 0 {
            text.push_str("NO_ACCESS_CONTROL");
            continue;
        }
        text.push_str(&acl(descriptor.get(offset..)?)?);
    }
    Some(text)
}

/// A SID's length, from its `SubAuthorityCount`.
fn sid_length(bytes: &[u8], at: usize) -> Option<usize> {
    Some(8 + 4 * usize::from(*bytes.get(at.checked_add(1)?)?))
}

/// The ACEs of an ACL, each in parentheses.
fn acl(acl: &[u8]) -> Option<String> {
    let size = usize::from(u16::from_le_bytes(acl.get(2..4)?.try_into().ok()?));
    let count = u16::from_le_bytes(acl.get(4..6)?.try_into().ok()?);
    let mut at = 8;
    let acl = acl.get(..size).filter(|acl| acl.len() >= at)?;
    let mut text = String::new();
    for _ in 0..count {
        let header = acl.get(at..at + 4)?;
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let ace = acl.get(at..at.checked_add(length)?)?;
        text.push('(');
        text.push_str(&ace_text(ace)?);
        text.push(')');
        at += length;
    }
    Some(text)
}

/// One ACE: `type;flags;rights;object;inherited object;sid`.
fn ace_text(ace: &[u8]) -> Option<String> {
    let (kind, flags) = (*ace.first()?, *ace.get(1)?);
    let mask = u32::from_le_bytes(ace.get(4..8)?.try_into().ok()?);
    let (name, object) = match kind {
        0x00 => ("A", false),
        0x01 => ("D", false),
        0x02 => ("AU", false),
        0x03 => ("AL", false),
        0x05 => ("OA", true),
        0x06 => ("OD", true),
        0x07 => ("OU", true),
        0x08 => ("OL", true),
        0x11 => ("ML", false),
        _ => return None,
    };
    let mut at = 8;
    let (mut object_type, mut inherited_type) = (String::new(), String::new());
    if object {
        let present = u32::from_le_bytes(ace.get(8..12)?.try_into().ok()?);
        at = 12;
        for (bit, out) in [(1, &mut object_type), (2, &mut inherited_type)] {
            if present & bit != 0 {
                *out = guid_string(ace.get(at..at + 16)?)?;
                at += 16;
            }
        }
    }
    let length = sid_length(ace, at)?;
    let trustee = sid(ace.get(at..at + length)?)?;

    let mut text = format!("{name};");
    for (bit, flag) in ACE_FLAGS {
        if flags & bit != 0 {
            text.push_str(flag);
        }
    }
    text.push(';');
    text.push_str(&rights(mask, if kind == 0x11 { LABEL_RIGHTS } else { RIGHTS }));
    text.push_str(&format!(";{object_type};{inherited_type};{trustee}"));
    Some(text)
}

/// The rights letters of a mask, or the mask in hexadecimal when a bit has no letter.
fn rights(mask: u32, letters: &[(u32, &str)]) -> String {
    let known = letters.iter().fold(0, |all, (bit, _)| all | bit);
    if mask & !known != 0 {
        return format!("0x{mask:x}");
    }
    letters
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, letter)| *letter)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(text.get(i..i + 2).unwrap(), 16).unwrap())
            .collect()
    }

    fn sid_bytes(text: &str) -> Vec<u8> {
        let parts: Vec<u64> = text
            .strip_prefix("S-")
            .unwrap()
            .split('-')
            .map(|p| p.parse().unwrap())
            .collect();
        let mut out = vec![u8::try_from(parts[0]).unwrap(), u8::try_from(parts.len() - 2).unwrap()];
        out.extend_from_slice(&parts[1].to_be_bytes()[2..]);
        for sub in &parts[2..] {
            out.extend_from_slice(&u32::try_from(*sub).unwrap().to_le_bytes());
        }
        out
    }

    fn ace(kind: u8, flags: u8, mask: u32, guids: &[(u32, [u8; 16])], trustee: &str) -> Vec<u8> {
        let mut body = mask.to_le_bytes().to_vec();
        if (5..=8).contains(&kind) {
            body.extend_from_slice(&guids.iter().fold(0, |all, (bit, _)| all | bit).to_le_bytes());
            for (_, guid) in guids {
                body.extend_from_slice(guid);
            }
        }
        body.extend(sid_bytes(trustee));
        let length = u16::try_from(4 + body.len()).unwrap();
        let mut out = vec![kind, flags];
        out.extend_from_slice(&length.to_le_bytes());
        out.extend(body);
        out
    }

    fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let body = aces.concat();
        let mut out = vec![4, 0];
        out.extend_from_slice(&u16::try_from(8 + body.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u16::try_from(aces.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend(body);
        out
    }

    fn descriptor(control: u16, owner: &str, group: &str, sacl: Option<Vec<u8>>, dacl: Option<Vec<u8>>) -> Vec<u8> {
        let mut parts = Vec::new();
        let mut offsets = [0u32; 4];
        let mut next = 20u32;
        for (i, part) in [Some(sid_bytes(owner)), Some(sid_bytes(group)), sacl, dacl]
            .into_iter()
            .enumerate()
        {
            if let Some(part) = part {
                offsets[i] = next;
                next += u32::try_from(part.len()).unwrap();
                parts.extend(part);
            }
        }
        let mut out = vec![1, 0];
        out.extend_from_slice(&control.to_le_bytes());
        for offset in offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        out.extend(parts);
        out
    }

    #[test]
    fn sids() {
        assert_eq!(sid(&sid_bytes("S-1-5-32-544")).unwrap(), "BA");
        assert_eq!(sid(&sid_bytes("S-1-1-0")).unwrap(), "WD");
        let domain = "S-1-5-21-1004336348-1177238915-682003330-512";
        assert_eq!(sid(&sid_bytes(domain)).unwrap(), domain);
        assert_eq!(sid(&unhex("0102")), None);
        for bad in ["S-1-5-+18", "S-+1-5-18", "S-1-+5-18", "S-1-0x+5-18", "S-1-5-"] {
            assert_eq!(crate::ad::sid_from_string(bad), None, "{bad}");
        }
    }

    #[test]
    fn descriptors() {
        // The "user-Force-Change-Password" extended right and the "user" class, as AD stores GUIDs.
        let change_password = unhex("7000ad00a59ad01185f800c04fb96a4a").try_into().unwrap();
        let user = unhex("14cc28bf37d9d011a28500aa003049e2").try_into().unwrap();
        let domain_admins = "S-1-5-21-1-2-3-512";
        let dacl = acl(&[
            ace(0x00, 0x00, 0x000f_01ff, &[], "S-1-5-18"),
            ace(0x01, 0x00, 0x0000_0100, &[], "S-1-1-0"),
            ace(
                0x05,
                0x12,
                0x0000_0100,
                &[(1, change_password), (2, user)],
                domain_admins,
            ),
            ace(0x05, 0x02, 0x0000_0010, &[(2, user)], "S-1-5-11"),
            ace(0x00, 0x00, 0x0010_0000, &[], "S-1-5-32-545"),
        ]);
        let sacl = acl(&[ace(0x02, 0x42, 0x000d_0127, &[], "S-1-1-0")]);
        let sd = descriptor(0x8c14, domain_admins, domain_admins, Some(sacl), Some(dacl));
        assert_eq!(
            security_descriptor(&sd).unwrap(),
            format!(
                "O:{domain_admins}G:{domain_admins}D:AI(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(D;;CR;;;WD)\
                 (OA;CIID;CR;00ad0070-9aa5-11d0-85f8-00c04fb96a4a;bf28cc14-d937-11d0-a285-00aa003049e2;\
                 {domain_admins})(OA;CI;RP;;bf28cc14-d937-11d0-a285-00aa003049e2;AU)(A;;0x100000;;;BU)\
                 S:AI(AU;CISA;CCDCLCWPCRSDWDWO;;;WD)"
            )
        );

        // The owner and group alone; a protected DACL with no ACE; a NULL DACL.
        let sd = descriptor(0x9004, "S-1-5-32-544", "S-1-5-18", None, Some(acl(&[])));
        assert_eq!(security_descriptor(&sd).unwrap(), "O:BAG:SYD:P");
        let sd = descriptor(0x8004, "S-1-5-32-544", "S-1-5-18", None, None);
        assert_eq!(security_descriptor(&sd).unwrap(), "O:BAG:SYD:NO_ACCESS_CONTROL");
        let sd = descriptor(0x8000, "S-1-5-32-544", "S-1-5-18", None, None);
        assert_eq!(security_descriptor(&sd).unwrap(), "O:BAG:SY");

        // A mandatory label in the SACL.
        let sacl = acl(&[ace(0x11, 0x00, 0x1, &[], "S-1-16-12288")]);
        let sd = descriptor(0x8010, "S-1-5-32-544", "S-1-5-18", Some(sacl), None);
        assert_eq!(security_descriptor(&sd).unwrap(), "O:BAG:SYS:(ML;;NW;;;HI)");

        // Shorter than its header; and an ACL that is.
        let sd = descriptor(0x8000, "S-1-5-32-544", "S-1-5-18", None, None);
        let bare = [&sd[..4], &[0; 16]].concat();
        assert_eq!(security_descriptor(&bare).as_deref(), Some(""));
        assert_eq!(security_descriptor(&bare[..19]), None);
        let mut short = acl(&[]);
        short[2] = 7;
        let sd = descriptor(0x8004, "S-1-5-32-544", "S-1-5-18", None, Some(short));
        assert_eq!(security_descriptor(&sd), None);

        // Malformed: absolute, truncated, an unknown ACE type.
        assert_eq!(
            security_descriptor(&descriptor(0x0004, "S-1-1-0", "S-1-1-0", None, None)),
            None
        );
        let sd = descriptor(
            0x8004,
            "S-1-5-32-544",
            "S-1-5-18",
            None,
            Some(acl(&[ace(0x00, 0, 1, &[], "S-1-1-0")])),
        );
        assert_eq!(security_descriptor(&sd[..sd.len() - 2]), None);
        let sd = descriptor(
            0x8004,
            "S-1-5-32-544",
            "S-1-5-18",
            None,
            Some(acl(&[ace(0x09, 0, 1, &[], "S-1-1-0")])),
        );
        assert_eq!(security_descriptor(&sd), None);
    }
}
