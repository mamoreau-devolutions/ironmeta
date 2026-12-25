//! The access lists that are written.

#![allow(clippy::unwrap_used, clippy::panic)]

use irongpo_core::*;

/// Entries: type, flags, mask, object, SID.
fn descriptor(control: u16, entries: &[(u8, u8, u32, Option<Guid>, &str)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (kind, flags, mask, object, sid) in entries {
        let mut contents = mask.to_le_bytes().to_vec();
        if let Some(object) = object {
            contents.extend(1_u32.to_le_bytes());
            contents.extend(object.to_le_bytes());
        }
        contents.extend(sid.parse::<Sid>().unwrap().to_bytes());
        list.extend([*kind, *flags]);
        list.extend(u16::try_from(contents.len() + 4).unwrap().to_le_bytes());
        list.extend(contents);
    }
    let owner = "S-1-5-32-544".parse::<Sid>().unwrap().to_bytes();
    let at = u32::try_from(20 + owner.len()).unwrap();
    let mut bytes = vec![1, 0];
    bytes.extend((control | 0x8004).to_le_bytes());
    bytes.extend([20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend(at.to_le_bytes());
    bytes.extend(owner);
    bytes.extend([4, 0]);
    bytes.extend(u16::try_from(list.len() + 8).unwrap().to_le_bytes());
    bytes.extend(u16::try_from(entries.len()).unwrap().to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(list);
    bytes
}

const APPLY: Guid = Guid::new(0xEDACFD8F_FFB3_11D1_B41D_00A0C968F939);
const ADMINS: &str = "S-1-5-21-1-2-3-512";
const GROUP: &str = "S-1-5-21-1-2-3-1200";
const USERS: &str = "S-1-5-11";

/// What a new policy gets, with an entry that denies and one from above.
fn policy() -> Vec<u8> {
    descriptor(
        0x1000,
        &[
            (6, 2, 0x100, Some(APPLY), GROUP),
            (0, 2, 0x000F_00FF, None, ADMINS),
            (5, 2, 0x100, Some(APPLY), USERS),
            (0, 2, 0x0002_0094, None, USERS),
            (0, 0x0A, 0x000F_00FF, None, "S-1-3-0"),
            (0, 0x12, 0x0002_0094, None, GROUP),
            (0, 2, 0x0002_0094, None, "S-1-5-32-554"),
            (0, 0x0A, 0x000F_00FF, None, "S-1-5-21-1-2-3-519"),
        ],
    )
}

fn set(account: &str, permission: Option<(PermissionLevel, bool)>) -> Vec<u8> {
    let attributes = [("nTSecurityDescriptor".to_owned(), policy())];
    let plan = Plan::set_permission("CN=x", "x", &attributes, &account.parse().unwrap(), permission).unwrap();
    match plan.steps.into_iter().next() {
        Some(Step::SetSecurity { to, .. }) => to,
        None => policy(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn other_permissions() {
    // The entry that denies goes, and the inherited one stays, after the new ones.
    let to = set(GROUP, Some((PermissionLevel::Edit, true)));
    let expected = descriptor(
        0x1000,
        &[
            (0, 2, 0x0002_00B7, None, GROUP),
            (5, 2, 0x100, Some(APPLY), GROUP),
            (0, 2, 0x000F_00FF, None, ADMINS),
            (5, 2, 0x100, Some(APPLY), USERS),
            (0, 2, 0x0002_0094, None, USERS),
            (0, 0x0A, 0x000F_00FF, None, "S-1-3-0"),
            (0, 0x12, 0x0002_0094, None, GROUP),
            (0, 2, 0x0002_0094, None, "S-1-5-32-554"),
            (0, 0x0A, 0x000F_00FF, None, "S-1-5-21-1-2-3-519"),
        ],
    );
    assert_eq!(to, expected);
    // Entries that deny come first.
    let to = Permissions::parse(&set(USERS, Some((PermissionLevel::Read, false)))).unwrap();
    assert!(!to.entries[0].is_allow && to.entries[1].sid.to_string() == USERS);
    let to = Permissions::parse(&set(USERS, None)).unwrap();
    assert!(to.accounts().iter().all(|account| account.sid.to_string() != USERS));
    assert_eq!(set("S-1-5-9", None), policy());
}

#[test]
fn permissions_of_files() {
    let list = |item| {
        let permissions = Permissions::parse(&sysvol_descriptor(&policy(), item).unwrap()).unwrap();
        let entries = permissions.entries.into_iter();
        entries
            .map(|entry| {
                (
                    entry.sid.to_string(),
                    entry.mask,
                    entry.is_inherited,
                    entry.is_inherit_only,
                )
            })
            .collect::<Vec<_>>()
    };
    const FULL: u32 = 0x001F_01FF;
    const READ: u32 = 0x0012_00A9;
    let entry = |sid: &str, mask, is_inherited, is_inherit_only| (sid.to_owned(), mask, is_inherited, is_inherit_only);
    assert_eq!(
        list(SysvolItem::Root),
        [
            entry(ADMINS, FULL, false, false),
            entry(USERS, READ, false, false),
            entry("S-1-3-0", FULL, false, true),
            entry(GROUP, READ, false, false),
            entry("S-1-5-21-1-2-3-519", FULL, false, true),
        ]
    );
    assert_eq!(
        list(SysvolItem::File),
        [
            entry(ADMINS, FULL, true, false),
            entry(USERS, READ, true, false),
            entry(GROUP, READ, true, false),
            entry("S-1-5-21-1-2-3-519", FULL, true, false)
        ]
    );
    assert_eq!(list(SysvolItem::Folder).len(), 5);
    let open = descriptor(0, &[])
        .into_iter()
        .enumerate()
        .map(|(at, byte)| if at == 2 { 0 } else { byte });
    assert!(sysvol_descriptor(&open.collect::<Vec<_>>(), SysvolItem::Root).is_err());
}

/// The directory keeps the entries, and puts them in its own order.
#[test]
fn the_order_of_entries() {
    let wanted = [
        (1, 2, 0x20, None, GROUP),
        (0, 2, 0x0002_0094, None, GROUP),
        (5, 2, 0x100, Some(APPLY), GROUP),
        (0, 2, 0x000F_00FF, None, ADMINS),
        (5, 2, 0x100, Some(APPLY), USERS),
        (0, 2, 0x0002_0094, None, USERS),
    ];
    let of = |order: &[usize]| descriptor(0, &order.iter().map(|index| wanted[*index]).collect::<Vec<_>>());
    let stored = of(&[0, 2, 4, 3, 1, 5]);
    assert!(is_same_security(&of(&[0, 1, 2, 3, 4, 5]), &stored));
    // Which of them denies first is not the same.
    assert!(!is_same_security(&of(&[1, 0, 2, 3, 4, 5]), &stored));
    assert!(!is_same_security(&of(&[0, 1, 2, 3, 4]), &stored));

    // The same permission again.
    let stored = of(&[2, 4, 3, 1, 5]);
    let attributes = [("nTSecurityDescriptor".to_owned(), stored)];
    let permission = Some((PermissionLevel::Read, true));
    let plan = Plan::set_permission("CN=x", "x", &attributes, &GROUP.parse().unwrap(), permission).unwrap();
    assert_eq!(plan, Plan::default());
}
