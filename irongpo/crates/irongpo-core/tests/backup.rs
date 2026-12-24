//! Permissions, loopback processing, the files of a policy, and backups.

#![allow(clippy::unwrap_used, clippy::panic)]

use irongpo_core::*;

/// An owner and entries: type, flags, mask, whether for "Apply Group Policy", last part of `S-1-5-n`.
fn descriptor(owner: u32, entries: &[(u8, u8, u32, bool, u32)]) -> Vec<u8> {
    let sid = |last: u32| [&[1, 1, 0, 0, 0, 0, 0, 5][..], &last.to_le_bytes()].concat();
    let mut list = Vec::new();
    for (kind, flags, mask, is_apply, last) in entries {
        let mut entry = mask.to_le_bytes().to_vec();
        if *is_apply {
            entry.extend([1, 0, 0, 0, 0x8F, 0xFD, 0xAC, 0xED, 0xB3, 0xFF, 0xD1, 0x11]);
            entry.extend([0xB4, 0x1D, 0, 0xA0, 0xC9, 0x68, 0xF9, 0x39]);
        }
        entry.extend(sid(*last));
        list.extend([*kind, *flags]);
        list.extend(u16::try_from(entry.len() + 4).unwrap().to_le_bytes());
        list.extend(entry);
    }
    let mut bytes = vec![1, 0, 4, 0x80, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0];
    bytes.extend(sid(owner));
    bytes.extend([4, 0]);
    bytes.extend(u16::try_from(list.len() + 8).unwrap().to_le_bytes());
    bytes.extend(u16::try_from(entries.len()).unwrap().to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(list);
    bytes
}

#[test]
fn permissions() {
    let bytes = descriptor(
        512,
        &[
            (5, 0, 0x100, true, 11),
            (0, 0, 0x0002_0094, false, 11),
            (0, 0x10, 0x000F_00FF, false, 512),
            (0, 0, 0x0002_00B7, false, 600),
            (1, 0, 0x100, false, 601),
            (0, 0x0A, 0x1000_0000, false, 602),
            (2, 0, 1, false, 603),
            (0x55, 0, 1, false, 604),
        ],
    );
    let permissions = Permissions::parse(&bytes).unwrap();
    assert_eq!(permissions.owner.as_ref().unwrap().to_string(), "S-1-5-512");
    assert_eq!((permissions.entries.len(), permissions.unknown_entries), (6, 1));
    assert!(permissions.entries[2].is_inherited && permissions.entries[5].is_inherit_only);
    let accounts: Vec<_> = permissions
        .accounts()
        .into_iter()
        .map(|account| {
            (
                account.sid.to_string(),
                account.level,
                account.applies,
                account.is_custom,
            )
        })
        .collect();
    assert_eq!(
        accounts,
        [
            ("S-1-5-11".to_owned(), PermissionLevel::Read, true, false),
            ("S-1-5-512".to_owned(), PermissionLevel::Full, false, false),
            ("S-1-5-600".to_owned(), PermissionLevel::Edit, false, false),
            ("S-1-5-601".to_owned(), PermissionLevel::None, false, true),
        ]
    );
    for end in 0..bytes.len() {
        assert!(Permissions::parse(&bytes[..end]).is_err(), "{end}");
    }
    let mut open = bytes;
    open[2] = 0;
    assert!(!Permissions::parse(&open).unwrap().has_list);
}

#[test]
fn loopback() {
    const KEY: &str = r"software\policies\Microsoft\Windows\System";
    let mode = |entries: Vec<RegistryEntry>| RegistryPolicy { entries }.loopback();
    let set = |number| RegistryEntry::set(KEY, "UserPolicyMode", &RegistryValue::DWord(number)).unwrap();
    assert_eq!(mode(vec![]), None);
    assert_eq!(
        mode(vec![
            RegistryEntry::set(KEY, "Other", &RegistryValue::DWord(1)).unwrap()
        ]),
        None
    );
    assert_eq!(mode(vec![set(1)]), Some(Loopback::Merge));
    assert_eq!(mode(vec![set(1), set(2)]), Some(Loopback::Replace));
    assert_eq!(mode(vec![set(3)]), Some(Loopback::Off));
    let delete = RegistryEntry::delete_value(KEY, "userpolicymode").unwrap();
    assert_eq!(mode(vec![set(2), delete]), Some(Loopback::Off));
    assert_eq!(
        mode(vec![set(2), RegistryEntry::delete_all_values(KEY).unwrap()]),
        Some(Loopback::Off)
    );
}

fn file(path: &str, data: &[u8]) -> PolicyFile {
    PolicyFile {
        path: path.to_owned(),
        data: data.to_vec(),
    }
}

fn backup() -> Backup {
    let files = vec![
        file("GPT.INI", b"[General]\r\nVersion=1\r\n"),
        file(r"Machine\a = b;.txt", b""),
        file("User\\ café", b"\0\xFF"),
    ];
    Backup {
        dn: "CN={00000000-0000-0000-0000-000000000001},DC=example,DC=com".into(),
        domain: "example.com".into(),
        controller: "dc.example.com".into(),
        created: 1_700_000_000,
        attributes: vec![
            ("objectClass".into(), b"top".to_vec()),
            ("objectClass".into(), b"groupPolicyContainer".to_vec()),
            ("displayName".into(), "Café = 1".into()),
            ("description".into(), b"base64: two\r\nlines ".to_vec()),
            ("empty".into(), Vec::new()),
            ("nTSecurityDescriptor".into(), vec![0xFF, 0xFE, 0, 1]),
        ],
        links: vec![BackupLink {
            container: "OU=a=b,DC=example,DC=com".into(),
            order: 2,
            options: 3,
        }],
        files: PolicyFiles::new(files, vec!["Machine".into(), "User".into(), r"User\Empty".into()]).unwrap(),
    }
}

#[test]
fn backups() {
    let backup = backup();
    let files = backup.to_files().unwrap();
    assert_eq!(
        String::from_utf8(files.last().unwrap().data.clone()).unwrap(),
        "\u{FEFF}[Backup]\r\nFormat=1\r\nDistinguishedName=CN={00000000-0000-0000-0000-000000000001},DC=example,DC=com\r\n\
         Domain=example.com\r\nController=dc.example.com\r\nCreated=1700000000\r\n\
         [Attributes]\r\nobjectClass=top\r\nobjectClass=groupPolicyContainer\r\ndisplayName=Café = 1\r\n\
         description=base64:YmFzZTY0OiB0d28NCmxpbmVzIA==\r\nempty=\r\nnTSecurityDescriptor=base64://4AAQ==\r\n\
         [Links]\r\n2,3=OU=a=b,DC=example,DC=com\r\n\
         [Folders]\r\nFolder=Machine\r\nFolder=User\r\nFolder=User\\Empty\r\n\
         [Files]\r\n22=GPT.INI\r\n0=Machine\\a = b;.txt\r\n2=User\\ café\r\n"
    );
    assert_eq!(Backup::from_files(files.clone()).unwrap(), backup);
    assert_eq!(backup.container().unwrap().display_name.as_deref(), Some("Café = 1"));
    assert_eq!(backup.files.gpt_ini().unwrap().unwrap().version().machine, 1);

    // Files that are missing, new or changed, and an index that leads elsewhere.
    for index in 0..files.len() {
        let mut fewer = files.clone();
        fewer.remove(index);
        assert!(Backup::from_files(fewer).is_err());
    }
    let mut more = files.clone();
    more.push(file(r"Files\new", b""));
    assert!(Backup::from_files(more).is_err());
    let mut changed = files.clone();
    changed[0].data.push(0);
    assert!(Backup::from_files(changed).is_err());
    for (from, to) in [
        ("Format=1", "Format=2"),
        ("22=GPT.INI", "x=GPT.INI"),
        ("22=GPT.INI", "22"),
        ("//4AAQ==", "//4AAQ="),
        ("//4AAQ==", "//4AAR=="),
        ("2,3=", "2="),
        ("Folder=Machine", r"Folder=..\Machine"),
        ("Folder=Machine", "Folder=user"),
    ] {
        let mut forged = files.clone();
        let index = forged.last_mut().unwrap();
        let text = String::from_utf8(index.data.clone()).unwrap();
        assert!(text.contains(from));
        index.data = text.replacen(from, to, 1).into_bytes();
        assert!(Backup::from_files(forged).is_err(), "{from} {to}");
    }
    let mut unnamed = backup;
    unnamed.attributes.push(("a=b".into(), Vec::new()));
    assert!(unnamed.to_files().is_err());
}

#[test]
fn files_of_a_policy() {
    for names in [
        &["a", "A"][..],
        &["..\\a"],
        &["a\\..\\..\\b"],
        &["C:\\a"],
        &["a\\b", "a/B"],
    ] {
        let files = names.iter().map(|name| file(name, b"")).collect();
        assert!(PolicyFiles::new(files, Vec::new()).is_err(), "{names:?}");
    }
    let policy = RegistryPolicy::default().to_bytes().unwrap();
    let files = PolicyFiles::new(vec![file(r"MACHINE\Registry.pol", &policy)], Vec::new()).unwrap();
    assert_eq!(files.registry(Side::Machine).unwrap(), Some(RegistryPolicy::default()));
    assert_eq!(files.registry(Side::User).unwrap(), None);
}
