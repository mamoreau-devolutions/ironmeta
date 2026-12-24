//! Backups in another place.

#![allow(clippy::unwrap_used, clippy::panic)]

use irongpo_core::*;

const DESCRIPTOR: &str = "nTSecurityDescriptor";
const OLD: &str = "S-1-5-21-1-2-3";
const NEW: &str = "S-1-5-21-7-8-9";

/// Owned by "Domain Admins", with entries that allow: flags, mask, SID.
fn descriptor(control: u16, entries: &[(u8, u32, String)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (flags, mask, sid) in entries {
        let sid = sid.parse::<Sid>().unwrap().to_bytes();
        list.extend([0, *flags]);
        list.extend(u16::try_from(sid.len() + 8).unwrap().to_le_bytes());
        list.extend(mask.to_le_bytes());
        list.extend(sid);
    }
    let owner = format!("{OLD}-512").parse::<Sid>().unwrap().to_bytes();
    let mut bytes = vec![1, 0];
    bytes.extend((control | 0x8004).to_le_bytes());
    bytes.extend([20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend(u32::try_from(20 + owner.len()).unwrap().to_le_bytes());
    bytes.extend(owner);
    bytes.extend([4, 0]);
    bytes.extend(u16::try_from(list.len() + 8).unwrap().to_le_bytes());
    bytes.extend(u16::try_from(entries.len()).unwrap().to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(list);
    bytes
}

const READ: u32 = 0x0002_0094;

fn id(number: u128) -> Guid {
    Guid::new(number)
}

fn backup() -> Backup {
    let template = concat!(
        "[Unicode]\r\nUnicode=yes\r\n[Privilege Rights]\r\n",
        "SeBackupPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-1200, OLD\\bob ,OLD\\carol\r\nSeTcbPrivilege =\r\n",
        "[Group Membership]\r\n*S-1-5-21-1-2-3-1200__Members = OLD\\bob\r\nOLD\\Staff__Memberof = *S-1-5-32-544\r\n",
        "[Service General Setting]\r\n\"spooler\",4,\"D:(A;;RP;;;S-1-5-21-1-2-3-512)(A;;RP;;;S-1-5-21-1-2-3-1201)\"\r\n",
    );
    let mut scripts = Scripts::default();
    let script = |command: &str| Script {
        command: command.into(),
        parameters: r"/log:x \\files\logs\a.txt \\files2\logs".into(),
    };
    let own = format!(r"\\OLD.example\SysVol\old.example\Policies\{}\User\a.cmd", id(1));
    let commands = [
        own.as_str(),
        r"\\old.example\netlogon\b.cmd",
        "c.cmd",
        r"\\dc1\netlogon2\d.cmd",
    ];
    scripts.set(ScriptEvent::Logon, &commands.map(script)).unwrap();
    let set = |name: &str, value: &RegistryValue| RegistryEntry::set(r"Software\X", name, value).unwrap();
    let registry = RegistryPolicy {
        entries: vec![
            set("Url", &RegistryValue::String(r"http://x/\\files\logs".into())),
            set(
                "Paths",
                &RegistryValue::MultiString(vec![r"\\FILES\Logs\x".into(), "y".into()]),
            ),
            set(r"\\files\logs", &RegistryValue::String("1".into())),
            set("Number", &RegistryValue::DWord(1)),
        ],
    };
    let file = |path: &str, data: Vec<u8>| PolicyFile {
        path: path.into(),
        data,
    };
    let files = vec![
        file("gpt.ini", b"[General]\r\nVersion=65537\r\n".to_vec()),
        file(r"Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf", template.into()),
        file(r"User\Scripts\scripts.ini", scripts.to_bytes()),
        file(r"User\registry.pol", registry.to_bytes().unwrap()),
        file(r"Machine\Preferences\Drives\Drives.xml", b"<a/>".to_vec()),
    ];
    let mut machine = Extensions::default();
    machine.add(extension::SECURITY, extension::SECURITY_TOOL);
    let entries = [
        (2, 0x000F_00FF, format!("{OLD}-512")),
        (2, READ, format!("{OLD}-1200")),
        (2, READ, format!("{OLD}-1201")),
        (2, READ, "S-1-5-11".into()),
        (0x12, READ, "S-1-5-9".into()),
    ];
    let folders = [
        "Machine",
        r"Machine\Microsoft",
        r"Machine\Microsoft\Windows NT",
        r"Machine\Microsoft\Windows NT\SecEdit",
        r"Machine\Preferences",
        r"Machine\Preferences\Drives",
        "User",
        r"User\Scripts",
    ];
    Backup {
        dn: format!("CN={},CN=Policies,CN=System,DC=old,DC=example", id(1)),
        domain: "old.example".into(),
        controller: "dc1.old.example".into(),
        created: 0,
        attributes: vec![
            ("displayName".into(), b"Old".to_vec()),
            ("versionNumber".into(), b"65537".to_vec()),
            ("flags".into(), b"1".to_vec()),
            ("gPCMachineExtensionNames".into(), machine.to_string().into_bytes()),
            ("gPCWQLFilter".into(), format!("[old.example;{};0]", id(5)).into_bytes()),
            (DESCRIPTOR.into(), descriptor(0x0400, &entries)),
        ],
        links: Vec::new(),
        files: PolicyFiles::new(files, folders.map(str::to_owned).to_vec()).unwrap(),
    }
}

fn options() -> RestoreOptions {
    let pair = |(from, to): (&str, &str)| (from.to_owned(), to.to_owned());
    RestoreOptions {
        accounts: [
            ("S-1-5-21-1-2-3-1200", "S-1-5-21-7-8-9-2200"),
            (r"old\bob", r"NEW\robert"),
            (r"OLD\Staff", "S-1-5-21-7-8-9-2300"),
        ]
        .map(pair)
        .to_vec(),
        paths: [(r"\\files\logs", r"\\nas\logs"), (r"\\files", r"\\nas2")]
            .map(pair)
            .to_vec(),
        domain_sid: Some(NEW.parse().unwrap()),
        without_permissions: false,
    }
}

fn accounts(descriptor: &[u8]) -> Vec<String> {
    let entries = Permissions::parse(descriptor).unwrap().entries;
    entries.into_iter().map(|entry| entry.sid.to_string()).collect()
}

#[test]
fn into_another_domain() {
    let dn = format!("CN={},CN=Policies,CN=System,DC=new,DC=example", id(2));
    let (policy, warnings) = NewPolicy::from_backup(&backup(), dn, "new.example", id(2), None, &options()).unwrap();
    assert_eq!(
        (policy.name.as_str(), policy.version),
        ("Old", GpoVersion { machine: 1, user: 1 })
    );
    let attribute = |name: &str| {
        policy
            .attributes
            .iter()
            .find(|(other, _)| other == name)
            .map(|(_, value)| value)
    };
    assert_eq!(attribute("flags").unwrap(), b"1");
    assert!(attribute("gPCMachineExtensionNames").is_some() && attribute("gPCWQLFilter").is_none());
    // The directory gives it an owner, and what comes from above.
    let permissions = attribute(DESCRIPTOR).unwrap();
    assert_eq!(Permissions::parse(permissions).unwrap().owner, None);
    let expected = [
        format!("{NEW}-512"),
        format!("{NEW}-2200"),
        format!("{OLD}-1201"),
        "S-1-5-11".into(),
    ];
    assert_eq!(accounts(permissions), expected);

    let template = policy.files.security_template().unwrap().unwrap();
    let rights = template.accounts_with_right("SeBackupPrivilege").unwrap();
    assert_eq!(
        rights,
        ["*S-1-5-32-544", "*S-1-5-21-7-8-9-2200", r"NEW\robert", r"OLD\carol"]
    );
    assert_eq!(template.accounts_with_right("SeTcbPrivilege").unwrap(), [""; 0]);
    assert_eq!(template.members_of("*S-1-5-21-7-8-9-2200").unwrap(), [r"NEW\robert"]);
    assert_eq!(template.groups_of("*S-1-5-21-7-8-9-2300").unwrap(), ["*S-1-5-32-544"]);
    let service = &template.objects(section::SERVICES).unwrap()[0];
    assert_eq!(
        service.sddl,
        "D:(A;;RP;;;S-1-5-21-7-8-9-512)(A;;RP;;;S-1-5-21-1-2-3-1201)"
    );

    let scripts = policy
        .files
        .scripts(Side::User)
        .unwrap()
        .unwrap()
        .get(ScriptEvent::Logon)
        .unwrap();
    let commands: Vec<_> = scripts.iter().map(|script| script.command.as_str()).collect();
    let own = format!(r"\\new.example\sysvol\new.example\Policies\{}\User\a.cmd", id(2));
    assert_eq!(
        commands,
        [
            own.as_str(),
            r"\\new.example\netlogon\b.cmd",
            "c.cmd",
            r"\\dc1\netlogon2\d.cmd"
        ]
    );
    assert_eq!(scripts[0].parameters, r"/log:x \\nas\logs\a.txt \\files2\logs");

    let registry = policy.files.registry(Side::User).unwrap().unwrap();
    let values: Vec<_> = registry
        .entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.value()))
        .collect();
    assert_eq!(values[0].1, RegistryValue::String(r"http://x/\\files\logs".into()));
    assert_eq!(
        values[1].1,
        RegistryValue::MultiString(vec![r"\\nas\logs\x".into(), "y".into()])
    );
    assert_eq!(values[2].0, r"\\nas\logs");

    let account = |place: &str, account: &str| Warning::AccountNotMapped {
        place: place.into(),
        account: account.into(),
    };
    let path = |path: &str| Warning::PathNotMapped {
        place: r"User\Scripts\scripts.ini".into(),
        path: path.into(),
    };
    let template = r"Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf";
    assert_eq!(
        warnings,
        [
            Warning::FileNotSearched(r"Machine\Preferences\Drives\Drives.xml".into()),
            Warning::WmiFilterLeftOut,
            account(template, r"OLD\carol"),
            account(template, "S-1-5-21-1-2-3-1201"),
            account("permissions", "S-1-5-21-1-2-3-1201"),
            path(r"\\dc1\netlogon2"),
            path(r"\\files2\logs"),
        ]
    );
    let steps = policy.plan().unwrap().steps;
    let last = steps.last().unwrap().to_string();
    assert!(last.contains("gpt.ini"), "{last}");
}

#[test]
fn over_a_policy() {
    let backup = backup();
    let edit =
        |backup: &Backup| Edit::new(backup.dn.as_str(), "x", backup.attributes.clone(), backup.files.clone()).unwrap();
    // Over itself, there is nothing to do, also with an entry from above that was kept in a list that takes none.
    let mut protected = backup.clone();
    protected.attributes[5].1[3] |= 0x10;
    let same = edit(&protected).plan_restore(&protected, "old.example", &RestoreOptions::default());
    assert_eq!(same.unwrap(), Plan::default());
    let same = edit(&backup)
        .plan_restore(&backup, "old.example", &RestoreOptions::default())
        .unwrap();
    assert_eq!(same, Plan::default());

    let mut now = backup.clone();
    now.attributes[2].1 = b"0".to_vec();
    now.attributes[4].1 = b" ".to_vec();
    now.attributes[5].1 = descriptor(0x1000, &[(2, READ, "S-1-5-11".into())]);
    let files = vec![
        backup.files.files()[0].clone(),
        PolicyFile {
            path: r"Machine\other.txt".into(),
            data: Vec::new(),
        },
        backup.files.files()[4].clone(),
    ];
    now.files = PolicyFiles::new(files, backup.files.folders().to_vec()).unwrap();
    let plan = edit(&now)
        .plan_restore(&backup, "old.example", &RestoreOptions::default())
        .unwrap();
    assert_eq!(plan.warnings, []);
    let steps: Vec<_> = plan.steps.iter().map(ToString::to_string).collect();
    let starts = [
        "directory: change",
        "directory: permissions of all accounts",
        "SYSVOL: permissions of x",
        r"SYSVOL: write x\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf",
        r"SYSVOL: write x\User\Scripts\scripts.ini",
        r"SYSVOL: write x\User\registry.pol",
        r"SYSVOL: delete x\Machine\other.txt",
        r"SYSVOL: write x\gpt.ini",
    ];
    assert_eq!(steps.len(), starts.len(), "{plan}");
    for (step, start) in steps.iter().zip(starts) {
        assert!(step.starts_with(start), "{step}");
    }
    for part in [
        r#"flags from "0" to "1""#,
        "gPCWQLFilter",
        r#"versionNumber from "65537" to "131074""#,
    ] {
        assert!(steps[0].contains(part), "{}", steps[0]);
    }
    let Step::SetSecurity { to, .. } = &plan.steps[1] else {
        panic!("{plan}")
    };
    assert_eq!(accounts(to).len(), 4);
    assert_eq!(
        Permissions::parse(to).unwrap().owner.unwrap().to_string(),
        format!("{OLD}-512")
    );

    let options = RestoreOptions {
        without_permissions: true,
        ..RestoreOptions::default()
    };
    let plan = edit(&now).plan_restore(&backup, "old.example", &options).unwrap();
    assert_eq!(
        (plan.steps.len(), plan.warnings),
        (6, vec![Warning::PermissionsLeftOut])
    );
}

#[test]
fn maps_that_cannot_be() {
    let bad = [
        ("S-1-5-21-1-2-3-1200", r"NEW\name"),
        (r"OLD\bob", ""),
        (r"OLD\bob", "a,b"),
        ("", "S-1-5-11"),
    ];
    for (from, to) in bad {
        let options = RestoreOptions {
            accounts: vec![(from.into(), to.into())],
            ..RestoreOptions::default()
        };
        assert!(NewPolicy::from_backup(&backup(), "CN=x", "new.example", id(2), None, &options).is_err());
    }
    for (from, to) in [(r"\\a\b\", r"\\c"), ("", r"\\c"), (r"\\a", "\"")] {
        let options = RestoreOptions {
            paths: vec![(from.into(), to.into())],
            ..RestoreOptions::default()
        };
        assert!(NewPolicy::from_backup(&backup(), "CN=x", "new.example", id(2), None, &options).is_err());
    }
}

/// Two accounts of the old place are one in the new.
#[test]
fn two_accounts_as_one() {
    let map = |accounts: &[(&str, &str)]| RestoreOptions {
        accounts: accounts
            .iter()
            .map(|(from, to)| ((*from).into(), (*to).into()))
            .collect(),
        ..options()
    };
    let restore =
        |options: &RestoreOptions| NewPolicy::from_backup(&backup(), "CN=x", "new.example", id(2), None, options);
    let (policy, _) = restore(&map(&[(r"OLD\bob", r"NEW\all"), (r"OLD\carol", r"new\All")])).unwrap();
    let template = policy.files.security_template().unwrap().unwrap();
    let accounts = template.accounts_with_right("SeBackupPrivilege").unwrap();
    assert_eq!(accounts.len(), 3, "{accounts:?}");

    // Each of these groups has its own line, and the members of one would be lost.
    let mut both = backup();
    let mut files = both.files.files().to_vec();
    let text = String::from_utf8(files[1].data.clone()).unwrap();
    files[1].data = text.replace("Staff__Memberof", "Staff__Members").into();
    both.files = PolicyFiles::new(files, both.files.folders().to_vec()).unwrap();
    let options = map(&[(r"OLD\Staff", r"NEW\all"), (&format!("{OLD}-1200"), "S-1-5-21-7-8-9-1")]);
    assert!(NewPolicy::from_backup(&both, "CN=x", "new.example", id(2), None, &options).is_ok());
    let options = map(&[
        (r"OLD\Staff", "S-1-5-21-7-8-9-1"),
        (&format!("{OLD}-1200"), "S-1-5-21-7-8-9-1"),
    ]);
    assert!(NewPolicy::from_backup(&both, "CN=x", "new.example", id(2), None, &options).is_err());

    // One account as two.
    assert!(restore(&map(&[(r"OLD\bob", r"NEW\a"), (r"old\BOB", r"NEW\b")])).is_err());
    assert!(restore(&map(&[(r"OLD\bob", r"NEW\a"), (r"old\BOB", r"NEW\A")])).is_ok());
}
