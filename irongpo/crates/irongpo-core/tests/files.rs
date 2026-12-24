//! The files of a policy: what is read, what is kept, and what is refused.

#![allow(clippy::unwrap_used, clippy::panic)]

use irongpo_core::*;

fn utf16(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

#[test]
fn ini_files_keep_every_byte() {
    for file in [
        b"".to_vec(),
        b"[General]\r\nVersion=65539\r\ndisplayName=New Group Policy Object\r\n".to_vec(),
        // Without an end, with other ends, with a comment, a second section, a second key and bytes of a code page.
        b"; caf\xE9\n\n  [ General ] x\rversion = 1 \r\r\nVersion=2\r\n[Other]\n[General]\nVersion=3".to_vec(),
        b"\xEF\xBB\xBF[A]\r\nb=\xC3\xA9".to_vec(),
        utf16("[Unicode]\r\nUnicode=yes\r\n[New Section]\r\n\"a=b\",0,\"D:(A;;GA;;;BA)\"\r\n\u{1F600}"),
    ] {
        assert_eq!(IniFile::parse(&file).unwrap().to_bytes(), file);
    }
    // Text that could not be written back.
    for file in [&b"\xFF\xFE\x00"[..], b"\xFF\xFE\x00\xD8", b"\xEF\xBB\xBF\xFF"] {
        assert!(IniFile::parse(file).is_err());
    }
    assert!(IniFile::parse(&vec![b'a'; MAX_FILE + 1]).is_err());
}

#[test]
fn ini_changes_touch_one_line() {
    let file = b"; x\r\n[General]\r\nVersion = 1\r\nvERSION=2\r\nother=a==b\r\n\r\n[Next]\r\nline";
    let mut ini = IniFile::parse(file).unwrap();
    assert_eq!(ini.sections().collect::<Vec<_>>(), ["General", "Next"]);
    assert_eq!(ini.get("GENERAL", "version"), Some("1"));
    assert_eq!(ini.get("General", "other"), Some("a==b"));
    assert_eq!(ini.items("Next").collect::<Vec<_>>(), [IniItem::Line("line")]);
    ini.set("general", "VERSION", "70000").unwrap();
    ini.set("General", "new", "").unwrap();
    ini.set("Next", "key", "\"v\"").unwrap();
    ini.set("Third", "a", "b").unwrap();
    assert!(ini.remove_key("General", "OTHER"));
    assert!(!ini.remove_key("General", "OTHER"));
    assert_eq!(
        String::from_utf8(ini.to_bytes()).unwrap(),
        "; x\r\n[General]\r\nVersion = 70000\r\nvERSION=2\r\nnew = \r\n\r\n[Next]\r\nline\r\nkey=\"v\"\r\n[Third]\r\na=b\r\n"
    );

    for (section, key, value) in [
        ("General", "a", "b\r\n[Privilege Rights]"),
        ("General", "a", "b\nc"),
        ("General", "a\0", "b"),
        ("General", "a=b", "c"),
        ("General", ";a", "c"),
        ("General", "[a]", "c"),
        ("General", "", "c"),
        ("General", "a", " c"),
        ("General", "a", "\u{E9}"),
        ("a]b", "a", "c"),
        ("", "a", "c"),
    ] {
        let before = ini.clone();
        assert!(ini.set(section, key, value).is_err(), "{section:?} {key:?} {value:?}");
        assert_eq!(ini, before);
    }
}

#[test]
fn gpt_ini_versions() {
    let mut gpt = GptIni::parse(b"[General]\r\nVersion=65539\r\ndisplayName=caf\xE9\r\n").unwrap();
    assert_eq!(gpt.version(), GpoVersion { machine: 3, user: 1 });
    gpt.set_version(GpoVersion { machine: 4, user: 1 }).unwrap();
    assert_eq!(gpt.to_bytes(), b"[General]\r\nVersion=65540\r\ndisplayName=caf\xE9\r\n");
    let new = GptIni::new(GpoVersion::default()).unwrap();
    assert_eq!(new.to_bytes(), b"[General]\r\nVersion=0\r\n");
    for file in [
        &b"[General]\r\n"[..],
        b"Version=1",
        b"[General]\r\nVersion=4294967296",
        b"[General]\r\nVersion=1x",
        b"[General]\r\nVersion=",
    ] {
        assert!(GptIni::parse(file).is_err());
    }
}

#[test]
fn versions_of_a_change() {
    let version = |machine, user| GpoVersion { machine, user };
    let raise = |directory, sysvol, sides| Versions { directory, sysvol }.raise(sides);
    let change = raise(version(3, 1), version(3, 1), Side::Machine.into());
    assert_eq!(
        (change.directory.from, change.directory.to),
        (version(3, 1), version(4, 1))
    );
    assert_eq!(change.sysvol, change.directory);
    let change = raise(version(3, 1), version(3, 1), Sides::BOTH);
    assert_eq!(change.sysvol.to, version(4, 2));

    // The end of the numbers: never 0, and never one that a computer has seen in either place.
    let change = raise(version(u16::MAX, 0), version(1, 0), Side::Machine.into());
    assert_eq!((change.directory.to, change.sysvol.to), (version(2, 0), version(2, 0)));

    // An interrupted change of the user's side stays visible after one of the computer's side, until it is repaired.
    let versions = Versions {
        directory: version(3, 2),
        sysvol: version(3, 1),
    };
    assert_eq!(versions.apart(), Side::User.into());
    let change = versions.raise(Side::Machine.into());
    assert_eq!((change.directory.to, change.sysvol.to), (version(4, 2), version(4, 1)));
    let change = versions.repair();
    assert_eq!((change.directory.to, change.sysvol.to), (version(3, 3), version(3, 3)));
    assert!(change.directory.to != versions.directory);

    // The directory has a signed number.
    let version = version(5, 0x8000);
    assert_eq!(version.to_attribute(), "-2147483643");
    assert_eq!(GpoVersion::parse("-2147483643").unwrap(), version);
    assert_eq!(GpoVersion::parse("2147483653").unwrap(), version);
}

const KEY: &str = r"Software\Policies\Example";

#[test]
fn registry_policy_bytes() {
    let mut policy = RegistryPolicy::default();
    policy.put(RegistryEntry::set("A", "b", &RegistryValue::DWord(1)).unwrap());
    let bytes = b"PReg\x01\0\0\0[\0A\0\0\0;\0b\0\0\0;\0\x04\0\0\0;\0\x04\0\0\0;\0\x01\0\0\0]\0";
    assert_eq!(policy.to_bytes().unwrap(), bytes);
    assert_eq!(RegistryPolicy::parse(bytes).unwrap(), policy);

    // Cut anywhere but after the header, or with another signature, version, mark or size, it is an error.
    for end in (0..bytes.len()).filter(|end| *end != 8) {
        assert!(RegistryPolicy::parse(&bytes[..end]).is_err(), "{end}");
    }
    for (offset, byte) in [
        (0, b'X'),
        (4, 2),
        (8, b'('),
        (14, b','),
        (28, 5),
        (28, 3),
        (31, 0xFF),
        (38, b')'),
    ] {
        let mut forged = bytes.to_vec();
        forged[offset] = byte;
        assert!(RegistryPolicy::parse(&forged).is_err(), "{offset}");
    }
}

#[test]
fn registry_policy_instructions() {
    let text = |text: &str| RegistryValue::String(text.into());
    let entry = |name: &str, value: &RegistryValue| {
        let (kind, data) = value.encode().unwrap();
        RegistryEntry {
            key: KEY.into(),
            name: name.into(),
            kind,
            data,
        }
    };
    let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>();
    for (entry, instruction) in [
        (
            RegistryEntry::delete_value(KEY, "a").unwrap(),
            Instruction::DeleteValue("a".into()),
        ),
        (
            RegistryEntry::delete_all_values(KEY).unwrap(),
            Instruction::DeleteAllValues,
        ),
        (
            RegistryEntry::delete_keys(KEY, &["a", "b"]).unwrap(),
            Instruction::DeleteKeys(names(&["a", "b"])),
        ),
        (entry("**Del.a.b", &text(" ")), Instruction::DeleteValue("a.b".into())),
        (entry("**DELVALS.", &text(" ")), Instruction::DeleteAllValues),
        (
            entry("**deletevalues", &text("a;b;")),
            Instruction::DeleteValues(names(&["a", "b"])),
        ),
        (
            entry("**SecureKey", &RegistryValue::DWord(1)),
            Instruction::SecureKey(true),
        ),
        (
            entry("**soft.a", &RegistryValue::QWord(7)),
            Instruction::SetIfAbsent("a".into(), RegistryValue::QWord(7)),
        ),
        (entry("", &text("default")), Instruction::Set(text("default"))),
        (
            entry(
                "",
                &RegistryValue::Other {
                    kind: 0,
                    data: Vec::new(),
                },
            ),
            Instruction::CreateKey,
        ),
        // What nobody knows is said to be so, and not taken for the name of a value.
        (entry("**Comment:x", &text("y")), Instruction::Unknown),
        (entry("**SecureKey", &text("1")), Instruction::Unknown),
        (entry("**del.a", &RegistryValue::DWord(1)), Instruction::Unknown),
    ] {
        assert_eq!(entry.instruction(), instruction, "{entry:?}");
        let policy = RegistryPolicy { entries: vec![entry] };
        assert_eq!(RegistryPolicy::parse(&policy.to_bytes().unwrap()).unwrap(), policy);
    }
}

#[test]
fn registry_policy_values() {
    for value in [
        RegistryValue::String("café".into()),
        RegistryValue::ExpandString("%x%".into()),
        RegistryValue::Binary(vec![1, 2, 3]),
        RegistryValue::DWord(7),
        RegistryValue::DWordBigEndian(7),
        RegistryValue::MultiString(vec!["a".into(), "b".into()]),
        RegistryValue::MultiString(Vec::new()),
        RegistryValue::QWord(1 << 40),
        RegistryValue::Other {
            kind: 99,
            data: vec![1],
        },
    ] {
        let (kind, data) = value.encode().unwrap();
        assert_eq!(RegistryValue::decode(kind, &data), value);
    }
    // Data that a type cannot have, or text behind the end of the text, shows.
    for (kind, data) in [
        (1, &b"a"[..]),
        (1, b"a\0\0\0b\0"),
        (1, b"\0\xD8"),
        (4, b"\x01"),
        (7, b"a\0"),
        (7, b"a\0\0\0\0\0b\0\0\0\0\0"),
    ] {
        let data = data.to_vec();
        assert_eq!(RegistryValue::decode(kind, &data), RegistryValue::Other { kind, data });
    }
    assert!(RegistryValue::String("a\0b".into()).encode().is_err());
    assert!(RegistryValue::MultiString(vec![String::new()]).encode().is_err());
}

#[test]
fn registry_policy_changes() {
    let set = |name, number| RegistryEntry::set(KEY, name, &RegistryValue::DWord(number)).unwrap();
    let all = RegistryEntry::delete_all_values(KEY).unwrap();
    let mut policy = RegistryPolicy {
        entries: vec![set("a", 1), set("b", 1), all.clone()],
    };
    // What is set last is not undone by what was there.
    policy.put(set("A", 2));
    assert_eq!(policy.entries, [set("b", 1), all.clone(), set("A", 2)]);
    policy.put(RegistryEntry::delete_value(&KEY.to_uppercase(), "a").unwrap());
    assert_eq!(policy.find(KEY, "a").count(), 1);
    assert_eq!(policy.entries.len(), 3);
    assert_eq!(policy.remove(KEY, "a"), 1);
    assert_eq!(policy.entries, [set("b", 1), all]);

    for (key, name) in [
        ("", "a"),
        ("a\0", "a"),
        ("a", "a\0"),
        (r"\a", "a"),
        (r"a\\b", "a"),
        ("a", "**del.x"),
    ] {
        assert!(RegistryEntry::set(key, name, &RegistryValue::DWord(1)).is_err());
    }
    assert!(RegistryEntry::set("a", &"n".repeat(260), &RegistryValue::DWord(1)).is_err());
    assert!(RegistryEntry::delete_keys("a", &["b;c"]).is_err());
}

#[test]
fn security_templates() {
    let file = utf16(
        "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 7\r\nNewAdministratorName = \"x\"\r\n\
         [Registry Values]\r\nMACHINE\\System\\A\\B=4,1\r\n[Privilege Rights]\r\n\
         SeBackupPrivilege = *S-1-5-32-544, Backup Operators\r\nSeDenyBatchLogonRight =\r\n\
         [Group Membership]\r\n*S-1-5-32-544__Memberof =\r\n*S-1-5-32-544__Members = *S-1-5-21-1-500,x\r\n\
         [File Security]\r\n\"%SystemDrive%\\a,b=c\",2,\"D:P(A;;GA;;;BA)\"\r\n[Not Known]\r\nx y z\r\n\
         [Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n",
    );
    let mut template = SecurityTemplate::parse(&file).unwrap();
    assert_eq!(template.to_bytes(), file);
    assert_eq!(template.get(section::SYSTEM_ACCESS, "minimumpasswordlength"), Some("7"));
    assert_eq!(template.registry_value(r"MACHINE\System\A\B").unwrap(), Some((4, "1")));
    assert_eq!(template.registry_value(r"MACHINE\System\A\C").unwrap(), None);
    assert_eq!(
        template.accounts_with_right("SeBackupPrivilege").unwrap(),
        ["*S-1-5-32-544", "Backup Operators"]
    );
    // Nobody has it, which is not the same as no setting.
    assert_eq!(template.accounts_with_right("SeDenyBatchLogonRight"), Some(Vec::new()));
    assert_eq!(template.accounts_with_right("SeShutdownPrivilege"), None);
    assert_eq!(template.groups(), ["*S-1-5-32-544"]);
    assert_eq!(template.groups_of("*S-1-5-32-544"), Some(Vec::new()));
    assert_eq!(template.members_of("*S-1-5-32-544").unwrap(), ["*S-1-5-21-1-500", "x"]);
    let object = ObjectSecurity {
        name: r"%SystemDrive%\a,b=c".into(),
        mode: 2,
        sddl: "D:P(A;;GA;;;BA)".into(),
    };
    assert_eq!(template.objects(section::FILES).unwrap(), std::slice::from_ref(&object));

    let changed = ObjectSecurity { mode: 0, ..object };
    template.set_object(section::FILES, &changed).unwrap();
    assert_eq!(
        template.objects(section::FILES).unwrap(),
        std::slice::from_ref(&changed)
    );
    assert!(template.remove_object(section::FILES, &changed.name.to_uppercase()));
    template
        .set_accounts_with_right("SeBackupPrivilege", Some(&["*S-1-5-32-551"]))
        .unwrap();
    template.set_accounts_with_right("SeDenyBatchLogonRight", None).unwrap();
    template.set_members_of("*S-1-5-32-544", Some(&[])).unwrap();
    template
        .set(section::SYSTEM_ACCESS, "MinimumPasswordLength", Some("14"))
        .unwrap();
    let bytes = template.to_bytes();
    let text: String = char::decode_utf16(bytes.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)))
        .map(|c| c.unwrap())
        .collect();
    assert!(text.contains("MinimumPasswordLength = 14\r\n"));
    assert!(text.contains("SeBackupPrivilege = *S-1-5-32-551\r\n"));
    assert!(!text.contains("SeDenyBatchLogonRight") && text.contains("[Not Known]\r\nx y z\r\n"));

    // An account must not become two, nor a line.
    for account in ["a,b", "a\"", "", "a\r\nSeTcbPrivilege = b"] {
        assert!(
            template
                .set_accounts_with_right("SeBackupPrivilege", Some(&[account]))
                .is_err()
        );
    }
    for (name, sddl) in [("a\"", ""), ("", ""), ("a", "\""), ("a\nb", "")] {
        let object = ObjectSecurity {
            name: name.into(),
            mode: 0,
            sddl: sddl.into(),
        };
        assert!(template.set_object(section::FILES, &object).is_err());
    }
    for line in ["a", "a,b,c", "a,1", "a,1,b,c", "a=b", "\"a,1,b"] {
        let template = SecurityTemplate::parse(format!("[File Security]\n{line}").as_bytes()).unwrap();
        assert!(template.objects(section::FILES).is_err(), "{line}");
    }
    let new = SecurityTemplate::new().unwrap().to_bytes();
    assert_eq!(
        new,
        utf16("[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n")
    );
}

#[test]
fn scripts() {
    let file = utf16(
        "\r\n[Startup]\r\n1CmdLine=b.cmd\r\n1Parameters=\r\n0CmdLine=a.ps1\r\n0Parameters=-x \"1 2\"\r\nkept=1\r\n\
         [ScriptsConfig]\r\nStartExecutePSFirst=true\r\n",
    );
    let mut scripts = Scripts::parse(&file).unwrap();
    assert_eq!(scripts.to_bytes(), file);
    let script = |command: &str, parameters: &str| Script {
        command: command.into(),
        parameters: parameters.into(),
    };
    let startup = [script("a.ps1", "-x \"1 2\""), script("b.cmd", "")];
    assert_eq!(scripts.get(ScriptEvent::Startup).unwrap(), startup);
    assert_eq!(scripts.get(ScriptEvent::Logon).unwrap(), []);
    assert_eq!(
        scripts.power_shell_order(ScriptEvent::Logon).unwrap(),
        PowerShellOrder::First
    );
    assert_eq!(
        scripts.power_shell_order(ScriptEvent::Shutdown).unwrap(),
        PowerShellOrder::NotConfigured
    );

    scripts.set(ScriptEvent::Startup, &startup[1..]).unwrap();
    scripts.set(ScriptEvent::Shutdown, &startup).unwrap();
    scripts
        .set_power_shell_order(ScriptEvent::Shutdown, PowerShellOrder::Last)
        .unwrap();
    let scripts = Scripts::parse(&scripts.to_bytes()).unwrap();
    assert_eq!(scripts.get(ScriptEvent::Startup).unwrap(), startup[1..]);
    assert_eq!(scripts.get(ScriptEvent::Shutdown).unwrap(), startup);
    assert_eq!(scripts.ini().get("Startup", "kept"), Some("1"));
    assert_eq!(
        scripts.power_shell_order(ScriptEvent::Logoff).unwrap(),
        PowerShellOrder::Last
    );

    let mut new = Scripts::default();
    for script in [
        script("", ""),
        script(&"a".repeat(260), ""),
        script("a\r\n1CmdLine=b", ""),
        script("a", " b"),
    ] {
        assert!(new.set(ScriptEvent::Logon, &[script]).is_err());
        assert_eq!(new, Scripts::default());
    }
    let broken = Scripts::parse(b"[Logon]\n0Parameters=x\n99999999999CmdLine=y").unwrap();
    assert!(broken.get(ScriptEvent::Logon).is_err());

    for (command, location) in [
        ("a.ps1", ScriptLocation::Policy(r"Scripts\Logon\a.ps1".into())),
        (r"sub\a.ps1", ScriptLocation::Policy(r"Scripts\Logon\sub\a.ps1".into())),
        (r"\\server\share\a.cmd", ScriptLocation::Elsewhere),
        (r"C:\a.cmd", ScriptLocation::Elsewhere),
        (r"%windir%\a.cmd", ScriptLocation::Elsewhere),
        (r"..\Startup\a.cmd", ScriptLocation::Invalid),
        ("a.cmd:stream", ScriptLocation::Invalid),
        ("nul.cmd", ScriptLocation::Invalid),
    ] {
        assert_eq!(script(command, "").location(ScriptEvent::Logon), location);
    }
}

#[test]
fn paths_stay_in_the_policy() {
    let id: Guid = "{31B2F340-016D-11D2-945F-00C04FB984F9}".parse().unwrap();
    let path = GpoPath::new("example.com", id).unwrap();
    assert_eq!((path.server(), path.share()), ("example.com", "sysvol"));
    assert_eq!(
        path.join_side(Side::Machine, file::SECURITY_TEMPLATE).unwrap(),
        r"example.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    );
    let same: GpoPath = path.to_string().to_uppercase().parse().unwrap();
    assert!(same.is_in_domain("example.com", id));
    for other in [
        r"\\evil.example\sysvol\example.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}",
        r"\\a\b\c",
    ] {
        assert!(!other.parse::<GpoPath>().unwrap().is_in_domain("example.com", id));
    }
    for name in [
        "",
        "..",
        r"a\..\..\b",
        "a/../b",
        ".",
        "...",
        ".. ",
        "a.",
        "a ",
        r"\a",
        r"a\\b",
        "C:a",
        "a:b",
        "a*",
        "a\0",
        "nul",
        "Com1.txt",
        "LPT\u{B9}",
        "conin$",
        "aux .txt",
    ] {
        assert!(path.join(name).is_err(), "{name:?}");
    }
    for name in ["common.txt", "com", "com10", "lpts1", "a.b.c", ".a", "a b", "é"] {
        assert!(path.join(name).is_ok(), "{name:?}");
    }
    for path in [
        "",
        r"\\",
        r"\\a",
        r"C:\a\b",
        r"\\a\..\b",
        r"\\.\pipe\a",
        r"\\?\C:\a",
        r"\\a\b\",
    ] {
        assert!(path.parse::<GpoPath>().is_err(), "{path:?}");
    }
}
