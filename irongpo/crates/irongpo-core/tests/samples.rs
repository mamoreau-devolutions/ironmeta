//! Real files: every policy below the folder `IRONGPO_TEST_POLICIES`, which is a copy of `Policies` in SYSVOL.

#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stderr)]

use std::path::Path;

use irongpo_core::*;

#[test]
fn files_of_policies() {
    let Some(folder) = std::env::var_os("IRONGPO_TEST_POLICIES") else {
        eprintln!("skipped: IRONGPO_TEST_POLICIES is not set");
        return;
    };
    let mut count = 0;
    read(Path::new(&folder), &mut count);
    assert!(count > 0, "no policies");
}

fn read(folder: &Path, count: &mut usize) {
    for item in std::fs::read_dir(folder).unwrap() {
        let path = item.unwrap().path();
        if path.is_dir() {
            read(&path, count);
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().to_lowercase();
        let written = match name.as_str() {
            "gpt.ini" => GptIni::parse(&bytes).unwrap().to_bytes(),
            "registry.pol" => {
                let policy = RegistryPolicy::parse(&bytes).unwrap();
                for entry in &policy.entries {
                    assert_ne!(entry.instruction(), Instruction::Unknown, "{path:?}: {}", entry.name);
                    // What is decoded gives the same bytes again.
                    assert_eq!(entry.value().encode().unwrap(), (entry.kind, entry.data.clone()));
                }
                policy.to_bytes().unwrap()
            }
            "gpttmpl.inf" => {
                let template = SecurityTemplate::parse(&bytes).unwrap();
                for objects in [section::SERVICES, section::REGISTRY_KEYS, section::FILES] {
                    template.objects(objects).unwrap();
                }
                for (name, _) in template.settings(section::REGISTRY_VALUES) {
                    template.registry_value(name).unwrap();
                }
                template.to_bytes()
            }
            "scripts.ini" | "psscripts.ini" => {
                let scripts = Scripts::parse(&bytes).unwrap();
                for event in [
                    ScriptEvent::Startup,
                    ScriptEvent::Shutdown,
                    ScriptEvent::Logon,
                    ScriptEvent::Logoff,
                ] {
                    scripts.get(event).unwrap();
                }
                scripts.to_bytes()
            }
            _ => continue,
        };
        assert!(written == bytes, "{path:?} is written in another way");
        *count += 1;
    }
}
