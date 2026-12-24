use crate::{Instruction, RegistryPolicy, RegistryValue};

/// What a computer does with the policies of the users who log on to it: `UserPolicyMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Loopback {
    /// Users get the policies of the place where they are.
    Off,
    /// They get those too, and those of the place where the computer is are stronger.
    Merge,
    /// They get those of the place where the computer is, and no others.
    Replace,
}

impl RegistryPolicy {
    /// What this policy sets for loopback processing, from the settings for computers. `None` when it says nothing about it.
    pub fn loopback(&self) -> Option<Loopback> {
        const KEY: &str = r"Software\Policies\Microsoft\Windows\System";
        const NAME: &str = "UserPolicyMode";

        let mut mode = None;
        for entry in self.entries.iter().filter(|entry| entry.key.eq_ignore_ascii_case(KEY)) {
            match entry.instruction() {
                Instruction::Set(value) if entry.name.eq_ignore_ascii_case(NAME) => {
                    mode = Some(match value {
                        RegistryValue::DWord(1) => Loopback::Merge,
                        RegistryValue::DWord(2) => Loopback::Replace,
                        _ => Loopback::Off,
                    });
                }
                Instruction::DeleteValue(name) if name.eq_ignore_ascii_case(NAME) => mode = Some(Loopback::Off),
                Instruction::DeleteValues(names) if names.iter().any(|name| name.eq_ignore_ascii_case(NAME)) => {
                    mode = Some(Loopback::Off);
                }
                Instruction::DeleteAllValues => mode = Some(Loopback::Off),
                _ => {}
            }
        }
        mode
    }
}
