use crate::{Encoding, Error, IniFile, IniItem, Result};

const WHAT: &str = "security template";

/// The sections of a security template.
pub mod section {
    /// Passwords, lockout and accounts: `MinimumPasswordLength = 7`.
    pub const SYSTEM_ACCESS: &str = "System Access";
    pub const KERBEROS_POLICY: &str = "Kerberos Policy";
    pub const SYSTEM_LOG: &str = "System Log";
    pub const SECURITY_LOG: &str = "Security Log";
    pub const APPLICATION_LOG: &str = "Application Log";
    /// `AuditLogonEvents = 3`: bit 0 for success, bit 1 for failure.
    pub const EVENT_AUDIT: &str = "Event Audit";
    pub const REGISTRY_VALUES: &str = "Registry Values";
    pub const PRIVILEGE_RIGHTS: &str = "Privilege Rights";
    pub const SERVICES: &str = "Service General Setting";
    pub const REGISTRY_KEYS: &str = "Registry Keys";
    pub const FILES: &str = "File Security";
    pub const GROUP_MEMBERSHIP: &str = "Group Membership";
}

/// The security of a service, a registry key or a file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectSecurity {
    pub name: String,
    /// For a service, how it starts: 2 automatic, 3 manual, 4 disabled. For keys and files, what happens below: 0 passes
    /// inherited permissions on, 1 replaces those that are there, 2 leaves the object alone.
    pub mode: u32,
    /// The security descriptor as SDDL, which is empty when the policy does not set it.
    pub sddl: String,
}

/// `GptTmpl.inf`: the security settings of a computer (MS-GPSB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityTemplate {
    ini: IniFile,
}

/// Splits at the commas that are not in quotes, and takes off the quotes around a part.
fn split(line: &str) -> Vec<&str> {
    let mut is_quoted = false;
    line.split(|c| {
        is_quoted ^= c == '"';
        c == ',' && !is_quoted
    })
    .map(|part| {
        let part = part.trim();
        part.strip_prefix('"')
            .and_then(|part| part.strip_suffix('"'))
            .unwrap_or(part)
    })
    .collect()
}

fn list(value: &str) -> Vec<String> {
    split(value)
        .into_iter()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The suffix of a key, whatever its case.
fn strip_suffix<'a>(key: &'a str, suffix: &str) -> Option<&'a str> {
    let (name, end) = key.split_at_checked(key.len().checked_sub(suffix.len())?)?;
    end.eq_ignore_ascii_case(suffix).then_some(name)
}

const MEMBERS: &str = "__Members";
const MEMBER_OF: &str = "__Memberof";

impl SecurityTemplate {
    /// One without settings.
    pub fn new() -> Result<Self> {
        let mut ini = IniFile::new(Encoding::Utf16);
        ini.set("Unicode", "Unicode", "yes")?;
        ini.set("Version", "signature", "\"$CHICAGO$\"")?;
        ini.set("Version", "Revision", "1")?;
        Ok(Self { ini })
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            ini: IniFile::parse(bytes)?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.ini.to_bytes()
    }

    /// All that is in the file, with the sections that are not known here.
    pub const fn ini(&self) -> &IniFile {
        &self.ini
    }

    /// The settings of a section whose lines are `key = value`.
    pub fn settings(&self, section: &str) -> impl Iterator<Item = (&str, &str)> {
        self.ini.items(section).filter_map(|item| match item {
            IniItem::Pair(key, value) => Some((key, value)),
            IniItem::Line(_) => None,
        })
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.ini.get(section, key)
    }

    /// Changes a setting, or takes it out with `None`.
    pub fn set(&mut self, section: &str, key: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(value) => self.ini.set(section, key, value),
            None => {
                self.ini.remove_key(section, key);
                Ok(())
            }
        }
    }

    /// The accounts that have a right, such as `SeRemoteInteractiveLogonRight`: SIDs that start with `*`, or names. An empty
    /// list is not `None`: it takes the right from everybody.
    pub fn accounts_with_right(&self, right: &str) -> Option<Vec<String>> {
        self.get(section::PRIVILEGE_RIGHTS, right).map(list)
    }

    /// Gives a right to these accounts and no others, or leaves it to each computer with `None`.
    pub fn set_accounts_with_right(&mut self, right: &str, accounts: Option<&[&str]>) -> Result<()> {
        let accounts = accounts.map(join).transpose()?;
        self.set(section::PRIVILEGE_RIGHTS, right, accounts.as_deref())
    }

    /// The accounts that a group must have, all of them. The group is a SID that starts with `*`, or a name.
    pub fn members_of(&self, group: &str) -> Option<Vec<String>> {
        self.get(section::GROUP_MEMBERSHIP, &format!("{group}{MEMBERS}"))
            .map(list)
    }

    /// The groups that a group must be in.
    pub fn groups_of(&self, group: &str) -> Option<Vec<String>> {
        self.get(section::GROUP_MEMBERSHIP, &format!("{group}{MEMBER_OF}"))
            .map(list)
    }

    pub fn set_members_of(&mut self, group: &str, accounts: Option<&[&str]>) -> Result<()> {
        let accounts = accounts.map(join).transpose()?;
        self.set(
            section::GROUP_MEMBERSHIP,
            &format!("{group}{MEMBERS}"),
            accounts.as_deref(),
        )
    }

    pub fn set_groups_of(&mut self, group: &str, groups: Option<&[&str]>) -> Result<()> {
        let groups = groups.map(join).transpose()?;
        self.set(
            section::GROUP_MEMBERSHIP,
            &format!("{group}{MEMBER_OF}"),
            groups.as_deref(),
        )
    }

    /// The groups that the template is about.
    pub fn groups(&self) -> Vec<&str> {
        let mut groups: Vec<&str> = Vec::new();
        for (key, _) in self.settings(section::GROUP_MEMBERSHIP) {
            let group = strip_suffix(key, MEMBERS).or_else(|| strip_suffix(key, MEMBER_OF));
            groups.extend(group);
        }
        groups.sort_unstable();
        groups.dedup();
        groups
    }

    /// The type and the text of a value in the registry, whose name starts with `MACHINE\`.
    pub fn registry_value(&self, name: &str) -> Result<Option<(u32, &str)>> {
        let value = [name, &format!("\"{name}\"")]
            .into_iter()
            .find_map(|name| self.get(section::REGISTRY_VALUES, name));
        let Some(value) = value else { return Ok(None) };
        value
            .split_once(',')
            .and_then(|(kind, value)| Some((kind.trim().parse().ok()?, value.trim_start())))
            .map(Some)
            .ok_or_else(|| Error::malformed(WHAT, format!("the registry value {name:?} is {value:?}")))
    }

    /// The security of the objects in [`section::SERVICES`], [`section::REGISTRY_KEYS`] or [`section::FILES`].
    pub fn objects(&self, section: &str) -> Result<Vec<ObjectSecurity>> {
        self.ini
            .items(section)
            .map(|item| match item {
                IniItem::Line(line) => match split(line)[..] {
                    [name, mode, sddl] if !name.is_empty() => Ok(ObjectSecurity {
                        name: name.to_owned(),
                        mode: mode
                            .parse()
                            .map_err(|_| Error::malformed(WHAT, format!("the mode {mode:?} of {name:?}")))?,
                        sddl: sddl.to_owned(),
                    }),
                    _ => Err(Error::malformed(WHAT, format!("{line:?} in {section:?}"))),
                },
                IniItem::Pair(key, _) => Err(Error::malformed(WHAT, format!("{key:?} in {section:?}"))),
            })
            .collect()
    }

    /// Adds an object, or takes the place of the one with the same name.
    pub fn set_object(&mut self, section: &str, object: &ObjectSecurity) -> Result<()> {
        if object.name.is_empty() || object.name.contains('"') || object.sddl.contains('"') {
            return Err(Error::not_writable(WHAT, format!("the security of {:?}", object.name)));
        }
        let mut ini = self.ini.clone();
        remove_object(&mut ini, section, &object.name);
        ini.add_line(
            section,
            &format!("\"{}\",{},\"{}\"", object.name, object.mode, object.sddl),
        )?;
        self.ini = ini;
        Ok(())
    }

    pub fn remove_object(&mut self, section: &str, name: &str) -> bool {
        remove_object(&mut self.ini, section, name) > 0
    }
}

fn remove_object(ini: &mut IniFile, section: &str, name: &str) -> usize {
    ini.remove(section, |item| match item {
        IniItem::Line(line) => split(line).first().is_some_and(|old| old.eq_ignore_ascii_case(name)),
        IniItem::Pair(..) => false,
    })
}

fn join(names: &[&str]) -> Result<String> {
    if names
        .iter()
        .any(|name| name.is_empty() || name.contains([',', '"']) || name.trim() != *name)
    {
        return Err(Error::not_writable(WHAT, format!("the accounts {names:?}")));
    }
    Ok(names.join(","))
}
