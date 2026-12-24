//! What a backup is in another place: its accounts and paths there.

use std::collections::{BTreeMap, BTreeSet};

use crate::descriptor::with_accounts;
use crate::{
    AttributeChange, Backup, Edit, Error, Extensions, GpoVersion, Guid, IniFile, Instruction, NewPolicy, Permissions,
    Plan, PolicyFile, PolicyFiles, RegistryEntry, RegistryPolicy, RegistryValue, Result, Sid, Side, Sides, Step,
    Warning, file, is_same_security, section,
};

/// What of a backup is restored, and what stands for its accounts and its paths in the domain that gets it.
///
/// The map is used for the permissions, the security template, the lists of scripts, and the texts of the administrative
/// templates. Other files are kept as they are, and the plan names them ([`Warning::FileNotSearched`]). From another domain, the
/// plan also names every account and every path of a network that the map does not have.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreOptions {
    /// SIDs to SIDs (`S-1-5-21-...`), and names as they are in the security template (`EXAMPLE\alice`) to names or SIDs.
    /// Several may become one, except groups of the security template that have a line each: one of these lines would be lost.
    pub accounts: Vec<(String, String)>,
    /// The beginning of a path (`\\old\share`) to another one. The longest counts.
    pub paths: Vec<(String, String)>,
    /// The SID of the domain that gets the policy. With it, the groups that every domain has, such as "Domain Admins", are
    /// mapped too, from another domain.
    pub domain_sid: Option<Sid>,
    /// Leaves out who may read, change and get the policy.
    pub without_permissions: bool,
}

struct Mapped {
    files: PolicyFiles,
    machine: Extensions,
    user: Extensions,
    wmi_filter: String,
    descriptor: Option<Vec<u8>>,
    warnings: Vec<Warning>,
}

struct Mapper {
    accounts: Vec<(String, String)>,
    paths: Vec<(String, String)>,
    /// The old and the new domain, for the groups that both have.
    domains: Option<(String, String)>,
    /// From another domain, what is not in the map is worth a warning.
    is_strange: bool,
    has_map: bool,
    unknown_accounts: BTreeSet<(String, String)>,
    unknown_paths: BTreeSet<(String, String)>,
    /// The new name of each group of the template, as a key in small letters, and its old one.
    groups: BTreeMap<String, String>,
    merged: Option<String>,
}

/// The last parts of the SIDs of the groups and the accounts that every domain has. Those of the forest are not here: only its
/// first domain has them.
fn is_in_every_domain(last: &str) -> bool {
    let last: u32 = last.parse().unwrap_or(0);
    matches!(last, 500..=503 | 512..=517 | 520..=522 | 525 | 526 | 553 | 571 | 572)
}

fn strip_start<'a>(text: &'a str, start: &str) -> Option<&'a str> {
    let (begin, rest) = text.split_at_checked(start.len())?;
    begin.eq_ignore_ascii_case(start).then_some(rest)
}

/// The domain of the SID of an account, and the last part of it.
fn domain_of_sid(sid: &str) -> Option<(&str, &str)> {
    sid.rsplit_once('-')
        .filter(|(domain, _)| domain.starts_with("S-1-5-21-") && domain.split('-').count() == 7)
}

/// Whether a path can start after this character.
fn is_before_path(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '=' | '(' | '<' | '>' | '|')
}

/// Whether a path, or a name in it, can end before this character.
fn is_after_name(c: char) -> bool {
    is_before_path(c) || matches!(c, '\\' | '/' | ')')
}

impl Mapper {
    fn new(backup: &Backup, domain: &str, id: Guid, options: &RestoreOptions) -> Result<Self> {
        for (from, to) in &options.accounts {
            let is_sid = |text: &str| text.parse::<Sid>().is_ok();
            // A name cannot stand where a SID was.
            let is_name = |name: &str| !name.is_empty() && name.trim() == name && !name.contains(['"', ',', '=', '*']);
            if !is_name(from) || !is_name(to) || (is_sid(from) && !is_sid(to)) {
                return Err(Error::not_writable("map", format!("the account {from:?} as {to:?}")));
            }
        }
        for (index, (from, to)) in options.accounts.iter().enumerate() {
            let mut before = options.accounts.iter().take(index);
            if before.any(|(other, target)| other.eq_ignore_ascii_case(from) && !target.eq_ignore_ascii_case(to)) {
                return Err(Error::not_writable(
                    "map",
                    format!("{from:?} as {to:?}, and as another account"),
                ));
            }
        }
        for (from, to) in &options.paths {
            if from.is_empty()
                || to.is_empty()
                || to.contains(['"', '\0'])
                || from.ends_with('\\') != to.ends_with('\\')
            {
                return Err(Error::not_writable("map", format!("the path {from:?} as {to:?}")));
            }
        }
        let container = backup.container()?;
        let is_strange = !backup.domain.eq_ignore_ascii_case(domain);
        let mut paths = options.paths.clone();
        // The policy itself, as scripts are often called by their whole path. A path of the caller wins over the same one here.
        if let Some(old) = container.id() {
            let folder = |domain: &str, id| format!(r"\\{domain}\sysvol\{domain}\Policies\{id}");
            paths.push((folder(&backup.domain, old), folder(domain, id)));
        }
        if is_strange {
            let old = &backup.domain;
            paths.push((format!(r"\\{old}\sysvol\{old}"), format!(r"\\{domain}\sysvol\{domain}")));
            paths.push((format!(r"\\{old}\netlogon"), format!(r"\\{domain}\netlogon")));
        }
        paths.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
        // "Domain Admins" of the domain of a policy own it, or have it.
        let sids = container
            .security_descriptor
            .as_deref()
            .map(Permissions::parse)
            .transpose()?;
        let old_domain = sids.and_then(|permissions| {
            let entries = permissions.entries.into_iter().map(|entry| entry.sid);
            permissions.owner.into_iter().chain(entries).find_map(|sid| {
                let sid = sid.to_string();
                let (domain, last) = domain_of_sid(&sid)?;
                (last == "512").then(|| domain.to_owned())
            })
        });
        let new_domain = options.domain_sid.as_ref().map(Sid::to_string);
        Ok(Self {
            accounts: options.accounts.clone(),
            paths,
            domains: old_domain.zip(new_domain).filter(|_| is_strange),
            is_strange,
            has_map: !options.accounts.is_empty() || !options.paths.is_empty(),
            unknown_accounts: BTreeSet::new(),
            unknown_paths: BTreeSet::new(),
            groups: BTreeMap::new(),
            merged: None,
        })
    }

    fn mapped_account(&self, account: &str) -> Option<&str> {
        let mut accounts = self.accounts.iter();
        accounts
            .find(|(from, _)| from.eq_ignore_ascii_case(account))
            .map(|(_, to)| to.as_str())
    }

    fn sid(&mut self, place: &str, sid: &str) -> String {
        if let Some(to) = self.mapped_account(sid) {
            return to.to_owned();
        }
        let Some((domain, last)) = domain_of_sid(sid) else {
            return sid.to_owned();
        };
        if let Some((old, new)) = &self.domains
            && domain == old
            && is_in_every_domain(last)
        {
            return format!("{new}-{last}");
        }
        if self.is_strange {
            self.unknown_accounts.insert((place.to_owned(), sid.to_owned()));
        }
        sid.to_owned()
    }

    /// The SIDs in a text, such as SDDL.
    fn sids(&mut self, place: &str, text: &str) -> String {
        const START: &str = "S-1-";
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find(START) {
            let (before, found) = rest.split_at(at);
            let is_end = |c: char| !c.is_ascii_digit() && c != '-';
            let len = found.get(START.len()..).and_then(|rest| rest.find(is_end));
            let (sid, after) = found.split_at(len.map_or(found.len(), |len| START.len() + len));
            out.push_str(before);
            let is_within_name = before.chars().next_back().is_some_and(char::is_alphanumeric);
            if is_within_name || sid.parse::<Sid>().is_err() {
                out.push_str(sid);
            } else {
                out.push_str(&self.sid(place, sid));
            }
            rest = after;
        }
        out.push_str(rest);
        out
    }

    /// One account of a security template: a name, or a SID after a star.
    fn account(&mut self, place: &str, text: &str) -> String {
        let account = text.trim();
        let sid = account.strip_prefix('*').unwrap_or(account);
        let new = if sid.parse::<Sid>().is_ok() {
            format!("*{}", self.sid(place, sid))
        } else if let Some(to) = self.mapped_account(account) {
            let star = if to.parse::<Sid>().is_ok() { "*" } else { "" };
            format!("{star}{to}")
        } else {
            let is_local = |domain: &str| {
                ["BUILTIN", "NT AUTHORITY", "NT SERVICE", "IIS APPPOOL"]
                    .iter()
                    .any(|local| domain.eq_ignore_ascii_case(local))
            };
            if self.is_strange && account.split_once('\\').is_some_and(|(domain, _)| !is_local(domain)) {
                self.unknown_accounts.insert((place.to_owned(), account.to_owned()));
            }
            account.to_owned()
        };
        // With the spaces around it.
        let start = text.len() - text.trim_start().len();
        let end = text.trim_end().len().max(start);
        [text.get(..start), Some(&new), text.get(end..)]
            .into_iter()
            .flatten()
            .collect()
    }

    /// A line of a security template.
    fn template_line(&mut self, place: &str, section: &str, line: &str) -> String {
        const SUFFIX: &str = "__Member";

        let is_groups = section.eq_ignore_ascii_case(section::GROUP_MEMBERSHIP);
        if !is_groups && !section.eq_ignore_ascii_case(section::PRIVILEGE_RIGHTS) {
            return self.text(place, line);
        }
        let Some((key, value)) = line.split_once('=') else {
            return line.to_owned();
        };
        // What the line is about is a group, before "__Members" or "__Memberof".
        let at = key.to_ascii_lowercase().rfind(&SUFFIX.to_ascii_lowercase());
        let key = match at.filter(|_| is_groups).and_then(|at| key.split_at_checked(at)) {
            Some((group, suffix)) => {
                let new = format!("{}{suffix}", self.account(place, group));
                let old = key.trim().to_lowercase();
                let known = self
                    .groups
                    .entry(new.trim().to_lowercase())
                    .or_insert_with(|| old.clone());
                // Two lines about one group: only one of them would work.
                if *known != old {
                    self.merged.get_or_insert_with(|| new.clone());
                }
                new
            }
            None => key.to_owned(),
        };
        if value.trim().is_empty() {
            return format!("{key}={value}");
        }
        let mut accounts: Vec<String> = Vec::new();
        for old in value.split(',') {
            let new = self.account(place, old);
            let is_there = |other: &String| other.trim().eq_ignore_ascii_case(new.trim());
            if new == old || !accounts.iter().any(is_there) {
                accounts.push(new);
            }
        }
        format!("{key}={}", accounts.join(","))
    }

    fn paths(&mut self, place: &str, text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            if out.chars().next_back().is_none_or(is_before_path) {
                let found = self.paths.iter().find_map(|(from, to)| {
                    let after = strip_start(rest, from)?;
                    let is_whole = from.ends_with('\\') || after.chars().next().is_none_or(is_after_name);
                    is_whole.then_some((to, after))
                });
                if let Some((to, after)) = found {
                    let from = rest.strip_suffix(after).unwrap_or_default();
                    // The same place in other letters is no change.
                    out.push_str(if from.eq_ignore_ascii_case(to) { from } else { to });
                    rest = after;
                    continue;
                }
                if self.is_strange
                    && let Some(names) = rest.strip_prefix(r"\\")
                {
                    let mut names = names.split(is_after_name);
                    let server = names.next().unwrap_or_default();
                    if server.starts_with(char::is_alphanumeric) {
                        let share = names.next().unwrap_or_default();
                        self.unknown_paths
                            .insert((place.to_owned(), format!(r"\\{server}\{share}")));
                    }
                }
            }
            out.push(c);
            rest = rest.get(c.len_utf8()..).unwrap_or_default();
        }
        out
    }

    fn text(&mut self, place: &str, text: &str) -> String {
        let text = self.sids(place, text);
        self.paths(place, &text)
    }

    fn registry(&mut self, place: &str, policy: &mut RegistryPolicy) -> Result<()> {
        for entry in &mut policy.entries {
            let Instruction::Set(value) = entry.instruction() else {
                continue;
            };
            let new = match &value {
                RegistryValue::String(text) => RegistryValue::String(self.text(place, text)),
                RegistryValue::ExpandString(text) => RegistryValue::ExpandString(self.text(place, text)),
                RegistryValue::MultiString(texts) => {
                    RegistryValue::MultiString(texts.iter().map(|text| self.text(place, text)).collect())
                }
                _ => continue,
            };
            // Some lists have the paths as names of values.
            let name = self.paths(place, &entry.name);
            // One without a change keeps its bytes.
            if new != value {
                *entry = RegistryEntry::set(&entry.key, &name, &new)?;
            } else if name != entry.name {
                entry.name = name;
            }
        }
        Ok(())
    }

    fn file(&mut self, item: &PolicyFile, warnings: &mut Vec<Warning>) -> Result<Vec<u8>> {
        let is = |side: Side, path: &str| {
            let path = format!(r"{}\{path}", side.folder());
            item.path.eq_ignore_ascii_case(&path)
        };
        let is_any = |path: &str| is(Side::Machine, path) || is(Side::User, path);
        let place = item.path.as_str();
        if is(Side::Machine, file::SECURITY_TEMPLATE) {
            let mut ini = IniFile::parse(&item.data)?;
            ini.map_lines(|section, line| self.template_line(place, section, line))?;
            if let Some(line) = &self.merged {
                let text = format!("two groups as one, for which {place} then has {line:?} twice");
                return Err(Error::not_writable("map", text));
            }
            return Ok(ini.to_bytes());
        }
        if is_any(file::SCRIPTS) || is_any(file::POWERSHELL_SCRIPTS) {
            let mut ini = IniFile::parse(&item.data)?;
            ini.map_lines(|_, line| self.text(place, line))?;
            return Ok(ini.to_bytes());
        }
        if is_any(file::REGISTRY_POLICY) {
            let mut policy = RegistryPolicy::parse(&item.data)?;
            let before = policy.clone();
            self.registry(place, &mut policy)?;
            if policy != before {
                return policy.to_bytes();
            }
        } else if self.is_strange || self.has_map {
            warnings.push(Warning::FileNotSearched(item.path.clone()));
        }
        Ok(item.data.clone())
    }
}

/// Everything of a backup as it is for the policy `id` of `domain`. `now` is the descriptor of the policy, when it is there.
fn map(backup: &Backup, domain: &str, id: Guid, options: &RestoreOptions, now: Option<&[u8]>) -> Result<Mapped> {
    let mut mapper = Mapper::new(backup, domain, id, options)?;
    let container = backup.container()?;
    let mut warnings = Vec::new();
    let mut files = Vec::new();
    for item in backup.files.files() {
        if !item.path.eq_ignore_ascii_case(file::GPT_INI) {
            files.push(PolicyFile {
                path: item.path.clone(),
                data: mapper.file(item, &mut warnings)?,
            });
        }
    }
    let descriptor = container.security_descriptor.filter(|_| !options.without_permissions);
    let descriptor = descriptor
        .map(|descriptor| {
            with_accounts(&descriptor, now, |sid| {
                mapper.sid("permissions", &sid.to_string()).parse()
            })
        })
        .transpose()?;
    if descriptor.is_none() {
        warnings.push(Warning::PermissionsLeftOut);
    }
    let mut wmi_filter = container
        .wmi_filter
        .map(|filter| filter.to_string())
        .unwrap_or_default();
    if mapper.is_strange && !wmi_filter.is_empty() {
        wmi_filter.clear();
        warnings.push(Warning::WmiFilterLeftOut);
    }
    let accounts = mapper.unknown_accounts.into_iter();
    warnings.extend(accounts.map(|(place, account)| Warning::AccountNotMapped { place, account }));
    let paths = mapper.unknown_paths.into_iter();
    warnings.extend(paths.map(|(place, path)| Warning::PathNotMapped { place, path }));
    Ok(Mapped {
        files: PolicyFiles::new(files, backup.files.folders().to_vec())?,
        machine: container.machine_extensions,
        user: container.user_extensions,
        wmi_filter,
        descriptor,
        warnings,
    })
}

impl NewPolicy {
    /// A policy from a backup. The links of the backup are not made: [`Backup::links`](Backup) has them.
    ///
    /// `dn` is the name of the object, and `domain` the DNS name of the domain. Without a name, it is that of the backup.
    pub fn from_backup(
        backup: &Backup,
        dn: impl Into<String>,
        domain: &str,
        id: Guid,
        name: Option<&str>,
        options: &RestoreOptions,
    ) -> Result<(Self, Vec<Warning>)> {
        let mapped = map(backup, domain, id, options, None)?;
        let container = backup.container()?;
        let version = |side: Side| {
            let folder = format!(r"{}\", side.folder());
            let mut files = mapped.files.files().iter();
            let has_files = files.any(|file| strip_start(&file.path, &folder).is_some());
            u16::from(has_files || !container.extensions(side).list.is_empty())
        };
        let version = GpoVersion {
            machine: version(Side::Machine),
            user: version(Side::User),
        };
        let mut attributes = vec![("flags".to_owned(), flags(backup)?.into_bytes())];
        for (name, value) in [
            ("gPCMachineExtensionNames", mapped.machine.to_string()),
            ("gPCUserExtensionNames", mapped.user.to_string()),
            ("gPCWQLFilter", mapped.wmi_filter),
        ] {
            if !value.is_empty() {
                attributes.push((name.to_owned(), value.into_bytes()));
            }
        }
        let descriptor = mapped.descriptor.into_iter();
        attributes.extend(descriptor.map(|descriptor| ("nTSecurityDescriptor".to_owned(), descriptor)));
        let name = name.map(str::to_owned).or(container.display_name);
        let policy = Self {
            dn: dn.into(),
            domain: domain.to_owned(),
            id,
            name: name.unwrap_or_default(),
            version,
            attributes,
            files: mapped.files,
        };
        Ok((policy, mapped.warnings))
    }
}

fn flags(backup: &Backup) -> Result<String> {
    Ok(backup.container()?.flags.0.cast_signed().to_string())
}

impl Edit {
    /// Puts the settings of a backup in place of all settings of this policy, with which halves are enabled, the WMI filter, and
    /// the permissions. The name and the links stay. Changes that were made to this edit before are lost.
    ///
    /// `domain` is the DNS name of the domain of this policy.
    pub fn plan_restore(mut self, backup: &Backup, domain: &str, options: &RestoreOptions) -> Result<Plan> {
        let now = self.container()?;
        let id = now.id();
        let id = id.ok_or_else(|| Error::not_writable("policy", "it has no identifier"))?;
        let mapped = map(backup, domain, id, options, now.security_descriptor.as_deref())?;
        self.replace(&mapped.files, mapped.machine, mapped.user);
        let mut changes = Vec::new();
        if now.flags != backup.container()?.flags {
            changes.extend(AttributeChange::new(self.attributes(), "flags", &flags(backup)?));
        }
        let old_filter = now.wmi_filter.map(|filter| filter.to_string()).unwrap_or_default();
        if old_filter != mapped.wmi_filter {
            changes.extend(AttributeChange::new(
                self.attributes(),
                "gPCWQLFilter",
                &mapped.wmi_filter,
            ));
        }
        let mut plan = self.plan_with(changes, Sides::default())?;
        if let (Some(from), Some(to)) = (now.security_descriptor, mapped.descriptor)
            && !is_same_security(&from, &to)
        {
            // After the versions, which show an interruption, and before the files, which inherit the permissions.
            let at = usize::from(matches!(plan.steps.first(), Some(Step::ModifyObject { .. })));
            let steps = [
                Step::SetSecurity {
                    dn: self.dn().to_owned(),
                    from,
                    to,
                    account: "all accounts".to_owned(),
                },
                Step::SecureFolder {
                    path: self.folder().to_owned(),
                    dn: self.dn().to_owned(),
                },
            ];
            plan.steps.splice(at..at, steps);
        }
        plan.warnings.extend(mapped.warnings);
        Ok(plan)
    }
}
