use crate::plan::{add_parents, check_name, folder_again};
use crate::{
    AttributeChange, Error, Extensions, GpoLinks, GpoVersion, GroupPolicyContainer, Guid, Plan, PolicyFiles,
    RegistryPolicy, Result, Scripts, SecurityTemplate, Side, Sides, Step, Versions, Warning, extension, file,
    set_permission,
};

/// The policies that every domain has.
pub mod default_policy {
    use crate::Guid;

    pub const DOMAIN: Guid = Guid::new(0x31B2F340_016D_11D2_945F_00C04FB984F9);
    pub const DOMAIN_CONTROLLERS: Guid = Guid::new(0x6AC1786C_016F_11D2_945F_00C04FB984F9);

    pub fn contains(id: Guid) -> bool {
        id == DOMAIN || id == DOMAIN_CONTROLLERS
    }
}

/// A policy with changes that are not written yet. [`plan`](Self::plan) says what writing them will do.
///
/// The settings that are known here bring the entry of their extension with them, without which a computer does not look at
/// them. For other files, see [`extensions_mut`](Self::extensions_mut).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    dn: String,
    /// Below the share.
    folder: String,
    attributes: Vec<(String, Vec<u8>)>,
    before: PolicyFiles,
    versions: Versions,
    files: PolicyFiles,
    machine: Extensions,
    user: Extensions,
}

impl Edit {
    /// Takes a policy as it is in both places. `folder` is where its files are, below the share.
    pub fn new(
        dn: impl Into<String>,
        folder: impl Into<String>,
        attributes: Vec<(String, Vec<u8>)>,
        files: PolicyFiles,
    ) -> Result<Self> {
        let dn = dn.into();
        let container = container(&dn, &attributes)?;
        let ini = files
            .gpt_ini()?
            .ok_or_else(|| Error::not_writable("policy", "it has no gpt.ini, and needs a repair first"))?;
        Ok(Self {
            dn,
            folder: folder.into(),
            attributes,
            before: files.clone(),
            versions: Versions {
                directory: container.version,
                sysvol: ini.version(),
            },
            files,
            machine: container.machine_extensions,
            user: container.user_extensions,
        })
    }

    /// The files with the changes.
    pub const fn files(&self) -> &PolicyFiles {
        &self.files
    }

    /// Before the change.
    pub const fn versions(&self) -> Versions {
        self.versions
    }

    /// Writes a file below `Machine` or `User`, or deletes it. Those that are known here have methods of their own.
    pub fn set_file(&mut self, path: &str, data: Option<Vec<u8>>) -> Result<()> {
        let path = crate::path::names(path)?.join("\\");
        if side_of(&path).is_none() {
            return Err(Error::not_writable("policy", format!("{path:?} is of no side")));
        }
        self.files.set(&path, data);
        Ok(())
    }

    /// The administrative templates. A policy without entries deletes the file.
    pub fn set_registry(&mut self, side: Side, policy: &RegistryPolicy) -> Result<()> {
        let data = (!policy.entries.is_empty()).then(|| policy.to_bytes()).transpose()?;
        let is_there = data.is_some();
        self.files.set(&of_side(side, file::REGISTRY_POLICY), data);
        let tool = match side {
            Side::Machine => extension::REGISTRY_MACHINE_TOOL,
            Side::User => extension::REGISTRY_USER_TOOL,
        };
        self.set_extension(side, extension::REGISTRY, tool, is_there);
        Ok(())
    }

    /// The security settings, or `None` to delete them.
    pub fn set_security_template(&mut self, template: Option<&SecurityTemplate>) {
        self.files.set(
            &of_side(Side::Machine, file::SECURITY_TEMPLATE),
            template.map(SecurityTemplate::to_bytes),
        );
        self.set_extension(
            Side::Machine,
            extension::SECURITY,
            extension::SECURITY_TOOL,
            template.is_some(),
        );
    }

    /// The list of scripts, or `None` to delete it. The scripts themselves are files: see [`set_file`](Self::set_file).
    pub fn set_scripts(&mut self, side: Side, scripts: Option<&Scripts>) {
        self.set_script_list(side, file::SCRIPTS, scripts);
    }

    /// The list of PowerShell scripts, or `None` to delete it.
    pub fn set_power_shell_scripts(&mut self, side: Side, scripts: Option<&Scripts>) {
        self.set_script_list(side, file::POWERSHELL_SCRIPTS, scripts);
    }

    fn set_script_list(&mut self, side: Side, path: &str, scripts: Option<&Scripts>) {
        self.files.set(&of_side(side, path), scripts.map(Scripts::to_bytes));
        let is_there = [file::SCRIPTS, file::POWERSHELL_SCRIPTS]
            .iter()
            .any(|path| self.files.get(&of_side(side, path)).is_some());
        let tool = match side {
            Side::Machine => extension::SCRIPTS_MACHINE_TOOL,
            Side::User => extension::SCRIPTS_USER_TOOL,
        };
        self.set_extension(side, extension::SCRIPTS, tool, is_there);
    }

    /// The extensions that a computer calls for one side.
    pub const fn extensions_mut(&mut self, side: Side) -> &mut Extensions {
        match side {
            Side::Machine => &mut self.machine,
            Side::User => &mut self.user,
        }
    }

    fn set_extension(&mut self, side: Side, id: Guid, tool: Guid, is_there: bool) {
        let extensions = self.extensions_mut(side);
        if is_there {
            extensions.add(id, tool);
        } else {
            extensions.remove(id);
        }
    }

    /// Puts all files and extensions of another policy in place of those of this one.
    pub(crate) fn replace(&mut self, files: &PolicyFiles, machine: Extensions, user: Extensions) {
        let is_gone = |path: &str| files.get(path).is_none() && !path.eq_ignore_ascii_case(file::GPT_INI);
        let gone: Vec<_> = self.files.files().iter().map(|file| file.path.clone()).collect();
        for path in gone.iter().filter(|path| is_gone(path)) {
            self.files.set(path, None);
        }
        for file in files.files() {
            if !file.path.eq_ignore_ascii_case(file::GPT_INI) {
                self.files.set(&file.path, Some(file.data.clone()));
            }
        }
        (self.machine, self.user) = (machine, user);
    }

    pub(crate) fn dn(&self) -> &str {
        &self.dn
    }

    pub(crate) fn folder(&self) -> &str {
        &self.folder
    }

    pub(crate) fn attributes(&self) -> &[(String, Vec<u8>)] {
        &self.attributes
    }

    pub(crate) fn container(&self) -> Result<GroupPolicyContainer> {
        container(&self.dn, &self.attributes)
    }

    /// Writes the changes: first the versions and the extensions in the directory, then the files, and `gpt.ini` last. Without
    /// changes, there are no steps.
    pub fn plan(&self) -> Result<Plan> {
        self.plan_with(Vec::new(), Sides::default())
    }

    /// The same with more changes in the directory, and with sides whose version changes in any case.
    pub(crate) fn plan_with(&self, mut changes: Vec<AttributeChange>, mut sides: Sides) -> Result<Plan> {
        for (name, extensions, side) in [
            ("gPCMachineExtensionNames", &self.machine, Side::Machine),
            ("gPCUserExtensionNames", &self.user, Side::User),
        ] {
            let text = extensions.to_string();
            // Windows leaves a space of an empty list.
            if text.is_empty() && container(&self.dn, &self.attributes)?.extensions(side).list.is_empty() {
                continue;
            }
            if let Some(change) = AttributeChange::new(&self.attributes, name, &text) {
                changes.push(change);
                sides.set(side);
            }
        }
        let mut writes = Vec::new();
        let mut known: Vec<_> = self.before.folders().iter().map(|path| path.to_lowercase()).collect();
        for file in self.files.files() {
            if self.before.get(&file.path) != Some(&file.data) {
                add_parents(&mut writes, &mut known, &self.folder, &file.path);
                writes.push(Step::WriteFile {
                    path: format!(r"{}\{}", self.folder, file.path),
                    data: file.data.clone(),
                });
                side_of(&file.path).into_iter().for_each(|side| sides.set(side));
            }
        }
        for file in self.before.files() {
            if self.files.get(&file.path).is_none() {
                writes.push(Step::DeleteFile {
                    path: format!(r"{}\{}", self.folder, file.path),
                });
                side_of(&file.path).into_iter().for_each(|side| sides.set(side));
            }
        }
        let mut plan = Plan::default();
        if sides.is_empty() {
            // Files of no side, such as a comment on the policy, have no version.
            if !changes.is_empty() {
                plan.steps.push(self.modify(changes));
            }
            plan.steps.extend(writes);
            return Ok(plan);
        }
        let change = self.versions.raise(sides);
        changes.extend(self.version_change(change.directory.to));
        plan.steps.push(self.modify(changes));
        plan.steps.extend(writes);
        plan.steps.push(self.gpt_ini(change.sysvol.to)?);
        let apart = self.versions.apart();
        let left = Sides {
            machine: apart.machine && !sides.machine,
            user: apart.user && !sides.user,
        };
        if !left.is_empty() {
            plan.warnings.push(Warning::Apart(left));
        }
        Ok(plan)
    }

    /// Brings the versions together after an interrupted change. See [`Versions::repair`].
    pub fn plan_repair(&self) -> Result<Plan> {
        let mut plan = Plan::default();
        if !self.versions.apart().is_empty() {
            let change = self.versions.repair();
            let changes = self.version_change(change.directory.to).into_iter().collect();
            plan.steps = vec![self.modify(changes), self.gpt_ini(change.sysvol.to)?];
            plan.warnings = vec![Warning::FilesMayBeOld, Warning::MayBeOnItsWay];
        }
        Ok(plan)
    }

    fn version_change(&self, to: GpoVersion) -> Option<AttributeChange> {
        AttributeChange::new(&self.attributes, "versionNumber", &to.to_attribute())
    }

    fn modify(&self, changes: Vec<AttributeChange>) -> Step {
        Step::ModifyObject {
            dn: self.dn.clone(),
            changes,
        }
    }

    fn gpt_ini(&self, version: GpoVersion) -> Result<Step> {
        let mut ini = self
            .before
            .gpt_ini()?
            .ok_or_else(|| Error::not_writable("policy", "it has no gpt.ini"))?;
        ini.set_version(version)?;
        // Under the name that the file has.
        let name = self
            .before
            .files()
            .iter()
            .find(|file| file.path.eq_ignore_ascii_case(file::GPT_INI))
            .map_or(file::GPT_INI, |file| file.path.as_str());
        Ok(Step::WriteFile {
            path: format!(r"{}\{name}", self.folder),
            data: ini.to_bytes(),
        })
    }
}

fn container(dn: &str, attributes: &[(String, Vec<u8>)]) -> Result<GroupPolicyContainer> {
    let attributes = attributes.iter().map(|(name, value)| (name.as_str(), value.as_slice()));
    GroupPolicyContainer::from_attributes(dn, attributes)
}

fn of_side(side: Side, path: &str) -> String {
    format!(r"{}\{path}", side.folder())
}

fn side_of(path: &str) -> Option<Side> {
    let (folder, _) = path.split_once('\\')?;
    [Side::Machine, Side::User]
        .into_iter()
        .find(|side| side.folder().eq_ignore_ascii_case(folder))
}

fn modify(dn: &str, change: Option<AttributeChange>) -> Plan {
    let steps = change.map(|change| Step::ModifyObject {
        dn: dn.to_owned(),
        changes: vec![change],
    });
    Plan {
        steps: steps.into_iter().collect(),
        warnings: Vec::new(),
    }
}

/// Changes of the object of a policy alone. They do not change its version, as with the tools of Windows.
impl Plan {
    /// Another `displayName`.
    pub fn rename(dn: &str, attributes: &[(String, Vec<u8>)], name: &str) -> Result<Self> {
        check_name(name)?;
        Ok(modify(dn, AttributeChange::new(attributes, "displayName", name)))
    }

    /// Disables or enables one half.
    pub fn set_disabled(dn: &str, attributes: &[(String, Vec<u8>)], side: Side, is_disabled: bool) -> Result<Self> {
        let mut flags = container(dn, attributes)?.flags;
        if flags.is_disabled(side) == is_disabled {
            return Ok(Self::default());
        }
        flags.set_disabled(side, is_disabled);
        let flags = flags.0.cast_signed().to_string();
        Ok(modify(dn, AttributeChange::new(attributes, "flags", &flags)))
    }

    /// Gives an account a level, and says whether the policy applies to it; `None` takes everything from it. This replaces
    /// all entries of the account, also those that deny, but not the inherited ones.
    pub fn set_permission(
        dn: &str,
        folder: &str,
        attributes: &[(String, Vec<u8>)],
        account: &crate::Sid,
        permission: Option<(crate::PermissionLevel, bool)>,
    ) -> Result<Self> {
        let from = container(dn, attributes)?
            .security_descriptor
            .ok_or_else(|| Error::not_writable("permissions", "the directory does not show them to this account"))?;
        let to = set_permission(&from, account, permission)?;
        if crate::is_same_security(&from, &to) {
            return Ok(Self::default());
        }
        let accounts = crate::Permissions::parse(&to)?.accounts();
        let mut warnings = Vec::new();
        if !accounts
            .iter()
            .any(|item| item.level > crate::PermissionLevel::None && item.sid.has_all_computers())
        {
            warnings.push(Warning::NotReadableByComputers);
        }
        if !accounts.iter().any(|item| item.applies) {
            warnings.push(Warning::AppliesToNobody);
        }
        Ok(Self {
            steps: vec![
                Step::SetSecurity {
                    dn: dn.to_owned(),
                    from,
                    to,
                    account: account.to_string(),
                },
                Step::SecureFolder {
                    path: folder.to_owned(),
                    dn: dn.to_owned(),
                },
            ],
            warnings,
        })
    }

    /// Other links of a site, a domain or an organizational unit.
    pub fn set_links(dn: &str, attributes: &[(String, Vec<u8>)], links: &GpoLinks) -> Result<Self> {
        let to = links.to_attribute()?;
        let change = AttributeChange::new(attributes, "gPLink", &to)
            // Nothing and a space are the same.
            .filter(|change| {
                change.to.is_some() || change.from.as_ref().is_some_and(|from| !from.trim_ascii().is_empty())
            });
        Ok(modify(dn, change))
    }

    /// Whether a domain or an organizational unit blocks the policies from above. The other options are kept.
    pub fn set_blocks_inheritance(dn: &str, attributes: &[(String, Vec<u8>)], options: u32, blocks: bool) -> Self {
        let to = if blocks { options | 1 } else { options & !1 };
        let to = if to == options {
            None
        } else {
            Some(to.cast_signed().to_string())
        };
        modify(dn, to.and_then(|to| AttributeChange::new(attributes, "gPOptions", &to)))
    }

    /// Takes away the links, then the object, then the files.
    pub fn delete(dn: &str, folder: &str, unlinked: Vec<Self>) -> Self {
        let mut plan = Self::default();
        for other in unlinked {
            plan.steps.extend(other.steps);
        }
        plan.steps.push(Step::DeleteObject { dn: dn.to_owned() });
        plan.steps.push(Step::DeleteFolder {
            path: folder.to_owned(),
        });
        plan
    }

    /// Makes the files again that every policy has, for one without a `gpt.ini` that can be read: its creation was interrupted,
    /// or somebody deleted them. `has_files` says whether there are others, which stay.
    pub fn restore_folder(dn: &str, folder: &str, attributes: &[(String, Vec<u8>)], has_files: bool) -> Result<Self> {
        let version = container(dn, attributes)?.version;
        let mut warnings = vec![Warning::MayBeOnItsWay];
        let mut steps = Vec::new();
        let mut to = version;
        if version != GpoVersion::default() {
            // Not the old version, for which computers may not look at the files again.
            let sides = Sides {
                machine: version.machine != 0,
                user: version.user != 0,
            };
            let versions = Versions {
                directory: version,
                sysvol: GpoVersion::default(),
            };
            to = versions.raise(sides).directory.to;
            let change = AttributeChange::new(attributes, "versionNumber", &to.to_attribute());
            steps = modify(dn, change).steps;
            warnings.push(if has_files {
                Warning::FilesMayBeOld
            } else {
                Warning::SettingsLost
            });
        }
        steps.extend(folder_again(folder, dn, to)?);
        Ok(Self { steps, warnings })
    }
}
