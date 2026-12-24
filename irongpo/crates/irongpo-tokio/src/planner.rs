use std::hash::{BuildHasher, RandomState};

use irongpo_core::{
    Backup, Edit, GpoLink, GpoLinks, GpoPath, GpoVersion, GptIni, Guid, NewPolicy, PermissionLevel, Plan, PolicyFiles,
    RestoreOptions, ScopeKind, Sid, Side, Sides, Step, Warning, default_policy, domain_of, is_same_dn,
    is_sysvol_in_step,
};

use crate::{Client, Error, Result, Sysvol, sysvol};

/// Makes plans for changes, from the present state of the domain. It changes nothing: [`Client::apply`] does.
#[derive(Debug, Clone, Copy)]
pub struct Planner<'a> {
    client: &'a Client,
    default_policies: bool,
}

/// What an interruption, or somebody else, left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// The versions of these sides are apart: between the first and the last step of a change of settings.
    Apart { id: Guid, sides: Sides },
    /// The policy has no `gpt.ini`: between the first and the last step of its creation, or the files were deleted.
    NoFiles { id: Guid },
    /// Its `gpt.ini` cannot be read, for this reason. It is empty when the last step of a change was interrupted.
    NotReadable { id: Guid, reason: String },
    /// The files give other permissions than the policy: between the two steps of a change of permissions, or another tool wrote
    /// them.
    OtherPermissions { id: Guid },
    /// There are files without a policy: its deletion stopped before the last step.
    NoPolicy { id: Guid },
    /// A link leads to a policy that is not there.
    DeadLink { container: String, gpo: String },
}

impl Client {
    /// Plans for changes.
    pub const fn plan(&self) -> Planner<'_> {
        Planner {
            client: self,
            default_policies: false,
        }
    }

    /// Finds changes that were interrupted. All of them can also be on their way between domain controllers, or somebody may be at
    /// work: look again some time later before a [repair](Planner::repair).
    pub async fn problems(&self) -> Result<Vec<Problem>> {
        // The folders first: a policy that is made meanwhile is then no folder without a policy.
        let folder = format!(r"{}\Policies", self.controller().domain);
        let folders = self.tree.list_directory(&folder).await?;
        let found = self.policies().await?;
        let mut problems = Vec::new();
        let mut known = Vec::new();
        for policy in &found.policies {
            let Some(id) = policy.container.id() else { continue };
            known.push(policy.container.dn.as_str());
            match (&policy.sysvol, policy.versions()) {
                (Sysvol::Missing, _) => problems.push(Problem::NoFiles { id }),
                (Sysvol::NotReadable(reason), _) => problems.push(Problem::NotReadable {
                    id,
                    reason: reason.clone(),
                }),
                (_, Some(versions)) if !versions.apart().is_empty() => problems.push(Problem::Apart {
                    id,
                    sides: versions.apart(),
                }),
                _ => {}
            }
            if let (Sysvol::Found(_), Some(descriptor), Some(path)) = (
                &policy.sysvol,
                &policy.container.security_descriptor,
                self.folder(&policy.container),
            ) {
                let folder = sysvol::security(&self.tree, &path).await?;
                // A list that cannot be compared is not known to be another one.
                if is_sysvol_in_step(descriptor, &folder).is_ok_and(|is_in_step| !is_in_step) {
                    problems.push(Problem::OtherPermissions { id });
                }
            }
        }
        known.extend(found.malformed.iter().map(|(dn, _)| dn.as_str()));
        let is_known = |gpo: &str| known.iter().any(|dn| is_same_dn(dn, gpo));
        let ids = folders.iter().filter(|entry| entry.is_directory());
        for id in ids.filter_map(|entry| entry.file_name.parse::<Guid>().ok()) {
            if !is_known(&self.policy_dn(id)) {
                problems.push(Problem::NoPolicy { id });
            }
        }
        for scope in self.all_links().await? {
            for link in &scope.links.links {
                let is_here =
                    domain_of(&link.gpo).is_some_and(|domain| domain.eq_ignore_ascii_case(&self.controller().domain));
                if is_here && !is_known(&link.gpo) {
                    problems.push(Problem::DeadLink {
                        container: scope.dn.clone(),
                        gpo: link.gpo.clone(),
                    });
                }
            }
        }
        Ok(problems)
    }
}

/// An identifier for a new policy. It only has to be one that no other policy has: adding an object with the name of another
/// fails.
fn new_id() -> Guid {
    let half = || u128::from(RandomState::new().hash_one(std::time::SystemTime::now()));
    let bits = (half() << 64) | half();
    // Version 4 of RFC 9562, as Windows makes them.
    Guid::new(bits & !(0xF << 76) & !(0x3 << 62) | (0x4 << 76) | (0x2 << 62))
}

impl Planner<'_> {
    /// Allows changes of "Default Domain Policy" and "Default Domain Controllers Policy". They can never be deleted.
    #[must_use]
    pub const fn allow_default_policies(mut self) -> Self {
        self.default_policies = true;
        self
    }

    fn check(self, id: Guid) -> Result<()> {
        if default_policy::contains(id) && !self.default_policies {
            return Err(Error::Refused(format!("{id} is a default policy of the domain")));
        }
        Ok(())
    }

    /// The object of a policy that may be changed, with all its attributes, and its folder.
    async fn object(self, id: Guid) -> Result<(String, String, Vec<(String, Vec<u8>)>)> {
        self.check(id)?;
        let dn = self.client.policy_dn(id);
        let container = self.client.container(&dn).await?;
        let container = container.ok_or_else(|| Error::NotFound(format!("policy {id}")))?;
        let folder = self
            .client
            .folder(&container)
            .ok_or_else(|| Error::NoFiles(String::from("they are not where the policies of the domain are")))?;
        let attributes = self.client.attributes(&dn).await?;
        let attributes = attributes.ok_or_else(|| Error::NotFound(format!("policy {id}")))?;
        Ok((dn, folder, attributes))
    }

    /// A new policy, without settings, links, or limits on whom it is for. Gives its identifier too.
    pub fn create(self, name: &str) -> Result<(Guid, Plan)> {
        let id = new_id();
        let plan = NewPolicy {
            dn: self.client.policy_dn(id),
            domain: self.client.controller().domain.clone(),
            id,
            name: name.to_owned(),
            version: GpoVersion::default(),
            attributes: Vec::new(),
            files: PolicyFiles::default(),
        }
        .plan()?;
        Ok((id, plan))
    }

    /// The settings of a policy, to change. [`Edit::plan`] then has the plan.
    pub async fn edit(self, id: Guid) -> Result<Edit> {
        let (dn, folder, attributes) = self.object(id).await?;
        let files = sysvol::read_folder(&self.client.tree, &folder).await?;
        Ok(Edit::new(dn, folder, attributes, files)?)
    }

    /// A new policy from a backup, with another identifier, and with this name or that of the backup. It gets no links: see
    /// [`Backup::links`](Backup). Gives its identifier too.
    pub async fn restore(self, backup: &Backup, name: Option<&str>, options: &RestoreOptions) -> Result<(Guid, Plan)> {
        let id = new_id();
        let options = self.with_domain(options).await?;
        let domain = &self.client.controller().domain;
        let (policy, warnings) = NewPolicy::from_backup(backup, self.client.policy_dn(id), domain, id, name, &options)?;
        let mut plan = policy.plan()?;
        plan.warnings = warnings;
        Ok((id, plan))
    }

    /// Puts a backup in place of all settings of a policy, which may be another one than that of the backup. Its name and its
    /// links stay.
    pub async fn restore_over(self, id: Guid, backup: &Backup, options: &RestoreOptions) -> Result<Plan> {
        let options = self.with_domain(options).await?;
        let edit = self.edit(id).await?;
        Ok(edit.plan_restore(backup, &self.client.controller().domain, &options)?)
    }

    async fn with_domain(self, options: &RestoreOptions) -> Result<RestoreOptions> {
        let mut options = options.clone();
        if options.domain_sid.is_none() {
            let attributes = self
                .client
                .attributes(self.client.domain_dn())
                .await?
                .unwrap_or_default();
            let sid = attributes
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("objectSid"));
            options.domain_sid = sid.and_then(|(_, sid)| Sid::from_bytes(sid));
        }
        Ok(options)
    }

    pub async fn rename(self, id: Guid, name: &str) -> Result<Plan> {
        let (dn, _, attributes) = self.object(id).await?;
        Ok(Plan::rename(&dn, &attributes, name)?)
    }

    /// Disables or enables the settings of the computer or those of the user.
    pub async fn set_disabled(self, id: Guid, side: Side, is_disabled: bool) -> Result<Plan> {
        let (dn, _, attributes) = self.object(id).await?;
        Ok(Plan::set_disabled(&dn, &attributes, side, is_disabled)?)
    }

    /// Security filtering and delegation: what one account may do with a policy, and whether it gets it. `None` takes
    /// everything from the account.
    pub async fn set_permission(
        self,
        id: Guid,
        account: &Sid,
        permission: Option<(PermissionLevel, bool)>,
    ) -> Result<Plan> {
        let (dn, folder, attributes) = self.object(id).await?;
        Ok(Plan::set_permission(&dn, &folder, &attributes, account, permission)?)
    }

    /// Deletes a policy, with its links in this domain and in the sites. Links in other domains stay.
    pub async fn delete(self, id: Guid) -> Result<Plan> {
        if default_policy::contains(id) {
            return Err(Error::Refused(format!(
                "{id} is a default policy of the domain, and is never deleted"
            )));
        }
        let (dn, folder, _) = self.object(id).await?;
        let mut unlinked = Vec::new();
        for scope in self.client.all_links().await? {
            if scope.links.links.iter().any(|link| is_same_dn(&link.gpo, &dn)) {
                let plan = self.change_links(&scope.dn, |links| {
                    links.remove(&dn);
                });
                unlinked.push(plan.await?);
            }
        }
        Ok(Plan::delete(&dn, &folder, unlinked))
    }

    /// Changes the links of a site, a domain or an organizational unit, in any way that [`GpoLinks`] can.
    pub async fn change_links(self, container: &str, change: impl FnOnce(&mut GpoLinks)) -> Result<Plan> {
        let scope = self.client.links(container).await?;
        let mut links = scope.links.clone();
        change(&mut links);
        // Without the link that works, a default policy does nothing.
        for id in [default_policy::DOMAIN, default_policy::DOMAIN_CONTROLLERS] {
            let gpo = self.client.policy_dn(id);
            let works = |links: &GpoLinks| {
                let mut links = links.links.iter();
                links.any(|link| !link.is_disabled() && is_same_dn(&link.gpo, &gpo))
            };
            if works(&scope.links) && !works(&links) {
                self.check(id)?;
            }
        }
        let attributes = self.client.attributes(&scope.dn).await?.unwrap_or_default();
        Ok(Plan::set_links(&scope.dn, &attributes, &links)?)
    }

    /// Links a policy with this order: 1 is the strongest, and one that is too large the weakest.
    pub async fn link(self, container: &str, id: Guid, order: usize) -> Result<Plan> {
        let dn = self.client.policy_dn(id);
        if self.client.container(&dn).await?.is_none() {
            return Err(Error::NotFound(format!("policy {id}")));
        }
        let scope = self.client.links(container).await?;
        if scope.links.links.iter().any(|link| is_same_dn(&link.gpo, &dn)) {
            return Err(Error::Refused(format!("{container} has a link to {id} already")));
        }
        self.change_links(container, |links| links.insert(order, GpoLink::new(dn)))
            .await
    }

    pub async fn unlink(self, container: &str, id: Guid) -> Result<Plan> {
        self.change_link(container, id, |links, dn| {
            links.remove(dn);
        })
        .await
    }

    /// Moves a link to another order.
    pub async fn move_link(self, container: &str, id: Guid, order: usize) -> Result<Plan> {
        self.change_link(container, id, |links, dn| {
            if let Some(link) = links.find_mut(dn).cloned() {
                links.remove(dn);
                links.insert(order, link);
            }
        })
        .await
    }

    pub async fn set_link_enforced(self, container: &str, id: Guid, is_enforced: bool) -> Result<Plan> {
        self.change_link(container, id, |links, dn| {
            if let Some(link) = links.find_mut(dn) {
                link.set_enforced(is_enforced);
            }
        })
        .await
    }

    pub async fn set_link_disabled(self, container: &str, id: Guid, is_disabled: bool) -> Result<Plan> {
        self.change_link(container, id, |links, dn| {
            if let Some(link) = links.find_mut(dn) {
                link.set_disabled(is_disabled);
            }
        })
        .await
    }

    async fn change_link(self, container: &str, id: Guid, change: impl FnOnce(&mut GpoLinks, &str)) -> Result<Plan> {
        let dn = self.client.policy_dn(id);
        let scope = self.client.links(container).await?;
        if !scope.links.links.iter().any(|link| is_same_dn(&link.gpo, &dn)) {
            return Err(Error::NotFound(format!("link from {container} to {id}")));
        }
        self.change_links(container, |links| change(links, &dn)).await
    }

    /// Whether a domain or an organizational unit blocks the policies from above that are not enforced.
    pub async fn set_blocks_inheritance(self, container: &str, blocks: bool) -> Result<Plan> {
        let scope = self.client.links(container).await?;
        if scope.kind == ScopeKind::Site {
            return Err(Error::Refused(String::from("nothing is above a site")));
        }
        let attributes = self.client.attributes(&scope.dn).await?.unwrap_or_default();
        Ok(Plan::set_blocks_inheritance(
            &scope.dn,
            &attributes,
            scope.options,
            blocks,
        ))
    }

    /// Ends what was interrupted, or takes it back. See the warnings of the plan. It is empty when there is nothing to repair
    /// any more.
    pub async fn repair(self, problem: &Problem) -> Result<Plan> {
        match problem {
            Problem::Apart { id, .. } => Ok(self.edit(*id).await?.plan_repair()?),
            Problem::OtherPermissions { id } => {
                let (dn, path, _) = self.object(*id).await?;
                let folder = sysvol::security(&self.client.tree, &path).await?;
                if is_sysvol_in_step(&self.client.directory.security(&dn).await?, &folder)? {
                    return Ok(Plan::default());
                }
                Ok(Plan {
                    steps: vec![Step::SecureFolder { path, dn }],
                    warnings: Vec::new(),
                })
            }
            Problem::NoFiles { id } | Problem::NotReadable { id, .. } => {
                let (dn, folder, attributes) = self.object(*id).await?;
                let ini = format!(r"{folder}\{}", irongpo_core::file::GPT_INI);
                if self.client.tree.exists(&ini).await? {
                    let data = sysvol::read_file(&self.client.tree, &ini, irongpo_core::MAX_FILE).await?;
                    if GptIni::parse(&data).is_ok() {
                        return Ok(Plan::default());
                    }
                }
                let items = sysvol::list(&self.client.tree, &folder).await?;
                let mut files = items.iter().filter(|item| !item.is_folder);
                let has_files = files.any(|item| !item.path.eq_ignore_ascii_case(&ini));
                Ok(Plan::restore_folder(&dn, &folder, &attributes, has_files)?)
            }
            Problem::NoPolicy { id } => {
                if default_policy::contains(*id) {
                    return Err(Error::Refused(format!("{id} is a default policy of the domain")));
                }
                if self.client.attributes(&self.client.policy_dn(*id)).await?.is_some() {
                    return Ok(Plan::default());
                }
                let path = GpoPath::new(&self.client.controller().domain, *id)?.folder();
                Ok(Plan {
                    steps: vec![Step::DeleteFolder { path }],
                    warnings: vec![Warning::MayBeOnItsWay],
                })
            }
            Problem::DeadLink { container, gpo } => {
                if self.client.attributes(gpo).await?.is_some() {
                    return Ok(Plan::default());
                }
                let plan = self.change_links(container, |links| {
                    links.remove(gpo);
                });
                let mut plan = plan.await?;
                plan.warnings.push(Warning::MayBeOnItsWay);
                Ok(plan)
            }
        }
    }
}
