use std::collections::HashSet;

use irongpo_core::{
    AppliedPolicies, Gpo, Loopback, Outcome, RegistryPolicy, Scope, ScopeKind, Sid, Side, Target, applied_policies,
    file, is_same_dn, scopes_of,
};

use crate::{Client, Error, Policy, Result, Sysvol, sysvol};

/// A user or a computer, with everything that entries of access lists may call it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub dn: String,
    /// Its own, those of all its groups, and those that every account has.
    pub sids: HashSet<Sid>,
}

/// How a computer combines the policies of its place with those of its users, and which policy says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackMode {
    pub mode: Loopback,
    /// The policy that sets it, unless none does, or the caller did.
    pub policy: Option<String>,
    /// Whether a stronger policy than that sets it too, of which only the computer can tell whether it applies.
    pub is_uncertain: bool,
}

/// The policies of the containers of one account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyList {
    /// The containers, the nearest first.
    pub scopes: Vec<Scope>,
    /// The policies with a link in them.
    pub policies: Vec<Policy>,
    /// Which of them apply, the strongest first.
    pub applied: AppliedPolicies,
}

/// What applies to a computer or a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultingPolicies {
    /// For a computer, one list. For a user, that of the user, that of the place of the computer, or both: every policy of
    /// the first list is then stronger than those of the second.
    pub lists: Vec<PolicyList>,
    pub loopback: LoopbackMode,
}

/// What else decides over the policies of a user.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserOptions {
    /// The computer that the user logs on to, by its distinguished name or `sAMAccountName` (`PC1$`). Without it, there is no
    /// loopback processing, and it is taken to be able to read the policies.
    pub computer: Option<String>,
    /// The site of the computer. Without it, the links of sites are left out. See [`Client::site_of`].
    pub site: Option<String>,
    /// Instead of what the policies of the computer say about it.
    pub loopback: Option<Loopback>,
}

impl Client {
    /// An account by its distinguished name or `sAMAccountName`.
    pub async fn account(&self, name: &str) -> Result<Account> {
        let not_found = || Error::NotFound(format!("account {name:?}"));
        let dn = self.directory.account_dn(name).await?;
        let entry = self
            .directory
            .entry(&dn, None, &["objectSid", "tokenGroups"], false)
            .await?
            .ok_or_else(not_found)?;
        let mut sids = HashSet::new();
        for attribute in ["objectSid", "tokenGroups"] {
            let values = entry.attribute(attribute).map(|found| found.values.as_slice());
            for value in values.unwrap_or_default() {
                let sid = Sid::from_bytes(value);
                sids.insert(sid.ok_or_else(|| Error::Controller(format!("{attribute} of {dn} is no SID")))?);
            }
        }
        if sids.is_empty() {
            return Err(not_found());
        }
        for everyone in ["S-1-1-0", "S-1-5-11"] {
            sids.insert(everyone.parse()?);
        }
        Ok(Account {
            dn: entry.object_name,
            sids,
        })
    }

    /// The policies that apply to a computer, by its distinguished name or `sAMAccountName` (`PC1$`). Without its site, the
    /// links of sites are left out: see [`Client::site_of`].
    pub async fn policies_of_computer(&self, computer: &str, site: Option<&str>) -> Result<ResultingPolicies> {
        let computer = self.account(computer).await?;
        let list = self.list_of_computer(&computer, site).await?;
        let loopback = self.loopback(&list).await?;
        Ok(ResultingPolicies {
            lists: vec![list],
            loopback,
        })
    }

    /// The policies that apply to a user, by its distinguished name or `sAMAccountName`.
    pub async fn policies_of_user(&self, user: &str, options: &UserOptions) -> Result<ResultingPolicies> {
        let user = self.account(user).await?;
        let site = options.site.as_deref();
        let computer = match &options.computer {
            Some(computer) => Some(self.account(computer).await?),
            None => None,
        };
        let loopback = match (&computer, options.loopback) {
            (None, Some(Loopback::Merge | Loopback::Replace)) => {
                return Err(Error::NotFound(String::from(
                    "computer, which loopback processing needs",
                )));
            }
            (Some(computer), None) => {
                let list = self.list_of_computer(computer, site).await?;
                self.loopback(&list).await?
            }
            (_, mode) => LoopbackMode {
                mode: mode.unwrap_or(Loopback::Off),
                policy: None,
                is_uncertain: false,
            },
        };
        let target = Target {
            side: Side::User,
            sids: user.sids,
            computer_sids: computer.as_ref().map(|computer| computer.sids.clone()),
        };
        let mut lists = Vec::new();
        if let Some(computer) = computer.filter(|_| loopback.mode != Loopback::Off) {
            lists.push(self.list(&computer.dn, site, &target).await?);
        }
        if loopback.mode != Loopback::Replace {
            lists.push(self.list(&user.dn, site, &target).await?);
        }
        Ok(ResultingPolicies { lists, loopback })
    }

    async fn list_of_computer(&self, computer: &Account, site: Option<&str>) -> Result<PolicyList> {
        let target = Target {
            side: Side::Machine,
            sids: computer.sids.clone(),
            computer_sids: None,
        };
        self.list(&computer.dn, site, &target).await
    }

    async fn list(&self, dn: &str, site: Option<&str>, target: &Target) -> Result<PolicyList> {
        let mut names = scopes_of(dn);
        if let Some(site) = site {
            names.push((ScopeKind::Site, self.directory.site_dn(site)?));
        }
        let mut scopes = Vec::new();
        for (kind, name) in names {
            let scope = self.links(&name).await?;
            scopes.push(Scope { kind, ..scope });
        }
        let mut wanted: Vec<&str> = Vec::new();
        for link in scopes.iter().flat_map(|scope| &scope.links.links) {
            if !link.is_disabled() && !wanted.iter().any(|known| is_same_dn(known, &link.gpo)) {
                wanted.push(&link.gpo);
            }
        }
        let mut containers = Vec::new();
        for gpo in wanted {
            containers.extend(self.container(gpo).await?);
        }
        let policies = self.with_sysvol(containers).await;
        let gpos: Vec<_> = policies
            .iter()
            .map(|policy| Gpo {
                container: policy.container.clone(),
                sysvol_version: match &policy.sysvol {
                    Sysvol::Found(ini) => Some(ini.version()),
                    _ => None,
                },
            })
            .collect();
        let applied = applied_policies(&scopes, &gpos, target);
        Ok(PolicyList {
            scopes,
            policies,
            applied,
        })
    }

    /// What the policies of a computer say about loopback processing: the strongest that says anything counts.
    async fn loopback(&self, list: &PolicyList) -> Result<LoopbackMode> {
        let mut is_uncertain = false;
        for applied in &list.applied.policies {
            let does_apply = match applied.outcome {
                Outcome::Applies => true,
                Outcome::NotEvaluated(_) => false,
                Outcome::Denied(_) => continue,
            };
            let policy = applied.gpo.and_then(|at| list.policies.get(at));
            let Some(folder) = policy.and_then(|policy| self.folder(&policy.container)) else {
                continue;
            };
            let path = format!(r"{folder}\{}\{}", Side::Machine.folder(), file::REGISTRY_POLICY);
            let data = match sysvol::read_file(&self.tree, &path, irongpo_core::MAX_FILE).await {
                Ok(data) => data,
                Err(Error::Smb(error)) if error.is_not_found() => continue,
                Err(error) => return Err(error),
            };
            match RegistryPolicy::parse(&data)?.loopback() {
                Some(mode) if does_apply => {
                    return Ok(LoopbackMode {
                        mode,
                        policy: Some(applied.gpo_dn.clone()),
                        is_uncertain,
                    });
                }
                Some(_) => is_uncertain = true,
                None => {}
            }
        }
        Ok(LoopbackMode {
            mode: Loopback::Off,
            policy: None,
            is_uncertain,
        })
    }
}
