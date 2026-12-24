use std::collections::{HashMap, HashSet};

use crate::access::{Access, Right, Sid, check_access};
use crate::{GpoLinks, GpoVersion, GroupPolicyContainer, Side, WmiFilterLink, blocks_inheritance, dn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeKind {
    OrganizationalUnit,
    Domain,
    Site,
}

/// The names of the containers whose links count for a computer or a user: its organizational units, the nearest first, and
/// its domain. Add the site of the computer at the end.
pub fn scopes_of(target_dn: &str) -> Vec<(ScopeKind, String)> {
    let parts = dn::parts(target_dn);
    let mut scopes = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let is_domain = dn::has_type(part, "DC");
        // The target itself has no links.
        if is_domain || (index > 0 && dn::has_type(part, "OU")) {
            let kind = if is_domain {
                ScopeKind::Domain
            } else {
                ScopeKind::OrganizationalUnit
            };
            scopes.push((kind, parts.get(index..).unwrap_or_default().join(",")));
        }
        if is_domain {
            break;
        }
    }
    scopes
}

/// A site, a domain or an organizational unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub kind: ScopeKind,
    pub dn: String,
    /// `gPLink`
    pub links: GpoLinks,
    /// `gPOptions`
    pub options: u32,
}

/// A policy as it was found in both places.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gpo {
    pub container: GroupPolicyContainer,
    /// The version in `gpt.ini`, when it was read.
    pub sysvol_version: Option<GpoVersion>,
}

/// Whose policies are asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Whether these are the settings for a computer or for a user.
    pub side: Side,
    /// The SID of the account, those of all its groups, and the ones that every account has: `S-1-1-0` and `S-1-5-11`.
    pub sids: HashSet<Sid>,
    /// For a user, those of the computer, which reads the policies in its own name since MS16-072. Without them, it is taken
    /// to be able to.
    pub computer_sids: Option<HashSet<Sid>>,
}

/// Why a policy that is linked does not apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Denial {
    /// The link leads to no policy that was handed in: it was deleted, or cannot be read.
    NotFound,
    /// This side of the policy is disabled.
    SideDisabled,
    /// `gPCFunctionalityVersion` is not 2.
    FunctionalityVersion,
    /// The account, or the computer of a user, may not read the policy.
    NotReadable,
    /// No entry of the policy grants "Apply Group Policy" to the account.
    NotGranted,
    /// An entry of the policy denies "Apply Group Policy" to the account.
    Denied,
    /// This side of the policy was never changed: its version is 0 in both places.
    Empty,
}

/// What only the computer or a domain controller can tell.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NotEvaluated {
    /// The policy applies only if this filter gives a result on the computer.
    WmiFilter(WmiFilterLink),
    /// The security descriptor is missing, cannot be read, or has a condition that decides.
    Security,
    /// The version in the directory is 0, and that in `gpt.ini` was not handed in.
    SysvolVersion,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Outcome {
    Applies,
    Denied(Denial),
    /// It applies if all these turn out well.
    NotEvaluated(Vec<NotEvaluated>),
}

/// A policy that is linked where it counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPolicy {
    /// The distinguished name in the link.
    pub gpo_dn: String,
    /// Its place in the list that was handed in, unless it is not there.
    pub gpo: Option<usize>,
    /// The place of the scope in the list that was handed in.
    pub scope: usize,
    /// The order of the link in its scope, from 1.
    pub order: usize,
    pub is_enforced: bool,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkIgnored {
    Disabled,
    /// The scope at this place blocks what comes from above.
    InheritanceBlocked(usize),
}

/// A link that does not count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredLink {
    pub gpo_dn: String,
    pub scope: usize,
    pub order: usize,
    pub reason: LinkIgnored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPolicies {
    /// The strongest first: where two set the same, the first one wins. A computer applies them the other way round. A policy
    /// that is linked twice is here twice.
    pub policies: Vec<AppliedPolicy>,
    pub ignored: Vec<IgnoredLink>,
}

/// Finds the policies that apply, and in which order (MS-GPOL 3.2.5.1).
///
/// `scopes` starts with the container that is nearest to the target, as [`scopes_of`] gives them, and ends with the site.
///
/// The policy that a computer has on its own is weaker than all these. For a computer with loopback processing, which gives
/// users the policies of the place where the computer is: use the scopes of the computer with the SIDs of the user, instead
/// of those of the user or, to merge, as well; those of the computer are then the stronger ones.
pub fn applied_policies(scopes: &[Scope], gpos: &[Gpo], target: &Target) -> AppliedPolicies {
    let by_dn: HashMap<String, usize> = gpos
        .iter()
        .enumerate()
        .rev()
        .map(|(index, gpo)| (dn::normalized(&gpo.container.dn), index))
        .collect();
    let mut outcomes = HashMap::new();
    let mut normal = Vec::new();
    let mut enforced = Vec::new();
    let mut ignored = Vec::new();
    let mut blocked_by = None;
    for (index, scope) in scopes.iter().enumerate() {
        let mut enforced_here = Vec::new();
        for (order, link) in scope.links.by_order() {
            let reason = if link.is_disabled() {
                Some(LinkIgnored::Disabled)
            } else if link.is_enforced() {
                None
            } else {
                blocked_by.map(LinkIgnored::InheritanceBlocked)
            };
            if let Some(reason) = reason {
                ignored.push(IgnoredLink {
                    gpo_dn: link.gpo.clone(),
                    scope: index,
                    order,
                    reason,
                });
                continue;
            }
            let gpo = by_dn.get(&dn::normalized(&link.gpo)).copied();
            let outcome = match gpo.and_then(|at| gpos.get(at).map(|gpo| (at, gpo))) {
                Some((at, gpo)) => outcomes.entry(at).or_insert_with(|| outcome(gpo, target)).clone(),
                None => Outcome::Denied(Denial::NotFound),
            };
            let list = if link.is_enforced() {
                &mut enforced_here
            } else {
                &mut normal
            };
            list.push(AppliedPolicy {
                gpo_dn: link.gpo.clone(),
                gpo,
                scope: index,
                order,
                is_enforced: link.is_enforced(),
                outcome,
            });
        }
        enforced.push(enforced_here);
        if blocked_by.is_none() && blocks_inheritance(scope.options) {
            blocked_by = Some(index);
        }
    }

    // The enforced links of the farthest container are the strongest.
    let policies = enforced.into_iter().rev().flatten().chain(normal).collect();
    AppliedPolicies { policies, ignored }
}

fn outcome(gpo: &Gpo, target: &Target) -> Outcome {
    let container = &gpo.container;
    let side = target.side;
    if container.functionality_version != Some(2) {
        return Outcome::Denied(Denial::FunctionalityVersion);
    }
    if container.flags.is_disabled(side) {
        return Outcome::Denied(Denial::SideDisabled);
    }

    let mut open = Vec::new();
    let check = |sids: &HashSet<Sid>, right| match &container.security_descriptor {
        Some(descriptor) => check_access(descriptor, sids, right),
        None => Access::NotEvaluated,
    };
    let checks = [
        (Some(&target.sids), Right::Read),
        (target.computer_sids.as_ref(), Right::Read),
        (Some(&target.sids), Right::Apply),
    ];
    for (sids, right) in checks {
        let denial = match sids.map(|sids| check(sids, right)) {
            None | Some(Access::Granted) => continue,
            Some(Access::NotEvaluated) => {
                if open.is_empty() {
                    open.push(NotEvaluated::Security);
                }
                continue;
            }
            Some(Access::Denied | Access::NotGranted) if right == Right::Read => Denial::NotReadable,
            Some(Access::Denied) => Denial::Denied,
            Some(Access::NotGranted) => Denial::NotGranted,
        };
        return Outcome::Denied(denial);
    }

    if container.version.side(side) == 0 {
        match gpo.sysvol_version {
            Some(version) if version.side(side) == 0 => return Outcome::Denied(Denial::Empty),
            Some(_) => {}
            None => open.push(NotEvaluated::SysvolVersion),
        }
    }
    open.extend(container.wmi_filter.clone().map(NotEvaluated::WmiFilter));
    if open.is_empty() {
        Outcome::Applies
    } else {
        Outcome::NotEvaluated(open)
    }
}
