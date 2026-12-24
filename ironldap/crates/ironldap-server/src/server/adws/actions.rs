//! The custom actions ([MS-ADCAP]): the answers of those that read, and what the others need, from what the entries of the directory say.
//!
//! [MS-ADCAP]: https://learn.microsoft.com/openspecs/windows_protocols/ms-adcap/

use core::time::Duration;
use std::collections::{HashMap, HashSet};

use ironldap_adws::actions::{
    ActionError, AuthorizationGroups, ChangeOptionalFeature, DirectGroups, DomainControllerInfo, DomainInfo,
    ForestInfo, GetAuthorizationGroups, GetDirectGroups, GetDomainControllers, GetDomainControllersResponse,
    GetGroupMembers, GroupInfo, GroupKind, GroupMembers, GroupScope, NameFormat, OperationMasterRole, PrincipalInfo,
    TranslateNames, TranslatedName, TranslatedNames, Version,
};
use ironldap_pdu::ad::{OptionalFeatureFlags, guid_string};

use crate::directory::{Directory, Entry};
use crate::dn;
use crate::server::GUID_ATTRIBUTE;

type Answer<T> = Result<T, ActionError>;

/// `DS_NAME_ERROR_NOT_FOUND`.
const NAME_NOT_FOUND: u32 = 2;

pub(super) const VERSION: (i32, i32, &str) = (1, 0, "Active Directory Web Services v1.0");

pub(super) fn version() -> Version {
    let (major, minor, text) = VERSION;
    Version {
        major,
        minor,
        text: Some(text.to_owned()),
    }
}

fn texts(entry: &Entry, attribute: &str) -> Vec<String> {
    let values = entry.values(attribute).iter();
    values
        .filter_map(|value| core::str::from_utf8(value).ok().map(str::to_owned))
        .collect()
}

fn text(entry: &Entry, attribute: &str) -> Option<String> {
    let value = entry.values(attribute).first()?;
    core::str::from_utf8(value).ok().map(str::to_owned)
}

fn number(entry: &Entry, attribute: &str) -> Option<i32> {
    text(entry, attribute)?.parse().ok()
}

fn has_class(entry: &Entry, class: &str) -> bool {
    let mut classes = entry.values("objectClass").iter();
    classes.any(|value| value.eq_ignore_ascii_case(class.as_bytes()))
}

/// The value of the first RDN of a DN.
fn rdn_value(dn: &str) -> Option<String> {
    dn::unescape(dn::split_rdn(dn::rdns(dn).first()?)?.1)
}

fn no_principal() -> ActionError {
    ActionError::Other("Cannot find an object with this identity in this partition.".to_owned())
}

/// The name in DNS of a domain, from its DN.
fn dns_of(dn: &str) -> String {
    let labels = dn::rdns(dn).into_iter().filter_map(dn::split_rdn);
    let labels = labels.filter(|(attribute, _)| attribute.eq_ignore_ascii_case("DC"));
    labels
        .filter_map(|(_, value)| dn::unescape(value))
        .collect::<Vec<_>>()
        .join(".")
}

/// `example.com/Paris/Alice` for `CN=Alice,OU=Paris,DC=example,DC=com`. It says nothing of whether the object exists.
fn canonical_name(dn: &str) -> Option<String> {
    dn::normalize(dn).filter(|key| !key.is_empty())?;
    let rdns = dn::rdns(dn);
    let is_dc = |rdn: &&str| dn::split_rdn(rdn).is_some_and(|(attribute, _)| attribute.eq_ignore_ascii_case("DC"));
    let labels = rdns.iter().rev().take_while(|rdn| is_dc(rdn)).count();
    let (above, domain) = rdns.split_at(rdns.len() - labels);
    let mut name = dns_of(&domain.join(","));
    if above.is_empty() {
        name.push('/');
    }
    for rdn in above.iter().rev() {
        let value = dn::unescape(dn::split_rdn(rdn)?.1)?;
        name.push('/');
        name.push_str(&value.replace('/', "\\/"));
    }
    Some(name)
}

/// The directory, as a domain controller sees it.
pub(super) struct Topology<'a> {
    pub(super) directory: &'a Directory,
}

impl<'a> Topology<'a> {
    fn entry(&self, dn: &str) -> Option<&'a Entry> {
        self.directory.entry_by_key(&dn::normalize(dn)?)
    }

    /// The entry of `dn`, which is in the naming context `partition`.
    pub(super) fn principal(&self, partition: &str, dn: &str) -> Answer<&'a Entry> {
        let partition = self.partition(partition)?;
        let key = dn::normalize(dn).filter(|key| dn::is_under(key, &partition));
        key.and_then(|key| self.directory.entry_by_key(&key))
            .filter(|entry| !entry.values("objectSid").is_empty())
            .ok_or_else(no_principal)
    }

    /// The key of a naming context.
    fn partition(&self, dn: &str) -> Answer<String> {
        let key = dn::normalize(dn);
        let is_it = |context: &String| dn::normalize(context) == key;
        key.clone()
            .filter(|_| self.directory.naming_contexts().iter().any(is_it))
            .ok_or_else(|| ActionError::Other("The partition was not found.".to_owned()))
    }

    /// The naming context that an entry is in.
    fn context_of(&self, dn: &str) -> Option<&'a str> {
        let key = dn::normalize(dn)?;
        let contexts = self.directory.naming_contexts().iter().map(String::as_str);
        contexts
            .filter(|context| dn::normalize(context).is_some_and(|context| dn::is_under(&key, &context)))
            .max_by_key(|context| context.len())
    }

    fn configuration(&self) -> Option<&'a str> {
        let mut contexts = self.directory.naming_contexts().iter();
        let is_it = |context: &&String| {
            dn::rdns(context)
                .first()
                .is_some_and(|rdn| rdn.eq_ignore_ascii_case("CN=Configuration"))
        };
        contexts.find(is_it).map(String::as_str)
    }

    /// The entries of a class at or below a DN.
    fn of_class(&self, base: Option<&str>, class: &str) -> Vec<&'a Entry> {
        let Some(base) = base.and_then(dn::normalize) else {
            return Vec::new();
        };
        let entries = self.directory.subtree("").filter(|(key, _)| dn::is_under(key, &base));
        entries
            .map(|(_, entry)| entry)
            .filter(|entry| has_class(entry, class))
            .collect()
    }

    fn cross_references(&self) -> Vec<&'a Entry> {
        self.of_class(self.configuration(), "crossRef")
    }

    /// The name in DNS of a naming context.
    fn dns_root(&self, context: &str) -> String {
        let key = dn::normalize(context);
        let references = self.cross_references();
        let reference = references
            .iter()
            .find(|reference| text(reference, "nCName").and_then(|name| dn::normalize(&name)) == key);
        reference
            .and_then(|reference| text(reference, "dnsRoot"))
            .unwrap_or_else(|| dns_of(context))
    }

    fn principal_info(&self, entry: &Entry) -> Answer<PrincipalInfo> {
        let incomplete = |name| ActionError::Other(format!("The object {} has no {name}.", entry.dn));
        let guid = entry.values(GUID_ATTRIBUTE).first().and_then(|guid| guid_string(guid));
        let classes = texts(entry, "objectClass");
        Ok(PrincipalInfo {
            dn: entry.dn.clone(),
            name: text(entry, "name").or_else(|| rdn_value(&entry.dn)).unwrap_or_default(),
            class: classes.last().cloned().ok_or_else(|| incomplete("objectClass"))?,
            guid: guid.ok_or_else(|| incomplete(GUID_ATTRIBUTE))?,
            classes,
            domain: self.context_of(&entry.dn).map(|context| self.dns_root(context)),
            sid: entry.values("objectSid").first().cloned(),
            account_name: text(entry, "sAMAccountName"),
        })
    }

    fn group_info(&self, entry: &Entry) -> Answer<GroupInfo> {
        let info = self.principal_info(entry)?;
        let flags = number(entry, "groupType");
        let scope = match flags {
            // Global, domain local (of the domain, and builtin), universal.
            Some(flags) if flags & 0x2 != 0 => GroupScope::Global,
            Some(flags) if flags & 0x5 != 0 => GroupScope::DomainLocal,
            Some(flags) if flags & 0x8 != 0 => GroupScope::Universal,
            _ => GroupScope::Unknown,
        };
        Ok(GroupInfo {
            dn: info.dn,
            name: info.name,
            class: info.class,
            guid: info.guid,
            classes: info.classes,
            domain: info.domain,
            sid: info.sid,
            account_name: info.account_name,
            scope,
            kind: flags.map_or(GroupKind::Unknown, |flags| {
                // The sign bit is that of a security group.
                if flags < 0 {
                    GroupKind::Security
                } else {
                    GroupKind::Distribution
                }
            }),
        })
    }

    /// The SID of the primary group of an account.
    fn primary_group(entry: &Entry) -> Option<Vec<u8>> {
        let rid = text(entry, "primaryGroupID")?.parse::<u32>().ok()?;
        let (domain, _) = entry.values("objectSid").first()?.split_last_chunk::<4>()?;
        Some([domain, &rid.to_le_bytes()].concat())
    }

    pub(super) fn group_members(&self, request: &GetGroupMembers) -> Answer<GroupMembers> {
        let group = self.principal(&request.partition, &request.group)?;
        if !has_class(group, "group") {
            return Err(no_principal());
        }
        let mut by_primary_group: HashMap<Vec<u8>, Vec<&Entry>> = HashMap::new();
        for (_, entry) in self.directory.subtree("") {
            if let Some(group) = Self::primary_group(entry) {
                by_primary_group.entry(group).or_default().push(entry);
            }
        }
        let mut seen = HashSet::from([dn::normalize(&group.dn)]);
        let mut groups = vec![group];
        let mut members = Vec::new();
        while let Some(group) = groups.pop() {
            let sid = group.values("objectSid").first();
            let primary = sid.and_then(|sid| by_primary_group.get(sid)).into_iter().flatten();
            let direct: Vec<_> = texts(group, "member").iter().filter_map(|dn| self.entry(dn)).collect();
            for member in direct.iter().chain(primary) {
                if member.values("objectSid").is_empty() || !seen.insert(dn::normalize(&member.dn)) {
                    continue;
                }
                if request.recursive && has_class(member, "group") {
                    groups.push(member);
                } else {
                    members.push(self.principal_info(member)?);
                }
            }
        }
        Ok(GroupMembers { members })
    }

    /// The groups that `principal` is a member of, `nested`: through others too.
    fn groups_of(&self, principal: &'a Entry, nested: bool) -> Vec<&'a Entry> {
        let mut by_member: HashMap<String, Vec<&Entry>> = HashMap::new();
        let mut by_sid = HashMap::new();
        for (_, group) in self
            .directory
            .subtree("")
            .filter(|(_, entry)| has_class(entry, "group"))
        {
            for member in texts(group, "member").iter().filter_map(|dn| dn::normalize(dn)) {
                by_member.entry(member).or_default().push(group);
            }
            by_sid.extend(group.values("objectSid").first().map(|sid| (sid.clone(), group)));
        }
        let mut seen = HashSet::from([dn::normalize(&principal.dn)]);
        let mut entries = vec![principal];
        let mut found = Vec::new();
        while let Some(entry) = entries.pop() {
            let primary = Self::primary_group(entry).and_then(|sid| by_sid.get(&sid));
            let direct = dn::normalize(&entry.dn).and_then(|key| by_member.get(&key));
            for group in primary.into_iter().chain(direct.into_iter().flatten()) {
                if seen.insert(dn::normalize(&group.dn)) {
                    found.push(*group);
                    if nested {
                        entries.push(group);
                    }
                }
            }
        }
        found
    }

    pub(super) fn direct_groups(&self, request: &GetDirectGroups) -> Answer<DirectGroups> {
        let principal = self.principal(&request.partition, &request.principal)?;
        let resource = match (&request.resource_partition, &request.resource_server) {
            (None, None) => None,
            // The server knows no other one: the partition has to be one of its own.
            (Some(partition), Some(_)) => Some(self.partition(partition)?),
            _ => {
                return Err(ActionError::Argument {
                    name: "ResourceContextServer".to_owned(),
                    message: "ResourceContextServer and ResourceContextPartition go together.".to_owned(),
                });
            }
        };
        let is_wanted = |group: &&Entry| match &resource {
            Some(partition) => dn::normalize(&group.dn).is_some_and(|key| dn::is_under(&key, partition)),
            None => true,
        };
        let groups = self.groups_of(principal, false).into_iter().filter(is_wanted);
        Ok(DirectGroups {
            groups: groups.map(|group| self.group_info(group)).collect::<Answer<_>>()?,
        })
    }

    pub(super) fn authorization_groups(&self, request: &GetAuthorizationGroups) -> Answer<AuthorizationGroups> {
        let principal = self.principal(&request.partition, &request.principal)?;
        let mut groups = Vec::new();
        for group in self.groups_of(principal, true) {
            let group = self.group_info(group)?;
            if group.kind == GroupKind::Security {
                groups.push(group);
            }
        }
        Ok(AuthorizationGroups { groups })
    }

    pub(super) fn translate_names(&self, request: &TranslateNames) -> TranslatedNames {
        let known: HashMap<String, &str> = match request.offered {
            NameFormat::DistinguishedName => HashMap::new(),
            NameFormat::CanonicalName => self
                .directory
                .subtree("")
                .filter_map(|(_, entry)| Some((canonical_name(&entry.dn)?.to_lowercase(), entry.dn.as_str())))
                .collect(),
        };
        let translate = |name: &String| {
            let dn = match request.offered {
                NameFormat::DistinguishedName => dn::normalize(name).filter(|key| !key.is_empty()).map(|_| name),
                NameFormat::CanonicalName => return known.get(&name.to_lowercase()).map(|dn| (*dn).to_owned()),
            }?;
            Some(dn.clone())
        };
        let results = request.names.iter().map(|name| {
            let name = translate(name).and_then(|dn| match request.desired {
                NameFormat::DistinguishedName => Some(dn),
                NameFormat::CanonicalName => canonical_name(&dn),
            });
            TranslatedName {
                result: if name.is_some() { 0 } else { NAME_NOT_FOUND },
                name,
            }
        });
        TranslatedNames {
            results: results.collect(),
        }
    }

    /// The name in DNS of the domain controller of an `nTDSDSA` object.
    fn host_of(&self, settings: &str) -> Option<String> {
        let server = self.directory.entry_by_key(dn::parent(&dn::normalize(settings)?)?)?;
        text(server, "dNSHostName")
    }

    fn holder(&self, dn: Option<&str>) -> Option<&'a Entry> {
        let owner = text(self.entry(dn?)?, "fSMORoleOwner")?;
        self.entry(&owner)
    }

    /// Where each role is written: an object that names the `nTDSDSA` object of its holder.
    pub(super) fn role_object(&self, role: OperationMasterRole) -> Option<String> {
        let domain = self.directory.naming_contexts().first()?;
        Some(match role {
            OperationMasterRole::PdcEmulator => domain.clone(),
            OperationMasterRole::RidMaster => format!("CN=RID Manager$,CN=System,{domain}"),
            OperationMasterRole::InfrastructureMaster => format!("CN=Infrastructure,{domain}"),
            OperationMasterRole::SchemaMaster => format!("CN=Schema,{}", self.configuration()?),
            OperationMasterRole::DomainNamingMaster => format!("CN=Partitions,{}", self.configuration()?),
        })
    }

    /// Whether the holder of a role is there to give it.
    pub(super) fn has_holder(&self, role: OperationMasterRole) -> bool {
        self.master(role).is_some()
    }

    /// The `nTDSDSA` object of the domain controller with this name in DNS; without a name, of the first one.
    pub(super) fn settings_of(&self, host: Option<&str>) -> Answer<String> {
        let mut settings = self.of_class(self.configuration(), "nTDSDSA").into_iter();
        let is_it = |settings: &&Entry| {
            let name = self.host_of(&settings.dn);
            host.is_none_or(|host| name.is_some_and(|name| name.eq_ignore_ascii_case(host)))
        };
        settings
            .find(is_it)
            .map(|settings| settings.dn.clone())
            .ok_or_else(|| ActionError::Other("The server is no domain controller of the directory.".to_owned()))
    }

    /// The optional feature with this GUID, for a change of where it is enabled.
    pub(super) fn feature(&self, request: &ChangeOptionalFeature) -> Answer<String> {
        let features = self.of_class(self.configuration(), "msDS-OptionalFeature");
        let is_it = |entry: &&Entry| {
            let guid = entry.values("msDS-OptionalFeatureGUID").first();
            guid.and_then(|guid| guid_string(guid))
                .is_some_and(|guid| guid.eq_ignore_ascii_case(&request.feature))
        };
        let feature = features
            .into_iter()
            .find(is_it)
            .ok_or_else(|| ActionError::Other("There is no such optional feature.".to_owned()))?;
        let flags = OptionalFeatureFlags::from_bits_retain(number(feature, "msDS-OptionalFeatureFlags").unwrap_or(0));
        let scope = dn::normalize(&request.scope).filter(|scope| !scope.is_empty());
        let is_partitions = self
            .role_object(OperationMasterRole::DomainNamingMaster)
            .is_some_and(|partitions| dn::normalize(&partitions) == scope);
        let is_domain = self
            .directory
            .naming_contexts()
            .iter()
            .any(|context| dn::normalize(context) == scope);
        let is_server = self
            .entry(&request.scope)
            .is_some_and(|entry| has_class(entry, "nTDSDSA"));
        let refusal = if !(is_partitions && flags.contains(OptionalFeatureFlags::FOREST)
            || is_domain && flags.contains(OptionalFeatureFlags::DOMAIN)
            || is_server && flags.contains(OptionalFeatureFlags::SERVER))
        {
            "The optional feature is not for this scope."
        } else if !request.enable && !flags.contains(OptionalFeatureFlags::DISABLABLE) {
            "The optional feature cannot be disabled."
        } else {
            return Ok(feature.dn.clone());
        };
        Err(ActionError::Other(refusal.to_owned()))
    }

    fn master(&self, role: OperationMasterRole) -> Option<String> {
        self.host_of(&self.holder(self.role_object(role).as_deref())?.dn)
    }

    /// The domain controllers of a domain, writable ones and others.
    fn controllers(&self, domain: &str) -> (Vec<String>, Vec<String>) {
        let key = dn::normalize(domain);
        let mut controllers = (Vec::new(), Vec::new());
        for settings in self.of_class(self.configuration(), "nTDSDSA") {
            let domains = texts(settings, "msDS-HasDomainNCs");
            if let Some(host) = self.host_of(&settings.dn)
                && domains.iter().any(|domain| dn::normalize(domain) == key)
            {
                if has_class(settings, "nTDSDSARO") {
                    controllers.1.push(host);
                } else {
                    controllers.0.push(host);
                }
            }
        }
        controllers
    }

    /// The domains of the forest: DN, name in DNS, `crossRef`.
    fn domains(&self) -> Vec<(String, String, &'a Entry)> {
        let references = self.cross_references().into_iter();
        references
            // FLAG_CR_NTDS_DOMAIN.
            .filter(|reference| number(reference, "systemFlags").is_some_and(|flags| flags & 2 != 0))
            .filter_map(|reference| Some((text(reference, "nCName")?, text(reference, "dnsRoot")?, reference)))
            .collect()
    }

    fn forest_name(&self) -> Option<String> {
        let configuration = self.configuration()?;
        let root = dn::rdns(configuration).get(1..)?.join(",");
        Some(self.dns_root(&root))
    }

    pub(super) fn domain(&self) -> Answer<DomainInfo> {
        let none = || ActionError::Other("The server has no domain.".to_owned());
        let dn = self.directory.naming_contexts().first().ok_or_else(none)?;
        let entry = self.entry(dn).ok_or_else(none)?;
        let info = self.principal_info(entry)?;
        let dns_root = self.dns_root(dn);
        // `B:32:<GUID>:<DN>`.
        let well_known = texts(entry, "wellKnownObjects");
        let container = |guid: &str| {
            well_known.iter().find_map(|value| {
                let (known, dn) = value.strip_prefix("B:32:")?.split_once(':')?;
                known.eq_ignore_ascii_case(guid).then(|| dn.to_owned())
            })
        };
        let domains = self.domains();
        let key = dn::normalize(dn);
        let own = domains.iter().find(|(name, ..)| dn::normalize(name) == key);
        let is_child = |other: &str| dn::normalize(other).as_deref().and_then(dn::parent) == key.as_deref();
        let parent = own.and_then(|(.., reference)| dn::normalize(&text(reference, "trustParent")?));
        let (controllers, read_only_controllers) = self.controllers(dn);
        // `[LDAP://<DN>;<options>]`, one after the other.
        let links = text(entry, "gPLink").unwrap_or_default();
        let links = links.split(']').filter_map(|link| {
            let (dn, _) = link.strip_prefix("[LDAP://")?.rsplit_once(';')?;
            Some(dn.to_owned())
        });
        let contexts = self.directory.naming_contexts().iter();
        let logon_days = number(entry, "msDS-LogonTimeSyncInterval").and_then(|days| u64::try_from(days).ok());
        Ok(DomainInfo {
            dn: info.dn,
            name: info.name,
            class: info.class,
            guid: info.guid,
            classes: info.classes,
            reference_server: Some(dns_root.clone()),
            deleted_objects_container: container("18E2EA80684F11D2B9AA00C04F79F805"),
            lost_and_found_container: container("AB8153B7768811D1ADED00C04FD8D5CD"),
            quotas_container: container("6227F0AF1FC2410D8E3BB10615BB5B0F"),
            read_only_controllers,
            controllers,
            subordinate_references: contexts.filter(|context| is_child(context.as_str())).cloned().collect(),
            allowed_dns_suffixes: texts(entry, "msDS-AllowedDNSSuffixes"),
            linked_group_policies: links.collect(),
            child_domains: domains
                .iter()
                .filter(|(name, ..)| is_child(name))
                .map(|(_, dns, _)| dns.clone())
                .collect(),
            computers_container: container("AA312825768811D1ADED00C04FD8D5CD"),
            domain_controllers_container: container("A361B2FFFFD211D1AA4B00C04FD7D83A"),
            level: number(entry, "msDS-Behavior-Version").unwrap_or(0),
            sid: info.sid,
            foreign_security_principals_container: container("22B70C67D56E4EFB91E9300FCA3DC1AA"),
            forest: self.forest_name(),
            infrastructure_master: self.master(OperationMasterRole::InfrastructureMaster),
            last_logon_replication_interval: logon_days.map(|days| Duration::from_secs(days.saturating_mul(86400))),
            managed_by: text(entry, "managedBy"),
            netbios_name: own.and_then(|(.., reference)| text(reference, "nETBIOSName")),
            pdc_emulator: self.master(OperationMasterRole::PdcEmulator),
            parent_domain: domains
                .iter()
                .find(|(.., reference)| parent.is_some() && dn::normalize(&reference.dn) == parent)
                .map(|(_, dns, _)| dns.clone()),
            rid_master: self.master(OperationMasterRole::RidMaster),
            system_container: container("AB1D30F3768811D1ADED00C04FD8D5CD"),
            users_container: container("A9D1CA15768811D1ADED00C04FD8D5CD"),
            dns_root: Some(dns_root),
        })
    }

    pub(super) fn forest(&self) -> Answer<ForestInfo> {
        let configuration = self.configuration();
        let name = self
            .forest_name()
            .ok_or_else(|| ActionError::Other("The server has no forest.".to_owned()))?;
        let partitions = configuration.and_then(|configuration| self.entry(&format!("CN=Partitions,{configuration}")));
        let suffixes = |attribute| {
            partitions
                .map(|partitions| texts(partitions, attribute))
                .unwrap_or_default()
        };
        // The objects of the partitions that are neither a domain, the configuration nor the schema.
        let applications = self.cross_references().into_iter().filter(|reference| {
            // FLAG_CR_NTDS_NOT_GC_REPLICATED.
            number(reference, "systemFlags").is_some_and(|flags| flags & 4 != 0)
        });
        let settings = self.of_class(configuration, "nTDSDSA").into_iter();
        Ok(ForestInfo {
            application_partitions: applications.filter_map(|reference| text(reference, "nCName")).collect(),
            cross_forest_references: Vec::new(),
            domain_naming_master: self.master(OperationMasterRole::DomainNamingMaster),
            domains: self.domains().into_iter().map(|(_, dns, _)| dns).collect(),
            level: partitions
                .and_then(|partitions| number(partitions, "msDS-Behavior-Version"))
                .unwrap_or(0),
            global_catalogs: settings
                .filter(|settings| is_global_catalog(settings))
                .filter_map(|settings| self.host_of(&settings.dn))
                .collect(),
            root_domain: Some(name.clone()),
            name: Some(name),
            spn_suffixes: suffixes("msDS-SPNSuffixes"),
            schema_master: self.master(OperationMasterRole::SchemaMaster),
            sites: self
                .of_class(configuration, "site")
                .iter()
                .filter_map(|site| rdn_value(&site.dn))
                .collect(),
            upn_suffixes: suffixes("uPNSuffixes"),
        })
    }

    pub(super) fn domain_controllers(&self, request: &GetDomainControllers) -> Answer<GetDomainControllersResponse> {
        let controllers = request.settings.iter().map(|settings| self.domain_controller(settings));
        Ok(GetDomainControllersResponse {
            controllers: controllers.collect::<Answer<_>>()?,
        })
    }

    fn domain_controller(&self, dn: &str) -> Answer<DomainControllerInfo> {
        const ROLES: [OperationMasterRole; 5] = [
            OperationMasterRole::PdcEmulator,
            OperationMasterRole::RidMaster,
            OperationMasterRole::InfrastructureMaster,
            OperationMasterRole::SchemaMaster,
            OperationMasterRole::DomainNamingMaster,
        ];
        let unknown = || ActionError::Other(format!("{dn} is no settings object of a domain controller."));
        let settings = self
            .entry(dn)
            .filter(|entry| has_class(entry, "nTDSDSA"))
            .ok_or_else(unknown)?;
        // `CN=NTDS Settings,CN=<server>,CN=Servers,CN=<site>,CN=Sites,...`.
        let rdns = dn::rdns(&settings.dn);
        let above = |count: usize| rdns.get(count..).map(|rdns| rdns.join(","));
        let server = above(1).and_then(|dn| self.entry(&dn)).ok_or_else(unknown)?;
        let guid_of = |entry: &Entry, attribute| entry.values(attribute).first().and_then(|guid| guid_string(guid));
        let computer = text(server, "serverReference").and_then(|dn| self.entry(&dn));
        let of_computer = |attribute| computer.and_then(|computer| text(computer, attribute));
        let domain = texts(settings, "msDS-HasDomainNCs").into_iter().next();
        let own = dn::normalize(&settings.dn);
        let mut partitions = texts(settings, "msDS-hasMasterNCs");
        partitions.extend(texts(settings, "msDS-hasFullReplicaNCs"));
        partitions.extend(texts(settings, "hasPartialReplicaNCs"));
        Ok(DomainControllerInfo {
            host_name: text(server, "dNSHostName"),
            invocation_id: guid_of(settings, "invocationId").unwrap_or_else(|| NO_GUID.to_owned()),
            ldap_port: number(settings, "msDS-PortLDAP").unwrap_or(389),
            settings: Some(settings.dn.clone()),
            name: rdn_value(&server.dn),
            roles: ROLES
                .into_iter()
                .filter(|role| {
                    let holder = self.holder(self.role_object(*role).as_deref());
                    holder.is_some_and(|holder| dn::normalize(&holder.dn) == own)
                })
                .collect(),
            partitions,
            server_object: Some(server.dn.clone()),
            server_object_guid: guid_of(server, GUID_ATTRIBUTE).unwrap_or_else(|| NO_GUID.to_owned()),
            site: above(3).and_then(|site| rdn_value(&site)),
            ssl_port: number(settings, "msDS-PortSSL").unwrap_or(636),
            computer: computer.map(|computer| computer.dn.clone()),
            domain: domain.as_deref().map(|domain| self.dns_root(domain)),
            default_partition: domain,
            // ADS_UF_ACCOUNTDISABLE.
            is_enabled: computer
                .is_some_and(|computer| number(computer, "userAccountControl").is_none_or(|flags| flags & 2 == 0)),
            forest: self.forest_name(),
            is_global_catalog: is_global_catalog(settings),
            is_read_only: has_class(settings, "nTDSDSARO"),
            os_hot_fix: of_computer("operatingSystemHotfix"),
            os_name: of_computer("operatingSystem"),
            os_service_pack: of_computer("operatingSystemServicePack"),
            os_version: of_computer("operatingSystemVersion"),
        })
    }
}

const NO_GUID: &str = "00000000-0000-0000-0000-000000000000";

/// NTDSDSA_OPT_IS_GC.
fn is_global_catalog(settings: &Entry) -> bool {
    number(settings, "options").is_some_and(|options| options & 1 != 0)
}
