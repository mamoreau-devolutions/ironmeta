use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use irongpo_core::{
    Backup, BackupLink, GptIni, GroupPolicyContainer, Guid, Permissions, PolicyFiles, Scope, Versions, domain_of, file,
    is_same_dn,
};
use ironldap_tokio::pdu::SearchResultEntry;
use ironsmb_tokio::Tree;
use tokio::task::JoinSet;

use crate::directory::{self, Directory};
use crate::{Config, Error, Result, sysvol};

/// How many `gpt.ini` files are read at the same time.
const AT_ONCE: usize = 16;
const SMB_PORT: u16 = 445;

/// The domain controller that both halves of the policies are read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controller {
    /// Its DNS name, as it says in the directory.
    pub name: String,
    /// The DNS name of its domain.
    pub domain: String,
    /// The share with SYSVOL, such as `\\dc.example.com\SYSVOL`.
    pub sysvol: String,
}

/// What SYSVOL says about a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sysvol {
    /// Its `gpt.ini`.
    Found(GptIni),
    /// There is no `gpt.ini`. The folder was deleted, or did not come from another domain controller yet.
    Missing,
    /// `gPCFileSysPath` does not lead to where the policies of the domain are. It was not followed: with it, whoever may
    /// change the policy could have the account of a reader log in to a server of theirs.
    Elsewhere,
    /// The reason why it cannot be read.
    NotReadable(String),
}

/// A policy of the domain, without its settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub container: GroupPolicyContainer,
    pub sysvol: Sysvol,
}

impl Policy {
    /// The versions in both places, which should be the same.
    pub fn versions(&self) -> Option<Versions> {
        match &self.sysvol {
            Sysvol::Found(ini) => Some(Versions {
                directory: self.container.version,
                sysvol: ini.version(),
            }),
            _ => None,
        }
    }

    /// Who has the policy, and who may do what with it. `None` when the directory does not show it to this account.
    pub fn permissions(&self) -> Result<Option<Permissions>> {
        let descriptor = self.container.security_descriptor.as_deref();
        Ok(descriptor.map(Permissions::parse).transpose()?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policies {
    pub policies: Vec<Policy>,
    /// The names of those whose attributes cannot be understood, and why.
    pub malformed: Vec<(String, irongpo_core::Error)>,
}

/// A connection to a domain controller, to its directory and to its SYSVOL.
///
/// Both halves come from the same one on purpose: each domain controller has a copy of its own of both, and after a change
/// they differ until it has gone everywhere.
pub struct Client {
    pub(crate) directory: Directory,
    pub(crate) tree: Tree,
    controller: Controller,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("controller", &self.controller)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Connects to the directory first, and then to SYSVOL on the same domain controller.
    pub async fn connect(config: &Config) -> Result<Self> {
        // First of all, while this is still the thread of the caller, who may impersonate a user.
        let credentials = config
            .smb_credentials
            .clone()
            .with_current_logon()
            .map_err(ironsmb_tokio::Error::from)?;
        let ldap = match &config.locator {
            Some(locator) => locator.connect(&config.ldap).await?,
            None => ironldap_tokio::Client::connect(&config.ldap).await?,
        };
        let root = ldap.root_dse().await?;
        let missing = |what: &str| Error::Controller(format!("it does not say its {what}"));
        let domain_dn = root.default_naming_context.ok_or_else(|| missing("domain"))?;
        let domain = domain_of(&domain_dn).ok_or_else(|| missing("domain"))?;
        let name = root.dns_host_name.ok_or_else(|| missing("name"))?;

        let (host, port) = match &config.smb_address {
            Some((host, port)) => (host.as_str(), *port),
            None => (name.as_str(), SMB_PORT),
        };
        let smb = ironsmb_tokio::Client::connect((host, port), &name, config.smb.clone())
            .await?
            .with_kdc_proxy(config.smb_kdc_proxy.clone());
        let session = smb.authenticate(&credentials).await?;
        let tree = sysvol::connect(&session, &name, &domain).await?;
        Ok(Self {
            controller: Controller {
                name,
                domain,
                sysvol: tree.path().to_owned(),
            },
            tree,
            directory: Directory {
                client: ldap,
                domain_dn,
                configuration_dn: root.configuration_naming_context,
            },
        })
    }

    pub const fn controller(&self) -> &Controller {
        &self.controller
    }

    /// The connection to the directory, such as to find the names of the accounts in [`Permissions`].
    pub const fn ldap(&self) -> &ironldap_tokio::Client {
        &self.directory.client
    }

    /// The distinguished name of a policy of this domain.
    pub fn policy_dn(&self, id: Guid) -> String {
        format!("CN={id},{}", self.directory.policies_dn())
    }

    /// All policies of the domain, by name.
    pub async fn policies(&self) -> Result<Policies> {
        let mut found = Policies::default();
        let mut containers = Vec::new();
        for entry in self.directory.policies().await? {
            match container(&entry) {
                Ok(container) => containers.push(container),
                Err(error) => found.malformed.push((entry.object_name, error)),
            }
        }
        containers.sort_by_cached_key(|container| container.display_name.as_deref().unwrap_or_default().to_lowercase());
        found.policies = self.with_sysvol(containers).await;
        Ok(found)
    }

    /// One policy of the domain, without its settings.
    pub async fn policy(&self, id: Guid) -> Result<Policy> {
        let dn = self.policy_dn(id);
        let container = self.container(&dn).await?;
        let container = container.ok_or_else(|| Error::NotFound(format!("policy {id}")))?;
        let sysvol = self.sysvol_of(&container).await;
        Ok(Policy { container, sysvol })
    }

    /// All files of a policy, with their settings.
    pub async fn files(&self, policy: &GroupPolicyContainer) -> Result<PolicyFiles> {
        match self.folder(policy) {
            Some(folder) => sysvol::read_folder(&self.tree, &folder).await,
            None => Err(Error::NoFiles(String::from(
                "they are not where the policies of the domain are",
            ))),
        }
    }

    /// The links of a site, a domain or an organizational unit.
    pub async fn links(&self, container: &str) -> Result<Scope> {
        let scope = self.directory.scope(container).await?;
        scope.ok_or_else(|| Error::NotFound(format!("container {container:?}")))
    }

    /// The links of a site, by its name.
    pub async fn links_of_site(&self, site: &str) -> Result<Scope> {
        self.links(&self.directory.site_dn(site)?).await
    }

    /// The domain itself, the first of its containers.
    pub fn domain_dn(&self) -> &str {
        &self.directory.domain_dn
    }

    /// All containers of the domain that have links, and all sites of the forest that do.
    pub async fn all_links(&self) -> Result<Vec<Scope>> {
        self.directory.linked_scopes().await
    }

    /// The distinguished name of the site that an address is in, by the subnets of the forest. `None` when it is in none.
    pub async fn site_of(&self, address: std::net::IpAddr) -> Result<Option<String>> {
        self.directory.site_of(address).await
    }

    /// Reads a policy with everything that it has, and where it is linked. [`write_backup`](crate::write_backup) puts it into
    /// a folder. [`Backup::versions`] says whether the two halves belong together.
    pub async fn backup(&self, id: Guid) -> Result<Backup> {
        let dn = self.policy_dn(id);
        let entry = self
            .directory
            .entry(&dn, Some(CLASS), &["*", "nTSecurityDescriptor"], true)
            .await?
            .ok_or_else(|| Error::NotFound(format!("policy {id}")))?;
        let container = container(&entry)?;
        let files = self.files(&container).await?;
        // Someone may have changed the policy since: then the halves do not belong together.
        let now = self.container(&dn).await?;
        if now.is_none_or(|now| now.version != container.version) {
            return Err(Error::NoFiles(String::from("the policy was changed while it was read")));
        }
        let mut links = Vec::new();
        for scope in self.all_links().await? {
            for (order, link) in scope.links.by_order().filter(|(_, link)| is_same_dn(&link.gpo, &dn)) {
                links.push(BackupLink::new(scope.dn.as_str(), order, link));
            }
        }
        Ok(Backup {
            dn: entry.object_name.clone(),
            domain: self.controller.domain.clone(),
            controller: self.controller.name.clone(),
            created: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            attributes: directory::values(&entry)
                .map(|(name, value)| (name.to_owned(), value.to_vec()))
                .collect(),
            links,
            files,
        })
    }

    pub(crate) async fn container(&self, dn: &str) -> Result<Option<GroupPolicyContainer>> {
        let attributes = &GroupPolicyContainer::ATTRIBUTES;
        let entry = self.directory.entry(dn, Some(CLASS), attributes, true).await?;
        Ok(entry.as_ref().map(container).transpose()?)
    }

    /// The folder of a policy below the share, when it is where it should be.
    pub(crate) fn folder(&self, policy: &GroupPolicyContainer) -> Option<String> {
        let path = policy.path.as_ref()?;
        path.is_in_domain(&self.controller.domain, policy.id()?)
            .then(|| path.folder())
    }

    async fn sysvol_of(&self, policy: &GroupPolicyContainer) -> Sysvol {
        read_gpt_ini(self.tree.clone(), self.folder(policy)).await
    }

    pub(crate) async fn with_sysvol(&self, containers: Vec<GroupPolicyContainer>) -> Vec<Policy> {
        let limit = Arc::new(tokio::sync::Semaphore::new(AT_ONCE));
        let mut tasks = JoinSet::new();
        for (index, container) in containers.iter().enumerate() {
            let (tree, folder, limit) = (self.tree.clone(), self.folder(container), Arc::clone(&limit));
            tasks.spawn(async move {
                let _turn = limit.acquire().await;
                (index, read_gpt_ini(tree, folder).await)
            });
        }
        let mut found = vec![Sysvol::Missing; containers.len()];
        while let Some(done) = tasks.join_next().await {
            // A task ends early only by a panic, which goes on here.
            let (index, sysvol) = done.unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()));
            if let Some(place) = found.get_mut(index) {
                *place = sysvol;
            }
        }
        containers
            .into_iter()
            .zip(found)
            .map(|(container, sysvol)| Policy { container, sysvol })
            .collect()
    }
}

const CLASS: &str = "groupPolicyContainer";

fn container(entry: &SearchResultEntry) -> irongpo_core::Result<GroupPolicyContainer> {
    GroupPolicyContainer::from_attributes(entry.object_name.as_str(), directory::values(entry))
}

async fn read_gpt_ini(tree: Tree, folder: Option<String>) -> Sysvol {
    const MAX_GPT_INI: usize = 1024 * 1024;

    let Some(folder) = folder else {
        return Sysvol::Elsewhere;
    };
    let path = format!(r"{folder}\{}", file::GPT_INI);
    match sysvol::read_file(&tree, &path, MAX_GPT_INI).await {
        Ok(data) => match GptIni::parse(&data) {
            Ok(ini) => Sysvol::Found(ini),
            Err(error) => Sysvol::NotReadable(error.to_string()),
        },
        Err(Error::Smb(error)) if error.is_not_found() => Sysvol::Missing,
        Err(error) => Sysvol::NotReadable(error.to_string()),
    }
}
