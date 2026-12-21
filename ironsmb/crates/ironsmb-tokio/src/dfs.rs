//! DFS path resolution ([MS-DFSC] 3.1.4): follows referrals from a DFS namespace to the share that holds a
//! path, possibly on another server.

use ironsmb_connector::sspi::network_client::NetworkClient;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use ironsmb_connector::{ClientConfig, Credentials, UncPath};
use ironsmb_pdu::NtStatus;
use ironsmb_pdu::dfs::ReferralEntryFlags;

use crate::client::{Client, Session};
use crate::tree::Tree;
use crate::{Error, Result};

/// Referrals followed before giving up (a namespace may link to another namespace).
const MAX_HOPS: usize = 8;

type AddressResolver = dyn Fn(&str) -> String + Send + Sync;

/// Resolves UNC paths through DFS namespaces, reusing one authenticated session per server.
pub struct DfsResolver {
    credentials: Credentials,
    config: ClientConfig,
    address: Arc<AddressResolver>,
    sessions: tokio::sync::Mutex<HashMap<String, Session>>,
    /// DomainCache ([MS-DFSC] 3.1.1): the domain controllers of a first path component that is a domain name,
    /// `None` for a component that is not one.
    domains: tokio::sync::Mutex<HashMap<String, Option<Vec<String>>>>,
    network: Option<Arc<dyn NetworkClient + Send + Sync>>,
}

impl fmt::Debug for DfsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DfsResolver").finish_non_exhaustive()
    }
}

/// Where a UNC path lives once its DFS links are followed.
#[derive(Debug, Clone)]
pub struct ResolvedPath {
    /// The share that holds the path.
    pub tree: Tree,
    /// The path inside [`ResolvedPath::tree`] (empty for its root).
    pub path: String,
    /// The final UNC path, `\\server\share\path`.
    pub unc: String,
}

impl DfsResolver {
    pub fn new(credentials: Credentials, config: ClientConfig) -> Self {
        Self {
            credentials,
            config,
            address: Arc::new(|host| {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:445")
                } else {
                    format!("{host}:445")
                }
            }),
            sessions: tokio::sync::Mutex::new(HashMap::new()),
            domains: tokio::sync::Mutex::new(HashMap::new()),
            network: None,
        }
    }

    /// Reaches the KDC (or a KDC proxy) through `network` for every server's session (see
    /// [`Client::with_network_client`]).
    #[must_use]
    pub fn with_network_client(mut self, network: Arc<dyn NetworkClient + Send + Sync>) -> Self {
        self.network = Some(network);
        self
    }

    /// Sends KDC proxy requests with these options, for every server's session (see [`Client::with_kdc_proxy`]).
    #[cfg(feature = "kdc-proxy")]
    #[must_use]
    pub fn with_kdc_proxy(self, options: crate::kdc_proxy::KdcProxyOptions) -> Self {
        self.with_network_client(Arc::new(crate::kdc_proxy::KdcNetworkClient::new(options)))
    }

    /// Sets how a server name from a referral becomes the `host:port` to connect to (port 445 by default).
    #[must_use]
    pub fn with_address_resolver(mut self, resolver: impl Fn(&str) -> String + Send + Sync + 'static) -> Self {
        self.address = Arc::new(resolver);
        self
    }

    /// The session to `unc`'s server, connecting and authenticating once per server.
    async fn session(&self, unc: &UncPath) -> Result<Session> {
        let address = match unc.port {
            Some(_) => unc.address(),
            None => (self.address)(&unc.server),
        };
        self.session_at(&unc.server, &address).await
    }

    /// The session to `server` at `address`, connecting and authenticating once per server.
    async fn session_at(&self, server: &str, address: &str) -> Result<Session> {
        let key = server.to_ascii_lowercase();
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get(&key) {
            return Ok(session.clone());
        }
        let mut client = Client::connect(address, server, self.config.clone()).await?;
        if let Some(network) = &self.network {
            client = client.with_network_client(Arc::clone(network));
        }
        let session = client.authenticate(&self.credentials).await?;
        sessions.insert(key, session.clone());
        Ok(session)
    }

    /// Follows the DFS links of `unc` (`\\server\share\path` or `smb://server/share/path`) and connects to the
    /// share that holds it. Paths of shares that are not DFS resolve to themselves.
    ///
    /// A path whose first component is a domain (`\\corp.example\namespace\path`) goes through a domain
    /// controller first: a DC referral lists the domain's DCs (the domain name reaches one through DNS), and a
    /// root referral from one of them names the servers of the namespace root ([MS-DFSC] 3.1.4.1). `SYSVOL` and
    /// `NETLOGON` of a domain resolve to a DC's share.
    pub async fn resolve(&self, unc: &str) -> Result<ResolvedPath> {
        let mut current: UncPath = unc.parse()?;
        if let Some(root) = self.domain_root(&current).await? {
            current = root;
        }
        for _ in 0..MAX_HOPS {
            let session = self.session(&current).await?;
            let tree = session.tree_connect(&current.share_path()).await?;
            let request = request_path(&current);
            if !tree.is_dfs() {
                return Ok(resolved(tree, current));
            }
            let referral = match session.dfs_referral(&request).await {
                Ok(referral) => referral,
                // Not a DFS path after all: the share holds it.
                Err(error)
                    if matches!(
                        error.status(),
                        Some(NtStatus::NOT_FOUND | NtStatus::FS_DRIVER_REQUIRED | NtStatus::NOT_SUPPORTED)
                    ) =>
                {
                    return Ok(resolved(tree, current));
                }
                Err(error) => return Err(error),
            };
            let Some(target) = referral.referrals.first() else {
                return Ok(resolved(tree, current));
            };
            let remaining = referral.remaining_path(&request);
            let next: UncPath = format!(
                "\\\\{}{remaining}",
                target.network_address.trim_start_matches('\\').trim_end_matches('\\')
            )
            .parse()?;
            tracing::debug!(from = %request, to = %request_path(&next), "DFS referral");
            if same_path(&next, &current) {
                // A root referral to the share itself: the root holds the path.
                return Ok(resolved(tree, current));
            }
            if let Err(error) = tree.disconnect().await {
                tracing::debug!(%error, "tree disconnect failed");
            }
            current = next;
        }
        Err(Error::protocol("too many DFS referrals"))
    }
}

impl DfsResolver {
    /// The domain controllers of `name` when it is a domain: a DC referral ([MS-DFSC] 3.1.4.2, 3.1.5.4.2) sent
    /// to the host the name resolves to. Cached, whatever the answer.
    async fn domain_controllers(&self, name: &str) -> Option<Vec<String>> {
        let key = name.to_ascii_lowercase();
        if let Some(cached) = self.domains.lock().await.get(&key) {
            return cached.clone();
        }
        let controllers = match self.session_at(name, &(self.address)(name)).await {
            Ok(session) => match session.dfs_referral(&format!("\\{name}")).await {
                Ok(response) => response
                    .referrals
                    .into_iter()
                    .find(|r| r.flags.contains(ReferralEntryFlags::NAME_LIST_REFERRAL))
                    .map(|r| {
                        r.expanded_names
                            .iter()
                            .map(|dc| dc.trim_start_matches('\\').to_owned())
                            .filter(|dc| !dc.is_empty())
                            .collect::<Vec<_>>()
                    })
                    .filter(|dcs| !dcs.is_empty()),
                Err(error) => {
                    tracing::debug!(%error, name, "no DC referral: not a domain");
                    None
                }
            },
            Err(error) => {
                tracing::debug!(%error, name, "no DC referral: unreachable");
                None
            }
        };
        self.domains.lock().await.insert(key, controllers.clone());
        controllers
    }

    /// For a path in a domain-based namespace (or `SYSVOL` / `NETLOGON` of a domain), the path on a root target
    /// of the namespace (or on a DC); `None` when the first component is not a domain.
    async fn domain_root(&self, unc: &UncPath) -> Result<Option<UncPath>> {
        if unc.share.is_empty() || unc.port.is_some() || unc.share.eq_ignore_ascii_case("IPC$") {
            return Ok(None);
        }
        let Some(controllers) = self.domain_controllers(&unc.server).await else {
            return Ok(None);
        };
        let rest = if unc.path.is_empty() {
            String::new()
        } else {
            format!("\\{}", unc.path)
        };
        let special = unc.share.eq_ignore_ascii_case("SYSVOL") || unc.share.eq_ignore_ascii_case("NETLOGON");
        let root = format!("\\{}\\{}", unc.server, unc.share);
        let mut last_error = None;
        for dc in &controllers {
            if special {
                return Ok(Some(format!("\\\\{dc}\\{}{rest}", unc.share).parse()?));
            }
            let referral = match self.session_at(dc, &(self.address)(dc)).await {
                Ok(session) => session.dfs_referral(&root).await,
                Err(error) => Err(error),
            };
            match referral {
                Ok(response) => {
                    let Some(target) = response
                        .referrals
                        .iter()
                        .find(|r| !r.flags.contains(ReferralEntryFlags::NAME_LIST_REFERRAL))
                    else {
                        return Err(Error::protocol("a domain root referral without targets"));
                    };
                    let target = target.network_address.trim_start_matches('\\').trim_end_matches('\\');
                    tracing::debug!(root = %root, dc = %dc, target = %target, "domain root referral");
                    return Ok(Some(format!("\\\\{target}{rest}").parse()?));
                }
                Err(error) => {
                    tracing::debug!(%error, dc = %dc, "domain root referral failed");
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| Error::protocol("no domain controller")))
    }
}

/// `\server\share\path`, as in referral requests.
fn request_path(unc: &UncPath) -> String {
    if unc.path.is_empty() {
        format!("\\{}\\{}", unc.server, unc.share)
    } else {
        format!("\\{}\\{}\\{}", unc.server, unc.share, unc.path)
    }
}

fn same_path(a: &UncPath, b: &UncPath) -> bool {
    a.server.eq_ignore_ascii_case(&b.server)
        && a.share.eq_ignore_ascii_case(&b.share)
        && a.path.eq_ignore_ascii_case(&b.path)
}

fn resolved(tree: Tree, unc: UncPath) -> ResolvedPath {
    ResolvedPath {
        unc: format!("\\{}", request_path(&unc)),
        tree,
        path: unc.path,
    }
}
