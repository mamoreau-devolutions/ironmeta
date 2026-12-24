//! DFS path resolution ([MS-DFSC] 3.1.4): follows referrals from a DFS namespace to the share that holds a
//! path, possibly on another server.

use ironsmb_connector::sspi::network_client::NetworkClient;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ironsmb_connector::{ClientConfig, Credentials, CurrentLogon, UncPath};
use ironsmb_pdu::NtStatus;
use ironsmb_pdu::dfs::{DfsReferralResponse, ReferralEntryFlags, ReferralHeaderFlags};

use crate::client::{Client, Session};
use crate::tree::{Tree, Visit};
use crate::{Error, Result};

/// Referrals followed before giving up (a namespace may link to another namespace).
const MAX_HOPS: usize = 8;

type AddressResolver = dyn Fn(&str) -> String + Send + Sync;

/// Two servers may have the same name and different ports, and the current user may not always be the same.
type SessionKey = (String, Option<CurrentLogon>);

/// The session to a server, locked while it is made: a server that does not answer holds up only its own paths.
type SessionSlot = Arc<tokio::sync::Mutex<Option<Session>>>;

/// Resolves UNC paths through DFS namespaces, reusing one authenticated session per server (and user, when the
/// credentials are those of the current user).
pub struct DfsResolver {
    credentials: Credentials,
    config: ClientConfig,
    address: Arc<AddressResolver>,
    sessions: Mutex<HashMap<SessionKey, SessionSlot>>,
    /// DomainCache ([MS-DFSC] 3.1.1): the domain controllers of a first path component that is a domain name,
    /// `None` for a component that is not one.
    domains: tokio::sync::Mutex<HashMap<String, Option<Vec<String>>>>,
    /// ReferralCache ([MS-DFSC] 3.1.1): the targets of each DFS path prefix referred so far, by lower-case
    /// prefix (`\server\share\link`).
    referrals: Mutex<HashMap<String, CachedReferral>>,
    network: Option<Arc<dyn NetworkClient + Send + Sync>>,
}

/// A referral kept until its time to live runs out.
#[derive(Debug)]
struct CachedReferral {
    /// `server\share[\path]` of each target, in the order of the referral.
    targets: Vec<String>,
    /// The target set of each target ([MS-DFSC] 2.2.5.4: `TargetSetBoundary`), 0 for the first; all 0 before V4.
    sets: Vec<usize>,
    /// The target that worked last ([MS-DFSC] 3.1.5.1: TargetHint), tried first.
    hint: usize,
    /// `TargetFailback`: on refresh, the hint goes back to the first target set.
    failback: bool,
    expires: Instant,
}

impl CachedReferral {
    /// The targets, hint first, each with what `request` has after `key`, the prefix of this referral. Those that are
    /// not paths are passed over, as those that do not answer.
    fn candidates(&self, key: &str, request: &str) -> Result<Vec<Candidate>> {
        let remaining = request.get(key.len()..).unwrap_or_default();
        let count = self.targets.len();
        let mut candidates = Vec::with_capacity(count);
        for offset in 0..count {
            let index = (self.hint + offset) % count;
            if let Some(unc) = readable(&format!("\\\\{}{remaining}", self.targets[index])) {
                candidates.push(Candidate {
                    unc,
                    from: Some((key.to_owned(), index)),
                });
            }
        }
        some_of(candidates)
    }
}

/// The targets of a referral response, for the ReferralCache.
struct Referred {
    targets: Vec<String>,
    sets: Vec<usize>,
    ttl: u32,
    failback: bool,
}

impl Referred {
    /// The targets of `response` (name list referrals left out); `None` without any.
    fn of(response: &DfsReferralResponse) -> Option<Self> {
        let mut targets = Vec::new();
        let mut sets = Vec::new();
        let mut set = 0;
        for referral in &response.referrals {
            if referral.flags.contains(ReferralEntryFlags::NAME_LIST_REFERRAL) {
                continue;
            }
            let target = target_name(&referral.network_address);
            if target.is_empty() {
                continue;
            }
            if referral.flags.contains(ReferralEntryFlags::TARGET_SET_BOUNDARY) && !targets.is_empty() {
                set += 1;
            }
            targets.push(target);
            sets.push(set);
        }
        let ttl = response.referrals.first()?.time_to_live;
        (!targets.is_empty()).then_some(Self {
            targets,
            sets,
            ttl,
            failback: response.header_flags.contains(ReferralHeaderFlags::TARGET_FAILBACK),
        })
    }

    /// Each target set, its targets sorted: two referrals with the same are equivalent ([MS-DFSC] 3.1.5.4.3).
    fn grouped(targets: &[String], sets: &[usize]) -> Vec<Vec<String>> {
        let mut grouped: Vec<Vec<String>> = Vec::new();
        for (target, &set) in targets.iter().zip(sets) {
            if grouped.len() <= set {
                grouped.resize_with(set + 1, Vec::new);
            }
            grouped[set].push(target.to_ascii_lowercase());
        }
        for set in &mut grouped {
            set.sort();
        }
        grouped
    }
}

/// A target to try: its path, and the cache entry and index it comes from.
struct Candidate {
    unc: UncPath,
    from: Option<(String, usize)>,
}

impl Candidate {
    fn plain(unc: UncPath) -> Self {
        Self { unc, from: None }
    }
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

/// The path of a target, unless it is none.
fn readable(target: &str) -> Option<UncPath> {
    match target.parse() {
        Ok(unc) => Some(unc),
        Err(error) => {
            tracing::debug!(%error, target, "a DFS target that is not a path");
            None
        }
    }
}

fn some_of(candidates: Vec<Candidate>) -> Result<Vec<Candidate>> {
    if candidates.is_empty() {
        return Err(Error::protocol("a DFS referral to targets that are not paths"));
    }
    Ok(candidates)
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
            sessions: Mutex::new(HashMap::new()),
            domains: tokio::sync::Mutex::new(HashMap::new()),
            referrals: Mutex::new(HashMap::new()),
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
    async fn session(&self, unc: &UncPath, credentials: &Credentials) -> Result<Session> {
        self.session_at(&unc.server, &self.address_of(unc), credentials).await
    }

    fn address_of(&self, unc: &UncPath) -> String {
        match unc.port {
            Some(_) => unc.address(),
            None => (self.address)(&unc.server),
        }
    }

    fn session_key(server: &str, address: &str, credentials: &Credentials) -> SessionKey {
        (
            format!("{server} {address}").to_ascii_lowercase(),
            credentials.logon.clone(),
        )
    }

    /// The session to `server` at `address`, connecting and authenticating once per server.
    async fn session_at(&self, server: &str, address: &str, credentials: &Credentials) -> Result<Session> {
        let slot = Arc::clone(
            self.sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(Self::session_key(server, address, credentials))
                .or_default(),
        );
        let mut slot = slot.lock().await;
        // One whose connection was lost is made again.
        if let Some(session) = &*slot
            && !session.client().connection().is_closed()
        {
            return Ok(session.clone());
        }
        let mut client = Client::connect(address, server, self.config.clone()).await?;
        if let Some(network) = &self.network {
            client = client.with_network_client(Arc::clone(network));
        }
        let session = client.authenticate(credentials).await?;
        *slot = Some(session.clone());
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
        let start: UncPath = unc.parse()?;
        // Before anything that waits, after which this may run on another thread.
        let credentials = self.credentials.clone().with_current_logon()?;
        let mut candidates = match self.domain_root(&start, &credentials).await? {
            Some(roots) => roots,
            None => vec![Candidate::plain(start)],
        };
        for _ in 0..MAX_HOPS {
            // A referral in the cache saves a round trip to the namespace server.
            if let Some(first) = candidates.first()
                && let Some(cached) = self.cached(&request_path(&first.unc))?
                && !cached.iter().any(|c| same_path(&c.unc, &first.unc))
            {
                tracing::debug!(from = %request_path(&first.unc), "cached DFS referral");
                candidates = cached;
                continue;
            }
            let (session, tree, current) = self.connect_any(candidates, &credentials).await?;
            if !tree.is_dfs() {
                return Ok(resolved(tree.keep(), current));
            }
            let request = request_path(&current);
            let referral = match session.dfs_referral(&request).await {
                Ok(referral) => referral,
                // Not a DFS path after all: the share holds it.
                Err(error)
                    if matches!(
                        error.status(),
                        Some(NtStatus::NOT_FOUND | NtStatus::FS_DRIVER_REQUIRED | NtStatus::NOT_SUPPORTED)
                    ) =>
                {
                    return Ok(resolved(tree.keep(), current));
                }
                Err(error) => {
                    tree.leave().await;
                    return Err(error);
                }
            };
            let Some(referred) = Referred::of(&referral) else {
                return Ok(resolved(tree.keep(), current));
            };
            let remaining = referral.remaining_path(&request);
            let prefix = request.get(..request.len() - remaining.len()).unwrap_or(&request);
            let next = match self.remember(prefix, referred, &request) {
                Ok(next) => next,
                Err(error) => {
                    tree.leave().await;
                    return Err(error);
                }
            };
            tracing::debug!(from = %request, %prefix, targets = next.len(), "DFS referral");
            if next.iter().any(|c| same_path(&c.unc, &current)) {
                // A root referral to the share itself: the root holds the path.
                return Ok(resolved(tree.keep(), current));
            }
            tree.leave().await;
            candidates = next;
        }
        Err(Error::protocol("too many DFS referrals"))
    }

    /// Forgets the referrals and domains learned so far.
    pub async fn clear_cache(&self) {
        self.referrals.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.domains.lock().await.clear();
    }

    /// Connects to the share of the first candidate that answers ([MS-DFSC] 3.1.5.1: target failover); the
    /// one that did becomes its referral's hint.
    async fn connect_any(
        &self,
        candidates: Vec<Candidate>,
        credentials: &Credentials,
    ) -> Result<(Session, Visit, UncPath)> {
        let mut last_error = None;
        for candidate in candidates {
            match self.connect(&candidate.unc, credentials).await {
                Ok((session, tree)) => {
                    if let Some((key, index)) = &candidate.from {
                        self.set_hint(key, *index);
                    }
                    return Ok((session, tree, candidate.unc));
                }
                Err(error) => {
                    tracing::debug!(%error, target = %request_path(&candidate.unc), "DFS target failed");
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| Error::protocol("a DFS referral without targets")))
    }

    /// Connects to the share of `unc`; on a new connection when the one of its server turns out to be lost.
    async fn connect(&self, unc: &UncPath, credentials: &Credentials) -> Result<(Session, Visit)> {
        let mut goes_again = true;
        loop {
            let session = self.session(unc, credentials).await?;
            match session.tree_connect(&unc.share_path()).await {
                Ok(tree) => return Ok((session, Visit::new(tree))),
                Err(_) if goes_again && session.client().connection().is_closed() => goes_again = false,
                Err(error) => {
                    // A server that went away without a word is not waited for again on the same connection. One that
                    // refuses the share is still there.
                    if error.status().is_none() {
                        self.forget(unc, credentials, &session).await;
                    }
                    return Err(error);
                }
            }
        }
    }

    /// Forgets the session to the server of `unc`, unless it was made again since.
    async fn forget(&self, unc: &UncPath, credentials: &Credentials, session: &Session) {
        let key = Self::session_key(&unc.server, &self.address_of(unc), credentials);
        let slot = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .map(Arc::clone);
        if let Some(slot) = slot {
            slot.lock()
                .await
                .take_if(|kept| kept.session_id() == session.session_id());
        }
    }

    /// Caches the targets of `prefix` for their time to live, and returns those of `request`, a path under it
    /// (even when they may not be kept: a time to live of 0). An entry that is there already (expired) is
    /// refreshed ([MS-DFSC] 3.1.5.4.3): its targets and hint stay when the referral has the same target sets, the
    /// hint follows its target otherwise, and with `TargetFailback` it goes back to the first target set.
    fn remember(&self, prefix: &str, referred: Referred, request: &str) -> Result<Vec<Candidate>> {
        let key = prefix.trim_end_matches('\\').to_ascii_lowercase();
        // [MS-DFSC] 2.2.4: `PathConsumed` is what the server resolved of the path. Less than a share would be for the
        // paths of others too.
        if key.split('\\').filter(|part| !part.is_empty()).count() < 2 {
            return Err(Error::protocol("a DFS referral for less than a share"));
        }
        let expires = Instant::now() + Duration::from_secs(u64::from(referred.ttl));
        let mut referrals = self.referrals.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = match referrals.remove(&key) {
            Some(mut entry) => {
                let same = Referred::grouped(&entry.targets, &entry.sets)
                    == Referred::grouped(&referred.targets, &referred.sets);
                if !same {
                    let hinted = entry.targets.get(entry.hint).map(|t| t.to_ascii_lowercase());
                    entry.hint = hinted
                        .and_then(|hinted| referred.targets.iter().position(|t| t.eq_ignore_ascii_case(&hinted)))
                        .unwrap_or(0);
                    entry.targets = referred.targets;
                    entry.sets = referred.sets;
                }
                entry.failback = referred.failback;
                if entry.failback && entry.sets.get(entry.hint).is_some_and(|&set| set != 0) {
                    entry.hint = 0;
                }
                entry.expires = expires;
                entry
            }
            None => CachedReferral {
                targets: referred.targets,
                sets: referred.sets,
                hint: 0,
                failback: referred.failback,
                expires,
            },
        };
        let candidates = entry.candidates(&key, request);
        referrals.insert(key, entry);
        candidates
    }

    fn set_hint(&self, key: &str, index: usize) {
        if let Some(entry) = self
            .referrals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(key)
        {
            entry.hint = index;
        }
    }

    /// The targets of the longest cached prefix of `request` (`\server\share\path`), hint first, each with the
    /// rest of the path; `None` when no live entry covers it.
    fn cached(&self, request: &str) -> Result<Option<Vec<Candidate>>> {
        let lower = request.to_ascii_lowercase();
        let referrals = self.referrals.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        // Expired entries stay until a referral refreshes them, keeping their hint.
        let Some((key, entry)) = referrals
            .iter()
            .filter(|(key, entry)| {
                entry.expires > now
                    && lower.starts_with(key.as_str())
                    && matches!(lower.as_bytes().get(key.len()), None | Some(b'\\'))
            })
            .max_by_key(|(key, _)| key.len())
        else {
            return Ok(None);
        };
        entry.candidates(key, request).map(Some)
    }
}

impl DfsResolver {
    /// The domain controllers of `name` when it is a domain: a DC referral ([MS-DFSC] 3.1.4.2, 3.1.5.4.2) sent
    /// to the host the name resolves to. An answer is cached, a failure to get one is not.
    async fn domain_controllers(&self, name: &str, credentials: &Credentials) -> Option<Vec<String>> {
        let key = name.to_ascii_lowercase();
        if let Some(cached) = self.domains.lock().await.get(&key) {
            return cached.clone();
        }
        let controllers = match self.session_at(name, &(self.address)(name), credentials).await {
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
                Err(error)
                    if matches!(
                        error.status(),
                        Some(
                            NtStatus::NOT_FOUND
                                | NtStatus::FS_DRIVER_REQUIRED
                                | NtStatus::NOT_SUPPORTED
                                | NtStatus::INVALID_PARAMETER
                                | NtStatus::INVALID_DEVICE_REQUEST
                                | NtStatus::OBJECT_NAME_NOT_FOUND
                                | NtStatus::OBJECT_PATH_NOT_FOUND
                        )
                    ) =>
                {
                    tracing::debug!(%error, name, "no DC referral: not a domain");
                    None
                }
                Err(error) => {
                    tracing::debug!(%error, name, "no answer to the DC referral request");
                    return None;
                }
            },
            Err(error) => {
                tracing::debug!(%error, name, "no DC referral: unreachable");
                return None;
            }
        };
        self.domains.lock().await.insert(key, controllers.clone());
        controllers
    }

    /// For a path in a domain-based namespace (or `SYSVOL` / `NETLOGON` of a domain), the path on a root target
    /// of the namespace (or on a DC); `None` when the first component is not a domain.
    async fn domain_root(&self, unc: &UncPath, credentials: &Credentials) -> Result<Option<Vec<Candidate>>> {
        if unc.share.is_empty() || unc.port.is_some() || unc.share.eq_ignore_ascii_case("IPC$") {
            return Ok(None);
        }
        let Some(controllers) = self.domain_controllers(&unc.server, credentials).await else {
            return Ok(None);
        };
        let rest = if unc.path.is_empty() {
            String::new()
        } else {
            format!("\\{}", unc.path)
        };
        if unc.share.eq_ignore_ascii_case("SYSVOL") || unc.share.eq_ignore_ascii_case("NETLOGON") {
            let targets = controllers
                .iter()
                .filter_map(|dc| readable(&format!("\\\\{dc}\\{}{rest}", unc.share)));
            return some_of(targets.map(Candidate::plain).collect()).map(Some);
        }
        if let Some(cached) = self.cached(&request_path(unc))? {
            return Ok(Some(cached));
        }
        let root = format!("\\{}\\{}", unc.server, unc.share);
        let mut last_error = None;
        for dc in &controllers {
            let referral = match self.session_at(dc, &(self.address)(dc), credentials).await {
                Ok(session) => session.dfs_referral(&root).await,
                Err(error) => Err(error),
            };
            match referral {
                Ok(response) => {
                    let Some(referred) = Referred::of(&response) else {
                        return Err(Error::protocol("a domain root referral without targets"));
                    };
                    tracing::debug!(root = %root, dc = %dc, targets = ?referred.targets, "domain root referral");
                    return self.remember(&root, referred, &request_path(unc)).map(Some);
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

/// `server\share[\path]` of a referral's network address.
fn target_name(address: &str) -> String {
    address.trim_start_matches('\\').trim_end_matches('\\').to_owned()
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A referral that says to be for less than a share is not kept for the paths of every server.
    #[test]
    fn a_referral_is_for_a_share_at_least() {
        let resolver = DfsResolver::new(Credentials::anonymous(), ClientConfig::default());
        for prefix in ["", "\\server"] {
            let referred = Referred {
                targets: vec!["target\\data".to_owned()],
                sets: vec![0],
                ttl: 300,
                failback: false,
            };
            let followed = resolver.remember(prefix, referred, "\\server\\dfs\\x");
            assert!(followed.is_err(), "{prefix:?}");
            for path in ["\\server\\private\\x", "\\other\\data\\x"] {
                assert!(resolver.cached(path).expect("cache").is_none(), "{prefix:?}: {path}");
            }
        }
    }
}
