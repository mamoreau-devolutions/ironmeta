//! Following referrals and continuation references ([RFC 4511] 4.1.10 and 4.5.3).
//!
//! The client never follows them on its own: a search yields [`SearchItem::Reference`]s, and an operation the
//! server refers elsewhere fails with `referral` (10), whose URLs [`Error::referrals`] returns.
//! [`ReferralFollower`] is the opt-in: it runs a search and the searches its references and referrals point
//! to, on connections it opens with the settings of a template configuration.
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511

use core::future::Future;
use core::pin::Pin;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use ironldap_connector::{CurrentLogon, ResultTally, normalize_dn};
use ironldap_pdu::{Control, LdapUrl, ResultCode, SearchRequest, SearchResultEntry, SearchScope};
use tokio::sync::Mutex;

use crate::{Client, ClientConfig, DomainControllerLocator, Error, Response, Result, SearchItem, TlsMode};

/// Maps the host and port of a referral URL to the address to connect to (split DNS, test labs).
pub type AddressMap = Arc<dyn Fn(&str, u16) -> (String, u16) + Send + Sync>;

type Configuring = Pin<Box<dyn Future<Output = Result<ClientConfig>> + Send>>;
type Configure = Box<dyn Fn(LdapUrl, ClientConfig) -> Configuring + Send + Sync>;

/// What a connection is reused for: the address, port and TLS mode, and the name the server's certificate was checked
/// for. Two hosts of referrals can map to one address, and a certificate for the first says nothing of the second. Then
/// the logon session: one of the current Windows user is not for another that a thread impersonates.
type ConnectionKey = (String, u16, TlsMode, Option<String>, Option<CurrentLogon>);

/// A search on a server: the host of the URL and the port, and the base, scope and filter.
type SearchKey = (String, u16, String, SearchScope, String);

fn search_key(host: &str, port: u16, request: &SearchRequest) -> SearchKey {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let base = normalize_dn(&request.base_object).unwrap_or_else(|| request.base_object.clone());
    (host, port, base, request.scope, request.filter.to_string())
}

/// Follows referrals and continuation references, with a hop limit and a connection per server. In one search, no
/// server searches the same base twice, however its URLs are written: servers can refer to each other.
///
/// Followed connections use the template's authentication and TLS options. A URL's `ldaps` scheme gives LDAPS;
/// `ldap` keeps the template's mode, StartTLS when the template uses LDAPS, so following never drops TLS. For
/// Kerberos, the SPN comes from each server's rootDSE unless the template's credentials set one, which then
/// applies to every server. The URLs come from a server: [`ReferralFollower::with_configure`] chooses which get the
/// credentials.
pub struct ReferralFollower {
    template: ClientConfig,
    hop_limit: usize,
    address_map: Option<AddressMap>,
    locator: Option<DomainControllerLocator>,
    configure: Option<Configure>,
    /// Each has a lock of its own: a server that does not answer keeps nobody from the others.
    clients: Mutex<HashMap<ConnectionKey, Arc<Mutex<Option<Client>>>>>,
}

impl core::fmt::Debug for ReferralFollower {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReferralFollower")
            .field("host", &self.template.host)
            .field("hop_limit", &self.hop_limit)
            .finish_non_exhaustive()
    }
}

/// The result of a search with its references followed.
#[derive(Debug)]
pub struct FollowedSearch {
    /// Entries from every server, in the order they arrived. When an alternative fails halfway and the next one
    /// succeeds, only those of the latter.
    pub entries: Vec<SearchResultEntry>,
    /// The final result of the first search, unless it was a referral.
    pub done: Option<Response>,
    /// URLs followed successfully.
    pub followed: Vec<String>,
    /// References and referrals that could not be followed: their URLs (alternatives of one another) and the
    /// last error.
    pub failed: Vec<(Vec<String>, Error)>,
}

impl ReferralFollower {
    /// A follower whose connections use `template` (its host and port are the default for URLs without a
    /// host), up to 5 hops from the first server.
    pub fn new(template: ClientConfig) -> Self {
        Self {
            template,
            hop_limit: 5,
            address_map: None,
            locator: None,
            configure: None,
            clients: Mutex::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn with_hop_limit(mut self, hop_limit: usize) -> Self {
        self.hop_limit = hop_limit;
        self
    }

    /// Connects to `map(host, port)` instead of the URL's host and port; certificates are still checked
    /// against the URL's host unless the template sets a server name.
    #[must_use]
    pub fn with_address_map(mut self, map: AddressMap) -> Self {
        self.address_map = Some(map);
        self
    }

    /// Finds a domain controller when the host of a URL is a domain, as in the referrals of Active Directory: its
    /// certificate and its Kerberos service have the controller's name, not always the domain's. Without it, the
    /// follower connects to the host as it is. An address map that changes the address of the URL goes first.
    #[must_use]
    pub fn with_locator(mut self, locator: DomainControllerLocator) -> Self {
        self.locator = Some(locator);
        self
    }

    /// Completes the configuration of each new connection: credentials for this server, a connector with a token for
    /// it. The URL comes from a server: `configure` can also refuse it, with an error, so that no credentials go there.
    #[must_use]
    pub fn with_configure<F, C>(mut self, configure: F) -> Self
    where
        F: Fn(LdapUrl, ClientConfig) -> C + Send + Sync + 'static,
        C: Future<Output = Result<ClientConfig>> + Send + 'static,
    {
        self.configure = Some(Box::new(move |url, config| Box::pin(configure(url, config))));
        self
    }

    /// The configuration of a connection to `url`, before [`ReferralFollower::with_configure`].
    pub fn config_for(&self, url: &LdapUrl) -> ClientConfig {
        let mut config = self.template.clone();
        config.tls = self.tls_for(url);
        if let Some(host) = &url.host {
            let port = url.port.unwrap_or_else(|| config.tls.default_port());
            let (address, port) = match &self.address_map {
                Some(map) => map(host, port),
                None => (host.clone(), port),
            };
            if address != *host && config.tls_options.server_name.is_none() {
                config.tls_options.server_name = Some(host.clone());
            }
            config.host = address;
            config.port = Some(port);
        } else if config.tls != self.template.tls {
            config.port = Some(url.port.unwrap_or_else(|| config.tls.default_port()));
        }
        config
    }

    /// A connection to the server of `url`, opened once and reused. On Windows, each logon session has its own: threads
    /// can impersonate several users.
    pub async fn connect(&self, url: &LdapUrl) -> Result<Client> {
        self.connect_as(url, CurrentLogon::current()?).await
    }

    async fn connect_as(&self, url: &LdapUrl, logon: Option<CurrentLogon>) -> Result<Client> {
        if let Some(extension) = url.critical_extension() {
            return Err(Error::Config(format!(
                "the URL has the critical extension {:?}, which is not supported",
                extension.name
            )));
        }
        let mut config = self.config_for(url);
        let logon = config.auth.logon().cloned().or(logon);
        config.auth = config.auth.with_logon(logon.as_ref());
        let server_name = config.tls_options.server_name.as_deref().map(str::to_ascii_lowercase);
        let key = (
            config.host.to_ascii_lowercase(),
            config.port(),
            config.tls,
            server_name,
            logon.clone(),
        );
        let slot = Arc::clone(self.clients.lock().await.entry(key).or_default());
        let mut slot = slot.lock().await;
        if let Some(client) = &*slot
            && !client.is_closed()
        {
            return Ok(client.clone());
        }
        if let Some(configure) = &self.configure {
            config = configure(url.clone(), config).await?;
            config.auth = config.auth.with_logon(logon.as_ref());
        }
        let client = self.connect_new(url, &config).await?;
        *slot = Some(client.clone());
        Ok(client)
    }

    async fn connect_new(&self, url: &LdapUrl, config: &ClientConfig) -> Result<Client> {
        // An address of its own says where the server is.
        if let Some(locator) = &self.locator
            && url.host.as_ref().is_none_or(|host| *host == config.host)
        {
            let controllers = locator.find(&config.host, locator.site_name.as_deref()).await?;
            if !controllers.is_empty() {
                return locator.connect_to(config, &controllers).await;
            }
        }
        Client::connect(config).await
    }

    /// Runs `request` on `client`, then follows its continuation references and referrals. A failure of the
    /// first search other than a referral is an error; failures of followed searches are in
    /// [`FollowedSearch::failed`]. The [`ClientConfig::result_limits`] of `client` and of the template, the stricter
    /// ones, are for all the searches together: past them, the whole fails.
    pub async fn search(
        &self,
        client: &Client,
        request: SearchRequest,
        controls: Vec<Control>,
    ) -> Result<FollowedSearch> {
        // Before anything that waits, after which this may run on another thread.
        let logon = CurrentLogon::current()?;
        let mut out = FollowedSearch {
            entries: Vec::new(),
            done: None,
            followed: Vec::new(),
            failed: Vec::new(),
        };
        let mut queue = VecDeque::new();
        let mut tally = ResultTally::new(client.result_limits().min(self.template.result_limits));
        let mut first = Found::default();
        match first.run(client, &request, &controls, &mut tally).await {
            Ok(done) => out.done = Some(done),
            Err(error) => match error.referrals() {
                Some(urls) => first.references.push(urls.to_vec()),
                None => return Err(error),
            },
        }
        out.entries = first.entries;
        queue.extend(first.references.into_iter().map(|urls| (urls, 1)));

        let mut visited = HashSet::new();
        if out.done.is_some() {
            let (host, port) = client.server();
            visited.insert(search_key(host, port, &request));
        }
        let mut unreachable = HashSet::new();
        while let Some((urls, depth)) = queue.pop_front() {
            if depth > self.hop_limit {
                let error = Error::Config(format!("more than {} referral hops", self.hop_limit));
                out.failed.push((urls, error));
                continue;
            }
            let mut last_error = None;
            // What a server found before it failed, with `sizeLimitExceeded` say, when no other gives it all.
            let mut kept = Found::default();
            for uri in &urls {
                let key = self.key_of(uri, &request);
                if !visited.insert(key.clone()) {
                    if unreachable.contains(&key) {
                        // It failed for another reference: that leaves the alternatives.
                        last_error.get_or_insert_with(|| Error::Config(format!("{uri} failed before")));
                        continue;
                    }
                    last_error = None;
                    break;
                }
                let mut found = Found::default();
                let followed = self.follow(uri, &request, &controls, logon.clone(), &mut found, &mut tally);
                match followed.await {
                    Ok(()) => {
                        out.followed.push(uri.clone());
                        kept = found;
                        last_error = None;
                        break;
                    }
                    // Another server would not make it less.
                    Err(error @ Error::LimitExceeded(_)) => return Err(error),
                    Err(error) => match error.referrals() {
                        Some(next) => {
                            found.references.push(next.to_vec());
                            kept = found;
                            last_error = None;
                            break;
                        }
                        None => {
                            tracing::debug!(%uri, %error, "referral not followed");
                            unreachable.insert(key);
                            if found.entries.len() > kept.entries.len() {
                                kept = found;
                            }
                            last_error = Some(error);
                        }
                    },
                }
            }
            out.entries.append(&mut kept.entries);
            queue.extend(kept.references.into_iter().map(|urls| (urls, depth + 1)));
            if let Some(error) = last_error {
                out.failed.push((urls, error));
            }
        }
        Ok(out)
    }

    /// What a URL searches. One that cannot be followed is only the same as itself.
    fn key_of(&self, uri: &str, original: &SearchRequest) -> SearchKey {
        let followed = LdapUrl::parse(uri)
            .ok()
            .filter(|url| url.critical_extension().is_none())
            .and_then(|url| Some((url.continue_search(original).ok()?, url)));
        let Some((request, url)) = followed else {
            return (uri.to_owned(), 0, String::new(), original.scope, String::new());
        };
        let tls = self.tls_for(&url);
        let host = url.host.as_deref().unwrap_or(&self.template.host);
        let port = url.port.unwrap_or_else(|| match url.host {
            None if tls == self.template.tls => self.template.port(),
            _ => tls.default_port(),
        });
        search_key(host, port, &request)
    }

    fn tls_for(&self, url: &LdapUrl) -> TlsMode {
        match (url.secure, self.template.tls) {
            (true, _) => TlsMode::Ldaps,
            (false, TlsMode::Ldaps) => TlsMode::StartTls,
            (false, mode) => mode,
        }
    }

    async fn follow(
        &self,
        uri: &str,
        original: &SearchRequest,
        controls: &[Control],
        logon: Option<CurrentLogon>,
        found: &mut Found,
        tally: &mut ResultTally,
    ) -> Result<()> {
        let url = LdapUrl::parse(uri).map_err(|e| Error::Config(e.to_string()))?;
        let request = url
            .continue_search(original)
            .map_err(|e| Error::Config(e.to_string()))?;
        let client = self.connect_as(&url, logon).await?;
        found.run(&client, &request, controls, tally).await?;
        Ok(())
    }
}

/// What a search found, until its end or its failure.
#[derive(Default)]
struct Found {
    entries: Vec<SearchResultEntry>,
    references: Vec<Vec<String>>,
}

impl Found {
    async fn run(
        &mut self,
        client: &Client,
        request: &SearchRequest,
        controls: &[Control],
        tally: &mut ResultTally,
    ) -> Result<Response> {
        let mut search = client.search(request.clone(), controls.to_vec()).await?;
        while let Some(item) = search.next_within(tally).await? {
            match item {
                SearchItem::Entry(entry) => self.entries.push(entry),
                SearchItem::Reference(urls) => self.references.push(urls),
            }
        }
        search
            .done()
            .cloned()
            .ok_or_else(|| Error::Protocol(String::from("search without a result")))
    }
}

impl Error {
    /// The referral URLs of an operation the server referred elsewhere (`referral`, 10).
    pub fn referrals(&self) -> Option<&[String]> {
        match self {
            Self::Operation { result, .. } if result.result_code == ResultCode::REFERRAL => {
                result.referral.as_deref().filter(|r| !r.is_empty())
            }
            _ => None,
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use windows_sys::Win32::Security::{ImpersonateAnonymousToken, RevertToSelf};
    use windows_sys::Win32::System::Threading::GetCurrentThread;

    use super::*;
    use crate::Connector;

    #[tokio::test]
    #[expect(unsafe_code, reason = "impersonates a user")]
    async fn connections_belong_to_one_user() {
        let opened = Arc::new(AtomicUsize::new(0));
        let mut template = ClientConfig::new("dc.example.com");
        let count = Arc::clone(&opened);
        template.connector = Some(Connector::new(move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            let (client, server) = tokio::io::duplex(1024);
            // Stays open, and says nothing.
            tokio::spawn(async move {
                let _server = server;
                core::future::pending::<()>().await;
            });
            async move { Ok(client) }
        }));
        let follower = ReferralFollower::new(template);
        let url = LdapUrl::parse("ldap://dc.example.com").unwrap();
        for _ in 0..2 {
            follower.connect(&url).await.unwrap();
        }
        assert_eq!(opened.load(Ordering::Relaxed), 1);

        // SAFETY: no arguments.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: the pseudo handle of this thread, the only one of the runtime.
        assert_ne!(unsafe { ImpersonateAnonymousToken(thread) }, 0);
        let connected = follower.connect(&url).await;
        // SAFETY: no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        connected.unwrap();
        assert_eq!(opened.load(Ordering::Relaxed), 2);
    }
}
