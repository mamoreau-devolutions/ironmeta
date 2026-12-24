//! Finding the domain controllers of a domain through DNS ([MS-ADTS] 6.3.6), and connecting to one that works.
//!
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use core::fmt;
use std::collections::VecDeque;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironldap_pdu::ResultCode;
use ironldap_pdu::ad::{DomainControllerFlags, NetlogonResponse};
use ironldap_pdu::dns::SrvRecord;

use crate::short_name::{ShortNameResolver, SystemShortNames};
use crate::srv::{DnsResolver, SrvResolver, random};
use crate::{Auth, Client, ClientConfig, Error, Result, transport};

/// Finds the domain controllers of a domain, and connects to the first that works, in the client's site when it can.
///
/// It goes on to the next server only when it could not talk to one: no connection, no answer, or a controller that
/// says it does not serve the domain or is not ready. A certificate that is refused ends the search, and the
/// credentials go to one server only: a wrong password must not count as one attempt per controller.
///
/// DNS answers are not authenticated, and TLS or Kerberos then only prove the name that DNS gave. So it uses only
/// servers whose name is in the domain; for controllers under other names, give the list to [`Self::connect_to`].
#[derive(Clone)]
pub struct DomainControllerLocator {
    /// Looks up the SRV records: the DNS servers of the system by default.
    pub resolver: Arc<dyn SrvResolver>,
    /// The site whose controllers to try first. `None` to ask the first controller which site the client is in, and
    /// move to one of that site if there is one.
    pub site_name: Option<String>,
    /// What the controller must be, such as [`DomainControllerFlags::WRITABLE`].
    pub required: DomainControllerFlags,
    /// The time for each server to accept the connection, start TLS and answer, if shorter than
    /// [`ClientConfig::connect_timeout`], which is that of the bind here. Nothing limits the time of all of them: with
    /// many controllers out of reach, give the whole call a timeout.
    pub attempt_timeout: Duration,
    /// The DNS names of domains whose controllers may know a domain that is given by its short name (NetBIOS): the
    /// domain itself, one of its forest, or one that has a trust with it. None by default.
    pub known_domains: Vec<String>,
    /// What else knows the short names of domains: the system by default, of which only Windows knows any. `None` for
    /// nothing.
    pub short_names: Option<Arc<dyn ShortNameResolver>>,
}

impl Default for DomainControllerLocator {
    fn default() -> Self {
        Self {
            resolver: Arc::new(DnsResolver::default()),
            site_name: None,
            required: DomainControllerFlags::empty(),
            attempt_timeout: Duration::from_secs(10),
            known_domains: Vec::new(),
            short_names: Some(Arc::new(SystemShortNames)),
        }
    }
}

impl fmt::Debug for DomainControllerLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainControllerLocator")
            .field("site_name", &self.site_name)
            .field("required", &self.required)
            .field("attempt_timeout", &self.attempt_timeout)
            .field("known_domains", &self.known_domains)
            .finish_non_exhaustive()
    }
}

/// A domain controller that [`DomainControllerLocator::locate`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainController {
    /// Its name in DNS, to connect to.
    pub name: String,
    /// What it says it is: its domain, forest and site, and what it does. Nothing proves it without TLS.
    pub description: NetlogonResponse,
}

/// Why a server is not used.
enum Failure {
    /// Another may do.
    Next(Error),
    /// No other should be tried.
    End(Error),
}

impl DomainControllerLocator {
    /// The names of the controllers of a domain (its DNS name; for its short name, see
    /// [`Self::find_domain`]), in the order to try them ([RFC 2782]): by priority, then at random by weight. Those of `site_name` come first. Empty
    /// when DNS has none.
    ///
    /// [RFC 2782]: https://www.rfc-editor.org/rfc/rfc2782
    pub async fn find(&self, domain: &str, site_name: Option<&str>) -> Result<Vec<String>> {
        let domain = domain.trim_end_matches('.');
        if domain.is_empty() {
            return Err(Error::Config(String::from("no domain to find the controllers of")));
        }
        let mut found: Vec<String> = Vec::new();
        let is_primary = self.required.contains(DomainControllerFlags::PRIMARY_DOMAIN_CONTROLLER);
        let of_all = async {
            let service = if is_primary { "pdc" } else { "dc" };
            self.resolver
                .resolve(&format!("_ldap._tcp.{service}._msdcs.{domain}"))
                .await
        };
        let of_site = async {
            match site_name.filter(|_| !is_primary) {
                Some(site) => self.resolver.resolve(&site_service(domain, site)).await,
                None => Ok(Vec::new()),
            }
        };
        let (of_site, of_all) = tokio::join!(of_site, of_all);
        let (of_site, of_all) = match (of_site, of_all) {
            // The site's controllers are among those of the domain: either answer will do.
            (Err(_), Ok(records)) if !records.is_empty() => (Vec::new(), records),
            (Ok(records), Err(_)) if !records.is_empty() => (records, Vec::new()),
            (of_site, of_all) => (of_site?, of_all?),
        };
        for server in servers(of_site, domain)?.into_iter().chain(servers(of_all, domain)?) {
            if !found.iter().any(|known| known.eq_ignore_ascii_case(&server)) {
                found.push(server);
            }
        }
        Ok(found)
    }

    /// The DNS name of the domain that [`ClientConfig::host`] names: a name without a dot is a short one (NetBIOS), such
    /// as `CORP`, and another is a DNS name already.
    ///
    /// It asks, in this order, until one knows: the controllers of [`Self::known_domains`] for the name of their own
    /// domain; [`Self::short_names`]; the same controllers for the other domains of their forest and those that they
    /// trust, for which it binds as `config` says, if it does; and DNS, as there are domains without a dot in their DNS
    /// name. A password that a controller refuses ends the search. [`Error::NoServer`] when nothing knows the domain.
    pub async fn find_domain(&self, config: &ClientConfig) -> Result<String> {
        let name = config.host.trim_end_matches('.');
        if name.contains('.') || name.is_empty() {
            return Ok(name.to_owned());
        }
        // Before anything that waits, after which this may run on another thread.
        let mut config = config.for_current_user()?;
        if matches!(config.port, Some(3268 | 3269)) {
            // A global catalog does not show the names of the domains.
            config.port = None;
        }
        // Any controller will do for a question.
        let asking = Self {
            required: DomainControllerFlags::empty(),
            ..self.clone()
        };
        let at = |domain: &str| ClientConfig {
            host: domain.to_owned(),
            ..config.clone()
        };
        let mut failures = Vec::new();
        let mut reachable = Vec::new();
        for known in &self.known_domains {
            match asking.locate_in(&at(known), known.trim_end_matches('.')).await {
                Ok(controller) => match controller.description.find_dns_domain(name) {
                    Some(domain) if !domain.is_empty() => return Ok(domain.to_owned()),
                    _ => reachable.push(known),
                },
                Err(error) if is_unavailable(&error) => failures.push((known.clone(), error)),
                Err(error) => return Err(error),
            }
        }
        if let Some(resolver) = &self.short_names {
            match resolver.resolve(name).await {
                Ok(Some(domain)) if !domain.is_empty() => return Ok(domain.trim_end_matches('.').to_owned()),
                Ok(_) => {}
                Err(error) => failures.push((name.to_owned(), error.into())),
            }
        }
        if !matches!(config.auth, Auth::None) {
            for known in reachable {
                let domain = known.trim_end_matches('.');
                let connected = async {
                    let controllers = asking.find(domain, asking.site_name.as_deref()).await?;
                    asking.connect_among(&at(known), controllers, Some(domain)).await
                };
                let error = match connected.await {
                    Ok(client) => match domain_known_to(&client, name).await {
                        Ok(Some(domain)) => return Ok(domain),
                        Ok(None) => continue,
                        Err(error) => error,
                    },
                    Err(error) if is_unavailable(&error) => error,
                    Err(error) => return Err(error),
                };
                failures.push((known.clone(), error));
            }
        }
        match self.find(name, None).await {
            Ok(controllers) if !controllers.is_empty() => return Ok(name.to_owned()),
            Ok(_) => {}
            Err(error) => failures.push((name.to_owned(), error)),
        }
        Err(Error::NoServer {
            wanted: name.to_owned(),
            failures,
        })
    }

    /// Connects to a controller of the domain that [`ClientConfig::host`] names, by its DNS name or its short one
    /// ([`Self::find_domain`]), and binds as `config` says. The
    /// connection has the controller's own name as its host. [`Error::NoServer`] when DNS names no controller, or
    /// none works.
    pub async fn connect(&self, config: &ClientConfig) -> Result<Client> {
        // Before anything that waits, after which this may run on another thread.
        let config = &config.for_current_user()?;
        let domain = self.find_domain(config).await?;
        let controllers = self.find(&domain, self.site_name.as_deref()).await?;
        self.connect_among(config, controllers, Some(&domain)).await
    }

    /// Finds the controller that [`Self::connect`] would use, without a bind (but see [`Self::find_domain`] for a
    /// short name): what `DsGetDcName` does. It keeps
    /// nothing from one call to the next, so each looks again, as with `DS_FORCE_REDISCOVERY`: a caller that keeps
    /// the answer calls this again once the controller does not answer any more.
    pub async fn locate(&self, config: &ClientConfig) -> Result<DomainController> {
        let domain = self.find_domain(config).await?;
        self.locate_in(config, &domain).await
    }

    async fn locate_in(&self, config: &ClientConfig, domain: &str) -> Result<DomainController> {
        let controllers = self.find(domain, self.site_name.as_deref()).await?;
        let (_, name, ping) = self.find_usable(config, controllers, Some(domain)).await?;
        let description = ping.ok_or_else(|| Error::Protocol(String::from("no answer to the LDAP ping")))?;
        Ok(DomainController { name, description })
    }

    /// Connects to the first of these servers that works, in this order, and binds as `config` says, with each
    /// server's name in place of its host. They need not be domain controllers unless [`Self::required`] asks
    /// something of them.
    pub async fn connect_to(&self, config: &ClientConfig, servers: &[String]) -> Result<Client> {
        self.connect_among(&config.for_current_user()?, servers.to_vec(), None)
            .await
    }

    async fn connect_among(&self, config: &ClientConfig, servers: Vec<String>, domain: Option<&str>) -> Result<Client> {
        let (client, ..) = self.find_usable(config, servers, domain).await?;
        if !matches!(config.auth, Auth::None) {
            tokio::time::timeout(config.connect_timeout, client.rebind(config.auth.clone()))
                .await
                .map_err(|_| Error::Timeout)??;
        }
        Ok(client)
    }

    /// A connection to one of the servers, without a bind, its name, and its answer if it was asked for one. `domain`
    /// is the one that the servers must serve, `None` for any server.
    async fn find_usable(
        &self,
        config: &ClientConfig,
        servers: Vec<String>,
        domain: Option<&str>,
    ) -> Result<(Client, String, Option<NetlogonResponse>)> {
        let mut failures = Vec::new();
        let mut left = VecDeque::from(servers);
        let mut tried: Vec<String> = Vec::new();
        let mut may_move = self.site_name.is_none();
        let mut connected = None;
        // With a controller at hand, no closer one is tried after the time of one attempt.
        let limit = self.attempt_timeout.min(config.connect_timeout);
        let mut moving_since: Option<Instant> = None;
        while let Some(server) = left.pop_front() {
            if moving_since.is_some_and(|since| since.elapsed() >= limit) {
                break;
            }
            if tried.iter().any(|known| known.eq_ignore_ascii_case(&server)) {
                continue;
            }
            tried.push(server.clone());
            let (client, ping) = match self.attempt(config, &server, domain).await {
                Ok(found) => found,
                Err(Failure::Next(error)) => {
                    tracing::debug!(%server, %error, "server not used");
                    failures.push((server, error));
                    continue;
                }
                // The first controller does, whatever is wrong with one that is only closer.
                Err(Failure::End(error)) if connected.is_some() => {
                    tracing::debug!(%server, %error, "closer server not used");
                    continue;
                }
                Err(Failure::End(error)) => return Err(error),
            };
            // One of the client's site, unless the first controller is, or no other works.
            let site = ping
                .as_ref()
                .filter(|ping| !ping.flags.contains(DomainControllerFlags::CLOSEST_SITE))
                .map(|ping| ping.client_site_name.clone())
                .unwrap_or_default();
            connected = Some((client, server, ping));
            let Some(domain) = domain.filter(|_| may_move && !site.is_empty() && !site.contains('.')) else {
                break;
            };
            may_move = false;
            // There is a controller already: errors do not matter.
            moving_since = Some(Instant::now());
            let records = self.resolver.resolve(&site_service(domain, &site)).await;
            left = records
                .ok()
                .and_then(|records| self::servers(records, domain).ok())
                .unwrap_or_default()
                .into();
        }
        connected.ok_or_else(|| Error::NoServer {
            wanted: domain.unwrap_or(&config.host).to_owned(),
            failures,
        })
    }

    /// Connects to a server, without a bind, and asks it what it is.
    async fn attempt(
        &self,
        config: &ClientConfig,
        server: &str,
        domain: Option<&str>,
    ) -> core::result::Result<(Client, Option<NetlogonResponse>), Failure> {
        let config = ClientConfig {
            host: server.to_owned(),
            auth: Auth::None,
            ..config.clone()
        };
        let attempt = async {
            // Whatever goes wrong here: a gateway has its own errors for a server that it cannot reach.
            let stream = transport::open(&config).await.map_err(|e| Failure::Next(e.into()))?;
            let sort = |error: Error| {
                if is_unreachable(&error) {
                    Failure::Next(error)
                } else {
                    Failure::End(error)
                }
            };
            let client = Client::over(stream, &config).await.map_err(sort)?;
            if domain.is_none() && self.required.is_empty() {
                return Ok((client, None));
            }
            let ping = client.ping(domain).await.map_err(sort)?;
            let objection = match &ping {
                None => String::from("not a domain controller of this domain"),
                Some(ping) if ping.paused => String::from("the domain controller is not ready"),
                Some(ping) if !ping.flags.contains(self.required) => {
                    format!("the domain controller is not {:?}", self.required - ping.flags)
                }
                Some(_) => return Ok((client, ping)),
            };
            Err(Failure::Next(Error::Protocol(objection)))
        };
        tokio::time::timeout(self.attempt_timeout.min(config.connect_timeout), attempt)
            .await
            .unwrap_or(Err(Failure::Next(Error::Timeout)))
    }
}

/// The name of the SRV records of the controllers of a site.
fn site_service(domain: &str, site: &str) -> String {
    format!("_ldap._tcp.{site}._sites.dc._msdcs.{domain}")
}

/// Whether an error says that no server of a domain can be talked to.
fn is_unavailable(error: &Error) -> bool {
    matches!(error, Error::NoServer { .. }) || is_unreachable(error)
}

/// The DNS name of the domain with this short name, in the forest of a domain controller or among those that its domain
/// trusts.
async fn domain_known_to(client: &Client, name: &str) -> Result<Option<String>> {
    let domains = client.forest_domains().await?;
    if let Some(domain) = domains.into_iter().find(|domain| domain.is_named(name)) {
        return Ok(Some(domain.dns_name));
    }
    // A domain of Windows NT has no other name.
    let trusts = client.domain_trusts().await?;
    let trusted = trusts.into_iter().find(|trust| {
        trust.partner.contains('.')
            && trust
                .netbios_name
                .as_ref()
                .is_some_and(|flat| flat.eq_ignore_ascii_case(name))
    });
    Ok(trusted.map(|trust| trust.partner))
}

/// Whether an error says that the server cannot be talked to, not that it refused something or was refused.
fn is_unreachable(error: &Error) -> bool {
    match error {
        // rustls gives these kinds to what it refuses, such as a certificate, and not to errors of the transport.
        Error::Io(error) => !matches!(error.kind(), ErrorKind::InvalidData | ErrorKind::InvalidInput),
        Error::Closed(_) | Error::Timeout => true,
        _ => matches!(error.result_code(), Some(ResultCode::BUSY | ResultCode::UNAVAILABLE)),
    }
}

/// The names of the servers of `domain` among `records`, in the order of [RFC 2782]: by priority, then drawn by
/// weight.
///
/// [RFC 2782]: https://www.rfc-editor.org/rfc/rfc2782
fn servers(mut records: Vec<SrvRecord>, domain: &str) -> Result<Vec<String>> {
    // Those without weight first, so that they have a chance, if small.
    records.sort_by_key(|record| (record.priority, record.weight != 0));
    let mut ordered = Vec::new();
    while let Some(first) = records.first() {
        let priority = first.priority;
        let count = records.partition_point(|record| record.priority == priority);
        let total: u64 = records[..count].iter().map(|record| u64::from(record.weight)).sum();
        let index = if total == 0 {
            usize::try_from(below(u64::try_from(count).unwrap_or(1))?).unwrap_or_default()
        } else {
            let mut drawn = below(total + 1)?;
            records[..count]
                .iter()
                .position(|record| {
                    let is_drawn = drawn <= u64::from(record.weight);
                    drawn = drawn.saturating_sub(u64::from(record.weight));
                    is_drawn
                })
                .unwrap_or_default()
        };
        let target = records.remove(index).target;
        let target = target.trim_end_matches('.');
        if is_in(target, domain) {
            ordered.push(target.to_owned());
        }
    }
    Ok(ordered)
}

/// A random number below `end`. The bias of the remainder is nothing next to 64 bits.
fn below(end: u64) -> Result<u64> {
    Ok(u64::from_ne_bytes(random()?) % end)
}

/// Whether a name is one of a host in the domain.
fn is_in(host: &str, domain: &str) -> bool {
    let is_host_name = host
        .split('.')
        .all(|label| !label.is_empty() && label.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_'));
    let parent = host
        .len()
        .checked_sub(domain.len())
        .and_then(|at| host.split_at_checked(at));
    is_host_name && parent.is_some_and(|(name, parent)| name.ends_with('.') && parent.eq_ignore_ascii_case(domain))
}
