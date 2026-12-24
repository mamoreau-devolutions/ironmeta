//! Finding the domain controllers of a domain, and choosing one: the client's locator with several servers, over
//! streams in memory, and its DNS resolver with a small DNS server.

#![expect(clippy::unwrap_used, reason = "test code")]

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironldap_pdu::ad::{DomainControllerFlags, NetlogonResponse};
use ironldap_pdu::dns::{SrvRecord, read_name, write_name};
use ironldap_pdu::{Filter, LdapUrl, ResultCode, SearchRequest, SearchScope};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{
    Auth, Client, ClientConfig, Connector, DnsResolver, DomainControllerLocator, Error, ReferralFollower, Resolving,
    ResolvingName, ShortNameResolver, SrvResolver, TlsMode,
};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::{TcpListener, UdpSocket};

const SERVICE: &str = "_ldap._tcp.dc._msdcs.example.com";
const SITE_SERVICE: &str = "_ldap._tcp.Here._sites.dc._msdcs.example.com";
const BASE: &str = "DC=example,DC=com";
const ADMIN: &str = "CN=Admin,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";
const CLOSEST: DomainControllerFlags = DomainControllerFlags::CLOSEST_SITE.union(DomainControllerFlags::WRITABLE);

fn record(target: &str, priority: u16, weight: u16) -> SrvRecord {
    SrvRecord {
        target: target.to_owned(),
        port: 389,
        priority,
        weight,
    }
}

fn ping(host: &str, flags: DomainControllerFlags) -> NetlogonResponse {
    NetlogonResponse {
        dns_domain_name: String::from("example.com"),
        netbios_domain_name: String::from("EXAMPLE"),
        dns_host_name: host.to_owned(),
        flags,
        client_site_name: String::from("Here"),
        ..NetlogonResponse::default()
    }
}

fn server(netlogon: Option<NetlogonResponse>) -> Server {
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            ADMIN,
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    let config = ServerConfig {
        netlogon,
        ..ServerConfig::default()
    };
    Server::new(directory, config)
}

/// What is behind a name.
enum Host {
    Server(Box<Server>),
    Ldaps(Box<Server>),
    /// Connects, and says nothing.
    Silent,
}

/// A network in memory, which records where the client goes.
#[derive(Clone, Default)]
struct Network {
    hosts: Arc<Mutex<HashMap<String, Host>>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl Network {
    fn add(&self, name: &str, host: Host) {
        self.hosts.lock().unwrap().insert(name.to_owned(), host);
    }

    fn add_dc(&self, name: &str, flags: DomainControllerFlags) {
        self.add(name, Host::Server(Box::new(server(Some(ping(name, flags))))));
    }

    /// The hosts that the client went to since the last call.
    fn calls(&self) -> Vec<String> {
        core::mem::take(&mut *self.calls.lock().unwrap())
    }

    fn open(&self, host: &str, port: u16) -> io::Result<DuplexStream> {
        self.calls.lock().unwrap().push(format!("{host}:{port}"));
        let (client, stream) = tokio::io::duplex(64 * 1024);
        match self.hosts.lock().unwrap().get(host) {
            // An error of a gateway.
            None => return Err(io::Error::new(io::ErrorKind::InvalidData, "no such host")),
            Some(Host::Silent) => drop(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(stream);
            })),
            Some(Host::Server(server)) => {
                let server = server.clone();
                tokio::spawn(async move { server.serve(stream).await });
            }
            Some(Host::Ldaps(server)) => {
                let server = server.clone();
                tokio::spawn(async move { server.serve_ldaps(stream).await });
            }
        }
        Ok(client)
    }

    fn connector(&self) -> Connector {
        let network = self.clone();
        Connector::new(move |host, port| {
            let opened = network.open(&host, port);
            async move { opened }
        })
    }

    fn config(&self) -> ClientConfig {
        let mut config = ClientConfig::new("example.com").with_auth(simple(PASSWORD));
        config.connector = Some(self.connector());
        config.allow_cleartext_password = true;
        config
    }
}

fn simple(password: &str) -> Auth {
    Auth::Simple {
        name: ADMIN.to_owned(),
        password: password.to_owned(),
    }
}

/// DNS as a map; `None` for a name whose query fails.
struct Records(HashMap<String, Option<Vec<SrvRecord>>>);

impl SrvResolver for Records {
    fn resolve<'a>(&'a self, name: &'a str) -> Resolving<'a> {
        Box::pin(async move {
            match self.0.get(name) {
                Some(None) => Err(io::Error::other("DNS does not answer")),
                Some(Some(records)) => Ok(records.clone()),
                None => Ok(Vec::new()),
            }
        })
    }
}

fn locator<const N: usize>(records: [(&str, Option<Vec<SrvRecord>>); N]) -> DomainControllerLocator {
    let records = records.into_iter().map(|(name, found)| (name.to_owned(), found));
    DomainControllerLocator {
        resolver: Arc::new(Records(records.collect())),
        ..DomainControllerLocator::default()
    }
}

#[tokio::test]
async fn order_of_the_controllers() {
    let all = vec![
        record("late.example.com", 9, 100),
        record("heavy.example.com", 0, 900),
        record("light.example.com", 0, 100),
        record("never.example.com", 0, 0),
        record("HEAVY.example.com.", 0, 100),
        // DNS proves nothing: a server elsewhere must not get the credentials.
        record("dc.example.net", 0, 100),
        record("example.com", 0, 100),
        record("notexample.com", 0, 100),
        record("bad_name!.example.com", 0, 100),
    ];
    let mut locator = locator([
        (SERVICE, Some(all)),
        (SITE_SERVICE, Some(vec![record("late.example.com", 50, 0)])),
        (
            "_ldap._tcp.pdc._msdcs.example.com",
            Some(vec![record("pdc.example.com", 0, 0)]),
        ),
    ]);
    let mut firsts: HashMap<String, u32> = HashMap::new();
    for _ in 0..2000 {
        let found = locator.find("example.com.", None).await.unwrap();
        assert_eq!(found.len(), 4, "{found:?}");
        assert_eq!(found[3], "late.example.com");
        *firsts.entry(found[0].to_ascii_lowercase()).or_default() += 1;
    }
    assert!((100..300).contains(&firsts["light.example.com"]), "{firsts:?}");
    assert!((1650..1900).contains(&firsts["heavy.example.com"]), "{firsts:?}");

    // The controllers of a site go first, and the primary domain controller has its own record.
    let found = locator.find("example.com", Some("Here")).await.unwrap();
    assert_eq!((found.len(), found[0].as_str()), (4, "late.example.com"));
    assert!(locator.find("example.org", None).await.unwrap().is_empty());
    locator.required = DomainControllerFlags::PRIMARY_DOMAIN_CONTROLLER;
    assert_eq!(locator.find("example.com", None).await.unwrap(), ["pdc.example.com"]);
}

/// It goes past the servers that do not answer, or are not what is needed, to one that is.
#[tokio::test]
async fn failover() {
    let network = Network::default();
    network.add("silent.example.com", Host::Silent);
    let other = NetlogonResponse {
        dns_domain_name: String::from("example.org"),
        ..ping("other.example.com", CLOSEST)
    };
    let paused = NetlogonResponse {
        paused: true,
        ..ping("paused.example.com", CLOSEST)
    };
    network.add("other.example.com", Host::Server(Box::new(server(Some(other)))));
    network.add("paused.example.com", Host::Server(Box::new(server(Some(paused)))));
    network.add_dc("ro.example.com", DomainControllerFlags::CLOSEST_SITE);
    network.add("plain.example.com", Host::Server(Box::new(server(None))));
    network.add_dc("good.example.com", CLOSEST);
    let names = ["unreachable", "silent", "other", "paused", "ro", "plain", "good"].map(|n| format!("{n}.example.com"));
    let records = |names: &[String]| {
        let records = (0..).zip(names).map(|(priority, name)| record(name, priority, 0));
        let mut locator = locator([(SERVICE, Some(records.collect()))]);
        locator.required = DomainControllerFlags::WRITABLE;
        locator.attempt_timeout = Duration::from_secs(2);
        locator
    };
    let config = network.config();
    let client = records(&names).connect(&config).await.unwrap();
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    let answer = client.ping(None).await.unwrap().unwrap();
    assert_eq!(answer.dns_host_name, "good.example.com");
    assert_eq!(client.ping(Some("example.org")).await.unwrap(), None);
    assert_eq!(
        client.root_dse().await.unwrap().dns_host_name.as_deref(),
        Some("good.example.com")
    );
    assert_eq!(network.calls(), names.clone().map(|name| format!("{name}:389")));

    // Without the last one, the error has the reason for each.
    let error = records(&names[..6]).connect(&config).await.unwrap_err();
    let text = error.to_string();
    assert!(
        text.contains("ro.example.com: ")
            && text.contains("the domain controller is not DomainControllerFlags(WRITABLE)"),
        "{text}"
    );
    let Error::NoServer { failures, .. } = error else {
        panic!("{error:?}");
    };
    assert!(failures.iter().map(|(server, _)| server).eq(&names[..6]));
    assert!(matches!(failures[1].1, Error::Timeout));

    let elsewhere = ClientConfig {
        host: String::from("example.org"),
        ..config
    };
    let error = records(&names).connect(&elsewhere).await.unwrap_err();
    assert!(matches!(error, Error::NoServer { failures, .. } if failures.is_empty()));
}

fn two_controllers() -> DomainControllerLocator {
    locator([(
        SERVICE,
        Some(vec![record("dc1.example.com", 0, 0), record("dc2.example.com", 1, 0)]),
    )])
}

/// A wrong password goes to one controller: several would lock the account out.
#[tokio::test]
async fn refused_password_ends_the_search() {
    let network = Network::default();
    network.add_dc("dc1.example.com", CLOSEST);
    network.add_dc("dc2.example.com", CLOSEST);
    let config = network.config().with_auth(simple("wrong"));
    let error = two_controllers().connect(&config).await.unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS));
    assert_eq!(network.calls(), ["dc1.example.com:389"]);
}

/// An LDAPS server and its certificate, which is its own authority.
fn ldaps(name: &str, flags: DomainControllerFlags) -> (Host, Vec<u8>) {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name(name), &key)
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name(name).unwrap()))
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap()
        .to_der()
        .unwrap();
    let server = server(Some(ping(name, flags)))
        .with_tls(vec![certificate.clone()], key.to_pkcs8().unwrap(), None)
        .unwrap();
    (Host::Ldaps(Box::new(server)), certificate)
}

/// So does a certificate that is refused; one that is trusted has the controller's name, not the domain's.
#[tokio::test]
async fn refused_certificate_ends_the_search() {
    let (server, certificate) = ldaps("dc1.example.com", CLOSEST);
    let network = Network::default();
    network.add("dc1.example.com", server);
    let mut config = network.config().with_tls(TlsMode::Ldaps);
    let error = two_controllers().connect(&config).await.unwrap_err();
    assert!(matches!(error, Error::Io(_)), "{error}");
    assert_eq!(network.calls(), ["dc1.example.com:636"]);
    config.tls_options.ca_certificate = Some(certificate);
    let client = two_controllers().connect(&config).await.unwrap();
    assert!(client.is_tls());
}

/// The first controller tells which site the client is in: then one of that site serves it.
#[tokio::test]
async fn closest_site() {
    let network = Network::default();
    network.add_dc("far.example.com", DomainControllerFlags::WRITABLE);
    network.add_dc("near.example.com", CLOSEST);
    let config = network.config();
    let all = Some(vec![record("far.example.com", 0, 0), record("near.example.com", 1, 0)]);
    let near = Some(vec![record("near.example.com", 0, 0)]);
    let host = async |locator: &DomainControllerLocator| {
        let client: Client = locator.connect(&config).await.unwrap();
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
        client.ping(None).await.unwrap().unwrap().dns_host_name
    };
    let mut both = locator([(SERVICE, all.clone()), (SITE_SERVICE, near)]);
    assert_eq!(host(&both).await, "near.example.com");
    assert_eq!(network.calls(), ["far.example.com:389", "near.example.com:389"]);

    // Given the site, it goes there first.
    both.site_name = Some(String::from("Here"));
    assert_eq!(host(&both).await, "near.example.com");
    assert_eq!(network.calls(), ["near.example.com:389"]);

    // Without a controller there, or if DNS fails, the first one does.
    both.site_name = None;
    network.hosts.lock().unwrap().remove("near.example.com");
    assert_eq!(host(&both).await, "far.example.com");
    network.add_dc("near.example.com", CLOSEST);
    assert_eq!(host(&locator([(SERVICE, all.clone())])).await, "far.example.com");
    assert_eq!(
        host(&locator([(SERVICE, all), (SITE_SERVICE, None)])).await,
        "far.example.com"
    );
}

/// A site whose controllers say nothing: with a controller at hand, the client does not wait for each of them.
#[tokio::test]
async fn closest_site_that_is_silent() {
    let network = Network::default();
    network.add_dc("far.example.com", DomainControllerFlags::WRITABLE);
    let near: Vec<String> = (0..20).map(|i| format!("near{i}.example.com")).collect();
    for name in &near {
        network.add(name, Host::Silent);
    }
    let of_site = near.iter().map(|name| record(name, 0, 0)).collect();
    let mut locator = locator([
        (SERVICE, Some(vec![record("far.example.com", 0, 0)])),
        (SITE_SERVICE, Some(of_site)),
    ]);
    locator.attempt_timeout = Duration::from_secs(2);
    let found = locator.locate(&network.config()).await.unwrap();
    assert_eq!(found.name, "far.example.com");
    let calls = network.calls();
    assert!((2..=3).contains(&calls.len()), "{calls:?}");
}

/// Where a controller is, without a bind, and again once it is gone.
#[tokio::test]
async fn locate() {
    let network = Network::default();
    network.add_dc("far.example.com", DomainControllerFlags::WRITABLE);
    network.add_dc("near.example.com", CLOSEST);
    let config = ClientConfig {
        auth: simple("wrong"),
        ..network.config()
    };
    let all = Some(vec![record("far.example.com", 0, 0), record("near.example.com", 1, 0)]);
    let near = Some(vec![record("near.example.com", 0, 0)]);
    let locator = locator([(SERVICE, all), (SITE_SERVICE, near)]);
    let found = locator.locate(&config).await.unwrap();
    assert_eq!(found.name, "near.example.com");
    assert_eq!(found.description.dns_domain_name, "example.com");
    assert!(found.description.flags.contains(CLOSEST));

    // Nothing is kept: it asks again.
    network.hosts.lock().unwrap().remove("near.example.com");
    assert_eq!(locator.locate(&config).await.unwrap().name, "far.example.com");
    network.hosts.lock().unwrap().remove("far.example.com");
    let error = locator.locate(&config).await.unwrap_err();
    assert!(
        matches!(&error, Error::NoServer { failures, .. } if failures.len() == 2),
        "{error}"
    );
}

/// A controller that answered is not given up for one of the site whose certificate is refused.
#[tokio::test]
async fn closest_site_without_trust() {
    let network = Network::default();
    let (far, authority) = ldaps("far.example.com", DomainControllerFlags::WRITABLE);
    network.add("far.example.com", far);
    network.add("near.example.com", ldaps("near.example.com", CLOSEST).0);
    let mut config = network.config().with_tls(TlsMode::Ldaps);
    config.tls_options.ca_certificate = Some(authority);
    let locator = locator([
        (SERVICE, Some(vec![record("far.example.com", 0, 0)])),
        (SITE_SERVICE, Some(vec![record("near.example.com", 0, 0)])),
    ]);
    let client = locator.connect(&config).await.unwrap();
    assert_eq!(
        client.ping(None).await.unwrap().unwrap().dns_host_name,
        "far.example.com"
    );
    assert_eq!(network.calls(), ["far.example.com:636", "near.example.com:636"]);
}

/// DNS may fail for the site or for the domain, when the other answer has controllers.
#[tokio::test]
async fn half_of_the_answers() {
    let all = || Some(vec![record("dc.example.com", 0, 0)]);
    let near = || Some(vec![record("near.example.com", 0, 0)]);
    for (of_all, of_site, expected) in [
        (all(), None, Some("dc.example.com")),
        (None, near(), Some("near.example.com")),
        (None, None, None),
        // No controller in the site: that is no answer.
        (None, Some(Vec::new()), None),
    ] {
        let found = locator([(SERVICE, of_all), (SITE_SERVICE, of_site)])
            .find("example.com", Some("Here"))
            .await;
        assert_eq!(found.ok(), expected.map(|name| vec![name.to_owned()]));
    }
}

/// A list of servers of any kind, without DNS.
#[tokio::test]
async fn list_of_servers() {
    let network = Network::default();
    network.add("b", Host::Server(Box::new(server(None))));
    let config = network.config().with_port(1389);
    let servers = ["a", "b", "c"].map(String::from);
    let client = DomainControllerLocator::default()
        .connect_to(&config, &servers)
        .await
        .unwrap();
    client.who_am_i().await.unwrap();
    assert_eq!(network.calls(), ["a:1389", "b:1389"]);
}

/// The referrals of Active Directory name domains, not servers.
#[tokio::test]
async fn referral_to_a_domain() {
    let network = Network::default();
    let child = NetlogonResponse {
        dns_domain_name: String::from("child.example.com"),
        ..ping("dc.child.example.com", CLOSEST)
    };
    network.add("dc.child.example.com", Host::Server(Box::new(server(Some(child)))));
    network.add_dc("host.example.com", CLOSEST);
    let records = vec![record("dc.child.example.com", 0, 0)];
    let follower = ReferralFollower::new(network.config())
        .with_locator(locator([("_ldap._tcp.dc._msdcs.child.example.com", Some(records))]));
    for url in [
        "ldap://child.example.com/DC=child,DC=example,DC=com",
        "ldap://host.example.com/",
    ] {
        follower.connect(&LdapUrl::parse(url).unwrap()).await.unwrap();
    }
    assert_eq!(network.calls(), ["dc.child.example.com:389", "host.example.com:389"]);
}

/// On a connection that nothing authenticates, the server's own word on its name does not change the service that the
/// client asks a ticket for.
#[tokio::test]
async fn sasl_bind_without_tls() {
    let network = Network::default();
    network.add_dc("dc.example.com", CLOSEST);
    let credentials = ironldap_connector::Credentials::new("EXAMPLE\\admin", PASSWORD)
        .with_package(ironldap_connector::SspiPackage::Ntlm);
    let mut config = network.config().with_auth(Auth::Sasl(credentials));
    config.host = String::from("dc.example.com");
    let client = Client::connect(&config).await.unwrap();
    let request = SearchRequest::new(ADMIN, SearchScope::BaseObject, Filter::present("objectClass"));
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
}

/// A DNS server with one name that has records, over UDP and TCP on the same port.
#[derive(Default)]
struct DnsServer {
    records: Vec<SrvRecord>,
    /// The code of every answer.
    refusal: u8,
    /// How many datagrams are not answered.
    lost: AtomicU32,
    /// Sends answers to other queries before the right one.
    forges: bool,
    queries: Mutex<Vec<&'static str>>,
}

impl DnsServer {
    /// Starts the server, and returns its address.
    async fn start(self) -> (Arc<Self>, SocketAddr) {
        let this = Arc::new(self);
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            // The port may be in use for TCP.
            if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
                break (udp, tcp);
            }
        };
        let address = udp.local_addr().unwrap();
        let server = Arc::clone(&this);
        tokio::spawn(async move {
            let mut buffer = [0; 512];
            loop {
                let Ok((len, from)) = udp.recv_from(&mut buffer).await else {
                    continue;
                };
                if server.lost.load(Ordering::Relaxed) > 0 {
                    server.lost.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                server.queries.lock().unwrap().push("udp");
                let mut answer = server.answer(&buffer[..len]);
                if answer.len() > 512 {
                    answer.truncate(len);
                    answer[2] |= 2;
                }
                if server.forges {
                    // Another ID, another name, another type, no response, cut short.
                    for (index, flip) in [(1, 1), (14, 1), (12 + SERVICE.len() + 3, 1), (2, 0x80)] {
                        let mut forged = answer.clone();
                        forged[index] ^= flip;
                        udp.send_to(&forged, from).await.unwrap();
                    }
                    udp.send_to(&answer[..11], from).await.unwrap();
                    udp.send_to(&[], from).await.unwrap();
                }
                udp.send_to(&answer, from).await.unwrap();
            }
        });
        let server = Arc::clone(&this);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                server.queries.lock().unwrap().push("tcp");
                let len = stream.read_u16().await.unwrap();
                let mut query = vec![0; usize::from(len)];
                stream.read_exact(&mut query).await.unwrap();
                let answer = server.answer(&query);
                stream.write_u16(u16::try_from(answer.len()).unwrap()).await.unwrap();
                stream.write_all(&answer).await.unwrap();
            }
        });
        (this, address)
    }

    fn answer(&self, query: &[u8]) -> Vec<u8> {
        let name = read_name(query, &mut 12, false).unwrap();
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        answer[3] = self.refusal;
        if name.eq_ignore_ascii_case(SERVICE) {
            answer[6..8].copy_from_slice(&u16::try_from(self.records.len()).unwrap().to_be_bytes());
            for record in &self.records {
                let mut data = Vec::new();
                for number in [record.priority, record.weight, record.port] {
                    data.extend(number.to_be_bytes());
                }
                write_name(&mut data, &record.target).unwrap();
                answer.extend([0xC0, 12, 0, 33, 0, 1, 0, 0, 0, 9]);
                answer.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
                answer.extend(data);
            }
        }
        answer
    }
}

fn resolver(servers: &[SocketAddr]) -> DnsResolver {
    DnsResolver {
        servers: Some(servers.to_vec()),
        ..DnsResolver::default()
    }
}

/// The first datagram gets lost, and the answer to the second does not fit: TCP brings it.
#[tokio::test]
async fn lost_and_truncated_datagrams() {
    let records: Vec<SrvRecord> = (0..300).map(|i| record(&format!("dc{i}.example.com"), 0, i)).collect();
    let server = DnsServer {
        records: records.clone(),
        lost: AtomicU32::new(1),
        ..DnsServer::default()
    };
    let (server, address) = server.start().await;
    let resolver = DnsResolver {
        timeout: Duration::from_secs(20),
        ..resolver(&[address])
    };
    assert_eq!(resolver.resolve(SERVICE).await.unwrap(), records);
    assert_eq!(*server.queries.lock().unwrap(), ["udp", "tcp"]);
}

/// Answers to other queries, sent to be taken for the right one, are skipped.
#[tokio::test]
async fn forged_answers() {
    let server = DnsServer {
        records: vec![record("dc1.example.com", 0, 0)],
        forges: true,
        ..DnsServer::default()
    };
    let (_, address) = server.start().await;
    let records = resolver(&[address]).resolve(SERVICE).await.unwrap();
    assert_eq!(records, [record("dc1.example.com", 0, 0)]);
}

/// Some servers do not know private names, and some do not answer.
#[tokio::test]
async fn several_dns_servers() {
    let (_, ignorant) = DnsServer::default().start().await;
    let silent = DnsServer {
        lost: AtomicU32::new(u32::MAX),
        ..DnsServer::default()
    };
    let (_, silent) = silent.start().await;
    let refusing = DnsServer {
        refusal: 5,
        ..DnsServer::default()
    };
    let (_, refusing) = refusing.start().await;
    let informed = DnsServer {
        records: vec![record("dc1.example.com", 0, 0)],
        lost: AtomicU32::new(1),
        ..DnsServer::default()
    };
    let (_, informed) = informed.start().await;
    let resolve = async |servers: &[SocketAddr]| {
        let resolver = DnsResolver {
            timeout: Duration::from_secs(2),
            ..resolver(servers)
        };
        resolver.resolve(SERVICE).await
    };
    let found = resolve(&[ignorant, silent, refusing, informed]).await.unwrap();
    assert_eq!(found, [record("dc1.example.com", 0, 0)]);
    assert!(resolve(&[ignorant, refusing]).await.unwrap().is_empty());
    assert!(resolve(&[refusing]).await.unwrap_err().to_string().contains("code 5"));
    assert!(resolve(&[silent]).await.unwrap_err().to_string().contains("in time"));
    assert!(resolve(&[]).await.is_err());
    let error = resolver(&[ignorant]).resolve("a..b").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

/// Through a tunnel, with TCP only.
#[tokio::test]
async fn dns_through_a_connector() {
    let server = Arc::new(DnsServer {
        records: vec![record("dc1.example.com", 0, 0)],
        ..DnsServer::default()
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let resolver = DnsResolver {
        connector: Some(Connector::new({
            let calls = Arc::clone(&calls);
            move |host, port| {
                calls.lock().unwrap().push(format!("{host}:{port}"));
                let (client, mut stream) = tokio::io::duplex(1024);
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    let mut query = vec![0; usize::from(stream.read_u16().await.unwrap())];
                    stream.read_exact(&mut query).await.unwrap();
                    let answer = server.answer(&query);
                    stream.write_u16(u16::try_from(answer.len()).unwrap()).await.unwrap();
                    stream.write_all(&answer).await.unwrap();
                });
                async move { Ok(client) }
            }
        })),
        ..resolver(&["192.0.2.1:53".parse().unwrap()])
    };
    assert_eq!(resolver.resolve(SERVICE).await.unwrap().len(), 1);
    assert_eq!(*calls.lock().unwrap(), ["192.0.2.1:53"]);
}

/// What a system knows, and what it was asked.
struct Names(Mutex<Vec<String>>);

impl ShortNameResolver for Names {
    fn resolve<'a>(&'a self, short_name: &'a str) -> ResolvingName<'a> {
        self.0.lock().unwrap().push(short_name.to_owned());
        Box::pin(core::future::ready(Ok(
            (short_name == "SYSTEM").then(|| String::from("system.test."))
        )))
    }
}

/// A domain by its short name: from a known domain, from the system, from the directory of a known domain, then from DNS.
#[tokio::test]
async fn short_names() {
    const CONFIGURATION: &str = "CN=Configuration,DC=example,DC=com";
    let trust = |partner: &'static str, flat: &'static str| {
        (
            format!("CN={partner},CN=System,{BASE}"),
            [
                ("objectClass", vec!["trustedDomain"]),
                ("trustPartner", vec![partner]),
                ("flatName", vec![flat]),
            ],
        )
    };
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_naming_context(CONFIGURATION, [("objectClass", vec!["configuration"])])
        .with_entry(ADMIN, [("userPassword", vec![PASSWORD])])
        .with_entry(format!("CN=System,{BASE}"), [("objectClass", vec!["container"])])
        .with_entry(
            format!("CN=Partitions,{CONFIGURATION}"),
            [("objectClass", vec!["crossRefContainer"])],
        )
        .with_entry(
            format!("CN=CHILD,CN=Partitions,{CONFIGURATION}"),
            [
                ("objectClass", vec!["crossRef"]),
                ("dnsRoot", vec!["child.example.com"]),
                ("nETBIOSName", vec!["CHILD"]),
                ("nCName", vec!["DC=child,DC=example,DC=com"]),
                ("systemFlags", vec!["3"]),
            ],
        );
    for (dn, attributes) in [trust("partner.test", "PARTNER"), trust("OLDNT", "OLDNT")] {
        directory = directory.with_entry(dn, attributes);
    }
    let known = ServerConfig {
        netlogon: Some(ping("dc.example.com", CLOSEST)),
        ..ServerConfig::default()
    };
    let child = NetlogonResponse {
        dns_domain_name: String::from("child.example.com"),
        netbios_domain_name: String::from("CHILD"),
        ..ping("dc.child.example.com", CLOSEST)
    };
    let network = Network::default();
    network.add("dc.example.com", Host::Server(Box::new(Server::new(directory, known))));
    network.add("dc.child.example.com", Host::Server(Box::new(server(Some(child)))));
    let mut locator = locator([
        (SERVICE, Some(vec![record("dc.example.com", 0, 0)])),
        (
            "_ldap._tcp.dc._msdcs.child.example.com",
            Some(vec![record("dc.child.example.com", 0, 0)]),
        ),
        ("_ldap._tcp.dc._msdcs.single", Some(vec![record("dc.single", 0, 0)])),
    ]);
    let names = Arc::new(Names(Mutex::default()));
    locator.known_domains = ["gone.example.com", "example.com"].map(String::from).into();
    locator.short_names = Some(Arc::<Names>::clone(&names));
    // What the controller must be does not matter for those that are only asked.
    locator.required = DomainControllerFlags::CLOSEST_SITE;
    let at = |name: &str| ClientConfig {
        host: name.to_owned(),
        ..network.config()
    };
    assert_eq!(locator.find_domain(&at("example")).await.unwrap(), "example.com");
    assert_eq!(locator.find_domain(&at("any.test.")).await.unwrap(), "any.test");
    assert!(names.0.lock().unwrap().is_empty());
    assert_eq!(locator.find_domain(&at("SYSTEM")).await.unwrap(), "system.test");
    let catalog = at("child").with_port(3268);
    assert_eq!(locator.find_domain(&catalog).await.unwrap(), "child.example.com");
    assert_eq!(locator.find_domain(&at("partner")).await.unwrap(), "partner.test");
    assert_eq!(locator.find_domain(&at("single")).await.unwrap(), "single");
    assert!(!network.calls().contains(&String::from("dc.example.com:3268")));

    // The whole way, with one controller for the question and another for the answer.
    let client = locator.connect(&at("CHILD")).await.unwrap();
    assert_eq!(
        client.ping(None).await.unwrap().unwrap().dns_host_name,
        "dc.child.example.com"
    );
    assert_eq!(locator.locate(&at("Child")).await.unwrap().name, "dc.child.example.com");

    // Unknown, or not known without an account: the error says so, and why a known domain was of no use.
    for config in [at("OLDNT"), at("NOBODY"), at("CHILD").with_auth(Auth::None)] {
        let error = locator.find_domain(&config).await.unwrap_err();
        assert!(
            matches!(&error, Error::NoServer { failures, .. }
                if failures.len() == 1 && failures[0].0 == "gone.example.com"),
            "{error:?}"
        );
    }

    // A refused password is not tried elsewhere.
    network.calls();
    let error = locator
        .connect(&at("CHILD").with_auth(simple("wrong")))
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS));
    assert!(!network.calls().contains(&String::from("dc.child.example.com:389")));

    locator.known_domains.clear();
    locator.short_names = None;
    let error = locator.locate(&at("NOBODY")).await.unwrap_err();
    assert!(error.to_string().contains("short name NOBODY"), "{error}");
}
