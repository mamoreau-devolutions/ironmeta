//! The Tokio LDAP proxy between the client and the test server: a filter that sees, denies, rewrites and drops
//! messages; StartTLS forwarded to a plain server or answered by the proxy in front of an LDAPS server, and
//! LDAPS to the proxy; and an NTLM bind whose sealing layer hides the messages from the filter.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;
#[path = "common/memory.rs"]
mod memory;

use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll};
use std::io;
use std::sync::{Arc, Mutex};

use ironldap_connector::acceptor::NtlmUser;
use ironldap_connector::{Credentials, Direction, SspiPackage, Verdict};
use ironldap_pdu::{Filter, LdapMessage, LdapResult, ProtocolOp, ResultCode, SearchRequest, SearchScope};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::proxy::{self, ProxyConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, TlsMode, server_tls_config};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::{DirectoryName, GeneralName, GeneralNames};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::TcpListener;

use self::memory::Listener;

const BASE: &str = "DC=example,DC=com";
const ADMIN: &str = "CN=Admin,DC=example,DC=com";
const PASSWORD: &str = "P@ssw0rd";
const READER: &str = "CN=Reader,DC=example,DC=com";
const READER_PASSWORD: &str = "Re@der-pw";

/// A test CA (DER), and a certificate chain for `localhost` with its PKCS#8 key.
fn certificates() -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let validity = || (UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap());
    let ecdsa = SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256);
    let ca_key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let ca = CertificateBuilder::new()
        .validity(from, to)
        .self_signed(DirectoryName::new_common_name("IronLDAP proxy test CA"), &ca_key)
        .signature_hash_type(ecdsa)
        .ca(true)
        .build()
        .unwrap();
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let (from, to) = validity();
    let leaf = CertificateBuilder::new()
        .validity(from, to)
        .subject(
            DirectoryName::new_common_name("localhost"),
            key.to_public_key().unwrap(),
        )
        .issuer_cert(&ca, &ca_key)
        .subject_alt_name(GeneralNames::new(GeneralName::new_dns_name("localhost").unwrap()))
        .signature_hash_type(ecdsa)
        .build()
        .unwrap();
    let ca = ca.to_der().unwrap();
    (ca.clone(), vec![leaf.to_der().unwrap(), ca], key.to_pkcs8().unwrap())
}

fn test_server(tls: Option<(Vec<Vec<u8>>, Vec<u8>)>) -> Server {
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            ADMIN,
            [
                ("objectClass", vec![b"user".to_vec()]),
                ("sAMAccountName", vec![b"admin".to_vec()]),
                ("userPassword", vec![PASSWORD.as_bytes().to_vec()]),
                ("telephoneNumber", vec![b"555-0100".to_vec()]),
            ],
        )
        .with_entry(
            READER,
            [
                ("objectClass", vec![b"user".to_vec()]),
                ("sAMAccountName", vec![b"reader".to_vec()]),
                ("userPassword", vec![READER_PASSWORD.as_bytes().to_vec()]),
            ],
        )
        .with_entry(
            "CN=Public,DC=example,DC=com",
            [("objectClass", vec!["contact"]), ("telephoneNumber", vec!["555-0101"])],
        )
        .with_entry("CN=Secret,DC=example,DC=com", [("objectClass", vec!["contact"])]);
    let mut server = Server::new(directory, ServerConfig::default());
    if let Some((chain, key)) = tls {
        server = server.with_tls(chain, key, None).unwrap();
    }
    server
}

/// Starts the test server in memory, with TLS when `tls` is given; returns its plain and LDAPS ports.
async fn start_server(tls: Option<(Vec<Vec<u8>>, Vec<u8>)>) -> (u16, u16) {
    let server = test_server(tls);
    memory::serve(server)
}

/// The names of the operations the filter saw, in order.
type Seen = Arc<Mutex<Vec<&'static str>>>;

/// Denies deletes, drops the `Secret` entry, and removes `telephoneNumber` from entries.
fn filter(seen: Seen) -> impl FnMut(Direction, &LdapMessage) -> Verdict + Send + 'static {
    move |_, message| {
        seen.lock().unwrap().push(message.protocol_op.name());
        match &message.protocol_op {
            ProtocolOp::DelRequest(_) => Verdict::Deny(LdapResult::new(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                "the proxy does not allow deletes",
            )),
            ProtocolOp::SearchResultEntry(entry) if entry.object_name.starts_with("CN=Secret") => Verdict::Drop,
            ProtocolOp::SearchResultEntry(entry) => {
                let mut entry = entry.clone();
                entry
                    .attributes
                    .retain(|attribute| !attribute.attr_type.eq_ignore_ascii_case("telephoneNumber"));
                let mut rewritten = message.clone();
                rewritten.protocol_op = ProtocolOp::SearchResultEntry(entry);
                Verdict::Rewrite(rewritten)
            }
            _ => Verdict::Forward,
        }
    }
}

/// Starts the proxy; returns its port and what its filter sees.
async fn start_proxy(config: ProxyConfig, ldaps: bool) -> (u16, Seen) {
    let mut listener = Listener::bind();
    let port = listener.port();
    let seen = Seen::default();
    let config = Arc::new(config);
    let shared = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let stream = listener.accept().await;
            let config = Arc::clone(&config);
            let filter = filter(Arc::clone(&shared));
            tokio::spawn(async move {
                let _ = if ldaps {
                    proxy::relay_ldaps(stream, &config, filter).await
                } else {
                    proxy::relay(stream, &config, filter).await
                };
            });
        }
    });
    (port, seen)
}

fn simple() -> Auth {
    Auth::Simple {
        name: ADMIN.to_owned(),
        password: PASSWORD.to_owned(),
    }
}

fn client_config(port: u16, tls: TlsMode, ca: Option<&[u8]>, auth: Auth) -> ClientConfig {
    let mut config = memory::client_config(port).with_tls(tls).with_auth(auth);
    config.allow_cleartext_password = true;
    config.tls_options.server_name = Some(String::from("localhost"));
    config.tls_options.ca_certificate = ca.map(<[u8]>::to_vec);
    config
}

/// The entries of a subtree search, and the names of their attributes.
async fn entries(client: &Client) -> Vec<(String, Vec<String>)> {
    let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
    let (entries, _) = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap();
    entries
        .into_iter()
        .map(|entry| {
            let names = entry.attributes.into_iter().map(|a| a.attr_type).collect();
            (entry.object_name, names)
        })
        .collect()
}

async fn check_filtered(client: &Client, seen: &Seen) {
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    let entries = entries(client).await;
    assert!(entries.iter().any(|(dn, _)| dn.starts_with("CN=Public")), "{entries:?}");
    assert!(
        !entries.iter().any(|(dn, _)| dn.starts_with("CN=Secret")),
        "{entries:?}"
    );
    assert!(
        entries
            .iter()
            .all(|(_, names)| !names.iter().any(|n| n.eq_ignore_ascii_case("telephoneNumber"))),
        "{entries:?}"
    );
    let error = client
        .delete("CN=Public,DC=example,DC=com", Vec::new())
        .await
        .unwrap_err();
    assert_eq!(
        error.result_code(),
        Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS),
        "{error}"
    );
    let seen = seen.lock().unwrap().clone();
    for name in [
        "BindRequest",
        "ExtendedRequest",
        "ExtendedResponse",
        "SearchResultEntry",
        "DelRequest",
    ] {
        assert!(seen.contains(&name), "{name} not in {seen:?}");
    }
}

#[tokio::test]
async fn filters_messages() {
    let (server, _) = start_server(None).await;
    let upstream = memory::client_config(server);
    let (port, seen) = start_proxy(ProxyConfig::new(upstream), false).await;
    let client = Client::connect(&client_config(port, TlsMode::None, None, simple()))
        .await
        .unwrap();
    check_filtered(&client, &seen).await;
    // The delete never reached the server.
    let direct = Client::connect(&client_config(server, TlsMode::None, None, simple()))
        .await
        .unwrap();
    assert!(entries(&direct).await.iter().any(|(dn, _)| dn.starts_with("CN=Public")));
    client.unbind().unwrap();

    // Without the proxy's own TLS, StartTLS is unavailable.
    let error = Client::connect(&client_config(port, TlsMode::StartTls, None, simple()))
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNAVAILABLE), "{error}");
}

#[tokio::test]
async fn tls_at_the_proxy() {
    // The server and the proxy each have a certificate for localhost from the same test CA.
    let (ca, chain, key) = certificates();
    let (server, server_ldaps) = start_server(Some((chain.clone(), key.clone()))).await;
    let proxy_tls = server_tls_config(&chain, &key).unwrap();

    let upstream = |port, tls| {
        let mut config = memory::client_config(port).with_tls(tls);
        config.tls_options.server_name = Some(String::from("localhost"));
        config.tls_options.ca_certificate = Some(ca.clone());
        config
    };
    let plain_upstream = upstream(server, TlsMode::None);
    let ldaps_upstream = upstream(server_ldaps, TlsMode::Ldaps);
    let tls_upstream = upstream(server, TlsMode::StartTls);

    // StartTLS forwarded to the plain server; answered by the proxy in front of TLS upstreams; LDAPS.
    for (upstream, ldaps, tls) in [
        (plain_upstream, false, TlsMode::StartTls),
        (ldaps_upstream, false, TlsMode::StartTls),
        (tls_upstream.clone(), false, TlsMode::StartTls),
        (tls_upstream, true, TlsMode::Ldaps),
    ] {
        let config = ProxyConfig::new(upstream).with_tls(Arc::clone(&proxy_tls));
        let (port, seen) = start_proxy(config, ldaps).await;
        let client = Client::connect(&client_config(port, tls, Some(&ca), simple()))
            .await
            .unwrap();
        assert!(client.is_tls());
        check_filtered(&client, &seen).await;
        client.unbind().unwrap();
    }
}

/// The one test on real sockets: the listeners of the server, the relay and the terminating proxy, and connections
/// without a connector, with and without TLS.
#[tokio::test]
async fn over_tcp() {
    let (ca, chain, key) = certificates();
    let server = test_server(Some((chain.clone(), key.clone())));
    let bind = || TcpListener::bind("127.0.0.1:0");
    let (plain, ldaps) = (bind().await.unwrap(), bind().await.unwrap());
    let port = |listener: &TcpListener| listener.local_addr().unwrap().port();
    let upstreams = [(port(&plain), TlsMode::None), (port(&ldaps), TlsMode::Ldaps)];
    let other = server.clone();
    tokio::spawn(async move { server.listen(plain).await });
    tokio::spawn(async move { other.listen_ldaps(ldaps).await });

    let proxy_tls = server_tls_config(&chain, &key).unwrap();
    let config = |port, tls, auth| {
        let mut config = client_config(port, tls, Some(&ca), auth);
        config.connector = None;
        config
    };
    for (server, tls) in upstreams {
        for terminates in [false, true] {
            let config_of_proxy = ProxyConfig::new(config(server, tls, simple())).with_tls(Arc::clone(&proxy_tls));
            let listener = bind().await.unwrap();
            let proxy = port(&listener);
            let seen = Seen::default();
            let shared = Arc::clone(&seen);
            tokio::spawn(async move {
                loop {
                    // A loaded machine fails some connections before they are accepted: the next one is served.
                    let Ok((stream, _)) = listener.accept().await else {
                        continue;
                    };
                    let (config, filter) = (config_of_proxy.clone(), filter(Arc::clone(&shared)));
                    tokio::spawn(async move {
                        if terminates {
                            let everyone = |_: &ironldap_pdu::BindRequest| Ok(());
                            proxy::terminate(stream, &config, everyone, filter).await
                        } else {
                            proxy::relay(stream, &config, filter).await
                        }
                    });
                }
            });
            let auth = if terminates { gateway("token") } else { simple() };
            let client = common::connect(&config(proxy, TlsMode::StartTls, auth)).await.unwrap();
            check_filtered(&client, &seen).await;
            client.unbind().unwrap();
        }
    }
}

#[tokio::test]
async fn sasl_layer_hides_the_messages() {
    let (server, _) = start_server(None).await;
    let upstream = memory::client_config(server);
    let ntlm = || Auth::Sasl(Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm));

    let sicily = || Auth::Sicily(Credentials::new("EXAMPLE\\admin", PASSWORD));
    for auth in [ntlm(), sicily()] {
        let (port, seen) = start_proxy(ProxyConfig::new(upstream.clone()), false).await;
        let client = Client::connect(&client_config(port, TlsMode::None, None, auth))
            .await
            .unwrap();
        assert!(client.has_sasl_layer());
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
        // The filter saw the bind, then nothing: the who am I request was sealed.
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.last(), Some(&"BindResponse"), "{seen:?}");
        assert!(!seen.contains(&"ExtendedRequest"), "{seen:?}");
        client.unbind().unwrap();
    }

    let mut config = ProxyConfig::new(upstream);
    config.allow_sasl_layer = false;
    let (port, _) = start_proxy(config, false).await;
    let client = Client::connect(&client_config(port, TlsMode::None, None, ntlm()))
        .await
        .unwrap();
    assert!(client.who_am_i().await.is_err());
}

/// Starts a credential-injection proxy: clients bind to it as `CN=Gateway` with `token`, and it reaches the server
/// with `upstream`'s own bind. Returns its port and what its filter sees.
async fn start_terminating_proxy(config: ProxyConfig) -> (u16, Seen) {
    let mut listener = Listener::bind();
    let port = listener.port();
    let seen = Seen::default();
    let config = Arc::new(config);
    let shared = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let stream = listener.accept().await;
            let config = Arc::clone(&config);
            let filter = filter(Arc::clone(&shared));
            let authenticator = |request: &ironldap_pdu::BindRequest| match &request.authentication {
                ironldap_pdu::Authentication::Simple(password)
                    if request.name == "CN=Gateway" && password == b"token" =>
                {
                    Ok(())
                }
                _ => Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "wrong gateway token")),
            };
            tokio::spawn(async move { proxy::terminate(stream, &config, authenticator, filter).await });
        }
    });
    (port, seen)
}

fn gateway(password: &str) -> Auth {
    Auth::Simple {
        name: String::from("CN=Gateway"),
        password: password.to_owned(),
    }
}

#[tokio::test]
async fn credential_injection() {
    let (ca, chain, key) = certificates();
    let (server, _) = start_server(None).await;
    // The proxy binds to the server with NTLM and a sealing layer; the client never sees those credentials.
    let upstream = memory::client_config(server).with_auth(Auth::Sasl(
        Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm),
    ));
    let config = ProxyConfig::new(upstream).with_tls(server_tls_config(&chain, &key).unwrap());
    let (port, seen) = start_terminating_proxy(config).await;

    for tls in [TlsMode::None, TlsMode::StartTls] {
        let client = Client::connect(&client_config(port, tls, Some(&ca), gateway("token")))
            .await
            .unwrap();
        assert!(!client.has_sasl_layer());
        // The server sees the proxy's identity; the filter sees every message, sealed upstream or not.
        check_filtered(&client, &seen).await;
        client.unbind().unwrap();
    }

    let error = Client::connect(&client_config(port, TlsMode::None, None, gateway("wrong")))
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");

    // Other bind methods are refused; before a bind, only the rootDSE is readable.
    let ntlm = Auth::Sasl(Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm));
    let error = Client::connect(&client_config(port, TlsMode::None, None, ntlm))
        .await
        .unwrap_err();
    assert_eq!(
        error.result_code(),
        Some(ResultCode::AUTH_METHOD_NOT_SUPPORTED),
        "{error}"
    );
    let anonymous = Client::connect(&client_config(port, TlsMode::None, None, Auth::None))
        .await
        .unwrap();
    assert!(anonymous.root_dse().await.is_ok());
    let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
    let error = anonymous
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::OPERATIONS_ERROR), "{error}");
}

/// Credential injection over two streams the caller opened, as a gateway feeds it: the client's side is an
/// in-memory pipe, the server's a TCP connection the test dialed. The proxy runs the upstream TLS (StartTLS, LDAPS)
/// over the given connection, or binds with a sealing NTLM layer on a plain one.
#[tokio::test]
async fn credential_injection_over_given_streams() {
    let (ca, chain, key) = certificates();
    let (server, server_ldaps) = start_server(Some((chain, key))).await;
    let ntlm = || Auth::Sasl(Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm));
    let upstream = |port, tls| {
        let mut config = memory::client_config(port).with_tls(tls).with_auth(ntlm());
        config.tls_options.server_name = Some(String::from("localhost"));
        config.tls_options.ca_certificate = Some(ca.clone());
        config
    };
    let authenticator = |request: &ironldap_pdu::BindRequest| match &request.authentication {
        ironldap_pdu::Authentication::Simple(password) if request.name == "CN=Gateway" && password == b"token" => {
            Ok(())
        }
        _ => Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "wrong gateway token")),
    };

    for (port, tls) in [
        (server, TlsMode::None),
        (server, TlsMode::StartTls),
        (server_ldaps, TlsMode::Ldaps),
    ] {
        let seen = Seen::default();
        let config = Arc::new(ProxyConfig::new(upstream(port, tls)));
        let outbound = memory::connect(port).unwrap();
        let (client_end, proxy_end) = tokio::io::duplex(16 * 1024);
        let filter = filter(Arc::clone(&seen));
        let proxy =
            tokio::spawn(
                async move { proxy::terminate_streams(proxy_end, outbound, &config, authenticator, filter).await },
            );

        let client = Client::connect_with_stream(client_end, &client_config(0, TlsMode::None, None, gateway("token")))
            .await
            .unwrap();
        check_filtered(&client, &seen).await;
        client.unbind().unwrap();
        proxy.await.unwrap().unwrap();
    }

    // A wrong token is refused by the proxy; the server's credentials never reach the client.
    let config = Arc::new(ProxyConfig::new(upstream(server, TlsMode::None)));
    let outbound = memory::connect(server).unwrap();
    let (client_end, proxy_end) = tokio::io::duplex(16 * 1024);
    let seen = Seen::default();
    let filter = filter(seen);
    tokio::spawn(async move { proxy::terminate_streams(proxy_end, outbound, &config, authenticator, filter).await });
    let error = Client::connect_with_stream(client_end, &client_config(0, TlsMode::None, None, gateway("wrong")))
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
}

/// Credential injection for clients that bind to the proxy with NTLM (`GSS-SPNEGO` and Sicily) as a proxy
/// credential, and seal their connection to it: the proxy unseals, filters and seals again, and binds to the server
/// with its own credentials.
#[tokio::test]
async fn credential_injection_with_client_ntlm() {
    let (server, _) = start_server(None).await;
    let upstream = memory::client_config(server).with_auth(Auth::Sasl(
        Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm),
    ));
    let mut config = ProxyConfig::new(upstream);
    config.client_sasl = Some(proxy::ClientSasl::new(
        "GATEWAY",
        "GATEWAY",
        vec![NtlmUser::new("operator", "proxy-secret")],
    ));
    let (port, seen) = start_terminating_proxy(config).await;

    let credentials = |password: &str| Credentials::new("GATEWAY\\operator", password).with_package(SspiPackage::Ntlm);
    for auth in [
        Auth::Sasl(credentials("proxy-secret")),
        Auth::Sicily(credentials("proxy-secret")),
    ] {
        let client = Client::connect(&client_config(port, TlsMode::None, None, auth))
            .await
            .unwrap();
        assert!(client.has_sasl_layer());
        check_filtered(&client, &seen).await;
        client.unbind().unwrap();
    }

    // Windows' own NTLM (secur32.dll) against the proxy's sspi-rs acceptor, sealed.
    if ironldap_connector::SspiBackend::system_available() {
        let system = credentials("proxy-secret").with_backend(ironldap_connector::SspiBackend::System);
        for (name, auth) in [
            ("Sicily", Auth::Sicily(system.clone())),
            ("GSS-SPNEGO", Auth::Sasl(system)),
        ] {
            let client = Client::connect(&client_config(port, TlsMode::None, None, auth))
                .await
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(client.has_sasl_layer());
            check_filtered(&client, &seen).await;
            client.unbind().unwrap();
        }
    }

    for auth in [Auth::Sasl(credentials("wrong")), Auth::Sicily(credentials("wrong"))] {
        let error = Client::connect(&client_config(port, TlsMode::None, None, auth))
            .await
            .unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
    }
}

/// A simple bind without a password authenticates nobody, even with an authenticator that accepts every bind:
/// anonymous succeeds and leaves the client unbound, a name without a password is refused (RFC 4513 5.1.2).
#[tokio::test]
async fn credential_injection_ignores_binds_without_password() {
    use ironldap_pdu::BindRequest;

    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(Auth::Simple {
        name: format!("CN=Admin,{BASE}"),
        password: PASSWORD.to_owned(),
    });
    upstream.allow_cleartext_password = true;
    let config = Arc::new(ProxyConfig::new(upstream));
    let mut listener = Listener::bind();
    let port = listener.port();
    tokio::spawn(async move {
        loop {
            let stream = listener.accept().await;
            let config = Arc::clone(&config);
            let everyone = |_: &BindRequest| Ok(());
            let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
            tokio::spawn(async move { proxy::terminate(stream, &config, everyone, forward).await });
        }
    });

    let client = Client::connect(&client_config(port, TlsMode::None, None, Auth::None))
        .await
        .unwrap();
    let bind = |name: &str| ProtocolOp::BindRequest(BindRequest::simple(name, ""));
    let result_of = |message: LdapMessage| match message.protocol_op {
        ProtocolOp::BindResponse(response) => response.result.result_code,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        result_of(client.request(bind(""), Vec::new()).await.unwrap()),
        ResultCode::SUCCESS
    );
    assert_eq!(
        result_of(client.request(bind("CN=Gateway"), Vec::new()).await.unwrap()),
        ResultCode::UNWILLING_TO_PERFORM
    );
    // Still unbound: the proxy does not lend its identity.
    let request = SearchRequest::new(BASE, SearchScope::WholeSubtree, Filter::present("objectClass"));
    let error = client
        .search(request, Vec::new())
        .await
        .unwrap()
        .collect()
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::OPERATIONS_ERROR), "{error}");
    // With a password, the authenticator decides.
    assert_eq!(
        result_of(
            client
                .request(
                    ProtocolOp::BindRequest(BindRequest::simple("CN=Gateway", "x")),
                    Vec::new()
                )
                .await
                .unwrap()
        ),
        ResultCode::SUCCESS
    );
    assert!(client.who_am_i().await.unwrap().contains("Admin"));
}

/// Credential injection closes a client that sends no first request within `init_recv_timeout`, and one idle
/// (nothing in progress) for `max_idle_time`; a client that keeps working stays.
///
/// Load-tolerant: the limits leave room for a stalled machine, a close is awaited with a generous bound, and
/// what is checked strictly is that it does not come early (a stall only makes it later).
#[tokio::test]
async fn credential_injection_timeouts() {
    use std::time::{Duration, Instant};

    use tokio::io::AsyncReadExt as _;

    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(Auth::Simple {
        name: format!("CN=Admin,{BASE}"),
        password: PASSWORD.to_owned(),
    });
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream);
    let (init, idle) = (Duration::from_secs(1), Duration::from_millis(2500));
    config.init_recv_timeout = Some(init);
    config.max_idle_time = Some(idle);
    let (port, _) = start_terminating_proxy(config).await;

    // Silent: closed once the first request is overdue, not before.
    let start = Instant::now();
    let mut silent = memory::connect(port).unwrap();
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_secs(30), silent.read(&mut byte)).await;
    assert_eq!(read.expect("a silent client stays connected").unwrap_or(0), 0);
    assert!(start.elapsed() >= init, "closed after {:?}", start.elapsed());

    // Busy: a request every 200 ms keeps the connection past both limits. When the machine itself stalled past a
    // limit, the proxy was right to close: start again.
    let client = 'busy: loop {
        let mut last = Instant::now();
        let client = match Client::connect(&client_config(port, TlsMode::None, None, gateway("token"))).await {
            Ok(client) => client,
            Err(_) if last.elapsed() >= init => continue,
            Err(error) => panic!("{error}"),
        };
        let busy = Instant::now();
        while busy.elapsed() < idle + Duration::from_secs(1) {
            tokio::time::sleep(Duration::from_millis(200)).await;
            match client.who_am_i().await {
                Ok(_) => last = Instant::now(),
                Err(_) if last.elapsed() >= idle => continue 'busy,
                Err(error) => panic!("closed after {:?}: {error}", last.elapsed()),
            }
        }
        break client;
    };
    // Idle: closed after max_idle_time, not before.
    let start = Instant::now();
    while !client.is_closed() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "an idle client stays connected"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(start.elapsed() >= idle, "closed after {:?} idle", start.elapsed());
}

/// An LDAPS client that does not finish its TLS handshake within `init_recv_timeout` is closed.
#[tokio::test]
async fn ldaps_handshake_timeout() {
    use std::time::Duration;

    use tokio::io::AsyncReadExt as _;

    let (_, chain, key) = certificates();
    let (server, _) = start_server(None).await;
    let mut config = ProxyConfig::new(memory::client_config(server)).with_tls(server_tls_config(&chain, &key).unwrap());
    config.init_recv_timeout = Some(Duration::from_millis(300));
    let config = Arc::new(config);
    let mut listener = Listener::bind();
    let port = listener.port();
    tokio::spawn(async move {
        let stream = listener.accept().await;
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        proxy::relay_ldaps(stream, &config, forward).await
    });
    let start = std::time::Instant::now();
    let mut stalled = memory::connect(port).unwrap();
    let mut byte = [0];
    // A generous bound, for a loaded machine; what is checked strictly is that the close does not come early.
    let read = tokio::time::timeout(Duration::from_secs(30), stalled.read(&mut byte)).await;
    assert_eq!(read.expect("a stalled handshake stays connected").unwrap_or(0), 0);
    assert!(
        start.elapsed() >= Duration::from_millis(300),
        "closed after {:?}",
        start.elapsed()
    );
}

/// Credential injection reaches the server only when it needs to: not for a client that connects and does
/// nothing or fails its bind, anonymously for a rootDSE read before the bind (bound once the client binds, on
/// the same connection), and bound at the client's bind. A server it cannot reach fails the client's bind.
#[tokio::test]
async fn credential_injection_connects_on_first_need() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let (server, _) = start_server(None).await;
    // Counts the proxy's connections to the server.
    let mut forwarder = Listener::bind();
    let forwarded = forwarder.port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let mut inbound = forwarder.accept().await;
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut outbound = memory::connect(server).unwrap();
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
        }
    });
    let upstream = |port: u16| {
        let mut upstream = memory::client_config(port).with_auth(Auth::Simple {
            name: format!("CN=Admin,{BASE}"),
            password: PASSWORD.to_owned(),
        });
        upstream.allow_cleartext_password = true;
        upstream
    };
    let (port, _) = start_terminating_proxy(ProxyConfig::new(upstream(forwarded))).await;
    let count = || connections.load(Ordering::SeqCst);

    // Connected, then a wrong token: no connection to the server.
    let _idle = memory::connect(port).unwrap();
    let error = Client::connect(&client_config(port, TlsMode::None, None, gateway("wrong")))
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(), 0);

    // The rootDSE before the bind: one connection, bound on the client's bind.
    let client = Client::connect(&client_config(port, TlsMode::None, None, Auth::None))
        .await
        .unwrap();
    assert!(client.root_dse().await.is_ok());
    assert_eq!(count(), 1);
    client.rebind(gateway("token")).await.unwrap();
    assert!(client.who_am_i().await.unwrap().contains("Admin"));
    assert_eq!(count(), 1);

    // A bind first: bound from the start.
    let client = Client::connect(&client_config(port, TlsMode::None, None, gateway("token")))
        .await
        .unwrap();
    assert_eq!(count(), 2);
    assert!(client.who_am_i().await.unwrap().contains("Admin"));

    // A server the proxy cannot reach: the client's bind fails.
    let closed = Listener::bind();
    let unreachable = closed.port();
    drop(closed);
    let mut config = upstream(unreachable);
    config.connect_timeout = Duration::from_secs(2);
    let (port, _) = start_terminating_proxy(ProxyConfig::new(config)).await;
    let error = Client::connect(&client_config(port, TlsMode::None, None, gateway("token")))
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNAVAILABLE), "{error}");
}

/// A connection to a test server in memory, which can end without its user knowing it: until it sends something, which
/// is lost.
struct Link {
    stream: DuplexStream,
    lost: Arc<AtomicBool>,
    ended: bool,
}

impl AsyncRead for Link {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Link {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.lost.load(Ordering::SeqCst) {
            self.ended = true;
            cx.waker().wake_by_ref();
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // Closed by its user: `Links::cut` waits for it.
        self.lost.store(true, Ordering::SeqCst);
    }
}

/// The server side of a [`Link`], and its mark for what is lost.
type Opened = (tokio::task::AbortHandle, Arc<AtomicBool>);

/// The connections to a test server in memory.
#[derive(Clone)]
struct Links {
    server: Server,
    opened: Arc<Mutex<Vec<Opened>>>,
}

impl Links {
    fn new() -> Self {
        let directory = Directory::new()
            .with_naming_context(BASE, [("objectClass", vec!["domain"])])
            .with_entry(ADMIN, [("objectClass", vec!["user"]), ("userPassword", vec![PASSWORD])]);
        Self {
            server: Server::new(directory, ServerConfig::default()),
            opened: Arc::default(),
        }
    }

    fn open(&self) -> Link {
        let (stream, end) = tokio::io::duplex(64 * 1024);
        let server = self.server.clone();
        let serving = tokio::spawn(async move { server.serve(end).await }).abort_handle();
        let lost = Arc::new(AtomicBool::new(false));
        self.opened.lock().unwrap().push((serving, Arc::clone(&lost)));
        Link {
            stream,
            lost,
            ended: false,
        }
    }

    fn count(&self) -> usize {
        self.opened.lock().unwrap().len()
    }

    fn last(&self) -> Opened {
        self.opened.lock().unwrap().last().unwrap().clone()
    }

    /// The server closes the last connection. Waits until its user has closed it too.
    async fn cut(&self) {
        let (serving, closed) = self.last();
        serving.abort();
        while !closed.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    }

    /// The same, but its user learns it only as it sends something.
    fn cut_unnoticed(&self) {
        self.last().1.store(true, Ordering::SeqCst);
    }

    /// A client of a proxy to the server; `given` for a proxy that has one connection.
    async fn client(&self, auth: Auth, given: bool) -> Client {
        let links = self.clone();
        let mut upstream = client_config(0, TlsMode::None, None, simple());
        upstream.connector = Some(ironldap_tokio::Connector::new(move |_, _| {
            let link = links.open();
            async move { Ok(link) }
        }));
        let config = ProxyConfig::new(upstream);
        let (client, end) = tokio::io::duplex(64 * 1024);
        let accept = |_: &ironldap_pdu::BindRequest| Ok(());
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        let link = given.then(|| self.open());
        tokio::spawn(async move {
            match link {
                Some(link) => proxy::terminate_streams(end, link, &config, accept, forward).await,
                None => proxy::terminate(end, &config, accept, forward).await,
            }
        });
        Client::connect_with_stream(client, &client_config(0, TlsMode::None, None, auth))
            .await
            .unwrap()
    }
}

fn assert_unavailable<T>(result: ironldap_tokio::Result<T>) {
    let error = result.err().unwrap();
    assert_eq!(error.result_code(), Some(ResultCode::UNAVAILABLE), "{error}");
}

/// A server closes connections (Active Directory, after 15 idle minutes): the proxy opens and binds another one for the
/// client's next request or bind. On a connection the caller gave, there is no other: the client's bind fails.
#[tokio::test]
async fn credential_injection_after_the_server_closed() {
    let links = Links::new();
    let client = links.client(gateway("token"), false).await;
    for _ in 0..2 {
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
        links.cut().await;
    }
    client.rebind(gateway("token")).await.unwrap();
    assert_eq!(links.count(), 3);
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    assert_eq!(links.count(), 3);

    let client = links.client(gateway("token"), true).await;
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    links.cut().await;
    assert_unavailable(client.who_am_i().await);
    assert_unavailable(client.rebind(gateway("token")).await);
    assert_eq!(links.count(), 4);
}

/// The proxy learns that the server closed the connection only as it uses it. A bind of its own goes to a new one; a
/// request fails, once, since the server may have run it.
#[tokio::test]
async fn credential_injection_before_the_proxy_knows_that_the_server_closed() {
    let links = Links::new();
    let client = links.client(Auth::None, false).await;
    client.root_dse().await.unwrap();
    links.cut_unnoticed();
    client.rebind(gateway("token")).await.unwrap();
    assert_eq!(links.count(), 2);
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));

    links.cut_unnoticed();
    assert_unavailable(client.who_am_i().await);
    assert_eq!(links.count(), 2);
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
    assert_eq!(links.count(), 3);

    // There is no other connection than the given one.
    let client = links.client(Auth::None, true).await;
    client.root_dse().await.unwrap();
    links.cut_unnoticed();
    assert_unavailable(client.rebind(gateway("token")).await);
    assert_eq!(links.count(), 4);
}

/// Credential injection has at most `max_requests_in_flight` requests of a client at the server; the next ones
/// wait their turn, and an abandon makes room.
#[tokio::test]
async fn credential_injection_requests_in_flight() {
    use std::time::Duration;

    use ironldap_pdu::ad::Notification;
    use ironldap_pdu::{Control, ExtendedRequest};

    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(Auth::Simple {
        name: format!("CN=Admin,{BASE}"),
        password: PASSWORD.to_owned(),
    });
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream);
    config.max_requests_in_flight = 2;
    let (port, _) = start_terminating_proxy(config).await;
    let client = Client::connect(&client_config(port, TlsMode::None, None, gateway("token")))
        .await
        .unwrap();

    // Change notifications run until abandoned: two of them fill the room.
    let watch = || {
        let request = SearchRequest::new(BASE, SearchScope::SingleLevel, Filter::present("objectClass"));
        let notification = vec![Control::from_value(&Notification, true).unwrap()];
        client.search(request, notification)
    };
    let first = watch().await.unwrap();
    let _second = watch().await.unwrap();
    let who_am_i = || ProtocolOp::ExtendedRequest(ExtendedRequest::who_am_i());
    let mut waiting = client.send(who_am_i(), Vec::new()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), waiting.next())
            .await
            .is_err(),
        "a third request ran"
    );
    // A queued request abandoned is dropped; dropping a search abandons it, which lets the waiting one run.
    let dropped = client.send(who_am_i(), Vec::new()).unwrap();
    client.abandon(dropped.message_id().unwrap()).unwrap();
    drop(first);
    let answer = tokio::time::timeout(Duration::from_secs(30), waiting.next())
        .await
        .expect("the waiting request never ran")
        .unwrap()
        .unwrap();
    assert!(
        matches!(answer.protocol_op, ProtocolOp::ExtendedResponse(_)),
        "{answer:?}"
    );
    // One notification is left: requests go one at a time, and keep working.
    for _ in 0..3 {
        assert!(client.who_am_i().await.unwrap().contains("Admin"));
    }
}

/// The idle time of a client counts from the end of its last request: a bind that waits for the proxy's own
/// connection to the server, longer than `max_idle_time`, leaves the client connected. (The limit leaves room
/// for a stall between the bind and the next request on a loaded machine.)
#[tokio::test]
async fn credential_injection_idle_after_slow_bind() {
    use std::time::Duration;

    let (server, _) = start_server(None).await;
    // The proxy's connection to the server takes 3 s.
    let mut forwarder = Listener::bind();
    let forwarded = forwarder.port();
    tokio::spawn(async move {
        loop {
            let mut inbound = forwarder.accept().await;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let mut outbound = memory::connect(server).unwrap();
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
        }
    });
    let mut upstream = memory::client_config(forwarded).with_auth(Auth::Simple {
        name: format!("CN=Admin,{BASE}"),
        password: PASSWORD.to_owned(),
    });
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream);
    config.max_idle_time = Some(Duration::from_millis(1500));
    let (port, _) = start_terminating_proxy(config).await;
    let client = Client::connect(&client_config(port, TlsMode::None, None, gateway("token")))
        .await
        .unwrap();
    assert!(client.who_am_i().await.unwrap().contains("Admin"));
}

/// Picks the server credentials by the client's verified identity, and records the identities.
#[derive(Clone, Default)]
struct Mapper(Arc<Mutex<Vec<proxy::ClientIdentity>>>);

impl proxy::Authenticator for Mapper {
    fn authenticate(&mut self, request: &ironldap_pdu::BindRequest) -> Result<(), LdapResult> {
        match &request.authentication {
            ironldap_pdu::Authentication::Simple(password) if request.name == "CN=Gateway" && password == b"token" => {
                Ok(())
            }
            _ => Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "wrong gateway token")),
        }
    }

    /// Any certificate the proxy's TLS verified: the operator, or the viewer when the client asks for it.
    fn authenticate_certificate(&mut self, _: &[u8], authorization_id: &str) -> Result<String, LdapResult> {
        match authorization_id {
            "" => Ok(String::from("operator")),
            "u:viewer" => Ok(String::from("viewer")),
            _ => Err(LdapResult::new(ResultCode::INSUFFICIENT_ACCESS_RIGHTS, "not allowed")),
        }
    }

    /// Not the `operator` of another domain, nor `barred`.
    fn authenticate_account(&mut self, identity: &proxy::ClientIdentity) -> Result<(), LdapResult> {
        match (identity.domain.as_str(), identity.name.as_str()) {
            ("GATEWAY", "barred") => Err(LdapResult::new(ResultCode::UNWILLING_TO_PERFORM, "barred")),
            ("GATEWAY", _) => Ok(()),
            _ => Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "unknown domain")),
        }
    }

    fn upstream_auth(&mut self, identity: &proxy::ClientIdentity) -> Result<Option<Auth>, LdapResult> {
        self.0.lock().unwrap().push(identity.clone());
        match identity.name.as_str() {
            // The default: `ProxyConfig::upstream`'s simple bind as the administrator.
            "CN=Gateway" => Ok(None),
            // NTLM, sealed, as the administrator.
            "operator" => Ok(Some(Auth::Sasl(
                Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm),
            ))),
            "viewer" => Ok(Some(Auth::Simple {
                name: READER.to_owned(),
                password: READER_PASSWORD.to_owned(),
            })),
            _ => Err(LdapResult::new(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                "no server credentials for this client",
            )),
        }
    }
}

/// Credential injection by identity: the client binds to the proxy with a proxy credential (simple, or NTLM with
/// its own sealing), over LDAP, StartTLS or LDAPS; the proxy hands the verified identity to its authenticator,
/// which picks the credentials of the proxy's own bind to the server (sealed NTLM or a simple bind), and binds the
/// server connection again when the client binds again as someone else.
#[tokio::test]
async fn credential_injection_by_identity() {
    use proxy::{ClientAuthMethod, ClientIdentity};

    let (ca, chain, key) = certificates();
    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(Auth::Simple {
        name: ADMIN.to_owned(),
        password: PASSWORD.to_owned(),
    });
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream).with_tls(server_tls_config(&chain, &key).unwrap());
    config.client_sasl = Some(proxy::ClientSasl::new(
        "GATEWAY",
        "GATEWAY",
        vec![
            NtlmUser::new("operator", "operator-secret"),
            NtlmUser::new("viewer", "viewer-secret"),
            NtlmUser::new("intruder", "intruder-secret"),
            NtlmUser::new("barred", "barred-secret"),
        ],
    ));
    let config = Arc::new(config);
    let mapper = Mapper::default();
    let mut ports = Vec::new();
    for ldaps in [false, true] {
        let mut listener = Listener::bind();
        ports.push(listener.port());
        let (config, mapper) = (Arc::clone(&config), mapper.clone());
        tokio::spawn(async move {
            loop {
                let stream = listener.accept().await;
                let (config, mapper) = (Arc::clone(&config), mapper.clone());
                let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
                tokio::spawn(async move {
                    if ldaps {
                        proxy::terminate_ldaps(stream, &config, mapper, forward).await
                    } else {
                        proxy::terminate(stream, &config, mapper, forward).await
                    }
                });
            }
        });
    }
    let (plain, ldaps) = (ports[0], ports[1]);
    let ntlm = |user: &str| {
        Auth::Sasl(
            Credentials::new(format!("GATEWAY\\{user}"), format!("{user}-secret")).with_package(SspiPackage::Ntlm),
        )
    };
    let admin = format!("dn:{ADMIN}");
    let reader = format!("dn:{READER}");

    for (port, tls) in [
        (plain, TlsMode::None),
        (plain, TlsMode::StartTls),
        (ldaps, TlsMode::Ldaps),
    ] {
        // NTLM to the proxy (sealed without TLS), sealed NTLM from the proxy to the server.
        let client = Client::connect(&client_config(port, tls, Some(&ca), ntlm("operator")))
            .await
            .unwrap();
        assert_eq!(client.has_sasl_layer(), tls == TlsMode::None, "{tls:?}");
        assert_eq!(client.who_am_i().await.unwrap(), admin, "{tls:?}");
        // Another proxy credential on the same connection: the server connection binds again, as the reader.
        client.rebind(ntlm("viewer")).await.unwrap();
        assert_eq!(client.who_am_i().await.unwrap(), reader, "{tls:?}");
        // The default credentials for the simple bind.
        client.rebind(gateway("token")).await.unwrap();
        assert!(!client.has_sasl_layer());
        assert_eq!(client.who_am_i().await.unwrap(), admin, "{tls:?}");
        client.unbind().unwrap();
    }

    // The same account name and password in another domain is another account, with either NTLM bind.
    let elsewhere = Credentials::new("OTHER\\operator", "operator-secret").with_package(SspiPackage::Ntlm);
    for auth in [Auth::Sasl(elsewhere.clone()), Auth::Sicily(elsewhere)] {
        let error = Client::connect(&client_config(plain, TlsMode::None, None, auth))
            .await
            .unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
    }

    // An account the authenticator refuses, though its password is right.
    let error = Client::connect(&client_config(plain, TlsMode::None, None, ntlm("barred")))
        .await
        .unwrap_err();
    assert_eq!(error.result_code(), Some(ResultCode::UNWILLING_TO_PERFORM), "{error}");

    // A verified client without server credentials is refused, and the server never sees it.
    let error = Client::connect(&client_config(plain, TlsMode::None, None, ntlm("intruder")))
        .await
        .unwrap_err();
    assert_eq!(
        error.result_code(),
        Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS),
        "{error}"
    );

    let ntlm_identity = |name: &str| ClientIdentity {
        method: ClientAuthMethod::Ntlm,
        name: name.to_owned(),
        domain: String::from("GATEWAY"),
    };
    let simple = ClientIdentity {
        method: ClientAuthMethod::Simple,
        name: String::from("CN=Gateway"),
        domain: String::new(),
    };
    let mut expected = Vec::new();
    for _ in 0..3 {
        expected.extend([ntlm_identity("operator"), ntlm_identity("viewer"), simple.clone()]);
    }
    expected.push(ntlm_identity("intruder"));
    assert_eq!(*mapper.0.lock().unwrap(), expected);
}

/// The client's channel binding to the proxy's own certificate, for NTLM binds (`GSS-SPNEGO` and Sicily) on
/// StartTLS and LDAPS: a binding for another certificate is refused, a missing one only when bindings are
/// required; binds without TLS are not checked.
#[tokio::test]
async fn credential_injection_checks_channel_binding() {
    use ironldap_connector::acceptor::ChannelBindingCheck;

    let (ca, chain, key) = certificates();
    let (_, other_chain, _) = certificates();
    let (server, _) = start_server(None).await;
    let serve = |check: ChannelBindingCheck, certificate: Option<Vec<u8>>, ldaps: bool| {
        let mut upstream = memory::client_config(server).with_auth(simple());
        upstream.allow_cleartext_password = true;
        let mut config = ProxyConfig::new(upstream).with_tls_certificate(&chain, &key).unwrap();
        config.client_channel_binding = check;
        config.tls_certificate = certificate;
        config.client_sasl = Some(proxy::ClientSasl::new(
            "GATEWAY",
            "GATEWAY",
            vec![NtlmUser::new("operator", "proxy-secret")],
        ));
        let config = Arc::new(config);
        async move {
            let mut listener = Listener::bind();
            let port = listener.port();
            tokio::spawn(async move {
                loop {
                    let stream = listener.accept().await;
                    let config = Arc::clone(&config);
                    let everyone = |_: &ironldap_pdu::BindRequest| Ok(());
                    let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
                    tokio::spawn(async move {
                        if ldaps {
                            proxy::terminate_ldaps(stream, &config, everyone, forward).await
                        } else {
                            proxy::terminate(stream, &config, everyone, forward).await
                        }
                    });
                }
            });
            port
        }
    };
    let own = chain[0].clone();
    let other = other_chain[0].clone();
    let credentials = Credentials::new("GATEWAY\\operator", "proxy-secret").with_package(SspiPackage::Ntlm);
    let binds = [Auth::Sasl(credentials.clone()), Auth::Sicily(credentials)];
    let bind = |port: u16, tls: TlsMode, auth: &Auth, binding: bool| {
        let mut config = client_config(port, tls, Some(&ca), auth.clone());
        config.channel_binding = binding;
        async move { Client::connect(&config).await.map(|client| client.unbind().unwrap()) }
    };
    let refused = |result: ironldap_tokio::Result<()>| {
        let error = result.unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
    };

    for ldaps in [false, true] {
        let tls = if ldaps { TlsMode::Ldaps } else { TlsMode::StartTls };
        let always = serve(ChannelBindingCheck::Always, Some(own.clone()), ldaps).await;
        let when_supported = serve(ChannelBindingCheck::WhenSupported, Some(own.clone()), ldaps).await;
        // The certificate the proxy checks is not the one the client sees, as behind another TLS endpoint.
        let elsewhere = serve(ChannelBindingCheck::WhenSupported, Some(other.clone()), ldaps).await;
        let never = serve(ChannelBindingCheck::Never, Some(other.clone()), ldaps).await;
        // The proxy's certificate unknown (`with_tls` alone): required bindings fail closed.
        let unknown_always = serve(ChannelBindingCheck::Always, None, ldaps).await;
        let unknown_when_supported = serve(ChannelBindingCheck::WhenSupported, None, ldaps).await;
        for auth in &binds {
            bind(always, tls, auth, true).await.unwrap();
            refused(bind(always, tls, auth, false).await);
            bind(when_supported, tls, auth, true).await.unwrap();
            bind(when_supported, tls, auth, false).await.unwrap();
            refused(bind(elsewhere, tls, auth, true).await);
            bind(elsewhere, tls, auth, false).await.unwrap();
            bind(never, tls, auth, true).await.unwrap();
            refused(bind(unknown_always, tls, auth, true).await);
            refused(bind(unknown_always, tls, auth, false).await);
            bind(unknown_when_supported, tls, auth, true).await.unwrap();
            if !ldaps {
                // Without TLS there is nothing to bind to.
                bind(always, TlsMode::None, auth, false).await.unwrap();
            }
        }
    }
}

/// A client whose TLS the caller ends itself (as a gateway's WebSocket over HTTPS) and hands to the proxy as a
/// plain stream, marked `client_transport_is_tls`: its binds are checked against the certificate it saw, and
/// StartTLS, like on LDAPS or after a first StartTLS, is refused.
#[tokio::test]
async fn credential_injection_behind_the_callers_tls() {
    use ironldap_connector::acceptor::ChannelBindingCheck;
    use ironldap_pdu::ExtendedRequest;

    let (ca, chain, key) = certificates();
    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(simple());
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream);
    config.client_transport_is_tls = true;
    config.tls_certificate = Some(chain[0].clone());
    config.client_channel_binding = ChannelBindingCheck::Always;
    config.client_sasl = Some(proxy::ClientSasl::new(
        "GATEWAY",
        "GATEWAY",
        vec![NtlmUser::new("operator", "proxy-secret")],
    ));
    let config = Arc::new(config);
    // The caller's TLS endpoint, then the proxy on the decrypted stream.
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls_config(&chain, &key).unwrap());
    let mut listener = Listener::bind();
    let port = listener.port();
    tokio::spawn(async move {
        loop {
            let stream = listener.accept().await;
            let (config, acceptor) = (Arc::clone(&config), acceptor.clone());
            tokio::spawn(async move {
                let tls = acceptor.accept(stream).await.unwrap();
                let (end, proxied) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let (mut tls, mut end) = (tls, end);
                    let _ = tokio::io::copy_bidirectional(&mut tls, &mut end).await;
                });
                let everyone = |_: &ironldap_pdu::BindRequest| Ok(());
                let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
                let outbound = memory::connect(server).unwrap();
                proxy::terminate_streams(proxied, outbound, &config, everyone, forward).await
            });
        }
    });

    // StartTLS inside the caller's TLS: operationsError.
    {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(ca.clone())).unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = memory::connect(port).unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, tcp)
            .await
            .unwrap();
        let request = LdapMessage::new(1, ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()));
        stream
            .write_all(&ironldap_pdu::encode_vec(&request).unwrap())
            .await
            .unwrap();
        let mut answer = vec![0u8; 256];
        let len = stream.read(&mut answer).await.unwrap();
        let message: LdapMessage = ironldap_pdu::decode_exact(&answer[..len]).unwrap();
        let ProtocolOp::ExtendedResponse(response) = message.protocol_op else {
            panic!("{message:?}");
        };
        assert_eq!(response.result.result_code, ResultCode::OPERATIONS_ERROR);
    }

    let credentials = Credentials::new("GATEWAY\\operator", "proxy-secret").with_package(SspiPackage::Ntlm);
    for auth in [Auth::Sasl(credentials.clone()), Auth::Sicily(credentials)] {
        let mut bound = client_config(port, TlsMode::Ldaps, Some(&ca), auth.clone());
        let client = Client::connect(&bound).await.unwrap();
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"));
        client.unbind().unwrap();
        // Bindings are required here.
        bound.channel_binding = false;
        let error = Client::connect(&bound).await.unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
    }
}

/// The test server checks the channel binding of NTLM binds on TLS to its certificate, as Active Directory
/// does: a client behind the relay, which ends TLS with its own certificate, binds to the wrong one and is
/// refused with `80090346`; leaving the binding out passes unless bindings are required.
#[tokio::test]
async fn server_checks_channel_binding() {
    use ironldap_connector::acceptor::ChannelBindingCheck;

    let (ca, chain, key) = certificates();
    let (relay_ca, relay_chain, relay_key) = certificates();
    let start = |check: ChannelBindingCheck| {
        let (chain, key) = (chain.clone(), key.clone());
        async move {
            let directory = Directory::new()
                .with_naming_context(BASE, [("objectClass", vec!["domain"])])
                .with_entry(
                    ADMIN,
                    [
                        ("objectClass", vec![b"user".to_vec()]),
                        ("sAMAccountName", vec![b"admin".to_vec()]),
                        ("userPassword", vec![PASSWORD.as_bytes().to_vec()]),
                    ],
                );
            let config = ServerConfig {
                channel_binding: check,
                ..ServerConfig::default()
            };
            let server = Server::new(directory, config).with_tls(chain, key, None).unwrap();
            memory::serve(server)
        }
    };
    let credentials = Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm);
    let binds = [Auth::Sasl(credentials.clone()), Auth::Sicily(credentials)];
    let connect = |port: u16, tls: TlsMode, ca: &[u8], auth: &Auth, binding: bool| {
        let mut config = client_config(port, tls, Some(ca), auth.clone());
        config.channel_binding = binding;
        async move { Client::connect(&config).await.map(|client| client.unbind().unwrap()) }
    };
    let bad_bindings = |result: ironldap_tokio::Result<()>| {
        let error = result.unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
        assert!(error.to_string().contains("data 80090346"), "{error}");
    };

    let (plain, ldaps) = start(ChannelBindingCheck::Always).await;
    for auth in &binds {
        for (port, tls) in [(plain, TlsMode::StartTls), (ldaps, TlsMode::Ldaps)] {
            connect(port, tls, &ca, auth, true).await.unwrap();
            bad_bindings(connect(port, tls, &ca, auth, false).await);
        }
        // Without TLS, nothing to bind to.
        connect(plain, TlsMode::None, &ca, auth, false).await.unwrap();
    }

    // Behind the relay: StartTLS ends at the relay, which reaches the server with StartTLS of its own.
    let (plain, _) = start(ChannelBindingCheck::WhenSupported).await;
    let mut upstream = memory::client_config(plain).with_tls(TlsMode::StartTls);
    upstream.tls_options.server_name = Some(String::from("localhost"));
    upstream.tls_options.ca_certificate = Some(ca.clone());
    let relay = ProxyConfig::new(upstream).with_tls(server_tls_config(&relay_chain, &relay_key).unwrap());
    let (relay_port, _) = start_proxy(relay, false).await;
    for auth in &binds {
        bad_bindings(connect(relay_port, TlsMode::StartTls, &relay_ca, auth, true).await);
        connect(relay_port, TlsMode::StartTls, &relay_ca, auth, false)
            .await
            .unwrap();
    }
}

/// Credential injection for a client that binds to the proxy with SASL `EXTERNAL` and a TLS client certificate,
/// on LDAPS and StartTLS: the authenticator names the client from the certificate (and the authorization identity
/// it asks for), and the proxy binds to the server with that name's credentials.
#[tokio::test]
async fn credential_injection_by_certificate() {
    use ironldap_tokio::ClientCertificate;
    use proxy::{ClientAuthMethod, ClientIdentity};

    let (ca, chain, key) = certificates();
    let (client_ca, client_chain, client_key) = certificates();
    let (_, other_chain, other_key) = certificates();
    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(simple());
    upstream.allow_cleartext_password = true;
    let config = ProxyConfig::new(upstream).with_tls_certificate_and_client_ca(&chain, &key, &client_ca);
    let config = Arc::new(config.unwrap());
    let mapper = Mapper::default();
    let mut ports = Vec::new();
    for ldaps in [false, true] {
        let mut listener = Listener::bind();
        ports.push(listener.port());
        let (config, mapper) = (Arc::clone(&config), mapper.clone());
        tokio::spawn(async move {
            loop {
                let stream = listener.accept().await;
                let (config, mapper) = (Arc::clone(&config), mapper.clone());
                let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
                tokio::spawn(async move {
                    if ldaps {
                        proxy::terminate_ldaps(stream, &config, mapper, forward).await
                    } else {
                        proxy::terminate(stream, &config, mapper, forward).await
                    }
                });
            }
        });
    }
    let (plain, ldaps) = (ports[0], ports[1]);
    let external = |port: u16, tls: TlsMode, authorization_id: Option<&str>, certificate: Option<(&[u8], &[u8])>| {
        let auth = Auth::External {
            authorization_id: authorization_id.map(String::from),
        };
        let mut config = client_config(port, tls, Some(&ca), auth);
        config.tls_options.client_certificate = certificate.map(|(certificates, private_key)| ClientCertificate {
            certificates: certificates.to_vec(),
            private_key: private_key.to_vec(),
        });
        config
    };
    let certificate = Some((client_chain[0].as_slice(), client_key.as_slice()));

    for (port, tls) in [(plain, TlsMode::StartTls), (ldaps, TlsMode::Ldaps)] {
        let client = Client::connect(&external(port, tls, None, certificate)).await.unwrap();
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ADMIN}"), "{tls:?}");
        client.unbind().unwrap();
        let client = Client::connect(&external(port, tls, Some("u:viewer"), certificate))
            .await
            .unwrap();
        assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{READER}"), "{tls:?}");
        client.unbind().unwrap();
        let error = Client::connect(&external(port, tls, Some("u:root"), certificate))
            .await
            .unwrap_err();
        assert_eq!(
            error.result_code(),
            Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS),
            "{tls:?}: {error}"
        );
    }
    let identities = mapper.0.lock().unwrap().clone();
    assert!(identities.contains(&ClientIdentity {
        method: ClientAuthMethod::Certificate,
        name: String::from("viewer"),
        domain: String::new(),
    }));

    // Without a certificate (sent as a plain request: the client refuses EXTERNAL without one itself).
    let client = Client::connect(&client_config(ldaps, TlsMode::Ldaps, Some(&ca), Auth::Anonymous))
        .await
        .unwrap();
    let bind = ProtocolOp::BindRequest(ironldap_pdu::BindRequest::sasl("EXTERNAL", None));
    let ProtocolOp::BindResponse(response) = client.request(bind, Vec::new()).await.unwrap().protocol_op else {
        panic!("expected a bind response");
    };
    assert_eq!(response.result.result_code, ResultCode::INAPPROPRIATE_AUTHENTICATION);
    client.unbind().unwrap();

    // A certificate from a CA the proxy does not trust ends the handshake.
    let untrusted = Some((other_chain[0].as_slice(), other_key.as_slice()));
    assert!(
        Client::connect(&external(ldaps, TlsMode::Ldaps, None, untrusted))
            .await
            .is_err()
    );
}

/// Sends a message as it is, and returns the response.
async fn ask(stream: &mut DuplexStream, id: u32, op: ProtocolOp) -> ProtocolOp {
    use ironldap_pdu::{decode_exact, encode_vec, message_len};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let message = LdapMessage::new(id, op);
    stream.write_all(&encode_vec(&message).unwrap()).await.unwrap();
    let mut received = Vec::new();
    loop {
        if let Ok(len) = message_len(&received)
            && received.len() >= len
        {
            return decode_exact::<LdapMessage>(&received).unwrap().protocol_op;
        }
        let read = tokio::time::timeout(std::time::Duration::from_secs(20), stream.read_buf(&mut received)).await;
        assert!(read.unwrap().unwrap() > 0, "the connection closed");
    }
}

/// TLS does not start between the steps of a bind, whose channel binding is that of the start.
#[tokio::test]
async fn proxy_start_tls_within_a_bind() {
    use ironldap_connector::{Bind, BindStep, KdcClient, SaslOptions};
    use ironldap_pdu::{BindRequest, ExtendedRequest};

    let (_, chain, key) = certificates();
    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(simple());
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream).with_tls_certificate(&chain, &key).unwrap();
    config.client_sasl = Some(proxy::ClientSasl::new(
        "GATEWAY",
        "GATEWAY",
        vec![NtlmUser::new("operator", "proxy-secret")],
    ));
    let mut listener = Listener::bind();
    let mut client = memory::connect(listener.port()).unwrap();
    let stream = listener.accept().await;
    tokio::spawn(async move {
        let everyone = |_: &BindRequest| Ok(());
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        proxy::terminate(stream, &config, everyone, forward).await
    });
    let credentials = Credentials::new("GATEWAY\\operator", "proxy-secret").with_package(SspiPackage::Ntlm);
    let mut bind = Bind::sasl(&credentials, "localhost", &SaslOptions::default(), Arc::new(KdcClient)).unwrap();
    let first = ProtocolOp::BindRequest(bind.start().unwrap());
    let ProtocolOp::BindResponse(challenge) = ask(&mut client, 1, first).await else {
        panic!("expected a bind response");
    };
    let BindStep::Send(next) = bind.handle_response(challenge).unwrap() else {
        panic!("expected another step");
    };
    let refused = ask(
        &mut client,
        2,
        ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()),
    )
    .await;
    let code = refused.result().map(|result| result.result_code);
    assert_eq!(code, Some(ResultCode::OPERATIONS_ERROR), "{refused:?}");
    let bound = ask(&mut client, 3, ProtocolOp::BindRequest(next)).await;
    assert!(bound.result().is_some_and(LdapResult::is_success), "{bound:?}");
}

/// A bind's steps stay in their mechanism: an NTLM exchange started with a Sicily NEGOTIATE cannot be finished
/// by a `GSS-SPNEGO` (or `GSSAPI`) bind, whose acceptor would check the AUTHENTICATE message against no password.
/// A wrong password is refused however the last step is sent, and the client stays anonymous.
#[tokio::test]
async fn proxy_bind_steps_stay_in_their_mechanism() {
    use ironldap_connector::{Bind, BindStep, KdcClient, SaslOptions, SecurityLayer};
    use ironldap_pdu::{Authentication, BindRequest};

    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(simple());
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream);
    config.client_sasl = Some(proxy::ClientSasl::new(
        "GATEWAY",
        "GATEWAY",
        vec![NtlmUser::new("operator", "proxy-secret")],
    ));
    let config = Arc::new(config);
    let mut listener = Listener::bind();
    let port = listener.port();
    tokio::spawn(async move {
        loop {
            let stream = listener.accept().await;
            let config = Arc::clone(&config);
            let everyone = |_: &BindRequest| Ok(());
            let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
            tokio::spawn(async move { proxy::terminate(stream, &config, everyone, forward).await });
        }
    });

    // Before a bind, a message larger than 256 KiB closes the connection (its header is enough).
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut raw = memory::connect(port).unwrap();
        raw.write_all(&[0x30, 0x83, 0x04, 0x93, 0xE0, 0x02, 0x01, 0x01])
            .await
            .unwrap();
        let mut buffer = [0u8; 64];
        let read = tokio::time::timeout(std::time::Duration::from_secs(30), raw.read(&mut buffer)).await;
        assert!(matches!(read, Ok(Ok(0) | Err(_))), "{read:?}");
    }

    for mechanism in ["GSS-SPNEGO", "GSSAPI"] {
        let client = Client::connect(&client_config(port, TlsMode::None, None, Auth::Anonymous))
            .await
            .unwrap();
        let credentials = Credentials::new("GATEWAY\\operator", "wrong-password").with_package(SspiPackage::Ntlm);
        let options = SaslOptions {
            security_layer: SecurityLayer::None,
            ..SaslOptions::default()
        };
        let mut bind = Bind::sicily(&credentials, "localhost", &options, Arc::new(KdcClient)).unwrap();
        let negotiate = bind.start().unwrap();
        let ProtocolOp::BindResponse(challenge) = client
            .request(ProtocolOp::BindRequest(negotiate), Vec::new())
            .await
            .unwrap()
            .protocol_op
        else {
            panic!("expected a bind response");
        };
        let BindStep::Send(BindRequest {
            authentication: Authentication::SicilyResponse(token),
            ..
        }) = bind.handle_response(challenge).unwrap()
        else {
            panic!("expected the AUTHENTICATE step");
        };
        let spnego = ProtocolOp::BindRequest(BindRequest::sasl(mechanism, Some(token)));
        let ProtocolOp::BindResponse(response) = client.request(spnego, Vec::new()).await.unwrap().protocol_op else {
            panic!("expected a bind response");
        };
        assert!(!response.result.is_success(), "{mechanism}: {:?}", response.result);
        // Still not bound: the proxy answers only the rootDSE.
        let error = client.who_am_i().await.unwrap_err();
        assert!(
            error.to_string().contains("bind to the proxy first"),
            "{mechanism}: {error}"
        );
        client.unbind().unwrap();
    }
}

/// Raw requests that a well-behaved client never sends: a request in clear queued behind StartTLS (it must not run
/// as if TLS had carried it), and a message id used again while its request is outstanding (it must not get past
/// the limit on requests in flight, nor mix up the responses). Both close the connection.
#[tokio::test]
async fn proxy_closes_on_clear_requests_after_start_tls_and_reused_ids() {
    use ironldap_pdu::{AbandonRequest, BindRequest, Control, ExtendedRequest};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (_, chain, key) = certificates();
    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(simple());
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream).with_tls_certificate(&chain, &key).unwrap();
    config.max_requests_in_flight = 1;
    let limited = config.clone();
    config.max_requests_in_flight = 20;

    // A change notification stays in flight until it is abandoned.
    let watch = |id: u32| {
        let search = SearchRequest::new(
            BASE,
            SearchScope::BaseObject,
            Filter::Present(String::from("objectClass")),
        );
        let mut message = LdapMessage::new(id, ProtocolOp::SearchRequest(search));
        message.controls = vec![Control::new(ironldap_pdu::ad::LDAP_SERVER_NOTIFICATION_OID, true, None)];
        message
    };
    let start_tls = LdapMessage::new(3, ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()));
    let abandon = LdapMessage::new(4, ProtocolOp::AbandonRequest(AbandonRequest { message_id: 2 }));
    for (name, config, requests) in [
        ("clear request", limited, vec![watch(2), start_tls, watch(5), abandon]),
        ("reused id", config, vec![watch(2), watch(2)]),
    ] {
        let mut listener = Listener::bind();
        let mut client = memory::connect(listener.port()).unwrap();
        let stream = listener.accept().await;
        let proxy = tokio::spawn(async move {
            let everyone = |_: &BindRequest| Ok(());
            let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
            proxy::terminate(stream, &config, everyone, forward).await
        });
        let bind = LdapMessage::new(1, ProtocolOp::BindRequest(BindRequest::simple("CN=Gateway", "token")));
        client
            .write_all(&ironldap_pdu::encode_vec(&bind).unwrap())
            .await
            .unwrap();
        let mut answer = vec![0u8; 256];
        let len = client.read(&mut answer).await.unwrap();
        let message: LdapMessage = ironldap_pdu::decode_exact(&answer[..len]).unwrap();
        assert!(
            matches!(&message.protocol_op, ProtocolOp::BindResponse(r) if r.result.is_success()),
            "{message:?}"
        );
        let bytes: Vec<u8> = requests
            .iter()
            .flat_map(|request| ironldap_pdu::encode_vec(request).unwrap())
            .collect();
        client.write_all(&bytes).await.unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(15), proxy).await;
        let result = result.unwrap_or_else(|_| panic!("{name}: the proxy kept the connection"));
        assert!(
            matches!(result.unwrap(), Err(ironldap_tokio::Error::Protocol(_))),
            "{name}"
        );
    }
}

/// A change notification search through the credential-injection proxy: it stays open past the operation timeout of
/// the proxy's own client, and a new bind ends it (RFC 4511 4.2.1).
#[tokio::test]
async fn proxy_long_lived_searches() {
    use std::time::Duration;

    use ironldap_pdu::{Change, Control, ModifyOperation, ModifyRequest, PartialAttribute};

    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(simple());
    upstream.allow_cleartext_password = true;
    upstream.operation_timeout = Some(Duration::from_secs(1));
    let config = ProxyConfig::new(upstream);
    let mut listener = Listener::bind();
    let port = listener.port();
    tokio::spawn(async move {
        loop {
            let stream = listener.accept().await;
            let config = config.clone();
            let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
            tokio::spawn(async move { proxy::terminate(stream, &config, Mapper::default(), forward).await });
        }
    });
    let direct = Client::connect(&client_config(server, TlsMode::None, None, simple()))
        .await
        .unwrap();
    let change = || ModifyRequest {
        object: ADMIN.to_owned(),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["changed"]),
        )],
    };

    let client = Client::connect(&client_config(port, TlsMode::None, None, gateway("token")))
        .await
        .unwrap();
    let request = SearchRequest::new(ADMIN, SearchScope::BaseObject, Filter::present("objectClass"));
    let notification = Control::new(ironldap_pdu::ad::LDAP_SERVER_NOTIFICATION_OID, true, None);
    let mut watch = client
        .send(ProtocolOp::SearchRequest(request), vec![notification])
        .unwrap();
    watch.set_timeout(Some(Duration::from_secs(2)));
    let quiet = watch.next().await;
    assert!(matches!(quiet, Err(ironldap_tokio::Error::Timeout)), "{quiet:?}");
    direct.modify(change(), Vec::new()).await.unwrap();
    watch.set_timeout(Some(Duration::from_secs(30)));
    let changed = watch.next().await.unwrap().unwrap();
    assert!(
        matches!(changed.protocol_op, ProtocolOp::SearchResultEntry(_)),
        "{changed:?}"
    );

    client.rebind(gateway("token")).await.unwrap();
    direct.modify(change(), Vec::new()).await.unwrap();
    watch.set_timeout(Some(Duration::from_secs(1)));
    let ended = watch.next().await;
    assert!(matches!(ended, Err(ironldap_tokio::Error::Timeout)), "{ended:?}");
}

/// A client that asks for a large result and does not read it: the proxy stops reading the server, rather than
/// holding the result.
#[tokio::test]
async fn proxy_does_not_hold_large_results() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use ironldap_pdu::{
        BindRequest, BindResponse, LdapResult, PartialAttribute, SearchResultEntry, decode_exact, encode_vec,
        message_len,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn recv(stream: &mut DuplexStream) -> LdapMessage {
        let mut bytes = Vec::new();
        loop {
            if let Ok(len) = message_len(&bytes)
                && bytes.len() >= len
            {
                return decode_exact(&bytes[..len]).unwrap();
            }
            assert_ne!(stream.read_buf(&mut bytes).await.unwrap(), 0);
        }
    }

    const MIB: usize = 1024 * 1024;
    let mut listener = Listener::bind();
    let server = listener.port();
    let sent = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&sent);
    // Accepts any bind, then answers a search with 256 MiB.
    tokio::spawn(async move {
        let mut stream = listener.accept().await;
        let bind = recv(&mut stream).await;
        let response = BindResponse {
            result: LdapResult::success(),
            server_sasl_creds: None,
        };
        let response = LdapMessage::new(bind.message_id, ProtocolOp::BindResponse(response));
        stream.write_all(&encode_vec(&response).unwrap()).await.unwrap();
        let search = recv(&mut stream).await;
        let entry = SearchResultEntry {
            object_name: ADMIN.to_owned(),
            attributes: vec![PartialAttribute::new("description", [vec![b'x'; MIB]])],
        };
        let entry = encode_vec(&LdapMessage::new(
            search.message_id,
            ProtocolOp::SearchResultEntry(entry),
        ))
        .unwrap();
        for _ in 0..256 {
            if stream.write_all(&entry).await.is_err() {
                return;
            }
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });

    let mut upstream = memory::client_config(server).with_auth(simple());
    upstream.allow_cleartext_password = true;
    let config = ProxyConfig::new(upstream);
    let mut listener = Listener::bind();
    let port = listener.port();
    tokio::spawn(async move {
        let stream = listener.accept().await;
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        proxy::terminate(stream, &config, Mapper::default(), forward).await
    });
    let mut client = memory::connect(port).unwrap();
    let bind = LdapMessage::new(1, ProtocolOp::BindRequest(BindRequest::simple("CN=Gateway", "token")));
    client.write_all(&encode_vec(&bind).unwrap()).await.unwrap();
    let ProtocolOp::BindResponse(bound) = recv(&mut client).await.protocol_op else {
        panic!("not a bind response");
    };
    assert!(bound.result.is_success(), "{bound:?}");
    let search = SearchRequest::new(ADMIN, SearchScope::BaseObject, Filter::present("objectClass"));
    let search = LdapMessage::new(2, ProtocolOp::SearchRequest(search));
    client.write_all(&encode_vec(&search).unwrap()).await.unwrap();
    // Until the server's writes stall, or it sent everything.
    let mut before = usize::MAX;
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = sent.load(Ordering::Relaxed);
        if now == before {
            break;
        }
        before = now;
    }
    assert!(before > 0, "the search did not reach the server");
    assert!(
        before < 128,
        "the proxy took {before} MiB for a client that reads nothing"
    );
}

/// Once a client bound with a security layer on a plain connection, a request in clear is not from it: someone in
/// between added it (in the packet of the last bind step, or later), or relayed the bind of a client that signs. The
/// proxy and the server close the connection instead of running it. A client that asked for no layer goes on in clear.
#[tokio::test]
async fn requests_in_clear_after_a_sealed_bind() {
    use ironldap_connector::{Bind, BindStep, KdcClient, SaslOptions, SecurityLayer};
    use ironldap_pdu::{ExtendedRequest, decode_exact, encode_vec, message_len};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read(stream: &mut DuplexStream) -> Option<LdapMessage> {
        let mut bytes = Vec::new();
        loop {
            if let Ok(len) = message_len(&bytes)
                && bytes.len() >= len
            {
                return Some(decode_exact(&bytes[..len]).unwrap());
            }
            let read = stream.read_buf(&mut bytes);
            let read = tokio::time::timeout(std::time::Duration::from_secs(30), read)
                .await
                .expect("the connection stays open");
            if !matches!(read, Ok(1..)) {
                return None;
            }
        }
    }

    let (server, _) = start_server(None).await;
    let mut upstream = memory::client_config(server).with_auth(simple());
    upstream.allow_cleartext_password = true;
    let mut config = ProxyConfig::new(upstream);
    config.client_sasl = Some(proxy::ClientSasl::new(
        "GATEWAY",
        "GATEWAY",
        vec![NtlmUser::new("operator", "proxy-secret")],
    ));
    let (proxy, _) = start_terminating_proxy(config).await;

    let injected = encode_vec(&LdapMessage::new(
        99,
        ProtocolOp::ExtendedRequest(ExtendedRequest::who_am_i()),
    ))
    .unwrap();
    let to_proxy = Credentials::new("GATEWAY\\operator", "proxy-secret").with_package(SspiPackage::Ntlm);
    let to_server = Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm);
    for (name, port, credentials) in [("proxy", proxy, to_proxy), ("server", server, to_server)] {
        for (layer, pipelined) in [
            (SecurityLayer::Seal, true),
            (SecurityLayer::Seal, false),
            (SecurityLayer::None, false),
        ] {
            let case = format!("{name}, {layer:?}, pipelined: {pipelined}");
            let mut stream = memory::connect(port).unwrap();
            let options = SaslOptions {
                security_layer: layer,
                ..SaslOptions::default()
            };
            let mut bind = Bind::sasl(&credentials, "localhost", &options, Arc::new(KdcClient)).unwrap();
            let mut request = bind.start().unwrap();
            let mut id = 1;
            loop {
                let step = LdapMessage::new(id, ProtocolOp::BindRequest(request));
                let mut bytes = encode_vec(&step).unwrap();
                if pipelined && id == 2 {
                    bytes.extend_from_slice(&injected);
                }
                stream.write_all(&bytes).await.unwrap();
                let response = read(&mut stream).await.unwrap();
                let ProtocolOp::BindResponse(response) = response.protocol_op else {
                    panic!("{case}: expected a bind response");
                };
                match bind.handle_response(response).unwrap() {
                    BindStep::Send(next) => request = next,
                    _ => break,
                }
                id += 1;
            }
            if !pipelined {
                stream.write_all(&injected).await.unwrap();
            }
            let answer = read(&mut stream).await;
            assert_eq!(answer.is_some(), layer == SecurityLayer::None, "{case}: {answer:?}");
        }
    }
}

/// A server that accepts the StartTLS that the relay forwards, then says nothing: the relay ends.
#[tokio::test]
async fn forwarded_start_tls_with_a_silent_server() {
    use ironldap_pdu::{ExtendedRequest, ExtendedResponse, encode_vec};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (_, chain, key) = certificates();
    let mut upstream = ClientConfig::new("localhost");
    upstream.connect_timeout = std::time::Duration::from_millis(300);
    let config = ProxyConfig::new(upstream).with_tls_certificate(&chain, &key).unwrap();
    let (mut client, client_end) = tokio::io::duplex(1024);
    let (server_end, mut server) = tokio::io::duplex(1024);
    let relay = tokio::spawn(async move {
        let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
        proxy::relay_streams(client_end, server_end, &config, forward).await
    });
    let request = LdapMessage::new(1, ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()));
    client.write_all(&encode_vec(&request).unwrap()).await.unwrap();
    assert!(server.read(&mut [0; 1024]).await.unwrap() > 0);
    let accepted = ExtendedResponse {
        result: LdapResult::success(),
        response_name: Some(String::from(ironldap_pdu::extended::START_TLS_OID)),
        response_value: None,
    };
    let accepted = LdapMessage::new(1, ProtocolOp::ExtendedResponse(accepted));
    server.write_all(&encode_vec(&accepted).unwrap()).await.unwrap();
    let ended = tokio::time::timeout(std::time::Duration::from_secs(20), relay).await;
    assert!(
        matches!(ended, Ok(Ok(Err(ironldap_tokio::Error::Timeout)))),
        "the relay waits: {ended:?}"
    );
}
