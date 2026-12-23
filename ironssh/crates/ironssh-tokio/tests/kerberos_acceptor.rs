//! `gssapi-with-mic` towards the in-process test server and the proxy, which accept Kerberos with a service
//! key: the client gets a ticket from a KDC in this process ([`kdc::TestKdc`]), or from the lab's for a service
//! principal whose key the test derives.
//!
//! Those with the lab are skipped unless `RDP_USERNAME`, `RDP_PASSWORD`, `IRONSSH_TEST_KERBEROS_REALM` and the service are set:
//! `IRONSSH_TEST_KERBEROS_SERVICE_HOST` (tickets are for `host/<it>`), `IRONSSH_TEST_KERBEROS_SERVICE_PASSWORD`
//! and `IRONSSH_TEST_KERBEROS_SERVICE_SALT` (Active Directory: the realm in upper case, then the account name of
//! the service, which needs AES enabled). The KDC is `IRONSSH_TEST_KDC_PROXY` (with `IRONSSH_TEST_KDC_PROXY_CA`)
//! or `IRONSSH_TEST_KDC`. On Windows, its own SSPI logs in there too, and with
//! `IRONSSH_TEST_KERBEROS_SERVICE_DELEGATION=1` the login must delegate: the domain must then trust the service for it,
//! and the machine must not have Credential Guard, which refuses it.
//! `kerberos_to_the_proxy_and_upstream` also needs `IRONSSH_TEST_SERVER` and
//! `IRONSSH_TEST_KERBEROS_HOST`.

mod common;
mod kdc;

use std::sync::{Arc, Mutex};

use ironssh_connector::{KerberosAcceptorSettings, kerberos_key_from_password};
use ironssh_tokio::proxy::{AuthAttempt, ProxyFilter, Upstream, relay};
use ironssh_tokio::{AuthMethodKind, Client, Config, Credentials, HostKeyPolicy, KerberosSettings, TokioResult};

/// Lets one principal in, as `alice`, and says who came.
struct KerberosFilter {
    /// `user@REALM`.
    allowed: String,
    came: Arc<Mutex<Vec<String>>>,
    upstream: Box<dyn Fn() -> Option<Upstream> + Send>,
}

impl ProxyFilter for KerberosFilter {
    async fn authenticate(&mut self, user: &str, attempt: &AuthAttempt) -> Option<Upstream> {
        let AuthAttempt::GssapiWithMic { principal } = attempt else {
            return None;
        };
        self.came.lock().expect("log").push(principal.clone());
        if user != "alice" || !self.allowed.eq_ignore_ascii_case(principal) {
            return None;
        }
        (self.upstream)()
    }
}

/// Logs in to a proxy with Kerberos as `alice`: the client, and the principals that the filter was given.
async fn connect_through_proxy(
    client: KerberosSettings,
    acceptor: KerberosAcceptorSettings,
    allowed: &str,
    upstream: Box<dyn Fn() -> Option<Upstream> + Send>,
) -> (TokioResult<Client>, Arc<Mutex<Vec<String>>>) {
    let came = Arc::new(Mutex::new(Vec::new()));
    let filter = KerberosFilter {
        allowed: allowed.to_owned(),
        came: Arc::clone(&came),
        upstream,
    };
    let mut proxy = common::proxy_config();
    proxy.kerberos = Some(acceptor);
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(relay(proxy_end, proxy, filter));
    let client = Client::connect_stream(client_end, kerberos_client("alice", client)).await;
    (client, came)
}

/// The test server, with its password.
#[expect(clippy::unnecessary_wraps, reason = "what the filter answers")]
fn injected() -> Option<Upstream> {
    Some(Upstream::new(
        Box::new(common::spawn_server(common::server_config(&[]))),
        common::injected_config(),
    ))
}

/// `alice` of `realm`, and the service whose tickets the KDC of that realm gives.
async fn local(realm: &str) -> (KerberosSettings, KerberosAcceptorSettings) {
    let kdc = kdc::TestKdc::new(realm);
    let acceptor = KerberosAcceptorSettings::new(kdc::SERVICE_HOST, kdc.service_key());
    let settings = KerberosSettings {
        kdc_url: Some(kdc.start().await),
        ..KerberosSettings::new(
            format!("{}@{realm}", kdc::USER),
            kdc::PASSWORD.to_owned(),
            kdc::SERVICE_HOST,
        )
    };
    (settings, acceptor)
}

/// A user of another realm that the KDC trusts is not the user of that name in this one.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_compares_the_realm() {
    for (realm, allowed, accepted) in [
        ("EXAMPLE.COM", "alice@EXAMPLE.COM", true),
        ("EXAMPLE.COM", "Alice@example.com", true),
        ("OTHER.COM", "alice@EXAMPLE.COM", false),
        ("EXAMPLE.COM", "alice@OTHER.COM", false),
        ("EXAMPLE.COM", "alice", false),
        ("EXAMPLE.COM", "alice@", false),
        ("EXAMPLE.COM", "alice@EXAMPLE", false),
    ] {
        let (client, acceptor) = local(realm).await;
        let mut server = common::server_config(&[]);
        server.kerberos = Some(acceptor);
        server.kerberos_principals = vec![("user".to_owned(), allowed.to_owned())];
        match common::connect(server, kerberos_client("user", client)).await {
            Ok(client) => {
                assert!(accepted, "alice@{realm} got in as {allowed}");
                assert_eq!(client.exec("echo krb").await.expect("exec").stdout, b"krb\n");
            }
            Err(error) => {
                assert!(!accepted, "alice@{realm} as {allowed}: {error}");
                assert!(error.to_string().contains("authentication"), "{error}");
            }
        }
    }
}

/// The filter gets the realm, and refuses the namesake before anything is opened to the server with its credentials.
#[tokio::test(flavor = "multi_thread")]
async fn the_filter_of_the_proxy_gets_the_realm() {
    for (realm, accepted) in [("EXAMPLE.COM", true), ("OTHER.COM", false)] {
        let (client, acceptor) = local(realm).await;
        let opened = Arc::new(Mutex::new(0));
        let upstream = {
            let opened = Arc::clone(&opened);
            move || {
                *opened.lock().expect("count") += 1;
                injected()
            }
        };
        let (client, came) = connect_through_proxy(client, acceptor, "alice@EXAMPLE.COM", Box::new(upstream)).await;
        assert_eq!(*came.lock().expect("log"), [format!("alice@{realm}")]);
        assert_eq!(client.is_ok(), accepted, "alice@{realm}");
        assert_eq!(*opened.lock().expect("count"), i32::from(accepted));
        if let Ok(client) = client {
            assert_eq!(client.exec("echo via").await.expect("exec").stdout, b"via\n");
        }
    }
}

struct Lab {
    /// The account part of `RDP_USERNAME`.
    account: String,
    realm: String,
    client: KerberosSettings,
    acceptor: KerberosAcceptorSettings,
}

fn lab() -> Option<Lab> {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let username = var("RDP_USERNAME")?;
    let password = var("RDP_PASSWORD")?;
    let realm = var("IRONSSH_TEST_KERBEROS_REALM")?.to_uppercase();
    let service_host = var("IRONSSH_TEST_KERBEROS_SERVICE_HOST")?;
    let service_password = var("IRONSSH_TEST_KERBEROS_SERVICE_PASSWORD")?;
    let salt = var("IRONSSH_TEST_KERBEROS_SERVICE_SALT")?;
    let (kdc_url, ca) = match var("IRONSSH_TEST_KDC_PROXY") {
        Some(url) => (
            url,
            var("IRONSSH_TEST_KDC_PROXY_CA").map(|path| std::fs::read(path).expect("CA file")),
        ),
        None => (
            var("IRONSSH_TEST_KDC").unwrap_or_else(|| format!("tcp://{realm}:88")),
            None,
        ),
    };
    let account = username
        .rsplit_once('\\')
        .map_or(username.as_str(), |(_, user)| user)
        .to_owned();
    let key = kerberos_key_from_password(&service_password, &salt).expect("service key");
    Some(Lab {
        client: KerberosSettings {
            kdc_url: Some(kdc_url),
            kdc_proxy_exclude_system_roots: ca.is_some(),
            kdc_proxy_ca_certificate: ca,
            ..KerberosSettings::new(format!("{account}@{realm}"), password, service_host.clone())
        },
        acceptor: KerberosAcceptorSettings::new(service_host, key),
        account,
        realm,
    })
}

fn kerberos_client(user: &str, settings: KerberosSettings) -> Config {
    let mut config = Config::new(
        Credentials {
            username: user.to_owned(),
            password: None,
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::GssapiWithMic];
    config.kerberos = Some(settings);
    config
}

#[tokio::test(flavor = "multi_thread")]
async fn kerberos_login_to_the_test_server() {
    let Some(lab) = lab() else {
        return;
    };
    let principal = format!("{}@{}", lab.account, lab.realm);
    let mut server = common::server_config(&[]);
    server.kerberos = Some(lab.acceptor.clone());
    server.kerberos_principals = vec![("user".to_owned(), principal.to_lowercase())];
    let client = common::connect(server.clone(), kerberos_client("user", lab.client.clone()))
        .await
        .expect("Kerberos login");
    assert_eq!(client.exec("echo krb").await.expect("exec").stdout, b"krb\n");
    client.disconnect().await.expect("disconnect");

    // The same principal may not log in as another user.
    let Err(error) = common::connect(server, kerberos_client("someone-else", lab.client.clone())).await else {
        panic!("a principal not listed for the user must be refused");
    };
    assert!(error.to_string().contains("authentication"), "{error}");

    // A key that is not the service's cannot read the ticket.
    let mut server = common::server_config(&[]);
    server.kerberos = Some(KerberosAcceptorSettings::new(
        lab.acceptor.service_host(),
        kerberos_key_from_password("not the service password", "X").expect("key"),
    ));
    server.kerberos_principals = vec![("user".to_owned(), principal)];
    assert!(
        common::connect(server, kerberos_client("user", lab.client))
            .await
            .is_err()
    );
}

/// Windows' own SSPI: its MIC is one that the test server verifies. Then step by step, for what it says of delegation.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn windows_logs_in_to_the_test_server() {
    use ironssh_connector::{KerberosAcceptor, KerberosContext, SspiBackend};

    let Some(lab) = lab() else {
        return;
    };
    let mut server = common::server_config(&[]);
    server.kerberos = Some(lab.acceptor.clone());
    server.kerberos_principals = vec![("user".to_owned(), format!("{}@{}", lab.account, lab.realm))];
    let settings = KerberosSettings {
        backend: SspiBackend::System,
        kdc_url: None,
        ..lab.client
    };
    let client = common::connect(server.clone(), kerberos_client("user", settings.clone()))
        .await
        .expect("login through Windows");
    assert_eq!(client.exec("echo krb").await.expect("exec").stdout, b"krb\n");

    assert!(!client.info().is_delegated);

    let trusted = std::env::var("IRONSSH_TEST_KERBEROS_SERVICE_DELEGATION").is_ok_and(|v| v == "1");
    let delegating = KerberosSettings {
        delegate: true,
        ..settings.clone()
    };
    let client = common::connect(server, kerberos_client("user", delegating))
        .await
        .expect("login that delegates");
    assert_eq!(client.info().is_delegated, trusted);
    let principal = format!("{}@{}", lab.account, lab.realm);
    tokio::task::spawn_blocking(move || {
        for delegate in [false, true] {
            let settings = KerberosSettings {
                delegate,
                ..settings.clone()
            };
            let mut context = KerberosContext::new(&settings).expect("context");
            let mut acceptor = KerberosAcceptor::new(&lab.acceptor).expect("acceptor");
            assert!(context.is_blocking() && !context.is_delegated());
            let token = context.step(None).expect("AP-REQ");
            let reply = acceptor.step(&token).expect("AP-REP");
            context.step(Some(&reply)).expect("the end");
            assert!(context.is_complete() && acceptor.is_complete());
            assert!(
                acceptor
                    .client_principal()
                    .is_some_and(|p| p.eq_ignore_ascii_case(&principal))
            );
            let mic = context.get_mic(b"data").expect("MIC");
            acceptor.verify_mic(b"data", &mic).expect("the MIC of the data");
            assert!(acceptor.verify_mic(b"other", &mic).is_err());
            assert_eq!(context.is_delegated(), delegate && trusted, "asked for: {delegate}");
        }
    })
    .await
    .expect("steps");
}

/// Kerberos to the proxy (its filter hears the principal), and a password injected upstream.
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_login_to_the_proxy() {
    let Some(lab) = lab() else {
        return;
    };
    let principal = lab.client.principal.clone();
    let (client, came) = connect_through_proxy(lab.client, lab.acceptor, &principal, Box::new(injected)).await;
    let client = client.expect("Kerberos login to the proxy");
    assert_eq!(client.exec("echo via").await.expect("exec").stdout, b"via\n");
    assert_eq!(came.lock().expect("log").len(), 1);
}

/// Kerberos on both sides: the client logs in to the proxy with a ticket for the proxy's service, and the
/// proxy logs in to the lab's OpenSSH with `gssapi-with-mic` too, for its own principal. Also needs
/// `IRONSSH_TEST_SERVER` and `IRONSSH_TEST_KERBEROS_HOST` (the server's host name, for `host/<it>`).
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_to_the_proxy_and_upstream() {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(lab), Some(server), Some(host), Some(username)) = (
        lab(),
        var("IRONSSH_TEST_SERVER"),
        var("IRONSSH_TEST_KERBEROS_HOST"),
        var("RDP_USERNAME"),
    ) else {
        return;
    };
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let upstream_settings = KerberosSettings {
        service_host: host,
        ..lab.client.clone()
    };
    let upstream_config = kerberos_client(&username, upstream_settings);
    let upstream = move || {
        let tcp = std::net::TcpStream::connect(&server).ok()?;
        tcp.set_nonblocking(true).ok()?;
        let stream = tokio::net::TcpStream::from_std(tcp).ok()?;
        Some(Upstream::new(Box::new(stream), upstream_config.clone()))
    };
    let principal = lab.client.principal.clone();
    let (client, came) = connect_through_proxy(lab.client, lab.acceptor, &principal, Box::new(upstream)).await;
    let client = client.expect("Kerberos to the proxy and upstream");
    let output = client.exec("whoami").await.expect("exec");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .to_lowercase()
            .contains(&lab.account.to_lowercase()),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(came.lock().expect("log").len(), 1);
}
