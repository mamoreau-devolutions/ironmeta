//! `gssapi-with-mic` towards the in-process test server and the proxy, which accept Kerberos with a service
//! key: the client gets a real ticket from the lab's KDC for a service principal whose key the test derives.
//!
//! Skipped unless `RDP_USERNAME`, `RDP_PASSWORD`, `IRONSSH_TEST_KERBEROS_REALM` and the service are set:
//! `IRONSSH_TEST_KERBEROS_SERVICE_HOST` (tickets are for `host/<it>`), `IRONSSH_TEST_KERBEROS_SERVICE_PASSWORD`
//! and `IRONSSH_TEST_KERBEROS_SERVICE_SALT` (Active Directory: the realm in upper case, then the account name of
//! the service, which needs AES enabled). The KDC is `IRONSSH_TEST_KDC_PROXY` (with `IRONSSH_TEST_KDC_PROXY_CA`)
//! or `IRONSSH_TEST_KDC`. `kerberos_to_the_proxy_and_upstream` also needs `IRONSSH_TEST_SERVER` and
//! `IRONSSH_TEST_KERBEROS_HOST`.

mod common;

use ironssh_connector::{KerberosAcceptorSettings, kerberos_key_from_password};
use ironssh_tokio::{AuthMethodKind, Config, Credentials, HostKeyPolicy, KerberosSettings};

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
            principal: format!("{account}@{realm}"),
            password: password.into(),
            service_host: service_host.clone(),
            kdc_url: Some(kdc_url),
            client_computer_name: "ironssh-acceptor-test".to_owned(),
            kdc_proxy_exclude_system_roots: ca.is_some(),
            kdc_proxy_ca_certificate: ca,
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

/// Kerberos to the proxy (its filter hears the principal), and a password injected upstream.
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_login_to_the_proxy() {
    let Some(lab) = lab() else {
        return;
    };
    let mut proxy = common::proxy_config();
    proxy.kerberos = Some(lab.acceptor.clone());
    let upstream = || {
        Some(ironssh_tokio::proxy::Upstream::new(
            Box::new(common::spawn_server(common::server_config(&[]))),
            common::injected_config(),
        ))
    };
    let (client, log) =
        common::connect_through_proxy_with(kerberos_client("alice", lab.client), Box::new(upstream), None, proxy).await;
    let client = client.expect("Kerberos login to the proxy");
    assert_eq!(client.exec("echo via").await.expect("exec").stdout, b"via\n");
    assert_eq!(
        log.lock().expect("log").logins,
        [("alice".to_owned(), "gssapi-with-mic")]
    );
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
    let mut proxy = common::proxy_config();
    proxy.kerberos = Some(lab.acceptor.clone());
    let upstream_settings = KerberosSettings {
        service_host: host,
        ..lab.client.clone()
    };
    let upstream_config = kerberos_client(&username, upstream_settings);
    let upstream = move || {
        let tcp = std::net::TcpStream::connect(&server).ok()?;
        tcp.set_nonblocking(true).ok()?;
        let stream = tokio::net::TcpStream::from_std(tcp).ok()?;
        Some(ironssh_tokio::proxy::Upstream::new(
            Box::new(stream),
            upstream_config.clone(),
        ))
    };
    let (client, log) =
        common::connect_through_proxy_with(kerberos_client("alice", lab.client), Box::new(upstream), None, proxy).await;
    let client = client.expect("Kerberos to the proxy and upstream");
    let output = client.exec("whoami").await.expect("exec");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .to_lowercase()
            .contains(&lab.account.to_lowercase()),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        log.lock().expect("log").logins,
        [("alice".to_owned(), "gssapi-with-mic")]
    );
}
