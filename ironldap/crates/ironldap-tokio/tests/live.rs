//! Live tests of the client against an Active Directory domain controller: NTLM with a sealing layer and a paged
//! search of the domain's users (with concurrent requests), Kerberos (GSS-SPNEGO and GSSAPI), StartTLS with a simple bind, and LDAPS with
//! the channel binding.
//!
//! Skipped unless `IRONLDAP_TEST_SERVER` (`host` or `host:port`), `IRONLDAP_TEST_USER` (`DOMAIN\user`) and
//! `IRONLDAP_TEST_PASSWORD` are set. LDAPS uses port 636 of the same host (`IRONLDAP_TEST_LDAPS_PORT`), Kerberos
//! the KDC on port 88 of that host. The tests accept any server certificate.

#![expect(clippy::unwrap_used, reason = "test code")]

use ironldap_connector::{Credentials, SaslMechanism, SspiPackage};
use ironldap_pdu::{Filter, SearchRequest, SearchScope};
use ironldap_tokio::{Auth, Client, ClientConfig, SearchItem, TlsMode};

struct Lab {
    host: String,
    port: u16,
    user: String,
    password: String,
}

fn lab() -> Option<Lab> {
    let server = std::env::var("IRONLDAP_TEST_SERVER").ok().filter(|s| !s.is_empty())?;
    let user = std::env::var("IRONLDAP_TEST_USER").ok().filter(|s| !s.is_empty())?;
    let password = std::env::var("IRONLDAP_TEST_PASSWORD").ok()?;
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) => (host.to_owned(), port.parse().expect("IRONLDAP_TEST_SERVER port")),
        None => (server, 389),
    };
    Some(Lab {
        host,
        port,
        user,
        password,
    })
}

fn ldaps_port() -> u16 {
    std::env::var("IRONLDAP_TEST_LDAPS_PORT")
        .ok()
        .map_or(636, |p| p.parse().expect("IRONLDAP_TEST_LDAPS_PORT"))
}

fn ntlm(lab: &Lab) -> Auth {
    Auth::Sasl(Credentials::new(&lab.user, &lab.password).with_package(SspiPackage::Ntlm))
}

fn assert_identity(identity: &str, lab: &Lab) {
    assert!(
        identity.eq_ignore_ascii_case(&format!("u:{}", lab.user)),
        "the server identified another user"
    );
}

#[tokio::test]
async fn ntlm_sealed_paged_search() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host).with_port(lab.port).with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    assert!(client.has_sasl_layer());
    let base = client.root_dse().await.unwrap().default_naming_context.unwrap();

    // Pages of 3 users, with "Who am I?" requests interleaved on the same connection.
    let request = SearchRequest::new(
        &base,
        SearchScope::WholeSubtree,
        "(objectClass=user)".parse::<Filter>().unwrap(),
    )
    .with_attributes(["sAMAccountName"]);
    let mut paged = client.search_paged(request, 3, Vec::new());
    let mut entries = 0;
    while let Some(item) = paged.next().await.unwrap() {
        if let SearchItem::Entry(entry) = item {
            assert!(entry.attribute("sAMAccountName").is_some());
            entries += 1;
            if entries % 3 == 1 {
                assert_identity(&client.who_am_i().await.unwrap(), &lab);
            }
        }
    }
    assert!(entries >= 3, "{entries} users");
    assert!(paged.pages() >= 2, "{} pages", paged.pages());

    // Concurrent requests from clones of the client.
    let results = concurrent_who_am_i(&client, &lab).await;
    assert_eq!(results, 8);
    client.unbind().unwrap();
}

async fn concurrent_who_am_i(client: &Client, lab: &Lab) -> usize {
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move { client.who_am_i().await })
        })
        .collect();
    let mut count = 0;
    for task in tasks {
        assert_identity(&task.await.unwrap().unwrap(), lab);
        count += 1;
    }
    count
}

#[tokio::test]
async fn kerberos_sealed() {
    for mechanism in [SaslMechanism::GssSpnego, SaslMechanism::Gssapi] {
        kerberos(mechanism).await;
    }
}

async fn kerberos(mechanism: SaslMechanism) {
    let Some(lab) = lab() else {
        return;
    };
    let anonymous = Client::connect(&ClientConfig::new(&lab.host).with_port(lab.port))
        .await
        .unwrap();
    let realm = anonymous.root_dse().await.unwrap().kerberos_realm().unwrap();
    anonymous.unbind().unwrap();

    let account = lab.user.rsplit_once('\\').map_or(lab.user.as_str(), |(_, u)| u);
    let credentials = Credentials::new(format!("{account}@{realm}"), &lab.password)
        .with_package(SspiPackage::Kerberos)
        .with_kdc_url(format!("tcp://{}:88", lab.host));
    let mut config = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .with_auth(Auth::Sasl(credentials));
    config.sasl_mechanism = mechanism;
    let client = Client::connect(&config).await.unwrap();
    assert!(client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
}

#[tokio::test]
async fn start_tls_simple_bind() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host)
        .with_port(lab.port)
        .with_tls(TlsMode::StartTls)
        .trust_server_certificate()
        .with_auth(Auth::Simple {
            name: lab.user.clone(),
            password: lab.password.clone(),
        });
    let client = Client::connect(&config).await.unwrap();
    assert!(client.is_tls() && !client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
}

#[tokio::test]
async fn ldaps_channel_binding() {
    let Some(lab) = lab() else {
        return;
    };
    let config = ClientConfig::new(&lab.host)
        .with_tls(TlsMode::Ldaps)
        .with_port(ldaps_port())
        .trust_server_certificate()
        .with_auth(ntlm(&lab));
    let client = Client::connect(&config).await.unwrap();
    assert!(client.is_tls() && !client.has_sasl_layer());
    assert_identity(&client.who_am_i().await.unwrap(), &lab);
    client.unbind().unwrap();
}
