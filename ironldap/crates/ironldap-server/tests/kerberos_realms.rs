//! Which account of the test server and of the credential-injection proxy a Kerberos client is. A KDC in this process
//! gives the tickets, those of a trusted realm too: there, someone else may have the name of an account.

#![expect(clippy::expect_used, reason = "test code")]

mod kdc;

use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ironldap_connector::{Credentials, Direction, SaslMechanism, SspiPackage, Verdict};
use ironldap_pdu::{BindRequest, LdapMessage, LdapResult, ResultCode};
use ironldap_server::{Directory, KerberosService, Server, ServerConfig};
use ironldap_tokio::proxy::{self, ClientSasl, ProxyConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, Connector};
use kdc::{ClientName, PASSWORD, SERVICE, TestKdc, USER};
use tokio::io::DuplexStream;

const BASE: &str = "DC=example,DC=com";
const ALICE: &str = "CN=Alice,DC=example,DC=com";
const REALM: &str = "EXAMPLE.COM";
const OTHER: &str = "OTHER.COM";
const PRINCIPAL: u32 = 1;
const ENTERPRISE: u32 = 10;

const PLAIN: ClientName = ClientName(PRINCIPAL, &[USER]);

/// A KDC whose tickets name this client, and its service. That service is of [`REALM`], whatever the realm of the KDC:
/// its key is what a ticket is for, and a client of a trusted realm gets one for it too.
async fn service(realm: &str, client: ClientName) -> (String, KerberosService) {
    let kdc = TestKdc::new(realm, client);
    let service = KerberosService::new(SERVICE, REALM, kdc.service_key());
    (kdc.start().await, service)
}

fn server(kerberos: Option<KerberosService>) -> Server {
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            ALICE,
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec![USER]),
                ("userPassword", vec!["unrelated"]),
            ],
        );
    let config = ServerConfig {
        kerberos,
        ..ServerConfig::default()
    };
    Server::new(directory, config)
}

async fn connect(
    stream: DuplexStream,
    kdc: &str,
    realm: &str,
    mechanism: SaslMechanism,
) -> ironldap_tokio::Result<Client> {
    let credentials = Credentials::new(format!("{USER}@{realm}"), PASSWORD)
        .with_package(SspiPackage::Kerberos)
        .with_kdc_url(kdc)
        .with_spn(SERVICE);
    let mut config = ClientConfig::new("server.example.com").with_auth(Auth::Sasl(credentials));
    config.sasl_mechanism = mechanism;
    Client::connect_with_stream(stream, &config).await
}

fn assert_refused(result: ironldap_tokio::Result<Client>, message: &str) {
    let error = result.expect_err("the bind is refused");
    assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
    // Not for another reason, such as a ticket that is not valid.
    assert!(error.to_string().contains(message), "{error}");
}

#[tokio::test]
async fn the_server_takes_its_own_realm() {
    let cases = [
        (REALM, PLAIN, None),
        (OTHER, PLAIN, Some("another realm")),
        // A name that looks like that of our realm, from another.
        (
            OTHER,
            ClientName(ENTERPRISE, &["alice@EXAMPLE.COM"]),
            Some("another realm"),
        ),
        (REALM, ClientName(PRINCIPAL, &[USER, "admin"]), Some("no entry")),
        (REALM, ClientName(PRINCIPAL, &["bob"]), Some("no entry")),
    ];
    for (realm, name, refusal) in cases {
        let (kdc, service) = service(realm, name).await;
        let server = server(Some(service));
        for mechanism in [SaslMechanism::GssSpnego, SaslMechanism::Gssapi] {
            let (stream, end) = tokio::io::duplex(64 * 1024);
            let serving = server.clone();
            tokio::spawn(async move { serving.serve(end).await });
            let client = connect(stream, &kdc, realm, mechanism).await;
            match refusal {
                Some(message) => assert_refused(client, message),
                None => assert_eq!(client.unwrap().who_am_i().await.unwrap(), format!("dn:{ALICE}")),
            }
        }
    }
}

#[tokio::test]
async fn the_proxy_takes_its_users() {
    let cases = [
        (REALM, PLAIN, vec!["alice"], true),
        (REALM, PLAIN, vec!["bob", "ALICE@example.com"], true),
        (OTHER, PLAIN, vec!["alice@OTHER.COM"], true),
        (OTHER, PLAIN, vec!["alice", "alice@EXAMPLE.COM"], false),
        (
            OTHER,
            ClientName(ENTERPRISE, &["alice@EXAMPLE.COM"]),
            vec!["alice"],
            false,
        ),
        (REALM, ClientName(PRINCIPAL, &[USER, "admin"]), vec!["alice"], false),
        (REALM, PLAIN, vec!["bob", "alice@OTHER.COM"], false),
        (REALM, PLAIN, vec![], false),
    ];
    for (realm, name, users, is_accepted) in cases {
        let (kdc, service) = service(realm, name).await;
        let target = server(None);
        let connections = Arc::new(AtomicUsize::new(0));
        let mut upstream = ClientConfig::new("target").with_auth(Auth::Simple {
            name: ALICE.to_owned(),
            password: "unrelated".to_owned(),
        });
        upstream.allow_cleartext_password = true;
        let counter = Arc::clone(&connections);
        upstream.connector = Some(Connector::new(move |_, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            let (stream, end) = tokio::io::duplex(64 * 1024);
            let target = target.clone();
            tokio::spawn(async move { target.serve(end).await });
            async move { Ok(stream) }
        }));
        let mut config = ProxyConfig::new(upstream);
        config.client_sasl =
            Some(ClientSasl::new("PROXY", "EXAMPLE", Vec::new()).with_kerberos(service, users.clone()));
        let config = Arc::new(config);
        for mechanism in [SaslMechanism::GssSpnego, SaslMechanism::Gssapi] {
            connections.store(0, Ordering::SeqCst);
            let (stream, end) = tokio::io::duplex(64 * 1024);
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                // Takes every account, as an authenticator does by default.
                let refuse = |_: &BindRequest| Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "Kerberos only"));
                let forward = |_: Direction, _: &LdapMessage| Verdict::Forward;
                proxy::terminate(end, &config, refuse, forward).await
            });
            let client = connect(stream, &kdc, realm, mechanism).await;
            if is_accepted {
                assert_eq!(client.unwrap().who_am_i().await.unwrap(), format!("dn:{ALICE}"));
                assert_eq!(connections.load(Ordering::SeqCst), 1);
            } else {
                assert_refused(client, "no user of the proxy");
                assert_eq!(connections.load(Ordering::SeqCst), 0, "{users:?}");
            }
        }
    }
}
