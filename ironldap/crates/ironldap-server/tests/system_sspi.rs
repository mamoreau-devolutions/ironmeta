//! Binds with Windows' own SSPI against the server: an account with its password, and the current user.

#![cfg(windows)]
#![expect(clippy::unwrap_used, reason = "test code")]
#![expect(clippy::print_stderr, reason = "says what it skips")]
#![expect(unsafe_code, reason = "impersonates a user")]

#[path = "common/certificates.rs"]
mod certificates;
#[path = "common/logon.rs"]
mod logon;
#[path = "common/memory.rs"]
mod memory;

use ironldap_connector::acceptor::ChannelBindingCheck;
use ironldap_connector::{Credentials, SspiBackend, SspiPackage};
use ironldap_pdu::{Filter, ResultCode, SearchRequest, SearchScope};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::{Auth, Client, ClientConfig, TlsMode};
use logon::{Logon, PASSWORD};

const BASE: &str = "DC=example,DC=com";
const ALICE: &str = "CN=alice,DC=example,DC=com";

/// The configurations of clients of a server that requires a channel binding on TLS: in clear, StartTLS and LDAPS.
fn start() -> [ClientConfig; 3] {
    let (ca, chain, key) = certificates::certificates();
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(
            ALICE,
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["alice"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    let config = ServerConfig {
        channel_binding: ChannelBindingCheck::Always,
        ..ServerConfig::default()
    };
    let server = Server::new(directory, config).with_tls(chain, key, None).unwrap();
    let (plain, ldaps) = memory::serve(server);
    [
        (plain, TlsMode::None),
        (plain, TlsMode::StartTls),
        (ldaps, TlsMode::Ldaps),
    ]
    .map(|(port, tls)| {
        let mut config = memory::client_config(port).with_tls(tls);
        config.tls_options.server_name = Some(String::from("localhost"));
        config.tls_options.ca_certificate = Some(ca.clone());
        config
    })
}

/// Without a domain: Windows would look for its controllers, and take its time.
fn account(password: &str) -> Credentials {
    Credentials::new("alice", password).with_backend(SspiBackend::System)
}

/// The security layer in clear, TLS otherwise; and messages both ways, one longer than a buffer of the layer.
async fn check(client: &Client, config: &ClientConfig) {
    assert_eq!(client.is_tls(), config.tls != TlsMode::None);
    assert_eq!(client.has_sasl_layer(), !client.is_tls());
    let filter = Filter::parse(&format!("(cn={})", "x".repeat(100_000))).unwrap();
    let request = SearchRequest::new(BASE, SearchScope::BaseObject, filter);
    let search = client.search(request, Vec::new()).await.unwrap();
    assert!(search.collect().await.unwrap().0.is_empty());
    assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ALICE}"));
}

#[tokio::test]
async fn an_account_binds() {
    for config in start() {
        for package in [SspiPackage::Ntlm, SspiPackage::Negotiate] {
            let credentials = account(PASSWORD).with_package(package);
            for auth in [Auth::Sasl(credentials.clone()), Auth::Sicily(credentials)] {
                let client = Client::connect(&config.clone().with_auth(auth.clone())).await.unwrap();
                check(&client, &config).await;
                client.rebind(auth).await.unwrap();
                check(&client, &config).await;
            }
        }
        let error = Client::connect(&config.with_auth(Auth::Sasl(account("other"))))
            .await
            .unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS), "{error}");
    }
}

#[tokio::test]
async fn the_current_user_binds() {
    let Some(alice) = Logon::new("alice") else { return };
    for config in start() {
        let current = config.clone().with_auth(Auth::Sicily(
            Credentials::current_user().with_package(SspiPackage::Ntlm),
        ));
        let client = alice.begin(Client::connect(&current)).await.unwrap();
        check(&client, &config).await;
    }
}

/// Many binds of one account at once, which is where Windows needs care.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_binds_many_times_at_once() {
    let [config, ..] = start();
    let tasks: Vec<_> = (0..64)
        .map(|i| {
            let auth = if i % 2 == 0 {
                Auth::Sasl(account(PASSWORD))
            } else {
                Auth::Sicily(account(PASSWORD))
            };
            let config = config.clone().with_auth(auth);
            tokio::spawn(async move {
                let client = Client::connect(&config).await.unwrap();
                assert_eq!(client.who_am_i().await.unwrap(), format!("dn:{ALICE}"));
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}
