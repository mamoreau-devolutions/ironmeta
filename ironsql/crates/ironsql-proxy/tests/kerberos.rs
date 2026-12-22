//! Which account of the test server and of the credential-injecting proxy a Kerberos client is. A KDC in this process
//! gives the tickets, those of a trusted realm too: there, someone else may have the name of an account.

#![expect(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

mod kdc;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironsql_async::{Client, ConnectOptions, Error};
use ironsql_proxy::{
    AuthMethod, Authenticator, ClientIdentity, ForwardAll, KerberosService, LoginAuthenticator, LoginCredentials,
    TerminateConfig,
};
use ironsql_server::{Handler, Query, Reply, ServerConfig, Session, serve_stream};
use ironsql_tokio::{Config, Credentials, EncryptionMode, SspiBackend, SspiCredentials, SspiPackage};
use kdc::{ClientName, PASSWORD, SERVICE, TestKdc, USER};
use tokio::io::DuplexStream;
use tokio_util::compat::TokioAsyncReadCompatExt as _;

const REALM: &str = "EXAMPLE.COM";
const OTHER: &str = "OTHER.COM";
const PRINCIPAL: u32 = 1;
const ENTERPRISE: u32 = 10;

const PLAIN: ClientName = ClientName(PRINCIPAL, &[USER]);
/// A name that looks like that of our realm, for another one.
const MISLEADING: ClientName = ClientName(ENTERPRISE, &["alice@EXAMPLE.COM"]);

/// The realm of the KDC and the client of its tickets, the only account (domain, name), and whether it is that client.
const CASES: &[(&str, ClientName, (&str, &str), bool)] = &[
    (REALM, PLAIN, ("", "alice"), true),
    (REALM, PLAIN, ("", "ALICE@example.com"), true),
    (REALM, PLAIN, ("CORP", "alice"), true),
    (REALM, PLAIN, ("", "bob"), false),
    (REALM, PLAIN, (OTHER, "alice"), false),
    (REALM, ClientName(PRINCIPAL, &[USER, "admin"]), ("", "alice"), false),
    (OTHER, PLAIN, (OTHER, "alice"), true),
    (OTHER, PLAIN, ("", "alice"), false),
    (OTHER, PLAIN, ("CORP", "alice"), false),
    (OTHER, PLAIN, (REALM, "alice"), false),
    (OTHER, MISLEADING, ("", "alice"), false),
    (OTHER, MISLEADING, (REALM, "alice"), false),
];

const PACKAGES: [SspiPackage; 2] = [SspiPackage::Kerberos, SspiPackage::Negotiate];

/// Answers each query with its text, to the clients that its authenticator takes.
struct Echo(LoginAuthenticator);

impl Handler for Echo {
    fn authenticator(&self) -> Option<Box<dyn Authenticator + Send>> {
        Some(Box::new(self.0.clone()))
    }

    async fn query(&self, _session: &mut Session, query: Query) -> Vec<Reply> {
        vec![Reply::scalar("sql", query.sql)]
    }
}

/// A KDC, and what checks its tickets. The service is of [`REALM`], whatever the realm of the KDC: its key is
/// what a ticket is for, and a client of a trusted realm gets one for it too.
fn start(realm: &str, client: ClientName) -> (TestKdc, KerberosService) {
    let kdc = TestKdc::new(realm, client);
    let service = KerberosService::with_key(SERVICE, kdc.service_key())
        .with_realm(REALM)
        .with_netbios_domain("CORP");
    (kdc, service)
}

fn serve(authenticator: LoginAuthenticator) -> DuplexStream {
    let (stream, end) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move { serve_stream(end, &ServerConfig::default(), Arc::new(Echo(authenticator))).await });
    stream
}

async fn connect(stream: DuplexStream, kdc: &TestKdc, realm: &str, package: SspiPackage) -> Result<Client, Error> {
    let mut config = config();
    config.credentials = Credentials::Sspi(SspiCredentials {
        package,
        backend: SspiBackend::Portable,
        username: format!("{USER}@{realm}"),
        password: PASSWORD.to_owned(),
        spn: Some(SERVICE.to_owned()),
        kdc_url: Some("tcp://kdc.example.com".to_owned()),
        ..SspiCredentials::default()
    });
    let options = ConnectOptions {
        network: Some(kdc),
        ..ConnectOptions::default()
    };
    Client::connect(stream.compat(), config, options).await
}

fn config() -> Config {
    let mut config = Config::new();
    config.encryption = EncryptionMode::NotSupported;
    config.connect_timeout = Duration::ZERO;
    config
}

async fn assert_works(client: Result<Client, Error>, case: &str) {
    let mut client = client.unwrap_or_else(|error| panic!("{case}: {error}"));
    let row = client.simple_query("SELECT 1").await.unwrap().into_row().unwrap();
    assert_eq!(row.get::<String>(0).unwrap(), "SELECT 1", "{case}");
    client.close().await.unwrap();
}

/// Not for another reason, such as a ticket that is not valid (18452).
fn assert_refused(client: Result<Client, Error>, case: &str) {
    let error = client.err().unwrap_or_else(|| panic!("{case}: accepted"));
    assert_eq!(error.code(), Some(18456), "{case}: {error}");
}

#[tokio::test]
async fn the_server_compares_the_realm() {
    for &(realm, name, account, is_accepted) in CASES {
        let (kdc, service) = start(realm, name);
        let authenticator = LoginAuthenticator::new("SERVER")
            .with_windows_user(account.0, account.1, "unrelated")
            .with_kerberos(service);
        for package in PACKAGES {
            let case = format!("{package:?} {:?}@{realm} for {account:?}", name.1);
            let client = connect(serve(authenticator.clone()), &kdc, realm, package).await;
            if is_accepted {
                assert_works(client, &case).await;
            } else {
                assert_refused(client, &case);
            }
        }
    }
}

/// A client that is refused gets neither the login nor the credentials of the server.
#[tokio::test]
async fn the_proxy_compares_the_realm() {
    for &(realm, name, account, is_accepted) in CASES {
        let (kdc, service) = start(realm, name);
        let authenticator = LoginAuthenticator::new("PROXY")
            .with_windows_user(account.0, account.1, "unrelated")
            .with_kerberos(service);
        for package in PACKAGES {
            let case = format!("{package:?} {:?}@{realm} for {account:?}", name.1);
            let (client, injected) = through_proxy(authenticator.clone(), &kdc, realm, package).await;
            if is_accepted {
                assert_works(client, &case).await;
                let identity = ClientIdentity {
                    method: AuthMethod::Kerberos,
                    name: name.1.join("/"),
                    domain: Some(realm.to_owned()),
                };
                assert_eq!(*injected.lock().unwrap(), [identity], "{case}");
            } else {
                assert_refused(client, &case);
                assert!(injected.lock().unwrap().is_empty(), "{case}");
            }
        }
    }
}

/// Without accounts, a ticket is not enough: only a policy lets its client in.
#[tokio::test]
async fn a_policy_decides_on_the_others() {
    let (kdc, service) = start(OTHER, PLAIN);
    let nobody = LoginAuthenticator::new("PROXY").with_kerberos(service);
    let others = nobody
        .clone()
        .with_kerberos_policy(|client| client.name == USER && client.domain.as_deref() == Some(OTHER));
    for package in PACKAGES {
        let (client, injected) = through_proxy(nobody.clone(), &kdc, OTHER, package).await;
        assert_refused(client, "nobody");
        assert!(injected.lock().unwrap().is_empty());
        let (client, injected) = through_proxy(others.clone(), &kdc, OTHER, package).await;
        assert_works(client, "others").await;
        assert_eq!(injected.lock().unwrap().len(), 1);
    }
}

/// Connects through a proxy that logs in to the server with credentials of its own. Also the clients it chose them for.
async fn through_proxy(
    authenticator: LoginAuthenticator,
    kdc: &TestKdc,
    realm: &str,
    package: SspiPackage,
) -> (Result<Client, Error>, Arc<Mutex<Vec<ClientIdentity>>>) {
    let injected: Arc<Mutex<Vec<ClientIdentity>>> = Arc::default();
    let chosen = Arc::clone(&injected);
    let mut config = TerminateConfig::new(config()).with_credentials_for(move |client, login| {
        assert!(matches!(login.credentials, LoginCredentials::Sspi(_)));
        chosen.lock().unwrap().push(client.clone());
        Some(Credentials::SqlServer {
            username: "app".to_owned(),
            password: "App-Passw0rd".to_owned(),
        })
    });
    config.login_timeout = Duration::ZERO;
    let upstream = serve(LoginAuthenticator::new("SERVER").with_sql_login("app", "App-Passw0rd"));
    let (stream, end) = tokio::io::duplex(64 * 1024);
    tokio::spawn(
        async move { ironsql_proxy::terminate_streams(end, upstream, &config, authenticator, ForwardAll).await },
    );
    (connect(stream, kdc, realm, package).await, injected)
}
