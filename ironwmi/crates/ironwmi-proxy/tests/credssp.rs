//! CredSSP clients of the proxy: the proxy terminates CredSSP (TLS, NTLM inside it, then the delegated
//! credentials, which must be the proxy account's; or Kerberos inside it, the client principal one of the
//! accounts) and forwards with its own credentials over NTLM.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use ironwmi_proxy::{AllowAll, AuthMethod, ClientIdentity, Upstream, WinRmProxy};
use ironwmi_server::{CredSspService, Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, WinRmClient, WinRmConnector};

const NAMESPACE: &str = "root\\cimv2";

/// A self-signed certificate, as WinRM's CredSSP listener has.
fn certificate() -> CredSspService {
    use picky::hash::HashAlgorithm;
    use picky::key::{EcCurve, PrivateKey};
    use picky::signature::SignatureAlgorithm;
    use picky::x509::certificate::CertificateBuilder;
    use picky::x509::date::UtcDate;
    use picky::x509::name::DirectoryName;

    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("WSMan"), &key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    CredSspService::new(vec![certificate.to_der().unwrap()], key.to_pkcs8().unwrap()).unwrap()
}

struct Recording {
    connector: WinRmConnector,
    seen: Arc<Mutex<Vec<ClientIdentity>>>,
}

impl Upstream for Recording {
    fn connector(&self, _user: &str) -> Option<WinRmConnector> {
        unreachable!("the proxy asks connector_for")
    }

    fn connector_for(&self, identity: &ClientIdentity) -> Option<WinRmConnector> {
        self.seen.lock().unwrap().push(identity.clone());
        Some(self.connector.clone())
    }
}

async fn setup(config: ServerConfig) -> (WinRmServer, WinRmProxy, Arc<Mutex<Vec<ClientIdentity>>>) {
    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Process", "")
            .with("Name", Value::Text("System".into()))
            .with("Handle", Value::Text("4".into())),
    );
    // A response of several sealed parts (16 KiB each).
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Process", "")
            .with("Name", Value::Text("x".repeat(40_000)))
            .with("Handle", Value::Text("8".into())),
    );
    let server = WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let upstream = Recording {
        connector: WinRmConnector::http(
            &server.address().to_string(),
            Credentials::new("service".to_owned(), "server secret".to_owned()),
        ),
        seen: Arc::clone(&seen),
    };
    let proxy = WinRmProxy::start(config, upstream, AllowAll).await.unwrap();
    (server, proxy, seen)
}

async fn connect(proxy: &WinRmProxy, user: &str, password: &str) -> ironwmi_tokio::Result<WinRmClient> {
    WinRmConnector::credssp(
        &proxy.address().to_string(),
        Credentials::new(user.to_owned(), password.to_owned()),
    )
    .allow_ntlm_delegation()
    .connect(NAMESPACE)
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn credssp_client_through_the_proxy() {
    let config = ServerConfig::with_user("alice", "proxy secret").with_credssp(certificate());
    let (_server, proxy, seen) = setup(config).await;

    for user in ["TEST\\alice", "alice"] {
        let mut client = connect(&proxy, user, "proxy secret")
            .await
            .unwrap_or_else(|e| panic!("{user}: {e}"));
        let processes = client.query("SELECT * FROM Win32_Process").await.expect("query");
        assert_eq!(processes.len(), 2);
        let large = client.get("Win32_Process", &[("Handle", "8")]).await.expect("get");
        assert_eq!(large.text("Name").map(str::len), Some(40_000));
    }
    assert_eq!(
        seen.lock().unwrap().clone(),
        [
            ClientIdentity {
                user: "alice".into(),
                domain: Some("TEST".into()),
                method: AuthMethod::CredSsp
            },
            ClientIdentity {
                user: "alice".into(),
                domain: None,
                method: AuthMethod::CredSsp
            },
        ]
    );

    // A wrong password, and the server's account, are refused before the upstream is asked.
    assert!(connect(&proxy, "alice", "wrong").await.is_err());
    assert!(connect(&proxy, "service", "server secret").await.is_err());
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn credssp_off_by_default() {
    let (_server, proxy, seen) = setup(ServerConfig::with_user("alice", "proxy secret")).await;
    let Err(error) = connect(&proxy, "alice", "proxy secret").await else {
        panic!("CredSSP accepted while off");
    };
    assert!(error.to_string().contains("CredSSP"), "{error}");
    assert!(seen.lock().unwrap().is_empty());
}

/// Kerberos inside CredSSP: the client gets a ticket for the proxy's `HTTP/` principal from a real KDC (user to
/// user, as sspi-rs clients ask), the proxy accepts it with the principal's key and authorizes the client
/// principal against its accounts.
///
/// Live only, with the variables of the `kerberos` test: `IRONWMI_TEST_SPN_HOST`, `IRONWMI_TEST_SPN_ACCOUNT`,
/// `IRONWMI_TEST_SPN_PASSWORD`, `IRONWMI_TEST_REALM`, `IRONWMI_TEST_USER`, `IRONWMI_TEST_PASSWORD` and
/// `IRONWMI_TEST_KDC` (with `IRONWMI_TEST_KDC_PROXY_CA` for a KDC proxy).
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_credssp_client_through_the_proxy() {
    let vars = [
        "IRONWMI_TEST_SPN_HOST",
        "IRONWMI_TEST_SPN_ACCOUNT",
        "IRONWMI_TEST_SPN_PASSWORD",
        "IRONWMI_TEST_REALM",
        "IRONWMI_TEST_USER",
        "IRONWMI_TEST_PASSWORD",
        "IRONWMI_TEST_KDC",
    ]
    .map(std::env::var);
    let [
        Ok(host),
        Ok(account),
        Ok(account_password),
        Ok(realm),
        Ok(user),
        Ok(password),
        Ok(kdc),
    ] = vars
    else {
        return;
    };
    let key =
        ironwmi_server::KerberosService::aes256_key(&account_password, &format!("{}{account}", realm.to_uppercase()))
            .unwrap();
    let user_name = user.rsplit('\\').next().unwrap().to_owned();
    let kdc_proxy = ironwmi_tokio::KdcProxyConfig {
        ca_certificate: std::env::var("IRONWMI_TEST_KDC_PROXY_CA")
            .ok()
            .map(|path| std::fs::read(path).unwrap()),
        ..ironwmi_tokio::KdcProxyConfig::default()
    };
    // The SPN is the proxy's name; the connection goes to its local address.
    let client = |proxy: &WinRmProxy| {
        let address = proxy.address();
        WinRmConnector::credssp(
            &host,
            Credentials::new(user.clone(), password.clone()).with_kdc_url(kdc.clone()),
        )
        .with_kdc_proxy(kdc_proxy.clone())
        .with_dialer(move || async move {
            tokio::net::TcpStream::connect(address)
                .await
                .map(ironwmi_tokio::UpstreamStream::plain)
        })
    };
    // sspi-rs CredSSP clients ask for user-to-user: the acceptor gets a ticket-granting ticket of its own, for
    // the account of the SPN, from the KDC.
    let service = || {
        use ironwmi_server::sspi;
        let properties = sspi::kerberos::ServerProperties::new(
            &["HTTP", &host],
            Some(sspi::CredentialsBuffers::AuthIdentity(
                sspi::AuthIdentityBuffers::from_utf8(&account, &realm.to_uppercase(), &account_password),
            )),
            std::time::Duration::from_secs(300),
            Some(key.clone().into()),
            Arc::default(),
        )
        .unwrap();
        let config = sspi::KerberosServerConfig {
            kerberos_config: sspi::KerberosConfig::new(
                sspi::KdcResolution::KdcUrl(Some(kdc.parse().unwrap())),
                "PROXY".to_owned(),
            ),
            server_properties: properties,
        };
        ironwmi_server::KerberosService::from_config(config).with_kdc_client(kdc_proxy.network_client())
    };

    // The client principal is one of the accounts (its password there is not what it authenticates with).
    let config = ServerConfig::with_user(user_name.clone(), "not used for Kerberos")
        .with_kerberos(service())
        .with_credssp(certificate());
    let (_server, proxy, seen) = setup(config).await;
    let mut session = client(&proxy)
        .connect(NAMESPACE)
        .await
        .expect("Kerberos inside CredSSP");
    let processes = session.query("SELECT * FROM Win32_Process").await.expect("query");
    assert_eq!(processes.len(), 2);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, AuthMethod::CredSspKerberos);
    assert!(seen[0].user.eq_ignore_ascii_case(&user_name), "{}", seen[0]);
    assert!(
        seen[0]
            .domain
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case(&realm)),
        "{}",
        seen[0]
    );

    // A principal that is not an account is refused before the upstream is asked.
    let config = ServerConfig::with_user("someone-else", "x")
        .with_kerberos(service())
        .with_credssp(certificate());
    let (_server, proxy, seen) = setup(config).await;
    assert!(client(&proxy).connect(NAMESPACE).await.is_err());
    assert!(seen.lock().unwrap().is_empty());
}
