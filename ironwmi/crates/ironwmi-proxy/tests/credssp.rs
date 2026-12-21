//! CredSSP clients of the proxy: the proxy terminates CredSSP (TLS, NTLM inside it, then the delegated
//! credentials, which must be the proxy account's) and forwards with its own credentials over NTLM.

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
    WinRmClient::connect_credssp(
        &proxy.address().to_string(),
        Credentials::new(user.to_owned(), password.to_owned()),
        NAMESPACE,
    )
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
