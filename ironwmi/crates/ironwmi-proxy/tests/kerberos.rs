//! Kerberos clients of the proxy: the client gets a ticket for the proxy's service principal from a real KDC,
//! the proxy accepts it with the principal's long-term key and forwards with its own credentials.
//!
//! Live only: `IRONWMI_TEST_SPN_HOST` (the host of an `HTTP/` SPN registered on a domain account),
//! `IRONWMI_TEST_SPN_ACCOUNT` and `IRONWMI_TEST_SPN_PASSWORD` (that account), `IRONWMI_TEST_REALM`,
//! `IRONWMI_TEST_USER` / `IRONWMI_TEST_PASSWORD` (the client) and `IRONWMI_TEST_KDC` (`tcp://dc:88`, or a KDC
//! proxy URL with `IRONWMI_TEST_KDC_PROXY_CA`).
//!
//! The proxy runs twice: with `KerberosService::new` (the SPN and its key), and with
//! `KerberosService::from_config` (an sspi-rs server configuration), and as Devolutions Gateway configures it
//! (`clean_path/winrm.rs`: `ServerConfig::with_user` with `DOMAIN\user`, computer name `GATEWAY`, and its
//! session KDC's `server_kerberos_config`: the first service principal with an acceptor identity, the others
//! added with `add_service_key`, an in-process KDC URL the acceptor never calls). The upstream checks the
//! identity it is given (the client's name and realm, Kerberos).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use ironwmi_proxy::{AllowAll, AuthMethod, ClientIdentity, ProxyHandler, Upstream};
use ironwmi_server::compat::TokioIo;
use ironwmi_server::{KerberosService, Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, WinRmConnector};
use ironwmi_winrm::{AuthPackage, Target, WinRmClient};
use tokio::net::{TcpListener, TcpStream};

const NAMESPACE: &str = "root\\cimv2";

#[tokio::test(flavor = "multi_thread")]
async fn kerberos_client_through_the_proxy() {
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

    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Process", "")
            .with("Name", Value::Text("System".into()))
            .with("Handle", Value::Text("4".into())),
    );
    let server = WinRmServer::start(ServerConfig::with_user("service", "server secret"), repository)
        .await
        .unwrap();
    let upstream = WinRmConnector::http(
        &server.address().to_string(),
        Credentials::new("service".to_owned(), "server secret".to_owned()),
    );

    // The proxy accepts tickets for HTTP/<host>, from the account's key, for the client user only.
    let key = KerberosService::aes256_key(&account_password, &format!("{}{account}", realm.to_uppercase())).unwrap();
    let user_name = user.rsplit('\\').next().unwrap().to_owned();
    let from_config = KerberosService::from_config(ironwmi_server::sspi::KerberosServerConfig {
        kerberos_config: ironwmi_server::sspi::KerberosConfig::new(
            ironwmi_server::sspi::KdcResolution::KdcUrl(None),
            "PROXY".to_owned(),
        ),
        server_properties: ironwmi_server::sspi::kerberos::ServerProperties::new(
            &["HTTP", &host],
            None,
            std::time::Duration::from_secs(300),
            Some(key.clone().into()),
            Arc::default(),
        )
        .unwrap(),
    });
    // The gateway's shape: the client's ticket names the second principal, the first is another name of the
    // target; the KDC URL is the gateway's in-process one, unreachable here.
    let mut properties = ironwmi_server::sspi::kerberos::ServerProperties::new(
        &["HTTP", &format!("alias-{host}")],
        Some(ironwmi_server::sspi::CredentialsBuffers::AuthIdentity(
            ironwmi_server::sspi::AuthIdentityBuffers::from_utf8("jet", &realm.to_uppercase(), "acceptor password"),
        )),
        std::time::Duration::from_secs(300),
        Some(key.clone().into()),
        Arc::default(),
    )
    .unwrap();
    properties
        .add_service_key(&["HTTP", &host], key.clone().into())
        .unwrap();
    let gateway = KerberosService::from_config(ironwmi_server::sspi::KerberosServerConfig {
        kerberos_config: ironwmi_server::sspi::KerberosConfig::new(
            ironwmi_server::sspi::KdcResolution::KdcUrl(Some(
                "http://in-process-kdc.invalid/00000000-0000-0000-0000-000000000000"
                    .parse()
                    .unwrap(),
            )),
            "127.0.0.1:0".to_owned(),
        ),
        server_properties: properties,
    });
    let netbios = realm.split('.').next().unwrap().to_uppercase();
    let services = [
        (
            KerberosService::new(&["HTTP", &host], key.clone()).with_realm(&realm),
            false,
        ),
        (from_config.with_realm(&realm), false),
        (gateway, true),
    ];
    for (service, gateway_style) in services {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recording = Recording {
            connector: upstream.clone(),
            seen: Arc::clone(&seen),
        };
        let mut config = ServerConfig::with_user(user_name.clone(), "not used for Kerberos");
        if gateway_style {
            config.computer_name = "GATEWAY".to_owned();
            config.domain = netbios.clone();
        }
        let config = config.with_kerberos(service);
        run(
            ProxyHandler::new(config, recording, AllowAll),
            &host,
            &user,
            &password,
            &kdc,
        )
        .await;
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "one session per package");
        for identity in seen {
            assert_eq!(identity.method, AuthMethod::Kerberos);
            assert!(identity.user.eq_ignore_ascii_case(&user_name), "{identity}");
            assert!(
                identity
                    .domain
                    .as_deref()
                    .is_some_and(|r| r.eq_ignore_ascii_case(&realm)),
                "{identity}"
            );
        }
    }
}

/// The upstream of every client, recording who asked.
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

/// Kerberos and Negotiate clients through `handler`, then a ticket for another service, refused.
async fn run(handler: ProxyHandler, host: &str, user: &str, password: &str, kdc: &str) {
    let (user, password, kdc) = (user.to_owned(), password.to_owned(), kdc.to_owned());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move { handler.serve(tcp, None).await });
        }
    });

    let network = ironwmi_tokio::KdcProxyConfig {
        ca_certificate: std::env::var("IRONWMI_TEST_KDC_PROXY_CA")
            .ok()
            .map(|path| std::fs::read(path).unwrap()),
        ..ironwmi_tokio::KdcProxyConfig::default()
    }
    .network_client();
    // The SPN is the proxy's name; the stream goes to its local address.
    let target = Target::http(&format!("{host}:{}", address.port()));
    for package in [AuthPackage::Kerberos, AuthPackage::Negotiate] {
        let credentials = Credentials::new(user.clone(), password.clone())
            .with_package(package)
            .with_kdc_url(kdc.clone());
        let tcp = TokioIo(TcpStream::connect(address).await.unwrap());
        let mut kdc_client = ironwmi_winrm::Blocking(network.as_ref());
        let mut client = WinRmClient::connect(tcp, &target, &credentials, NAMESPACE, &mut kdc_client)
            .await
            .unwrap_or_else(|e| panic!("{package:?} to the proxy: {e}"));
        let processes = client.query("SELECT * FROM Win32_Process").await.unwrap();
        assert_eq!(processes[0].text("Name"), Some("System"), "{package:?}");
        client.close().await.unwrap();
    }

    // A ticket for another service is refused: the proxy cannot decrypt it.
    let other = Target::http(&format!(
        "{}:{}",
        std::env::var("IRONWMI_WINRM_SERVER").unwrap_or_default(),
        address.port()
    ));
    if !other.server.is_empty() {
        let credentials = Credentials::new(user, password)
            .with_package(AuthPackage::Kerberos)
            .with_kdc_url(kdc);
        let tcp = TokioIo(TcpStream::connect(address).await.unwrap());
        let mut kdc_client = ironwmi_winrm::Blocking(network.as_ref());
        WinRmClient::connect(tcp, &other, &credentials, NAMESPACE, &mut kdc_client)
            .await
            .expect_err("a ticket for another SPN");
    }
    serving.abort();
}
