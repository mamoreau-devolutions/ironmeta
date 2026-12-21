//! Kerberos clients of the proxy: the client gets a ticket for the proxy's service principal from a real KDC,
//! the proxy accepts it with the principal's long-term key and forwards with its own credentials.
//!
//! Live only: `IRONWMI_TEST_SPN_HOST` (the host of an `HTTP/` SPN registered on a domain account),
//! `IRONWMI_TEST_SPN_ACCOUNT` and `IRONWMI_TEST_SPN_PASSWORD` (that account), `IRONWMI_TEST_REALM`,
//! `IRONWMI_TEST_USER` / `IRONWMI_TEST_PASSWORD` (the client) and `IRONWMI_TEST_KDC` (`tcp://dc:88`, or a KDC
//! proxy URL with `IRONWMI_TEST_KDC_PROXY_CA`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ironwmi_proxy::{AllowAll, ProxyHandler};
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
    let config = ServerConfig::with_user(user_name.clone(), "not used for Kerberos")
        .with_kerberos(KerberosService::new(&["HTTP", &host], key));
    let handler = ProxyHandler::new(config, upstream, AllowAll);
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
