//! Reads the properties of a Windows CA, and asks for a request that does not exist. Does nothing unless
//! `IRONMSRPC_TEST_CA_SERVER`, `IRONMSRPC_TEST_USER` (`DOMAIN\user`) and `IRONMSRPC_TEST_PASSWORD` are set. With
//! `IRONMSRPC_TEST_CA_TEMPLATE`, such as `User`, it also has the CA **issue a certificate** of that template twice, over
//! RPC and over DCOM, and prints their numbers and nothing else: revoke them afterwards.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    unused_crate_dependencies
)]

use ironmsrpc_icpr::picky::key::PrivateKey;
use ironmsrpc_icpr::picky::x509::Cert;
use ironmsrpc_icpr::{
    CertPassageClient, CertRequestClient, ICERT_PASSAGE, Outcome, PIPE, RequestBuilder, property, status,
};
use ironmsrpc_tokio::connector::{BindConfig, Credentials};
use ironmsrpc_tokio::dcom::DcomClient;
use ironmsrpc_tokio::{Error, RpcClient, Transport, smb, sspi_binder};

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn lab() -> Option<(String, String, String)> {
    Some((
        env("IRONMSRPC_TEST_CA_SERVER")?,
        env("IRONMSRPC_TEST_USER")?,
        env("IRONMSRPC_TEST_PASSWORD")?,
    ))
}

async fn missing_request<T: Transport>(client: &CertPassageClient<T>, authority: &str) {
    let result = client.retrieve(authority, 0x7FFF_FFF0).await;
    let known = [status::PROPERTY_EMPTY, status::NO_REQUEST];
    assert!(
        matches!(result, Err(Error::Status { status, .. }) if known.contains(&status)),
        "{result:?}"
    );
    let other = client.retrieve("no such authority", 1).await;
    assert!(matches!(other, Err(Error::Status { .. })), "{other:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn read_a_ca() {
    let Some((server, user, password)) = lab() else {
        return;
    };
    let credentials = Credentials::new(user.clone(), password.clone());
    let dcom = DcomClient::new(server.clone(), credentials.clone());
    let client = CertRequestClient::connect_by_server(&dcom)
        .await
        .expect("the class of the CA");
    client.ping().await.expect("Ping2");
    let info = client.info().await.expect("CAINFO");
    let infos = client.property_infos().await.expect("GetCAPropertyInfo");
    assert!(
        infos
            .iter()
            .any(|info| info.id == property::TEMPLATES && !info.display_name.is_empty())
    );
    let templates = client.templates().await.expect("the templates");
    assert_eq!(templates.is_empty(), !info.ca_type.is_enterprise());
    let certificate = client.certificate().await.expect("the certificate");
    Cert::from_der(&certificate).expect("a certificate");
    let count = client
        .number_property(property::SIGNING_CERTIFICATE_COUNT, 0)
        .await
        .unwrap();
    assert!(count > 0);
    println!(
        "{:?}, {} properties, {} templates",
        info.ca_type,
        infos.len(),
        templates.len()
    );

    // The other interface, over TCP and over the named pipe.
    let passage = CertPassageClient::connect(&server, &credentials).await.expect("TCP");
    missing_request(&passage, client.authority()).await;
    let smb_client = smb::Client::connect((server.as_str(), 445), &server, smb::ClientConfig::default())
        .await
        .expect("SMB connect");
    let session = smb_client
        .authenticate(&smb::Credentials::new(user, password))
        .await
        .expect("SMB session");
    let ipc = session.tree_connect("IPC$").await.expect("IPC$");
    let binder = sspi_binder(
        BindConfig::new(vec![ICERT_PASSAGE]),
        &credentials,
        &format!("host/{server}"),
    )
    .unwrap();
    let rpc = RpcClient::connect_pipe(&ipc, PIPE, binder).await.expect("the pipe");
    missing_request(&CertPassageClient::new(rpc).unwrap(), client.authority()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn enroll() {
    let (Some((server, user, password)), Some(template)) = (lab(), env("IRONMSRPC_TEST_CA_TEMPLATE")) else {
        return;
    };
    let credentials = Credentials::new(user, password);
    let dcom = DcomClient::new(server.clone(), credentials.clone());
    let client = CertRequestClient::connect_by_server(&dcom)
        .await
        .expect("the class of the CA");
    let passage = CertPassageClient::connect(&server, &credentials).await.expect("TCP");
    for over_dcom in [false, true] {
        let key = PrivateKey::generate_rsa(2048).unwrap();
        let request = RequestBuilder::new(&template).unwrap().sign(&key).unwrap();
        let outcome = if over_dcom {
            client.submit(&request).await
        } else {
            passage.submit(client.authority(), &request).await
        };
        let Outcome::Issued(issued) = outcome.expect("an answer") else {
            panic!("not issued");
        };
        println!("request {} issued: revoke it", issued.request_id);
        assert!(!issued.chain.is_empty());
        let again = client.retrieve(issued.request_id).await.expect("the same certificate");
        assert!(matches!(again, Outcome::Issued(again) if again.certificate == issued.certificate));
    }
}
