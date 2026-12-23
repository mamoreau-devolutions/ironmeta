//! The futures client against a real server, when configured through the environment (skipped otherwise):
//!
//! - `IRONSMB_TEST_SERVER` (`host` or `host:port`), `IRONSMB_TEST_SHARE`, `IRONSMB_TEST_USER`,
//!   `IRONSMB_TEST_PASSWORD`: NTLM, files and named pipes.
//! - `IRONSMB_TEST_KERBEROS_SERVER`, `IRONSMB_TEST_KERBEROS_USER` (`user@REALM`), `IRONSMB_TEST_KERBEROS_PASSWORD`,
//!   `IRONSMB_TEST_KERBEROS_SPN`, `IRONSMB_TEST_KERBEROS_SHARE`, `IRONSMB_TEST_KDC_PROXY` and
//!   `IRONSMB_TEST_KDC_PROXY_CA`: Kerberos through the KDC proxy, its requests awaited without blocking a thread.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::pattern;
use common::ws::Compat;
use ironsmb_async::connector::{SspiBackend, SspiPackage};
use ironsmb_async::{AsyncNetworkClient, Client, ClientConfig, Credentials, EncryptionMode, NoNetwork, Session};
use ironsmb_tokio::{KdcNetworkClient, KdcProxyOptions};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

async fn session(server: &str, credentials: &Credentials, network: &dyn AsyncNetworkClient) -> Session {
    let host = server.rsplit_once(':').map_or(server, |(host, _)| host);
    let address = if server.contains(':') {
        server.to_owned()
    } else {
        format!("{server}:445")
    };
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let config = ClientConfig {
        encryption: EncryptionMode::Required,
        ..ClientConfig::default()
    };
    let (client, driver) = Client::connect(Compat(stream), host, config).await.unwrap();
    tokio::spawn(driver);
    client.authenticate(credentials, network).await.unwrap()
}

async fn round_trip(session: &Session, share: &str, tag: &str) {
    let tree = session.tree_connect(share).await.unwrap();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = format!("ironsmb-async-{tag}-{nanos}");
    tree.create_directory(&dir).await.unwrap();
    let path = format!("{dir}\\data.bin");
    let data = pattern(3_000_000, 1);
    tree.write_file(&path, &data).await.unwrap();
    assert!(tree.read_file(&path).await.unwrap() == data);
    assert!(tree.list_directory(&dir).await.unwrap().len() == 1);
    let error = tree.remove_directory(&dir).await.unwrap_err();
    assert_eq!(error.status(), Some(ironsmb_async::pdu::NtStatus::DIRECTORY_NOT_EMPTY));
    tree.remove_file(&path).await.unwrap();
    tree.remove_directory(&dir).await.unwrap();
}

#[tokio::test]
async fn live_ntlm_files_and_pipes() {
    let Some(server) = var("IRONSMB_TEST_SERVER") else {
        return;
    };
    let mut credentials = Credentials::new(var("IRONSMB_TEST_USER").unwrap(), var("IRONSMB_TEST_PASSWORD").unwrap())
        .with_package(SspiPackage::Ntlm);
    credentials.backend = SspiBackend::Portable;
    let session = session(&server, &credentials, &NoNetwork).await;
    round_trip(&session, &var("IRONSMB_TEST_SHARE").unwrap(), "ntlm").await;

    // srvsvc: a DCE/RPC bind answered with a bind_ack, through transact and through the byte stream.
    let ipc = session.tree_connect("IPC$").await.unwrap();
    let pipe = ipc.open_pipe("srvsvc").await.unwrap();
    let reply = pipe.transact(&srvsvc_bind()).await.unwrap();
    assert_eq!(&reply[..3], &[5, 0, 12], "bind_ack");
    pipe.close().await.unwrap();
    {
        use futures_util::io::AsyncReadExt as _;
        let mut stream = ipc.open_pipe("srvsvc").await.unwrap();
        stream.write_all(&srvsvc_bind()).await.unwrap();
        let mut head = [0u8; 10];
        stream.read_exact(&mut head).await.unwrap();
        assert_eq!(&head[..3], &[5, 0, 12]);
        let len = usize::from(u16::from_le_bytes([head[8], head[9]]));
        let mut rest = vec![0; len - 10];
        stream.read_exact(&mut rest).await.unwrap();
        stream.close().await.unwrap();
    }

    // What is still open in a session that ended does not end the connection, nor its other session.
    let ending = session.client().authenticate(&credentials, &NoNetwork).await.unwrap();
    let tree = ending.tree_connect(&var("IRONSMB_TEST_SHARE").unwrap()).await.unwrap();
    let directory = tree
        .open("", &ironsmb_async::OpenOptions::new().read(true))
        .await
        .unwrap();
    ending.logoff().await.unwrap();
    drop(directory);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    session.tree_connect("IPC$").await.unwrap();
    session.logoff().await.unwrap();
}

#[tokio::test]
async fn live_kerberos_through_kdc_proxy() {
    let (Some(server), Some(proxy)) = (var("IRONSMB_TEST_KERBEROS_SERVER"), var("IRONSMB_TEST_KDC_PROXY")) else {
        return;
    };
    let ca = var("IRONSMB_TEST_KDC_PROXY_CA").unwrap();
    let ca = if ca.starts_with("-----BEGIN") {
        ca.into_bytes()
    } else {
        std::fs::read(ca).unwrap()
    };
    let mut credentials = Credentials::new(
        var("IRONSMB_TEST_KERBEROS_USER").unwrap(),
        var("IRONSMB_TEST_KERBEROS_PASSWORD").unwrap(),
    )
    .with_package(SspiPackage::Kerberos);
    credentials.backend = SspiBackend::Portable;
    credentials.kdc_url = Some(proxy);
    credentials.spn = var("IRONSMB_TEST_KERBEROS_SPN");
    let network = KdcNetworkClient::new(
        KdcProxyOptions::default()
            .with_ca_certificate(ca)
            .with_exclude_system_roots(true),
    );
    let session = session(&server, &credentials, &network).await;
    round_trip(&session, &var("IRONSMB_TEST_KERBEROS_SHARE").unwrap(), "kerberos").await;
    session.reauthenticate(&credentials, &network).await.unwrap();
    session.logoff().await.unwrap();
}

/// A DCE/RPC bind to srvsvc 3.0 with NDR.
fn srvsvc_bind() -> Vec<u8> {
    let srvsvc: [u8; 16] = [
        0xC8, 0x4F, 0x32, 0x4B, 0x70, 0x16, 0xD3, 0x01, 0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88,
    ];
    let ndr: [u8; 16] = [
        0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60,
    ];
    let mut pdu = vec![5, 0, 11, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
    pdu.extend_from_slice(&4280u16.to_le_bytes());
    pdu.extend_from_slice(&4280u16.to_le_bytes());
    pdu.extend_from_slice(&0u32.to_le_bytes());
    pdu.extend_from_slice(&[1, 0, 0, 0, 0, 0, 1, 0]);
    pdu.extend_from_slice(&srvsvc);
    pdu.extend_from_slice(&[3, 0, 0, 0]);
    pdu.extend_from_slice(&ndr);
    pdu.extend_from_slice(&[2, 0, 0, 0]);
    let len = u16::try_from(pdu.len()).unwrap();
    pdu[8..10].copy_from_slice(&len.to_le_bytes());
    pdu
}
