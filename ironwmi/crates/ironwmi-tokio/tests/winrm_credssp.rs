//! CredSSP over WinRM against ironwmi-server, with someone in between who alters the responses.

#![expect(clippy::panic, clippy::unwrap_used, reason = "test code")]

#[path = "common/loopback.rs"]
mod loopback;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ironwmi_server::{CredSspService, Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, WinRmClient, WinRmConnector};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::signature::SignatureAlgorithm;
use picky::x509::certificate::CertificateBuilder;
use picky::x509::date::UtcDate;
use picky::x509::name::DirectoryName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const NAMESPACE: &str = "root\\cimv2";

fn certificate() -> CredSspService {
    let key = PrivateKey::generate_ec(EcCurve::NistP256).unwrap();
    let certificate = CertificateBuilder::new()
        .validity(UtcDate::ymd(2020, 1, 1).unwrap(), UtcDate::ymd(2090, 1, 1).unwrap())
        .self_signed(DirectoryName::new_common_name("WSMan"), &key)
        .signature_hash_type(SignatureAlgorithm::Ecdsa(HashAlgorithm::SHA2_256))
        .build()
        .unwrap();
    CredSspService::new(vec![certificate.to_der().unwrap()], key.to_pkcs8().unwrap()).unwrap()
}

/// Relays connections to `server`; while `alters`, the last digit of the length of a sealed response changes.
async fn relay(server: std::net::SocketAddr, alters: Arc<AtomicBool>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let upstream = TcpStream::connect(server).await.unwrap();
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = upstream.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut client_read, &mut server_write).await });
            let alters = Arc::clone(&alters);
            tokio::spawn(async move {
                let mut buffer = vec![0; 1 << 16];
                while let Ok(count @ 1..) = server_read.read(&mut buffer).await {
                    let data = &mut buffer[..count];
                    let tag = b"charset=UTF-8;Length=";
                    if alters.load(Ordering::SeqCst)
                        && let Some(at) = data.windows(tag.len()).position(|w| w == tag)
                    {
                        let start = at + tag.len();
                        let digits = data[start..].iter().take_while(|b| b.is_ascii_digit()).count();
                        let last = &mut data[start + digits - 1];
                        *last = if *last == b'0' { b'1' } else { *last - 1 };
                    }
                    if client_write.write_all(data).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

/// NTLM does not prove the name of the server, and nobody verified its certificate: the password stays here.
#[tokio::test(flavor = "multi_thread")]
async fn ntlm_does_not_delegate_the_credentials_by_default() {
    let _limit = loopback::TimeLimit::start();
    let config = ServerConfig::with_user("alice", "s3cret!").with_credssp(certificate());
    let server = WinRmServer::start(config, Repository::new()).await.unwrap();
    let credentials = Credentials::new("alice".to_owned(), "s3cret!".to_owned());
    let Err(error) = WinRmClient::connect_credssp(&server.address().to_string(), credentials, NAMESPACE).await else {
        panic!("the server got the credentials after NTLM");
    };
    assert!(error.to_string().contains("NTLM is not allowed"), "{error}");
}

/// The length of a part is not protected: a response that does not have the one it says was altered.
#[tokio::test(flavor = "multi_thread")]
async fn an_altered_length_is_refused() {
    let _limit = loopback::TimeLimit::start();
    let mut repository = Repository::new();
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Process", "").with("Handle", Value::Text("4".into())),
    );
    // Of several parts: those after the altered one are not read either.
    repository.add(
        NAMESPACE,
        Instance::new("Win32_Process", "")
            .with("Handle", Value::Text("8".into()))
            .with("Name", Value::Text("x".repeat(40_000))),
    );
    let config = ServerConfig::with_user("alice", "s3cret!").with_credssp(certificate());
    let server = WinRmServer::start(config, repository).await.unwrap();
    let alters = Arc::new(AtomicBool::new(false));
    let address = relay(server.address(), Arc::clone(&alters)).await;
    let credentials = Credentials::new("alice".to_owned(), "s3cret!".to_owned());
    let mut client = WinRmConnector::credssp(&address.to_string(), credentials)
        .allow_ntlm_delegation()
        .connect(NAMESPACE)
        .await
        .unwrap();
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
    alters.store(true, Ordering::SeqCst);
    let error = client.query("SELECT * FROM Win32_Process").await.unwrap_err();
    assert!(error.to_string().contains("length"), "{error}");
    // It connects again.
    alters.store(false, Ordering::SeqCst);
    assert_eq!(client.query("SELECT * FROM Win32_Process").await.unwrap().len(), 2);
}

/// The domain of an account may be left out, but it is not another one.
#[tokio::test(flavor = "multi_thread")]
async fn accounts_with_and_without_a_domain() {
    let _limit = loopback::TimeLimit::start();
    let config = ServerConfig::with_user("alice", "s3cret!").with_credssp(certificate());
    let server = WinRmServer::start(config, Repository::new()).await.unwrap();
    for (user, may) in [
        ("alice", true),
        ("TEST\\alice", true),
        ("OTHER\\alice", false),
        ("nobody", false),
        ("TEST\\nobody", false),
    ] {
        let client = WinRmConnector::credssp(&server.address().to_string(), Credentials::new(user, "s3cret!"))
            .allow_ntlm_delegation()
            .connect(NAMESPACE)
            .await;
        assert_eq!(client.is_ok(), may, "{user}: {:?}", client.err());
    }
}
