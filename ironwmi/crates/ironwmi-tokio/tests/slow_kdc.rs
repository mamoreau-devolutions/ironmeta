//! A KDC that does not answer: it holds neither the runtime's thread nor the caller's time limit.

#![cfg(feature = "winrm")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "common/loopback.rs"]
mod loopback;

use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

use ironwmi_tokio::{AuthPackage, Credentials, HttpProxy, UpstreamStream, WinRmClient, WinRmConnector};

/// Longer than any login of a test may take.
const PATIENCE: Duration = Duration::from_secs(20);

/// A KDC that takes a connection and says nothing until the sender is used or dropped, or for [`PATIENCE`]. The receiver gets a
/// message when somebody asks.
fn kdc() -> (Credentials, mpsc::Sender<()>, tokio::sync::oneshot::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (release, released) = mpsc::channel();
    let (asked, is_asked) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let connection = listener.accept();
        let _ = asked.send(());
        let _ = released.recv_timeout(PATIENCE);
        drop(connection);
    });
    let credentials = Credentials::new("alice@EXAMPLE.COM", "s3cret!")
        .with_package(AuthPackage::Kerberos)
        .with_kdc_url(format!("tcp://127.0.0.1:{port}"));
    (credentials, release, is_asked)
}

/// On the only thread of the runtime: the KDC is asked while the login goes on, and then the caller gives up.
async fn gives_up(
    login: impl Future<Output = ironwmi_tokio::Result<WinRmClient>>,
    kdc: mpsc::Sender<()>,
    is_asked: tokio::sync::oneshot::Receiver<()>,
) {
    let mut login = Box::pin(login);
    tokio::select! {
        result = &mut login => panic!("it ended: {:?}", result.err()),
        asked = is_asked => asked.unwrap(),
    }
    let result = tokio::time::timeout(Duration::from_millis(200), login).await;
    assert!(result.is_err(), "it ended before the KDC answered");
    // The KDC still waits: nothing else let go of the thread. This ends it, and with it the step.
    kdc.send(()).expect("the login held the thread");
}

#[tokio::test]
async fn a_server() {
    let _limit = loopback::TimeLimit::start();
    let (credentials, kdc, is_asked) = kdc();
    let (stream, _server) = tokio::io::duplex(4096);
    let login = WinRmConnector::http("server", credentials).connect_over(UpstreamStream::plain(stream), "root\\cimv2");
    gives_up(login, kdc, is_asked).await;
}

#[tokio::test]
async fn an_http_proxy() {
    let _limit = loopback::TimeLimit::start();
    let (credentials, kdc, is_asked) = kdc();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = HttpProxy::new(&listener.local_addr().unwrap().to_string()).with_credentials(credentials);
    let connector = WinRmConnector::http("server", Credentials::new("bob", "p")).with_http_proxy(proxy);
    gives_up(connector.connect("root\\cimv2"), kdc, is_asked).await;
}
