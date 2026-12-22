//! A request whose future is dropped before its reply (a caller's timeout) leaves the connection unusable, so
//! that the next request cannot read the reply of the cancelled one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future as _;
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};

use ironwmi_server::compat::TokioIo;
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_winrm::wsman::Value;
use ironwmi_winrm::{AuthPackage, Credentials, NoKdc, Target, WinRmClient};
use tokio::net::TcpStream;

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_request_breaks_the_connection() {
    // The method does not answer until the test lets it, so the call is still waiting for its reply when it is
    // dropped, whatever the load on the machine.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = Arc::new(Mutex::new(held));
    let mut repository = Repository::new();
    repository.on_method(
        "root/cimv2",
        "Held",
        "Run",
        Box::new(move |_, _| {
            let held = Arc::clone(&held);
            tokio::task::block_in_place(|| {
                let _ = held.lock().unwrap().recv();
            });
            Ok(vec![("ReturnValue".into(), Value::Text("0".into()))])
        }),
    );
    let server = WinRmServer::start(ServerConfig::with_user("alice", "secret"), repository)
        .await
        .unwrap();
    let tcp = TokioIo(TcpStream::connect(server.address()).await.unwrap());
    let credentials = Credentials::new("alice".to_owned(), "secret".to_owned()).with_package(AuthPackage::Ntlm);
    let target = Target::http(&server.address().to_string());
    let mut client = WinRmClient::connect(tcp, &target, &credentials, "root\\cimv2", &mut NoKdc)
        .await
        .unwrap();
    assert!(client.is_usable());

    {
        let mut call = Box::pin(client.invoke("Held", &[], "Run", &[]));
        let poll = call.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert!(poll.is_pending(), "the reply cannot have come: the server holds it");
        // Dropped here, as by a caller's timeout.
    }
    assert!(
        !client.is_usable(),
        "the reply of the cancelled call is still on the connection"
    );
    release.send(()).unwrap();
    assert!(client.identify().await.is_err());
}
