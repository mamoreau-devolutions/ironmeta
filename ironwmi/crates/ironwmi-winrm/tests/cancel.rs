//! A request whose future is dropped before its reply (a caller's timeout) leaves the connection unusable, so
//! that the next request cannot read the reply of the cancelled one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwmi_server::compat::TokioIo;
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_winrm::wsman::Value;
use ironwmi_winrm::{AuthPackage, Credentials, NoKdc, Target, WinRmClient};
use tokio::net::TcpStream;

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_request_breaks_the_connection() {
    let mut repository = Repository::new();
    repository.on_method(
        "root/cimv2",
        "Slow",
        "Run",
        Box::new(|_, _| {
            // Off the runtime's worker, so that the client's timeout can fire meanwhile.
            tokio::task::block_in_place(|| std::thread::sleep(std::time::Duration::from_millis(500)));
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

    let cancelled = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        client.invoke("Slow", &[], "Run", &[]),
    )
    .await;
    assert!(cancelled.is_err(), "the call outlives the timeout: {cancelled:?}");
    assert!(
        !client.is_usable(),
        "the reply of the cancelled call is still on the connection"
    );
    assert!(client.identify().await.is_err());
}
