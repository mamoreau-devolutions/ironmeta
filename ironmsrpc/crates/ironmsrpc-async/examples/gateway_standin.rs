//! Runs the test server behind stand-ins for Devolutions Gateway's `/jet/fwd/tcp` and `/jet/jmux`, for clients
//! outside this process: ironmsrpc-web's WebAssembly tests in Node.js. Prints the variables those tests read, one
//! `NAME=value` per line, and serves for the number of seconds given (default 600).
//!
//! ```sh
//! cargo run -p ironmsrpc-async --example gateway_standin
//! ```
//!
//! The server knows the user `EXAMPLE\alice` (`Passw0rd!`, NTLM) and an echo interface,
//! `12345678-9abc-def0-0102-030405060708` version 1.0 (opnum 0 returns its stub, opnum 1 the client's name), whose
//! port its endpoint mapper names. RPC over HTTP is on a second port. With `IRONMSRPC_TEST_SERVICE_SPN`,
//! `IRONMSRPC_TEST_SERVICE_ACCOUNT` (`account@REALM`) and `IRONMSRPC_TEST_SERVICE_PASSWORD` it accepts Kerberos
//! tickets for that SPN too. The JMUX stand-in opens channels to `127.0.0.1`, and to `IRONMSRPC_TEST_SERVER` when
//! it is set.

#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::indexing_slicing)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use common::jmux_server::start_jmux_server_allowing;
use common::start_gateway;
use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::{SyntaxId, status};
use ironmsrpc_server::epm::{Endpoint, EndpointMapper};
use ironmsrpc_server::{
    CallInfo, ConnectionConfig, KerberosService, Server, Service, Services, SspiAuthenticator, User,
};
use tokio::net::TcpListener;

const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);

struct Echo;

impl Service for Echo {
    fn interface(&self) -> SyntaxId {
        ECHO
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match opnum {
            0 => Ok(stub.to_vec()),
            1 => Ok(call.client.unwrap_or_default().as_bytes().to_vec()),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

fn config() -> ConnectionConfig {
    let mut authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    if let (Some(spn), Some(account), Some(password)) = (
        var("IRONMSRPC_TEST_SERVICE_SPN"),
        var("IRONMSRPC_TEST_SERVICE_ACCOUNT"),
        var("IRONMSRPC_TEST_SERVICE_PASSWORD"),
    ) {
        let (account, realm) = account
            .split_once('@')
            .expect("IRONMSRPC_TEST_SERVICE_ACCOUNT is account@REALM");
        let service = KerberosService::with_password(&spn, realm, account, &password).unwrap();
        authenticator = authenticator.with_kerberos(service);
    }
    ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator))
}

#[tokio::main]
async fn main() {
    let seconds = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(600);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let mapper = EndpointMapper::new().with_endpoint(ECHO, Endpoint::Tcp(Ipv4Addr::LOCALHOST, server.port()));
    let tcp = Server::new(Services::new(vec![Arc::new(mapper), Arc::new(Echo)]), config());
    tokio::spawn(async move { tcp.serve_tcp(listener).await });
    let (http, _task) = Server::new(Services::new(vec![Arc::new(Echo)]), config())
        .spawn_local_http()
        .await
        .unwrap();
    let (fwd, _) = start_gateway(server, 1000).await;
    // The JMUX stand-in also reaches IRONMSRPC_TEST_SERVER when it is set, for DCOM against a real server.
    let (jmux, _) =
        start_jmux_server_allowing(std::env::var("IRONMSRPC_TEST_SERVER").ok().filter(|v| !v.is_empty())).await;
    let (jmux_gateway, _) = start_gateway(jmux, 1000).await;
    println!("IRONMSRPC_WEB_TEST_FWD=ws://{fwd}/jet/fwd/tcp/00000000-0000-0000-0000-000000000001?token=test");
    println!("IRONMSRPC_WEB_TEST_JMUX=ws://{jmux_gateway}/jet/jmux?token=test");
    println!("IRONMSRPC_WEB_TEST_SERVER=tcp://127.0.0.1:{}", server.port());
    println!("IRONMSRPC_WEB_TEST_HTTP=tcp://127.0.0.1:{}", http.port());
    std::io::stdout().flush().unwrap();
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}
