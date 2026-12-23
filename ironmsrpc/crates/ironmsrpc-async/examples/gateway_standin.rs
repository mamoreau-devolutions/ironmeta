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
//!
//! A DCOM test server answers as host `dcomtest` on every port through JMUX (resolver and exporter): class
//! `add00001-0000-0000-c000-000000000046` has `IAdder` (`add00002-...`, opnum 3: `Add(a, b, [out] sum)`).
//!
//! An SMB server (ironsmb-server, user `EXAMPLE\alice`, `Passw0rd!`) serves the echo interface behind its named pipe
//! `echorpc`, through `/jet/fwd/tcp` and through JMUX at `127.0.0.1`.

#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::indexing_slicing)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use common::jmux_server::start_jmux_server_routing;
use common::start_gateway;
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::{SyntaxId, status};
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer};
use ironmsrpc_server::epm::{Endpoint, EndpointMapper};
use ironmsrpc_server::{
    CallInfo, ConnectionConfig, KerberosService, PipeEndpoint, PipeServer, Server, Service, Services,
    SspiAuthenticator, User,
};
use ironsmb_server::{PipeFactory, PipeHandler};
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

const CLSID_ADDER: Uuid = Uuid::new(0xADD0_0001, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
const IID_IADDER: Uuid = Uuid::new(0xADD0_0002, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
/// The name the JMUX stand-in routes to the DCOM test server.
const DCOM_HOST: &str = "dcomtest";

struct Adder;

impl ComObject for Adder {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if (iid, opnum) != (IID_IADDER, 3) {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let a: u32 = params.read_value().map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        let b: u32 = params.read_value().map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        results
            .write_value(&a.wrapping_add(b))
            .map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        results.write_value(&0u32).map_err(|_| status::RPC_X_BAD_STUB_DATA)
    }
}

/// ironmsrpc-server's pipe endpoint as ironsmb-server's pipe handler.
struct RpcPipe(PipeServer);

impl PipeHandler for RpcPipe {
    fn write(&mut self, data: &[u8]) {
        self.0.write(data);
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.0.next_message()
    }
}

/// The users of the stand-in's servers: alice by NTLM, and `IRONMSRPC_TEST_USER` by Kerberos when the service account is
/// given.
fn authenticator() -> Arc<SspiAuthenticator> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let mut users = vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    if let Some(user) = var("IRONMSRPC_TEST_USER") {
        let user = user.rsplit('\\').next().unwrap_or(&user);
        users.push(User::new(user.split('@').next().unwrap_or(user), "", "not used"));
    }
    let mut authenticator = SspiAuthenticator::new("TESTSERVER", users);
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
    Arc::new(authenticator)
}

fn config() -> ConnectionConfig {
    ConnectionConfig::new(Vec::new()).with_authenticator(authenticator())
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
    let dcom = DcomServer::new(vec![ComClass::new(CLSID_ADDER, vec![IID_IADDER], || Arc::new(Adder))]);
    let (dcom_server, _task) = Server::new(Services::new(dcom.services()), config())
        .spawn_local()
        .await
        .unwrap();
    dcom.set_endpoint(DCOM_HOST, dcom_server.port());
    // An RPC proxy (as IIS's /rpc/rpcproxy.dll) in front of the echo server, authenticating with the same users.
    let (rpc_proxy, _task) = Server::new(Services::new(vec![Arc::new(Echo)]), config())
        .spawn_local_rpc_proxy(ironmsrpc_tokio::http::RpcProxyChannels::with_authenticator(
            authenticator(),
        ))
        .await
        .unwrap();
    // The JMUX stand-in also reaches IRONMSRPC_TEST_SERVER and IRONMSRPC_TEST_RPC_PROXY when they are set, for DCOM
    // and RPC over HTTP against real servers.
    let real_hosts: Vec<String> = ["IRONMSRPC_TEST_SERVER", "IRONMSRPC_TEST_RPC_PROXY"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()))
        .collect();
    let (jmux, _) = start_jmux_server_routing(
        Some(real_hosts.join(",")).filter(|hosts| !hosts.is_empty()),
        Some((DCOM_HOST.to_owned(), dcom_server)),
    )
    .await;
    let (jmux_gateway, _) = start_gateway(jmux, 1000).await;
    let endpoint = PipeEndpoint::new(Services::new(vec![Arc::new(Echo)]), config());
    let factory: PipeFactory = Arc::new(move || Box::new(RpcPipe(endpoint.open())));
    let smb_config = ironsmb_server::ServerConfig::default()
        .with_user(ironsmb_server::User::new("alice", "Passw0rd!").with_domain("EXAMPLE"))
        .with_pipe("echorpc", factory);
    let smb = ironsmb_server::Server::bind("127.0.0.1:0", smb_config)
        .await
        .unwrap()
        .spawn();
    let (smb_fwd, _) = start_gateway(smb.local_addr(), 1000).await;
    println!("IRONMSRPC_WEB_TEST_FWD=ws://{fwd}/jet/fwd/tcp/00000000-0000-0000-0000-000000000001?token=test");
    println!("IRONMSRPC_WEB_TEST_JMUX=ws://{jmux_gateway}/jet/jmux?token=test");
    println!("IRONMSRPC_WEB_TEST_SERVER=tcp://127.0.0.1:{}", server.port());
    println!("IRONMSRPC_WEB_TEST_HTTP=tcp://127.0.0.1:{}", http.port());
    println!("IRONMSRPC_WEB_TEST_RPC_PROXY=tcp://127.0.0.1:{}", rpc_proxy.port());
    println!("IRONMSRPC_WEB_TEST_DCOM={DCOM_HOST}");
    println!("IRONMSRPC_WEB_TEST_SMB_FWD=ws://{smb_fwd}/jet/fwd/tcp/00000000-0000-0000-0000-000000000445?token=test");
    println!("IRONMSRPC_WEB_TEST_SMB=tcp://{}", smb.local_addr());
    std::io::stdout().flush().unwrap();
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}
