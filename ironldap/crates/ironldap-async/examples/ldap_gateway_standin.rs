//! Runs a stand-in for Devolutions Gateway's `/jet/fwd/tcp` route, for clients outside this process: ironldap-web's
//! WebAssembly tests in Node.js. In front of the test server (`EXAMPLE\admin`, `P@ssw0rd`, NTLM), with its
//! `/jet/fwd/tls` route too (TLS to the test server's LDAPS port), or of the server given as `host:port`. Prints the
//! variables those tests read, one `NAME=value` per line, and serves for 600 seconds (or the number given after the
//! server).
//!
//! ```sh
//! cargo run -p ironldap-async --example ldap_gateway_standin                # the test server
//! cargo run -p ironldap-async --example ldap_gateway_standin -- dc.example.com:389
//! ```

#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::indexing_slicing)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::Write as _;
use std::time::Duration;

use common::server::{certificates, directory};
use common::{Route, start_gateway, start_gateway_on, tls_client_config};
use ironldap_server::{Server, ServerConfig};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let target = args.next().filter(|a| a.contains(':'));
    let seconds = args.next().and_then(|s| s.parse().ok()).unwrap_or(600);
    let (name, target) = match target {
        Some(target) => (
            if target.ends_with(":9389") {
                "IRONLDAP_WEB_TEST_LIVE_ADWS_URL"
            } else {
                "IRONLDAP_WEB_TEST_LIVE_URL"
            },
            tokio::net::lookup_host(target).await.unwrap().next().unwrap(),
        ),
        None => {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (ca, chain, key) = certificates();
            let server = Server::new(directory(), ServerConfig::default())
                .with_tls(chain, key, None)
                .unwrap();
            let ldaps = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ldaps_address = ldaps.local_addr().unwrap();
            let other = server.clone();
            let web_services = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let web_services_address = web_services.local_addr().unwrap();
            let adws = server.clone();
            tokio::spawn(async move { adws.listen_adws(web_services).await });
            let (gateway, _) = start_gateway(web_services_address, 1000).await;
            println!(
                "IRONLDAP_WEB_TEST_ADWS_URL=ws://{gateway}/jet/fwd/tcp/00000000-0000-0000-0000-000000000003?token=test"
            );
            tokio::spawn(async move { server.listen(listener).await });
            tokio::spawn(async move { other.listen_ldaps(ldaps).await });
            let (gateway, _) = start_gateway_on(ldaps_address, 1000, Route::Tls(tls_client_config(&ca))).await;
            // For StartTLS from the client: the test CA, and one that issued nothing here (base64 of their DER).
            let base64 = |der: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der);
            println!("IRONLDAP_WEB_TEST_CA={}", base64(&ca));
            println!("IRONLDAP_WEB_TEST_OTHER_CA={}", base64(&certificates().0));
            println!(
                "IRONLDAP_WEB_TEST_TLS_URL=ws://{gateway}/jet/fwd/tls/00000000-0000-0000-0000-000000000002?token=test"
            );
            ("IRONLDAP_WEB_TEST_URL", address)
        }
    };
    let (gateway, _) = start_gateway(target, 1000).await;
    println!("{name}=ws://{gateway}/jet/fwd/tcp/00000000-0000-0000-0000-000000000001?token=test");
    std::io::stdout().flush().unwrap();
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}
