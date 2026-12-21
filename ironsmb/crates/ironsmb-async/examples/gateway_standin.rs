//! Runs the test server behind a stand-in for Devolutions Gateway's `/jet/fwd/tcp`, for clients outside this
//! process: ironsmb-web's WebAssembly tests in Node.js. Prints the variables those tests read, one `NAME=value` per
//! line, and serves for the number of seconds given (default 600).
//!
//! ```sh
//! cargo run -p ironsmb-async --example gateway_standin
//! ```
//!
//! The server knows the user `alice` (`Wonderland-2026`, NTLM), serves the share `data` from a temporary directory
//! and an `echo` named pipe. With `IRONSMB_TEST_SERVER` (`host` or `host:port`, port 445 by default), a second
//! stand-in forwards to that server instead, for live tests (`IRONSMB_WEB_TEST_LIVE_FWD`).

#![allow(clippy::unwrap_used, clippy::print_stdout)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::Write as _;
use std::time::Duration;

use common::ws::start_gateway;

#[tokio::main]
async fn main() {
    let seconds = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(600);
    let fixture = common::Fixture::start().await;
    let (fwd, _) = start_gateway(fixture.addr(), 16 * 1024).await;
    println!("IRONSMB_WEB_TEST_FWD=ws://{fwd}/jet/fwd/tcp/00000000-0000-0000-0000-000000000001?token=test");
    if let Some(server) = std::env::var("IRONSMB_TEST_SERVER").ok().filter(|v| !v.is_empty()) {
        let target = if server.contains(':') {
            server
        } else {
            format!("{server}:445")
        };
        let target = tokio::net::lookup_host(&target).await.unwrap().next().unwrap();
        let (live, _) = start_gateway(target, 16 * 1024).await;
        println!("IRONSMB_WEB_TEST_LIVE_FWD=ws://{live}/jet/fwd/tcp/00000000-0000-0000-0000-000000000002?token=test");
    }
    std::io::stdout().flush().unwrap();
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    fixture.shutdown().await;
}
