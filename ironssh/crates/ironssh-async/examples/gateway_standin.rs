//! Serves the SSH test server behind the in-process `/jet/fwd/tcp` stand-in, for clients in other processes
//! (the WebAssembly build of ironssh-web in Node.js), and prints the variables its tests read:
//!
//! ```sh
//! cargo run -p ironssh-async --example gateway_standin   # IRONSSH_WEB_TEST_FWD=ws://127.0.0.1:.../jet/fwd/tcp/...
//! ```
//!
//! It runs until stopped. `IRONSSH_STANDIN_KEX` (comma-separated) restricts the key exchange methods, to test
//! the client against a server without ML-KEM, or without any post-quantum method.

#![allow(clippy::unwrap_used, reason = "a test tool")]

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::Write as _;

#[tokio::main]
async fn main() {
    let server = common::server::start_server().await;
    let (gateway, _stats) = common::start_gateway(server, 4096).await;
    let mut stdout = std::io::stdout();
    writeln!(
        stdout,
        "IRONSSH_WEB_TEST_FWD=ws://{gateway}/jet/fwd/tcp/00000000-0000-0000-0000-000000000022?token=test"
    )
    .unwrap();
    writeln!(stdout, "IRONSSH_WEB_TEST_USER={}", common::server::USER).unwrap();
    writeln!(stdout, "IRONSSH_WEB_TEST_PASSWORD={}", common::server::PASSWORD).unwrap();
    let kex = common::server::config().algorithms.kex;
    writeln!(stdout, "IRONSSH_WEB_TEST_KEX={}", kex[0]).unwrap();
    stdout.flush().unwrap();
    std::future::pending::<()>().await;
}
