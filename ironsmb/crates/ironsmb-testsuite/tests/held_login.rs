//! Logins with Windows' SSPI may wait, for a domain controller or for another login of the same account: with NTLM too. The
//! rest of the application goes on meanwhile.
//!
//! The connector logs when it makes a security context and after each step, on the thread that does it: a log that does
//! not return holds that thread up. A program has one log, so this is a program of its own.
#![cfg(windows)]
#![expect(clippy::expect_used, reason = "test code")]

use std::io;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

use ironsmb_server::{Server, ServerConfig, ServerHandle, Share, User};
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::{Client, ClientConfig, Credentials, DfsResolver, Session};

/// How long a step is held up when nobody lets it go on: only when it holds up the test itself.
const LIMIT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Hold {
    is_on: bool,
    /// The steps held up now.
    held: usize,
    /// How many of them may go on.
    released: usize,
    /// How many went on by themselves after [`LIMIT`]: they held up the test, which would have released them.
    alone: usize,
}

static HOLD: Mutex<Hold> = Mutex::new(Hold {
    is_on: false,
    held: 0,
    released: 0,
    alone: 0,
});
static CHANGED: Condvar = Condvar::new();

fn hold<T>(f: impl FnOnce(&mut Hold) -> T) -> T {
    let out = f(&mut HOLD.lock().unwrap_or_else(PoisonError::into_inner));
    CHANGED.notify_all();
    out
}

/// A log that holds up whoever writes it.
struct HoldingLog;

impl io::Write for HoldingLog {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        let mut hold = HOLD.lock().unwrap_or_else(PoisonError::into_inner);
        if hold.is_on && String::from_utf8_lossy(line).contains("SSPI") {
            hold.held += 1;
            hold = CHANGED
                .wait_timeout_while(hold, LIMIT, |hold| hold.released == 0)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            hold.held -= 1;
            if hold.released > 0 {
                hold.released -= 1;
            } else {
                hold.alone += 1;
            }
        }
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs `login` on this thread's runtime, holding up each of its steps until `other` had an answer on its connection.
async fn goes_on_during<T: Send + 'static>(
    other: &Session,
    name: &str,
    login: impl Future<Output = ironsmb_tokio::Result<T>> + Send + 'static,
) -> T {
    hold(|hold| hold.is_on = true);
    let login = tokio::spawn(login);
    let mut steps = 0;
    while !login.is_finished() {
        if hold(|hold| hold.held) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            continue;
        }
        other.client().echo().await.expect("echo");
        hold(|hold| hold.released = hold.held);
        steps += 1;
        while hold(|hold| hold.released) > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    let alone = hold(|hold| {
        hold.is_on = false;
        hold.alone
    });
    assert_eq!(alone, 0, "{name}: steps that held up the other connection");
    // The context, and the two steps of NTLM at least.
    assert!(steps >= 3, "{name}: {steps} steps were held up");
    login.await.expect("task").expect(name)
}

async fn client(server: &ServerHandle, config: ClientConfig) -> Client {
    let (client, served) = tokio::io::duplex(1 << 20);
    server.serve_stream(served, Some(server.local_addr()));
    Client::connect_stream(client, "localhost", config)
        .await
        .expect("connect")
}

/// One thread for everything: whatever blocks it stops the server too.
#[tokio::test]
async fn other_connections_go_on_during_a_login() {
    tracing_subscriber::fmt()
        .with_env_filter("ironsmb_connector=debug")
        .with_writer(|| HoldingLog)
        .init();
    let dir = tempfile::tempdir().expect("temporary directory");
    let config = ServerConfig::default()
        .with_user(User::new("alice", "Wonderland-2026"))
        .with_share(Share::new("data", dir.path()));
    let server = Server::bind("127.0.0.1:0", config).await.expect("bind").spawn();
    let address = server.local_addr();

    let mut credentials = Credentials::new("alice", "Wonderland-2026").with_package(SspiPackage::Ntlm);
    credentials.backend = SspiBackend::System;
    let config = ClientConfig {
        request_timeout: Some(Duration::from_secs(60)),
        ..ClientConfig::default()
    };
    let other = client(&server, config.clone()).await;
    let other = other.authenticate(&credentials).await.expect("log in");

    let first = client(&server, config.clone()).await;
    let session = goes_on_during(&other, "a login", {
        let credentials = credentials.clone();
        async move { first.authenticate(&credentials).await }
    })
    .await;
    goes_on_during(&other, "a reauthentication", {
        let session = session.clone();
        async move { session.reauthenticate().await }
    })
    .await;
    let channel = client(&server, config.clone()).await;
    goes_on_during(&other, "another channel", {
        let session = session.clone();
        async move { session.bind(&channel).await }
    })
    .await;
    let resolver = DfsResolver::new(credentials, config).with_address_resolver(move |_| address.to_string());
    let resolved = goes_on_during(&other, "a path", async move {
        resolver.resolve(r"\\localhost\data\x").await
    })
    .await;
    resolved.tree.session().client().echo().await.expect("echo");
}
