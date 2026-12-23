//! Many logins at once with Windows' own SSPI, against this server, which checks the passwords. No network.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::{Arc, Barrier};
use std::thread;

use ironmsrpc_connector::{AuthPackage, Credentials, KdcClient, SecurityUse, SspiBackend, security_provider};
use ironmsrpc_pdu::AuthType;
use ironmsrpc_server::{Authenticator as _, SspiAuthenticator, User};

const THREADS: usize = 16;
const LOGINS: usize = 40;

fn log_in(authenticator: &SspiAuthenticator, password: &str) -> Result<(), String> {
    let credentials = Credentials::new("EXAMPLE\\alice", password)
        .with_package(AuthPackage::Ntlm)
        .with_backend(SspiBackend::System);
    let mut client = security_provider(&credentials, "host/testserver", Arc::new(KdcClient), SecurityUse::Rpc)
        .map_err(|e| format!("credentials: {e}"))?;
    let mut server = authenticator.acceptor(AuthType::WINNT).unwrap();
    let negotiate = client.step(None).map_err(|e| format!("first step: {e}"))?;
    let challenge = server.accept(&negotiate.token).map_err(|e| format!("negotiate: {e}"))?;
    let authenticate = client
        .step(Some(&challenge.token))
        .map_err(|e| format!("second step: {e}"))?;
    let end = server
        .accept(&authenticate.token)
        .map_err(|e| format!("authenticate: {e}"))?;
    if end.complete {
        Ok(())
    } else {
        Err(String::from("incomplete"))
    }
}

/// Logs one user in on many threads at once, each with its own of the passwords; what failed.
fn many(passwords: &[&str]) -> Vec<String> {
    let servers: Vec<_> = passwords
        .iter()
        .map(|p| SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", *p)]))
        .collect();
    let start = Barrier::new(THREADS);
    thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|i| {
                let (server, password, start) = (&servers[i % servers.len()], passwords[i % passwords.len()], &start);
                scope.spawn(move || {
                    start.wait();
                    (0..LOGINS)
                        .filter_map(|_| log_in(server, password).err())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        threads.into_iter().flat_map(|t| t.join().unwrap()).collect()
    })
}

#[test]
fn one_account_logs_in_many_times_at_once() {
    let failures = many(&["Passw0rd!"]);
    assert!(failures.is_empty(), "{} failed: {failures:#?}", failures.len());
}

#[test]
fn one_account_logs_in_with_several_passwords_at_once() {
    let failures = many(&["Passw0rd!", "another one", "a third"]);
    assert!(failures.is_empty(), "{} failed: {failures:#?}", failures.len());
}
