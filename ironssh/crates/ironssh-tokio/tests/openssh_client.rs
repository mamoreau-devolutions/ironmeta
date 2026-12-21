//! The real OpenSSH client against the test server, for what the lab server cannot check (its OpenSSH may
//! be older than the client's methods).
//!
//! Skipped unless `IRONSSH_TEST_OPENSSH` names an `ssh` executable (OpenSSH 9.9 or later for
//! `mlkem768x25519-sha256`). It logs in with a key written to a scratch directory, runs one command per
//! case and checks its output.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

mod common;

use std::path::PathBuf;
use std::process::Command;

use ironssh_connector::ServerConfig;

/// Serves the test server on a local port, each connection bridged to the in-memory harness.
async fn listen(config: ServerConfig) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (mut ours, theirs) = tokio::io::duplex(256 * 1024);
            tokio::spawn(common::serve(theirs, config.clone()));
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut ours).await;
            });
        }
    });
    port
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `ssh` with `options` against a new test server and returns its standard output, after checking that
/// it succeeded.
async fn run_ssh(ssh: &str, options: &[&str], command: &str) -> String {
    let key = picky::ssh::SshPrivateKey::generate_ed25519(None, None).unwrap();
    let user_key = ironssh_connector::UserKey::from_picky(key.clone()).unwrap();
    let port = listen(common::server_config(&[&user_key])).await;

    let dir = Scratch(std::env::temp_dir().join(format!("ironssh-openssh-{}-{port}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let key_path = dir.0.join("id_ed25519");
    std::fs::write(&key_path, key.to_string().unwrap()).unwrap();
    // OpenSSH refuses a private key others can read.
    let _ = Command::new("chmod").arg("600").arg(&key_path).status();

    let ssh = ssh.to_owned();
    let mut args: Vec<String> = [
        "-F",
        "none",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-p",
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect();
    args.push(port.to_string());
    args.push("-i".to_owned());
    args.push(key_path.to_string_lossy().into_owned());
    for option in options {
        args.push("-o".to_owned());
        args.push((*option).to_owned());
    }
    args.push("user@127.0.0.1".to_owned());
    args.push(command.to_owned());
    let output = tokio::task::spawn_blocking(move || Command::new(ssh).args(args).output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "ssh {options:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// The post-quantum hybrid key exchange, our server against OpenSSH's client.
#[tokio::test]
async fn mlkem768x25519_with_openssh() {
    let Ok(ssh) = std::env::var("IRONSSH_TEST_OPENSSH") else {
        return;
    };
    let output = run_ssh(&ssh, &["KexAlgorithms=mlkem768x25519-sha256"], "echo post-quantum").await;
    assert_eq!(output, "post-quantum\n");
}

/// Every key exchange method the client offers, each alone, served to OpenSSH's client.
#[tokio::test]
async fn every_key_exchange_with_openssh() {
    let Ok(ssh) = std::env::var("IRONSSH_TEST_OPENSSH") else {
        return;
    };
    let methods = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("u", "p"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    )
    .algorithms
    .kex;
    for kex in methods {
        let option = format!("KexAlgorithms={kex}");
        let output = run_ssh(&ssh, &[&option], "echo ok").await;
        assert_eq!(output, "ok\n", "{kex}");
    }
}

/// `zlib@openssh.com` with OpenSSH's client (`Compression yes`), through a transfer large enough to span
/// many packets of one zlib stream.
#[tokio::test]
async fn compression_with_openssh() {
    let Ok(ssh) = std::env::var("IRONSSH_TEST_OPENSSH") else {
        return;
    };
    let output = run_ssh(&ssh, &["Compression=yes"], "flood 1048576").await;
    assert_eq!(output.len(), 1 << 20);
}
