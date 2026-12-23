//! The choice between sspi-rs and Windows' own SSPI for `gssapi-with-mic`.
//!
//! The login through Windows is live, to a real OpenSSH server: skipped unless `IRONSSH_TEST_SERVER`, `RDP_USERNAME`
//! (`DOMAIN\user`), `RDP_PASSWORD`, `IRONSSH_TEST_KERBEROS_HOST` and `IRONSSH_TEST_KERBEROS_REALM` (the DNS name of the
//! domain) are set.

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

mod common;

use common::Compat;
use common::server::USER;
use ironssh_async::{
    AuthMethodKind, Config, Credentials, HostKeyPolicy, KerberosSettings, NoNetwork, SspiBackend, connect,
};
use ironssh_connector::{ConnectorError, KerberosAcceptorSettings, ServerConnector};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn config(user: &str, settings: KerberosSettings) -> Config {
    let credentials = Credentials {
        password: None,
        ..Credentials::password(user, "")
    };
    let mut config = Config::new(credentials, HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::GssapiWithMic];
    config.kerberos = Some(settings);
    config
}

/// The other library does not take over.
#[tokio::test]
async fn a_library_that_cannot_says_so() {
    let (client_end, mut stream) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let mut config = common::server::config();
        config.kerberos = Some(KerberosAcceptorSettings::new("ssh.example.test", vec![1; 32].into()));
        let mut server = ServerConnector::new(config).unwrap();
        let mut buf = vec![0; 64 * 1024];
        while stream.write_all(&server.take_output()).await.is_ok() {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => match server.receive(&buf[..n]) {
                    Err(ConnectorError::Disconnected { .. }) => return,
                    result => result.unwrap(),
                },
            }
        }
    });
    let settings = KerberosSettings {
        backend: SspiBackend::System,
        kdc_url: Some("https://kdc.example.test/KdcProxy".to_owned()),
        ..KerberosSettings::new("alice@EXAMPLE.TEST", "password".to_owned(), "ssh.example.test")
    };
    let Err(error) = connect(Compat(client_end), config(USER, settings), &NoNetwork).await else {
        panic!("logged in");
    };
    let reason = if cfg!(windows) {
        "finds the KDC itself"
    } else {
        "only Windows has its SSPI"
    };
    assert!(error.to_string().contains(reason), "{error}");
}

/// Windows blocks, and this runtime has one thread, which has other work.
#[cfg(windows)]
#[tokio::test]
async fn windows_does_not_block_the_runtime() {
    use std::time::Duration;

    let env = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(server), Some(username), Some(password), Some(host), Some(realm)) = (
        env("IRONSSH_TEST_SERVER"),
        env("RDP_USERNAME"),
        env("RDP_PASSWORD"),
        env("IRONSSH_TEST_KERBEROS_HOST"),
        env("IRONSSH_TEST_KERBEROS_REALM"),
    ) else {
        return;
    };
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let account = username.rsplit_once('\\').map_or(username.as_str(), |(_, user)| user);
    let settings = KerberosSettings {
        backend: SspiBackend::System,
        ..KerberosSettings::new(format!("{account}@{realm}"), password, host)
    };
    let stream = tokio::net::TcpStream::connect(server).await.unwrap();
    let login = connect(Compat(stream), config(&username, settings), &NoNetwork);
    tokio::pin!(login);
    let mut ticks = 0;
    let (client, connection) = loop {
        tokio::select! {
            result = &mut login => break result.unwrap(),
            () = tokio::time::sleep(Duration::from_millis(1)) => ticks += 1,
        }
    };
    assert!(ticks > 0);
    let connection = tokio::spawn(connection.run());
    let output = client.exec("whoami").await.unwrap();
    let name = String::from_utf8_lossy(&output.stdout).to_lowercase();
    assert!(name.contains(&account.to_lowercase()), "another user");
    client.disconnect().await.unwrap();
    connection.await.unwrap().unwrap();
}
