//! Windows' own SSPI, with an account and its password (`current_user` has the tests of the current user).

use ironsmb_server::{Dialect, User};
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::{ClientConfig, Credentials, EncryptionMode, Error};

use crate::common::{Fixture, PASSWORD, SHARE, USER, pattern};

fn account(user: &str, password: &str, package: SspiPackage) -> Credentials {
    Credentials {
        backend: SspiBackend::System,
        ..Credentials::new(user, password).with_package(package)
    }
}

/// Signatures and encryption have their keys from the session key of Windows, on each channel, also after the session
/// authenticated again.
#[tokio::test]
async fn an_account_logs_in() {
    let fixture = Fixture::start().await;
    for package in [SspiPackage::Ntlm, SspiPackage::Negotiate] {
        for dialect in Dialect::ALL {
            for encryption in [EncryptionMode::Disabled, EncryptionMode::Required] {
                let is_encrypted = encryption == EncryptionMode::Required;
                if is_encrypted && dialect < Dialect::SMB_3_0 {
                    continue;
                }
                let config = ClientConfig {
                    encryption,
                    ..ClientConfig::default().with_dialect_range(dialect, dialect)
                };
                let name = format!("{package:?}, {dialect:?}, {encryption:?}");
                let client = fixture.client(config).await;
                let session = client
                    .authenticate(&account(USER, PASSWORD, package))
                    .await
                    .unwrap_or_else(|error| panic!("{name}: {error}"));
                assert_eq!(session.is_encrypted(), is_encrypted, "{name}");
                if client.connection_info().supports_multichannel() {
                    session.add_channel(fixture.addr()).await.expect("add a channel");
                }
                let tree = session.tree_connect(SHARE).await.expect("tree connect");
                let data = pattern(100_000, 7);
                tree.write_file("file.bin", &data).await.expect("write");
                session.reauthenticate().await.expect("reauthenticate");
                fixture.expire_sessions();
                for _ in 0..2 {
                    assert!(tree.read_file("file.bin").await.expect("read") == data, "{name}");
                }
                assert_eq!(session.reauthentications(), 2, "{name}");
                session.logoff().await.expect("logoff");
            }
        }
    }
}

/// The credentials of one account in several packages, and of others, at the same time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accounts_log_in_at_the_same_time() {
    let fixture = Fixture::with_config(|config| config.with_user(User::new("bob", "Builder-2026"))).await;
    let mut logins = tokio::task::JoinSet::new();
    for i in 0..48 {
        let package = [SspiPackage::Ntlm, SspiPackage::Negotiate][i % 2];
        let (user, password) = [(USER, PASSWORD), ("bob", "Builder-2026")][i / 2 % 2];
        let password = if i % 5 == 4 { "not the password" } else { password };
        let client = fixture.client(ClientConfig::default()).await;
        logins.spawn(async move { (i, client.authenticate(&account(user, password, package)).await) });
    }
    while let Some(login) = logins.join_next().await {
        match login.expect("login") {
            (i, Ok(_)) => assert_ne!(i % 5, 4, "login {i}"),
            (i, Err(Error::Connector(error))) if error.is_logon_failure() => assert_eq!(i % 5, 4, "login {i}"),
            (i, Err(error)) => panic!("login {i}: {error}"),
        }
    }
}

#[tokio::test]
async fn it_takes_no_kdc_url() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    let mut credentials = account(USER, PASSWORD, SspiPackage::Negotiate);
    credentials.kdc_url = Some("https://gw.example.com/KdcProxy".to_owned());
    let error = client
        .authenticate(&credentials)
        .await
        .expect_err("a KDC URL")
        .to_string();
    assert!(error.contains("finds the KDC by itself"), "{error}");
    credentials.kdc_url = None;
    client.authenticate(&credentials).await.expect("authenticate");
}
