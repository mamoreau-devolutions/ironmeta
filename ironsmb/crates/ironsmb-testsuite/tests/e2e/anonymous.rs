//! Logins without an account: nobody, and guests.

use std::sync::atomic::Ordering;

use ironsmb_server::{ServerConfig, Share};
use ironsmb_tokio::pdu::{Dialect, HEADER_SIZE, NtStatus, SessionFlags};
use ironsmb_tokio::{Client, ClientConfig, Credentials, EncryptionMode, Error, Session};

use crate::common::{Fixture, PASSWORD, SHARE, USER, credentials, credentials_for, patient};
use crate::forger::altering_relay;

fn open_to_all(config: ServerConfig) -> ServerConfig {
    ServerConfig {
        allow_anonymous: true,
        unknown_users_are_guests: true,
        ..config
    }
}

fn dialect(dialect: Dialect) -> ClientConfig {
    ClientConfig::default().with_dialect_range(dialect, dialect)
}

async fn use_session(session: &Session) {
    let shares = session.list_shares().await.expect("shares");
    assert!(shares.iter().any(|share| share.name == SHARE));
    let tree = session.tree_connect(SHARE).await.expect("tree connect");
    tree.write_file("a.txt", b"some text").await.expect("write");
    assert_eq!(tree.read_file("a.txt").await.expect("read"), b"some text");
    tree.remove_file("a.txt").await.expect("remove");
}

async fn refused(client: &Client, credentials: &Credentials) -> Error {
    client.authenticate(credentials).await.expect_err("refused")
}

#[tokio::test]
async fn anonymous() {
    // The server requires signing, which such a session cannot do.
    let fixture = Fixture::with_config(|config| ServerConfig {
        require_signing: true,
        ..open_to_all(config)
    })
    .await;
    for version in Dialect::ALL {
        let client = fixture.client(dialect(version)).await;
        let session = client.authenticate(&Credentials::anonymous()).await.expect("anonymous");
        let info = session.info();
        assert!(
            info.is_anonymous() && !info.is_guest() && info.keys.is_none(),
            "{version}"
        );
        use_session(&session).await;
        session.reauthenticate().await.expect("reauthenticate");
        fixture.expire_sessions();
        use_session(&session).await;
        session.logoff().await.expect("logoff");

        // The same connection takes a real user.
        use_session(&client.authenticate(&credentials()).await.expect("user")).await;
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn anonymous_is_refused_unless_allowed() {
    let fixture = Fixture::start().await;
    let client = fixture.client(ClientConfig::default()).await;
    for nobody in [Credentials::anonymous(), credentials_for("visitor", "")] {
        let error = refused(&client, &nobody).await;
        assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
        assert!(error.is_logon_failure());
    }
    use_session(&client.authenticate(&credentials()).await.expect("user")).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn guests() {
    let fixture = Fixture::with_config(open_to_all).await;
    for version in Dialect::ALL {
        let client = fixture.client(dialect(version)).await;
        for password in ["", "anything"] {
            let session = client
                .authenticate(&credentials_for("visitor", password))
                .await
                .expect("guest");
            let info = session.info();
            assert!(
                info.is_guest() && !info.is_anonymous() && info.keys.is_none(),
                "{version}"
            );
            use_session(&session).await;
        }
        // A user of the server is none.
        let error = refused(&client, &credentials_for(USER, "wrong")).await;
        assert_eq!(error.status(), Some(NtStatus::LOGON_FAILURE), "{error}");
        let session = client
            .authenticate(&credentials_for(USER, PASSWORD))
            .await
            .expect("user");
        assert!(!session.info().is_guest());
    }
    fixture.shutdown().await;
}

/// Nothing protects these sessions: what must be protected is not for them, on either side.
#[tokio::test]
async fn what_needs_protection_is_refused() {
    let fixture = Fixture::with_config(|config| {
        let secret = Share::new("secret", config.shares[0].path.clone()).encrypted();
        open_to_all(config).with_share(secret)
    })
    .await;
    let client = fixture.client(ClientConfig::default()).await;
    let session = client.authenticate(&Credentials::anonymous()).await.expect("anonymous");
    let error = session.tree_connect("secret").await.expect_err("an encrypted share");
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    let error = session
        .add_channel_stream(fixture.connect())
        .await
        .expect_err("a channel");
    assert!(matches!(error, Error::InvalidInput(_)), "{error}");

    for config in [
        ClientConfig {
            require_signing: true,
            ..ClientConfig::default()
        },
        ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default()
        },
    ] {
        for nobody in [Credentials::anonymous(), credentials_for("visitor", "")] {
            let client = fixture.client(config.clone()).await;
            let error = refused(&client, &nobody).await;
            assert_eq!(error.status(), None, "{error}");
        }
    }
    fixture.shutdown().await;

    let strict = Fixture::with_config(|config| ServerConfig {
        encrypt_sessions: true,
        ..open_to_all(config)
    })
    .await;
    let error = refused(&strict.client(ClientConfig::default()).await, &Credentials::anonymous()).await;
    assert_eq!(error.status(), Some(NtStatus::ACCESS_DENIED), "{error}");
    strict.shutdown().await;
}

/// Replaces the `SessionFlags` of the last SESSION_SETUP response.
fn set_session_flags(frame: &mut [u8], flags: SessionFlags) {
    const STATUS: core::ops::Range<usize> = 8..12;
    const FLAGS: usize = HEADER_SIZE + 2;
    if frame[12] == 1 && frame[STATUS] == [0; 4] {
        frame[FLAGS..FLAGS + 2].copy_from_slice(&flags.bits().to_le_bytes());
    }
}

/// An anonymous session is one whatever the server says ([MS-SMB2] 3.3.5.5.3 lets it leave the flag out), for its key
/// is known to all. Nobody makes a guest of a user of a server that requires signing: that would be a way to get the
/// session in clear.
#[tokio::test]
async fn forged_flags() {
    let fixture = Fixture::with_config(|config| ServerConfig {
        require_signing: true,
        ..open_to_all(config)
    })
    .await;
    let connect = async |alter: fn(&mut Vec<u8>)| {
        let (addr, forging) = altering_relay(fixture.connect(), alter);
        forging.store(true, Ordering::SeqCst);
        Client::connect_stream(addr, "localhost", patient(ClientConfig::default()))
            .await
            .expect("connect")
    };
    let client = connect(|frame| set_session_flags(frame, SessionFlags::empty())).await;
    let session = client.authenticate(&Credentials::anonymous()).await.expect("anonymous");
    assert!(session.info().is_anonymous() && session.info().keys.is_none());
    use_session(&session).await;

    let client = connect(|frame| set_session_flags(frame, SessionFlags::IS_GUEST)).await;
    let error = refused(&client, &credentials()).await;
    assert!(error.to_string().contains("signing is required"), "{error}");
    fixture.shutdown().await;
}
