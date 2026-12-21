//! Live tests against a real SSH server: key exchange, `password` and `keyboard-interactive` authentication,
//! and a command on a session channel.
//!
//! Skipped unless `IRONSSH_TEST_SERVER` (`host` or `host:port`, port 22 by default), `RDP_USERNAME` and
//! `RDP_PASSWORD` are set. The credentials are only sent to the server, never printed.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use ironssh_connector::{AuthMethodKind, ClientConnector, Config, Credentials, Event, HostKeyPolicy, KnownHosts};
use ironssh_crypto::cipher::CIPHERS;

struct Setup {
    server: String,
    username: String,
    password: String,
}

fn setup() -> Option<Setup> {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let server = var("IRONSSH_TEST_SERVER")?;
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    Some(Setup {
        server,
        username: var("RDP_USERNAME")?,
        password: var("RDP_PASSWORD")?,
    })
}

struct Driver {
    stream: TcpStream,
    connector: ClientConnector,
}

fn config(setup: &Setup, methods: Vec<AuthMethodKind>) -> Config {
    let mut config = Config::new(
        Credentials {
            username: setup.username.clone(),
            password: Some(setup.password.clone().into()),
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = methods;
    config
}

impl Driver {
    fn connect(setup: &Setup, config: Config) -> Self {
        let stream = TcpStream::connect(&setup.server).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(15))).expect("timeout");
        let connector = ClientConnector::new(config).expect("connector");
        Self { stream, connector }
    }

    /// Writes pending output, then reads and processes until an event is available.
    fn next_event(&mut self) -> Event {
        loop {
            if self.connector.has_output() {
                self.stream.write_all(&self.connector.take_output()).expect("write");
            }
            if let Some(event) = self.connector.poll_event() {
                return event;
            }
            let mut buf = [0u8; 16 * 1024];
            let n = self.stream.read(&mut buf).expect("read");
            assert!(n > 0, "the server closed the connection");
            // Errors carry no credentials, so they can be shown.
            self.connector
                .receive(&buf[..n])
                .unwrap_or_else(|e| panic!("connection error: {e}"));
        }
    }

    fn authenticate(&mut self) {
        loop {
            match self.next_event() {
                Event::Authenticated => return,
                Event::KeyExchangeDone | Event::Banner(_) => {}
                other => panic!("unexpected event {other:?}"),
            }
        }
    }

    /// Like [`authenticate`](Self::authenticate), but a failure (such as no common algorithm) is returned.
    fn try_authenticate(&mut self) -> Result<(), String> {
        loop {
            if self.connector.has_output() {
                self.stream
                    .write_all(&self.connector.take_output())
                    .map_err(|e| e.to_string())?;
            }
            while let Some(event) = self.connector.poll_event() {
                if event == Event::Authenticated {
                    return Ok(());
                }
            }
            let mut buf = [0u8; 16 * 1024];
            let n = self.stream.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("the server closed the connection".to_owned());
            }
            self.connector.receive(&buf[..n]).map_err(|e| e.to_string())?;
        }
    }

    /// Runs `command` and returns its standard output and exit status.
    fn exec(&mut self, command: &str) -> (Vec<u8>, Option<u32>) {
        let channel = self.connector.open_session().expect("open session");
        loop {
            match self.next_event() {
                Event::KeyExchangeDone => {}
                event => {
                    assert_eq!(event, Event::ChannelOpened(channel));
                    break;
                }
            }
        }
        self.connector.exec(channel, command).expect("exec");
        let mut stdout = Vec::new();
        let mut status = None;
        loop {
            match self.next_event() {
                Event::ChannelRequestResult { channel: c, success } => {
                    assert_eq!(c, channel);
                    assert!(success, "exec refused");
                }
                Event::ChannelData { channel: c, data } if c == channel => stdout.extend_from_slice(&data),
                Event::ChannelExtendedData { .. } => {}
                Event::ChannelEof(c) if c == channel => {}
                Event::ExitStatus { channel: c, status: s } if c == channel => status = Some(s),
                Event::ChannelClosed(c) if c == channel => return (stdout, status),
                Event::KeyExchangeDone => {}
                other => panic!("unexpected event {other:?}"),
            }
        }
    }
}

/// The user name part of `DOMAIN\user`, lowercase.
fn short_user(username: &str) -> String {
    username.rsplit('\\').next().unwrap_or(username).to_lowercase()
}

#[test]
fn password_and_exec() {
    let Some(setup) = setup() else {
        return;
    };
    let mut driver = Driver::connect(&setup, config(&setup, vec![AuthMethodKind::Password]));
    driver.authenticate();
    assert!(driver.connector.host_key().is_some());
    assert_eq!(driver.connector.session_id().map(<[u8]>::len), Some(32));

    let (stdout, status) = driver.exec("whoami");
    assert_eq!(status, Some(0));
    let stdout = String::from_utf8_lossy(&stdout).to_lowercase();
    assert!(
        stdout.contains(&short_user(&setup.username)),
        "whoami printed {stdout:?}"
    );

    // A second channel on the same connection, after a rekey.
    driver.connector.rekey().expect("rekey");
    let (stdout, status) = driver.exec("echo ironssh");
    assert_eq!(status, Some(0));
    assert!(String::from_utf8_lossy(&stdout).contains("ironssh"));
    driver.connector.disconnect("done").expect("disconnect");
    driver.stream.write_all(&driver.connector.take_output()).expect("write");
}

/// Windows OpenSSH lists `keyboard-interactive` but has no device behind it (no PAM): it fails without a
/// prompt, and the client must move on to `password`. The prompts themselves are covered by the mock server test.
#[test]
fn keyboard_interactive_then_password() {
    let Some(setup) = setup() else {
        return;
    };
    let mut driver = Driver::connect(
        &setup,
        config(
            &setup,
            vec![AuthMethodKind::KeyboardInteractive, AuthMethodKind::Password],
        ),
    );
    driver.authenticate();
    let (_, status) = driver.exec("exit 3");
    assert_eq!(status, Some(3));
}

#[test]
fn each_cipher() {
    let Some(setup) = setup() else {
        return;
    };
    for &cipher in CIPHERS {
        let mut config = config(&setup, vec![AuthMethodKind::Password]);
        config.algorithms.ciphers = vec![cipher.to_owned()];
        let mut driver = Driver::connect(&setup, config);
        driver.authenticate();
        let negotiated = driver.connector.negotiated().expect("negotiated");
        assert_eq!(negotiated.client_to_server.cipher.name(), cipher);
        let (stdout, status) = driver.exec("echo ok");
        assert_eq!(status, Some(0), "{cipher}");
        assert!(String::from_utf8_lossy(&stdout).contains("ok"), "{cipher}");
    }
}

/// Each key exchange method, then each host key algorithm, that both sides implement (the NIST ECDH methods
/// and ECDSA host keys included, when the server offers them).
#[test]
fn each_kex_and_host_key_algorithm() {
    let Some(setup) = setup() else {
        return;
    };
    let mut tried = Vec::new();
    for &kex in ironssh_crypto::KexMethod::NAMES {
        let mut config = config(&setup, vec![AuthMethodKind::Password]);
        config.algorithms.kex = vec![kex.to_owned()];
        let mut driver = Driver::connect(&setup, config);
        if driver.try_authenticate().is_err() {
            // The server does not offer this method.
            continue;
        }
        assert_eq!(driver.connector.negotiated().expect("negotiated").kex_name, kex);
        let (_, status) = driver.exec("echo ok");
        assert_eq!(status, Some(0), "{kex}");
        tried.push(kex);
    }
    assert!(tried.contains(&"curve25519-sha256"), "{tried:?}");
    assert!(tried.contains(&"ecdh-sha2-nistp256"), "{tried:?}");
    assert!(tried.contains(&"diffie-hellman-group14-sha256"), "{tried:?}");
    let mut host_keys = Vec::new();
    for &algorithm in ironssh_crypto::host_key::HOST_KEY_ALGORITHMS {
        let mut config = config(&setup, vec![AuthMethodKind::Password]);
        config.algorithms.host_key = vec![algorithm.to_owned()];
        let mut driver = Driver::connect(&setup, config);
        if driver.try_authenticate().is_err() {
            continue;
        }
        assert_eq!(driver.connector.negotiated().expect("negotiated").host_key, algorithm);
        host_keys.push(algorithm);
    }
    assert!(host_keys.contains(&"ssh-ed25519"), "{host_keys:?}");
    assert!(host_keys.iter().any(|a| a.starts_with("ecdsa-")), "{host_keys:?}");
}

/// A `known_hosts` policy: the key learned on a first connection is accepted, and a file listing another key
/// for the host is refused. The ECDSA key is listed alone, so it must be the one negotiated.
#[test]
fn known_hosts_policy() {
    let Some(setup) = setup() else {
        return;
    };
    let (host, port) = setup.server.rsplit_once(':').expect("host:port");
    let port: u16 = port.parse().expect("port");
    let name = ironssh_connector::host_name(host, port);
    let mut learn = config(&setup, vec![AuthMethodKind::Password]);
    learn.algorithms.host_key = vec!["ecdsa-sha2-nistp256".to_owned()];
    let mut driver = Driver::connect(&setup, learn);
    driver.authenticate();
    let key = driver.connector.host_key().expect("host key").clone();
    drop(driver);

    let policy = |text: &str| HostKeyPolicy::KnownHosts {
        known_hosts: KnownHosts::parse(text).0,
        host: host.to_owned(),
        port,
    };
    let mut trusted = config(&setup, vec![AuthMethodKind::Password]);
    trusted.host_key_policy = policy(&KnownHosts::line(&name, &key));
    let mut driver = Driver::connect(&setup, trusted);
    driver.authenticate();
    assert_eq!(
        driver.connector.negotiated().expect("negotiated").host_key,
        "ecdsa-sha2-nistp256"
    );
    drop(driver);

    let other =
        ironssh_crypto::HostKey::parse(&ironssh_crypto::host_key::encode_ed25519_public_key(&[7; 32])).expect("key");
    let mut changed = config(&setup, vec![AuthMethodKind::Password]);
    changed.host_key_policy = policy(&KnownHosts::line(&name, &other));
    let error = Driver::connect(&setup, changed)
        .try_authenticate()
        .expect_err("a changed key must be refused");
    assert!(error.contains("host key"), "{error}");
}

/// A command over `aes256-ctr` with each MAC, encrypt-then-MAC and encrypt-and-MAC.
#[test]
fn each_mac() {
    let Some(setup) = setup() else {
        return;
    };
    for &mac in ironssh_crypto::cipher::MACS {
        let mut config = config(&setup, vec![AuthMethodKind::Password]);
        config.algorithms.ciphers = vec!["aes256-ctr".to_owned()];
        config.algorithms.macs = vec![mac.to_owned()];
        let mut driver = Driver::connect(&setup, config);
        driver.authenticate();
        let negotiated = driver.connector.negotiated().expect("negotiated");
        assert_eq!(negotiated.server_to_client.mac.map(|m| m.name()), Some(mac));
        let (stdout, status) = driver.exec("echo ok");
        assert_eq!(status, Some(0), "{mac}");
        assert!(String::from_utf8_lossy(&stdout).contains("ok"), "{mac}");
    }
}

/// A host certificate: with `IRONSSH_TEST_HOST_CA` (the public key file of a CA that signed the server's
/// host certificate for the name in `IRONSSH_TEST_SERVER`, configured with `HostCertificate`), a
/// `@cert-authority` line for that CA lets the client in and makes it negotiate the certificate; a line for
/// another CA does not. Skipped when unset.
#[test]
fn host_certificate() {
    let Some(setup) = setup() else {
        return;
    };
    let Some(ca_path) = std::env::var_os("IRONSSH_TEST_HOST_CA") else {
        return;
    };
    let ca_line = std::fs::read_to_string(ca_path).expect("CA public key file");
    let (host, port) = setup.server.rsplit_once(':').expect("host:port");
    let port: u16 = port.parse().expect("port");
    let pattern = ironssh_connector::host_name(host, port);
    let policy = |text: String| HostKeyPolicy::KnownHosts {
        known_hosts: KnownHosts::parse(&text).0,
        host: host.to_owned(),
        port,
    };

    let mut trusted = config(&setup, vec![AuthMethodKind::Password]);
    trusted.host_key_policy = policy(format!("@cert-authority {pattern} {}", ca_line.trim()));
    let mut driver = Driver::connect(&setup, trusted);
    driver.authenticate();
    let negotiated = driver.connector.negotiated().expect("negotiated").host_key.clone();
    assert!(negotiated.ends_with("-cert-v01@openssh.com"), "{negotiated}");
    let certificate = driver
        .connector
        .host_key()
        .expect("host key")
        .certificate()
        .expect("certificate");
    assert!(certificate.is_host());
    drop(driver);

    let other_ca =
        ironssh_crypto::HostKey::parse(&ironssh_crypto::host_key::encode_ed25519_public_key(&[9; 32])).expect("key");
    let mut untrusted = config(&setup, vec![AuthMethodKind::Password]);
    untrusted.host_key_policy = policy(KnownHosts::cert_authority_line(&pattern, &other_ca));
    let error = Driver::connect(&setup, untrusted)
        .try_authenticate()
        .expect_err("a certificate from another CA must be refused");
    assert!(error.contains("host key"), "{error}");
}
