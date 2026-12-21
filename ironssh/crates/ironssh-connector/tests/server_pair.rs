//! `ClientConnector` against the in-process `ServerConnector`: real key exchanges and packet protection on
//! both sides, in memory.

use ironssh_connector::{
    AuthMethodKind, ChannelId, ClientConnector, Config, Credentials, Event, HostKeyPolicy, ServerConfig,
    ServerConnector, ServerEvent, UserKey,
};
use picky::ssh::SshPrivateKey;

thread_local! {
    /// The channels running `cat`, kept between pumps (each test runs on its own thread).
    static CATS: core::cell::RefCell<Vec<ChannelId>> = const { core::cell::RefCell::new(Vec::new()) };
}

fn ed25519() -> UserKey {
    UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).expect("test harness")).expect("test harness")
}

/// The server's answer to `exec`: `echo X` prints X, `cat` echoes its input until EOF, `flood N` sends N
/// bytes; each ends with an exit status.
fn run_server(server: &mut ServerConnector, cats: &mut Vec<ChannelId>) {
    while let Some(event) = server.poll_event() {
        match event {
            ServerEvent::Exec { channel, command } => {
                if let Some(text) = command.strip_prefix("echo ") {
                    server
                        .send_data(channel, format!("{text}\n").as_bytes())
                        .expect("test harness");
                    finish(server, channel, 0);
                } else if let Some(len) = command.strip_prefix("flood ") {
                    server
                        .send_data(channel, &vec![b'f'; len.parse().expect("test harness")])
                        .expect("test harness");
                    finish(server, channel, 0);
                } else if command == "cat" {
                    cats.push(channel);
                } else {
                    finish(server, channel, 127);
                }
            }
            ServerEvent::Data { channel, data } => server.send_data(channel, &data).expect("test harness"),
            ServerEvent::Eof(channel) if cats.contains(&channel) => finish(server, channel, 0),
            _ => {}
        }
    }
}

fn finish(server: &mut ServerConnector, channel: ChannelId, status: u32) {
    server.exit_status(channel, status).expect("test harness");
    server.send_eof(channel).expect("test harness");
}

/// Exchanges bytes until both sides are quiet; returns the client's events.
fn pump(client: &mut ClientConnector, server: &mut ServerConnector) -> Vec<Event> {
    let mut events = Vec::new();
    let mut cats = CATS.with(|cats| core::mem::take(&mut *cats.borrow_mut()));
    loop {
        let to_server = client.take_output();
        let to_client = server.take_output();
        if to_server.is_empty() && to_client.is_empty() {
            CATS.with(|saved| *saved.borrow_mut() = cats);
            return events;
        }
        server.receive(&to_server).expect("server");
        run_server(server, &mut cats);
        client.receive(&to_client).expect("test harness");
        events.extend(core::iter::from_fn(|| client.poll_event()));
    }
}

fn pair(methods: Vec<AuthMethodKind>, credentials: Credentials) -> (ClientConnector, ServerConnector, Vec<Event>) {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(credentials, HostKeyPolicy::AcceptAny);
    config.auth_methods = methods;
    let mut client = ClientConnector::new(config).expect("test harness");
    let events = pump(&mut client, &mut server);
    (client, server, events)
}

/// Runs `command` on a new session, writing `input` then EOF; returns stdout and the exit status.
fn exec(
    client: &mut ClientConnector,
    server: &mut ServerConnector,
    command: &str,
    input: &[u8],
) -> (Vec<u8>, Option<u32>) {
    let channel = client.open_session().expect("test harness");
    pump(client, server);
    client.exec(channel, command).expect("test harness");
    client.send_data(channel, input).expect("test harness");
    client.send_eof(channel).expect("test harness");
    let (mut stdout, mut status) = (Vec::new(), None);
    loop {
        let events = pump(client, server);
        if events.is_empty() {
            return (stdout, status);
        }
        for event in events {
            match event {
                Event::ChannelData { channel: c, data } if c == channel => stdout.extend(data),
                Event::ExitStatus { channel: c, status: s } if c == channel => status = Some(s),
                _ => {}
            }
        }
    }
}

#[test]
fn password_login_and_exec() {
    let (mut client, mut server, events) =
        pair(vec![AuthMethodKind::Password], Credentials::password("user", "secret"));
    assert!(events.contains(&Event::Authenticated), "{events:?}");
    assert!(client.negotiated().unwrap().strict_kex);
    assert_eq!(client.host_key().unwrap().key_type(), "ssh-ed25519");
    assert_eq!(
        exec(&mut client, &mut server, "echo hello", b""),
        (b"hello\n".to_vec(), Some(0))
    );
    assert_eq!(exec(&mut client, &mut server, "nope", b"").1, Some(127));
}

#[test]
fn wrong_password_is_refused() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    let mut server = ServerConnector::new(server_config).unwrap();
    let mut config = Config::new(Credentials::password("user", "wrong"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).unwrap();
    let error = loop {
        let to_server = client.take_output();
        server.receive(&to_server).unwrap();
        if let Err(e) = client.receive(&server.take_output()) {
            break e;
        }
    };
    assert!(error.to_string().contains("authentication"), "{error}");
}

#[test]
fn publickey_login() {
    // A P-521 key, the largest ECDSA one, and another key the server does not know tried first.
    let key = UserKey::from_picky(SshPrivateKey::generate_ec(picky::key::EcCurve::NistP521, None, None).expect("key"))
        .expect("key");
    let other = ed25519();
    let mut server_config = ServerConfig::new(ed25519());
    server_config
        .authorized_keys
        .push(("user".to_owned(), key.public_key_blob().to_vec()));
    let mut server = ServerConnector::new(server_config).unwrap();
    let mut config = Config::new(
        Credentials {
            username: "user".to_owned(),
            password: None,
            private_keys: vec![other, key],
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::PublicKey];
    let mut client = ClientConnector::new(config).unwrap();
    let events = pump(&mut client, &mut server);
    assert!(events.contains(&Event::Authenticated), "{events:?}");
}

#[test]
fn large_transfers_and_rekeys_both_ways() {
    let (mut client, mut server, _) = pair(vec![AuthMethodKind::Password], Credentials::password("user", "secret"));
    // 3 MiB down, through the client's 2 MiB window, with a server-initiated rekey queued first.
    server.rekey().unwrap();
    let (stdout, status) = exec(&mut client, &mut server, "flood 3145728", b"");
    assert_eq!((stdout.len(), status), (3 << 20, Some(0)));
    // 2 MiB up and echoed back, with a client rekey in the middle.
    let input: Vec<u8> = (0..2u32 << 20).map(|i| (i % 251) as u8).collect();
    client.rekey().unwrap();
    let (stdout, status) = exec(&mut client, &mut server, "cat", &input);
    assert!(stdout == input, "echoed {} of {} bytes", stdout.len(), input.len());
    assert_eq!(status, Some(0));
    assert!(server.session_id().is_some());
}

/// `zlib` (from the first `NEWKEYS`) and `zlib@openssh.com` (from the login), each direction alone and
/// both, through large transfers and rekeys both ways, which restart the streams.
#[test]
fn compression_through_transfers_and_rekeys() {
    use ironssh_connector::compression::Compression;

    for (client_list, server_list, expected) in [
        (
            &["zlib@openssh.com", "none"][..],
            &["none", "zlib@openssh.com"][..],
            Compression::ZlibOpenssh,
        ),
        (
            &["zlib", "none"][..],
            &["none", "zlib", "zlib@openssh.com"][..],
            Compression::Zlib,
        ),
        // The server does not offer plain zlib by default: the client falls back.
        (
            &["zlib", "none"][..],
            &["none", "zlib@openssh.com"][..],
            Compression::None,
        ),
    ] {
        let owned = |names: &[&str]| names.iter().map(|&name| name.to_owned()).collect::<Vec<_>>();
        let mut server_config = ServerConfig::new(ed25519());
        server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
        server_config.algorithms.compression = owned(server_list);
        let mut server = ServerConnector::new(server_config).unwrap();
        let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::Password];
        config.algorithms.compression = owned(client_list);
        let mut client = ClientConnector::new(config).unwrap();
        let events = pump(&mut client, &mut server);
        assert!(events.contains(&Event::Authenticated), "{events:?}");
        let negotiated = client.negotiated().unwrap();
        assert_eq!(
            (
                negotiated.compression_client_to_server,
                negotiated.compression_server_to_client
            ),
            (expected, expected)
        );

        server.rekey().unwrap();
        let (stdout, status) = exec(&mut client, &mut server, "flood 1048576", b"");
        assert_eq!((stdout.len(), status), (1 << 20, Some(0)));
        let input: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
        client.rekey().unwrap();
        let (stdout, status) = exec(&mut client, &mut server, "cat", &input);
        assert!(stdout == input, "echoed {} of {} bytes", stdout.len(), input.len());
        assert_eq!(status, Some(0));
    }

    // Each direction negotiated on its own.
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    let mut server = ServerConnector::new(server_config).unwrap();
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config.algorithms.prefer_compression();
    let mut client = ClientConnector::new(config).unwrap();
    pump(&mut client, &mut server);
    let (stdout, status) = exec(&mut client, &mut server, "echo ok", b"");
    assert_eq!((stdout, status), (b"ok\n".to_vec(), Some(0)));
}

/// `gssapi-with-mic` against the server's Kerberos acceptor: a token that is no AP-REQ fails the method, and
/// the client goes on to the next one. (A real ticket needs a KDC: see ironssh-tokio's live tests.)
#[test]
fn a_bad_kerberos_token_fails_gssapi_with_mic() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.kerberos = Some(ironssh_connector::KerberosAcceptorSettings::new(
        "ssh.example.test",
        ironssh_connector::kerberos_key_from_password("service password", "EXAMPLE.TESTsvc").expect("key"),
    ));
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::GssapiWithMic, AuthMethodKind::Password];
    config.kerberos = Some(ironssh_connector::KerberosSettings {
        principal: "user@EXAMPLE.TEST".to_owned(),
        password: "unused".to_owned().into(),
        service_host: "ssh.example.test".to_owned(),
        kdc_url: None,
        client_computer_name: "client".to_owned(),
        kdc_proxy_ca_certificate: None,
        kdc_proxy_exclude_system_roots: false,
    });
    let mut client = ClientConnector::new(config).expect("test harness");
    let mut steps = 0;
    let mut events = pump(&mut client, &mut server);
    while let Some(index) = events.iter().position(|e| matches!(e, Event::GssapiStep { .. })) {
        events.remove(index);
        steps += 1;
        // A GSS-API initial context token framing something other than an AP-REQ.
        let token = [
            0x60, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
        ]
        .to_vec();
        client.gssapi_step(token, None).expect("step");
        events.extend(pump(&mut client, &mut server));
    }
    assert_eq!(steps, 1);
    assert!(
        client.is_authenticated(),
        "the password after the failed Kerberos attempt"
    );
    assert_eq!(
        exec(&mut client, &mut server, "echo in", b""),
        (b"in\n".to_vec(), Some(0))
    );
}

/// Host key rotation: the server lists its key exchange key and two more (RSA, ECDSA) after the login; the client asks it
/// to prove the two others and reports all three. Without `update_host_keys` the list is ignored.
#[test]
fn host_key_rotation() {
    let rsa = UserKey::from_picky(SshPrivateKey::generate_rsa(2048, None, None).expect("key")).expect("key");
    let extra =
        UserKey::from_picky(SshPrivateKey::generate_ec(picky::key::EcCurve::NistP256, None, None).expect("key"))
            .expect("key");
    let host_key = ed25519();
    for update in [true, false] {
        let mut server_config = ServerConfig::new(host_key.clone());
        server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
        server_config.extra_host_keys = vec![rsa.clone(), extra.clone()];
        let mut server = ServerConnector::new(server_config).expect("server");
        let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::Password];
        config.update_host_keys = update;
        let mut client = ClientConnector::new(config).expect("client");
        let events = pump(&mut client, &mut server);
        let reported: Vec<&Vec<u8>> = events
            .iter()
            .filter_map(|event| match event {
                Event::HostKeys { keys } => Some(keys),
                _ => None,
            })
            .flatten()
            .collect();
        if update {
            let expected = [
                host_key.public_key_blob(),
                rsa.public_key_blob(),
                extra.public_key_blob(),
            ];
            assert_eq!(reported, expected.map(<[u8]>::to_vec).iter().collect::<Vec<_>>());
        } else {
            assert!(reported.is_empty());
        }
        // The connection goes on as before.
        assert!(events.iter().any(|event| matches!(event, Event::Authenticated)));
    }
}

/// The test server negotiates every key exchange method and every host key algorithm the client implements:
/// one login (and a command) per method, then one per host key algorithm, each the only one the client offers.
#[test]
fn every_key_exchange_and_host_key_algorithm() {
    use picky::key::EcCurve;

    let generate_ec =
        |curve| UserKey::from_picky(SshPrivateKey::generate_ec(curve, None, None).expect("key")).expect("key");
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.extra_host_keys = vec![
        UserKey::from_picky(SshPrivateKey::generate_rsa(2048, None, None).expect("key")).expect("key"),
        generate_ec(EcCurve::NistP256),
        generate_ec(EcCurve::NistP384),
        generate_ec(EcCurve::NistP521),
    ];
    let login = |kex: &str, host_key: &str| {
        let mut server = ServerConnector::new(server_config.clone()).expect("server");
        let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::Password];
        config.algorithms.kex = vec![kex.to_owned()];
        config.algorithms.host_key = vec![host_key.to_owned()];
        let mut client = ClientConnector::new(config).expect("client");
        let events = pump(&mut client, &mut server);
        assert!(
            events.iter().any(|event| matches!(event, Event::Authenticated)),
            "{kex} / {host_key}"
        );
        let negotiated = client.negotiated().expect("negotiated");
        assert_eq!(
            (negotiated.kex_name.as_str(), negotiated.host_key.as_str()),
            (kex, host_key)
        );
        let (output, status) = exec(&mut client, &mut server, "echo ok", &[]);
        assert_eq!((output, status), (b"ok\n".to_vec(), Some(0)), "{kex} / {host_key}");
    };
    let methods = Config::new(Credentials::password("u", "p"), HostKeyPolicy::AcceptAny)
        .algorithms
        .kex;
    for kex in &methods {
        login(kex, "ssh-ed25519");
    }
    for host_key in [
        "ssh-ed25519",
        "rsa-sha2-512",
        "rsa-sha2-256",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ] {
        login("curve25519-sha256", host_key);
    }
}
