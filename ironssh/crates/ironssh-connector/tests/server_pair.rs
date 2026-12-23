//! `ClientConnector` against the in-process `ServerConnector`: real key exchanges and packet protection on
//! both sides, in memory.

use ironssh_connector::{
    AuthMethodKind, ChannelId, ClientConnector, Config, ConnectorError, Credentials, Event, HostKeyPolicy, LoginSlots,
    ServerConfig, ServerConnector, ServerEvent, UserKey,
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
    try_pump(client, server).expect("test harness")
}

/// [`pump`], returning the client's error.
fn try_pump(client: &mut ClientConnector, server: &mut ServerConnector) -> Result<Vec<Event>, ConnectorError> {
    let mut events = Vec::new();
    let mut cats = CATS.with(|cats| core::mem::take(&mut *cats.borrow_mut()));
    loop {
        let to_server = client.take_output();
        let to_client = server.take_output();
        if to_server.is_empty() && to_client.is_empty() {
            CATS.with(|saved| *saved.borrow_mut() = cats);
            return Ok(events);
        }
        server.receive(&to_server).expect("server");
        run_server(server, &mut cats);
        client.receive(&to_client)?;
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

fn send_to_client(server: &mut ServerConnector, message: &ironssh_pdu::Message) {
    server
        .send_payload(&ironssh_pdu::encode_vec(message).expect("test harness"))
        .expect("test harness");
}

/// Data without a byte, and the end of the data or of the command said again and again, take no window: a server could make
/// any number of them wait for an application that does not read.
#[test]
fn messages_that_take_no_window() {
    use ironssh_pdu::{ChannelData, ChannelEof, ChannelExtendedData, ChannelRequest, ChannelRequestKind, Message};

    let (mut client, mut server, _) = pair(vec![AuthMethodKind::Password], Credentials::password("user", "secret"));
    let channel = client.open_session().unwrap();
    pump(&mut client, &mut server);
    let request = |request| {
        Message::ChannelRequest(ChannelRequest {
            recipient_channel: channel.0,
            want_reply: false,
            request,
        })
    };
    for exit_status in 0..3 {
        for message in [
            Message::ChannelData(ChannelData {
                recipient_channel: channel.0,
                data: Vec::new(),
            }),
            Message::ChannelExtendedData(ChannelExtendedData {
                recipient_channel: channel.0,
                data_type_code: 1,
                data: Vec::new(),
            }),
            Message::ChannelEof(ChannelEof {
                recipient_channel: channel.0,
            }),
            request(ChannelRequestKind::ExitStatus { exit_status }),
            request(ChannelRequestKind::ExitSignal {
                signal_name: "TERM".to_owned(),
                core_dumped: false,
                error_message: "x".repeat(1000),
                language_tag: String::new(),
            }),
        ] {
            send_to_client(&mut server, &message);
        }
    }
    assert_eq!(
        pump(&mut client, &mut server),
        [Event::ChannelEof(channel), Event::ExitStatus { channel, status: 0 }]
    );
}

/// A server that sends banners without end filled the memory of the client.
#[test]
fn banners_are_bounded() {
    for len in [0, 10_000] {
        let mut server_config = ServerConfig::new(ed25519());
        // The login waits for the application.
        server_config.delegate = true;
        let mut server = ServerConnector::new(server_config).unwrap();
        let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::Password];
        let mut client = ClientConnector::new(config).unwrap();
        pump(&mut client, &mut server);
        assert!(!client.is_authenticated());
        let banner = |message: String| {
            ironssh_pdu::Message::UserauthBanner(ironssh_pdu::UserauthBanner {
                message,
                language_tag: String::new(),
            })
        };
        let long = banner("b".repeat(len));
        for _ in 0..20_000 {
            send_to_client(&mut server, &long);
        }
        let events = pump(&mut client, &mut server);
        assert!((100..17_000).contains(&events.len()), "{} banners", events.len());
        assert!(events.len() * len <= 1 << 20);
        server.accept_auth().unwrap();
        pump(&mut client, &mut server);
        assert!(client.is_authenticated());
        // There are none after the login.
        send_to_client(&mut server, &banner("late".to_owned()));
        assert_eq!(pump(&mut client, &mut server), []);
    }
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

/// Both sides with their defaults take a post-quantum method, whichever ones the peer has; with a peer that
/// has none, the best classical one.
#[test]
fn post_quantum_key_exchange_by_default() {
    let methods = ironssh_connector::Algorithms::default().kex;
    let (post_quantum, classical): (Vec<_>, Vec<_>) = methods
        .iter()
        .cloned()
        .partition(|name| ironssh_connector::KexMethod::from_name(name).is_some_and(|kex| kex.is_post_quantum()));
    // The ML-KEM hybrids, then both names of the sntrup761 one, then the classical methods.
    assert_eq!(methods, [post_quantum.clone(), classical.clone()].concat());
    assert_eq!(
        post_quantum,
        [
            "mlkem768x25519-sha256",
            "mlkem768nistp256-sha256",
            "mlkem1024nistp384-sha384",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
        ]
    );
    let negotiated = |client_kex: Option<Vec<String>>, server_kex: Option<Vec<String>>| {
        let mut server_config = ServerConfig::new(ed25519());
        server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
        let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        config.algorithms.kex = client_kex.unwrap_or(config.algorithms.kex);
        server_config.algorithms.kex = server_kex.unwrap_or(server_config.algorithms.kex);
        let mut server = ServerConnector::new(server_config).expect("server");
        let mut client = ClientConnector::new(config).expect("client");
        let events = pump(&mut client, &mut server);
        assert!(events.iter().any(|event| matches!(event, Event::Authenticated)));
        client.negotiated().expect("negotiated").kex_name.clone()
    };
    assert_eq!(negotiated(None, None), post_quantum[0]);
    for method in &post_quantum {
        // The peer prefers the classical methods; it has this post-quantum one only.
        let peer: Vec<String> = classical.iter().chain([method]).cloned().collect();
        assert_eq!(negotiated(None, Some(peer)), *method);
        assert_eq!(
            negotiated(Some([method.clone(), classical[0].clone()].into()), None),
            *method
        );
    }
    assert_eq!(negotiated(None, Some(classical.clone())), classical[0]);
    assert_eq!(negotiated(Some(classical.clone()), None), classical[0]);
}

/// An OpenSSH host certificate of `key` for `principal`, signed by `ca`, as its wire blob.
fn host_certificate(key: &SshPrivateKey, ca: &SshPrivateKey, principal: &str) -> Vec<u8> {
    use picky::ssh::certificate::{SshCertKeyType, SshCertType, SshCertificateBuilder};

    let key_type = match UserKey::from_picky(key.clone()).expect("key").key_type() {
        "ssh-rsa" => SshCertKeyType::SshRsaV01,
        "ecdsa-sha2-nistp256" => SshCertKeyType::EcdsaSha2Nistp256V01,
        _ => SshCertKeyType::SshEd25519V01,
    };
    let builder = SshCertificateBuilder::init();
    builder.cert_key_type(key_type);
    builder.key(key.public_key().clone());
    builder.cert_type(SshCertType::Host);
    builder.key_id("host".to_owned());
    builder.principals(vec![principal.to_owned()]);
    builder.valid_after(0u64);
    builder.valid_before(u64::MAX);
    builder.signature_key(ca.clone());
    // The CA is Ed25519, whatever the certified key: picky otherwise picks from the certified key's type.
    builder.signature_algo(picky::signature::SignatureAlgorithm::Ed25519);
    let line = builder.build().expect("certificate").to_string().expect("line");
    let base64 = line.split_whitespace().nth(1).expect("base64 field");
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, base64).expect("base64")
}

/// Host certificates: each type negotiated by a client with an `@cert-authority` line for the CA (and
/// presented as the certificate), refused with another CA's line, and the plain key still offered to a
/// client that trusts the key itself.
#[test]
fn host_certificates() {
    use ironssh_connector::KnownHosts;
    use picky::key::EcCurve;

    let ca = SshPrivateKey::generate_ed25519(None, None).expect("key");
    let ed25519 = SshPrivateKey::generate_ed25519(None, None).expect("key");
    let rsa = SshPrivateKey::generate_rsa(2048, None, None).expect("key");
    let ecdsa = SshPrivateKey::generate_ec(EcCurve::NistP256, None, None).expect("key");
    let mut server_config = ServerConfig::new(UserKey::from_picky(ed25519.clone()).expect("key"));
    server_config.extra_host_keys = vec![
        UserKey::from_picky(rsa.clone()).expect("key"),
        UserKey::from_picky(ecdsa.clone()).expect("key"),
    ];
    server_config.host_certificates = [&ed25519, &rsa, &ecdsa]
        .iter()
        .map(|key| host_certificate(key, &ca, "server.test"))
        .collect();
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));

    let ca_key =
        ironssh_connector::HostKey::parse(UserKey::from_picky(ca).expect("key").public_key_blob()).expect("key");
    let login = |known_hosts: String, host_key: Option<&str>| {
        let mut server = ServerConnector::new(server_config.clone()).expect("server");
        let mut config = Config::new(
            Credentials::password("user", "secret"),
            HostKeyPolicy::KnownHosts {
                known_hosts: KnownHosts::parse(&known_hosts).0,
                host: "server.test".to_owned(),
                port: 22,
            },
        );
        config.auth_methods = vec![AuthMethodKind::Password];
        if let Some(host_key) = host_key {
            config.algorithms.host_key = vec![host_key.to_owned()];
        }
        let mut client = ClientConnector::new(config).expect("client");
        let authenticated =
            try_pump(&mut client, &mut server).is_ok_and(|events| events.contains(&Event::Authenticated));
        (authenticated, client.negotiated().map(|n| n.host_key.clone()), client)
    };

    let trusted = KnownHosts::cert_authority_line("server.test", &ca_key);
    for algorithm in [
        "ssh-ed25519-cert-v01@openssh.com",
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    ] {
        let (authenticated, negotiated, client) = login(trusted.clone(), Some(algorithm));
        assert!(authenticated, "{algorithm}");
        assert_eq!(negotiated.as_deref(), Some(algorithm));
        assert!(
            client
                .host_key()
                .expect("host key")
                .certificate()
                .is_some_and(|cert| cert.is_host())
        );
    }
    // By default the client offers the certificate algorithms first when a CA covers the host.
    let (authenticated, negotiated, _) = login(trusted, None);
    assert!(authenticated);
    assert!(negotiated.expect("negotiated").ends_with("-cert-v01@openssh.com"));

    let other_ca = ironssh_connector::HostKey::parse(&ironssh_crypto::host_key::encode_ed25519_public_key(&[9; 32]));
    let (authenticated, _, _) = login(
        KnownHosts::cert_authority_line("server.test", &other_ca.expect("key")),
        None,
    );
    assert!(!authenticated);

    // A plain known key still works: the plain algorithms come after the certificates.
    let plain =
        ironssh_connector::HostKey::parse(UserKey::from_picky(ed25519).expect("key").public_key_blob()).expect("key");
    let (authenticated, negotiated, _) = login(KnownHosts::line("server.test", &plain), None);
    assert!(authenticated);
    assert_eq!(negotiated.as_deref(), Some("ssh-ed25519"));

    // A certificate of a key the server does not hold is refused at configuration time.
    let mut wrong = server_config.clone();
    let stranger = SshPrivateKey::generate_ed25519(None, None).expect("key");
    let stranger_ca = SshPrivateKey::generate_ed25519(None, None).expect("key");
    wrong.host_certificates = vec![host_certificate(&stranger, &stranger_ca, "server.test")];
    assert!(ServerConnector::new(wrong).is_err());
}

/// Channels past [`ServerConfig::max_channels`] (on the server) and [`Config::max_channels`] (on the client)
/// are refused with `SSH_OPEN_RESOURCE_SHORTAGE`, and the connection goes on.
#[test]
fn channel_limits() {
    use ironssh_pdu::ChannelOpenFailureReason;

    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.max_channels = 4;
    server_config.allow_tcpip_forward = true;
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config.max_channels = 3;
    let mut client = ClientConnector::new(config).expect("test harness");
    assert!(pump(&mut client, &mut server).contains(&Event::Authenticated));

    client.open_session().expect("open");
    client.open_session().expect("open");
    pump(&mut client, &mut server);

    // The client holds two channels and one forwarded connection fills it; the next is refused.
    client.tcpip_forward("localhost", 7000).expect("forward");
    pump(&mut client, &mut server);
    let first = server.open_forwarded("localhost", 7000, "127.0.0.1", 1).expect("open");
    let second = server.open_forwarded("localhost", 7000, "127.0.0.1", 2).expect("open");
    let mut refused = Vec::new();
    let mut confirmed = Vec::new();
    for _ in 0..8 {
        let to_client = server.take_output();
        let to_server = client.take_output();
        client.receive(&to_client).expect("client");
        server.receive(&to_server).expect("server");
        while client.poll_event().is_some() {}
        while let Some(event) = server.poll_event() {
            match event {
                ServerEvent::ChannelRefused(id) => refused.push(id),
                ServerEvent::ChannelConfirmed(id) => confirmed.push(id),
                _ => {}
            }
        }
    }
    assert_eq!(confirmed, [first]);
    assert_eq!(refused, [second]);

    // The server has three, and the client's next one fills it.
    let channels: Vec<_> = (0..2).map(|_| client.open_session().expect("open")).collect();
    let events = pump(&mut client, &mut server);
    assert!(events.contains(&Event::ChannelOpened(channels[0])));
    assert!(events.iter().any(|event| matches!(
        event,
        Event::ChannelOpenFailed { channel, reason, .. }
            if *channel == channels[1] && *reason == ChannelOpenFailureReason::RESOURCE_SHORTAGE
    )));
}

/// After [`ServerConfig::max_auth_tries`] failed requests (the client's `none` probe not counted), the server
/// disconnects with `SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE`.
#[test]
fn too_many_authentication_failures() {
    use ironssh_pdu::DisconnectReason;

    for (max_auth_tries, disconnected) in [(1, true), (2, false)] {
        let mut server_config = ServerConfig::new(ed25519());
        server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
        server_config.max_auth_tries = max_auth_tries;
        let mut server = ServerConnector::new(server_config).expect("test harness");
        let mut config = Config::new(Credentials::password("user", "wrong"), HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::Password];
        let mut client = ClientConnector::new(config).expect("test harness");
        let mut server_error = None;
        let error = loop {
            let to_server = client.take_output();
            if let Err(e) = server.receive(&to_server) {
                server_error = Some(e);
            }
            if let Err(e) = client.receive(&server.take_output()) {
                break e;
            }
        };
        assert_eq!(server_error.is_some(), disconnected, "{server_error:?}");
        let by_server = matches!(
            error,
            ConnectorError::Disconnected { reason, .. }
                if reason == DisconnectReason::NO_MORE_AUTH_METHODS_AVAILABLE
        );
        assert_eq!(by_server, disconnected, "{error}");
    }
}

/// Forwards past [`ServerConfig::max_forwards`] are refused; cancelling one makes room.
#[test]
fn forward_limit() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.allow_tcpip_forward = true;
    server_config.max_forwards = 1;
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    let results = |events: Vec<Event>| -> Vec<bool> {
        events
            .into_iter()
            .filter_map(|event| match event {
                Event::GlobalRequestResult { success, .. } => Some(success),
                _ => None,
            })
            .collect()
    };
    client.tcpip_forward("localhost", 7000).expect("forward");
    client.tcpip_forward("localhost", 7001).expect("forward");
    assert_eq!(results(pump(&mut client, &mut server)), [true, false]);
    let cancel = ironssh_pdu::GlobalRequestKind::CancelTcpipForward {
        address_to_bind: "localhost".to_owned(),
        port_to_bind: 7000,
    };
    client.global_request(cancel, true).expect("cancel");
    client.tcpip_forward("localhost", 7001).expect("forward");
    assert_eq!(results(pump(&mut client, &mut server)), [true, true]);
}

/// A packet framed before the first `SSH_MSG_NEWKEYS` (no encryption, no MAC).
fn plain_packet(payload: &[u8]) -> Vec<u8> {
    let framing = ironssh_pdu::Framing::INITIAL;
    let padding = vec![0u8; framing.padding_len(payload.len())];
    let mut dst = ironssh_pdu::WriteBuf::new();
    ironssh_pdu::encode_packet(&mut dst, &framing, payload, &padding).expect("packet");
    dst.into_inner()
}

/// Strict key exchange (Terrapin, CVE-2023-48795): on both sides, an `SSH_MSG_IGNORE` before the peer's
/// `KEXINIT` (so the KEXINIT is not packet 0) or between `KEXINIT` and the first `NEWKEYS` ends the connection.
#[test]
fn strict_key_exchange_refuses_injected_packets() {
    let ignore = plain_packet(&[2, 0, 0, 0, 0]);
    // Splices `ignore` into `stream` (identification line, then KEXINIT) before or after the KEXINIT packet.
    let splice = |stream: Vec<u8>, before_kexinit: bool| -> Vec<u8> {
        let line_end = stream.windows(2).position(|w| w == b"\r\n").expect("identification") + 2;
        let (line, packets) = stream.split_at(line_end);
        let at = if before_kexinit {
            0
        } else {
            let length = u32::from_be_bytes(packets[..4].try_into().expect("length"));
            4 + usize::try_from(length).expect("length")
        };
        [line, &packets[..at], &ignore, &packets[at..]].concat()
    };
    let new_pair = || {
        let mut server_config = ServerConfig::new(ed25519());
        server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
        let server = ServerConnector::new(server_config).expect("test harness");
        let config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        (ClientConnector::new(config).expect("test harness"), server)
    };
    for before_kexinit in [true, false] {
        // Towards the server.
        let (mut client, mut server) = new_pair();
        let error = server
            .receive(&splice(client.take_output(), before_kexinit))
            .expect_err("the server must refuse it");
        assert!(error.to_string().contains("strict key exchange"), "{error}");

        // Towards the client.
        let (mut client, mut server) = new_pair();
        let to_server = client.take_output();
        server.receive(&to_server).expect("server");
        let error = client
            .receive(&splice(server.take_output(), before_kexinit))
            .expect_err("the client must refuse it");
        assert!(error.to_string().contains("strict key exchange"), "{error}");
    }
}

/// A client that sends more channel data than the window it was granted is cut off: the server (and so the
/// proxy, which credits the window only as the other side takes the data) never buffers past the window.
#[test]
fn the_server_enforces_the_channel_window() {
    // As the proxy runs it: the window is credited only for data the application took.
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.auto_window_adjust = false;
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    assert!(pump(&mut client, &mut server).contains(&Event::Authenticated));
    client.open_session().expect("open");
    pump(&mut client, &mut server);
    // The server numbers its first channel 0.
    let chunk = vec![b'x'; 32 * 1024];
    let mut error = None;
    // 1 MiB window: the 33rd full packet overruns it.
    for _ in 0..40 {
        let data = ironssh_pdu::ChannelData {
            recipient_channel: 0,
            data: chunk.clone(),
        };
        client
            .send_raw_payload(&ironssh_pdu::encode_vec(&ironssh_pdu::Message::ChannelData(data)).expect("encode"))
            .expect("send");
        if let Err(e) = server.receive(&client.take_output()) {
            error = Some(e);
            break;
        }
    }
    let error = error.expect("the server must refuse data past the window");
    assert!(error.to_string().contains("window"), "{error}");
}

/// Round 1 bug: a peer that advertises a huge window and maximum packet got everything queued in one
/// `SSH_MSG_CHANNEL_DATA`, past the receiver's maximum packet (and possibly the 256 KiB packet limit). The
/// server now never sends more than 32 KiB of data at once, whatever the peer advertises.
#[test]
fn channel_data_is_cut_to_a_sane_packet_size() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.allow_tcpip_forward = true;
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    let session = client.open_session().expect("open");
    client.tcpip_forward("localhost", 7000).expect("forward");
    pump(&mut client, &mut server);
    // The server opens a channel; before the client sees it, a confirmation claiming a 4 GiB maximum packet
    // maps it onto the client's session channel.
    let opened = server.open_forwarded("localhost", 7000, "127.0.0.1", 1).expect("open");
    let confirmation = ironssh_pdu::Message::ChannelOpenConfirmation(ironssh_pdu::ChannelOpenConfirmation {
        recipient_channel: opened.0,
        sender_channel: session.0,
        initial_window_size: 2 * 1024 * 1024,
        maximum_packet_size: u32::MAX,
        data: Vec::new(),
    });
    client
        .send_raw_payload(&ironssh_pdu::encode_vec(&confirmation).expect("encode"))
        .expect("send");
    server.receive(&client.take_output()).expect("server");
    server.send_data(opened, &vec![b'x'; 200_000]).expect("data");
    // The client takes data on its session channel only in pieces within its own 32 KiB maximum.
    client
        .receive(&server.take_output())
        .expect("no oversized channel data");
    let received: usize = core::iter::from_fn(|| client.poll_event())
        .filter_map(|event| match event {
            Event::ChannelData { channel, data } if channel == session => Some(data.len()),
            _ => None,
        })
        .sum();
    assert_eq!(received, 200_000);
}

/// Round 1 bugs: `tcpip-forward` for port 0 counted up past 65535, an explicit port above 65535 was
/// accepted, and the same address and port could be bound twice.
#[test]
fn forwarded_ports_stay_valid_and_unique() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.allow_tcpip_forward = true;
    server_config.max_forwards = 2;
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    let results = |events: Vec<Event>| -> Vec<(bool, Vec<u8>)> {
        events
            .into_iter()
            .filter_map(|event| match event {
                Event::GlobalRequestResult { success, data } => Some((success, data)),
                _ => None,
            })
            .collect()
    };
    client.tcpip_forward("localhost", 70_000).expect("forward");
    client.tcpip_forward("localhost", 7000).expect("forward");
    client.tcpip_forward("localhost", 7000).expect("forward");
    let answers = results(pump(&mut client, &mut server));
    assert_eq!(
        answers.iter().map(|(success, _)| *success).collect::<Vec<_>>(),
        [false, true, false]
    );
    // Port 0, bound and cancelled many times over: every port given is a valid port.
    for _ in 0..30_000 {
        client.tcpip_forward("any", 0).expect("forward");
        let answers = results(pump(&mut client, &mut server));
        let [(true, data)] = answers.as_slice() else {
            panic!("{answers:?}");
        };
        let port = u32::from_be_bytes(data.as_slice().try_into().expect("port"));
        assert!((40000..=65535).contains(&port), "{port}");
        let cancel = ironssh_pdu::GlobalRequestKind::CancelTcpipForward {
            address_to_bind: "any".to_owned(),
            port_to_bind: port,
        };
        client.global_request(cancel, true).expect("cancel");
        pump(&mut client, &mut server);
    }
}

/// Round 5 bug: RSA host keys proved themselves with `rsa-sha2-512` whatever the key exchange used; OpenSSH's
/// client wants the algorithm of the key exchange.
#[test]
fn rsa_host_keys_prove_with_the_algorithm_of_the_key_exchange() {
    let rsa = UserKey::from_picky(SshPrivateKey::generate_rsa(2048, None, None).expect("key")).expect("key");
    let blob = rsa.public_key_blob().to_vec();
    let mut server_config = ServerConfig::new(rsa);
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    for algorithm in ["rsa-sha2-256", "rsa-sha2-512"] {
        let mut server = ServerConnector::new(server_config.clone()).expect("test harness");
        let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        config.algorithms.host_key = vec![algorithm.to_owned()];
        let mut client = ClientConnector::new(config).expect("test harness");
        pump(&mut client, &mut server);
        let mut data = u32::try_from(blob.len()).expect("length").to_be_bytes().to_vec();
        data.extend_from_slice(&blob);
        let prove = ironssh_pdu::GlobalRequestKind::Other {
            name: ironssh_connector::HOSTKEYS_PROVE.to_owned(),
            data,
        };
        client.global_request(prove, true).expect("prove");
        let proof = pump(&mut client, &mut server)
            .into_iter()
            .find_map(|event| match event {
                Event::GlobalRequestResult { success: true, data } => Some(data),
                _ => None,
            })
            .expect("a proof");
        // `string signature`, itself starting with `string algorithm`.
        assert_eq!(proof.get(8..20), Some(algorithm.as_bytes()));
    }
}

/// Round 4 bug: the same Unix socket could be forwarded twice, so cancelling it once left it forwarded.
#[test]
fn a_socket_is_forwarded_once() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.allow_streamlocal_forward = true;
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    client.streamlocal_forward("/run/a.sock").expect("forward");
    client.streamlocal_forward("/run/a.sock").expect("forward");
    let answers: Vec<bool> = pump(&mut client, &mut server)
        .into_iter()
        .filter_map(|event| match event {
            Event::GlobalRequestResult { success, .. } => Some(success),
            _ => None,
        })
        .collect();
    assert_eq!(answers, [true, false]);
}

/// Round 1 bug: a server confirming a channel with a maximum packet size of 0 stalled every write of the
/// client for good (each chunk came out empty); the client now sends at least one byte at a time.
#[test]
fn a_zero_maximum_packet_does_not_stall_the_client() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    // The open never reaches the server, which confirms it by hand with a 0 maximum packet.
    let channel = client.open_direct_tcpip("example", 80, "127.0.0.1", 1).expect("open");
    drop(client.take_output());
    let confirmation = ironssh_pdu::Message::ChannelOpenConfirmation(ironssh_pdu::ChannelOpenConfirmation {
        recipient_channel: channel.0,
        sender_channel: 99,
        initial_window_size: 1024,
        maximum_packet_size: 0,
        data: Vec::new(),
    });
    server
        .send_payload(&ironssh_pdu::encode_vec(&confirmation).expect("encode"))
        .expect("send");
    client.receive(&server.take_output()).expect("client");
    client.send_data(channel, b"hello").expect("data");
    assert!(!client.take_output().is_empty(), "the data must go out");
}

/// Round 1 bug: a channel request (`exit-status`, a relayed request, a reply) on a channel the server opened
/// and the client had not confirmed yet went to recipient 0, another channel of the client's; and after the
/// server's CLOSE it still went out. Both are now refused.
#[test]
fn channel_requests_need_a_confirmed_open_channel() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.allow_tcpip_forward = true;
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    client.open_session().expect("open");
    client.tcpip_forward("localhost", 7000).expect("forward");
    pump(&mut client, &mut server);
    let opened = server.open_forwarded("localhost", 7000, "127.0.0.1", 1).expect("open");
    assert!(server.exit_status(opened, 0).is_err(), "not confirmed yet");
    pump(&mut client, &mut server);
    server.exit_status(opened, 0).expect("confirmed");
    server.close(opened).expect("close");
    assert!(server.exit_status(opened, 0).is_err(), "already closed");
}

/// Round 2 bug: a client that sets `first_kex_packet_follows` was disconnected, while RFC 4253 section 7
/// says a wrong guess is ignored (and a right one used). The wrongly guessed packet is now skipped.
///
/// Round 14 bug: a guess of the algorithm both settled on was taken for right although the server prefers
/// another, which makes it wrong: the client sends the packet again.
#[test]
fn a_wrongly_guessed_kex_packet_is_ignored() {
    // First choice unknown to the server, then one it knows but does not prefer.
    for guess in ["guess@example.com", "ecdh-sha2-nistp256"] {
        wrong_guess(guess);
    }
}

fn wrong_guess(guess: &str) {
    let algorithms = ironssh_connector::Algorithms::default();
    let list = |names: &[&str]| names.iter().copied().collect::<ironssh_pdu::NameList>();
    let owned = |names: &[String]| names.iter().map(String::as_str).collect::<ironssh_pdu::NameList>();
    let kexinit = ironssh_pdu::KexInit {
        cookie: [7; 16],
        kex_algorithms: list(&[guess, "curve25519-sha256"]),
        server_host_key_algorithms: list(&["ssh-ed25519"]),
        encryption_algorithms_client_to_server: owned(&algorithms.ciphers),
        encryption_algorithms_server_to_client: owned(&algorithms.ciphers),
        mac_algorithms_client_to_server: owned(&algorithms.macs),
        mac_algorithms_server_to_client: owned(&algorithms.macs),
        compression_algorithms_client_to_server: list(&["none"]),
        compression_algorithms_server_to_client: list(&["none"]),
        languages_client_to_server: ironssh_pdu::NameList::new(),
        languages_server_to_client: ironssh_pdu::NameList::new(),
        first_kex_packet_follows: true,
        reserved: 0,
    };
    let kexinit = ironssh_pdu::encode_vec(&ironssh_pdu::Message::KexInit(kexinit)).expect("encode");
    let guessed = plain_packet(&[30, 0xde, 0xad]);
    let mut input = b"SSH-2.0-guesser\r\n".to_vec();
    input.extend(plain_packet(&kexinit));
    input.extend(&guessed);
    let mut server = ServerConnector::new(ServerConfig::new(ed25519())).expect("test harness");
    server.receive(&input).expect("the wrong guess is ignored");
    // The next key exchange packet is read for real: this one does not decode.
    assert!(server.receive(&guessed).is_err());
}

/// Round 2 bug: the client answered a channel request (want reply) with CHANNEL_FAILURE after it had sent
/// its CLOSE, though nothing may follow a CLOSE on the channel (RFC 4254 section 5.3).
#[test]
fn nothing_follows_the_clients_close() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    let channel = client.open_session().expect("open");
    pump(&mut client, &mut server);
    client.close_channel(channel).expect("close");
    drop(client.take_output());
    // Before the server sees the CLOSE, it sends a request that wants a reply.
    server
        .send_channel_request(
            ChannelId(0),
            ironssh_pdu::ChannelRequestKind::Other {
                name: "keepalive@openssh.com".to_owned(),
                data: Vec::new(),
            },
            true,
        )
        .expect("request");
    client.receive(&server.take_output()).expect("client");
    assert!(client.take_output().is_empty(), "no reply after our CLOSE");
}

/// Round 2 bug: the server answered a channel request (want reply) after it had sent its CLOSE.
#[test]
fn nothing_follows_the_servers_close() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    let channel = client.open_session().expect("open");
    pump(&mut client, &mut server);
    server.close(ChannelId(0)).expect("close");
    drop(server.take_output());
    // Before the client sees the CLOSE, it asks for a shell.
    client
        .channel_request(channel, ironssh_pdu::ChannelRequestKind::Shell, true)
        .expect("request");
    server.receive(&client.take_output()).expect("server");
    assert!(server.take_output().is_empty(), "no reply after our CLOSE");
}

/// Round 3 bug: an `exec` command that is not UTF-8 ended the connection. It is refused, and the next runs.
#[test]
fn a_command_that_is_not_utf8_is_only_refused() {
    let (mut client, mut server, _) = pair(vec![AuthMethodKind::Password], Credentials::password("user", "secret"));
    let channel = client.open_session().expect("open");
    pump(&mut client, &mut server);
    let latin1 = ironssh_pdu::ChannelRequestKind::Other {
        name: "exec".to_owned(),
        data: b"\0\0\0\x04caf\xe9".to_vec(),
    };
    client.channel_request(channel, latin1, true).expect("request");
    let events = pump(&mut client, &mut server);
    assert!(events.contains(&Event::ChannelRequestResult {
        channel,
        success: false
    }));
    client
        .channel_request(channel, ironssh_pdu::ChannelRequestKind::Shell, true)
        .expect("request");
    let events = pump(&mut client, &mut server);
    assert!(events.contains(&Event::ChannelRequestResult { channel, success: true }));
}

/// Round 3 bug: the server never announced `server-sig-algs` (RFC 8308), without which OpenSSH does not
/// offer its RSA keys.
#[test]
fn the_server_announces_its_signature_algorithms() {
    let (client, _, _) = pair(vec![AuthMethodKind::Password], Credentials::password("user", "secret"));
    let algorithms = client.server_sig_algs().expect("server-sig-algs");
    assert!(algorithms.contains("rsa-sha2-512") && algorithms.contains("ssh-ed25519"));
    assert!(!algorithms.contains("ssh-rsa"));
}

/// Round 3 bug: a session number freed by a close kept its X11 permission for the next session.
#[test]
fn x11_permission_ends_with_its_session() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.allow_x11_forwarding = true;
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    pump(&mut client, &mut server);
    let first = client.open_session().expect("open");
    pump(&mut client, &mut server);
    let x11 = ironssh_pdu::ChannelRequestKind::X11 {
        single_connection: false,
        auth_protocol: "MIT-MAGIC-COOKIE-1".to_owned(),
        auth_cookie: "00".repeat(16),
        screen_number: 0,
    };
    client.channel_request(first, x11, true).expect("x11");
    pump(&mut client, &mut server);
    client.close_channel(first).expect("close");
    pump(&mut client, &mut server);
    client.open_session().expect("open");
    pump(&mut client, &mut server);
    assert!(server.open_x11(ChannelId(0), "127.0.0.1", 6000).is_err());
}

/// Round 6 bug: the principals of a host certificate were compared as names, not as the patterns OpenSSH takes
/// them for (`*.example.com`).
#[test]
fn a_host_certificate_for_a_pattern() {
    use ironssh_connector::{HostKey, KnownHostStatus, KnownHosts};

    let ca = SshPrivateKey::generate_ed25519(None, None).expect("key");
    let host = SshPrivateKey::generate_ed25519(None, None).expect("key");
    let certificate = HostKey::parse(&host_certificate(&host, &ca, "*.Example.test")).expect("certificate");
    let ca = HostKey::parse(UserKey::from_picky(ca).expect("key").public_key_blob()).expect("key");
    let (known, _) = KnownHosts::parse(&KnownHosts::cert_authority_line("*", &ca));
    assert_eq!(known.check("a.example.test", &certificate), KnownHostStatus::Trusted);
    assert_eq!(
        known.check("a.example.org", &certificate),
        KnownHostStatus::InvalidCertificate
    );
}

/// Round 6 bug: a channel open or global request with a path that is not UTF-8 ended the connection instead of
/// being refused.
#[test]
fn malformed_opens_and_global_requests_are_refused() {
    use ironssh_pdu::{ChannelType, GlobalRequestKind};

    let (mut client, mut server, events) =
        pair(vec![AuthMethodKind::Password], Credentials::password("user", "secret"));
    assert!(events.contains(&Event::Authenticated));
    let path = b"\0\0\0\x05/caf\xe9";
    let channel = client
        .open_channel(ChannelType::Other {
            name: "direct-streamlocal@openssh.com".to_owned(),
            data: [&path[..], &[0; 8]].concat(),
        })
        .expect("open");
    client
        .global_request(
            GlobalRequestKind::Other {
                name: "streamlocal-forward@openssh.com".to_owned(),
                data: path.to_vec(),
            },
            true,
        )
        .expect("request");
    let events = try_pump_both(&mut client, &mut server).expect("the connection goes on");
    assert!(
        matches!(&events[..], [
            Event::ChannelOpenFailed { channel: failed, .. },
            Event::GlobalRequestResult { success: false, .. },
        ] if *failed == channel),
        "{events:?}"
    );
    client.open_session().expect("open");
    assert!(matches!(pump(&mut client, &mut server)[..], [Event::ChannelOpened(_)]));
}

/// [`try_pump`], returning the server's error too.
fn try_pump_both(client: &mut ClientConnector, server: &mut ServerConnector) -> Result<Vec<Event>, ConnectorError> {
    server.receive(&client.take_output())?;
    try_pump(client, server)
}

/// Round 7 bug: the number of a closed channel went to the next one, so a late write or close on the old
/// channel reached the new one; and on the server a late call was a protocol error instead of a closed
/// channel's.
#[test]
fn channel_numbers_are_not_reused() {
    let (mut client, mut server, _) = pair(vec![AuthMethodKind::Password], Credentials::password("user", "secret"));
    let first = client.open_session().unwrap();
    pump(&mut client, &mut server);
    client.close_channel(first).unwrap();
    pump(&mut client, &mut server);
    let second = client.open_session().unwrap();
    pump(&mut client, &mut server);
    assert_ne!(first, second);
    client.send_data(first, b"late").expect_err("a closed channel");
    client.close_channel(first).expect_err("a closed channel");
    // The server gave the first channel the number 0.
    for result in [
        server.send_data(ChannelId(0), b"late"),
        server.send_stderr(ChannelId(0), b"late"),
        server.exit_status(ChannelId(0), 0),
        server.send_eof(ChannelId(0)),
        server.close(ChannelId(0)),
    ] {
        assert!(matches!(result, Err(ConnectorError::InvalidState { .. })), "{result:?}");
    }
}

/// Round 7 bug: a channel the server opened took the number reserved for one of the client's still waiting
/// for the application's answer, and one replaced the other.
#[test]
fn a_channel_of_the_servers_beside_a_pending_open() {
    let mut config = ServerConfig::new(ed25519());
    config.delegate = true;
    let mut server = ServerConnector::new(config).unwrap();
    let mut client = ClientConnector::new(Config::new(
        Credentials::password("user", "secret"),
        HostKeyPolicy::AcceptAny,
    ))
    .unwrap();
    let mut pending = None;
    let mut session = None;
    loop {
        let (to_server, to_client) = (client.take_output(), server.take_output());
        if to_server.is_empty() && to_client.is_empty() {
            break;
        }
        server.receive(&to_server).unwrap();
        client.receive(&to_client).unwrap();
        while let Some(event) = server.poll_event() {
            match event {
                ServerEvent::AuthRequest { .. } => server.accept_auth().unwrap(),
                ServerEvent::ChannelOpenRequest { channel, .. } => pending = Some(channel),
                _ => {}
            }
        }
        while let Some(event) = client.poll_event() {
            if event == Event::Authenticated {
                session = Some(client.open_session().unwrap());
            }
        }
    }
    let (pending, session) = (pending.unwrap(), session.unwrap());
    server.add_forward("127.0.0.1", 80);
    let forwarded = server.open_forwarded("127.0.0.1", 80, "198.51.100.7", 5555).unwrap();
    assert_ne!(pending, forwarded);
    server.accept_channel(pending).unwrap();
    client.receive(&server.take_output()).unwrap();
    assert!(core::iter::from_fn(|| client.poll_event()).any(|event| event == Event::ChannelOpened(session)));
}

/// Round 7 bug: the server granted window on a channel after its own close, by when the client may have
/// forgotten the channel.
#[test]
fn no_window_after_the_servers_close() {
    let (mut client, mut server, _) = pair(vec![AuthMethodKind::Password], Credentials::password("user", "secret"));
    let channel = client.open_session().unwrap();
    pump(&mut client, &mut server);
    server.close(ChannelId(0)).unwrap();
    // On its way when the server closes.
    client.send_data(channel, &vec![0; 1_500_000]).unwrap();
    server.receive(&client.take_output()).unwrap();
    client
        .receive(&server.take_output())
        .expect("nothing for a closed channel");
}

/// Round 9 bug: closing a channel dropped the data still waiting for the server's window.
#[test]
fn a_close_waits_for_the_queued_data() {
    use ironssh_connector::ServerEvent;

    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.direct_tcpip_targets.push(("echo".to_owned(), 7));
    server_config.auto_window_adjust = false;
    let mut server = ServerConnector::new(server_config).expect("server");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("client");
    let mut run = |client: &mut ClientConnector, consume: bool| {
        let (mut received, mut closed) = (0, false);
        loop {
            let (up, down) = (client.take_output(), server.take_output());
            if up.is_empty() && down.is_empty() {
                return (received, closed);
            }
            server.receive(&up).expect("server");
            client.receive(&down).expect("client");
            while let Some(event) = server.poll_event() {
                match event {
                    ServerEvent::Data { channel, data } => {
                        received += data.len();
                        if consume {
                            server.consume(channel, data.len()).expect("consume");
                        }
                    }
                    ServerEvent::Closed(_) => closed = true,
                    _ => {}
                }
            }
        }
    };
    run(&mut client, true);
    let channel = client
        .open_channel(ironssh_pdu::ChannelType::DirectTcpip {
            host_to_connect: "echo".to_owned(),
            port_to_connect: 7,
            originator_address: "127.0.0.1".to_owned(),
            originator_port: 1,
        })
        .expect("open");
    run(&mut client, true);
    const LEN: usize = 5 << 20;
    client.send_data(channel, &vec![b'x'; LEN]).expect("data");
    client.close_channel(channel).expect("close");
    client.send_data(channel, b"more").expect_err("a closed channel");
    let (received, closed) = run(&mut client, true);
    assert_eq!(received, LEN);
    assert!(closed);
}

/// Round 9 bug: the server left rekeying to the client, so with one that never does the keys lasted for good
/// (and `chacha20-poly1305` came back to the same nonces after 2^32 packets).
#[test]
fn the_server_rekeys_by_itself() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.rekey_after_bytes = Some(1 << 20);
    let mut server = ServerConnector::new(server_config).expect("server");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config.rekey_after_bytes = None;
    let mut client = ClientConnector::new(config).expect("client");
    pump(&mut client, &mut server);
    let channel = client.open_session().expect("open");
    pump(&mut client, &mut server);
    let mut exchanges = 0;
    let mut received = 0;
    // 3 MiB down: two or three rekeys.
    server.send_data(ChannelId(0), &vec![b'x'; 3 << 20]).expect("data");
    loop {
        let (up, down) = (client.take_output(), server.take_output());
        if up.is_empty() && down.is_empty() {
            break;
        }
        server.receive(&up).expect("server");
        client.receive(&down).expect("client");
        while let Some(event) = server.poll_event() {
            exchanges += usize::from(event == ServerEvent::KeyExchangeDone);
        }
        while let Some(event) = client.poll_event() {
            if let Event::ChannelData { data, .. } = event {
                received += data.len();
            }
        }
    }
    assert_eq!(received, 3 << 20);
    assert!((2..=3).contains(&exchanges), "{exchanges} exchanges");
    client.close_channel(channel).expect("still open");
}

/// Round 11 bug: a forward cancelled before the server's answer to it counted as active once the answer came, so
/// its channels were still accepted.
#[test]
fn a_forward_cancelled_before_its_answer_opens_nothing() {
    for cancelled in [false, true] {
        let mut server_config = ServerConfig::new(ed25519());
        server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
        server_config.allow_tcpip_forward = true;
        server_config.allow_streamlocal_forward = true;
        let mut server = ServerConnector::new(server_config).expect("test harness");
        let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::Password];
        let mut client = ClientConnector::new(config).expect("test harness");
        pump(&mut client, &mut server);

        client.tcpip_forward("localhost", 7000).expect("forward");
        client.streamlocal_forward("/run/socket").expect("forward");
        server.receive(&client.take_output()).expect("requests");
        server.open_forwarded("localhost", 7000, "peer", 1).expect("open");
        server.open_forwarded_streamlocal("/run/socket").expect("open");
        // Both answers and both channels are on their way when the client changes its mind.
        if cancelled {
            for cancel in [
                ironssh_pdu::GlobalRequestKind::CancelTcpipForward {
                    address_to_bind: "localhost".to_owned(),
                    port_to_bind: 7000,
                },
                ironssh_pdu::GlobalRequestKind::CancelStreamlocalForward {
                    socket_path: "/run/socket".to_owned(),
                },
            ] {
                client.global_request(cancel, true).expect("cancel");
            }
        }
        let opened = pump(&mut client, &mut server)
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    Event::ForwardedChannelOpened { .. } | Event::ForwardedStreamlocalOpened { .. }
                )
            })
            .count();
        assert_eq!(opened, if cancelled { 0 } else { 2 });
    }
}

/// A client past the key exchange whose own login failed (it has no method to try), to send requests of its own.
fn before_login(configure: impl FnOnce(&mut ServerConfig)) -> (ClientConnector, ServerConnector) {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    configure(&mut server_config);
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", ""), HostKeyPolicy::AcceptAny);
    config.auth_methods = Vec::new();
    let mut client = ClientConnector::new(config).expect("test harness");
    let error = try_pump(&mut client, &mut server).expect_err("no method");
    assert!(matches!(error, ConnectorError::AuthenticationFailed { .. }), "{error}");
    (client, server)
}

fn userauth(method: ironssh_pdu::AuthMethod) -> Vec<u8> {
    ironssh_pdu::encode_vec(&ironssh_pdu::Message::UserauthRequest(ironssh_pdu::UserauthRequest {
        user_name: "user".to_owned(),
        service_name: "ssh-connection".to_owned(),
        method,
    }))
    .expect("encode")
}

fn password(password: &str, new_password: Option<&str>) -> Vec<u8> {
    userauth(ironssh_pdu::AuthMethod::Password(ironssh_pdu::PasswordAuth {
        password: password.to_owned(),
        new_password: new_password.map(str::to_owned),
    }))
}

/// Round 13 bug: a password change request logged in with the old password, and its success told the client
/// that the password was changed (RFC 4252 section 8).
#[test]
fn a_password_change_is_refused() {
    for delegate in [false, true] {
        let (mut client, mut server) = before_login(|config| config.delegate = delegate);
        client.send_raw_payload(&password("secret", Some("new"))).expect("send");
        server.receive(&client.take_output()).expect("server");
        assert!(!server.is_authenticated());
        while let Some(event) = server.poll_event() {
            assert!(!matches!(event, ServerEvent::AuthRequest { .. }), "{event:?}");
        }
        client.send_raw_payload(&password("secret", None)).expect("send");
        server.receive(&client.take_output()).expect("server");
        assert_eq!(server.is_authenticated(), !delegate);
    }
}

/// Round 13 bugs: a request sent before the answer to the last ended the connection in delegate mode, and one
/// after the success did in every mode (RFC 4252 sections 5.1 and 5.3).
#[test]
fn authentication_requests_sent_ahead() {
    let (mut client, mut server) = before_login(|config| config.delegate = true);
    for attempt in ["one", "two", "three"] {
        client.send_raw_payload(&password(attempt, None)).expect("send");
    }
    server.receive(&client.take_output()).expect("server");
    let mut next = || {
        while let Some(event) = server.poll_event() {
            if let ServerEvent::AuthRequest { attempt, .. } = event {
                let ironssh_connector::AuthAttempt::Password(password) = attempt else {
                    panic!("{attempt:?}");
                };
                assert_eq!(server.poll_event(), None, "one at a time");
                if password.as_str() == "two" {
                    server.accept_auth().expect("accept");
                } else {
                    server.reject_auth().expect("reject");
                }
                return Some(password.to_string());
            }
        }
        None
    };
    assert_eq!(
        (next().as_deref(), next().as_deref(), next()),
        (Some("one"), Some("two"), None)
    );

    let (mut client, mut server) = before_login(|_| {});
    for _ in 0..2 {
        client.send_raw_payload(&password("secret", None)).expect("send");
    }
    server.receive(&client.take_output()).expect("server");
    assert!(server.is_authenticated());
}

/// Round 13 bug: messages the server does not know, and answers to an exchange that is over, ended the
/// connection instead of being answered with `SSH_MSG_UNIMPLEMENTED` (RFC 4253 section 11.4).
#[test]
fn unknown_messages_are_unimplemented() {
    let (mut client, mut server) = before_login(|_| {});
    // A vendor's message, and `SSH_MSG_USERAUTH_INFO_RESPONSE` without prompts.
    for payload in [&[192u8, 1, 2][..], &[61, 0, 0, 0, 0]] {
        client.send_raw_payload(payload).expect("send");
        server.receive(&client.take_output()).expect("server");
        client.receive(&server.take_output()).expect("client");
    }
    client.send_raw_payload(&password("secret", None)).expect("send");
    client.send_raw_payload(&[192]).expect("send");
    server.receive(&client.take_output()).expect("server");
    assert!(server.is_authenticated());
}

/// Round 13 bug: a key was accepted for signing (`SSH_MSG_USERAUTH_PK_OK`) with an algorithm the server does
/// not check signatures of, or that is not the key's.
#[test]
fn key_queries_with_algorithms_the_server_cannot_check() {
    let key = ed25519();
    for (algorithm, accepted) in [
        ("ssh-ed25519", true),
        ("sk-ssh-ed25519@openssh.com", false),
        ("rsa-sha2-256", false),
        ("ssh-ed25519-cert-v01@openssh.com", false),
    ] {
        for delegate in [false, true] {
            let (mut client, mut server) = before_login(|config| {
                config.delegate = delegate;
                config
                    .authorized_keys
                    .push(("user".to_owned(), key.public_key_blob().to_vec()));
            });
            let query = userauth(ironssh_pdu::AuthMethod::PublicKey {
                algorithm: algorithm.to_owned(),
                public_key: key.public_key_blob().to_vec(),
                signature: None,
            });
            client.send_raw_payload(&query).expect("send");
            server.receive(&client.take_output()).expect("server");
            let error = client.receive(&server.take_output()).expect_err("no query of its own");
            let refused = matches!(error, ConnectorError::AuthenticationFailed { .. });
            assert_eq!(refused, !accepted, "{algorithm}: {error}");
        }
    }
}

/// Round 13 bug: when the login's success itself made a rekey due, delayed compression never started on the
/// server's side.
#[test]
fn compression_starts_before_a_rekey_right_after_the_login() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.rekey_after_bytes = Some(1);
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config.algorithms.prefer_compression();
    let mut client = ClientConnector::new(config).expect("test harness");
    let mut events = Vec::new();
    // It rekeys all the time: a few rounds are enough.
    for _ in 0..30 {
        server.receive(&client.take_output()).expect("server");
        client.receive(&server.take_output()).expect("client");
        events.extend(core::iter::from_fn(|| client.poll_event()));
    }
    assert!(events.contains(&Event::Authenticated), "{events:?}");
}

fn send(client: &mut ClientConnector, message: &ironssh_pdu::Message) {
    let payload = ironssh_pdu::encode_vec(message).expect("encode");
    client.send_raw_payload(&payload).expect("send");
}

fn logged_in(configure: impl FnOnce(&mut ServerConfig)) -> (ClientConnector, ServerConnector) {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    configure(&mut server_config);
    let mut server = ServerConnector::new(server_config).expect("test harness");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("test harness");
    for _ in 0..20 {
        server.receive(&client.take_output()).expect("server");
        while let Some(event) = server.poll_event() {
            if matches!(event, ServerEvent::AuthRequest { .. }) {
                server.accept_auth().expect("accept");
            }
        }
        client.receive(&server.take_output()).expect("client");
        while client.poll_event().is_some() {}
    }
    assert!(client.is_authenticated() && server.is_authenticated());
    (client, server)
}

/// Round 15 bug: what a client sent on a channel it had not confirmed was answered on its channel 0, which may be
/// another one, as its number was not known yet.
#[test]
fn messages_on_an_unconfirmed_channel_are_an_error() {
    use ironssh_pdu::{ChannelClose, ChannelData, ChannelEof, ChannelRequest, ChannelRequestKind, ChannelWindowAdjust};
    for delegate in [false, true] {
        for case in 0..5 {
            let (mut client, mut server) = logged_in(|config| config.delegate = delegate);
            server.add_forward("localhost", 80);
            let ChannelId(recipient_channel) = server.open_forwarded("localhost", 80, "h", 1).expect("open");
            drop(server.take_output());
            let message = match case {
                0 => ironssh_pdu::Message::ChannelClose(ChannelClose { recipient_channel }),
                1 => ironssh_pdu::Message::ChannelEof(ChannelEof { recipient_channel }),
                2 => ironssh_pdu::Message::ChannelData(ChannelData {
                    recipient_channel,
                    data: b"early".to_vec(),
                }),
                3 => ironssh_pdu::Message::ChannelWindowAdjust(ChannelWindowAdjust {
                    recipient_channel,
                    bytes_to_add: 1,
                }),
                _ => ironssh_pdu::Message::ChannelRequest(ChannelRequest {
                    recipient_channel,
                    want_reply: true,
                    request: ChannelRequestKind::Shell,
                }),
            };
            send(&mut client, &message);
            server
                .receive(&client.take_output())
                .expect_err("a message before the confirmation");
            assert!(server.take_output().is_empty(), "case {case}: answered");
        }
    }
}

/// Runs `request` on `channel`: whether the server accepted it, and the events it had of it.
fn ask(
    client: &mut ClientConnector,
    server: &mut ServerConnector,
    channel: ChannelId,
    request: ironssh_pdu::ChannelRequestKind,
) -> (bool, usize) {
    client.channel_request(channel, request, true).expect("request");
    server.receive(&client.take_output()).expect("server");
    let events = core::iter::from_fn(|| server.poll_event()).count();
    client.receive(&server.take_output()).expect("client");
    let accepted = core::iter::from_fn(|| client.poll_event()).find_map(|event| match event {
        Event::ChannelRequestResult { success, .. } => Some(success),
        _ => None,
    });
    (accepted.expect("an answer"), events)
}

fn open(client: &mut ClientConnector, server: &mut ServerConnector) {
    server.receive(&client.take_output()).expect("server");
    while server.poll_event().is_some() {}
    client.receive(&server.take_output()).expect("client");
    while client.poll_event().is_some() {}
}

/// Round 15 bug: a second `exec`, `shell` or `subsystem` on a channel was accepted; only one of them can succeed
/// (RFC 4254 section 6.5).
#[test]
fn one_program_per_channel() {
    use ironssh_pdu::ChannelRequestKind::{Env, Exec, Shell, Subsystem};
    let (mut client, mut server) = logged_in(|_| {});
    let first = [
        Shell,
        Exec {
            command: "id".to_owned(),
        },
        Subsystem {
            name: "sftp".to_owned(),
        },
    ];
    for request in first.clone() {
        let channel = client.open_session().expect("open");
        open(&mut client, &mut server);
        let env = Env {
            name: "A".to_owned(),
            value: "b".to_owned(),
        };
        assert_eq!(ask(&mut client, &mut server, channel, env), (true, 1));
        assert_eq!(ask(&mut client, &mut server, channel, request), (true, 1));
        for second in first.clone() {
            assert_eq!(ask(&mut client, &mut server, channel, second), (false, 0));
        }
    }
}

/// Round 15 bug: requests for a session (a program, a terminal, agent forwarding) were accepted on the channel of a
/// forwarded connection.
#[test]
fn session_requests_need_a_session() {
    use ironssh_pdu::ChannelRequestKind::{Other, Shell};
    let (mut client, mut server) = logged_in(|config| {
        config.direct_tcpip_targets.push(("echo".to_owned(), 7));
        config.allow_agent_forwarding = true;
    });
    let channel = client.open_direct_tcpip("echo", 7, "h", 1).expect("open");
    open(&mut client, &mut server);
    let agent = Other {
        name: "auth-agent-req@openssh.com".to_owned(),
        data: Vec::new(),
    };
    for request in [Shell, agent] {
        assert_eq!(ask(&mut client, &mut server, channel, request), (false, 0));
    }
}

/// Round 15 bug: a client could send lines before its identification without end; only a server may send any
/// (RFC 4253 section 4.2).
#[test]
fn a_client_identifies_itself_first() {
    let mut server = ServerConnector::new(ServerConfig::new(ed25519())).expect("test harness");
    server
        .receive(b"GET / HTTP/1.1\r\n")
        .expect_err("not an identification");
}

/// The payload of a `keepalive@openssh.com` global request, which every peer answers.
fn keepalive_request() -> ironssh_pdu::Message {
    ironssh_pdu::Message::GlobalRequest(ironssh_pdu::GlobalRequest {
        want_reply: true,
        request: ironssh_pdu::GlobalRequestKind::Other {
            name: "keepalive@openssh.com".to_owned(),
            data: Vec::new(),
        },
    })
}

/// A disconnect during a key exchange waited for the end of it, which nobody waits for: the client never heard why
/// (RFC 4253 section 7.1 allows the message then).
#[test]
fn a_disconnect_does_not_wait_for_the_key_exchange() {
    use ConnectorError;
    use ironssh_pdu::DisconnectReason;

    let expect_reason = |result: Result<(), ConnectorError>, expected: &str| match result {
        Err(ConnectorError::Disconnected { description, .. }) => assert_eq!(description, expected),
        other => panic!("{other:?}"),
    };

    // Before the first one.
    let config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    let mut client = ClientConnector::new(config).unwrap();
    let mut server = ServerConnector::new(ServerConfig::new(ed25519())).unwrap();
    server.disconnect(DisconnectReason::BY_APPLICATION, "too late").unwrap();
    expect_reason(client.receive(&server.take_output()), "too late");

    // In a later one.
    let (mut client, mut server) = logged_in(|_| {});
    server.rekey().unwrap();
    server
        .disconnect(DisconnectReason::BY_APPLICATION, "going down")
        .unwrap();
    expect_reason(client.receive(&server.take_output()), "going down");
}

/// The client's answers to the server's channel requests ended the connection.
#[test]
fn the_client_answers_the_servers_requests() {
    use ironssh_pdu::ChannelRequestKind;

    let (mut client, mut server) = logged_in(|_| {});
    client.open_session().unwrap();
    server.receive(&client.take_output()).unwrap();
    let channel = ChannelId(0);
    let request = ChannelRequestKind::Other {
        name: "keepalive@openssh.com".to_owned(),
        data: Vec::new(),
    };
    server.send_channel_request(channel, request, true).unwrap();
    client.receive(&server.take_output()).unwrap();
    server.receive(&client.take_output()).unwrap();
    let answers: Vec<ServerEvent> = core::iter::from_fn(|| server.poll_event()).collect();
    assert_eq!(
        answers,
        [ServerEvent::ChannelRequestResult {
            channel,
            success: false
        }]
    );

    // One answer per request.
    send(
        &mut client,
        &ironssh_pdu::Message::ChannelSuccess(ironssh_pdu::ChannelSuccess {
            recipient_channel: channel.0,
        }),
    );
    assert!(server.receive(&client.take_output()).is_err());
}

/// The answers to requests that come during a key exchange wait for its end: a peer that starts one, or never answers
/// ours, and goes on asking, made them pile up without bound.
#[test]
fn answers_held_by_a_key_exchange_are_bounded() {
    const REQUESTS: usize = 100_000;

    let (mut client, mut server) = logged_in(|_| {});
    server.rekey().unwrap();
    // The client does not see it, and goes on.
    let mut held = Ok(());
    for _ in 0..REQUESTS / 100 {
        for _ in 0..100 {
            send(&mut client, &keepalive_request());
        }
        held = server.receive(&client.take_output());
        if held.is_err() {
            break;
        }
    }
    assert!(held.is_err(), "{REQUESTS} answers are held");

    let (mut client, mut server) = logged_in(|_| {});
    client.rekey().unwrap();
    let request = ironssh_pdu::encode_vec(&keepalive_request()).unwrap();
    let mut held = Ok(());
    for _ in 0..REQUESTS / 100 {
        for _ in 0..100 {
            server.send_payload(&request).unwrap();
        }
        held = client.receive(&server.take_output());
        if held.is_err() {
            break;
        }
    }
    assert!(held.is_err(), "{REQUESTS} answers are held");
}

/// OpenSSH says whether it supports the strict key exchange in the first one only: it stays in force, but was reported
/// as off after the next.
#[test]
fn a_strict_key_exchange_stays_strict() {
    let (mut client, mut server) = logged_in(|_| {});
    assert!(client.negotiated().unwrap().strict_kex);
    client.rekey().unwrap();
    pump(&mut client, &mut server);
    assert!(client.negotiated().unwrap().strict_kex);
}

/// Some servers answer a request that they do not know with `SSH_MSG_UNIMPLEMENTED`: it is an answer, or those that
/// follow go to the wrong requests.
#[test]
fn an_unimplemented_request_is_refused() {
    let (mut client, mut server) = logged_in(|config| config.delegate = true);
    let results = |client: &mut ClientConnector| -> Vec<Event> {
        core::iter::from_fn(|| client.poll_event())
            .filter(|event| {
                matches!(
                    event,
                    Event::GlobalRequestResult { .. } | Event::ChannelRequestResult { .. }
                )
            })
            .collect()
    };
    // A strict key exchange starts the numbers again at 0: the service request, the `none` request, the login.
    client.keepalive().unwrap();
    client.tcpip_forward("localhost", 0).unwrap();
    server.receive(&client.take_output()).unwrap();
    let unimplemented = |sequence_number| {
        ironssh_pdu::encode_vec(&ironssh_pdu::Message::Unimplemented(ironssh_pdu::Unimplemented {
            sequence_number,
        }))
        .unwrap()
    };
    // About something else: no answer.
    server.send_payload(&unimplemented(77)).unwrap();
    server.send_payload(&unimplemented(3)).unwrap();
    server.global_reply(Some(40_022u32.to_be_bytes().to_vec())).unwrap();
    client.receive(&server.take_output()).unwrap();
    assert_eq!(
        results(&mut client),
        [
            Event::GlobalRequestResult {
                success: false,
                data: Vec::new()
            },
            Event::GlobalRequestResult {
                success: true,
                data: 40_022u32.to_be_bytes().to_vec()
            }
        ]
    );
}

/// Many channels that echo, while both sides start key exchanges all the time and the bytes arrive in slices of any size.
#[test]
fn many_channels_through_constant_rekeys() {
    const CHANNELS: u32 = 40;
    const LENGTH: usize = 300_000;

    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.rekey_after_bytes = Some(200_000);
    let mut server = ServerConnector::new(server_config).unwrap();
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config.rekey_after_bytes = Some(150_000);
    let mut client = ClientConnector::new(config).unwrap();

    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut random = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % u64::try_from(below).unwrap()).unwrap()
    };
    let byte = |channel: u32, at: usize| u8::try_from((at * 7 + usize::try_from(channel).unwrap() * 13) % 251).unwrap();
    let (mut to_server, mut to_client) = (Vec::new(), Vec::new());
    let mut received = std::collections::BTreeMap::<u32, usize>::new();
    let mut sent = std::collections::BTreeMap::<u32, usize>::new();
    let (mut closed, mut rekeys, mut steps) = (0, 0, 0u32);
    while closed < CHANNELS {
        steps += 1;
        assert!(steps < 2_000_000, "stuck: {closed} closed, {received:?}");
        to_server.extend(client.take_output());
        to_client.extend(server.take_output());
        let count = random(60_000).min(to_server.len());
        server.receive(&to_server[..count]).expect("server");
        to_server.drain(..count);
        while let Some(event) = server.poll_event() {
            match event {
                ServerEvent::Data { channel, data } => server.send_data(channel, &data).unwrap(),
                ServerEvent::Eof(channel) => server.close(channel).unwrap(),
                ServerEvent::KeyExchangeDone => rekeys += 1,
                _ => {}
            }
        }
        let count = random(60_000).min(to_client.len());
        client.receive(&to_client[..count]).expect("client");
        to_client.drain(..count);
        while let Some(event) = client.poll_event() {
            match event {
                Event::Authenticated => {
                    for _ in 0..CHANNELS {
                        client.open_session().unwrap();
                    }
                }
                Event::ChannelOpened(ChannelId(id)) => {
                    sent.insert(id, 0);
                }
                Event::ChannelData {
                    channel: ChannelId(id),
                    data,
                } => {
                    let at = received.entry(id).or_default();
                    for (i, value) in data.iter().enumerate() {
                        assert_eq!(*value, byte(id, *at + i), "channel {id}");
                    }
                    *at += data.len();
                }
                Event::ChannelClosed(ChannelId(id)) => {
                    assert_eq!(received.get(&id), Some(&LENGTH), "channel {id}");
                    closed += 1;
                }
                _ => {}
            }
        }
        for (&id, at) in &mut sent {
            if *at < LENGTH && random(4) == 0 {
                let count = (1 + random(20_000)).min(LENGTH - *at);
                let data: Vec<u8> = (*at..*at + count).map(|at| byte(id, at)).collect();
                client.send_data(ChannelId(id), &data).unwrap();
                *at += count;
                if *at == LENGTH {
                    client.send_eof(ChannelId(id)).unwrap();
                }
            }
        }
    }
    assert!(rekeys > 20, "{rekeys} key exchanges");
}

fn password_config() -> Config {
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config
}

/// The channels that the server opens count too: a client that never answers them, and asks for more, made them pile
/// up.
#[test]
fn channels_of_the_server_are_bounded() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.passwords.push(("user".to_owned(), "secret".to_owned()));
    server_config.allow_tcpip_forward = true;
    server_config.max_channels = 2;
    let mut server = ServerConnector::new(server_config).unwrap();
    let mut client = ClientConnector::new(password_config()).unwrap();
    while !matches!(server.poll_event(), Some(ServerEvent::TcpipForward { .. })) {
        client.receive(&server.take_output()).unwrap();
        while let Some(event) = client.poll_event() {
            if event == Event::Authenticated {
                client.tcpip_forward("localhost", 8080).unwrap();
            }
        }
        server.receive(&client.take_output()).unwrap();
    }
    for opened in [true, true, false] {
        assert_eq!(
            server.open_forwarded("localhost", 8080, "198.51.100.7", 5555).is_ok(),
            opened
        );
    }
}

/// The connections that are not logged in yet are counted together; the others are not.
#[test]
fn connections_before_the_login_are_bounded() {
    let mut config = ServerConfig::new(ed25519());
    config.passwords.push(("user".to_owned(), "secret".to_owned()));
    config.login_slots = LoginSlots::new(2);
    let first = ServerConnector::new(config.clone()).unwrap();
    let mut second = ServerConnector::new(config.clone()).unwrap();
    assert!(matches!(
        ServerConnector::new(config.clone()),
        Err(ConnectorError::TooManyLogins)
    ));
    let mut client = ClientConnector::new(password_config()).unwrap();
    while !second.is_authenticated() {
        client.receive(&second.take_output()).unwrap();
        second.receive(&client.take_output()).unwrap();
    }
    assert_eq!(config.login_slots.used(), 1);
    drop(first);
    assert_eq!(config.login_slots.used(), 0);
}

/// A certificate without `permit-pty` and the like logged in to a server that let it do everything.
#[test]
fn a_certificate_login_does_what_the_certificate_permits() {
    use ironssh_connector::UserCertificateOptions;
    use ironssh_pdu::ChannelRequestKind::{Other, Pty, Shell, X11};

    let (authority, key) = (ed25519(), ed25519());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    // The last one is a listed key as well, whose certificate then says nothing.
    for (permit_all, is_listed) in [(true, false), (false, false), (false, true)] {
        let mut options = UserCertificateOptions::new("id", vec!["user".to_owned()], now, 600);
        options.permit_all = permit_all;
        let line = authority.sign_user_certificate(&key, &options).expect("certificate");
        let certified = key.clone().with_certificate(&line).expect("certificate");
        let mut server_config = ServerConfig::new(ed25519());
        if is_listed {
            server_config
                .authorized_keys
                .push(("user".to_owned(), certified.userauth_public_key().to_vec()));
        } else {
            server_config.trusted_user_ca_keys = vec![authority.public_key_blob().to_vec()];
        }
        server_config.allow_tcpip_forward = true;
        server_config.allow_streamlocal_forward = true;
        server_config.allow_agent_forwarding = true;
        server_config.allow_x11_forwarding = true;
        server_config.direct_tcpip_targets.push(("echo".to_owned(), 7));
        server_config.direct_streamlocal_targets.push("/run/echo".to_owned());
        let mut server = ServerConnector::new(server_config).expect("server");
        let mut config = Config::new(Credentials::private_key("user", certified), HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::PublicKey];
        let mut client = ClientConnector::new(config).expect("client");
        pump(&mut client, &mut server);
        assert!(client.is_authenticated());

        let permitted = permit_all || is_listed;
        let channel = client.open_session().expect("open");
        open(&mut client, &mut server);
        let pty = Pty(ironssh_pdu::PtyRequest {
            term: "xterm".to_owned(),
            width_chars: 80,
            height_rows: 24,
            width_pixels: 0,
            height_pixels: 0,
            modes: ironssh_pdu::TerminalModes::default(),
        });
        let agent = Other {
            name: "auth-agent-req@openssh.com".to_owned(),
            data: Vec::new(),
        };
        let x11 = X11 {
            single_connection: false,
            auth_protocol: "MIT-MAGIC-COOKIE-1".to_owned(),
            auth_cookie: "00".to_owned(),
            screen_number: 0,
        };
        for request in [pty, agent, x11] {
            assert_eq!(ask(&mut client, &mut server, channel, request).0, permitted);
        }
        assert!(ask(&mut client, &mut server, channel, Shell).0);

        client.open_direct_tcpip("echo", 7, "h", 1).expect("open");
        client.open_direct_streamlocal("/run/echo").expect("open");
        client.tcpip_forward("localhost", 8080).expect("forward");
        client.streamlocal_forward("/run/forwarded").expect("forward");
        let events = pump(&mut client, &mut server);
        let refusals = events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    Event::ChannelOpenFailed { .. } | Event::GlobalRequestResult { success: false, .. }
                )
            })
            .count();
        assert_eq!(refusals, if permitted { 0 } else { 4 }, "{events:?}");
    }
}

/// While the application decides on a login, no more than a few further requests are kept, however many tries there are.
#[test]
fn login_requests_that_wait_are_few() {
    let mut server_config = ServerConfig::new(ed25519());
    server_config.delegate = true;
    server_config.max_auth_tries = u32::MAX;
    let mut server = ServerConnector::new(server_config).expect("server");
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    let mut client = ClientConnector::new(config).expect("client");
    pump(&mut client, &mut server);
    let request = ironssh_pdu::Message::UserauthRequest(ironssh_pdu::UserauthRequest {
        user_name: "user".to_owned(),
        service_name: "ssh-connection".to_owned(),
        method: ironssh_pdu::AuthMethod::None,
    });
    for _ in 0..16 {
        send(&mut client, &request);
    }
    server.receive(&client.take_output()).expect("these wait");
    send(&mut client, &request);
    server.receive(&client.take_output()).expect_err("one too many");
}
