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
    let key = ed25519();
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
