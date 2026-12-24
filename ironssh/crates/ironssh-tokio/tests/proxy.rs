//! Client -> proxy (`proxy::relay`) -> server: the in-process test server, and the lab's OpenSSH when
//! `IRONSSH_TEST_SERVER`, `RDP_USERNAME` and `RDP_PASSWORD` are set. The proxy authenticates the client
//! itself and logs in upstream with other credentials, filters requests, and counts the data it relays.

mod common;

use std::time::Duration;

use ironssh_tokio::proxy::Upstream;
use ironssh_tokio::{AuthMethodKind, Config, Credentials, HostKeyPolicy, TokioError};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn alice(password: &str) -> Config {
    let mut config = Config::new(Credentials::password("alice", password), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config
}

#[tokio::test]
async fn credential_injection_exec_and_filtering() {
    let (client, log) = common::connect_through_proxy(alice("proxy-pass"), None, None).await;
    let client = client.expect("login through the proxy");
    let output = client.exec("echo hello").await.expect("exec");
    assert_eq!((output.stdout, output.exit_status), (b"hello\n".to_vec(), Some(0)));
    assert_eq!(client.exec("exit 3").await.expect("exec").exit_status, Some(3));

    // The filter refuses `exec forbidden`: the server never sees it.
    let mut channel = client.open_session().await.expect("session");
    assert!(matches!(
        channel.exec("forbidden").await,
        Err(TokioError::RequestRefused)
    ));
    drop(channel);

    let log = log.lock().expect("log");
    assert_eq!(log.logins, [("alice".to_owned(), "password")]);
    assert!(
        log.requests.iter().any(|r| r.contains("echo hello")),
        "{:?}",
        log.requests
    );
    assert!(log.refused.iter().any(|r| r.contains("forbidden")), "{:?}", log.refused);
    assert!(log.to_client >= 6);
}

#[tokio::test]
async fn the_proxy_judges_the_client_login() {
    let (client, log) = common::connect_through_proxy(alice("wrong"), None, None).await;
    let Err(error) = client else {
        panic!("a wrong proxy password must be refused");
    };
    assert!(error.to_string().contains("authentication"), "{error}");
    assert!(log.lock().expect("log").logins.is_empty());

    // A public key the proxy knows, while the upstream login stays a password.
    let key = common::ed25519();
    let mut config = Config::new(
        Credentials {
            username: "alice".to_owned(),
            password: None,
            private_keys: vec![common::ed25519(), key.clone()],
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::PublicKey];
    let (client, log) = common::connect_through_proxy(config, None, Some(key.public_key_blob().to_vec())).await;
    let client = client.expect("publickey to the proxy");
    assert_eq!(client.exec("echo key").await.expect("exec").stdout, b"key\n");
    assert_eq!(log.lock().expect("log").logins, [("alice".to_owned(), "publickey")]);

    // An upstream that refuses the injected credentials refuses the client's login, as a plain authentication
    // failure, and the filter hears why.
    let upstream = || {
        let mut config = common::injected_config();
        config.credentials.password = Some("not-the-secret".to_owned().into());
        Some(Upstream::new(
            Box::new(common::spawn_server(common::server_config(&[]))),
            config,
        ))
    };
    let (client, log) = common::connect_through_proxy_to(alice("proxy-pass"), Box::new(upstream), None).await;
    let Err(error) = client else {
        panic!("the upstream login failed");
    };
    assert!(error.to_string().contains("authentication"), "{error}");
    let failures = log.lock().expect("log").upstream_failures.clone();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("authentication"), "{failures:?}");
}

#[tokio::test]
async fn large_streams_both_ways_with_backpressure() {
    let (client, log) = common::connect_through_proxy(alice("proxy-pass"), None, None).await;
    let client = client.expect("login");
    // 6 MiB down, read slowly at first: the proxy holds the server back rather than buffering it all.
    let mut channel = client.open_session().await.expect("session");
    channel.exec("flood 6291456").await.expect("exec");
    let mut stream = channel.into_stream();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.expect("read");
    assert_eq!(received.len(), 6 << 20);

    // 3 MiB up and echoed back.
    let input: Vec<u8> = (0..3u32 << 20).map(|i| (i % 251) as u8).collect();
    let mut channel = client.open_session().await.expect("session");
    channel.exec("cat").await.expect("exec");
    let run = async {
        for chunk in input.chunks(64 * 1024) {
            channel.write(chunk).await.expect("write");
        }
        channel.eof().await.expect("eof");
        channel.collect().await.expect("collect")
    };
    let output = tokio::time::timeout(Duration::from_secs(60), run)
        .await
        .expect("no stall");
    assert!(
        output.stdout == input,
        "echoed {} of {}",
        output.stdout.len(),
        input.len()
    );
    assert_eq!(output.exit_status, Some(0));

    let log = log.lock().expect("log");
    assert_eq!(log.to_server, 3 << 20);
    assert_eq!(log.to_client, (6 << 20) + (3 << 20));
}

#[tokio::test]
async fn port_forwarding_through_the_proxy() {
    let (client, log) = common::connect_through_proxy(alice("proxy-pass"), None, None).await;
    let client = client.expect("login");
    // Local forwarding to the server's echo target; `blocked` is refused by the proxy.
    let originator = "127.0.0.1:50000".parse().expect("address");
    let refused = client.open_direct_tcpip("blocked", 7, originator).await;
    assert!(
        matches!(refused, Err(TokioError::ChannelOpenFailed { reason: 1, .. })),
        "{refused:?}"
    );
    let channel = client.open_direct_tcpip("echo", 7, originator).await.expect("open");
    let mut stream = channel.into_stream();
    let data = vec![7u8; 300_000];
    stream.write_all(&data).await.expect("write");
    let mut echoed = vec![0; data.len()];
    stream.read_exact(&mut echoed).await.expect("read");
    assert!(echoed == data);
    drop(stream);

    // Remote forwarding: the server's connection back comes through the proxy as a forwarded channel.
    let mut listener = client.forward_remote("127.0.0.1", 0).await.expect("tcpip-forward");
    let port = listener.port();
    let (channel, originator) = listener.accept().await.expect("forwarded channel");
    assert_eq!(originator, ("198.51.100.7".to_owned(), 5555));
    let mut received = Vec::new();
    channel.into_stream().read_to_end(&mut received).await.expect("read");
    assert_eq!(received, format!("forwarded to 127.0.0.1:{port}\n").into_bytes());
    // Port 7777 is the proxy's to refuse.
    assert!(client.forward_remote("127.0.0.1", 7777).await.is_err());
    // A Unix socket on the server, forwarded back through the proxy.
    let mut listener = client
        .forward_remote_socket("/tmp/app.sock")
        .await
        .expect("streamlocal-forward");
    let (channel, _) = listener.accept().await.expect("forwarded channel");
    let mut received = Vec::new();
    channel.into_stream().read_to_end(&mut received).await.expect("read");
    assert_eq!(received, b"forwarded to /tmp/app.sock\n");

    let log = log.lock().expect("log");
    assert!(log.refused.iter().any(|r| r.contains("blocked")));
    assert!(log.refused.iter().any(|r| r.contains("7777")));
    assert!(
        log.opened.iter().any(|o| o.contains("ForwardedTcpip")),
        "{:?}",
        log.opened
    );
    assert!(
        log.opened.iter().any(|o| o.contains("ForwardedStreamlocal")),
        "{:?}",
        log.opened
    );
}

/// Round 3 bug: the proxy answered a request it refused at once, ahead of the answer to an earlier request
/// still upstream, so the client (which matches answers in order, RFC 4254 section 4) took the refusal for
/// the earlier request and the upstream answer for the refused one.
#[tokio::test]
async fn refusals_wait_their_turn() {
    let (client, _log) = common::connect_through_proxy(alice("proxy-pass"), None, None).await;
    let client = client.expect("login");
    for _ in 0..5 {
        // Both sent before either is answered; 7777 is the proxy's to refuse.
        let (allowed, refused) = tokio::join!(
            client.forward_remote("127.0.0.1", 0),
            client.forward_remote("127.0.0.1", 7777)
        );
        assert!(allowed.is_ok(), "{:?}", allowed.err());
        assert!(refused.is_err());
    }
}

/// Live: through the proxy to the lab's OpenSSH, which the proxy logs in to with the lab account while the
/// client only knows the proxy's own password.
#[tokio::test]
async fn through_the_proxy_to_a_real_server() {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(server), Some(username), Some(password)) =
        (var("IRONSSH_TEST_SERVER"), var("RDP_USERNAME"), var("RDP_PASSWORD"))
    else {
        return;
    };
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let (server_for_upstream, account) = (server.clone(), username.clone());
    let upstream = move || {
        // The filter's `authenticate` is async in the trait; this test's upstream connects synchronously.
        let tcp = std::net::TcpStream::connect(&server_for_upstream).ok()?;
        tcp.set_nonblocking(true).ok()?;
        let stream = tokio::net::TcpStream::from_std(tcp).ok()?;
        let config = Config::new(
            Credentials::password(account.clone(), password.clone()),
            HostKeyPolicy::AcceptAny,
        );
        Some(Upstream::new(Box::new(stream), config))
    };
    let (client, log) = common::connect_through_proxy_to(alice("proxy-pass"), Box::new(upstream), None).await;
    let client = client.expect("login through the proxy to the real server");
    let output = client.exec("whoami").await.expect("exec");
    let account = username.rsplit_once('\\').map_or(username.as_str(), |(_, user)| user);
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .to_lowercase()
            .contains(&account.to_lowercase())
    );
    assert_eq!(output.exit_status, Some(0));

    // SFTP through the proxy: a file written, read back and removed.
    let sftp = client.sftp().await.expect("sftp");
    let home = sftp.realpath(".").await.expect("realpath").to_string();
    let path = format!(
        "{}/ironssh-proxy-{}.bin",
        home.trim_end_matches('/'),
        std::process::id()
    );
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    sftp.write_file(&path, &data).await.expect("write");
    assert!(sftp.read_file(&path).await.expect("read") == data);
    sftp.remove(&path).await.expect("remove");
    assert!(log.lock().expect("log").requests.iter().any(|r| r.contains("sftp")));
}

#[tokio::test]
async fn interactive_shell_through_the_proxy() {
    let (client, log) = common::connect_through_proxy(alice("proxy-pass"), None, None).await;
    let client = client.expect("login");
    let mut channel = client.open_session().await.expect("session");
    channel.env("GREETING", "salut").await.expect("env");
    channel.request_pty("vt100", 100, 30).await.expect("pty");
    channel.shell().await.expect("shell");
    channel.window_change(120, 40).await.expect("window-change");
    channel.write(b"env GREETING\npty\nexit 2\n").await.expect("write");
    let output = channel.collect().await.expect("collect");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "$ salut\n$ vt100 120x40\n$ ");
    assert_eq!(output.exit_status, Some(2));

    let mut channel = client.open_session().await.expect("session");
    channel.shell().await.expect("shell");
    channel.signal("INT").await.expect("signal");
    let output = channel.collect().await.expect("collect");
    assert_eq!(output.exit_status, Some(130));
    // The proxy finishes a recording once both sides closed the channel, just after the client saw it close.
    let recordings = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let recordings = log.lock().expect("log").recordings.clone();
            if recordings.len() == 2 {
                return recordings;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("two recordings");
    let log = log.lock().expect("log");
    for request in ["Env", "Pty", "Shell", "WindowChange", "Signal"] {
        assert!(
            log.requests.iter().any(|r| r.starts_with(request)),
            "{request}: {:?}",
            log.requests
        );
    }
    assert_eq!(log.exits, ["Status(2)", "Status(130)"]);

    // asciicast v2: the terminal from pty-req, the resize, and the output (input is not recorded).
    let first: Vec<&str> = recordings[0].lines().collect();
    assert!(
        first[0].starts_with(r#"{"version":2,"width":100,"height":30,"#),
        "{}",
        first[0]
    );
    assert!(first[0].ends_with(r#""env":{"TERM":"vt100"}}"#), "{}", first[0]);
    assert!(
        first.iter().any(|line| line.ends_with(r#","r","120x40"]"#)),
        "{first:?}"
    );
    let output: String = first
        .iter()
        .skip(1)
        .filter_map(|line| {
            line.split_once(r#","o",""#)
                .map(|(_, text)| text.trim_end_matches("\"]"))
        })
        .collect();
    assert_eq!(output, r"$ salut\n$ vt100 120x40\n$ ", "{first:?}");
    assert!(!recordings[0].contains("env GREETING"));
    assert!(recordings[1].contains(r#""o","$ ""#), "{}", recordings[1]);
}

/// A server that stops reading a channel holds the client back through the proxy, instead of the proxy
/// buffering everything the client writes.
/// A client that goes away with a recorded session still open: the proxy still closes the channel for the
/// filter, which finishes the recording.
#[tokio::test]
async fn a_session_open_when_the_client_leaves_is_still_recorded() {
    let (client, log) = common::connect_through_proxy(alice("proxy-pass"), None, None).await;
    let client = client.expect("login");
    let mut channel = client.open_session().await.expect("session");
    channel.request_pty("vt100", 80, 24).await.expect("pty");
    channel.shell().await.expect("shell");
    channel.write(b"pty\n").await.expect("write");
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("vt100") {
        match channel.next_event().await {
            Some(ironssh_tokio::ChannelEvent::Data(data)) => seen.extend(data),
            Some(_) => {}
            None => panic!("the channel ended"),
        }
    }
    drop(channel);
    drop(client);
    let recordings = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let recordings = log.lock().expect("log").recordings.clone();
            if !recordings.is_empty() {
                return recordings;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a recording");
    assert!(recordings[0].contains("vt100"), "{}", recordings[0]);
}

/// The login grace time also ends a login to a server that accepts the connection and says nothing.
#[tokio::test]
async fn a_silent_server() {
    let mut proxy = common::proxy_config();
    proxy.login_grace_time = Some(Duration::from_millis(500));
    let (server, _silent) = tokio::io::duplex(64 * 1024);
    let server = std::sync::Mutex::new(Some(server));
    let upstream = move || {
        server
            .lock()
            .expect("lock")
            .take()
            .map(|server| Upstream::new(Box::new(server), common::injected_config()))
    };
    let login = common::connect_through_proxy_with(alice("proxy-pass"), Box::new(upstream), None, proxy);
    let (client, _) = tokio::time::timeout(Duration::from_secs(60), login)
        .await
        .expect("the client is left waiting");
    let error = client.expect_err("no login").to_string();
    assert!(error.contains("grace"), "{error}");
}

/// A client that does not log in within `login_grace_time` is disconnected; one that logged in is not.
#[tokio::test]
async fn login_grace_time() {
    let mut proxy = common::proxy_config();
    proxy.login_grace_time = Some(Duration::from_millis(300));
    let (client_end, proxy_end) = tokio::io::duplex(64 * 1024);
    let filter = common::TestFilter {
        log: std::sync::Arc::default(),
        alice_key: None,
        upstream: Box::new(|| None),
        recorders: std::collections::HashMap::new(),
    };
    let relay = tokio::spawn(ironssh_tokio::proxy::relay(proxy_end, proxy.clone(), filter));
    let (mut reader, mut writer) = tokio::io::split(client_end);
    writer.write_all(b"SSH-2.0-idle\r\n").await.expect("write");
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), reader.read_to_end(&mut received))
        .await
        .expect("disconnected in time")
        .expect("read");
    assert!(received.starts_with(b"SSH-2.0-"));
    let result = relay.await.expect("relay task");
    assert!(
        matches!(&result, Err(TokioError::Closed { reason: Some(reason) }) if reason.contains("grace")),
        "{result:?}"
    );

    proxy.login_grace_time = Some(Duration::from_secs(5));
    let upstream = || {
        Some(Upstream::new(
            Box::new(common::spawn_server(common::server_config(&[]))),
            common::injected_config(),
        ))
    };
    let (client, _) = common::connect_through_proxy_with(alice("proxy-pass"), Box::new(upstream), None, proxy).await;
    let client = client.expect("login");
    tokio::time::sleep(Duration::from_millis(5500)).await;
    assert_eq!(client.exec("echo later").await.expect("exec").stdout, b"later\n");
}

/// The proxy keeps the upstream connection checked with the upstream login's keepalives: an idle session
/// lives on (the keepalive replies are the proxy's, the client never sees them), and once the server goes
/// silent the session ends after `keepalive_count_max` unanswered keepalives.
#[tokio::test(start_paused = true)]
async fn upstream_keepalives() {
    let cut = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let valve = std::sync::Arc::clone(&cut);
    let upstream = move || {
        // The server's bytes towards the proxy stop flowing (the connection stays open) once `cut` is set.
        let server = common::spawn_server(common::server_config(&[]));
        let (proxy_end, valve_end) = tokio::io::duplex(256 * 1024);
        let valve = std::sync::Arc::clone(&valve);
        tokio::spawn(async move {
            let (mut server_read, mut server_write) = tokio::io::split(server);
            let (mut valve_read, mut valve_write) = tokio::io::split(valve_end);
            let up = tokio::spawn(async move { tokio::io::copy(&mut valve_read, &mut server_write).await });
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = server_read.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if !valve.load(std::sync::atomic::Ordering::SeqCst) && valve_write.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            // Hold the proxy's side open while the server is cut off.
            let _ = up.await;
        });
        let mut config = common::injected_config();
        config.keepalive_interval = Some(Duration::from_millis(20));
        // More of them go out than may stay without an answer.
        config.keepalive_count_max = 50;
        Some(Upstream::new(Box::new(proxy_end), config))
    };
    let (client, _) = common::connect_through_proxy_to(alice("proxy-pass"), Box::new(upstream), None).await;
    let client = client.expect("login");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(client.exec("echo alive").await.expect("exec").stdout, b"alive\n");

    cut.store(true, std::sync::atomic::Ordering::SeqCst);
    let result = tokio::time::timeout(Duration::from_secs(60), client.exec("echo never")).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "the session must end once the server stops answering: {result:?}"
    );
}

#[tokio::test]
async fn a_stalled_server_holds_the_client_back() {
    let upstream = || {
        // This server never reopens a client's window: past its first 1 MiB, nothing more may come.
        let mut server = common::server_config(&[]);
        server.auto_window_adjust = false;
        Some(Upstream::new(
            Box::new(common::spawn_server_with(server, None)),
            common::injected_config(),
        ))
    };
    let (client, _) = common::connect_through_proxy_to(alice("proxy-pass"), Box::new(upstream), None).await;
    let client = client.expect("login");
    let mut channel = client.open_session().await.expect("session");
    channel.exec("cat").await.expect("exec");
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&accepted);
    let writer = tokio::spawn(async move {
        let chunk = vec![0u8; 64 * 1024];
        for _ in 0..256 {
            channel.write(&chunk).await.expect("write");
            counter.fetch_add(chunk.len(), std::sync::atomic::Ordering::Relaxed);
        }
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    let accepted = accepted.load(std::sync::atomic::Ordering::Relaxed);
    assert!(!writer.is_finished(), "all 16 MiB went through a stalled server");
    // The server's window, the proxy's queue and the client's own window and queue: a few MiB at most.
    assert!(accepted < 8 << 20, "{accepted} bytes accepted");
    writer.abort();
}

#[tokio::test]
async fn keyboard_interactive_to_the_proxy() {
    let mut config = alice("proxy-pass");
    config.auth_methods = vec![AuthMethodKind::KeyboardInteractive];
    let (client, log) = common::connect_through_proxy(config, None, None).await;
    let client = client.expect("keyboard-interactive to the proxy");
    assert_eq!(client.exec("echo ki").await.expect("exec").stdout, b"ki\n");
    assert_eq!(
        log.lock().expect("log").logins,
        [("alice".to_owned(), "keyboard-interactive")]
    );
}

/// Credential injection, every way round: the client proves the proxy credential with a password, a public
/// key or `keyboard-interactive`; the proxy logs in upstream as another user with a password, or with a private
/// key on a server that takes no password. The filter sees the verified client identity, the server only the
/// injected one, and channels relay.
#[tokio::test]
async fn credential_injection_matrix() {
    let alice_key = common::ed25519();
    let upstream_key = common::ed25519();
    for inject_key in [false, true] {
        for method in [
            AuthMethodKind::Password,
            AuthMethodKind::PublicKey,
            AuthMethodKind::KeyboardInteractive,
        ] {
            let client_config = if method == AuthMethodKind::PublicKey {
                Config::new(
                    Credentials::private_key("alice", alice_key.clone()),
                    HostKeyPolicy::AcceptAny,
                )
            } else {
                Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny)
            };
            let mut client_config = client_config;
            client_config.auth_methods = vec![method];
            let upstream_key = upstream_key.clone();
            let upstream = move || {
                let (server, injected) = if inject_key {
                    let mut server = common::server_config(&[&upstream_key]);
                    server.passwords.clear();
                    let mut injected = Config::new(
                        Credentials::private_key("user", upstream_key.clone()),
                        HostKeyPolicy::AcceptAny,
                    );
                    injected.auth_methods = vec![AuthMethodKind::PublicKey];
                    (server, injected)
                } else {
                    (common::server_config(&[]), common::injected_config())
                };
                Some(Upstream::new(
                    Box::new(common::spawn_server_with(server, None)),
                    injected,
                ))
            };
            let (client, log) = common::connect_through_proxy_to(
                client_config,
                Box::new(upstream),
                Some(alice_key.public_key_blob().to_vec()),
            )
            .await;
            let client = client.unwrap_or_else(|e| panic!("{method:?}, key upstream {inject_key}: {e}"));
            let output = client.exec("echo injected").await.expect("exec");
            assert_eq!(output.stdout, b"injected\n");
            assert_eq!(
                log.lock().expect("log").logins,
                [("alice".to_owned(), method.name())],
                "{method:?}, key upstream {inject_key}"
            );
        }
    }
}

/// Injection by certificate: for each login the proxy makes a one-session key and certifies it for the target
/// user with its CA, for a few minutes; the server trusts the CA and has no password or authorized key.
#[tokio::test]
async fn a_minted_certificate_upstream() {
    let ca = ironssh_tokio::UserKey::generate_ed25519().expect("CA");
    let ca_blob = ca.public_key_blob().to_vec();
    let upstream = move || {
        let mut server = common::server_config(&[]);
        server.passwords.clear();
        server.trusted_user_ca_keys = vec![ca_blob.clone()];
        let session_key = ironssh_tokio::UserKey::generate_ed25519().ok()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        let options = ironssh_tokio::UserCertificateOptions::new("proxy session", vec!["user".to_owned()], now, 300);
        let certificate = ca.sign_user_certificate(&session_key, &options).ok()?;
        let mut config = Config::new(
            Credentials::private_key("user", session_key.with_certificate(&certificate).ok()?),
            HostKeyPolicy::AcceptAny,
        );
        config.auth_methods = vec![AuthMethodKind::PublicKey];
        Some(Upstream::new(Box::new(common::spawn_server_with(server, None)), config))
    };
    let (client, log) = common::connect_through_proxy_to(alice("proxy-pass"), Box::new(upstream), None).await;
    let client = client.expect("login with a minted certificate upstream");
    let mut channel = client.open_session().await.expect("session");
    channel.request_pty("vt100", 80, 24).await.expect("pty");
    channel.exec("echo certified").await.expect("exec");
    let output = channel.collect().await.expect("collect");
    assert_eq!(output.stdout, b"certified\n");
    assert_eq!(log.lock().expect("log").logins, [("alice".to_owned(), "password")]);
}

/// Live, Kerberos upstream: the proxy logs in to the lab's OpenSSH with `gssapi-with-mic` (through
/// `IRONSSH_TEST_KDC_PROXY` when set, trusting only `IRONSSH_TEST_KDC_PROXY_CA`; otherwise the KDC at
/// `IRONSSH_TEST_KDC`), while the client only knows the proxy's own password. Needs the variables of
/// `through_the_proxy_to_a_real_server` plus `IRONSSH_TEST_KERBEROS_HOST` and `IRONSSH_TEST_KERBEROS_REALM`.
#[tokio::test(flavor = "multi_thread")]
async fn kerberos_upstream_through_the_proxy() {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let (Some(server), Some(username), Some(password), Some(host), Some(realm)) = (
        var("IRONSSH_TEST_SERVER"),
        var("RDP_USERNAME"),
        var("RDP_PASSWORD"),
        var("IRONSSH_TEST_KERBEROS_HOST"),
        var("IRONSSH_TEST_KERBEROS_REALM"),
    ) else {
        return;
    };
    let (kdc_url, ca) = match var("IRONSSH_TEST_KDC_PROXY") {
        Some(url) => (
            url,
            var("IRONSSH_TEST_KDC_PROXY_CA").map(|path| std::fs::read(path).expect("CA file")),
        ),
        None => (
            var("IRONSSH_TEST_KDC").unwrap_or_else(|| format!("tcp://{realm}:88")),
            None,
        ),
    };
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let account = username
        .rsplit_once('\\')
        .map_or(username.as_str(), |(_, user)| user)
        .to_owned();
    let mut upstream_config = Config::new(
        Credentials {
            username: username.clone(),
            password: None,
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    upstream_config.auth_methods = vec![AuthMethodKind::GssapiWithMic];
    upstream_config.kerberos = Some(ironssh_tokio::KerberosSettings {
        kdc_url: Some(kdc_url),
        kdc_proxy_exclude_system_roots: ca.is_some(),
        kdc_proxy_ca_certificate: ca,
        ..ironssh_tokio::KerberosSettings::new(format!("{account}@{}", realm.to_uppercase()), password, host)
    });
    let upstream = move || {
        let tcp = std::net::TcpStream::connect(&server).ok()?;
        tcp.set_nonblocking(true).ok()?;
        let stream = tokio::net::TcpStream::from_std(tcp).ok()?;
        Some(Upstream::new(Box::new(stream), upstream_config.clone()))
    };
    let (client, log) = common::connect_through_proxy_to(alice("proxy-pass"), Box::new(upstream), None).await;
    let client = client.expect("login through the proxy with Kerberos upstream");
    let output = client.exec("whoami").await.expect("exec");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .to_lowercase()
            .contains(&account.to_lowercase())
    );
    assert_eq!(log.lock().expect("log").logins, [("alice".to_owned(), "password")]);
}

/// The proxy offers only `publickey`: a password never reaches its filter, and the client is told what is
/// offered.
#[tokio::test]
async fn the_proxy_chooses_the_login_methods() {
    let upstream = || {
        Some(Upstream::new(
            Box::new(common::spawn_server(common::server_config(&[]))),
            common::injected_config(),
        ))
    };
    let mut proxy = common::proxy_config();
    proxy.auth_methods = vec!["publickey".to_owned()];
    let (client, log) =
        common::connect_through_proxy_with(alice("proxy-pass"), Box::new(upstream), None, proxy.clone()).await;
    let Err(error) = client else {
        panic!("password is not offered");
    };
    assert!(
        matches!(
            &error,
            TokioError::Connector(ironssh_tokio::ConnectorError::AuthenticationFailed { methods_that_can_continue })
                if methods_that_can_continue == &["publickey"]
        ),
        "{error:?}"
    );
    assert!(log.lock().expect("log").logins.is_empty());

    let key = common::ed25519();
    let mut config = Config::new(
        Credentials {
            username: "alice".to_owned(),
            password: Some("proxy-pass".to_owned().into()),
            private_keys: vec![key.clone()],
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::Password, AuthMethodKind::PublicKey];
    let (client, log) =
        common::connect_through_proxy_with(config, Box::new(upstream), Some(key.public_key_blob().to_vec()), proxy)
            .await;
    client.expect("publickey to the proxy");
    assert_eq!(log.lock().expect("log").logins, [("alice".to_owned(), "publickey")]);
}

/// Both of the relay's streams hold what is written until they are flushed, as a WebSocket or TLS stream
/// does: a relay that does not flush each batch stalls at the first exchange.
#[tokio::test]
async fn the_relay_flushes_buffered_streams() {
    const HOLD: usize = 1024 * 1024;
    let upstream = || {
        let server = common::spawn_server(common::server_config(&[]));
        Some(Upstream::new(
            Box::new(tokio::io::BufStream::with_capacity(HOLD, HOLD, server)),
            common::injected_config(),
        ))
    };
    let log = std::sync::Arc::new(std::sync::Mutex::new(common::ProxyLog::default()));
    let filter = common::TestFilter {
        log: std::sync::Arc::clone(&log),
        alice_key: None,
        upstream: Box::new(upstream),
        recorders: Default::default(),
    };
    let (client_end, proxy_end) = tokio::io::duplex(256 * 1024);
    let proxy_end = tokio::io::BufStream::with_capacity(HOLD, HOLD, proxy_end);
    tokio::spawn(ironssh_tokio::proxy::relay(proxy_end, common::proxy_config(), filter));
    let client = tokio::time::timeout(
        Duration::from_secs(60),
        ironssh_tokio::Client::connect_stream(client_end, alice("proxy-pass")),
    )
    .await
    .expect("the relay must not stall on buffered streams")
    .expect("login through the proxy");
    let output = tokio::time::timeout(Duration::from_secs(60), client.exec("echo buffered"))
        .await
        .expect("no stall")
        .expect("exec");
    assert_eq!(output.stdout, b"buffered\n");
}

/// A user certificate towards the proxy: the filter checks it with `check_user_certificate` against its CA
/// (the bare key alone is not accepted), and logs in upstream with its own password.
#[tokio::test]
async fn a_user_certificate_to_the_proxy() {
    let key = common::ed25519();
    let login = |key: ironssh_tokio::UserKey| async move {
        let mut config = Config::new(Credentials::private_key("alice", key), HostKeyPolicy::AcceptAny);
        config.auth_methods = vec![AuthMethodKind::PublicKey];
        common::connect_through_proxy(config, None, None).await
    };
    assert!(login(key.clone()).await.0.is_err());
    let certificate = common::user_certificate(&key, common::proxy_user_ca(), &["alice"]);
    let (client, log) = login(key.clone().with_certificate(&certificate).expect("certificate")).await;
    let client = client.expect("certificate login through the proxy");
    assert_eq!(client.exec("echo hi").await.expect("exec").stdout, b"hi\n");
    assert_eq!(log.lock().expect("log").logins, [("alice".to_owned(), "publickey")]);
    let wrong_principal = common::user_certificate(&key, common::proxy_user_ca(), &["mallory"]);
    assert!(
        login(key.with_certificate(&wrong_principal).expect("certificate"))
            .await
            .0
            .is_err()
    );
}

/// X11 forwarding through the proxy: the client's `x11-req` reaches the server, the `x11` channel the server
/// opens comes back through the proxy, and the local X server sees the real cookie. A policy without X11
/// refuses the request.
#[tokio::test]
async fn x11_forwarding_through_the_proxy() {
    let real = ironssh_tokio::X11Cookie {
        protocol: ironssh_tokio::MIT_MAGIC_COOKIE.to_owned(),
        data: vec![0x33; 16],
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let display = ironssh_tokio::X11Display {
        address: listener.local_addr().expect("address").to_string(),
        unix_socket: None,
        screen: 0,
    };
    let expected_setup = ironssh_connector::x11_setup_with(&real);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.expect("read");
        let ok = received.starts_with(&expected_setup) && received.ends_with(b"hello X");
        socket
            .write_all(if ok { b"welcome\n" } else { b"refused\n" })
            .await
            .expect("write");
    });

    let (client, log) = common::connect_through_proxy(alice("proxy-pass"), None, None).await;
    let client = client.expect("login through the proxy");
    let forwarding = client
        .forward_x11(display.clone(), Some(real.clone()))
        .expect("forward");
    let mut channel = client.open_session().await.expect("session");
    channel.request_x11_forwarding(&forwarding).await.expect("x11-req");
    channel.exec("xclient").await.expect("exec");
    let output = channel.collect().await.expect("collect");
    assert_eq!((output.stdout, output.exit_status), (b"welcome\n".to_vec(), Some(0)));
    assert!(
        log.lock().expect("log").opened.iter().any(|o| o.starts_with("X11")),
        "{:?}",
        log.lock().expect("log").opened
    );

    let policy = ironssh_tokio::proxy::ProxyPolicy::allow_all().with_x11(false);
    let (client, log) = common::connect_through_proxy_with_policy(alice("proxy-pass"), None, policy).await;
    let client = client.expect("login through the proxy");
    let forwarding = client.forward_x11(display, Some(real)).expect("forward");
    let mut channel = client.open_session().await.expect("session");
    assert!(matches!(
        channel.request_x11_forwarding(&forwarding).await,
        Err(TokioError::RequestRefused)
    ));
    assert!(
        log.lock()
            .expect("log")
            .refused
            .iter()
            .any(|r| r == "policy: request x11-req")
    );
}

/// Round 6 bug: a channel open or global request of a known type with malformed fields ended the session. It is
/// refused, and not passed on as an unknown one, whatever the policy says of those.
#[tokio::test]
async fn malformed_opens_and_global_requests_are_refused() {
    use ironssh_connector::{ClientConnector, Event};
    use ironssh_pdu::{ChannelType, GlobalRequestKind};

    let log = std::sync::Arc::new(std::sync::Mutex::new(common::ProxyLog::default()));
    let filter = common::TestFilter {
        log: std::sync::Arc::clone(&log),
        alice_key: None,
        upstream: Box::new(|| {
            Some(Upstream::new(
                Box::new(common::spawn_server(common::server_config(&[]))),
                common::injected_config(),
            ))
        }),
        recorders: std::collections::HashMap::new(),
    };
    let (mut stream, downstream) = tokio::io::duplex(256 * 1024);
    tokio::spawn(ironssh_tokio::proxy::relay(downstream, common::proxy_config(), filter));
    let mut client = ClientConnector::new(alice("proxy-pass")).expect("client");
    let mut buf = vec![0u8; 16 * 1024];
    let mut events = Vec::new();
    while events.len() < 2 {
        stream.write_all(&client.take_output()).await.expect("write");
        let n = tokio::time::timeout(Duration::from_secs(60), stream.read(&mut buf))
            .await
            .expect("an answer")
            .expect("read");
        assert_ne!(n, 0, "the proxy ended the session");
        client.receive(&buf[..n]).expect("client");
        while let Some(event) = client.poll_event() {
            match event {
                Event::Authenticated => {
                    let path = b"\0\0\0\x05/caf\xe9";
                    client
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
                }
                Event::ChannelOpenFailed { description, .. } => {
                    // The proxy's own refusal, not the server's.
                    assert_eq!(description, "refused by the proxy");
                    events.push("open");
                }
                Event::GlobalRequestResult { success, .. } => {
                    assert!(!success);
                    events.push("request");
                }
                _ => {}
            }
        }
    }
    assert_eq!(events, ["open", "request"]);
}
