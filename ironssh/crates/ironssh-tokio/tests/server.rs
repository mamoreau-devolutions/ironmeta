//! The Tokio client against the in-process test server (`ServerConnector`) over an in-memory pipe: what the
//! live tests check against a real server, without one, so CI runs it.

mod common;

use std::time::Duration;

use ironssh_tokio::TokioError;
use ironssh_tokio::{AuthMethodKind, Config, Credentials, HostKeyPolicy};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn password_config() -> Config {
    let mut config = Config::new(Credentials::password("user", "secret"), HostKeyPolicy::AcceptAny);
    config.auth_methods = vec![AuthMethodKind::Password];
    config
}

#[tokio::test]
async fn exec_output_and_exit_status() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    assert!(client.info().server_identification.starts_with("SSH-2.0-"));
    let output = client.exec("echo hello").await.expect("exec");
    assert_eq!((output.stdout, output.exit_status), (b"hello\n".to_vec(), Some(0)));
    assert_eq!(client.exec("exit 3").await.expect("exec").exit_status, Some(3));
    assert_eq!(client.exec("nope").await.expect("exec").exit_status, Some(127));
    client.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn wrong_password_and_publickey() {
    let mut config = password_config();
    config.credentials.password = Some("wrong".to_owned().into());
    let Err(error) = common::connect(common::server_config(&[]), config).await else {
        panic!("a wrong password must be refused");
    };
    assert!(error.to_string().contains("authentication"), "{error}");

    let key = common::ed25519();
    let mut config = Config::new(
        Credentials {
            username: "user".to_owned(),
            password: None,
            private_keys: vec![common::ed25519(), key.clone()],
            external_keys: Vec::new(),
        },
        HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![AuthMethodKind::PublicKey];
    let client = common::connect(common::server_config(&[&key]), config)
        .await
        .expect("publickey");
    assert_eq!(client.exec("echo key").await.expect("exec").stdout, b"key\n");
}

#[tokio::test]
async fn large_streams_both_ways_with_rekeys() {
    let mut config = password_config();
    // A rekey every 1 MiB: several during each transfer.
    config.rekey_after_bytes = Some(1 << 20);
    let client = common::connect(common::server_config(&[]), config)
        .await
        .expect("connect");

    // 8 MiB down through a ChannelStream, read slowly at first so the window fills.
    let mut channel = client.open_session().await.expect("session");
    channel.exec("flood 8388608").await.expect("exec");
    let mut stream = channel.into_stream();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.expect("read");
    assert_eq!(received.len(), 8 << 20);

    // 3 MiB up and echoed back.
    let input: Vec<u8> = (0..3u32 << 20).map(|i| (i % 251) as u8).collect();
    let mut channel = client.open_session().await.expect("session");
    channel.exec("cat").await.expect("exec");
    let writer = async {
        for chunk in input.chunks(64 * 1024) {
            channel.write(chunk).await.expect("write");
        }
        channel.eof().await.expect("eof");
        channel.collect().await.expect("collect")
    };
    let output = tokio::time::timeout(Duration::from_secs(60), writer)
        .await
        .expect("no stall");
    assert!(
        output.stdout == input,
        "echoed {} of {} bytes",
        output.stdout.len(),
        input.len()
    );
    assert_eq!(output.exit_status, Some(0));

    client.rekey().await.expect("explicit rekey");
    assert_eq!(client.exec("echo after").await.expect("exec").stdout, b"after\n");
}

#[tokio::test]
async fn concurrent_channels() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    let runs = (0..16).map(|i| {
        let client = client.clone();
        async move { client.exec(&format!("echo {i}")).await.expect("exec").stdout }
    });
    let outputs = futures_join_all(runs).await;
    for (i, output) in outputs.into_iter().enumerate() {
        assert_eq!(output, format!("{i}\n").into_bytes());
    }
}

#[tokio::test(start_paused = true)]
async fn keepalives_are_answered() {
    let mut config = password_config();
    config.keepalive_interval = Some(Duration::from_millis(20));
    // More of them go out than may stay without an answer.
    config.keepalive_count_max = 50;
    let client = common::connect(common::server_config(&[]), config)
        .await
        .expect("connect");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(client.exec("echo alive").await.expect("exec").stdout, b"alive\n");
}

/// Joins futures without a dependency on the `futures` crate.
async fn futures_join_all<F>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let handles: Vec<_> = futures.into_iter().map(tokio::spawn).collect();
    let mut outputs = Vec::new();
    for handle in handles {
        outputs.push(handle.await.expect("task"));
    }
    outputs
}

#[tokio::test]
async fn local_port_forwarding() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    let originator = "127.0.0.1:50000".parse().expect("address");
    let refused = client.open_direct_tcpip("elsewhere", 7, originator).await;
    assert!(
        matches!(refused, Err(TokioError::ChannelOpenFailed { reason: 2, .. })),
        "an unknown target fails with CONNECT_FAILED"
    );

    // What `forward_local` joins to its connections.
    let mut streams = Vec::new();
    for i in 0..4u8 {
        let channel = client.open_direct_tcpip("echo", 7, originator).await.expect("open");
        let mut stream = channel.into_stream();
        let data = vec![i; 200_000];
        stream.write_all(&data).await.expect("write");
        streams.push((stream, data));
    }
    for (mut stream, data) in streams {
        let mut echoed = vec![0; data.len()];
        stream.read_exact(&mut echoed).await.expect("read");
        assert!(echoed == data);
        // Our EOF goes through the channel; the echo ends and closes.
        stream.shutdown().await.expect("shutdown");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.expect("eof");
        assert!(rest.is_empty());
    }
}

/// `forward_local` and `forward_local_to_socket` with programs that connect over TCP.
#[tokio::test]
async fn local_forwarding_of_sockets() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    for is_socket in [false, true] {
        common::over_sockets(async || {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let forwarding = if is_socket {
                client.forward_local_to_socket(listener, "/run/echo.sock")
            } else {
                client.forward_local(listener, "echo", 7)
            };
            let mut socket = tokio::net::TcpStream::connect(address).await?;
            socket.write_all(b"ping").await?;
            let mut echoed = [0u8; 4];
            socket.read_exact(&mut echoed).await?;
            assert_eq!(&echoed, b"ping");
            socket.shutdown().await?;
            assert_eq!(socket.read(&mut echoed).await?, 0);
            forwarding.abort();
            Ok(())
        })
        .await;
    }
}

/// Dynamic forwarding: SOCKS5 and SOCKS4a clients reach `echo:7` through `direct-tcpip` channels, and a
/// destination the server refuses gets each protocol's refusal.
#[tokio::test]
async fn dynamic_port_forwarding() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    common::over_sockets(async || {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let forwarding = client.forward_dynamic(listener);

        // SOCKS5, no authentication, CONNECT echo:7.
        let mut socket = tokio::net::TcpStream::connect(address).await?;
        socket.write_all(b"\x05\x01\x00").await?;
        let mut choice = [0u8; 2];
        socket.read_exact(&mut choice).await?;
        assert_eq!(choice, [5, 0]);
        socket.write_all(b"\x05\x01\x00\x03\x04echo\x00\x07").await?;
        let mut reply = [0u8; 10];
        socket.read_exact(&mut reply).await?;
        assert_eq!(reply[..2], [5, 0], "granted");
        let data = vec![9u8; 10_000];
        socket.write_all(&data).await?;
        let mut echoed = vec![0; data.len()];
        socket.read_exact(&mut echoed).await?;
        assert!(echoed == data);
        socket.shutdown().await?;
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).await?;
        assert!(rest.is_empty());

        // SOCKS4a to echo:7.
        let mut socket = tokio::net::TcpStream::connect(address).await?;
        socket
            .write_all(b"\x04\x01\x00\x07\x00\x00\x00\x01me\x00echo\x00")
            .await?;
        let mut reply = [0u8; 8];
        socket.read_exact(&mut reply).await?;
        assert_eq!(reply[1], 0x5a, "granted");
        socket.write_all(b"ping").await?;
        let mut echoed = [0u8; 4];
        socket.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"ping");

        // Refused destinations: SOCKS5 to elsewhere:7, SOCKS4 to 192.0.2.1:7.
        let mut socket = tokio::net::TcpStream::connect(address).await?;
        socket
            .write_all(b"\x05\x01\x00\x05\x01\x00\x03\x09elsewhere\x00\x07")
            .await?;
        let mut reply = [0u8; 12];
        socket.read_exact(&mut reply).await?;
        assert_eq!(reply[2..4], [5, 5], "connection refused");
        let mut socket = tokio::net::TcpStream::connect(address).await?;
        socket.write_all(b"\x04\x01\x00\x07\xc0\x00\x02\x01\x00").await?;
        let mut reply = [0u8; 8];
        socket.read_exact(&mut reply).await?;
        assert_eq!(reply[1], 0x5b, "rejected");
        forwarding.abort();
        Ok(())
    })
    .await;
}

/// A client that does not speak SOCKS is hung up on at once, wherever what it sends is cut.
#[tokio::test]
async fn nonsense_to_the_socks_proxy() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    common::over_sockets(async || {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let forwarding = client.forward_dynamic(listener);
        for nonsense in [
            b"GET / HTTP/1.1\r\n\r\n".as_slice(),
            b"\x05\x01\x00GET /",
            b"\x05\x01\x02",
        ] {
            for cut in 0..nonsense.len() {
                let (first, rest) = nonsense.split_at(cut);
                for ended in [false, true] {
                    let mut socket = tokio::net::TcpStream::connect(address).await?;
                    let talk = async {
                        socket.write_all(first).await?;
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        socket.write_all(rest).await?;
                        if ended {
                            socket.shutdown().await?;
                        }
                        socket.read_to_end(&mut Vec::new()).await
                    };
                    // Less than what a client may take for its handshake. The system may have lost the connection: one
                    // that the proxy leaves open is so again.
                    if tokio::time::timeout(Duration::from_secs(10), talk).await.is_err() {
                        forwarding.abort();
                        return Err(std::io::ErrorKind::ConnectionAborted.into());
                    }
                }
            }
        }
        forwarding.abort();
        Ok(())
    })
    .await;
}

/// Host key rotation: the test server lists its key and an extra one, and `wait_host_keys` gives both once
/// the client verified the extra one's proof.
#[tokio::test]
async fn host_keys_after_login() {
    let extra = common::ed25519();
    let mut server = common::server_config(&[]);
    server.extra_host_keys = vec![extra.clone()];
    let host_key = server.host_key.public_key_blob().to_vec();
    let mut config = password_config();
    config.update_host_keys = true;
    let client = common::connect(server, config).await.expect("connect");
    let keys = client.wait_host_keys().await.expect("host keys");
    assert_eq!(keys, [host_key, extra.public_key_blob().to_vec()]);
    assert_eq!(client.host_keys(), Some(keys));
}

/// `publickey` with a user certificate: a key the server does not list logs in once a trusted CA certifies
/// it for the user, and is refused with a certificate for another user or from another CA.
#[tokio::test]
async fn publickey_with_a_user_certificate() {
    let ca = picky::ssh::SshPrivateKey::generate_ed25519(None, None).expect("ca");
    let ca_blob = ironssh_tokio::UserKey::from_picky(ca.clone())
        .expect("ca")
        .public_key_blob()
        .to_vec();
    let other_ca = picky::ssh::SshPrivateKey::generate_ed25519(None, None).expect("ca");
    let key = common::ed25519();
    let login = |certificate: Option<String>| {
        let key = key.clone();
        let ca_blob = ca_blob.clone();
        async move {
            let key = match certificate {
                Some(line) => key.with_certificate(&line).expect("certificate"),
                None => key,
            };
            let mut server = common::server_config(&[]);
            server.trusted_user_ca_keys = vec![ca_blob];
            let mut config = Config::new(Credentials::private_key("user", key), HostKeyPolicy::AcceptAny);
            config.auth_methods = vec![AuthMethodKind::PublicKey];
            common::connect(server, config).await
        }
    };
    assert!(login(None).await.is_err(), "the bare key is not authorized");
    let client = login(Some(common::user_certificate(&key, &ca, &["user"])))
        .await
        .expect("certificate login");
    assert_eq!(
        client.exec("echo certified").await.expect("exec").stdout,
        b"certified\n"
    );
    assert!(
        login(Some(common::user_certificate(&key, &ca, &["someone-else"])))
            .await
            .is_err()
    );
    assert!(
        login(Some(common::user_certificate(&key, &other_ca, &["user"])))
            .await
            .is_err()
    );
}

/// X11 forwarding: an X client on the server reaches a local "X server" (a TCP listener here) through an
/// `x11` channel, and the X server sees the real cookie in place of the fake one the server was given.
#[tokio::test]
async fn x11_forwarding() {
    let real = ironssh_tokio::X11Cookie {
        protocol: ironssh_tokio::MIT_MAGIC_COOKIE.to_owned(),
        data: vec![0x5a; 16],
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let display = ironssh_tokio::X11Display {
        address: listener.local_addr().expect("address").to_string(),
        unix_socket: None,
        screen: 0,
    };
    let expected_setup = ironssh_connector::x11_setup_with(&real);
    let x_server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.expect("read");
        let ok = received.starts_with(&expected_setup) && received.ends_with(b"hello X");
        socket
            .write_all(if ok { b"welcome\n" } else { b"refused\n" })
            .await
            .expect("write");
    });

    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    // Without a session's request, `xclient` has no display.
    assert_eq!(client.exec("xclient").await.expect("exec").stdout, b"no display\n");

    let forwarding = client.forward_x11(display, Some(real)).expect("forward");
    let mut channel = client.open_session().await.expect("session");
    channel.request_x11_forwarding(&forwarding).await.expect("x11-req");
    channel.exec("xclient").await.expect("exec");
    let output = channel.collect().await.expect("collect");
    assert_eq!((output.stdout, output.exit_status), (b"welcome\n".to_vec(), Some(0)));
    x_server.await.expect("X server");
    forwarding.abort();
}

/// `direct-streamlocal@openssh.com`: a socket the server allows echoes (the harness's stand-in for a
/// service on a Unix socket); another one is refused.
#[tokio::test]
async fn unix_socket_forwarding() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    assert!(matches!(
        client.open_direct_streamlocal("/var/run/docker.sock").await,
        Err(TokioError::ChannelOpenFailed { .. })
    ));
    let channel = client.open_direct_streamlocal("/run/echo.sock").await.expect("open");
    let mut stream = channel.into_stream();
    stream.write_all(b"ping").await.expect("write");
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"ping");
}

#[tokio::test]
async fn remote_port_forwarding() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    // Port 0: the server picks the port and returns it.
    let mut listener = client.forward_remote("127.0.0.1", 0).await.expect("tcpip-forward");
    let port = listener.port();
    assert!(port > 40000, "bound port {port}");
    let (channel, originator) = listener.accept().await.expect("forwarded channel");
    assert_eq!(originator, ("198.51.100.7".to_owned(), 5555));
    let mut received = Vec::new();
    channel.into_stream().read_to_end(&mut received).await.expect("read");
    assert_eq!(received, format!("forwarded to 127.0.0.1:{port}\n").into_bytes());

    drop(listener);
    assert_eq!(client.exec("echo still").await.expect("exec").stdout, b"still\n");

    // A Unix socket on the server (`streamlocal-forward@openssh.com`).
    let mut listener = client
        .forward_remote_socket("/tmp/app.sock")
        .await
        .expect("streamlocal-forward");
    assert_eq!(listener.socket_path(), Some("/tmp/app.sock"));
    let (channel, _) = listener.accept().await.expect("forwarded channel");
    let mut received = Vec::new();
    channel.into_stream().read_to_end(&mut received).await.expect("read");
    assert_eq!(received, b"forwarded to /tmp/app.sock\n");
    drop(listener);
    assert_eq!(client.exec("echo still").await.expect("exec").stdout, b"still\n");
}

/// `forward_remote_to`: a fixed port, joined to a TCP server on this side.
#[tokio::test]
async fn remote_forwarding_to_a_socket() {
    common::over_sockets(async || {
        let client = common::connect(common::server_config(&[]), password_config())
            .await
            .expect("connect");
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let (bound, forwarding) = client
            .forward_remote_to("127.0.0.1", 2222, target.local_addr()?.to_string())
            .await
            .expect("forward_remote_to");
        assert_eq!(bound, 2222);
        let (mut socket, _) = target.accept().await?;
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await?;
        assert_eq!(received, b"forwarded to 127.0.0.1:2222\n");
        forwarding.abort();
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn interactive_shell_with_pty_env_and_signal() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    let mut channel = client.open_session().await.expect("session");
    channel.env("GREETING", "bonjour").await.expect("env");
    channel.request_pty("xterm-256color", 80, 24).await.expect("pty");
    channel.shell().await.expect("shell");
    channel.window_change(132, 43).await.expect("window-change");
    channel
        .write(b"echo hi\nenv GREETING\npty\nnope\nexit 4\n")
        .await
        .expect("write");
    let output = channel.collect().await.expect("collect");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "$ hi\n$ bonjour\n$ xterm-256color 132x43\n$ nope: not found\n$ "
    );
    assert_eq!(output.exit_status, Some(4));

    let mut channel = client.open_session().await.expect("session");
    channel.shell().await.expect("shell");
    channel.signal("INT").await.expect("signal");
    let output = channel.collect().await.expect("collect");
    assert_eq!(
        (output.stdout, output.exit_status),
        (b"$ signal INT\n".to_vec(), Some(130))
    );
}

#[tokio::test]
async fn keyboard_interactive() {
    let mut server = common::server_config(&[]);
    server.keyboard_interactive = vec![("Login: ".to_owned(), true), ("Password: ".to_owned(), false)];
    let mut config = password_config();
    config.auth_methods = vec![AuthMethodKind::KeyboardInteractive];
    let client = common::connect(server.clone(), config.clone())
        .await
        .expect("keyboard-interactive");
    assert_eq!(client.exec("echo ki").await.expect("exec").stdout, b"ki\n");

    config.credentials.password = Some("wrong".to_owned().into());
    let error = common::connect(server, config).await.expect_err("a wrong answer");
    assert!(error.to_string().contains("keyboard-interactive"), "{error}");
}

/// An echo that nobody reads fills the client's window, and piles up in the server: the connection still serves.
#[tokio::test(flavor = "multi_thread")]
async fn an_unread_echo_does_not_stop_the_connection() {
    let client = common::connect(common::server_config(&[]), password_config())
        .await
        .expect("connect");
    let mut unread = client.open_session().await.expect("open");
    unread.exec("cat").await.expect("exec");
    let serving = async {
        unread.write(&vec![0; 32 << 20]).await.expect("write");
        client.exec("echo alive").await.expect("exec").stdout
    };
    let output = tokio::time::timeout(Duration::from_secs(60), serving)
        .await
        .expect("no answer");
    assert_eq!(output, b"alive\n");
}
