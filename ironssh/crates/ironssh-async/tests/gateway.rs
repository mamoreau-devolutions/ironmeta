//! The client through an in-process stand-in for Devolutions Gateway's `/jet/fwd/tcp/{id}` WebSocket route,
//! as a browser reaches SSH: client → WebSocket → stand-in → test server. The connections are in memory, since some
//! systems drop one over TCP now and then, but for one test.

#![allow(clippy::unwrap_used, reason = "tests")]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::server::{PASSWORD, USER, start_server};
use common::{GatewayStats, WsClient, gateway_in_memory, start_gateway};
use ironssh_async::{ChannelEvent, Client, Config, Credentials, Error, HostKeyPolicy, NoNetwork, SftpPath, connect};

fn config(password: &str) -> Config {
    Config::new(Credentials::password(USER, password), HostKeyPolicy::AcceptAny)
}

const PATH: &str = "/jet/fwd/tcp/00000000-0000-0000-0000-000000000001?token=t";

/// The stream through a new stand-in that cuts the server's bytes into messages of `chunk` bytes.
async fn stream_through_gateway(chunk: usize) -> (WsClient, Arc<GatewayStats>) {
    let (stream, stats) = gateway_in_memory(chunk);
    (WsClient::open(stream, "gateway.example", PATH).await.unwrap(), stats)
}

/// Connects through [`stream_through_gateway`].
async fn connect_through_gateway(chunk: usize) -> (Client, tokio::task::JoinHandle<ironssh_async::Result<()>>) {
    let (stream, stats) = stream_through_gateway(chunk).await;
    let (client, connection) = connect(stream, config(PASSWORD), &NoNetwork).await.unwrap();
    assert_eq!(stats.sessions.load(Ordering::SeqCst), 1);
    (client, tokio::spawn(connection.run()))
}

/// Over TCP, as with a real gateway. A connection that the system drops gets another try, and nothing else does.
#[tokio::test]
async fn exec_over_tcp() {
    async fn run() -> ironssh_async::Result<()> {
        let (gateway, _) = start_gateway(start_server().await, 1000).await;
        let stream = WsClient::connect(gateway, PATH).await?;
        let (client, connection) = connect(stream, config(PASSWORD), &NoNetwork).await?;
        let connection = tokio::spawn(connection.run());
        assert_eq!(client.exec("echo over TCP").await?.stdout, b"over TCP\n");
        client.disconnect().await?;
        connection.await.unwrap()
    }
    for attempt in 1.. {
        match run().await {
            Ok(()) => return,
            Err(Error::Io(_) | Error::Closed { .. }) if attempt < 5 => {}
            Err(e) => panic!("{e:?}"),
        }
    }
}

#[tokio::test]
async fn exec_through_the_gateway() {
    let (client, connection) = connect_through_gateway(7).await;
    let output = client.exec("echo through the gateway").await.unwrap();
    assert_eq!(output.stdout, b"through the gateway\n");
    assert_eq!(output.exit_status, Some(0));
    assert_eq!(client.exec("exit 3").await.unwrap().exit_status, Some(3));
    assert!(client.info().server_identification.starts_with("SSH-2.0-"));
    client.disconnect().await.unwrap();
    connection.await.unwrap().unwrap();
}

#[tokio::test]
async fn several_channels_and_a_large_output() {
    let (client, _connection) = connect_through_gateway(16 * 1024).await;
    let (flood, echo) = tokio::join!(client.exec("flood 3000000"), client.exec("echo beside"));
    let flood = flood.unwrap();
    assert_eq!(flood.stdout.len(), 3_000_000);
    assert!(flood.stdout.iter().all(|&b| b == b'f'));
    assert_eq!(echo.unwrap().stdout, b"beside\n");
}

#[tokio::test]
async fn cat_echoes_more_than_the_window() {
    let (client, _connection) = connect_through_gateway(4096).await;
    let mut cat = client.open_session().await.unwrap();
    cat.exec("cat").await.unwrap();
    let input: Vec<u8> = (0..2_500_000u32).map(|i| (i % 251) as u8).collect();
    let mut echoed = Vec::new();
    let mut sent = 0;
    // Alternate writes and reads, as a single task in a browser would.
    while echoed.len() < input.len() {
        if sent < input.len() {
            let end = (sent + 64 * 1024).min(input.len());
            cat.write(&input[sent..end]).await.unwrap();
            sent = end;
            if sent == input.len() {
                cat.eof().await.unwrap();
            }
        }
        while echoed.len() < sent {
            match cat.next_event().await {
                Some(ChannelEvent::Data(data)) => echoed.extend(data),
                other => panic!("{other:?}"),
            }
        }
    }
    assert!(echoed == input);
    let rest = cat.collect().await.unwrap();
    assert_eq!(rest.exit_status, Some(0));
}

#[tokio::test]
async fn a_shell_on_a_pty() {
    let (client, _connection) = connect_through_gateway(3).await;
    let mut shell = client.open_session().await.unwrap();
    shell.request_pty("xterm-256color", 120, 40).await.unwrap();
    shell.shell().await.unwrap();
    shell.window_change(100, 30).await.unwrap();
    shell.write(b"echo hello\nexit 4\n").await.unwrap();
    let output = shell.collect().await.unwrap();
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "$ hello\n$ ");
    assert_eq!(output.exit_status, Some(4));
}

#[tokio::test]
async fn sftp_through_the_gateway() {
    let (client, _connection) = connect_through_gateway(1000).await;
    let sftp = client.sftp().await.unwrap();
    assert!(sftp.version() >= 3);
    sftp.mkdir("/docs").await.unwrap();
    let data: Vec<u8> = (0..700_000u32).map(|i| (i * 7 % 256) as u8).collect();
    sftp.write_file("/docs/big.bin", &data).await.unwrap();
    assert!(sftp.read_file("/docs/big.bin").await.unwrap() == data);
    assert_eq!(sftp.stat("/docs/big.bin").await.unwrap().size, Some(700_000));
    sftp.rename("/docs/big.bin", "/docs/moved.bin").await.unwrap();
    let names: Vec<SftpPath> = sftp
        .read_dir("/docs")
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.filename)
        .collect();
    assert_eq!(names, ["moved.bin"]);
    // A name that is not UTF-8 is used as it was listed.
    let docs = SftpPath::from("/docs");
    sftp.write_file(b"/docs/caf\xE9", b"x").await.unwrap();
    let listed = sftp.read_dir(&docs).await.unwrap().swap_remove(0).filename;
    assert_eq!(listed.to_string(), "caf\\xE9");
    assert_eq!(sftp.read_file(docs.join(&listed)).await.unwrap(), b"x");
    assert_eq!(
        sftp.realpath(docs.join(&listed)).await.unwrap().as_bytes(),
        b"/docs/caf\xE9"
    );
    sftp.remove(docs.join(&listed)).await.unwrap();
    let missing = sftp.stat("/docs/big.bin").await.unwrap_err();
    assert!(matches!(missing, Error::Sftp { .. }), "{missing:?}");

    // A dropped file is closed by the next call, whose answer is still right.
    let file = sftp
        .open("/docs/moved.bin", ironssh_async::OpenFlags::READ)
        .await
        .unwrap();
    assert_eq!(file.read(0, 4).await.unwrap().unwrap(), &data[..4]);
    drop(file);
    assert_eq!(sftp.realpath("/docs/../docs").await.unwrap(), "/docs");
    sftp.remove("/docs/moved.bin").await.unwrap();
    sftp.rmdir("/docs").await.unwrap();
}

#[tokio::test]
async fn a_wrong_password_is_refused() {
    let (stream, _) = stream_through_gateway(64).await;
    let error = connect(stream, config("wrong"), &NoNetwork).await.unwrap_err();
    assert!(
        matches!(
            error,
            Error::Connector(ironssh_async::ConnectorError::AuthenticationFailed { .. })
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn the_stand_in_wants_a_token() {
    let (stream, stats) = gateway_in_memory(64);
    assert!(
        WsClient::open(stream, "gateway.example", "/jet/fwd/tcp/1")
            .await
            .is_err()
    );
    assert_eq!(stats.sessions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dropping_the_handles_ends_the_connection() {
    let (client, connection) = connect_through_gateway(512).await;
    let channel = client.open_session().await.unwrap();
    drop(client);
    drop(channel);
    connection.await.unwrap().unwrap();
}

/// Without a runtime's spawn: the connection and the work joined in one future, as a single-threaded browser
/// would run them.
#[tokio::test(flavor = "current_thread")]
async fn the_connection_joined_with_the_work() {
    let (stream, _) = stream_through_gateway(100).await;
    let (client, connection) = connect(stream, config(PASSWORD), &NoNetwork).await.unwrap();
    let work = async move {
        let output = client.exec("echo joined").await.unwrap();
        client.disconnect().await.unwrap();
        output
    };
    let (ran, output) = tokio::join!(connection.run(), work);
    ran.unwrap();
    assert_eq!(output.stdout, b"joined\n");
}

/// Host key rotation: with `update_host_keys`, the client learns every key the server proves it holds.
#[tokio::test]
async fn host_keys_after_login() {
    let (stream, _) = stream_through_gateway(64).await;
    let mut config = config(PASSWORD);
    config.update_host_keys = true;
    let (client, connection) = connect(stream, config, &NoNetwork).await.unwrap();
    let connection = tokio::spawn(connection.run());
    let keys = client.wait_host_keys().await.expect("host keys");
    assert_eq!(keys.len(), 2);
    assert_eq!(client.host_keys(), Some(keys));
    client.disconnect().await.unwrap();
    connection.await.unwrap().unwrap();
}

/// Forwarded connections as channels, as a browser has them (no local listener): `direct-tcpip` and
/// `direct-streamlocal@openssh.com`, each echoed by the server; a target it does not allow is refused.
#[tokio::test]
async fn forwarded_connections_as_channels() {
    let (client, _connection) = connect_through_gateway(1000).await;
    for mut channel in [
        client.open_direct_tcpip("echo", 7, ("127.0.0.1", 0)).await.unwrap(),
        client.open_direct_streamlocal("/run/echo.sock").await.unwrap(),
    ] {
        let data = vec![9u8; 100_000];
        channel.write(&data).await.unwrap();
        channel.eof().await.unwrap();
        let mut echoed = Vec::new();
        while echoed.len() < data.len() {
            match channel.next_event().await {
                Some(ChannelEvent::Data(chunk)) => echoed.extend(chunk),
                other => panic!("{other:?}"),
            }
        }
        assert!(echoed == data);
    }
    assert!(matches!(
        client.open_direct_tcpip("elsewhere", 22, ("127.0.0.1", 0)).await,
        Err(Error::ChannelOpenFailed { .. })
    ));
    assert!(matches!(
        client.open_direct_streamlocal("/var/run/docker.sock").await,
        Err(Error::ChannelOpenFailed { .. })
    ));
}

/// Remote forwarding: the server listens for the client and hands each connection back as a channel, for a
/// port (its peer reported) and for a Unix socket; the application answers on the channel.
#[tokio::test]
async fn remote_forwarding() {
    let (client, _connection) = connect_through_gateway(1000).await;
    let mut port_listener = client.forward_remote("127.0.0.1", 0).await.unwrap();
    let port = port_listener.port();
    assert!(port > 40000, "{port}");
    let mut socket_listener = client.forward_remote_socket("/tmp/app.sock").await.unwrap();
    assert_eq!(socket_listener.port(), 0);
    for (listener, greeting, peer) in [
        (
            &mut port_listener,
            format!("hello from 127.0.0.1:{port}\n"),
            ("198.51.100.7".to_owned(), 5555),
        ),
        (
            &mut socket_listener,
            "hello from /tmp/app.sock\n".to_owned(),
            (String::new(), 0),
        ),
    ] {
        let (mut channel, originator) = listener.accept().await.unwrap();
        assert_eq!(originator, peer);
        channel.write(b"answer").await.unwrap();
        channel.eof().await.unwrap();
        let mut received = Vec::new();
        while let Some(event) = channel.next_event().await {
            if let ChannelEvent::Data(data) = event {
                received.extend(data);
            }
        }
        assert_eq!(received, [greeting.as_bytes(), b"answer"].concat());
    }
    // A cancelled listener's pending `accept` ends.
    let canceller = port_listener.canceller();
    let (accepted, ()) = tokio::join!(port_listener.accept(), async { canceller.cancel() });
    assert!(accepted.is_none());
    drop(port_listener);
    drop(socket_listener);
    // The forwardings are cancelled; the connection goes on.
    assert_eq!(client.exec("echo after").await.unwrap().stdout, b"after\n");
}
