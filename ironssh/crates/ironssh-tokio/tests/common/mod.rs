//! The in-process test server (`ServerConnector`) served over an in-memory pipe, with a few commands:
//! `echo X` prints X, `cat` echoes its input until EOF, `flood N` sends N bytes, `exit N` exits with N;
//! anything else exits with 127.

#![allow(dead_code, reason = "each test file uses part of it")]

use std::collections::HashSet;

use ironssh_connector::{ChannelId, ServerConfig, ServerConnector, ServerEvent};
use ironssh_tokio::{Client, Config, UserKey};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

pub(crate) fn ed25519() -> UserKey {
    UserKey::from_picky(picky::ssh::SshPrivateKey::generate_ed25519(None, None).expect("key")).expect("key")
}

/// A server accepting `user` / `secret` and the given public keys for `user`.
pub(crate) fn server_config(authorized_keys: &[&UserKey]) -> ServerConfig {
    let mut config = ServerConfig::new(ed25519());
    config.passwords.push(("user".to_owned(), "secret".to_owned()));
    for key in authorized_keys {
        config
            .authorized_keys
            .push(("user".to_owned(), key.public_key_blob().to_vec()));
    }
    config
}

/// Connects a client to a new test server; the server runs until the client goes away.
pub(crate) async fn connect(server: ServerConfig, client: Config) -> ironssh_tokio::TokioResult<Client> {
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve(server_end, server));
    Client::connect_stream(client_end, client).await
}

/// The other end of a pipe for a test server, for `connect_stream_with_agent` and the like.
pub(crate) fn spawn_server(server: ServerConfig) -> DuplexStream {
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    tokio::spawn(serve(server_end, server));
    client_end
}

pub(crate) async fn serve(mut stream: DuplexStream, config: ServerConfig) {
    let Ok(mut server) = ServerConnector::new(config) else {
        return;
    };
    let mut cats = HashSet::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        while let Some(event) = server.poll_event() {
            if handle(&mut server, &mut cats, event).is_err() {
                return;
            }
        }
        let output = server.take_output();
        if !output.is_empty() && stream.write_all(&output).await.is_err() {
            return;
        }
        let n = match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if server.receive(&buf[..n]).is_err() {
            return;
        }
    }
}

fn handle(
    server: &mut ServerConnector,
    cats: &mut HashSet<ChannelId>,
    event: ServerEvent,
) -> Result<(), ironssh_connector::ConnectorError> {
    let finish = |server: &mut ServerConnector, channel, status| {
        server.exit_status(channel, status)?;
        server.close(channel)
    };
    match event {
        ServerEvent::Exec { channel, command } => {
            let (name, argument) = command.split_once(' ').unwrap_or((&command, ""));
            match name {
                "echo" => {
                    server.send_data(channel, format!("{argument}\n").as_bytes())?;
                    finish(server, channel, 0)
                }
                "flood" => {
                    server.send_data(channel, &vec![b'f'; argument.parse().unwrap_or(0)])?;
                    // The exit status may pass the queued data; EOF and the close wait for it.
                    finish(server, channel, 0)
                }
                "cat" => {
                    cats.insert(channel);
                    Ok(())
                }
                "exit" => finish(server, channel, argument.parse().unwrap_or(1)),
                _ => finish(server, channel, 127),
            }
        }
        ServerEvent::Data { channel, data } if cats.contains(&channel) => server.send_data(channel, &data),
        ServerEvent::Eof(channel) if cats.remove(&channel) => finish(server, channel, 0),
        _ => Ok(()),
    }
}
