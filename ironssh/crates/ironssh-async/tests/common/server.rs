//! The SSH test server on a TCP port (the gateway stand-in's target), shared by the tests and the stand-in
//! example: `user` / `secret` logs in; `echo X` prints X, `cat` echoes its input until EOF, `flood N` sends N
//! bytes, `exit N` exits with N, anything else exits with 127; `shell` runs a line-based shell (`echo X`,
//! `exit N`); the `sftp` subsystem serves an in-memory file system.

use std::collections::{HashMap, HashSet};

use ironssh_connector::{ChannelId, ConnectorError, ServerConfig, ServerConnector, ServerEvent, UserKey};
use ironssh_sftp::memory::MemoryFs;
use ironssh_sftp::server::SftpServer;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;

pub(crate) const USER: &str = "user";
pub(crate) const PASSWORD: &str = "secret";

pub(crate) fn config() -> ServerConfig {
    let key = picky::ssh::SshPrivateKey::generate_ed25519(None, None).expect("key");
    let mut config = ServerConfig::new(UserKey::from_picky(key).expect("key"));
    config.passwords.push((USER.to_owned(), PASSWORD.to_owned()));
    // Forwarded connections to these echo, like `cat`.
    config.direct_tcpip_targets.push(("echo".to_owned(), 7));
    config.direct_streamlocal_targets.push("/run/echo.sock".to_owned());
    // Each remote forwarding gets one connection back that greets, then echoes until EOF.
    config.allow_tcpip_forward = true;
    config.allow_streamlocal_forward = true;
    // A second host key, announced with `hostkeys-00@openssh.com` after the login.
    let extra = picky::ssh::SshPrivateKey::generate_ed25519(None, None).expect("key");
    config.extra_host_keys.push(UserKey::from_picky(extra).expect("key"));
    // An older or restricted server: only these key exchange methods.
    if let Ok(kex) = std::env::var("IRONSSH_STANDIN_KEX") {
        config.algorithms.kex = kex.split(',').map(str::to_owned).collect();
    }
    config
}

/// Listens on a local port and serves each connection.
pub(crate) async fn start_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });
    address
}

#[derive(Default)]
struct State {
    cats: HashSet<ChannelId>,
    /// Shells and the input line being read.
    shells: HashMap<ChannelId, Vec<u8>>,
    sftp: HashMap<ChannelId, SftpServer<MemoryFs>>,
    /// Channels opened back for remote forwardings.
    forwarded: HashSet<ChannelId>,
}

/// Serves one connection until its client goes away.
pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let Ok(mut server) = ServerConnector::new(config()) else {
        return;
    };
    let mut state = State::default();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        while let Some(event) = server.poll_event() {
            if handle(&mut server, &mut state, event).is_err() {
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

fn finish(server: &mut ServerConnector, channel: ChannelId, status: u32) -> Result<(), ConnectorError> {
    server.exit_status(channel, status)?;
    server.close(channel)
}

fn handle(server: &mut ServerConnector, state: &mut State, event: ServerEvent) -> Result<(), ConnectorError> {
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
                    finish(server, channel, 0)
                }
                "cat" => {
                    state.cats.insert(channel);
                    Ok(())
                }
                "exit" => finish(server, channel, argument.parse().unwrap_or(1)),
                _ => finish(server, channel, 127),
            }
        }
        ServerEvent::DirectTcpip { channel, .. } | ServerEvent::DirectStreamlocal { channel, .. } => {
            state.cats.insert(channel);
            Ok(())
        }
        ServerEvent::TcpipForward { address, port } => {
            let channel = server.open_forwarded(&address, port, "198.51.100.7", 5555)?;
            server.send_data(channel, format!("hello from {address}:{port}\n").as_bytes())?;
            state.forwarded.insert(channel);
            Ok(())
        }
        ServerEvent::StreamlocalForward { socket_path } => {
            let channel = server.open_forwarded_streamlocal(&socket_path)?;
            server.send_data(channel, format!("hello from {socket_path}\n").as_bytes())?;
            state.forwarded.insert(channel);
            Ok(())
        }
        ServerEvent::Data { channel, data } if state.forwarded.contains(&channel) => server.send_data(channel, &data),
        ServerEvent::Eof(channel) if state.forwarded.remove(&channel) => server.close(channel),
        ServerEvent::Shell(channel) => {
            state.shells.insert(channel, Vec::new());
            server.send_data(channel, b"$ ")
        }
        ServerEvent::Subsystem { channel, name } if name == "sftp" => {
            state.sftp.insert(channel, SftpServer::new(MemoryFs::new()));
            Ok(())
        }
        ServerEvent::Subsystem { channel, .. } => finish(server, channel, 127),
        ServerEvent::Data { channel, data } => {
            if let Some(sftp) = state.sftp.get_mut(&channel) {
                if sftp.receive(&data).is_err() {
                    state.sftp.remove(&channel);
                    return finish(server, channel, 1);
                }
                while let Some(reply) = sftp.poll_reply() {
                    server.send_data(channel, &reply)?;
                }
                Ok(())
            } else if state.cats.contains(&channel) {
                server.send_data(channel, &data)
            } else if let Some(line) = state.shells.get_mut(&channel) {
                line.extend(data);
                while let Some(end) = line.iter().position(|&b| b == b'\n') {
                    let text: Vec<u8> = line.drain(..=end).collect();
                    let text = String::from_utf8_lossy(&text).trim_end().to_owned();
                    let (name, argument) = text.split_once(' ').unwrap_or((&text, ""));
                    match name {
                        "exit" => {
                            state.shells.remove(&channel);
                            return finish(server, channel, argument.parse().unwrap_or(0));
                        }
                        "echo" => server.send_data(channel, format!("{argument}\n$ ").as_bytes())?,
                        _ => server.send_data(channel, format!("{name}: not found\n$ ").as_bytes())?,
                    }
                }
                Ok(())
            } else {
                Ok(())
            }
        }
        ServerEvent::Eof(channel) => {
            if state.cats.remove(&channel) || state.sftp.remove(&channel).is_some() {
                finish(server, channel, 0)
            } else {
                Ok(())
            }
        }
        ServerEvent::Closed(channel) => {
            state.cats.remove(&channel);
            state.shells.remove(&channel);
            state.sftp.remove(&channel);
            Ok(())
        }
        _ => Ok(()),
    }
}
