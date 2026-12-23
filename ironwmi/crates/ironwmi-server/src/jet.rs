//! An in-process stand-in for Devolutions Gateway's `/jet/fwd/tcp/{id}` route, for tests of the WebSocket
//! transport: it accepts a WebSocket, checks the association token if one is configured, dials the target and
//! copies bytes both ways, following the gateway's framing (binary messages, no meaning in boundaries, Close
//! as EOF).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
use ironwmi_winrm::websocket;
use tokio::net::{TcpListener, TcpStream};

use crate::compat::TokioIo;

/// A `/jet/fwd/tcp` stand-in on a local port.
#[derive(Debug)]
pub struct JetForwarder {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for JetForwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl JetForwarder {
    /// Listens on a free local port and forwards each WebSocket to `target`. With `token`, the request must
    /// carry `?token=<token>` (answered 401 otherwise), as an association token would.
    pub async fn start(target: SocketAddr, token: Option<String>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&connections);
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = crate::accept(|| listener.accept()).await;
                let token = token.clone();
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    if let Err(error) = forward(stream, target, token.as_deref(), &counter).await {
                        tracing::debug!(%error, "jet stand-in: connection ended");
                    }
                });
            }
        });
        Ok(Self {
            address,
            connections,
            task,
        })
    }

    /// The listening address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The WebSocket URL of association `id` with `token`: `ws://127.0.0.1:port/jet/fwd/tcp/{id}?token=...`.
    pub fn url(&self, id: &str, token: &str) -> String {
        format!("ws://{}{}", self.address, Self::path(id, token))
    }

    /// The request target of association `id` with `token`.
    pub fn path(id: &str, token: &str) -> String {
        format!("/jet/fwd/tcp/{id}?token={token}")
    }

    /// How many WebSockets were forwarded.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
}

async fn forward(
    stream: TcpStream,
    target: SocketAddr,
    token: Option<&str>,
    counter: &AtomicUsize,
) -> std::io::Result<()> {
    let refuse = |path: &str| {
        let given = path
            .split_once("token=")
            .map(|(_, t)| t.split('&').next().unwrap_or(""));
        if !path.starts_with("/jet/fwd/tcp/") {
            Some("404 Not Found")
        } else if token.is_some_and(|t| given != Some(t)) {
            Some("401 Unauthorized")
        } else {
            None
        }
    };
    let Some((ws, _)) = websocket::accept_if(TokioIo(stream), refuse).await? else {
        return Ok(());
    };
    let upstream = TokioIo(TcpStream::connect(target).await?);
    counter.fetch_add(1, Ordering::Relaxed);
    let (mut client_read, mut client_write) = ws.split();
    let (mut server_read, mut server_write) = upstream.split();
    let up = async {
        let result = futures_util::io::copy(&mut client_read, &mut server_write).await;
        let _ = server_write.close().await;
        result
    };
    let down = async {
        let result = futures_util::io::copy(&mut server_read, &mut client_write).await;
        let _ = client_write.close().await;
        result
    };
    let (up, down) = tokio::join!(up, down);
    up.and(down).map(|_| ())
}
