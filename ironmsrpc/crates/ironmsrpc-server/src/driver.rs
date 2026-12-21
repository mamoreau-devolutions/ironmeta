//! The Tokio driver: serves connections over TCP, any byte stream, RPC over HTTP, or any ironmsrpc-tokio
//! transport.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use ironmsrpc_tokio::http::{HttpChannels, RpcProxyChannels};
use ironmsrpc_tokio::{StreamTransport, Transport, TransportReader as _, TransportWriter as _};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::connection::{ConnectionConfig, Event, ServerConnection};
use crate::service::{CallInfo, Services};
use crate::{ServerError, ServerResult};

/// An RPC server: its services and how connections are bound.
#[derive(Debug, Clone)]
pub struct Server {
    config: Arc<ConnectionConfig>,
    services: Services,
    next_group: Arc<AtomicU32>,
}

fn transport_error(error: ironmsrpc_tokio::Error) -> ServerError {
    match error {
        ironmsrpc_tokio::Error::Io(e) => ServerError::Io(e),
        other => ServerError::protocol(other.to_string()),
    }
}

impl Server {
    /// A server of `services`, with the interfaces of `config` set to theirs.
    pub fn new(services: Services, mut config: ConnectionConfig) -> Self {
        config.interfaces = services.interfaces();
        Self {
            config: Arc::new(config),
            services,
            next_group: Arc::new(AtomicU32::new(0x1000)),
        }
    }

    pub fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    /// Listens on 127.0.0.1 on a free port and serves every connection in the background; `sec_addr` is the
    /// port.
    pub async fn spawn_local(mut self) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        Arc::make_mut(&mut self.config).secondary_address = address.port().to_string();
        let task = tokio::spawn(async move {
            if let Err(error) = self.serve_tcp(listener).await {
                tracing::warn!(%error, "accept failed");
            }
        });
        Ok((address, task))
    }

    /// Serves the connections of `listener`, each on a task of its own, until accepting fails.
    pub async fn serve_tcp(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (tcp, peer) = listener.accept().await?;
            let _ = tcp.set_nodelay(true);
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(error) = server.serve_stream(tcp).await {
                    tracing::debug!(%peer, %error, "connection ended");
                }
            });
        }
    }

    /// Listens on 127.0.0.1 on a free port for RPC over HTTP v2 (`ncacn_http`, as on port 593) and serves every
    /// virtual connection in the background.
    pub async fn spawn_local_http(mut self) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        Arc::make_mut(&mut self.config).secondary_address = address.port().to_string();
        let task = tokio::spawn(async move {
            if let Err(error) = self.serve_http(listener).await {
                tracing::warn!(%error, "accept failed");
            }
        });
        Ok((address, task))
    }

    /// Serves RPC over HTTP v2 on `listener`: pairs the IN and OUT connections of each virtual connection and
    /// serves it on a task of its own, until accepting fails.
    pub async fn serve_http(&self, listener: TcpListener) -> std::io::Result<()> {
        let channels = HttpChannels::new();
        loop {
            let (tcp, peer) = listener.accept().await?;
            let _ = tcp.set_nodelay(true);
            let (server, channels) = (self.clone(), channels.clone());
            tokio::spawn(async move {
                let result = match channels.offer(tcp).await {
                    Ok(Some(transport)) => server.serve(transport).await,
                    Ok(None) => Ok(()),
                    Err(error) => Err(transport_error(error)),
                };
                if let Err(error) = result {
                    tracing::debug!(%peer, %error, "ncacn_http connection ended");
                }
            });
        }
    }

    /// Listens on 127.0.0.1 on a free port as an RPC over HTTP proxy (`/rpc/rpcproxy.dll`, plain HTTP) that is
    /// also the server: the clients' virtual connections, authenticated by `channels`, are served here whatever
    /// server their URL names.
    pub async fn spawn_local_rpc_proxy(
        self,
        channels: RpcProxyChannels,
    ) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(async move {
            if let Err(error) = self.serve_rpc_proxy(listener, channels).await {
                tracing::warn!(%error, "accept failed");
            }
        });
        Ok((address, task))
    }

    /// Serves the virtual connections of RPC over HTTP clients through a proxy on `listener` (see
    /// [`spawn_local_rpc_proxy`](Self::spawn_local_rpc_proxy)), until accepting fails.
    pub async fn serve_rpc_proxy(&self, listener: TcpListener, channels: RpcProxyChannels) -> std::io::Result<()> {
        loop {
            let (tcp, peer) = listener.accept().await?;
            let _ = tcp.set_nodelay(true);
            let (server, channels) = (self.clone(), channels.clone());
            tokio::spawn(async move {
                let result = match channels.offer(tcp).await {
                    Ok(Some(connection)) => {
                        tracing::debug!(%peer, user = ?connection.user, "RPC proxy virtual connection");
                        server.serve(connection.transport).await
                    }
                    Ok(None) => Ok(()),
                    Err(error) => Err(transport_error(error)),
                };
                if let Err(error) = result {
                    tracing::debug!(%peer, %error, "RPC proxy connection ended");
                }
            });
        }
    }

    /// Serves one connection on a byte stream (TCP, a named pipe, a TLS stream...), until the client closes it.
    pub async fn serve_stream<S>(&self, stream: S) -> ServerResult<()>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.serve(StreamTransport::new(stream)).await
    }

    /// Serves one connection on any transport, until the client closes it.
    pub async fn serve<T: Transport>(&self, transport: T) -> ServerResult<()> {
        let group = self.next_group.fetch_add(1, Ordering::Relaxed);
        let mut connection = ServerConnection::new(Arc::clone(&self.config), group);
        let (mut reader, mut writer) = transport.split();
        loop {
            let pdu = match reader.receive().await {
                Ok(pdu) => pdu,
                Err(ironmsrpc_tokio::Error::Closed) => return Ok(()),
                Err(error) => return Err(transport_error(error)),
            };
            for event in connection.receive(&pdu)? {
                match event {
                    Event::Send(pdu) => writer.send(&pdu).await.map_err(transport_error)?,
                    Event::Close => {
                        let _ = writer.close().await;
                        return Ok(());
                    }
                    Event::Call(call) => {
                        let client = connection.client_name();
                        let info = CallInfo {
                            call_id: call.call_id,
                            syntax: call.context.syntax,
                            object: call.object,
                            client: client.as_deref(),
                            auth_level: connection.auth_level(),
                            verified: call.verification.is_some(),
                        };
                        let result = self
                            .services
                            .dispatch(&call.context.interface, &info, call.opnum, &call.stub);
                        for fragment in connection.respond(&call, result)? {
                            writer.send(&fragment).await.map_err(transport_error)?;
                        }
                    }
                }
            }
        }
    }
}
