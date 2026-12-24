use core::future::Future;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use ironradius_core::{Code, MessageAuthenticator, RADSEC_SECRET, Received, Request, Response, Secret};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Duration, Instant, sleep, timeout};

use crate::stream::{Stream, read_packet};

/// Addresses that start with the same bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    /// `None` when the address has fewer bits.
    pub fn new(address: IpAddr, prefix: u8) -> Option<Self> {
        (prefix <= if address.is_ipv4() { 32 } else { 128 }).then_some(Self { address, prefix })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let differs = u32::from(network) ^ u32::from(address);
                differs.checked_shr(32 - u32::from(self.prefix)).unwrap_or(0) == 0
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let differs = u128::from(network) ^ u128::from(address);
                differs.checked_shr(128 - u32::from(self.prefix)).unwrap_or(0) == 0
            }
            _ => false,
        }
    }
}

impl From<IpAddr> for Network {
    fn from(address: IpAddr) -> Self {
        Self {
            address,
            prefix: if address.is_ipv4() { 32 } else { 128 },
        }
    }
}

/// `10.0.0.0/8`, or one address.
impl core::str::FromStr for Network {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let network = match text.split_once('/') {
            Some((address, prefix)) => match (address.parse(), prefix.parse()) {
                (Ok(address), Ok(prefix)) => Self::new(address, prefix),
                _ => None,
            },
            None => text.parse::<IpAddr>().ok().map(Self::from),
        };
        network.ok_or_else(|| format!("`{text}` is not an address or a network"))
    }
}

/// Who may send requests to a [`Listener`].
#[derive(Debug, Clone)]
pub struct PeerConfig {
    /// For the log and the handler.
    pub name: String,
    pub network: Network,
    /// Not used over TLS, where the secret is always the one of RFC 6614.
    pub secret: Secret,
    /// [`MessageAuthenticator::Optional`] is for an old client without it, and says what that gives up.
    pub message_authenticator: MessageAuthenticator,
}

impl PeerConfig {
    pub fn new(name: impl Into<String>, network: impl Into<Network>, secret: impl Into<Secret>) -> Self {
        Self {
            name: name.into(),
            network: network.into(),
            secret: secret.into(),
            message_authenticator: MessageAuthenticator::Required,
        }
    }
}

/// Who sent a request.
#[derive(Debug, Clone)]
pub struct Peer {
    /// Of its [`PeerConfig`].
    pub name: String,
    pub address: SocketAddr,
}

/// Answers requests that a [`Listener`] has checked.
pub trait Handler: Send + Sync + 'static {
    /// `None` is no answer at all: the client asks again, and then another server.
    fn handle(&self, peer: &Peer, request: Request) -> impl Future<Output = Option<Response>> + Send;
}

/// What a port is for. `Status-Server` is answered by the listener itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// `Access-Request`, as on port 1812.
    Authentication,
    /// `Accounting-Request`, as on port 1813.
    Accounting,
    /// As on port 2083.
    Both,
}

impl Service {
    fn takes(self, code: Code) -> bool {
        match code {
            Code::ACCESS_REQUEST => self != Self::Accounting,
            Code::ACCOUNTING_REQUEST => self != Self::Authentication,
            _ => true,
        }
    }
}

/// How much clients may take.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests that are worked on at the same time, for a UDP port or a connection. More are dropped over UDP, and wait on a
    /// connection.
    pub max_requests: usize,
    /// Connections at the same time. More are closed.
    pub max_connections: usize,
    /// How long a TLS handshake may take.
    pub handshake_timeout: Duration,
    /// How long a connection may say nothing.
    pub idle_timeout: Duration,
    /// How long an answer over UDP is kept for a client that asks again (RFC 5080 section 2.2.2).
    pub duplicate_time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_requests: 256,
            max_connections: 1024,
            handshake_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(600),
            duplicate_time: Duration::from_secs(30),
        }
    }
}

/// Takes requests from known clients, checks them, and gives them to a [`Handler`]. The futures of the `serve` functions run
/// until they are dropped, and end their work with them.
pub struct Listener<H> {
    peers: Vec<PeerConfig>,
    handler: H,
    limits: Limits,
}

/// Answers of the last seconds: 16 MiB at most.
const MAX_REMEMBERED: usize = 4096;

/// A client that asks again sends the same three.
type Key = (SocketAddr, u8, [u8; 16]);

#[derive(Default)]
struct Remembered {
    /// `None` while the handler works on it.
    answers: HashMap<Key, Option<Arc<[u8]>>>,
    /// The answered ones, in the order of their time.
    order: VecDeque<(Instant, Key)>,
}

impl Remembered {
    fn forget(&mut self, max_age: Duration) {
        while let Some((time, key)) = self.order.front() {
            if time.elapsed() < max_age && self.order.len() <= MAX_REMEMBERED {
                break;
            }
            self.answers.remove(key);
            self.order.pop_front();
        }
    }
}

impl<H: Handler> Listener<H> {
    /// The first of `peers` whose network has the address of a client counts. Requests from others are dropped.
    pub fn new(peers: Vec<PeerConfig>, handler: H) -> Arc<Self> {
        Self::with_limits(peers, handler, Limits::default())
    }

    pub fn with_limits(peers: Vec<PeerConfig>, handler: H, limits: Limits) -> Arc<Self> {
        Arc::new(Self { peers, handler, limits })
    }

    pub fn handler(&self) -> &H {
        &self.handler
    }

    fn find(&self, address: SocketAddr) -> Option<(&PeerConfig, Peer)> {
        let config = self.peers.iter().find(|peer| peer.network.contains(address.ip()))?;
        let peer = Peer {
            name: config.name.clone(),
            address,
        };
        Some((config, peer))
    }

    async fn answer(&self, peer: &Peer, received: &Received, secret: &Secret, service: Service) -> Option<Vec<u8>> {
        let request = received.request().clone();
        let response = match request.code {
            Code::STATUS_SERVER if service == Service::Accounting => Response::new(Code::ACCOUNTING_RESPONSE),
            Code::STATUS_SERVER => Response::new(Code::ACCESS_ACCEPT),
            _ => self.handler.handle(peer, request).await?,
        };
        received
            .seal(&response, secret)
            .inspect_err(|error| tracing::warn!(peer = peer.name, %error, "RADIUS answer that cannot be sent"))
            .ok()
    }

    /// Serves a UDP port. It only returns when the socket fails.
    pub async fn serve_udp(self: Arc<Self>, socket: UdpSocket, service: Service) -> io::Result<()> {
        let socket = Arc::new(socket);
        let remembered = Arc::new(Mutex::new(Remembered::default()));
        let mut tasks = JoinSet::new();
        // No datagram is longer. Windows would report each one as an error.
        let mut buffer = vec![0; 0x1_0000];
        let mut failures = 0;
        loop {
            while tasks.try_join_next().is_some() {}
            let (len, address) = match socket.recv_from(&mut buffer).await {
                Ok(received) => received,
                // Windows reports here that an answer reached nobody.
                Err(error) if is_passing(&error) => continue,
                Err(error) if failures < 100 => {
                    tracing::debug!(%error, "RADIUS socket");
                    failures += 1;
                    sleep(Duration::from_millis(failures)).await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            failures = 0;
            let Some((config, peer)) = self.find(address) else {
                tracing::debug!(%address, "RADIUS packet of an unknown client dropped");
                continue;
            };
            let received = match Received::open(&buffer[..len], &config.secret, config.message_authenticator) {
                Ok(received) if service.takes(received.request().code) => received,
                Ok(received) => {
                    tracing::debug!(%address, code = %received.request().code, "RADIUS packet on the wrong port dropped");
                    continue;
                }
                Err(error) => {
                    tracing::warn!(peer = peer.name, %address, %error, "RADIUS packet dropped");
                    continue;
                }
            };
            let mut authenticator = [0; 16];
            authenticator.copy_from_slice(&buffer[4..20]);
            let key = (address, buffer[1], authenticator);
            let known = {
                let mut remembered = remembered.lock().unwrap_or_else(PoisonError::into_inner);
                remembered.forget(self.limits.duplicate_time);
                match remembered.answers.get(&key) {
                    Some(answer) => Some(answer.clone()),
                    None if tasks.len() >= self.limits.max_requests => {
                        tracing::warn!(peer = peer.name, "too many RADIUS requests, one dropped");
                        continue;
                    }
                    None => {
                        remembered.answers.insert(key, None);
                        None
                    }
                }
            };
            if let Some(answer) = known {
                if let Some(answer) = answer {
                    send(&socket, &answer, address).await;
                }
                continue;
            }
            let (this, socket, remembered) = (Arc::clone(&self), Arc::clone(&socket), Arc::clone(&remembered));
            let secret = config.secret.clone();
            tasks.spawn(async move {
                let answer: Option<Arc<[u8]>> = this.answer(&peer, &received, &secret, service).await.map(Arc::from);
                {
                    let mut remembered = remembered.lock().unwrap_or_else(PoisonError::into_inner);
                    match &answer {
                        Some(answer) => {
                            remembered.answers.insert(key, Some(Arc::clone(answer)));
                            remembered.order.push_back((Instant::now(), key));
                        }
                        // The next time may go better.
                        None => drop(remembered.answers.remove(&key)),
                    }
                }
                if let Some(answer) = answer {
                    send(&socket, &answer, address).await;
                }
            });
        }
    }

    /// Serves a TCP port ([RFC 6613]).
    ///
    /// [RFC 6613]: https://www.rfc-editor.org/rfc/rfc6613
    pub async fn serve_tcp(self: Arc<Self>, listener: TcpListener, service: Service) -> io::Result<()> {
        self.accept(listener, None, service).await
    }

    /// Serves a TLS port ([RFC 6614]), with a configuration from [`server_tls_config`](crate::server_tls_config).
    ///
    /// [RFC 6614]: https://www.rfc-editor.org/rfc/rfc6614
    pub async fn serve_tls(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Arc<rustls::ServerConfig>,
        service: Service,
    ) -> io::Result<()> {
        self.accept(listener, Some(tls), service).await
    }

    async fn accept(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Option<Arc<rustls::ServerConfig>>,
        service: Service,
    ) -> io::Result<()> {
        let mut connections = JoinSet::new();
        let mut failures = 0;
        loop {
            while connections.try_join_next().is_some() {}
            let (tcp, address) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) if is_passing(&error) => {
                    tracing::warn!(%error, "RADIUS connection not accepted");
                    sleep(Duration::from_millis(10)).await;
                    continue;
                }
                Err(error) if failures < 100 => {
                    tracing::debug!(%error, "RADIUS listener");
                    failures += 1;
                    sleep(Duration::from_millis(failures)).await;
                    continue;
                }
                Err(error) => return Err(error),
            };
            failures = 0;
            let Some((config, peer)) = self.find(address) else {
                tracing::debug!(%address, "RADIUS connection of an unknown client closed");
                continue;
            };
            if connections.len() >= self.limits.max_connections {
                tracing::warn!(peer = peer.name, "too many RADIUS connections, one closed");
                continue;
            }
            let mut config = config.clone();
            if tls.is_some() {
                config.secret = RADSEC_SECRET.into();
            }
            let (this, tls) = (Arc::clone(&self), tls.clone());
            connections.spawn(async move {
                let result = this.serve_connection(tcp, tls, &config, &peer, service).await;
                if let Err(error) = result {
                    tracing::debug!(peer = peer.name, %address, %error, "RADIUS connection ended");
                }
            });
        }
    }

    async fn serve_connection(
        self: Arc<Self>,
        tcp: TcpStream,
        tls: Option<Arc<rustls::ServerConfig>>,
        config: &PeerConfig,
        peer: &Peer,
        service: Service,
    ) -> io::Result<()> {
        tcp.set_nodelay(true)?;
        let stream: Box<dyn Stream> = match tls {
            Some(tls) => {
                let accept = tokio_rustls::TlsAcceptor::from(tls).accept(tcp);
                Box::new(timeout(self.limits.handshake_timeout, accept).await??)
            }
            None => Box::new(tcp),
        };
        let (mut reader, writer) = tokio::io::split(stream);
        let writer = Arc::new(tokio::sync::Mutex::new(writer));
        let room = Arc::new(Semaphore::new(self.limits.max_requests));
        let mut tasks = JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            let Ok(permit) = Arc::clone(&room).acquire_owned().await else {
                return Ok(());
            };
            let Some(packet) = timeout(self.limits.idle_timeout, read_packet(&mut reader)).await?? else {
                break;
            };
            // After a wrong packet nothing on the connection can be trusted (RFC 6613 section 2.6.4).
            let received = Received::open(&packet, &config.secret, config.message_authenticator)
                .inspect_err(|error| tracing::warn!(peer = peer.name, %error, "RADIUS connection closed"))
                .map_err(io::Error::other)?;
            if !service.takes(received.request().code) {
                continue;
            }
            let (this, writer) = (Arc::clone(&self), Arc::clone(&writer));
            let (peer, secret) = (peer.clone(), config.secret.clone());
            tasks.spawn(async move {
                let _permit = permit;
                let Some(answer) = this.answer(&peer, &received, &secret, service).await else {
                    return;
                };
                let mut writer = writer.lock().await;
                let write = async {
                    writer.write_all(&answer).await?;
                    writer.flush().await
                };
                if !matches!(timeout(this.limits.idle_timeout, write).await, Ok(Ok(()))) {
                    // Half a packet may be out: no other may follow it.
                    let _ = writer.shutdown().await;
                }
            });
        }
        // The client may close its side and still wait for the answers.
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

/// Whether an error says nothing about the socket itself: a client is gone, or there are too many open files. Clients can cause
/// as many as they like.
fn is_passing(error: &io::Error) -> bool {
    use io::ErrorKind;

    let too_many_files: &[i32] = if cfg!(windows) { &[10024] } else { &[23, 24] };
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::Interrupted
    ) || error.raw_os_error().is_some_and(|code| too_many_files.contains(&code))
}

async fn send(socket: &UdpSocket, answer: &[u8], address: SocketAddr) {
    if let Err(error) = socket.send_to(answer, address).await {
        tracing::debug!(%address, %error, "RADIUS answer not sent");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        for (network, inside, outside) in [
            ("10.1.0.0/16", "10.1.255.1", "10.2.0.0"),
            ("10.1.2.3", "10.1.2.3", "10.1.2.4"),
            ("10.1.2.3/32", "::ffff:10.1.2.3", "::1"),
            ("fd00::/8", "fdff::1", "fe00::"),
            ("::1", "::1", "::2"),
        ] {
            let network: Network = network.parse().unwrap();
            assert!(network.contains(inside.parse().unwrap()), "{inside}");
            assert!(!network.contains(outside.parse().unwrap()), "{outside}");
        }
        let all: Network = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("255.1.2.3".parse().unwrap()) && !all.contains("::1".parse().unwrap()));
        assert!("::/0".parse::<Network>().unwrap().contains("ff::1".parse().unwrap()));
        for wrong in ["", "10.0.0.0/33", "::/129", "10.0.0.0/-1", "host", "10.0.0.0/"] {
            assert!(wrong.parse::<Network>().is_err(), "{wrong}");
        }
    }
}
