//! Connection establishment, sessions and tree connects.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use ironsmb_connector::sspi::network_client::NetworkClient;
use ironsmb_connector::{
    ClientConfig, ConnectionInfo, ConnectorResult, Credentials, Negotiator, SessionInfo, SessionSetup, SessionStep,
};
use ironsmb_pdu::dfs::{DfsReferralRequest, DfsReferralResponse};
use ironsmb_pdu::fscc::fsctl;
use ironsmb_pdu::network::{InterfaceCapability, NetworkInterfaceInfo};
use ironsmb_pdu::{
    Command, CreateContext, CreateResponse, Dialect, FileId, HeaderFlags, IoctlFlags, IoctlRequest, NtStatus,
    RequestBody, ResponseBody, ShareFlags, ShareType, TreeConnectRequest, TreeConnectResponse,
    ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse, find_create_context,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::sync::Notify;

use crate::connection::{Connection, Request, Response, SessionCrypto};
use crate::file::limited_output;
use crate::tree::{Tree, Visit};
use crate::{Error, Result};

/// Largest read or write this client issues in one request.
const MAX_IO_SIZE: u32 = 8 * 1024 * 1024;
/// Largest read or write without multi-credit requests.
const SMALL_MTU: u32 = 65536;

/// Limits derived from the negotiation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) max_read: u32,
    pub(crate) max_write: u32,
    pub(crate) max_transact: u32,
}

/// An SMB connection to a server, after NEGOTIATE.
#[derive(Clone)]
pub struct Client {
    connection: Connection,
    info: Arc<ConnectionInfo>,
    limits: Limits,
    /// The configuration it negotiated with, for more channels of its sessions.
    config: Arc<ClientConfig>,
    /// The server's address, when the client connected over TCP.
    peer: Option<SocketAddr>,
    /// The server's address and how to reach it again, when the client connected over QUIC.
    #[cfg(all(feature = "quic", not(target_family = "wasm")))]
    quic: Option<(SocketAddr, Arc<crate::quic::QuicOptions>)>,
    /// Reaches the KDC (or a KDC proxy) for Kerberos.
    network: Arc<dyn NetworkClient + Send + Sync>,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("info", &self.info)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// How long a connection stays idle before TCP probes the server, and the time between the probes.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Sets the options of an SMB connection's socket. A server that goes without a word (power, network) sends
/// nothing that ends the connection: only the keepalive probes tell, or a request that waits long for its answer
/// (a watch, a lock) would wait forever. Windows clients set them too ([MS-SMB2] 3.2.5.14.9, note 197).
fn prepare_socket(stream: &TcpStream) -> Result<()> {
    stream.set_nodelay(true)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)?;
    Ok(())
}

/// The network client of a new connection: KDC proxy URLs on the current runtime (with the `kdc-proxy` feature),
/// the KDC itself over TCP or UDP.
fn default_network() -> Arc<dyn NetworkClient + Send + Sync> {
    #[cfg(feature = "kdc-proxy")]
    {
        Arc::new(crate::kdc_proxy::KdcNetworkClient::new(
            crate::kdc_proxy::KdcProxyOptions::default(),
        ))
    }
    #[cfg(not(feature = "kdc-proxy"))]
    {
        Arc::new(ironsmb_connector::KdcClient)
    }
}

/// The result of `future`, unless it takes longer than `timeout`.
async fn within<T>(timeout: Option<Duration>, future: impl Future<Output = Result<T>>) -> Result<T> {
    match timeout {
        Some(timeout) => tokio::time::timeout(timeout, future)
            .await
            .unwrap_or(Err(Error::Timeout)),
        None => future.await,
    }
}

impl Client {
    /// Connects over TCP and negotiates. `server_name` is the host name (for the SPN and the share paths).
    pub async fn connect(addr: impl ToSocketAddrs, server_name: &str, config: ClientConfig) -> Result<Self> {
        within(config.connect_timeout, async {
            let stream = TcpStream::connect(addr).await?;
            prepare_socket(&stream)?;
            let peer = stream.peer_addr().ok();
            let mut client = Self::connect_stream_with(stream, server_name, config, false).await?;
            client.peer = peer;
            Ok(client)
        })
        .await
    }

    /// Connects over QUIC ([MS-SMB2] 2.1, UDP port 443 unless `addr` says otherwise) and negotiates SMB 3.1.1,
    /// the only dialect QUIC carries: `config` must allow it. `server_name` is the name the server's certificate
    /// must carry. The client does not reconnect on its own (see [`Client::with_reconnect_address`]).
    #[cfg(all(feature = "quic", not(target_family = "wasm")))]
    pub async fn connect_quic(
        addr: impl ToSocketAddrs,
        server_name: &str,
        config: ClientConfig,
        options: &crate::quic::QuicOptions,
    ) -> Result<Self> {
        let (addr, mut client) = within(config.connect_timeout, async {
            let addr = tokio::net::lookup_host(addr)
                .await?
                .next()
                .ok_or_else(|| Error::InvalidInput(String::from("the address resolves to nothing")))?;
            let stream = crate::quic::connect(addr, server_name, options).await?;
            let client =
                Self::connect_stream_with(stream, server_name, config, options.accept_transport_security).await?;
            Ok((addr, client))
        })
        .await?;
        client.quic = Some((addr, Arc::new(options.clone())));
        if client.info.dialect != Dialect::SMB_3_1_1 {
            return Err(Error::InvalidInput(format!(
                "SMB over QUIC needs SMB 3.1.1, not {:?}",
                client.info.dialect
            )));
        }
        Ok(client)
    }

    /// The server's address, when the client connected over TCP.
    pub fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// Sets the address [`Client::reconnect`] (and so the reclaim of durable handles, [`Tree::recover`]) connects
    /// to: for a client made over a stream ([`Client::connect_stream`]), which has none.
    #[must_use]
    pub fn with_reconnect_address(mut self, addr: SocketAddr) -> Self {
        self.peer = Some(addr);
        self
    }

    /// `true` when [`Client::reconnect`] knows where to connect: a client made with [`Client::connect`],
    /// `Client::connect_quic` (feature `quic`) or given [`Client::with_reconnect_address`].
    pub fn can_reconnect(&self) -> bool {
        #[cfg(all(feature = "quic", not(target_family = "wasm")))]
        if self.quic.is_some() {
            return true;
        }
        self.peer.is_some()
    }

    /// Connects again to the same server with the same configuration (and so the same `ClientGuid`), to reclaim
    /// durable handles after this connection was lost; over QUIC with the same options when the client connected
    /// over QUIC.
    pub async fn reconnect(&self) -> Result<Client> {
        #[cfg(all(feature = "quic", not(target_family = "wasm")))]
        if let Some((addr, options)) = &self.quic {
            let mut client =
                Client::connect_quic(*addr, &self.info.server_name, (*self.config).clone(), options).await?;
            client.network = Arc::clone(&self.network);
            return Ok(client);
        }
        let peer = self.peer.ok_or_else(|| {
            Error::InvalidInput(String::from("a client made over a stream cannot reconnect on its own"))
        })?;
        let mut client = Client::connect(peer, &self.info.server_name, (*self.config).clone()).await?;
        client.network = Arc::clone(&self.network);
        Ok(client)
    }

    /// Negotiates over an established transport (Direct TCP framing).
    pub async fn connect_stream<S>(stream: S, server_name: &str, config: ClientConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        within(
            config.connect_timeout,
            Self::connect_stream_with(stream, server_name, config, false),
        )
        .await
    }

    /// [`Client::connect_stream`], offering the transport's security in place of SMB encryption when
    /// `transport_security` (a QUIC stream).
    async fn connect_stream_with<S>(
        stream: S,
        server_name: &str,
        config: ClientConfig,
        transport_security: bool,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let connection = Connection::start(stream);
        connection.set_request_timeout(config.request_timeout);
        let kept = Arc::new(config.clone());
        let mut negotiator = Negotiator::new(config, server_name)?;
        if transport_security {
            negotiator = negotiator.with_transport_security();
        }
        let request = Request::new(RequestBody::Negotiate(negotiator.request().clone()));
        let mut sent_bytes = Vec::new();
        let response = connection
            .send_inspect(request, |bytes| sent_bytes = bytes.to_vec())
            .await?;
        negotiator.request_sent(&sent_bytes);
        let info = negotiator.response_received(&response.raw)?;

        let large_mtu = info.supports_large_mtu();
        connection.set_large_mtu(large_mtu);
        connection.set_compression(info.compression.clone());
        let cap = if large_mtu { MAX_IO_SIZE } else { SMALL_MTU };
        let limits = Limits {
            max_read: info.max_read_size.clamp(1, cap),
            max_write: info.max_write_size.clamp(1, cap),
            max_transact: info.max_transact_size.clamp(1, cap),
        };
        Ok(Self {
            connection,
            info: Arc::new(info),
            limits,
            config: kept,
            peer: None,
            #[cfg(all(feature = "quic", not(target_family = "wasm")))]
            quic: None,
            network: default_network(),
        })
    }

    /// Sends Kerberos's KDC proxy requests ([MS-KKDCP], `https://` KDC URLs) with these options: an extra
    /// trusted CA, or only that CA (`exclude_system_roots`), a timeout. Sessions authenticated from then on use
    /// them, and so do their reauthentications and channels.
    #[cfg(feature = "kdc-proxy")]
    #[must_use]
    pub fn with_kdc_proxy(mut self, options: crate::kdc_proxy::KdcProxyOptions) -> Self {
        self.network = Arc::new(crate::kdc_proxy::KdcNetworkClient::new(options));
        self
    }

    /// Reaches the KDC through `network` (sspi-rs's blocking network client interface, called from a blocking
    /// thread) instead of the default.
    #[must_use]
    pub fn with_network_client(mut self, network: Arc<dyn NetworkClient + Send + Sync>) -> Self {
        self.network = network;
        self
    }

    /// What was negotiated.
    pub fn connection_info(&self) -> &ConnectionInfo {
        &self.info
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Oplock and lease breaks the server sends for the opens of this connection, from now on. The client
    /// acknowledges them itself; this tells an application to drop what it cached ([`File::caching`](crate::File::caching)
    /// shows the new state).
    pub fn breaks(&self) -> tokio::sync::broadcast::Receiver<crate::Break> {
        self.connection.subscribe_breaks()
    }

    pub fn dialect(&self) -> Dialect {
        self.info.dialect
    }

    /// Sets the timeout of the requests of this connection (by default [`ClientConfig::request_timeout`], which tells
    /// how it counts and which requests have none); the connections made from it later (channels, reconnections) take the configuration's.
    pub fn set_request_timeout(&self, timeout: Option<Duration>) {
        self.connection.set_request_timeout(timeout);
    }

    /// Sends an ECHO request.
    pub async fn echo(&self) -> Result<()> {
        self.connection
            .send(Request::new(RequestBody::Echo))
            .await?
            .check(Command::Echo)?;
        Ok(())
    }

    /// Authenticates a new session. The session keeps the credentials, to reauthenticate when the server
    /// reports that the session expired. Those of the current user are of the thread that authenticates, also when the
    /// session authenticates again on another one.
    pub async fn authenticate(&self, credentials: &Credentials) -> Result<Session> {
        self.authenticate_replacing(credentials, 0).await
    }

    /// Authenticates a new session that replaces `previous_session_id`, a session lost with its connection
    /// ([MS-SMB2] 3.2.4.2.3): the server ends the old session at once, so its durable opens can be reclaimed
    /// without waiting for the server to notice the old connection is gone.
    pub async fn authenticate_replacing(&self, credentials: &Credentials, previous_session_id: u64) -> Result<Session> {
        let credentials = credentials.clone().with_current_logon()?;
        let (info, network) = (Arc::clone(&self.info), Arc::clone(&self.network));
        let setup = new_setup(&credentials, move |credentials| {
            Ok(SessionSetup::new(&info, credentials, network)?.with_previous_session(previous_session_id))
        })
        .await?;
        let info = match self.run_session_setup(setup, None, false).await? {
            SessionStep::Established(info) => info,
            _ => return Err(Error::protocol("SESSION_SETUP ended without a session")),
        };

        let crypto = Arc::new(SessionCrypto::from_session(&info));
        self.connection.register_session(info.session_id, Arc::clone(&crypto));
        Ok(Session {
            client: self.clone(),
            crypto,
            info: Arc::new(info),
            shared: Arc::new(SessionShared {
                credentials: std::sync::Mutex::new(credentials),
                gate: tokio::sync::RwLock::new(()),
                generation: AtomicU64::new(0),
                channels: std::sync::RwLock::new(Vec::new()),
                next_channel: AtomicUsize::new(0),
                primary: Arc::new(ChannelState::default()),
                channel_sequence: AtomicU16::new(0),
            }),
        })
    }

    /// Runs a SESSION_SETUP exchange to its end. For a reauthentication, `crypto` signs or encrypts the requests.
    async fn run_session_setup(
        &self,
        setup: SessionSetup,
        crypto: Option<&SessionCrypto>,
        encrypt: bool,
    ) -> Result<SessionStep> {
        let (mut setup, mut request) = run_sspi(setup, SessionSetup::start).await?;
        loop {
            let mut sent_bytes = Vec::new();
            let response = self
                .connection
                .send_inspect(
                    Request {
                        session_id: setup.session_id(),
                        session: crypto,
                        encrypt,
                        ..Request::new(RequestBody::SessionSetup(request))
                    },
                    |bytes| sent_bytes = bytes.to_vec(),
                )
                .await?;
            setup.request_sent(&sent_bytes);
            let raw = response.raw;
            let step;
            (setup, step) = run_sspi(setup, move |setup| setup.response_received(&raw)).await?;
            match step {
                SessionStep::Send(next) => request = next,
                done => return Ok(done),
            }
        }
    }

    /// The largest read, write and transaction that all fit in one request.
    pub fn max_io_size(&self) -> u32 {
        let Limits {
            max_read,
            max_write,
            max_transact,
        } = self.limits;
        max_read.min(max_write).min(max_transact)
    }

    /// The limits the server announced, lowered to what the credits it grants can pay for.
    pub(crate) fn limits(&self) -> Limits {
        let affordable = self.connection.affordable();
        Limits {
            max_read: self.limits.max_read.min(affordable),
            max_write: self.limits.max_write.min(affordable),
            max_transact: self.limits.max_transact.min(affordable),
        }
    }
}

/// Begins an authentication with `credentials`, on a blocking thread when that may block.
async fn new_setup<F>(credentials: &Credentials, make: F) -> Result<SessionSetup>
where
    F: FnOnce(&Credentials) -> ConnectorResult<SessionSetup> + Send + 'static,
{
    if !credentials.may_block() {
        return Ok(make(credentials)?);
    }
    let credentials = credentials.clone();
    on_blocking_thread(move || make(&credentials)).await
}

/// Runs an SSPI step, on a blocking thread when it may block.
async fn run_sspi<T, F>(mut setup: SessionSetup, step: F) -> Result<(SessionSetup, T)>
where
    F: FnOnce(&mut SessionSetup) -> ConnectorResult<T> + Send + 'static,
    T: Send + 'static,
{
    if !setup.may_block() {
        let result = step(&mut setup)?;
        return Ok((setup, result));
    }
    on_blocking_thread(move || {
        let result = step(&mut setup)?;
        Ok((setup, result))
    })
    .await
}

async fn on_blocking_thread<T: Send + 'static>(f: impl FnOnce() -> ConnectorResult<T> + Send + 'static) -> Result<T> {
    match tokio::task::spawn_blocking(f).await {
        Ok(result) => Ok(result?),
        Err(error) => panic!("SSPI task failed: {error}"),
    }
}

/// The final response to [`Session::request_raw`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    pub header: ironsmb_pdu::Header,
    pub body: ResponseBody,
    /// `true` when the server encrypted it.
    pub encrypted: bool,
}

/// An authenticated session.
#[derive(Debug, Clone)]
pub struct Session {
    client: Client,
    crypto: Arc<SessionCrypto>,
    info: Arc<SessionInfo>,
    shared: Arc<SessionShared>,
}

/// How often a request goes again after its channel was lost ([MS-SMB2] <194>: as Windows does).
const MAX_LOSSES: u32 = 3;

/// How long a request that the server refuses with `STATUS_FILE_NOT_AVAILABLE` is sent again.
const REFUSAL_PATIENCE: Duration = Duration::from_secs(5);

/// The replays of one request.
struct Replays {
    /// The caller marked the request as a replay: it sees to the rest itself.
    by_caller: bool,
    losses: u32,
    expired: bool,
    refusals: u32,
    /// When the server first refused the request.
    refused_since: Option<tokio::time::Instant>,
}

impl Replays {
    fn new(flags: HeaderFlags) -> Self {
        Self {
            by_caller: flags.contains(HeaderFlags::REPLAY_OPERATION),
            losses: 0,
            expired: false,
            refusals: 0,
            refused_since: None,
        }
    }

    /// Whether the request goes again after its channel was lost.
    fn after_loss(&mut self) -> bool {
        self.losses += 1;
        !self.by_caller && self.losses <= MAX_LOSSES
    }

    /// Whether the request goes again after `STATUS_NETWORK_SESSION_EXPIRED`: once.
    fn after_expiry(&mut self) -> bool {
        !core::mem::replace(&mut self.expired, true)
    }

    /// Whether the request goes again after `STATUS_FILE_NOT_AVAILABLE`: at once the first time (the sequence was
    /// old), then after longer and longer waits, for the server may still run the requests of a lost channel. Only
    /// WRITE, SET_INFO and IOCTL are refused for that.
    async fn after_refusal(&mut self, body: &RequestBody) -> bool {
        if self.by_caller {
            return false;
        }
        self.refusals += 1;
        if self.refusals == 1 && self.losses == 0 {
            return true;
        }
        let since = *self.refused_since.get_or_insert_with(tokio::time::Instant::now);
        let sequenced = matches!(
            body,
            RequestBody::Write(_) | RequestBody::SetInfo(_) | RequestBody::Ioctl(_)
        );
        if !sequenced || since.elapsed() >= REFUSAL_PATIENCE {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5 << self.refusals.min(6))).await;
        true
    }
}

/// State shared by the clones of a session.
#[derive(Debug)]
struct SessionShared {
    credentials: std::sync::Mutex<Credentials>,
    /// Requests take it shared; a reauthentication takes it exclusively, so that no request is sent while it
    /// runs ([MS-SMB2] 3.2.4.2.3.1).
    gate: tokio::sync::RwLock<()>,
    /// Number of successful reauthentications.
    generation: AtomicU64,
    /// Connections bound to the session after the first one ([MS-SMB2] 3.2.1.8).
    channels: std::sync::RwLock<Vec<Channel>>,
    /// Spreads requests over the channels.
    next_channel: AtomicUsize,
    /// What the session knows of its first channel.
    primary: Arc<ChannelState>,
    /// `Session.ChannelSequence` ([MS-SMB2] 3.2.7.1): incremented when a channel is lost.
    channel_sequence: AtomicU16,
}

/// A connection of a session, with the keys that protect the session's messages on it.
#[derive(Debug, Clone)]
struct Channel {
    client: Client,
    crypto: Arc<SessionCrypto>,
    state: Arc<ChannelState>,
}

/// What the session knows of a channel, to choose one for each request.
#[derive(Debug, Default)]
struct ChannelState {
    /// Link speed in bits per second, from the server's interface list; 0 when unknown.
    speed: AtomicU64,
    /// Requests sent on the channel and not answered yet.
    in_flight: AtomicUsize,
    /// The loss of the channel was counted in the session's `ChannelSequence`.
    lost: AtomicBool,
    /// The session does without it, though its connection may be open.
    dropped: AtomicBool,
}

/// Link speed assumed for a channel whose interface the server did not report.
const DEFAULT_LINK_SPEED: u64 = 1_000_000_000;

/// Counts a request in flight on a channel while it lives.
struct InFlight<'a>(&'a ChannelState);

impl<'a> InFlight<'a> {
    fn new(state: &'a ChannelState) -> Self {
        state.in_flight.fetch_add(1, Ordering::Relaxed);
        Self(state)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How often Windows clients ask a server for its interfaces again ([MS-SMB2] 3.2.2.3), for
/// [`Session::watch_interfaces`].
pub const INTERFACE_QUERY_PERIOD: Duration = Duration::from_secs(600);

/// What [`Session::refresh_channels`] changed.
#[derive(Debug)]
pub struct ChannelRefresh {
    /// The new channels.
    pub added: Vec<Client>,
    /// How many channels were dropped: closed, or on an address the server no longer reports.
    pub removed: usize,
}

/// Refreshes a session's channels periodically ([`Session::watch_interfaces`]) until dropped.
#[derive(Debug)]
pub struct InterfaceWatch {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for InterfaceWatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// How long [`Session::connect_interfaces`] waits for a TCP connection to an interface.
const INTERFACE_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Connections an interface gets in [`Session::connect_interfaces`]: several when it spreads them over its
/// processors (RSS), one otherwise.
const RSS_CONNECTIONS: usize = 4;

impl Session {
    pub fn info(&self) -> &SessionInfo {
        &self.info
    }

    pub fn session_id(&self) -> u64 {
        self.info.session_id
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// `true` when every message of the session is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.info.encrypt_data
    }

    /// The session's application key, for protocols layered on SMB (such as DCE/RPC over named pipes).
    pub fn application_key(&self) -> Option<&[u8]> {
        self.info.keys.as_ref().map(|k| k.application_key.as_slice())
    }

    /// How many times the session was reauthenticated.
    pub fn reauthentications(&self) -> u64 {
        self.shared.generation.load(Ordering::Acquire)
    }

    /// Reauthenticates the session with its credentials ([MS-SMB2] 3.2.4.2.3.1). Requests that fail with
    /// `STATUS_NETWORK_SESSION_EXPIRED` do this by themselves, then are sent again.
    pub async fn reauthenticate(&self) -> Result<()> {
        self.reauthenticate_after(self.reauthentications(), true, None).await
    }

    /// Reauthenticates the session with other credentials of the same user (after a password change, say),
    /// which later reauthentications use. The server rejects another user. A failed reauthentication ends
    /// the session ([MS-SMB2] 3.2.5.1.9).
    pub async fn reauthenticate_with(&self, credentials: &Credentials) -> Result<()> {
        self.reauthenticate_after(self.reauthentications(), true, Some(credentials))
            .await
    }

    /// Reauthenticates unless another task already did since `generation` (and `force` is false). It goes on when its
    /// caller leaves: the server refuses the session's requests until it ends.
    async fn reauthenticate_after(
        &self,
        generation: u64,
        force: bool,
        credentials: Option<&Credentials>,
    ) -> Result<()> {
        // The task may run on another thread.
        let credentials = credentials
            .map(|credentials| credentials.clone().with_current_logon())
            .transpose()?;
        let session = self.clone();
        tokio::spawn(async move { session.reauthenticate_now(generation, force, credentials).await })
            .await
            .map_err(|error| Error::protocol(format!("the reauthentication failed: {error}")))?
    }

    async fn reauthenticate_now(&self, generation: u64, force: bool, credentials: Option<Credentials>) -> Result<()> {
        let _guard = self.shared.gate.write().await;
        if !force && self.reauthentications() != generation {
            return Ok(());
        }
        let credentials = match credentials {
            Some(credentials) => credentials,
            None => self
                .shared
                .credentials
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        };
        let result = loop {
            // The first channel may be lost.
            let channel = self.next_channel();
            let (info, network) = (Arc::clone(&channel.client.info), Arc::clone(&channel.client.network));
            let session_id = self.info.session_id;
            let setup = new_setup(&credentials, move |credentials| {
                SessionSetup::reauthenticate(&info, credentials, network, session_id)
            })
            .await?;
            let result = channel
                .client
                .run_session_setup(setup, Some(&channel.crypto), self.info.encrypt_data)
                .await;
            match result {
                // Lost meanwhile: the session goes on over its other channels ([MS-SMB2] 3.2.7.1).
                Err(Error::Closed(_) | Error::Io(_))
                    if channel.client.connection.is_closed() && self.channel_count() > 0 => {}
                result => break result,
            }
        };
        match result {
            Ok(SessionStep::Reauthenticated) => {
                *self.shared.credentials.lock().unwrap_or_else(PoisonError::into_inner) = credentials;
                self.shared.generation.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            Ok(_) => Err(Error::protocol("unexpected end of the reauthentication")),
            Err(error) => {
                // The server removed the session.
                self.unregister_everywhere();
                Err(error)
            }
        }
    }

    /// Sends any request of this session and returns its final response, even an error: what a proxy that
    /// terminated a client's session forwards (ironsmb-proxy's re-origination).
    ///
    /// `tree_id` is 0 for requests outside a tree. The request is encrypted when the session is, or when `encrypt`
    /// is set (a tree whose TREE_CONNECT response asked for it). The credit charge follows the body's payload.
    /// Dropping the future cancels the request. It has no timeout: the client whose request it is knows how long to
    /// wait.
    pub async fn request_raw(
        &self,
        body: RequestBody,
        tree_id: u32,
        encrypt: bool,
        flags: HeaderFlags,
    ) -> Result<RawResponse> {
        let payload_size = body.payload_size();
        let response = self
            .send_inner(body, tree_id, encrypt, payload_size, flags, false, Some(Arc::default()))
            .await?;
        Ok(RawResponse {
            header: response.header,
            body: response.body,
            encrypted: response.encrypted,
        })
    }

    /// A [`File`](crate::File) for a handle opened with [`request_raw`](Self::request_raw): `tree_id` and `tree` from
    /// the TREE_CONNECT response of its share (`path`), `encrypt` as for the requests on it, and the CREATE response,
    /// one without an oplock or a durable handle.
    ///
    /// The file is lent: closing or dropping it does nothing. Whoever opened the handle closes it.
    pub fn lend_file(
        &self,
        tree_id: u32,
        encrypt: bool,
        tree: &TreeConnectResponse,
        path: &str,
        create: &CreateResponse,
    ) -> crate::File {
        let tree = Tree::new(self.clone(), tree_id, encrypt, tree.clone(), path.to_owned());
        crate::File::lent(tree, create)
    }

    /// Sends a request of this session; after `STATUS_NETWORK_SESSION_EXPIRED`, reauthenticates and sends it
    /// again ([MS-SMB2] 3.2.5.1.9).
    pub(crate) async fn send(
        &self,
        body: RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
    ) -> Result<Response> {
        self.send_with_flags(body, tree_id, encrypt, payload_size, HeaderFlags::empty())
            .await
    }

    /// Like [`Session::send`], with extra header flags.
    pub(crate) async fn send_with_flags(
        &self,
        body: RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
        flags: HeaderFlags,
    ) -> Result<Response> {
        self.send_inner(body, tree_id, encrypt, payload_size, flags, false, None)
            .await
    }

    /// Like [`Session::send`], compressing the request when the connection negotiated compression.
    pub(crate) async fn send_compressed(
        &self,
        body: RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
    ) -> Result<Response> {
        self.send_inner(body, tree_id, encrypt, payload_size, HeaderFlags::empty(), true, None)
            .await
    }

    /// Like [`Session::send`], for a request that waits for something else than the server: it has no timeout.
    /// `accepted` is notified when the server says that it waits.
    pub(crate) async fn send_waiting(
        &self,
        body: RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
        compress: bool,
        accepted: Arc<Notify>,
    ) -> Result<Response> {
        let flags = HeaderFlags::empty();
        self.send_inner(body, tree_id, encrypt, payload_size, flags, compress, Some(accepted))
            .await
    }

    #[expect(clippy::too_many_arguments, reason = "what the other senders have in common")]
    async fn send_inner(
        &self,
        body: RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
        flags: HeaderFlags,
        compress: bool,
        waits: Option<Arc<Notify>>,
    ) -> Result<Response> {
        let mut replays = Replays::new(flags);
        let mut flags = flags;
        loop {
            let gate = self.shared.gate.read().await;
            let generation = self.reauthentications();
            let channel = self.next_channel();
            let mut request = self.request(&channel.crypto, Cow::Borrowed(&body), tree_id, encrypt, payload_size);
            request.flags = flags;
            request.compress = compress;
            request.waits.clone_from(&waits);
            request.gate = Some(gate);
            let in_flight = InFlight::new(&channel.state);
            let result = channel.client.connection.send(request).await;
            drop(in_flight);
            match result {
                Err(error) if self.replays(&channel, &body, waits.is_some(), &error) && replays.after_loss() => {
                    // [MS-SMB2] 3.2.7.1: the request goes again on another channel, marked as a replay.
                    tracing::debug!(session_id = self.info.session_id, %error, "replaying on another channel");
                    flags |= HeaderFlags::REPLAY_OPERATION;
                }
                // [MS-SMB2] 3.2.5.12, 3.2.5.14, 3.2.5.18: an older ChannelSequence than the open's, or a replay while
                // requests from before a channel was lost still run (3.3.5.2.10); the request goes again.
                Ok(response)
                    if response.header.status == NtStatus::FILE_NOT_AVAILABLE
                        && self.client.info.dialect.is_smb3()
                        && replays.after_refusal(&body).await =>
                {
                    tracing::debug!(
                        session_id = self.info.session_id,
                        "replaying after STATUS_FILE_NOT_AVAILABLE"
                    );
                    flags |= HeaderFlags::REPLAY_OPERATION;
                }
                // The one that went before its channel was lost did it.
                Ok(mut response) if flags.contains(HeaderFlags::REPLAY_OPERATION) && is_gone(&body, &response) => {
                    response.header.status = NtStatus::SUCCESS;
                    return Ok(response);
                }
                Ok(response)
                    if response.header.status == NtStatus::NETWORK_SESSION_EXPIRED && replays.after_expiry() =>
                {
                    tracing::debug!(session_id = self.info.session_id, "session expired, reauthenticating");
                    self.reauthenticate_after(generation, false, None).await?;
                }
                result => return result,
            }
        }
    }

    /// `true` when a request that failed with `error` on `channel` goes again on another channel: the channel
    /// is lost, another one is open (SMB 3.x multichannel), and sending it twice is safe (a CREATE only with a
    /// `CreateGuid`; no LOCK, no QUERY_DIRECTORY, whose entries come once, and nothing on a pipe, `waits`, whose bytes
    /// do too). Counts the loss in `ChannelSequence`.
    fn replays(&self, channel: &Channel, body: &RequestBody, waits: bool, error: &Error) -> bool {
        if !matches!(error, Error::Closed(_) | Error::Io(_))
            || !(channel.client.connection.is_closed() || channel.state.dropped.load(Ordering::Relaxed))
            || !self.client.info.dialect.is_smb3()
        {
            return false;
        }
        self.count_loss(channel);
        let replayable = match body {
            RequestBody::Create(create) => {
                find_create_context(&create.contexts, CreateContext::DURABLE_HANDLE_REQUEST_V2).is_some()
            }
            RequestBody::Read(_) | RequestBody::Write(_) | RequestBody::Ioctl(_) => !waits,
            RequestBody::Lock(_)
            | RequestBody::QueryDirectory(_)
            | RequestBody::Negotiate(_)
            | RequestBody::SessionSetup(_)
            | RequestBody::Logoff
            | RequestBody::Cancel => false,
            _ => true,
        };
        replayable && self.channel_count() > 0
    }

    /// `Session.ChannelSequence`: how many of the session's channels were lost (modulo 2^16).
    pub fn channel_sequence(&self) -> u16 {
        self.shared.channel_sequence.load(Ordering::Relaxed)
    }

    fn request<'a>(
        &'a self,
        crypto: &'a SessionCrypto,
        body: Cow<'a, RequestBody>,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
    ) -> Request<'a> {
        Request {
            body,
            session_id: self.info.session_id,
            tree_id,
            session: Some(crypto),
            encrypt: encrypt || self.info.encrypt_data,
            payload_size,
            flags: HeaderFlags::empty(),
            compress: false,
            channel_sequence: if self.client.info.supports_multichannel()
                || self.client.info.supports_persistent_handles()
            {
                Some(&self.shared.channel_sequence)
            } else {
                None
            },
            gate: None,
            waits: None,
        }
    }

    /// The first channel, through which the session was set up.
    fn primary(&self) -> Channel {
        Channel {
            client: self.client.clone(),
            crypto: Arc::clone(&self.crypto),
            state: Arc::clone(&self.shared.primary),
        }
    }

    /// Counts a lost channel once in `ChannelSequence` ([MS-SMB2] 3.2.7.1).
    fn count_loss(&self, channel: &Channel) {
        if !channel.state.lost.swap(true, Ordering::Relaxed) {
            self.shared.channel_sequence.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The channel for the next request: of the open channels, the one with the fewest requests in flight for
    /// its link speed; channels that tie take turns.
    fn next_channel(&self) -> Channel {
        let channels = self.shared.channels.read().unwrap_or_else(PoisonError::into_inner);
        if channels.is_empty() {
            return self.primary();
        }
        let primary = self.primary();
        let (open, lost): (Vec<&Channel>, Vec<&Channel>) = core::iter::once(&primary)
            .chain(channels.iter())
            .partition(|c| !c.client.connection.is_closed());
        // Lost with no request on them, perhaps: nothing else tells of it.
        for channel in lost {
            self.count_loss(channel);
        }
        if open.is_empty() {
            return primary;
        }
        let turn = self.shared.next_channel.fetch_add(1, Ordering::Relaxed);
        // Requests in flight (the new one included) per Gbit/s, compared as fractions.
        let load = |channel: &Channel| {
            let speed = match channel.state.speed.load(Ordering::Relaxed) {
                0 => DEFAULT_LINK_SPEED,
                speed => speed,
            };
            let in_flight = channel.state.in_flight.load(Ordering::Relaxed) as u128 + 1;
            (in_flight, u128::from(speed))
        };
        let mut best = open[turn % open.len()];
        let (mut best_in_flight, mut best_speed) = load(best);
        for offset in 1..open.len() {
            let candidate = open[(turn + offset) % open.len()];
            let (in_flight, speed) = load(candidate);
            if in_flight * best_speed < best_in_flight * speed {
                (best, best_in_flight, best_speed) = (candidate, in_flight, speed);
            }
        }
        best.clone()
    }

    /// Number of open connections of the session (1 without multichannel).
    pub fn channel_count(&self) -> usize {
        let channels = self.shared.channels.read().unwrap_or_else(PoisonError::into_inner);
        usize::from(!self.client.connection.is_closed())
            + channels.iter().filter(|c| !c.client.connection.is_closed()).count()
    }

    /// Binds `client`, a new connection to the same server, to this session ([MS-SMB2] 3.2.4.1.7): requests
    /// then take turns on the session's connections, and the session goes on while one of them is open.
    /// `client` must have negotiated the same SMB 3.x dialect with the same [`ClientConfig`] (its
    /// `ClientGuid`), and the server must support multichannel. The session's credentials authenticate the
    /// binding.
    pub async fn bind(&self, client: &Client) -> Result<()> {
        if !self.client.info.supports_multichannel() || !client.info.supports_multichannel() {
            return Err(Error::InvalidInput(String::from(
                "the server does not support multichannel",
            )));
        }
        if client.info.dialect != self.client.info.dialect || client.info.client_guid != self.client.info.client_guid {
            return Err(Error::InvalidInput(String::from(
                "a channel must negotiate the session's dialect with the same ClientConfig",
            )));
        }
        let Some(keys) = self.info.keys.as_ref() else {
            return Err(Error::InvalidInput(String::from(
                "guest and anonymous sessions have no channels",
            )));
        };
        let _gate = self.shared.gate.read().await;
        let credentials = self
            .shared
            .credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let (info, network) = (Arc::clone(&client.info), Arc::clone(&self.client.network));
        let (session_id, signer) = (self.info.session_id, keys.signer.clone());
        let setup = new_setup(&credentials, move |credentials| {
            SessionSetup::bind(&info, credentials, network, session_id, signer)
        })
        .await?;
        // The session's key signs the binding requests, which are never encrypted ([MS-SMB2] 3.2.4.1.1).
        let binding = SessionCrypto {
            signer: Some(keys.signer.clone()),
            encryption: None,
            decryption: None,
            signing_required: true,
            sign_requests: true,
            sign_tree_connects: true,
        };
        let SessionStep::Bound(signer) = client.run_session_setup(setup, Some(&binding), false).await? else {
            return Err(Error::protocol("session binding ended without a channel"));
        };
        // The channel signs with its own key and encrypts with the session's.
        let crypto = Arc::new(SessionCrypto {
            signer: Some(signer),
            encryption: self.crypto.encryption.clone(),
            decryption: self.crypto.decryption.clone(),
            signing_required: self.crypto.signing_required,
            sign_requests: true,
            sign_tree_connects: true,
        });
        client.connection.share_breaks_with(&self.client.connection);
        client
            .connection
            .register_session(self.info.session_id, Arc::clone(&crypto));
        self.shared
            .channels
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Channel {
                client: client.clone(),
                crypto,
                state: Arc::new(ChannelState::default()),
            });
        tracing::debug!(session_id = self.info.session_id, "channel added");
        Ok(())
    }

    /// Connects to `addr` (one of [`Session::network_interfaces`], say) with the session's configuration and
    /// binds the new connection to the session (see [`Session::bind`]).
    pub async fn add_channel(&self, addr: SocketAddr) -> Result<Client> {
        let connecting = async { Ok(TcpStream::connect(addr).await?) };
        let stream = within(self.client.config.connect_timeout, connecting).await?;
        self.add_channel_over(stream).await
    }

    /// [`Session::add_channel`] over a connected socket.
    async fn add_channel_over(&self, stream: TcpStream) -> Result<Client> {
        prepare_socket(&stream)?;
        let peer = stream.peer_addr().ok();
        let mut client = self.connect_channel(stream).await?;
        client.peer = peer;
        self.bind(&client).await?;
        Ok(client)
    }

    /// [`Session::add_channel`] over an established transport (see [`Client::connect_stream`]).
    pub async fn add_channel_stream<S>(&self, stream: S) -> Result<Client>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let client = self.connect_channel(stream).await?;
        self.bind(&client).await?;
        Ok(client)
    }

    /// Negotiates as the session's own connection did.
    async fn connect_channel<S>(&self, stream: S) -> Result<Client>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let config = (*self.client.config).clone();
        let mut client = Client::connect_stream(stream, &self.client.info.server_name, config).await?;
        client.network = Arc::clone(&self.client.network);
        Ok(client)
    }

    /// Adds channels on the server's interfaces ([MS-SMB2] 3.2.4.1.7, [`Session::network_interfaces`]) until the
    /// session has `max_channels` connections: the fastest interfaces first, RSS-capable ones before the others,
    /// one connection per interface, then more on the RSS-capable ones (up to four each). The link speeds weigh the
    /// choice of channel for each request. An interface that cannot be reached within five seconds is skipped, and
    /// so are IPv6 link-local addresses, which need a scope the server cannot give. Returns the new channels.
    pub async fn connect_interfaces(&self, max_channels: usize) -> Result<Vec<Client>> {
        let interfaces = self.network_interfaces().await?;
        self.connect_to_interfaces(interfaces, max_channels).await
    }

    /// Follows the server's interfaces ([MS-SMB2] 3.2.6.3): asks for them again, drops the channels that are
    /// closed or whose address the server no longer reports (the first connection stays), updates the link speeds
    /// of the others, then adds channels as [`Session::connect_interfaces`] does, on new interfaces too.
    pub async fn refresh_channels(&self, max_channels: usize) -> Result<ChannelRefresh> {
        let interfaces = self.network_interfaces().await?;
        let removed = {
            let mut channels = self.shared.channels.write().unwrap_or_else(PoisonError::into_inner);
            let before = channels.len();
            channels.retain(|channel| {
                let reported = channel
                    .client
                    .peer
                    .is_none_or(|peer| interfaces.iter().any(|i| i.address.ip() == peer.ip()));
                let keep = reported && !channel.client.connection.is_closed();
                if !keep {
                    // The session goes on: what waits there goes again on another channel, if it may.
                    channel.state.dropped.store(true, Ordering::Relaxed);
                    channel.client.connection.leave_session(self.info.session_id);
                }
                keep
            });
            before - channels.len()
        };
        if removed > 0 {
            tracing::debug!(session_id = self.info.session_id, removed, "channels dropped");
        }
        let added = self.connect_to_interfaces(interfaces, max_channels).await?;
        Ok(ChannelRefresh { added, removed })
    }

    /// Calls [`Session::refresh_channels`] every `period` (Windows does every [`INTERFACE_QUERY_PERIOD`]) until the
    /// returned guard is dropped. A failed refresh is logged and tried again at the next period.
    pub fn watch_interfaces(&self, max_channels: usize, period: Duration) -> InterfaceWatch {
        let session = self.clone();
        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                match session.refresh_channels(max_channels).await {
                    Ok(refresh) => tracing::debug!(
                        added = refresh.added.len(),
                        removed = refresh.removed,
                        "interfaces refreshed"
                    ),
                    Err(error) => tracing::debug!(%error, "interface refresh failed"),
                }
            }
        });
        InterfaceWatch { task }
    }

    async fn connect_to_interfaces(
        &self,
        mut interfaces: Vec<NetworkInterfaceInfo>,
        max_channels: usize,
    ) -> Result<Vec<Client>> {
        interfaces.sort_by(|a, b| {
            let rss = |i: &NetworkInterfaceInfo| i.capability.contains(InterfaceCapability::RSS_CAPABLE);
            rss(b).cmp(&rss(a)).then(b.link_speed.cmp(&a.link_speed))
        });
        interfaces.dedup_by_key(|i| i.address);
        interfaces.retain(|i| match i.address {
            SocketAddr::V6(v6) => (v6.ip().segments()[0] & 0xFFC0) != 0xFE80 || v6.scope_id() != 0,
            SocketAddr::V4(_) => true,
        });
        let mut connections: HashMap<IpAddr, usize> = HashMap::new();
        if let Some(peer) = self.client.peer {
            *connections.entry(peer.ip()).or_default() += 1;
            if let Some(interface) = interfaces.iter().find(|i| i.address.ip() == peer.ip()) {
                self.shared.primary.speed.store(interface.link_speed, Ordering::Relaxed);
            }
        }
        for channel in self
            .shared
            .channels
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            if !channel.client.connection.is_closed()
                && let Some(peer) = channel.client.peer
            {
                *connections.entry(peer.ip()).or_default() += 1;
                if let Some(interface) = interfaces.iter().find(|i| i.address.ip() == peer.ip()) {
                    channel.state.speed.store(interface.link_speed, Ordering::Relaxed);
                }
            }
        }
        let mut unreachable = Vec::new();
        let mut added = Vec::new();
        loop {
            let mut progress = false;
            for interface in &interfaces {
                if self.channel_count() >= max_channels {
                    return Ok(added);
                }
                let ip = interface.address.ip();
                let limit = if interface.capability.contains(InterfaceCapability::RSS_CAPABLE) {
                    RSS_CONNECTIONS
                } else {
                    1
                };
                let count = connections.get(&ip).copied().unwrap_or(0);
                if count >= limit || unreachable.contains(&ip) {
                    continue;
                }
                let connected = tokio::time::timeout(INTERFACE_CONNECT_TIMEOUT, TcpStream::connect(interface.address))
                    .await
                    .map_err(|_| Error::Timeout)
                    .and_then(|result| result.map_err(Error::from));
                let channel = match connected {
                    Ok(stream) => self.add_channel_over(stream).await,
                    Err(error) => Err(error),
                };
                match channel {
                    Ok(client) => {
                        if let Some(channel) = self
                            .shared
                            .channels
                            .read()
                            .unwrap_or_else(PoisonError::into_inner)
                            .last()
                        {
                            channel.state.speed.store(interface.link_speed, Ordering::Relaxed);
                        }
                        *connections.entry(ip).or_default() += 1;
                        added.push(client);
                        progress = true;
                    }
                    Err(error) => {
                        tracing::debug!(%error, address = %interface.address, "interface unreachable");
                        unreachable.push(ip);
                    }
                }
            }
            if !progress {
                return Ok(added);
            }
        }
    }

    /// The server's network interfaces (`FSCTL_QUERY_NETWORK_INTERFACE_INFO`, [MS-SMB2] 3.2.4.20.10), for
    /// [`Session::add_channel`]. An interface the server reports without a port gets the port of this
    /// connection (445 if unknown).
    pub async fn network_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>> {
        let ipc = Visit::new(self.tree_connect("IPC$").await?);
        let max_output = self.client.limits.max_transact.min(65536);
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::QUERY_NETWORK_INTERFACE_INFO,
            file_id: FileId::RELATED,
            input: Vec::new(),
            max_input_response: 0,
            max_output_response: max_output,
            flags: IoctlFlags::IS_FSCTL,
        });
        let result = self
            .send(body, ipc.tree_id(), ipc.is_encrypted(), max_output as usize)
            .await
            .and_then(|r| r.check(Command::Ioctl));
        ipc.leave().await;
        let ResponseBody::Ioctl(body) = result?.body else {
            return Err(Error::protocol("unexpected IOCTL response"));
        };
        let port = self.client.peer.map_or(445, |peer| peer.port());
        let mut interfaces =
            NetworkInterfaceInfo::decode_list(&limited_output(Command::Ioctl, body.output, max_output)?)?;
        for interface in &mut interfaces {
            if interface.address.port() == 0 {
                interface.address.set_port(port);
            }
        }
        Ok(interfaces)
    }

    /// Forgets the session on each of its connections.
    fn unregister_everywhere(&self) {
        self.on_every_connection(|connection| connection.unregister_session(self.info.session_id));
    }

    fn on_every_connection(&self, action: impl Fn(&Connection)) {
        action(&self.client.connection);
        for channel in self
            .shared
            .channels
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            action(&channel.client.connection);
        }
    }

    /// Asks the server for a DFS referral ([MS-DFSC] 3.1.4.2) for `path` (`\\server\share\path`, or with one
    /// leading backslash), over `IPC$`.
    pub async fn dfs_referral(&self, path: &str) -> Result<DfsReferralResponse> {
        let request_file_name = format!("\\{}", path.trim_start_matches(['\\', '/']).replace('/', "\\"));
        let ipc = Visit::new(self.tree_connect("IPC$").await?);
        let max_output = self.client.limits.max_transact.min(65535);
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::DFS_GET_REFERRALS,
            file_id: FileId::RELATED,
            input: DfsReferralRequest::new(request_file_name).encode(),
            max_input_response: 0,
            max_output_response: max_output,
            flags: IoctlFlags::IS_FSCTL,
        });
        let result = self
            .send(body, ipc.tree_id(), ipc.is_encrypted(), max_output as usize)
            .await
            .and_then(|r| r.check(Command::Ioctl));
        ipc.leave().await;
        match result?.body {
            ResponseBody::Ioctl(body) => {
                let output = limited_output(Command::Ioctl, body.output, max_output)?;
                Ok(DfsReferralResponse::decode(&output)?)
            }
            _ => Err(Error::protocol("unexpected IOCTL response")),
        }
    }

    /// Connects to a share by name (`data`) or path (`\\server\data`).
    pub async fn tree_connect(&self, share: &str) -> Result<Tree> {
        let path = if share.starts_with("\\\\") {
            share.to_owned()
        } else {
            format!(
                "\\\\{}\\{}",
                self.client.info.server_name,
                share.trim_start_matches(['\\', '/'])
            )
        };
        let body = RequestBody::TreeConnect(TreeConnectRequest {
            flags: 0,
            path: path.clone(),
        });
        let response = self.send(body, 0, false, 0).await?.check(Command::TreeConnect)?;
        let ResponseBody::TreeConnect(body) = response.body else {
            return Err(Error::protocol("unexpected TREE_CONNECT response"));
        };
        let tree_id = response.header.tree_id;
        // A connection whose transport security replaces SMB encryption does not encrypt the share either.
        let encrypt = body.share_flags.contains(ShareFlags::ENCRYPT_DATA)
            && self.client.info.dialect.is_smb3()
            && !self.client.info.accept_transport_security;
        if encrypt && self.crypto.encryption.is_none() {
            // Nobody else knows of it; the server closes it with the session when it wants that encrypted too.
            let _ = Tree::new(self.clone(), tree_id, false, body, path).disconnect().await;
            return Err(Error::protocol("the share requires encryption, which is not available"));
        }
        let tree = Visit::new(Tree::new(self.clone(), tree_id, encrypt, body, path));

        if self.client.info.needs_validation()
            && self.info.keys.is_some()
            && tree.share_type() != ShareType::PRINT
            && let Err(error) = self.validate_negotiate(&tree).await
        {
            // [MS-SMB2] 3.2.5.14.12: neither its sessions nor the connection are to be trusted.
            self.client
                .connection
                .end(format!("the negotiation could not be validated: {error}"));
            return Err(error);
        }
        Ok(tree.keep())
    }

    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.2.5.5): checks that nobody tampered with the negotiation.
    async fn validate_negotiate(&self, tree: &Tree) -> Result<()> {
        let info = &self.client.info;
        let input = ValidateNegotiateInfoRequest {
            capabilities: info.client_capabilities,
            guid: info.client_guid,
            security_mode: info.client_security_mode,
            dialects: info.offered_dialects.clone(),
        }
        .encode()?;
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::VALIDATE_NEGOTIATE_INFO,
            file_id: FileId::RELATED,
            input,
            max_input_response: 0,
            max_output_response: 24,
            flags: IoctlFlags::IS_FSCTL,
        });
        let response = self.send(body, tree.tree_id(), tree.is_encrypted(), 0).await?;
        let signed_or_encrypted = response.encrypted || response.header.flags.contains(HeaderFlags::SIGNED);
        match response.body {
            ResponseBody::Ioctl(body) => {
                if !signed_or_encrypted {
                    return Err(Error::protocol("unsigned VALIDATE_NEGOTIATE_INFO response"));
                }
                let output = ValidateNegotiateInfoResponse::decode(&body.output)?;
                if output.dialect != info.dialect
                    || output.guid != info.server_guid
                    || output.security_mode != info.server_security_mode
                    || output.capabilities != info.server_capabilities
                {
                    return Err(Error::protocol(
                        "VALIDATE_NEGOTIATE_INFO mismatch: the negotiation may have been tampered with",
                    ));
                }
                Ok(())
            }
            // Servers that do not implement the FSCTL answer with a signed error.
            _ if signed_or_encrypted
                && matches!(
                    response.header.status,
                    NtStatus::NOT_SUPPORTED | NtStatus::INVALID_DEVICE_REQUEST | NtStatus::FILE_CLOSED
                ) =>
            {
                tracing::debug!(status = %response.header.status, "server does not validate the negotiation");
                Ok(())
            }
            _ => Err(Error::Status {
                command: Command::Ioctl,
                status: response.header.status,
            }),
        }
    }

    /// Sets up a session on `client` (a new connection, see [`Client::reconnect`]) with this session's
    /// credentials, naming this session as the one it replaces (`PreviousSessionId`).
    pub async fn reestablish(&self, client: &Client) -> Result<Session> {
        let credentials = self
            .shared
            .credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        client.authenticate_replacing(&credentials, self.info.session_id).await
    }

    /// Logs the session off.
    ///
    /// Dropped once it was polled, it goes on: the session does not stay on the server.
    pub async fn logoff(self) -> Result<()> {
        to_the_end(async move {
            self.on_every_connection(|connection| connection.begin_logoff(self.info.session_id));
            let channel = self.next_channel();
            let request = self.request(&channel.crypto, Cow::Owned(RequestBody::Logoff), 0, false, 0);
            let result = channel.client.connection.send(request).await;
            self.unregister_everywhere();
            result?.check(Command::Logoff)?;
            Ok(())
        })
        .await
    }
}

/// Closes something, to the end also when the caller leaves before: nobody else has what it closes any more.
pub(crate) async fn to_the_end(closing: impl Future<Output = Result<()>> + Send + 'static) -> Result<()> {
    tokio::spawn(closing)
        .await
        .unwrap_or_else(|error| Err(Error::Closed(format!("the closing did not end: {error}"))))
}

/// Whether what a request closes was closed already.
fn is_gone(body: &RequestBody, response: &Response) -> bool {
    matches!(
        (body, response.header.status),
        (RequestBody::Close(_), NtStatus::FILE_CLOSED) | (RequestBody::TreeDisconnect, NtStatus::NETWORK_NAME_DELETED)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_server_that_says_nothing_is_given_up() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = ClientConfig {
            connect_timeout: Some(Duration::from_millis(100)),
            ..ClientConfig::default()
        };
        let result = tokio::time::timeout(Duration::from_secs(20), Client::connect(addr, "server", config))
            .await
            .expect("the timeout of the connection");
        assert!(matches!(result, Err(Error::Timeout)));
    }

    /// Without probes, a server that vanished would leave a watch waiting forever.
    #[tokio::test]
    async fn sockets_probe_a_silent_server() {
        let (stream, _server) = crate::loopback::tcp_pair(None).await;
        assert!(!socket2::SockRef::from(&stream).keepalive().unwrap());
        prepare_socket(&stream).unwrap();
        let socket = socket2::SockRef::from(&stream);
        assert!(socket.keepalive().unwrap());
        assert!(stream.nodelay().unwrap());
    }
}
