//! Building blocks for an SSH proxy that terminates both sides: a client connects to the proxy (a
//! [`ServerConnector`] in delegate mode), the proxy logs in to the real server with its own credentials (a
//! [`ClientConnector`]), and [`relay`] carries channels, requests and data across, asking a [`ProxyFilter`]
//! at each step.
//!
//! SSH encrypts end to end, so a proxy that inspects or filters must be both a server and a client. What
//! goes through:
//! - authentication: the client's login is the filter's to judge ([`ProxyFilter::authenticate`]), and the
//!   filter gives the upstream connection and credentials (credential injection);
//! - channel opens of any type in both directions (session, `direct-tcpip`, `forwarded-tcpip`, ...),
//!   [`ProxyFilter::channel_open`];
//! - channel requests (`exec`, `subsystem`, `pty-req`, `shell`, `env`, `signal`, ...) with their replies,
//!   [`ProxyFilter::channel_request`]; `exit-status` and `exit-signal` come back;
//! - global requests (`tcpip-forward`, `cancel-tcpip-forward`, ...) with their replies, and the forwarded
//!   channels that follow, [`ProxyFilter::global_request`];
//! - data, EOF and close; [`ProxyFilter::data`] sees every byte each way, the server's standard error apart,
//!   and [`ProxyFilter::channel_exit`] how commands end: session recording, with [`AsciicastRecorder`] for
//!   terminal sessions;
//! - SFTP: on a channel where the `sftp` subsystem was let through, each request goes to
//!   [`ProxyFilter::sftp_request`] (a refused one gets `SSH_FX_PERMISSION_DENIED` from the proxy) and each
//!   response to [`ProxyFilter::sftp_response`]; a client stream that does not parse closes the channel;
//! - policy: [`PolicyFilter`] applies a declarative [`ProxyPolicy`] (allowed channel types, commands,
//!   subsystems, environment variables, forwarding destinations, and with [`SftpPolicy`] read-only SFTP or
//!   SFTP confined to some directories) in front of any filter;
//! - agent forwarding: `auth-agent-req@openssh.com` goes to the server like any request, and the agent
//!   channels the server opens back go to the client (through the session that last asked), each a
//!   [`ProxyFilter::channel_open`] of type `auth-agent@openssh.com`; X11 forwarding likewise (`x11-req`, then
//!   `x11` channels; the client's fake cookie passes through, and the client puts the real one back).
//!
//! The upstream login uses what [`Upstream`] gives: passwords, private keys, an agent's keys, or Kerberos
//! with [`Config::kerberos`] (KDC proxies included). If it fails, the client's attempt is refused as a plain
//! authentication failure (the client may try again) and [`ProxyFilter::upstream_login_failed`] hears why.
//! Towards the proxy the client may use a password, a public key, `keyboard-interactive` with the
//! prompts of [`ServerConfig::keyboard_interactive`], or Kerberos (`gssapi-with-mic`) with the service key of
//! [`ServerConfig::kerberos`], the filter then judging the principal, realm included. Data is credited to each side only as the other side
//! takes it, so a slow reader holds the writer back rather than filling the proxy's memory.
//! A client that has not logged in within [`ServerConfig::login_grace_time`] (120 seconds by default) is
//! disconnected, and [`relay`] returns [`TokioError::Closed`].
//! The upstream login's [`Config::keepalive_interval`] and `keepalive_count_max` apply as in a client: after
//! that long without a byte from the server the proxy sends a `keepalive@openssh.com` (its answer is not
//! passed to the client), and the session ends when that many go unanswered.

use std::collections::{BTreeMap, VecDeque};

use ironssh_connector::{
    ChannelId, ClientConnector, Config, ConnectorError, Event, KerberosContext, ServerConnector, ServerEvent,
    bound_port,
};
use ironssh_pdu::{ChannelOpenFailureReason, ChannelRequestKind, ChannelType, DisconnectReason, GlobalRequestKind};
use ironssh_sftp::{PacketReader, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite};

use crate::{Agent, KerberosSettings, TokioError, TokioResult};

mod asciicast;
mod policy;

pub use asciicast::AsciicastRecorder;
/// The connector types of this API.
pub use ironssh_connector::{AuthAttempt, LoginSlots, ServerConfig};
pub use policy::{Allow, PolicyFilter, ProxyPolicy, SftpPolicy};

/// Data queued towards one side above which the other side's data is no longer credited.
const MAX_QUEUED: usize = 1 << 20;
/// The client's requests that may wait for the server's answers, those of the connection and those of each
/// channel: a client that asks more of a server that does not answer is disconnected.
const MAX_UNANSWERED: usize = 1024;

/// Output waiting for one side to read it above which nothing more is read from that side: far more than the
/// channel windows let through, so only a side that asks without reading the answers gets there. Nor from the client
/// when it is the server's: what the client asks for waits there, and needs no window.
const MAX_UNREAD: usize = 16 << 20;
const AGENT_REQUEST: &str = ironssh_connector::AUTH_AGENT_REQUEST;
const AGENT_CHANNEL: &str = ironssh_connector::AUTH_AGENT_CHANNEL;

/// A byte stream for either side of the proxy.
pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> ProxyStream for T {}

/// Where and how the proxy logs in for an accepted client.
pub struct Upstream {
    /// The connection to the real server (a `TcpStream`, or anything else).
    pub stream: Box<dyn ProxyStream>,
    /// The upstream login: its credentials need not be the client's (credential injection): passwords,
    /// private keys, or Kerberos (`gssapi-with-mic` with [`Config::kerberos`], KDC proxies included). Its
    /// `auto_window_adjust` is turned off by the relay.
    pub config: Config,
    /// An SSH agent whose keys log in upstream too (as [`Client::connect_with_agent`](crate::Client)).
    pub agent: Option<Agent>,
}

impl Upstream {
    /// An upstream login without an agent.
    pub fn new(stream: Box<dyn ProxyStream>, config: Config) -> Self {
        Self {
            stream,
            config,
            agent: None,
        }
    }
}

impl core::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Upstream").finish_non_exhaustive()
    }
}

/// Which way data goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the client to the server.
    ToServer,
    /// From the server to the client.
    ToClient,
}

/// Which stream of a channel data is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataStream {
    /// Channel data (standard input or output).
    Data,
    /// Extended data: the server's standard error.
    Stderr,
}

/// How the command of a channel ended, as the server reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelExit {
    Status(u32),
    Signal {
        signal: String,
        core_dumped: bool,
        message: String,
    },
}

/// The proxy's policy and observer. Channel numbers given to it are the client side's, stable for the
/// connection. Every method but [`authenticate`](Self::authenticate) has a permissive default.
pub trait ProxyFilter: Send {
    /// The client's login attempt (a password, or a public key whose signature verified). `Some` accepts it
    /// and gives the upstream connection, which the relay logs in to before telling the client; `None`
    /// refuses it (the client may try again).
    ///
    /// With [`AuthAttempt::GssapiWithMic`], any user of the realm, and of those it trusts, gets this far: compare the
    /// whole `user@REALM`, or a namesake in another realm gets the credentials of the upstream.
    fn authenticate(&mut self, user: &str, attempt: &AuthAttempt) -> impl Future<Output = Option<Upstream>> + Send;

    /// The upstream login for an accepted client failed (`reason` says why): the client's attempt is refused
    /// and it may try again.
    fn upstream_login_failed(&mut self, reason: &str) {
        let _ = reason;
    }

    /// The upstream login succeeded, and the client is about to learn that its own did. `is_delegated`: whether the
    /// server got what it needs to act as the user ([`KerberosSettings::delegate`]), if that was asked for.
    fn upstream_logged_in(&mut self, is_delegated: bool) {
        let _ = is_delegated;
    }

    /// A channel either side opens: from the client (session, `direct-tcpip`, ...) or from the server
    /// (`forwarded-tcpip`). `false` refuses it.
    fn channel_open(&mut self, channel_type: &ChannelType) -> bool {
        let _ = channel_type;
        true
    }

    /// A channel the filter let through opens, before anything else on it; [`channel_closed`](Self::channel_closed)
    /// follows in the end. The client may still refuse one from the server, which closes it.
    fn channel_opened(&mut self, channel: ChannelId, channel_type: &ChannelType) {
        let _ = (channel, channel_type);
    }

    /// A request from the client on a channel (`exec`, `subsystem`, `pty-req`, ...). `false` refuses it.
    fn channel_request(&mut self, channel: ChannelId, request: &ChannelRequestKind) -> bool {
        let _ = (channel, request);
        true
    }

    /// A global request from the client (`tcpip-forward`, ...). `false` refuses it.
    fn global_request(&mut self, request: &GlobalRequestKind) -> bool {
        let _ = request;
        true
    }

    /// Data on a channel, before it is passed on; `stream` tells the server's standard error apart.
    fn data(&mut self, channel: ChannelId, direction: Direction, stream: DataStream, data: &[u8]) {
        let _ = (channel, direction, stream, data);
    }

    /// The server's `exit-status` or `exit-signal` on a channel, before it is passed on.
    fn channel_exit(&mut self, channel: ChannelId, exit: &ChannelExit) {
        let _ = (channel, exit);
    }

    /// An SFTP request from the client, on a channel where the `sftp` subsystem was let through (which it is not after
    /// other data on the channel, that this did not see). `false`
    /// refuses it: the proxy answers `SSH_FX_PERMISSION_DENIED` itself and the server never sees it.
    fn sftp_request(&mut self, channel: ChannelId, id: u32, request: &Request) -> bool {
        let _ = (channel, id, request);
        true
    }

    /// An SFTP response from the server (passed on unchanged).
    fn sftp_response(&mut self, channel: ChannelId, id: u32, response: &Response) {
        let _ = (channel, id, response);
    }

    /// A channel is closed on both sides, or was still open when the connection ended (however it ended):
    /// called once for every channel the filter heard of, so a recording can be finished.
    fn channel_closed(&mut self, channel: ChannelId) {
        let _ = channel;
    }

    /// A [`PolicyFilter`] in front of this filter refused something (`what` names it, such as
    /// `exec rm -rf /` or `sftp remove /srv/a`); this filter was not asked.
    fn policy_refused(&mut self, what: &str) {
        let _ = what;
    }
}

/// One channel open on both sides.
#[derive(Debug)]
struct Link {
    down: ChannelId,
    up: ChannelId,
    down_closed: bool,
    up_closed: bool,
    /// Server data passed to the client but not yet credited upstream.
    owed: usize,
    /// Client data passed upstream but not yet credited to the client.
    owed_down: usize,
    /// SFTP parsing, once the `sftp` subsystem is requested.
    sftp: Option<SftpInspector>,
    /// Whether the server took an `sftp` request (or was not asked to say): it then speaks SFTP for good.
    sftp_accepted: bool,
    /// Whether data of the client went to the server without inspection. Many servers keep what comes before a request
    /// and give it to the program or subsystem that it starts.
    has_raw_data: bool,
    /// The client's channel requests waiting for an answer, in order.
    requests: VecDeque<PendingRequest>,
}

/// A channel request of the client's that waits for its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingRequest {
    /// Forwarded upstream.
    Forwarded,
    /// The `sftp` subsystem, forwarded upstream.
    Sftp,
    /// Refused by the proxy behind forwarded ones: its failure waits for their answers.
    Refused,
}

/// The SFTP packets of a channel, both ways.
#[derive(Debug, Default)]
struct SftpInspector {
    to_server: PacketReader,
    to_client: PacketReader,
    /// Whether `SSH_FXP_INIT` (and `SSH_FXP_VERSION`) went by.
    init_seen: bool,
    version_seen: bool,
    /// Responses that did not parse: they are passed on without inspection from then on.
    to_client_broken: bool,
    /// The proxy's own refusals, held until the server's responses reach a packet boundary: written in the
    /// middle of a response, they would corrupt the client's stream.
    held: Vec<u8>,
}

/// What became of client data on an SFTP channel.
enum SftpVerdict {
    /// Pass these bytes on to the server.
    Forward(Vec<u8>),
    /// The stream does not parse: close the channel.
    Malformed,
}

/// The id of a request of a type that SFTP version 3 does not have.
fn unknown_request(packet: &[u8]) -> Option<u32> {
    use ironssh_sftp::packet_type::{EXTENDED, SYMLINK};

    let (&kind, rest) = packet.split_first()?;
    let id = rest.first_chunk()?;
    (kind > SYMLINK && kind != EXTENDED).then(|| u32::from_be_bytes(*id))
}

fn framed(packet: &[u8]) -> Vec<u8> {
    let len = u32::try_from(packet.len()).unwrap_or(u32::MAX);
    [&len.to_be_bytes()[..], packet].concat()
}

struct Upside {
    connector: ClientConnector,
    /// Output not written yet.
    out: Vec<u8>,
    /// Whether what was written waits for a flush.
    flush_due: bool,
    reader: tokio::io::ReadHalf<Box<dyn ProxyStream>>,
    writer: tokio::io::WriteHalf<Box<dyn ProxyStream>>,
    agent: Option<Agent>,
    kerberos: Option<KerberosSettings>,
    kerberos_context: Option<KerberosContext>,
    /// Why `gssapi-with-mic` failed upstream, if it did.
    gssapi_error: Option<String>,
    /// Whether the upstream login succeeded.
    authenticated: bool,
    /// The write that failed, and until when to read what the server sent before it left.
    write_failure: Option<(std::io::Error, tokio::time::Instant)>,
    /// Something went out since the keepalive timer last looked.
    has_written: bool,
}

/// A global request sent upstream that waits for its answer.
enum PendingGlobal {
    /// The client's, with the forwarding request it is when the proxy must track it.
    Client(Option<GlobalRequestKind>),
    /// The proxy's own `keepalive@openssh.com` ([`Config::keepalive_interval`] of the upstream login).
    Keepalive,
    /// A client's request the proxy refused while earlier ones were upstream: its failure goes out after
    /// their answers, as replies must come in request order (RFC 4254 section 4).
    Refused,
}

struct Relay<F> {
    server: ServerConnector,
    filter: F,
    up: Option<Upside>,
    /// Upstream channels being opened for the client, with the client's channel number.
    opening: BTreeMap<u32, (ChannelId, ChannelType)>,
    links: Vec<Link>,
    /// Global requests sent upstream that wait for an answer, in order.
    globals: VecDeque<PendingGlobal>,
    /// Upstream keepalives sent since the server last sent anything.
    keepalives_unanswered: u32,
    /// The client's session that last asked for agent forwarding: agent channels from the server go to the
    /// client through it.
    agent_session: Option<ChannelId>,
    /// The same for X11 forwarding: `x11` channels from the server go through the session that last asked.
    x11_session: Option<ChannelId>,
    /// The output that waits for the client to read it, besides that of the connector.
    down_waiting: usize,
    /// The client said goodbye: it takes nothing more.
    client_left: bool,
    /// The same of the server.
    server_left: bool,
}

/// Runs a proxy session on `downstream` (a client's connection) until either side ends. What is queued then
/// still goes out: it may take two minutes, but not five seconds without any progress. `config.delegate` is
/// set by the relay; its host key is the proxy's own.
pub async fn relay<S, F>(downstream: S, mut config: ServerConfig, filter: F) -> TokioResult<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
    F: ProxyFilter,
{
    config.delegate = true;
    config.auto_window_adjust = false;
    let login_deadline = config.login_grace_time.map(|grace| tokio::time::Instant::now() + grace);
    let mut relay = Relay {
        server: ServerConnector::new(config)?,
        filter,
        up: None,
        opening: BTreeMap::new(),
        links: Vec::new(),
        globals: VecDeque::new(),
        keepalives_unanswered: 0,
        agent_session: None,
        x11_session: None,
        down_waiting: 0,
        client_left: false,
        server_left: false,
    };
    let (mut down_reader, mut down_writer) = tokio::io::split(downstream);
    let mut down_out = Vec::new();
    let result = relay
        .run(&mut down_reader, &mut down_writer, &mut down_out, login_deadline)
        .await;
    // What is queued when the session ends still goes out: the last data of the side that left, or a
    // disconnect message. Best effort, as either side may be gone; a slow one gets it all, if it goes on.
    let ended = result.is_ok() && relay.server.is_authenticated();
    let longest = if ended {
        crate::driver::LONGEST_LAST_WRITES
    } else {
        crate::driver::LAST_WRITES
    };
    let moved = tokio::sync::Notify::new();
    let last_writes = async {
        down_out.extend(relay.server.take_output());
        // The output that waits for a window of the client's goes out as the client opens it. What else the client
        // sends has nowhere to go. One that asks without reading the answers is not heard any more.
        let server = &mut relay.server;
        let mut listening = ended && !relay.client_left;
        let receive = |data: &[u8], out: &mut Vec<u8>| {
            listening = listening && out.len() < MAX_UNREAD && server.receive(data).is_ok();
            if listening {
                while server.poll_event().is_some() {}
                out.extend(server.take_output());
            }
            listening && server.awaits_client()
        };
        let down = crate::driver::write_last(&mut down_reader, &mut down_writer, &mut down_out, &moved, receive);
        let up = async {
            if let Some(up) = &mut relay.up {
                up.out.extend(up.connector.take_output());
                // The same for the last data of the client.
                let server = &mut up.connector;
                let mut listening = ended && !relay.server_left;
                let receive = |data: &[u8], out: &mut Vec<u8>| {
                    listening = listening && out.len() < MAX_UNREAD && crate::driver::receive_last(server, data, out);
                    listening && server.awaits_server()
                };
                crate::driver::write_last(&mut up.reader, &mut up.writer, &mut up.out, &moved, receive).await;
            }
        };
        tokio::join!(down, up);
    };
    crate::driver::while_moving(last_writes, &moved, longest).await;
    relay.close_remaining();
    result
}

fn is_forward(request: &GlobalRequestKind) -> bool {
    matches!(
        request,
        GlobalRequestKind::TcpipForward { .. } | GlobalRequestKind::StreamlocalForward { .. }
    )
}

/// Sleeps until `deadline`, or forever without one.
async fn sleep_until_optional(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => core::future::pending().await,
    }
}

/// Reads from the upstream side, or waits forever when there is none yet.
async fn read_optional<R: AsyncRead + Unpin>(reader: Option<&mut R>, buf: &mut [u8]) -> std::io::Result<usize> {
    match reader {
        Some(reader) => reader.read(buf).await,
        None => core::future::pending().await,
    }
}

/// [`write_some`] to the upstream side, or waits forever when there is nothing to write.
async fn write_optional<W: AsyncWrite + Unpin>(up: Option<(&mut W, &mut Vec<u8>, &mut bool)>) -> std::io::Result<()> {
    match up {
        Some((writer, out, flush_due)) if !out.is_empty() || *flush_due => {
            crate::driver::write_some(writer, out, flush_due).await
        }
        _ => core::future::pending().await,
    }
}

/// Errors on a channel that the other side already closed are not the session's: the data is dropped.
fn lenient(result: Result<(), ConnectorError>) -> TokioResult<()> {
    match result {
        Err(ConnectorError::InvalidState { .. }) | Ok(()) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

impl<F: ProxyFilter> Relay<F> {
    /// Relays until either side ends. Both sides are read while output waits for the other: two peers that
    /// write before they read (another proxy, say) would otherwise block each other for good.
    async fn run<R, W>(
        &mut self,
        down_reader: &mut R,
        down_writer: &mut W,
        down_out: &mut Vec<u8>,
        login_deadline: Option<tokio::time::Instant>,
    ) -> TokioResult<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut keepalive_at: Option<tokio::time::Instant> = None;
        let mut down_flush_due = false;
        // A write to the client failed: it left, but what it sent before can still be read for a while.
        let mut down_failure: Option<(std::io::Error, tokio::time::Instant)> = None;
        let mut down_buf = vec![0u8; 64 * 1024];
        let mut up_buf = vec![0u8; 64 * 1024];
        loop {
            self.down_waiting = down_out.len();
            // The grace time also bounds the filter's decision and the upstream agent.
            match login_deadline.filter(|_| !self.server.is_authenticated()) {
                Some(deadline) => match tokio::time::timeout_at(deadline, self.step()).await {
                    Ok(stepped) => stepped?,
                    Err(_) => return self.login_expired(),
                },
                None => self.step().await?,
            }
            down_out.extend(self.server.take_output());
            let login_deadline = login_deadline.filter(|_| !self.server.is_authenticated());
            let keepalive = self.up.as_ref().filter(|up| up.authenticated).and_then(|up| {
                let config = up.connector.config();
                crate::driver::keepalive_interval(config).map(|interval| (interval, config.keepalive_count_max))
            });
            if keepalive.is_none() {
                keepalive_at = None;
            } else if keepalive_at.is_none() {
                keepalive_at = keepalive.map(|(interval, _)| tokio::time::Instant::now() + interval);
            }
            let read_until = match &mut self.up {
                // Nothing goes there any more.
                Some(up) if up.write_failure.is_some() => {
                    up.connector.take_output();
                    up.out.clear();
                    up.flush_due = false;
                    up.write_failure.as_ref().map(|(_, until)| *until)
                }
                _ => None,
            };
            if down_failure.is_some() {
                // Nothing goes there any more.
                down_out.clear();
                down_flush_due = false;
            }
            let down_until = down_failure.as_ref().map(|(_, until)| *until);
            let is_client_stalled = down_out.len() >= MAX_UNREAD;
            let mut down_readable = !is_client_stalled;
            let (up_reader, up_writer) = match &mut self.up {
                Some(up) => {
                    up.out.extend(up.connector.take_output());
                    down_readable &= up.out.len() < MAX_UNREAD;
                    let reader = (up.out.len() < MAX_UNREAD && !is_client_stalled).then_some(&mut up.reader);
                    (reader, Some((&mut up.writer, &mut up.out, &mut up.flush_due)))
                }
                None => (None, None),
            };
            tokio::select! {
                () = sleep_until_optional(keepalive_at) => {
                    let Some((interval, count_max)) = keepalive else {
                        continue;
                    };
                    keepalive_at = Some(tokio::time::Instant::now() + interval);
                    if is_client_stalled {
                        // The answers of the server are not read meanwhile.
                        continue;
                    }
                    // The keepalives wait behind what still goes out, which shows as well that the server is there.
                    if self
                        .up
                        .as_mut()
                        .is_some_and(|up| core::mem::take(&mut up.has_written) && !up.out.is_empty())
                    {
                        continue;
                    }
                    if self.keepalives_unanswered >= count_max {
                        return Err(TokioError::Closed {
                            reason: Some(format!("the server answered none of {count_max} keepalives")),
                        });
                    }
                    if let Some(up) = &mut self.up {
                        up.connector.keepalive()?;
                    }
                    self.globals.push_back(PendingGlobal::Keepalive);
                    self.keepalives_unanswered += 1;
                }
                () = sleep_until_optional(login_deadline) => return self.login_expired(),
                written = crate::driver::write_some(down_writer, down_out, &mut down_flush_due), if !down_out.is_empty() || down_flush_due => {
                    if let Err(e) = written {
                        down_failure = Some((e, tokio::time::Instant::now() + crate::driver::LAST_WRITES));
                    }
                }
                () = sleep_until_optional(down_until) => {
                    return down_failure.map_or(Ok(()), |(e, _)| Err(e.into()));
                }
                written = write_optional(up_writer) => match (written, &mut self.up) {
                    (Err(e), Some(up)) => {
                        up.write_failure = Some((e, tokio::time::Instant::now() + crate::driver::LAST_WRITES));
                    }
                    (Ok(()), Some(up)) => up.has_written = true,
                    (_, None) => {}
                },
                () = sleep_until_optional(read_until) => {
                    let failure = self.up.as_mut().and_then(|up| up.write_failure.take());
                    self.upstream_failure(failure.map_or(Ok(()), |(e, _)| Err(e.into())))?;
                }
                read = down_reader.read(&mut down_buf), if down_readable => {
                    let n = read?;
                    if n == 0 {
                        return Ok(());
                    }
                    match self.server.receive(down_buf.get(..n).unwrap_or_default()) {
                        // The client said goodbye; what it sent before still goes through.
                        Err(ConnectorError::Disconnected { .. }) => {
                            self.client_left = true;
                            return self.step().await;
                        }
                        result => result?,
                    }
                }
                read = read_optional(up_reader, &mut up_buf) => {
                    let received = match read {
                        Ok(0) => Err(TokioError::Closed {
                            reason: Some("the server closed the connection".to_owned()),
                        }),
                        Ok(n) => {
                            // Anything from the server shows it is alive.
                            self.keepalives_unanswered = 0;
                            keepalive_at = None;
                            match &mut self.up {
                                Some(up) => up
                                    .connector
                                    .receive(up_buf.get(..n).unwrap_or_default())
                                    .map_err(TokioError::from),
                                None => Ok(()),
                            }
                        }
                        // Expected after a failed write: the end of what there was to read.
                        Err(e) if self.up.as_ref().is_some_and(|up| up.write_failure.is_some()) => {
                            Err(TokioError::Closed { reason: Some(e.to_string()) })
                        }
                        Err(e) => Err(e.into()),
                    };
                    // After the upstream login, the server going away ends the session.
                    let gone = matches!(
                        received,
                        Err(TokioError::Closed { .. } | TokioError::Connector(ConnectorError::Disconnected { .. }))
                    );
                    if gone && self.up.as_ref().is_some_and(|up| up.authenticated) {
                        self.server_left = true;
                        // What the server sent before still goes through.
                        return self.step().await;
                    }
                    self.upstream_failure(received)?;
                }
            }
        }
    }

    /// Prepares the upstream login: the agent's keys, and the connector.
    async fn upstream_login(upstream: Upstream) -> TokioResult<Upside> {
        let mut config = upstream.config;
        let mut agent = upstream.agent;
        config.auto_window_adjust = false;
        if let Some(agent) = &mut agent {
            for identity in agent.identities().await? {
                if !config.credentials.external_keys.contains(&identity.public_key) {
                    config.credentials.external_keys.push(identity.public_key);
                }
            }
        }
        let kerberos = config.kerberos.clone();
        let connector = ClientConnector::new(config)?;
        let (reader, writer) = tokio::io::split(upstream.stream);
        Ok(Upside {
            connector,
            out: Vec::new(),
            flush_due: false,
            reader,
            writer,
            agent,
            kerberos,
            kerberos_context: None,
            gssapi_error: None,
            authenticated: false,
            write_failure: None,
            has_written: false,
        })
    }

    /// Handles the events of both sides until neither has any.
    async fn step(&mut self) -> TokioResult<()> {
        loop {
            let mut idle = true;
            while let Some(event) = self.server.poll_event() {
                idle = false;
                self.downstream_event(event).await?;
            }
            while let Some(event) = self.up.as_mut().and_then(|up| up.connector.poll_event()) {
                idle = false;
                let handled = self.upstream_event(event).await;
                self.upstream_failure(handled)?;
            }
            self.credit_upstream()?;
            if idle {
                return Ok(());
            }
        }
    }

    /// Until the upstream login succeeds, an upstream error refuses the client's login attempt (the client
    /// may try again) instead of ending the connection, and the filter hears why.
    fn upstream_failure(&mut self, result: TokioResult<()>) -> TokioResult<()> {
        let Err(error) = result else {
            return Ok(());
        };
        match self.up.take() {
            Some(up) if !up.authenticated => {
                let reason = match up.gssapi_error {
                    Some(gssapi) => format!("{error} (GSS-API: {gssapi})"),
                    None => error.to_string(),
                };
                self.filter.upstream_login_failed(&reason);
                self.server.reject_auth()?;
                Ok(())
            }
            up => {
                self.up = up;
                Err(error)
            }
        }
    }

    fn upside(&mut self) -> TokioResult<&mut Upside> {
        self.up.as_mut().ok_or_else(|| TokioError::Closed {
            reason: Some("no upstream connection".to_owned()),
        })
    }

    fn up(&mut self) -> TokioResult<&mut ClientConnector> {
        self.up
            .as_mut()
            .map(|up| &mut up.connector)
            .ok_or_else(|| TokioError::Closed {
                reason: Some("no upstream connection".to_owned()),
            })
    }

    /// Answers the refused global requests now at the front of the queue (their turn has come).
    fn answer_refused_globals(&mut self) -> TokioResult<()> {
        while matches!(self.globals.front(), Some(PendingGlobal::Refused)) {
            self.globals.pop_front();
            self.server.global_reply(None)?;
        }
        Ok(())
    }

    fn link_by_down(&mut self, down: ChannelId) -> Option<&mut Link> {
        self.links.iter_mut().find(|link| link.down == down)
    }

    fn link_by_up(&mut self, up: ChannelId) -> Option<&mut Link> {
        self.links.iter_mut().find(|link| link.up == up)
    }

    async fn downstream_event(&mut self, event: ServerEvent) -> TokioResult<()> {
        match event {
            ServerEvent::AuthRequest { user, attempt } => match self.filter.authenticate(&user, &attempt).await {
                // The client's login is answered once the upstream login is done.
                Some(upstream) => match Self::upstream_login(upstream).await {
                    Ok(up) => self.up = Some(up),
                    Err(e) => {
                        self.filter.upstream_login_failed(&e.to_string());
                        self.server.reject_auth()?;
                    }
                },
                None => self.server.reject_auth()?,
            },
            ServerEvent::ChannelOpenRequest { channel, channel_type } => {
                // Malformed fields of a known type would look like an unknown type to the filter.
                if channel_type.is_malformed() || !self.filter.channel_open(&channel_type) {
                    self.server.reject_channel(
                        channel,
                        ChannelOpenFailureReason::ADMINISTRATIVELY_PROHIBITED,
                        "refused by the proxy",
                    )?;
                    return Ok(());
                }
                // Those the client closed while the server still takes their data hold memory: they count too.
                if self.links.len() + self.opening.len() >= self.server.config().max_channels {
                    self.server.reject_channel(
                        channel,
                        ChannelOpenFailureReason::RESOURCE_SHORTAGE,
                        "too many channels",
                    )?;
                    return Ok(());
                }
                let up = self.up()?.open_channel(channel_type.clone())?;
                self.opening.insert(up.0, (channel, channel_type));
            }
            ServerEvent::ChannelRequest {
                channel,
                request,
                want_reply,
            } => {
                let link = self.link_by_down(channel);
                if want_reply && link.as_ref().is_some_and(|link| link.requests.len() >= MAX_UNANSWERED) {
                    return Err(self.too_many_unanswered());
                }
                let sftp = matches!(&request, ChannelRequestKind::Subsystem { name } if name == "sftp");
                // The filter would not hear of the SFTP requests that went before it.
                let is_late = sftp && link.as_ref().is_some_and(|link| link.has_raw_data);
                let up = link.map(|link| link.up);
                match up {
                    // A malformed request of a known type (an `exec` command that is not UTF-8) would look
                    // like an unknown one to the filter: always refused.
                    Some(up)
                        if !is_late && !request.is_malformed() && self.filter.channel_request(channel, &request) =>
                    {
                        if matches!(&request, ChannelRequestKind::Other { name, .. } if name == AGENT_REQUEST) {
                            self.agent_session = Some(channel);
                        }
                        if matches!(&request, ChannelRequestKind::X11 { .. }) {
                            self.x11_session = Some(channel);
                        }
                        if let Some(link) = self.link_by_down(channel) {
                            if sftp {
                                link.sftp.get_or_insert_default();
                                link.sftp_accepted |= !want_reply;
                            }
                            if want_reply {
                                link.requests.push_back(if sftp {
                                    PendingRequest::Sftp
                                } else {
                                    PendingRequest::Forwarded
                                });
                            }
                        }
                        // The server may have closed the channel while the request was on its way.
                        lenient(self.up()?.channel_request(up, request, want_reply))?;
                    }
                    _ if want_reply => {
                        // After the answers to forwarded requests still pending on the channel.
                        match self.link_by_down(channel) {
                            Some(link) if !link.requests.is_empty() => link.requests.push_back(PendingRequest::Refused),
                            _ => lenient(self.server.request_reply(channel, false))?,
                        }
                    }
                    _ => {}
                }
            }
            ServerEvent::GlobalRequest { request, want_reply } => {
                if want_reply && self.globals.len() >= MAX_UNANSWERED {
                    return Err(self.too_many_unanswered());
                }
                if !request.is_malformed()
                    && self.filter.global_request(&request)
                    && !self.is_one_forward_too_many(&request)
                {
                    if !want_reply {
                        // OpenSSH's client cancels its forwards without asking for a reply.
                        self.track_forward(&request, &[]);
                    } else {
                        let forward = matches!(
                            request,
                            GlobalRequestKind::TcpipForward { .. }
                                | GlobalRequestKind::CancelTcpipForward { .. }
                                | GlobalRequestKind::StreamlocalForward { .. }
                                | GlobalRequestKind::CancelStreamlocalForward { .. }
                        );
                        self.globals
                            .push_back(PendingGlobal::Client(forward.then(|| request.clone())));
                    }
                    self.up()?.global_request(request, want_reply)?;
                } else if want_reply {
                    if self
                        .globals
                        .iter()
                        .any(|pending| matches!(pending, PendingGlobal::Client(_)))
                    {
                        self.globals.push_back(PendingGlobal::Refused);
                    } else {
                        self.server.global_reply(None)?;
                    }
                }
            }
            // Servers have no use for a client's extended data, and drop it: it is no standard input.
            ServerEvent::ExtendedData { channel, data, .. } => {
                if let Some(link) = self.link_by_down(channel) {
                    link.owed_down += data.len();
                }
            }
            ServerEvent::Data { channel, data } => {
                if let Some(link) = self.link_by_down(channel) {
                    link.owed_down += data.len();
                }
                if let Some(up) = self.link_by_down(channel).map(|link| link.up) {
                    self.filter.data(channel, Direction::ToServer, DataStream::Data, &data);
                    match self.inspect_sftp_requests(channel, &data)? {
                        SftpVerdict::Forward(data) if !data.is_empty() => lenient(self.up()?.send_data(up, &data))?,
                        SftpVerdict::Forward(_) => {}
                        SftpVerdict::Malformed => {
                            lenient(self.server.close(channel))?;
                            lenient(self.up()?.close_channel(up))?;
                        }
                    }
                }
            }
            ServerEvent::Eof(channel) => {
                if let Some(up) = self.link_by_down(channel).map(|link| link.up) {
                    lenient(self.up()?.send_eof(up))?;
                }
            }
            ServerEvent::Closed(channel) => {
                if let Some(link) = self.link_by_down(channel) {
                    link.down_closed = true;
                    let (up, up_closed) = (link.up, link.up_closed);
                    if !up_closed {
                        lenient(self.up()?.close_channel(up))?;
                    }
                    self.forget_closed();
                }
            }
            ServerEvent::ChannelRefused(channel) => {
                if let Some(link) = self.link_by_down(channel) {
                    link.down_closed = true;
                    let up = link.up;
                    lenient(self.up()?.close_channel(up))?;
                    self.forget_closed();
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn upstream_event(&mut self, event: Event) -> TokioResult<()> {
        match event {
            Event::Authenticated => {
                let up = self.upside()?;
                up.authenticated = true;
                let is_delegated = up.kerberos_context.as_ref().is_some_and(KerberosContext::is_delegated);
                self.filter.upstream_logged_in(is_delegated);
                self.server.accept_auth()?;
            }
            Event::ChannelOpened(up) => {
                if let Some((down, channel_type)) = self.opening.remove(&up.0) {
                    self.server.accept_channel(down)?;
                    self.link(down, up, &channel_type);
                }
            }
            Event::ChannelOpenFailed {
                channel,
                reason,
                description,
            } => {
                if let Some((down, _)) = self.opening.remove(&channel.0) {
                    self.server.reject_channel(down, reason, &description)?;
                }
            }
            Event::ForwardedChannelOpened {
                channel,
                connected_address,
                connected_port,
                originator_address,
                originator_port,
            } => {
                let channel_type = ChannelType::ForwardedTcpip {
                    connected_address: connected_address.clone(),
                    connected_port,
                    originator_address: originator_address.clone(),
                    originator_port,
                };
                if !self.filter.channel_open(&channel_type) {
                    return lenient(self.up()?.close_channel(channel));
                }
                match self.server.open_forwarded(
                    &connected_address,
                    connected_port,
                    &originator_address,
                    originator_port,
                ) {
                    Ok(down) => self.link(down, channel, &channel_type),
                    Err(_) => lenient(self.up()?.close_channel(channel))?,
                }
            }
            Event::ForwardedStreamlocalOpened { channel, socket_path } => {
                let channel_type = ChannelType::ForwardedStreamlocal {
                    socket_path: socket_path.clone(),
                };
                let down = if self.filter.channel_open(&channel_type) {
                    self.server.open_forwarded_streamlocal(&socket_path).ok()
                } else {
                    None
                };
                match down {
                    Some(down) => self.link(down, channel, &channel_type),
                    None => lenient(self.up()?.close_channel(channel))?,
                }
            }
            Event::X11ChannelOpened {
                channel,
                originator_address,
                originator_port,
            } => {
                let channel_type = ChannelType::X11 {
                    originator_address: originator_address.clone(),
                    originator_port,
                };
                let down = match self.x11_session {
                    Some(session) if self.filter.channel_open(&channel_type) => {
                        self.server.open_x11(session, &originator_address, originator_port).ok()
                    }
                    _ => None,
                };
                match down {
                    Some(down) => self.link(down, channel, &channel_type),
                    None => lenient(self.up()?.close_channel(channel))?,
                }
            }
            Event::AgentChannelOpened(channel) => {
                let channel_type = ChannelType::Other {
                    name: AGENT_CHANNEL.to_owned(),
                    data: Vec::new(),
                };
                let down = match self.agent_session {
                    Some(session) if self.filter.channel_open(&channel_type) => self.server.open_agent(session).ok(),
                    _ => None,
                };
                match down {
                    // Opened once the client confirms it; data from the server waits for that.
                    Some(down) => self.link(down, channel, &channel_type),
                    None => lenient(self.up()?.close_channel(channel))?,
                }
            }
            Event::ChannelData { channel, data } => self.pass_to_client(channel, &data, false)?,
            Event::ChannelExtendedData { channel, data, .. } => self.pass_to_client(channel, &data, true)?,
            Event::ChannelRequestResult { channel, success } => {
                if let Some(link) = self.link_by_up(channel) {
                    let down = link.down;
                    if link.requests.pop_front() == Some(PendingRequest::Sftp) {
                        link.sftp_accepted |= success;
                        // Refused: the client may ask for something else on this channel, which is no SFTP.
                        if !link.sftp_accepted && !link.requests.contains(&PendingRequest::Sftp) {
                            link.sftp = None;
                        }
                    }
                    // Then the refusals that waited for this answer.
                    let mut refused = 0;
                    while link.requests.front() == Some(&PendingRequest::Refused) {
                        link.requests.pop_front();
                        refused += 1;
                    }
                    lenient(self.server.request_reply(down, success))?;
                    for _ in 0..refused {
                        lenient(self.server.request_reply(down, false))?;
                    }
                }
            }
            Event::ExitStatus { channel, status } => {
                if let Some(down) = self.link_by_up(channel).map(|link| link.down) {
                    self.filter.channel_exit(down, &ChannelExit::Status(status));
                    lenient(self.server.exit_status(down, status))?;
                }
            }
            Event::ExitSignal {
                channel,
                signal,
                core_dumped,
                message,
            } => {
                if let Some(down) = self.link_by_up(channel).map(|link| link.down) {
                    self.filter.channel_exit(
                        down,
                        &ChannelExit::Signal {
                            signal: signal.clone(),
                            core_dumped,
                            message: message.clone(),
                        },
                    );
                    let request = ChannelRequestKind::ExitSignal {
                        signal_name: signal,
                        core_dumped,
                        error_message: message,
                        language_tag: String::new(),
                    };
                    lenient(self.server.send_channel_request(down, request, false))?;
                }
            }
            Event::ChannelEof(channel) => {
                if let Some(down) = self.link_by_up(channel).map(|link| link.down) {
                    lenient(self.server.send_eof(down))?;
                }
            }
            Event::ChannelClosed(channel) => {
                if let Some(link) = self.link_by_up(channel) {
                    link.up_closed = true;
                    let (down, down_closed) = (link.down, link.down_closed);
                    if !down_closed {
                        // The client gets what is queued first, then EOF and the close.
                        lenient(self.server.close(down))?;
                    }
                    self.forget_closed();
                }
            }
            Event::GlobalRequestResult { success, data } => {
                let pending = self.globals.pop_front();
                if matches!(pending, Some(PendingGlobal::Keepalive)) {
                    // The proxy's own: the server is alive, and the client never asked.
                    return self.answer_refused_globals();
                }
                if success && let Some(PendingGlobal::Client(Some(request))) = pending {
                    self.track_forward(&request, &data);
                }
                self.server.global_reply(success.then_some(data))?;
                self.answer_refused_globals()?;
            }
            Event::SignRequest {
                public_key,
                algorithm,
                data,
            } => {
                let up = self.upside()?;
                let signature = match up.agent.as_mut() {
                    Some(agent) => agent.sign(&public_key, &data, &algorithm).await.ok(),
                    None => None,
                };
                match signature {
                    Some(signature) => up.connector.sign_response(signature)?,
                    None => up.connector.sign_failed()?,
                }
            }
            Event::GssapiStep { server_token } => {
                let up = self.upside()?;
                crate::driver::gssapi_step(
                    &mut up.connector,
                    &mut up.kerberos_context,
                    up.kerberos.as_ref(),
                    server_token,
                    &mut up.gssapi_error,
                )
                .await?;
            }
            // No one is there to ask.
            Event::HostKeyReceived { .. } => return Err(self.upside()?.connector.reject_host_key().into()),
            Event::PasswordRequest { .. } => self.upside()?.connector.provide_password(None)?,
            Event::PromptRequest { .. } => self.upside()?.connector.answer_prompts(None)?,
            _ => {}
        }
        Ok(())
    }

    /// Joins the channels `down` (the client's) and `up` (the server's).
    fn link(&mut self, down: ChannelId, up: ChannelId, channel_type: &ChannelType) {
        // Before any data: the server's may come before the client confirmed the channel.
        self.filter.channel_opened(down, channel_type);
        self.links.push(Link {
            down,
            up,
            down_closed: false,
            up_closed: false,
            owed: 0,
            owed_down: 0,
            sftp: None,
            sftp_accepted: false,
            has_raw_data: false,
            requests: VecDeque::new(),
        });
    }

    /// Whether `request` asks for a forward past the limit, with those that the server did not answer yet.
    fn is_one_forward_too_many(&self, request: &GlobalRequestKind) -> bool {
        let pending = self
            .globals
            .iter()
            .filter(|pending| matches!(pending, PendingGlobal::Client(Some(request)) if is_forward(request)));
        is_forward(request) && self.server.forward_count() + pending.count() >= self.server.config().max_forwards
    }

    /// The client asks more of a server that does not answer: tells it, and gives the session's error.
    fn too_many_unanswered(&mut self) -> TokioError {
        let reason = "too many requests without an answer";
        match self.server.disconnect(DisconnectReason::PROTOCOL_ERROR, reason) {
            Ok(()) => TokioError::Closed {
                reason: Some(reason.to_owned()),
            },
            Err(e) => e.into(),
        }
    }

    /// Keeps the server side's list of forwards after `request`, whose successful reply held `reply`.
    fn track_forward(&mut self, request: &GlobalRequestKind, reply: &[u8]) {
        match request {
            GlobalRequestKind::TcpipForward {
                address_to_bind,
                port_to_bind,
            } => {
                let port = if *port_to_bind == 0 {
                    bound_port(reply).unwrap_or(0)
                } else {
                    *port_to_bind
                };
                self.server.add_forward(address_to_bind, port);
            }
            GlobalRequestKind::CancelTcpipForward {
                address_to_bind,
                port_to_bind,
            } => self.server.remove_forward(address_to_bind, *port_to_bind),
            GlobalRequestKind::StreamlocalForward { socket_path } => self.server.add_socket_forward(socket_path),
            GlobalRequestKind::CancelStreamlocalForward { socket_path } => {
                self.server.remove_socket_forward(socket_path);
            }
            _ => {}
        }
    }

    /// The client took longer than the login grace time: tells it, and gives the session's error.
    fn login_expired(&mut self) -> TokioResult<()> {
        self.server
            .disconnect(DisconnectReason::BY_APPLICATION, "login grace time exceeded")?;
        Err(TokioError::Closed {
            reason: Some("the client did not log in within the login grace time".to_owned()),
        })
    }

    /// Passes server data to the client, crediting it upstream later ([`Self::credit_upstream`]).
    fn pass_to_client(&mut self, up: ChannelId, data: &[u8], stderr: bool) -> TokioResult<()> {
        let Some(link) = self.link_by_up(up) else {
            return Ok(());
        };
        link.owed += data.len();
        let down = link.down;
        let stream = if stderr { DataStream::Stderr } else { DataStream::Data };
        self.filter.data(down, Direction::ToClient, stream, data);
        if stderr {
            // Not part of the SFTP stream: `sftp-server` writes its diagnostics there.
            lenient(self.server.send_stderr(down, data))
        } else {
            self.inspect_sftp_responses(down, data);
            lenient(self.server.send_data(down, data))?;
            self.release_sftp_refusals(down)
        }
    }

    /// Credits each side with the data passed on to the other, for channels whose queue on that other side
    /// is short enough: a slow reader on either side holds the writer back instead of filling the proxy.
    fn credit_upstream(&mut self) -> TokioResult<()> {
        let Some(up) = self.up.as_mut() else {
            return Ok(());
        };
        // A client may open its windows as far as it likes, and then read nothing: what they let through counts too.
        let is_client_reading = self.down_waiting + self.server.output_len() < MAX_QUEUED;
        for link in &mut self.links {
            let queued = self.server.queued_len(link.down);
            if link.owed > 0 && !link.up_closed && is_client_reading && queued < MAX_QUEUED {
                lenient(up.connector.consume(link.up, core::mem::take(&mut link.owed)))?;
            }
            // The refusals of the filter answer requests that never wait for the server.
            let is_refused_much = link
                .sftp
                .as_ref()
                .is_some_and(|sftp| sftp.held.len() + queued >= MAX_QUEUED);
            if link.owed_down > 0
                && !link.down_closed
                && !is_refused_much
                && up.connector.pending_data(link.up) < MAX_QUEUED
            {
                self.server.consume(link.down, core::mem::take(&mut link.owed_down))?;
            }
        }
        Ok(())
    }

    /// Client data on a channel: unchanged, or for SFTP, the requests the filter lets through (the others
    /// are answered here).
    fn inspect_sftp_requests(&mut self, channel: ChannelId, data: &[u8]) -> TokioResult<SftpVerdict> {
        let Some(link) = self.links.iter_mut().find(|link| link.down == channel) else {
            return Ok(SftpVerdict::Forward(data.to_vec()));
        };
        let Some(sftp) = &mut link.sftp else {
            link.has_raw_data = true;
            return Ok(SftpVerdict::Forward(data.to_vec()));
        };
        sftp.to_server.push(data);
        let mut forward = Vec::new();
        let mut denials = Vec::new();
        loop {
            let packet = match sftp.to_server.next_packet() {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                Err(_) => return Ok(SftpVerdict::Malformed),
            };
            if !sftp.init_seen {
                // Only `SSH_FXP_INIT` goes by uninspected: any other first packet would slip past the policy.
                if packet.first() != Some(&ironssh_sftp::packet_type::INIT) {
                    return Ok(SftpVerdict::Malformed);
                }
                sftp.init_seen = true;
                forward.extend(framed(&packet));
                continue;
            }
            match Request::decode_packet(&packet) {
                Ok((id, request)) => {
                    if self.filter.sftp_request(channel, id, &request) {
                        forward.extend(framed(&packet));
                    } else {
                        denials.push((id, StatusCode::PERMISSION_DENIED, "refused by the proxy"));
                    }
                }
                // The filter cannot judge a request of an unknown type: the client hears that it is not supported,
                // as it would from a server.
                Err(_) => match unknown_request(&packet) {
                    Some(id) => denials.push((id, StatusCode::OP_UNSUPPORTED, "not known to the proxy")),
                    None => return Ok(SftpVerdict::Malformed),
                },
            }
        }
        for (id, code, message) in denials {
            let status = Response::Status {
                code,
                message: message.to_owned(),
                language_tag: String::new(),
            };
            sftp.held
                .extend(status.encode_packet(id).map_err(ConnectorError::from)?);
        }
        self.release_sftp_refusals(channel)?;
        Ok(SftpVerdict::Forward(forward))
    }

    /// Sends the refusals held for `channel` once the server's responses are at a packet boundary (or no
    /// longer parsed, when boundaries are unknown).
    fn release_sftp_refusals(&mut self, channel: ChannelId) -> TokioResult<()> {
        let Some(sftp) = self
            .links
            .iter_mut()
            .find(|link| link.down == channel)
            .and_then(|link| link.sftp.as_mut())
        else {
            return Ok(());
        };
        // Nothing comes before the server's version either.
        let between = sftp.to_client_broken || (sftp.version_seen && sftp.to_client.buffered() == 0);
        if sftp.held.is_empty() || !between {
            return Ok(());
        }
        let held = core::mem::take(&mut sftp.held);
        lenient(self.server.send_data(channel, &held))
    }

    /// Server data on an SFTP channel: its responses, for the filter.
    fn inspect_sftp_responses(&mut self, channel: ChannelId, data: &[u8]) {
        let Some(link) = self.links.iter_mut().find(|link| link.down == channel) else {
            return;
        };
        let Some(sftp) = link.sftp.as_mut().filter(|sftp| !sftp.to_client_broken) else {
            return;
        };
        sftp.to_client.push(data);
        loop {
            let packet = match sftp.to_client.next_packet() {
                Ok(Some(packet)) => packet,
                Ok(None) => return,
                // A framing error stops the inspection, not the data.
                Err(_) => {
                    sftp.to_client_broken = true;
                    return;
                }
            };
            if !sftp.version_seen {
                sftp.version_seen = true;
                continue;
            }
            match Response::decode_packet(&packet) {
                Ok((id, response)) => self.filter.sftp_response(channel, id, &response),
                Err(_) => {
                    sftp.to_client_broken = true;
                    return;
                }
            }
        }
    }

    /// The connection ended: the channels still open are closed for the filter.
    fn close_remaining(&mut self) {
        for link in self.links.drain(..) {
            self.filter.channel_closed(link.down);
        }
    }

    fn forget_closed(&mut self) {
        let filter = &mut self.filter;
        self.links.retain(|link| {
            let done = link.down_closed && link.up_closed;
            if done {
                filter.channel_closed(link.down);
            }
            !done
        });
    }
}
