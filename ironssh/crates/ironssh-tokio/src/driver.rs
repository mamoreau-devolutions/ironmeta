//! The background task that owns the stream and the connector.

use std::collections::HashMap;

use crate::kdc_proxy::KdcNetworkClient;
use ironssh_connector::{
    ChannelId, ClientConnector, ConnectorError, Event, KerberosContext, KerberosSettings, RemoteForwards,
};
use ironssh_pdu::{ChannelRequestKind, ChannelType};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};

use crate::login::{LoginTimer, Question};
use crate::{ChannelEvent, ConnectOptions, ConnectionInfo, TokioError, TokioResult};

type Reply<T> = oneshot::Sender<TokioResult<T>>;
type OpenReply = Reply<(ChannelId, mpsc::UnboundedReceiver<ChannelEvent>)>;

pub(crate) enum Command {
    Open {
        channel_type: ChannelType,
        reply: OpenReply,
    },
    Request {
        id: ChannelId,
        request: ChannelRequestKind,
        want_reply: bool,
        reply: Reply<()>,
    },
    Data {
        id: ChannelId,
        data: Vec<u8>,
        reply: Reply<()>,
    },
    Eof {
        id: ChannelId,
        reply: Reply<()>,
    },
    /// The application took `len` bytes of the channel's data.
    Consumed {
        id: ChannelId,
        len: usize,
    },
    Close {
        id: ChannelId,
        reply: Reply<()>,
    },
    /// `closed` is dropped once the channel is closed, by either side.
    Watch {
        id: ChannelId,
        closed: oneshot::Sender<()>,
    },
    /// `tcpip-forward`: the reply is the bound port, and `incoming` gets the channels the server opens for it.
    ForwardRemote {
        address: String,
        port: u32,
        incoming: mpsc::UnboundedSender<Incoming>,
        reply: Reply<u32>,
    },
    CancelForwardRemote {
        address: String,
        port: u32,
    },
    /// `streamlocal-forward@openssh.com`: `incoming` gets the channels the server opens for the socket.
    ForwardRemoteSocket {
        socket_path: String,
        incoming: mpsc::UnboundedSender<Incoming>,
        reply: Reply<u32>,
    },
    CancelForwardRemoteSocket {
        socket_path: String,
    },
    /// Agent channels the server opens go to `incoming` (`None` refuses them again).
    ForwardAgent {
        incoming: Option<mpsc::UnboundedSender<Incoming>>,
    },
    /// X11 channels the server opens go to `incoming` (`None` refuses them again).
    ForwardX11 {
        incoming: Option<mpsc::UnboundedSender<Incoming>>,
    },
    Rekey {
        reply: Reply<()>,
    },
    Disconnect {
        reply: Reply<()>,
    },
}

struct Driver<S> {
    /// The server's proven host keys ([`Event::HostKeys`]).
    host_keys: watch::Sender<Option<Vec<Vec<u8>>>>,
    reader: ReadHalf<S>,
    writer: WriteHalf<S>,
    /// Connector output not written to the stream yet. The session loop writes it a piece at a time while
    /// it keeps reading, so a server that stops reading until we read cannot deadlock the connection.
    out: Vec<u8>,
    /// How much was added to `out` besides channel data since it was last empty.
    control: usize,
    connector: ClientConnector,
    /// Channels being opened, with the sender their events will go to.
    opening: HashMap<ChannelId, (OpenReply, PendingChannel)>,
    channels: HashMap<ChannelId, mpsc::UnboundedSender<ChannelEvent>>,
    /// Writes not acknowledged yet: their reply waits until the channel's queue drains below
    /// [`WRITE_HIGH_WATER`].
    writes: HashMap<ChannelId, Vec<Reply<()>>>,
    /// An error from a command without a reply, which ends the connection.
    failure: Option<TokioError>,
    /// A `gssapi-with-mic` step the connector asked for, with the server's token.
    gssapi_request: Option<Option<Vec<u8>>>,
    /// A signature the connector asked for: public key, algorithm, data.
    sign_request: Option<(Vec<u8>, String, Vec<u8>)>,
    /// What the connector asks the application.
    question: Option<Question>,
    /// Global requests awaiting their answer, in order: `tcpip-forward` ones carry their reply, keepalives
    /// nothing.
    globals: std::collections::VecDeque<Option<PendingForward>>,
    /// Keepalives sent since the server was last heard from.
    keepalives_unanswered: u32,
    /// Something went out since the keepalive timer last looked.
    has_written: bool,
    /// Who waits for the end of a channel: dropped then.
    closing: HashMap<ChannelId, Vec<oneshot::Sender<()>>>,
    /// Remote forwardings, with where their channels go.
    remote_listeners: RemoteForwards<mpsc::UnboundedSender<Incoming>>,
    /// Where forwarded agent channels go.
    agent_listener: Option<mpsc::UnboundedSender<Incoming>>,
    x11_listener: Option<mpsc::UnboundedSender<Incoming>>,
    /// Where the channels for each socket forwarded with `streamlocal-forward@openssh.com` go.
    remote_socket_listeners: HashMap<String, mpsc::UnboundedSender<Incoming>>,
}

struct PendingForward {
    address: String,
    /// The port asked for, or `None` for a socket.
    port: Option<u32>,
    socket_path: String,
    incoming: mpsc::UnboundedSender<Incoming>,
    reply: Reply<u32>,
}

/// A `forwarded-tcpip` channel the server opened, for a [`crate::RemoteListener`].
pub(crate) struct Incoming {
    pub(crate) id: ChannelId,
    pub(crate) events: mpsc::UnboundedReceiver<ChannelEvent>,
    pub(crate) originator_address: String,
    pub(crate) originator_port: u32,
}

/// How long the end of a connection waits for the peer to take what is still queued, without any of it going through.
pub(crate) const LAST_WRITES: std::time::Duration = std::time::Duration::from_secs(5);
/// How long that may take in all, when it goes on slowly.
pub(crate) const LONGEST_LAST_WRITES: std::time::Duration = std::time::Duration::from_secs(120);

/// The interval between keepalives. Zero means never, as it does for OpenSSH, and one past what the clock can count
/// is cut to a year.
pub(crate) fn keepalive_interval(config: &ironssh_connector::Config) -> Option<core::time::Duration> {
    const LONGEST: core::time::Duration = core::time::Duration::from_secs(365 * 24 * 3600);
    config
        .keepalive_interval
        .filter(|interval| !interval.is_zero())
        .map(|interval| interval.min(LONGEST))
}

/// The most to read after a failed write: more than the windows of a few channels, which is all that a server
/// that left could send.
const MAX_REST: usize = 16 << 20;

/// Queued outgoing bytes per channel above which writers wait.
const WRITE_HIGH_WATER: usize = 256 * 1024;

/// Output waiting for the connection above which writers wait: the server may open a window as far as it likes.
const MAX_UNWRITTEN: usize = 1 << 20;

/// Answers and the like waiting for the server to read them above which nothing more is read from it: it asks without
/// reading. Channel data does not count, as a server may write before it reads what it opened its windows for.
const MAX_UNREAD_ANSWERS: usize = 4 << 20;

/// Commands handled in one turn of the loop, besides the first.
const COMMANDS_AT_ONCE: usize = 64;

struct PendingChannel {
    sender: mpsc::UnboundedSender<ChannelEvent>,
    receiver: mpsc::UnboundedReceiver<ChannelEvent>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Driver<S> {
    /// Writes all pending output, without reading meanwhile: for authentication.
    async fn flush(&mut self) -> TokioResult<()> {
        self.collect_output();
        if !self.out.is_empty() {
            let written = match self.writer.write_all(&self.out).await {
                Ok(()) => self.writer.flush().await,
                Err(e) => Err(e),
            };
            self.out.clear();
            if let Err(e) = written {
                return Err(self.read_rest(e).await);
            }
        }
        Ok(())
    }

    /// After a failed write: the server left, but what it sent before, such as its last output or why it hung up,
    /// may still be there to read. Gives the reason of the end: the server's own, or else `error`.
    async fn read_rest(&mut self, error: std::io::Error) -> TokioError {
        let mut buf = vec![0u8; 64 * 1024];
        let mut left = MAX_REST;
        let reading = async {
            while left > 0 {
                match self.reader.read(&mut buf).await {
                    Ok(0) => return None,
                    // A proxy ended the connection, and the stream says why.
                    Err(e) => return Some(TokioError::from(e)).filter(|e| matches!(e, TokioError::Proxy { .. })),
                    Ok(n) => {
                        left = left.saturating_sub(n);
                        if let Err(e) = self.connector.receive(&buf[..n]) {
                            return Some(TokioError::from(e));
                        }
                    }
                }
                // Answers go nowhere.
                self.connector.take_output();
            }
            None
        };
        let reason = tokio::time::timeout(LAST_WRITES, reading).await;
        reason.ok().flatten().unwrap_or_else(|| error.into())
    }

    /// Writes what is queued at the end of the connection, says goodbye, and closes the stream. What waits for the end of a
    /// key exchange, or for a window, goes out once the server does its part. What still arrives is dropped, as the server
    /// may write before it reads again; one that does neither is left after [`LAST_WRITES`], and a slow one after
    /// [`LONGEST_LAST_WRITES`].
    async fn finish(&mut self) {
        self.collect_output();
        let connector = &mut self.connector;
        let mut said_goodbye = false;
        let receive = |data: &[u8], out: &mut Vec<u8>| {
            if said_goodbye {
                return false;
            }
            if out.len() < MAX_UNREAD_ANSWERS && receive_last(connector, data, out) && connector.awaits_server() {
                return true;
            }
            said_goodbye = true;
            let _ = connector.disconnect("disconnected by the client");
            out.extend(connector.take_output());
            false
        };
        let moved = tokio::sync::Notify::new();
        let last_writes = write_last(&mut self.reader, &mut self.writer, &mut self.out, &moved, receive);
        while_moving(last_writes, &moved, LONGEST_LAST_WRITES).await;
    }

    fn collect_output(&mut self) {
        if self.out.is_empty() {
            self.control = 0;
        }
        if self.connector.has_output() {
            self.control += self.connector.control_output_len();
            self.out.extend_from_slice(&self.connector.take_output());
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> TokioResult<()> {
        let n = self.reader.read(buf).await?;
        self.received(&buf[..n])
    }

    fn received(&mut self, data: &[u8]) -> TokioResult<()> {
        if data.is_empty() {
            return Err(TokioError::Closed {
                reason: Some("the server closed the connection".to_owned()),
            });
        }
        self.connector.receive(data)?;
        Ok(())
    }

    /// Acknowledges the writes of channels whose queue drained, and fails those of closed channels.
    fn release_writes(&mut self) {
        let connector = &self.connector;
        let channels = &self.channels;
        let has_room = self.out.len() + connector.output_len() <= MAX_UNWRITTEN;
        self.closing.retain(|id, _| channels.contains_key(id));
        self.writes.retain(|id, replies| {
            if !channels.contains_key(id) {
                for reply in replies.drain(..) {
                    let _ = reply.send(Err(TokioError::closed()));
                }
                false
            } else if has_room && connector.pending_data(*id) <= WRITE_HIGH_WATER {
                for reply in replies.drain(..) {
                    let _ = reply.send(Ok(()));
                }
                false
            } else {
                true
            }
        });
    }

    /// Delivers connection events; returns `true` on `Authenticated`.
    fn dispatch(&mut self, banners: &mut Vec<String>) -> bool {
        let mut authenticated = false;
        while let Some(event) = self.connector.poll_event() {
            let event = match Question::from_event(event) {
                Ok(question) => {
                    self.question = Some(question);
                    continue;
                }
                Err(event) => event,
            };
            let (id, channel_event) = match event {
                Event::Authenticated => {
                    authenticated = true;
                    continue;
                }
                Event::Banner(banner) => {
                    banners.push(banner);
                    continue;
                }
                Event::HostKeys { keys } => {
                    self.host_keys.send_replace(Some(keys));
                    continue;
                }
                Event::GssapiStep { server_token } => {
                    self.gssapi_request = Some(server_token);
                    continue;
                }
                Event::SignRequest {
                    public_key,
                    algorithm,
                    data,
                } => {
                    self.sign_request = Some((public_key, algorithm, data));
                    continue;
                }
                Event::ChannelOpened(id) => {
                    if let Some((reply, pending)) = self.opening.remove(&id) {
                        self.channels.insert(id, pending.sender);
                        if reply.send(Ok((id, pending.receiver))).is_err() {
                            self.abandon(id);
                        }
                    }
                    continue;
                }
                Event::ChannelOpenFailed {
                    channel,
                    reason,
                    description,
                } => {
                    if let Some((reply, _)) = self.opening.remove(&channel) {
                        let _ = reply.send(Err(TokioError::ChannelOpenFailed {
                            reason: reason.0,
                            description,
                        }));
                    }
                    continue;
                }
                Event::GlobalRequestResult { success, data } => {
                    if let Some(Some(forward)) = self.globals.pop_front() {
                        if success {
                            let port = match forward.port {
                                Some(0) => ironssh_connector::bound_port(&data).unwrap_or(0),
                                Some(port) => port,
                                None => {
                                    let socket_path = forward.socket_path;
                                    self.remote_socket_listeners
                                        .insert(socket_path.clone(), forward.incoming);
                                    if forward.reply.send(Ok(0)).is_err() {
                                        // The caller gave up: stop the forwarding.
                                        self.command(Command::CancelForwardRemoteSocket { socket_path });
                                    }
                                    continue;
                                }
                            };
                            let address = forward.address;
                            self.remote_listeners.insert(address.clone(), port, forward.incoming);
                            if forward.reply.send(Ok(port)).is_err() {
                                // The caller gave up: stop the forwarding.
                                self.command(Command::CancelForwardRemote { address, port });
                            }
                        } else {
                            let _ = forward.reply.send(Err(TokioError::RequestRefused));
                        }
                    }
                    continue;
                }
                Event::AgentChannelOpened(channel) => {
                    let (sender, events) = mpsc::unbounded_channel();
                    let delivered = self.agent_listener.as_ref().is_some_and(|listener| {
                        listener
                            .send(Incoming {
                                id: channel,
                                events,
                                originator_address: String::new(),
                                originator_port: 0,
                            })
                            .is_ok()
                    });
                    if delivered {
                        self.channels.insert(channel, sender);
                    } else {
                        self.abandon(channel);
                    }
                    continue;
                }
                Event::X11ChannelOpened {
                    channel,
                    originator_address,
                    originator_port,
                } => {
                    let (sender, events) = mpsc::unbounded_channel();
                    let delivered = self.x11_listener.as_ref().is_some_and(|listener| {
                        listener
                            .send(Incoming {
                                id: channel,
                                events,
                                originator_address,
                                originator_port,
                            })
                            .is_ok()
                    });
                    if delivered {
                        self.channels.insert(channel, sender);
                    } else {
                        self.abandon(channel);
                    }
                    continue;
                }
                Event::ForwardedChannelOpened {
                    channel,
                    connected_address,
                    connected_port,
                    originator_address,
                    originator_port,
                } => {
                    let (sender, events) = mpsc::unbounded_channel();
                    let listener = self.remote_listeners.get(&connected_address, connected_port);
                    let delivered = listener.is_some_and(|listener| {
                        listener
                            .send(Incoming {
                                id: channel,
                                events,
                                originator_address,
                                originator_port,
                            })
                            .is_ok()
                    });
                    if delivered {
                        self.channels.insert(channel, sender);
                    } else {
                        self.abandon(channel);
                    }
                    continue;
                }
                Event::ForwardedStreamlocalOpened { channel, socket_path } => {
                    let (sender, events) = mpsc::unbounded_channel();
                    let delivered = self.remote_socket_listeners.get(&socket_path).is_some_and(|listener| {
                        listener
                            .send(Incoming {
                                id: channel,
                                events,
                                originator_address: String::new(),
                                originator_port: 0,
                            })
                            .is_ok()
                    });
                    if delivered {
                        self.channels.insert(channel, sender);
                    } else {
                        self.abandon(channel);
                    }
                    continue;
                }
                Event::ChannelData { channel, data } => (channel, ChannelEvent::Data(data)),
                Event::ChannelExtendedData {
                    channel,
                    data_type,
                    data,
                } => (channel, ChannelEvent::ExtendedData { data_type, data }),
                Event::ChannelEof(channel) => (channel, ChannelEvent::Eof),
                Event::ChannelRequestResult { channel, success } => (channel, ChannelEvent::RequestResult { success }),
                Event::ExitStatus { channel, status } => (channel, ChannelEvent::ExitStatus(status)),
                Event::ExitSignal {
                    channel,
                    signal,
                    core_dumped,
                    message,
                } => (
                    channel,
                    ChannelEvent::ExitSignal {
                        signal,
                        core_dumped,
                        message,
                    },
                ),
                Event::ChannelClosed(channel) => {
                    if let Some(sender) = self.channels.remove(&channel) {
                        let _ = sender.send(ChannelEvent::Closed);
                    }
                    continue;
                }
                _ => continue,
            };
            if let Some(sender) = self.channels.get(&id)
                && sender.send(channel_event).is_err()
            {
                self.abandon(id);
            }
        }
        authenticated
    }

    /// Closes a channel nobody is left to use (the call that opened it was dropped, say).
    fn abandon(&mut self, id: ChannelId) {
        self.channels.remove(&id);
        match self.connector.close_channel(id) {
            // Closed already.
            Ok(()) | Err(ConnectorError::InvalidState { .. }) => {}
            Err(e) => self.failure = Some(e.into()),
        }
    }

    /// Runs one command. Returns `false` when the connection must end.
    fn command(&mut self, command: Command) -> bool {
        match command {
            Command::Open { channel_type, reply } => match self.connector.open_channel(channel_type) {
                Ok(id) => {
                    let (sender, receiver) = mpsc::unbounded_channel();
                    self.opening.insert(id, (reply, PendingChannel { sender, receiver }));
                }
                Err(e) => {
                    let _ = reply.send(Err(e.into()));
                }
            },
            Command::Request {
                id,
                request,
                want_reply,
                reply,
            } => {
                let _ = reply.send(
                    self.connector
                        .channel_request(id, request, want_reply)
                        .map_err(Into::into),
                );
            }
            Command::Data { id, data, reply } => match self.connector.send_data(id, &data) {
                Ok(()) => self.writes.entry(id).or_default().push(reply),
                Err(e) => {
                    let _ = reply.send(Err(e.into()));
                }
            },
            Command::Consumed { id, len } => {
                if let Err(e) = self.connector.consume(id, len) {
                    self.failure = Some(e.into());
                }
            }
            Command::Eof { id, reply } => {
                let _ = reply.send(self.connector.send_eof(id).map_err(Into::into));
            }
            Command::Close { id, reply } => {
                // Closing an already closed channel (such as from `Drop`) is not an error.
                let result = if self.channels.contains_key(&id) {
                    self.connector.close_channel(id).map_err(Into::into)
                } else {
                    Ok(())
                };
                let _ = reply.send(result);
            }
            Command::Watch { id, closed } => {
                if self.channels.contains_key(&id) {
                    self.closing.entry(id).or_default().push(closed);
                }
            }
            Command::ForwardRemote {
                address,
                port,
                incoming,
                reply,
            } => match self.connector.tcpip_forward(&address, port) {
                Ok(()) => self.globals.push_back(Some(PendingForward {
                    address,
                    port: Some(port),
                    socket_path: String::new(),
                    incoming,
                    reply,
                })),
                Err(e) => {
                    let _ = reply.send(Err(e.into()));
                }
            },
            Command::ForwardRemoteSocket {
                socket_path,
                incoming,
                reply,
            } => match self.connector.streamlocal_forward(&socket_path) {
                Ok(()) => self.globals.push_back(Some(PendingForward {
                    address: String::new(),
                    port: None,
                    socket_path,
                    incoming,
                    reply,
                })),
                Err(e) => {
                    let _ = reply.send(Err(e.into()));
                }
            },
            Command::CancelForwardRemoteSocket { socket_path } => {
                self.remote_socket_listeners.remove(&socket_path);
                let request = ironssh_pdu::GlobalRequestKind::CancelStreamlocalForward { socket_path };
                if let Err(e) = self.connector.global_request(request, false) {
                    self.failure = Some(e.into());
                }
            }
            Command::ForwardAgent { incoming } => self.agent_listener = incoming,
            Command::ForwardX11 { incoming } => self.x11_listener = incoming,
            Command::CancelForwardRemote { address, port } => {
                self.remote_listeners.remove(&address, port);
                let request = ironssh_pdu::GlobalRequestKind::CancelTcpipForward {
                    address_to_bind: address,
                    port_to_bind: port,
                };
                if let Err(e) = self.connector.global_request(request, false) {
                    self.failure = Some(e.into());
                }
            }
            Command::Rekey { reply } => {
                let _ = reply.send(self.connector.rekey().map_err(Into::into));
            }
            Command::Disconnect { reply } => {
                let _ = reply.send(Ok(()));
                return false;
            }
        }
        true
    }
}

/// Gives `last_writes` the time they take, up to `longest`, but not [`LAST_WRITES`] in which `moved` is not told of anything.
pub(crate) async fn while_moving(
    last_writes: impl Future<Output = ()>,
    moved: &tokio::sync::Notify,
    longest: std::time::Duration,
) {
    let stalled = async { while tokio::time::timeout(LAST_WRITES, moved.notified()).await.is_ok() {} };
    tokio::select! {
        () = last_writes => {}
        () = stalled => {}
        () = tokio::time::sleep(longest) => {}
    }
}

/// Takes what the server sends at the end of a connection, and adds the answers to `out`. Its data goes nowhere, but is credited:
/// one that waits to write may not read. Returns whether the server can go on.
pub(crate) fn receive_last(connector: &mut ClientConnector, data: &[u8], out: &mut Vec<u8>) -> bool {
    let mut can_go_on = connector.receive(data).is_ok();
    while let Some(event) = connector.poll_event().filter(|_| can_go_on) {
        if let Event::ChannelData { channel, data } | Event::ChannelExtendedData { channel, data, .. } = event {
            can_go_on = connector.consume(channel, data.len()).is_ok();
        }
    }
    if can_go_on {
        out.extend(connector.take_output());
    }
    can_go_on
}

/// Writes `out` at the end of a connection, closes the stream, and waits for the peer to close it too. What still arrives
/// is read, as the peer may write before it reads again, and given to `receive`, which may add to the output, and returns
/// whether there is more to come once the peer sends something else. It is called with nothing first. `moved` is told of
/// each part written or read.
pub(crate) async fn write_last<R, W>(
    reader: &mut R,
    writer: &mut W,
    out: &mut Vec<u8>,
    moved: &tokio::sync::Notify,
    mut receive: impl FnMut(&[u8], &mut Vec<u8>) -> bool,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut reading = true;
    let mut flush_due = true;
    let mut more = receive(&[], out);
    while more || !out.is_empty() || flush_due {
        tokio::select! {
            written = write_some(writer, out, &mut flush_due), if !out.is_empty() || flush_due => {
                if written.is_err() {
                    return;
                }
                moved.notify_one();
            }
            read = reader.read(&mut buf), if reading => {
                let n = read.unwrap_or(0);
                reading = n > 0;
                more = reading && receive(&buf[..n], out);
                if reading {
                    moved.notify_one();
                }
            }
        }
    }
    let _ = writer.shutdown().await;
    // A socket that closes before it read everything resets the connection, and what was just written may not get there.
    // `moved` is not told of this: a peer that goes on sending does not hold the connection open.
    while reading {
        reading = reader.read(&mut buf).await.is_ok_and(|n| n > 0);
    }
}

/// Writes some of `out`, or flushes once it is all written: on a buffered stream (a WebSocket, TLS) unflushed
/// bytes would wait forever for the peer's answer to them. One step at a time, as the caller's `select!` may
/// drop this future: `flush_due` stays set until a flush ends.
pub(crate) async fn write_some<W: AsyncWrite + Unpin>(
    writer: &mut W,
    out: &mut Vec<u8>,
    flush_due: &mut bool,
) -> std::io::Result<()> {
    // Reading goes on during either: a flush too may wait for a peer that waits to be read.
    if out.is_empty() {
        writer.flush().await?;
        *flush_due = false;
        return Ok(());
    }
    let written = writer.write(out).await?;
    if written == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "the connection closed while writing",
        ));
    }
    out.drain(..written);
    *flush_due = true;
    Ok(())
}

/// Answers a `gssapi-with-mic` step: makes and runs the Kerberos context (which talks to the KDC) on a blocking
/// thread, then gives its token, and its MIC once complete, to the connector. A failing context abandons the method.
pub(crate) async fn gssapi_step(
    connector: &mut ClientConnector,
    context: &mut Option<KerberosContext>,
    settings: Option<&KerberosSettings>,
    server_token: Option<Vec<u8>>,
    error: &mut Option<String>,
) -> TokioResult<()> {
    let Some(settings) = settings.cloned() else {
        *error = Some("no Kerberos settings in the configuration".to_owned());
        return Ok(connector.gssapi_failed()?);
    };
    let current = context.take();
    let mic_data = connector.gssapi_mic_data()?;
    // KDC proxy requests (`https://` KDC URLs) are made on this runtime while the step blocks its thread.
    let network = KdcNetworkClient::new(
        settings.kdc_proxy_ca_certificate.clone(),
        settings.kdc_proxy_exclude_system_roots,
    );
    let joined = tokio::task::spawn_blocking(move || {
        let mut current = match current {
            Some(current) => current,
            None => KerberosContext::new(&settings)?,
        };
        let token = current.step_with(server_token.as_deref(), &network)?;
        let mic = if current.is_complete() {
            Some(current.get_mic(&mic_data)?)
        } else {
            None
        };
        Ok::<_, ConnectorError>((current, token, mic))
    })
    .await
    .map_err(|e| TokioError::Closed {
        reason: Some(format!("Kerberos task failed: {e}")),
    })?;
    match joined {
        Ok((current, token, mic)) => {
            *context = Some(current);
            connector.gssapi_step(token, mic)?;
        }
        Err(e) => {
            *error = Some(e.to_string());
            connector.gssapi_failed()?;
        }
    }
    Ok(())
}

/// Runs the connection: authentication first (reported on `ready`), then commands and events until the
/// connection ends.
pub(crate) async fn run<S>(
    stream: S,
    options: ConnectOptions,
    mut timer: LoginTimer,
    mut commands: mpsc::UnboundedReceiver<Command>,
    mut ready: oneshot::Sender<TokioResult<(ConnectionInfo, Vec<String>)>>,
    host_keys: watch::Sender<Option<Vec<Vec<u8>>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ConnectOptions {
        mut config,
        mut agent,
        mut callbacks,
        ..
    } = options;
    let kerberos_settings = config.kerberos.clone();
    // The window follows what the application reads (`Command::Consumed`).
    config.auto_window_adjust = false;
    let connector = match ClientConnector::new(config) {
        Ok(connector) => connector,
        Err(e) => {
            let _ = ready.send(Err(e.into()));
            return;
        }
    };
    let (reader, writer) = tokio::io::split(stream);
    let mut driver = Driver {
        reader,
        writer,
        out: Vec::new(),
        control: 0,
        connector,
        opening: HashMap::new(),
        channels: HashMap::new(),
        writes: HashMap::new(),
        failure: None,
        gssapi_request: None,
        sign_request: None,
        question: None,
        globals: std::collections::VecDeque::new(),
        keepalives_unanswered: 0,
        has_written: false,
        closing: HashMap::new(),
        remote_listeners: RemoteForwards::default(),
        remote_socket_listeners: HashMap::new(),
        agent_listener: None,
        x11_listener: None,
        host_keys,
    };
    let mut buf = vec![0u8; 64 * 1024];

    // Key exchange and authentication.
    let mut banners = Vec::new();
    let mut kerberos: Option<KerberosContext> = None;
    let mut gssapi_error = None;
    let login = async {
        loop {
            timer.run(driver.flush()).await?;
            if driver.dispatch(&mut banners) {
                return Ok(());
            }
            if let Some(question) = driver.question.take() {
                if let Err(e) = callbacks.answer(question, &mut driver.connector, &mut timer).await {
                    // It tells the server why it leaves.
                    let _ = timer.run(driver.flush()).await;
                    return Err(e.into());
                }
                continue;
            }
            if let Some(server_token) = driver.gssapi_request.take() {
                timer
                    .run(gssapi_step(
                        &mut driver.connector,
                        &mut kerberos,
                        kerberos_settings.as_ref(),
                        server_token,
                        &mut gssapi_error,
                    ))
                    .await?;
                continue;
            }
            if let Some((public_key, algorithm, data)) = driver.sign_request.take() {
                let signature = match agent.as_mut() {
                    // It may ask the user to confirm.
                    Some(agent) => timer.ask(agent.sign(&public_key, &data, &algorithm)).await.ok(),
                    None => None,
                };
                match signature {
                    Some(signature) => driver.connector.sign_response(signature)?,
                    // The agent refused (a key that needs confirmation, say): try the next key.
                    None => driver.connector.sign_failed()?,
                }
                continue;
            }
            timer.run(driver.read(&mut buf)).await?;
        }
    };
    let result = tokio::select! {
        result = login => result,
        // The caller gave up (a timeout): a silent server would hold the connection for good.
        () = ready.closed() => return,
    };
    if let Err(e) = result {
        // When authentication failed after the Kerberos context did, the context's error says more.
        let e = match (e, gssapi_error) {
            (TokioError::Connector(e @ ConnectorError::AuthenticationFailed { .. }), Some(reason)) => {
                TokioError::Connector(ConnectorError::Gssapi {
                    reason: format!("{reason} ({e})"),
                })
            }
            (e, _) => e,
        };
        let _ = ready.send(Err(e));
        return;
    }
    let connector = &driver.connector;
    let (Some(server_identification), Some(host_key), Some(negotiated)) = (
        connector.server_identification(),
        connector.host_key(),
        connector.negotiated(),
    ) else {
        let _ = ready.send(Err(TokioError::closed()));
        return;
    };
    let info = ConnectionInfo {
        server_identification: server_identification.to_owned(),
        host_key_type: host_key.key_type(),
        host_key_fingerprint_sha256: host_key.fingerprint_sha256(),
        negotiated: negotiated.clone(),
        is_delegated: kerberos.as_ref().is_some_and(KerberosContext::is_delegated),
    };
    if ready.send(Ok((info, banners))).is_err() {
        return;
    }

    // The session.
    let mut ignored_banners = Vec::new();
    let keepalive_interval = keepalive_interval(driver.connector.config());
    let keepalive_count_max = driver.connector.config().keepalive_count_max;
    let far_future = tokio::time::Instant::now() + std::time::Duration::from_secs(365 * 24 * 3600);
    let next_keepalive = |now: tokio::time::Instant| keepalive_interval.map_or(far_future, |interval| now + interval);
    let mut keepalive_at = next_keepalive(tokio::time::Instant::now());
    // A flush is due once `out` is written.
    let mut flush_due = false;
    let reason = loop {
        driver.dispatch(&mut ignored_banners);
        driver.release_writes();
        // After the events: handling them may send something, such as the close of an abandoned channel.
        driver.collect_output();
        if let Some(e) = driver.failure.take() {
            break e.to_string();
        }
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else {
                    // Every handle is gone.
                    driver.finish().await;
                    return;
                };
                // The others that wait go into the same write, but reading has its turn again.
                let mut open = driver.command(command);
                for _ in 0..COMMANDS_AT_ONCE {
                    match commands.try_recv() {
                        Ok(command) if open => open = driver.command(command),
                        _ => break,
                    }
                }
                if !open {
                    driver.finish().await;
                    break "disconnected by the client".to_owned();
                }
            }
            result = driver.reader.read(&mut buf), if driver.control < MAX_UNREAD_ANSWERS => {
                if let Err(e) = result.map_err(TokioError::from).and_then(|n| driver.received(&buf[..n])) {
                    break e.to_string();
                }
                // The server is alive: start the interval again.
                driver.keepalives_unanswered = 0;
                keepalive_at = next_keepalive(tokio::time::Instant::now());
            }
            () = tokio::time::sleep_until(keepalive_at), if keepalive_interval.is_some() => {
                keepalive_at = next_keepalive(tokio::time::Instant::now());
                // The keepalives wait behind what still goes out, which shows as well that the server is there.
                if core::mem::take(&mut driver.has_written) && !driver.out.is_empty() {
                    continue;
                }
                if driver.keepalives_unanswered >= keepalive_count_max {
                    break format!("no answer from the server to {keepalive_count_max} keepalives");
                }
                if let Err(e) = driver.connector.keepalive() {
                    break e.to_string();
                }
                driver.globals.push_back(None);
                driver.keepalives_unanswered += 1;
            }
            result = write_some(&mut driver.writer, &mut driver.out, &mut flush_due),
                if !driver.out.is_empty() || flush_due =>
            {
                if let Err(e) = result {
                    break driver.read_rest(e).await.to_string();
                }
                driver.has_written = true;
            }
        }
    };

    // What arrived before the end, such as the last output with a disconnect right behind it.
    driver.dispatch(&mut ignored_banners);
    // Fail whatever is still waiting.
    for (_, (reply, _)) in driver.opening.drain() {
        let _ = reply.send(Err(TokioError::Closed {
            reason: Some(reason.clone()),
        }));
    }
    driver.channels.clear();
    driver.release_writes();
    drop(driver.channels);
    while let Ok(command) = commands.try_recv() {
        drop(command);
    }
}
