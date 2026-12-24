//! The connection: authentication inline in [`connect`], then [`Connection::run`], which owns the stream and
//! the connector and answers the handles' commands.

use core::future::poll_fn;
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::{HashMap, VecDeque};

use futures_channel::{mpsc, oneshot};
use futures_util::StreamExt as _;
use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ironssh_connector::{
    AsyncNetworkClient, ChannelId, ClientConnector, Config, ConnectorError, Event, KerberosContext, KerberosSettings,
    RemoteForwards,
};
use ironssh_pdu::{ChannelRequestKind, ChannelType};

#[cfg(windows)]
use crate::SspiBackend;
use crate::{ChannelEvent, Client, ConnectionInfo, Error, Result};

type Reply<T> = oneshot::Sender<Result<T>>;
pub(crate) type Events = mpsc::UnboundedReceiver<ChannelEvent>;
type OpenReply = Reply<(ChannelId, Events)>;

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
    Keepalive {
        reply: Reply<()>,
    },
    Rekey {
        reply: Reply<()>,
    },
    Disconnect {
        reply: Reply<()>,
    },
    /// `tcpip-forward` or `streamlocal-forward@openssh.com`: the reply is the bound port (0 for a socket), and
    /// `incoming` gets the channels the server opens for it.
    ForwardRemote {
        target: RemoteTarget,
        incoming: mpsc::UnboundedSender<Incoming>,
        reply: Reply<u32>,
    },
    CancelForwardRemote {
        target: RemoteTarget,
    },
}

/// What the server listens on for a [`crate::RemoteListener`].
#[derive(Debug, Clone)]
pub(crate) enum RemoteTarget {
    Port { address: String, port: u32 },
    Socket(String),
}

/// A channel the server opened for a [`crate::RemoteListener`]: its id, events and the peer that connected
/// to the server (empty and 0 for a socket).
pub(crate) struct Incoming {
    pub(crate) id: ChannelId,
    pub(crate) events: Events,
    pub(crate) originator: (String, u32),
}

/// A forwarding request waiting for the server's answer.
struct PendingForward {
    target: RemoteTarget,
    incoming: mpsc::UnboundedSender<Incoming>,
    reply: Reply<u32>,
}

/// Answers and the like waiting for the server to read them above which nothing more is read from it: it asks without
/// reading. Channel data does not count, as a server may write before it reads what it opened its windows for.
const MAX_UNREAD_ANSWERS: usize = 4 << 20;

/// The most to read after a failed write: more than the windows of a few channels, which is all that a server
/// that left could send.
const MAX_REST: usize = 16 << 20;

/// Queued outgoing bytes per channel above which writers wait.
const WRITE_HIGH_WATER: usize = 256 * 1024;

/// Output waiting for the connection above which writers wait: the server may open a window as far as it likes.
const MAX_UNWRITTEN: usize = 1 << 20;

/// How often [`Connection::run_with_timer`] looks whether the end of a connection still goes on.
const TICK: Duration = Duration::from_secs(1);
/// The ticks that a server may do nothing at the end of a connection.
const IDLE_TICKS: u32 = 5;
/// The ticks that the end may take in all, when it goes on slowly.
const LONGEST_TICKS: u32 = 120;

/// The connection after authentication: run it ([`run`](Self::run)) for the [`Client`] and its channels to
/// work. It spawns nothing and keeps no timer: drive it with the runtime's `spawn` (`tokio::spawn`,
/// `wasm_bindgen_futures::spawn_local`) or next to the application's own future, and send keepalives with
/// [`Client::keepalive`] from the caller's timer if needed.
pub struct Connection<S> {
    driver: Driver<S>,
    commands: mpsc::UnboundedReceiver<Command>,
}

impl<S> core::fmt::Debug for Connection<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

/// The server's proven host keys ([`Event::HostKeys`]), shared with the [`Client`](crate::Client) handles.
#[derive(Debug, Default)]
pub(crate) struct HostKeys {
    pub(crate) keys: Option<Vec<Vec<u8>>>,
    /// The connection ended: no keys will come.
    pub(crate) ended: bool,
    pub(crate) waiters: Vec<oneshot::Sender<Vec<Vec<u8>>>>,
}

pub(crate) type SharedHostKeys = std::sync::Arc<std::sync::Mutex<HostKeys>>;

struct Driver<S> {
    stream: S,
    host_keys: SharedHostKeys,
    /// Connector output not written yet: written a piece at a time while reading goes on, so a server that
    /// stops reading until it can send cannot deadlock the connection.
    out: Vec<u8>,
    /// How much was added to `out` besides channel data since it was last empty.
    control: usize,
    /// A flush is due once `out` is written.
    flush_due: bool,
    connector: ClientConnector,
    opening: HashMap<ChannelId, (OpenReply, mpsc::UnboundedSender<ChannelEvent>, Events)>,
    channels: HashMap<ChannelId, mpsc::UnboundedSender<ChannelEvent>>,
    /// Writes not acknowledged yet: their reply waits until the channel's queue drains below
    /// [`WRITE_HIGH_WATER`].
    writes: HashMap<ChannelId, Vec<Reply<()>>>,
    /// An error from a command without a reply, which ends the connection.
    failure: Option<Error>,
    gssapi_request: Option<Option<Vec<u8>>>,
    sign_request: bool,
    /// What only an application that asks its user could answer.
    question: Option<Event>,
    /// Global requests sent and not answered yet, in order: `None` for a keepalive.
    globals: VecDeque<Option<PendingForward>>,
    /// Keepalives sent since the server was last heard from.
    keepalives_unanswered: u32,
    /// Something went out since the last call for a keepalive.
    has_written: bool,
    /// Where the channels for each forwarded address and port go.
    remote_listeners: RemoteForwards<mpsc::UnboundedSender<Incoming>>,
    /// Where the channels for each forwarded socket go.
    remote_socket_listeners: HashMap<String, mpsc::UnboundedSender<Incoming>>,
}

/// What one turn of the session loop saw.
enum Step {
    Command(Option<Command>),
    Read(usize),
    Wrote,
    WriteFailed(Error),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Driver<S> {
    fn collect_output(&mut self) {
        if self.out.is_empty() {
            self.control = 0;
        }
        if self.connector.has_output() {
            self.control += self.connector.control_output_len();
            self.out.extend_from_slice(&self.connector.take_output());
        }
    }

    /// Ends the connection for this side: writes what is queued, says goodbye, and closes the stream. What waits for the end
    /// of a key exchange, or with `waits_for_windows` for a window, goes out once the server does its part. Tells `moved`
    /// whenever something went out or came in.
    async fn leave(&mut self, waits_for_windows: bool, moved: &AtomicBool) {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            self.collect_output();
            let waits = if waits_for_windows {
                self.connector.awaits_server()
            } else {
                self.connector.kex_in_progress()
            };
            if !waits {
                break;
            }
            match poll_fn(|cx| self.poll_step(cx, None, &mut buf)).await {
                Ok(Step::Read(n)) if n > 0 => {
                    if !self.receive_last(buf.get(..n).unwrap_or_default()) {
                        break;
                    }
                }
                Ok(Step::Wrote) => {}
                // The server left.
                _ => return,
            }
            moved.store(true, Ordering::Relaxed);
        }
        let _ = self.connector.disconnect("disconnected by the client");
        self.finish(moved).await;
    }

    /// Takes what the server sends once this side is leaving. Its data goes nowhere, but is credited: a server that waits to
    /// write may not read. Returns whether it can go on.
    fn receive_last(&mut self, data: &[u8]) -> bool {
        let mut can_go_on = self.connector.receive(data).is_ok();
        while let Some(event) = self.connector.poll_event().filter(|_| can_go_on) {
            if let Event::ChannelData { channel, data } | Event::ChannelExtendedData { channel, data, .. } = event {
                can_go_on = self.connector.consume(channel, data.len()).is_ok();
            }
        }
        can_go_on
    }

    /// Writes all pending output at the end of the connection, and closes the stream. What still arrives is read
    /// and dropped: the server may write before it reads again.
    async fn finish(&mut self, moved: &AtomicBool) {
        self.collect_output();
        let mut dropped = vec![0u8; 16 * 1024];
        let mut reading = true;
        poll_fn(|cx| {
            let mut progress = false;
            if reading && let Poll::Ready(read) = Pin::new(&mut self.stream).poll_read(cx, &mut dropped) {
                reading = matches!(read, Ok(n) if n > 0);
                progress = true;
            }
            if self.out.is_empty() {
                if Pin::new(&mut self.stream).poll_flush(cx).is_ready() {
                    return Poll::Ready(());
                }
            } else if let Poll::Ready(written) = Pin::new(&mut self.stream).poll_write(cx, &self.out) {
                match written {
                    Ok(n) if n > 0 => self.out.drain(..n.min(self.out.len())),
                    _ => return Poll::Ready(()),
                };
                progress = true;
            }
            if progress {
                moved.store(true, Ordering::Relaxed);
                // Again, once the other tasks had their turn.
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await;
        let _ = self.stream.close().await;
    }

    /// Writes all pending output without reading: for authentication.
    async fn flush(&mut self) -> Result<()> {
        self.collect_output();
        if !self.out.is_empty() {
            let written = match self.stream.write_all(&self.out).await {
                Ok(()) => self.stream.flush().await,
                Err(e) => Err(e),
            };
            self.out.clear();
            if let Err(e) = written {
                return Err(self.read_rest(e.into()).await);
            }
        }
        Ok(())
    }

    /// After a failed write: the server left, but what it sent before, such as its last output or why it hung up, may
    /// still be there to read. Gives the reason of the end: the server's own, or else `error`. Without a timer, it
    /// takes only what is there already.
    async fn read_rest(&mut self, error: Error) -> Error {
        let mut buf = vec![0u8; 64 * 1024];
        let mut left = MAX_REST;
        while left > 0 {
            let read = poll_fn(|cx| match Pin::new(&mut self.stream).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(n)) => Poll::Ready(n),
                Poll::Ready(Err(_)) | Poll::Pending => Poll::Ready(0),
            });
            let n = read.await;
            if n == 0 {
                break;
            }
            left = left.saturating_sub(n);
            if let Err(e) = self.connector.receive(buf.get(..n).unwrap_or_default()) {
                return e.into();
            }
            // Answers go nowhere.
            self.connector.take_output();
        }
        error
    }

    fn received(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Err(Error::Closed {
                reason: Some("the server closed the connection".to_owned()),
            });
        }
        self.connector.receive(data)?;
        Ok(())
    }

    fn release_writes(&mut self) {
        let connector = &self.connector;
        let channels = &self.channels;
        let has_room = self.out.len() + connector.output_len() <= MAX_UNWRITTEN;
        self.writes.retain(|id, replies| {
            if !channels.contains_key(id) {
                for reply in replies.drain(..) {
                    let _ = reply.send(Err(Error::closed()));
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
                    if let Ok(mut state) = self.host_keys.lock() {
                        for waiter in state.waiters.drain(..) {
                            let _ = waiter.send(keys.clone());
                        }
                        state.keys = Some(keys);
                    }
                    continue;
                }
                Event::GssapiStep { server_token } => {
                    self.gssapi_request = Some(server_token);
                    continue;
                }
                Event::SignRequest { .. } => {
                    self.sign_request = true;
                    continue;
                }
                Event::HostKeyReceived { .. } | Event::PasswordRequest { .. } | Event::PromptRequest { .. } => {
                    self.question = Some(event);
                    continue;
                }
                Event::ChannelOpened(id) => {
                    if let Some((reply, sender, events)) = self.opening.remove(&id) {
                        self.channels.insert(id, sender);
                        if reply.send(Ok((id, events))).is_err() {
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
                    if let Some((reply, ..)) = self.opening.remove(&channel) {
                        let _ = reply.send(Err(Error::ChannelOpenFailed {
                            reason: reason.0,
                            description,
                        }));
                    }
                    continue;
                }
                Event::GlobalRequestResult { success, data } => {
                    if let Some(Some(forward)) = self.globals.pop_front() {
                        if success {
                            let (target, port) = match forward.target {
                                RemoteTarget::Port { address, port } => {
                                    let port = match port {
                                        0 => ironssh_connector::bound_port(&data).unwrap_or(0),
                                        port => port,
                                    };
                                    self.remote_listeners.insert(address.clone(), port, forward.incoming);
                                    (RemoteTarget::Port { address, port }, port)
                                }
                                RemoteTarget::Socket(path) => {
                                    self.remote_socket_listeners.insert(path.clone(), forward.incoming);
                                    (RemoteTarget::Socket(path), 0)
                                }
                            };
                            if forward.reply.send(Ok(port)).is_err() {
                                // The caller gave up: stop the forwarding.
                                self.command(Command::CancelForwardRemote { target });
                            }
                        } else {
                            let _ = forward.reply.send(Err(Error::RequestRefused));
                        }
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
                    let listener = self.remote_listeners.get(&connected_address, connected_port).cloned();
                    self.deliver(listener, channel, (originator_address, originator_port));
                    continue;
                }
                Event::ForwardedStreamlocalOpened { channel, socket_path } => {
                    let listener = self.remote_socket_listeners.get(&socket_path).cloned();
                    self.deliver(listener, channel, (String::new(), 0));
                    continue;
                }
                // No agent or X11 forwarding was asked for: refuse what the server opens anyway.
                Event::AgentChannelOpened(channel) | Event::X11ChannelOpened { channel, .. } => {
                    self.abandon(channel);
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
                        let _ = sender.unbounded_send(ChannelEvent::Closed);
                    }
                    continue;
                }
                _ => continue,
            };
            if let Some(sender) = self.channels.get(&id)
                && sender.unbounded_send(channel_event).is_err()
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

    /// Hands a channel the server opened to its listener, or closes it.
    fn deliver(
        &mut self,
        listener: Option<mpsc::UnboundedSender<Incoming>>,
        channel: ChannelId,
        originator: (String, u32),
    ) {
        let (sender, events) = mpsc::unbounded();
        let delivered = listener.is_some_and(|listener| {
            listener
                .unbounded_send(Incoming {
                    id: channel,
                    events,
                    originator,
                })
                .is_ok()
        });
        if delivered {
            self.channels.insert(channel, sender);
        } else {
            self.abandon(channel);
        }
    }

    /// Runs one command. Returns `false` when the connection must end.
    fn command(&mut self, command: Command) -> bool {
        match command {
            Command::ForwardRemote {
                target,
                incoming,
                reply,
            } => {
                let result = match &target {
                    RemoteTarget::Port { address, port } => self.connector.tcpip_forward(address, *port),
                    RemoteTarget::Socket(path) => self.connector.streamlocal_forward(path),
                };
                match result {
                    Ok(()) => self.globals.push_back(Some(PendingForward {
                        target,
                        incoming,
                        reply,
                    })),
                    Err(e) => {
                        let _ = reply.send(Err(e.into()));
                    }
                }
            }
            Command::CancelForwardRemote { target } => {
                let request = match target {
                    RemoteTarget::Port { address, port } => {
                        self.remote_listeners.remove(&address, port);
                        ironssh_pdu::GlobalRequestKind::CancelTcpipForward {
                            address_to_bind: address,
                            port_to_bind: port,
                        }
                    }
                    RemoteTarget::Socket(socket_path) => {
                        self.remote_socket_listeners.remove(&socket_path);
                        ironssh_pdu::GlobalRequestKind::CancelStreamlocalForward { socket_path }
                    }
                };
                if let Err(e) = self.connector.global_request(request, false) {
                    self.failure = Some(e.into());
                }
            }
            Command::Open { channel_type, reply } => match self.connector.open_channel(channel_type) {
                Ok(id) => {
                    let (sender, receiver) = mpsc::unbounded();
                    self.opening.insert(id, (reply, sender, receiver));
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
            Command::Keepalive { reply } => {
                // The keepalives wait behind what still goes out, which shows as well that the server is there.
                if core::mem::take(&mut self.has_written) && !self.out.is_empty() {
                    let _ = reply.send(Ok(()));
                    return true;
                }
                let max = self.connector.config().keepalive_count_max;
                let result = if self.keepalives_unanswered >= max {
                    Err(Error::Closed {
                        reason: Some(format!("no answer from the server to {max} keepalives")),
                    })
                } else {
                    self.connector.keepalive().map_err(Into::into)
                };
                match result {
                    Ok(()) => {
                        self.globals.push_back(None);
                        self.keepalives_unanswered += 1;
                        let _ = reply.send(Ok(()));
                    }
                    Err(e) => {
                        self.failure = Some(Error::Closed {
                            reason: Some(e.to_string()),
                        });
                        let _ = reply.send(Err(e));
                    }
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

    /// Waits for a command, if any are to be taken, received bytes, or progress writing the pending output.
    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        commands: Option<&mut mpsc::UnboundedReceiver<Command>>,
        buf: &mut [u8],
    ) -> Poll<Result<Step>> {
        if let Some(commands) = commands
            && let Poll::Ready(command) = commands.poll_next_unpin(cx)
        {
            return Poll::Ready(Ok(Step::Command(command)));
        }
        if self.control < MAX_UNREAD_ANSWERS
            && let Poll::Ready(read) = Pin::new(&mut self.stream).poll_read(cx, buf)
        {
            return Poll::Ready(read.map(Step::Read).map_err(Into::into));
        }
        if !self.out.is_empty() {
            if let Poll::Ready(written) = Pin::new(&mut self.stream).poll_write(cx, &self.out) {
                return Poll::Ready(Ok(match written {
                    Ok(0) => Step::WriteFailed(Error::Closed {
                        reason: Some("the connection closed while writing".to_owned()),
                    }),
                    Ok(n) => {
                        self.out.drain(..n.min(self.out.len()));
                        self.flush_due = true;
                        self.has_written = true;
                        Step::Wrote
                    }
                    Err(e) => Step::WriteFailed(e.into()),
                }));
            }
        } else if self.flush_due
            && let Poll::Ready(flushed) = Pin::new(&mut self.stream).poll_flush(cx)
        {
            self.flush_due = false;
            return Poll::Ready(Ok(match flushed {
                Ok(()) => Step::Wrote,
                Err(e) => Step::WriteFailed(e.into()),
            }));
        }
        Poll::Pending
    }
}

/// The token of a step, and the MIC once the context is complete.
type GssapiToken = (KerberosContext, Vec<u8>, Option<Vec<u8>>);

/// A step of sspi-rs, whose KDC exchanges go through `network`.
async fn portable_step(
    context: Option<KerberosContext>,
    settings: &KerberosSettings,
    server_token: Option<Vec<u8>>,
    mic_data: &[u8],
    network: &dyn AsyncNetworkClient,
) -> core::result::Result<GssapiToken, ConnectorError> {
    let mut context = match context {
        Some(context) => context,
        None => KerberosContext::new(settings)?,
    };
    let token = context.step_async(server_token.as_deref(), network).await?;
    let mic = if context.is_complete() {
        Some(context.get_mic(mic_data)?)
    } else {
        None
    };
    Ok((context, token, mic))
}

/// A step of Windows' SSPI, which blocks: on a thread of its own, as this crate has no runtime to ask for one.
#[cfg(windows)]
async fn system_step(
    context: Option<KerberosContext>,
    settings: &KerberosSettings,
    server_token: Option<Vec<u8>>,
    mic_data: Vec<u8>,
) -> core::result::Result<GssapiToken, ConnectorError> {
    let failed = |reason: String| ConnectorError::Gssapi {
        reason: format!("the thread of the login failed: {reason}"),
    };
    let settings = settings.clone();
    let (sender, receiver) = oneshot::channel();
    std::thread::Builder::new()
        .name("ironssh-sspi".to_owned())
        .spawn(move || {
            let step = || {
                let mut context = match context {
                    Some(context) => context,
                    None => KerberosContext::new(&settings)?,
                };
                let token = context.step(server_token.as_deref())?;
                let mic = if context.is_complete() {
                    Some(context.get_mic(&mic_data)?)
                } else {
                    None
                };
                Ok((context, token, mic))
            };
            // Nobody waits any more when the connection is given up.
            let _ = sender.send(step());
        })
        .map_err(|e| failed(e.to_string()))?;
    receiver.await.map_err(|e| failed(e.to_string()))?
}

/// Answers a `gssapi-with-mic` step with the Kerberos context, whose KDC exchanges go through `network`. A
/// failing context abandons the method.
async fn gssapi_step(
    connector: &mut ClientConnector,
    context: &mut Option<KerberosContext>,
    settings: Option<&KerberosSettings>,
    server_token: Option<Vec<u8>>,
    network: &dyn AsyncNetworkClient,
    error: &mut Option<String>,
) -> Result<()> {
    let Some(settings) = settings else {
        *error = Some("no Kerberos settings in the configuration".to_owned());
        return Ok(connector.gssapi_failed()?);
    };
    let current = context.take();
    let mic_data = connector.gssapi_mic_data()?;
    let step = match settings.checked_backend() {
        #[cfg(windows)]
        Ok(SspiBackend::System) => system_step(current, settings, server_token, mic_data).await,
        Ok(_) => portable_step(current, settings, server_token, &mic_data, network).await,
        Err(e) => Err(e),
    };
    match step {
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

/// Connects over `stream` (a TCP socket, a browser WebSocket to Devolutions Gateway's `/jet/fwd/tcp`, ...):
/// runs the key exchange and authenticates, then returns the client and the [`Connection`] to run.
///
/// `network` carries Kerberos's KDC exchanges for `gssapi-with-mic` (a KDC proxy over HTTP: `fetch` in a
/// browser); give [`NoNetwork`](crate::NoNetwork) without Kerberos. Keys held by an agent are not supported
/// here: give private keys or a password.
pub async fn connect<S>(stream: S, config: Config, network: &dyn AsyncNetworkClient) -> Result<(Client, Connection<S>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut config = config;
    let kerberos_settings = config.kerberos.clone();
    // The window follows what the application reads (`Command::Consumed`).
    config.auto_window_adjust = false;
    let connector = ClientConnector::new(config)?;
    let host_keys = SharedHostKeys::default();
    let mut driver = Driver {
        host_keys: std::sync::Arc::clone(&host_keys),
        stream,
        out: Vec::new(),
        control: 0,
        flush_due: false,
        connector,
        opening: HashMap::new(),
        channels: HashMap::new(),
        writes: HashMap::new(),
        failure: None,
        gssapi_request: None,
        sign_request: false,
        question: None,
        globals: VecDeque::new(),
        keepalives_unanswered: 0,
        has_written: false,
        remote_listeners: RemoteForwards::default(),
        remote_socket_listeners: HashMap::new(),
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut banners = Vec::new();
    let mut kerberos = None;
    let mut gssapi_error = None;
    let result: Result<()> = async {
        loop {
            driver.flush().await?;
            if driver.dispatch(&mut banners) {
                return Ok(());
            }
            if let Some(server_token) = driver.gssapi_request.take() {
                gssapi_step(
                    &mut driver.connector,
                    &mut kerberos,
                    kerberos_settings.as_ref(),
                    server_token,
                    network,
                    &mut gssapi_error,
                )
                .await?;
                continue;
            }
            if core::mem::take(&mut driver.sign_request) {
                // No agent: try the next key or method.
                driver.connector.sign_failed()?;
                continue;
            }
            match driver.question.take() {
                Some(Event::HostKeyReceived { .. }) => return Err(driver.connector.reject_host_key().into()),
                Some(Event::PasswordRequest { .. }) => {
                    driver.connector.provide_password(None)?;
                    continue;
                }
                Some(Event::PromptRequest { .. }) => {
                    driver.connector.answer_prompts(None)?;
                    continue;
                }
                _ => {}
            }
            let n = driver.stream.read(&mut buf).await?;
            driver.received(buf.get(..n).unwrap_or_default())?;
        }
    }
    .await;
    if let Err(e) = result {
        // When authentication failed after the Kerberos context did, the context's error says more.
        return Err(match (e, gssapi_error) {
            (Error::Connector(e @ ConnectorError::AuthenticationFailed { .. }), Some(reason)) => {
                Error::Connector(ConnectorError::Gssapi {
                    reason: format!("{reason} ({e})"),
                })
            }
            (e, _) => e,
        });
    }
    let connector = &driver.connector;
    let (Some(server_identification), Some(host_key), Some(negotiated)) = (
        connector.server_identification(),
        connector.host_key(),
        connector.negotiated(),
    ) else {
        return Err(Error::closed());
    };
    let info = ConnectionInfo {
        server_identification: server_identification.to_owned(),
        host_key_type: host_key.key_type(),
        host_key_fingerprint_sha256: host_key.fingerprint_sha256(),
        negotiated: negotiated.clone(),
        is_delegated: kerberos.as_ref().is_some_and(KerberosContext::is_delegated),
    };
    let (commands, receiver) = mpsc::unbounded();
    let client = Client {
        commands,
        info,
        banners,
        host_keys,
    };
    Ok((
        client,
        Connection {
            driver,
            commands: receiver,
        },
    ))
}

/// Returns once the end of a connection stalled, or took too long. `moved` tells whether anything happened.
async fn give_up<F, T>(mut sleep: F, moved: &AtomicBool)
where
    F: FnMut(Duration) -> T,
    T: Future<Output = ()>,
{
    let mut idle = 0;
    for _ in 0..LONGEST_TICKS {
        sleep(TICK).await;
        idle = if moved.swap(false, Ordering::Relaxed) {
            0
        } else {
            idle + 1
        };
        if idle >= IDLE_TICKS {
            return;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Connection<S> {
    /// Runs the session until the connection ends: `Ok` when every handle is gone or after
    /// [`Client::disconnect`], the reason otherwise. Pending calls then fail with [`Error::Closed`].
    ///
    /// Without a timer, the end drops what still waits for a window of the server, which may never open: see
    /// [`run_with_timer`](Self::run_with_timer).
    pub async fn run(self) -> Result<()> {
        self.drive(None::<fn(Duration) -> core::future::Ready<()>>).await
    }

    /// The same as [`run`](Self::run) with a timer, `tokio::time::sleep` for example: the end then also waits for the windows
    /// of the server, so that everything written goes out. It leaves a server that does nothing for five seconds, and a slow
    /// one after two minutes.
    pub async fn run_with_timer<F, T>(self, sleep: F) -> Result<()>
    where
        F: FnMut(Duration) -> T,
        T: Future<Output = ()>,
    {
        self.drive(Some(sleep)).await
    }

    async fn drive<F, T>(self, sleep: Option<F>) -> Result<()>
    where
        F: FnMut(Duration) -> T,
        T: Future<Output = ()>,
    {
        let Self {
            mut driver,
            mut commands,
        } = self;
        let mut buf = vec![0u8; 64 * 1024];
        let mut ignored_banners = Vec::new();
        let result = loop {
            driver.dispatch(&mut ignored_banners);
            driver.release_writes();
            // After the events: handling them may send something, such as the close of an abandoned channel.
            driver.collect_output();
            if let Some(e) = driver.failure.take() {
                break Err(e);
            }
            match poll_fn(|cx| driver.poll_step(cx, Some(&mut commands), &mut buf)).await {
                Ok(Step::Command(command)) => {
                    if !command.is_some_and(|command| driver.command(command)) {
                        // Disconnected by the client, or every handle is gone.
                        let moved = AtomicBool::new(false);
                        let leaving = driver.leave(sleep.is_some(), &moved);
                        match sleep {
                            Some(sleep) => {
                                futures_util::future::select(pin!(leaving), pin!(give_up(sleep, &moved))).await;
                            }
                            None => leaving.await,
                        }
                        break Ok(());
                    }
                }
                Ok(Step::Read(n)) => {
                    // The server is there, however many answers it still owes.
                    driver.keepalives_unanswered = 0;
                    if let Err(e) = driver.received(buf.get(..n).unwrap_or_default()) {
                        break Err(e);
                    }
                }
                Ok(Step::Wrote) => {}
                Ok(Step::WriteFailed(e)) => break Err(driver.read_rest(e).await),
                Err(e) => break Err(e),
            }
        };
        // What arrived before the end, such as the last output with a disconnect right behind it.
        driver.dispatch(&mut ignored_banners);
        let reason = match &result {
            Ok(()) => "disconnected by the client".to_owned(),
            Err(e) => e.to_string(),
        };
        // Fail whatever is still waiting.
        for (_, (reply, ..)) in driver.opening.drain() {
            let _ = reply.send(Err(Error::Closed {
                reason: Some(reason.clone()),
            }));
        }
        driver.channels.clear();
        if let Ok(mut state) = driver.host_keys.lock() {
            state.ended = true;
            state.waiters.clear();
        }
        driver.release_writes();
        commands.close();
        while let Ok(command) = commands.try_recv() {
            drop(command);
        }
        result
    }
}
