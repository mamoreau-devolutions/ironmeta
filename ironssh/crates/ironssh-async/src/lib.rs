#![doc = include_str!("../README.md")]

mod driver;
mod error;
mod sftp;

use std::collections::VecDeque;

use futures_channel::{mpsc, oneshot};
use futures_util::StreamExt as _;
use ironssh_connector::sspi::{self, NetworkRequest};
use ironssh_pdu::{ChannelRequestKind, ChannelType};
pub use ironssh_pdu::{PtyRequest, TerminalModes};

pub use driver::{Connection, connect};
pub use error::{Error, Result};
pub use ironssh_connector::{
    AsyncNetworkClient, AuthMethodKind, ChannelId, Config, ConnectorError, Credentials, CurrentUser, HostKey,
    HostKeyPolicy, KerberosSettings, LocalBoxFuture, NegotiatedAlgorithms, SspiBackend, UserKey,
};
pub use ironssh_sftp::{FileAttributes, NameEntry, OpenFlags, SftpPath, StatusCode};
pub use sftp::{SftpClient, SftpFile};

use crate::driver::{Command, Events};

/// An [`AsyncNetworkClient`] for logins that never reach a KDC (password, public key): any request fails.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNetwork;

impl AsyncNetworkClient for NoNetwork {
    fn send<'a>(&'a self, _request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        Box::pin(core::future::ready(Err(sspi::Error::new(
            sspi::ErrorKind::NoAuthenticatingAuthority,
            "no KDC is reachable: give a KDC proxy for Kerberos",
        ))))
    }
}

/// Something that happened on a channel.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChannelEvent {
    /// Standard output.
    Data(Vec<u8>),
    /// Extended data; `data_type` 1 is standard error.
    ExtendedData {
        data_type: u32,
        data: Vec<u8>,
    },
    Eof,
    /// The answer to a request sent with `want_reply`.
    RequestResult {
        success: bool,
    },
    ExitStatus(u32),
    ExitSignal {
        signal: String,
        core_dumped: bool,
        message: String,
    },
    /// The channel is closed; no event follows.
    Closed,
}

/// What [`Client::exec`] collects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// `None` when the server sent no exit status (such as when the command was killed by a signal).
    pub exit_status: Option<u32>,
    pub exit_signal: Option<String>,
}

/// Information about the connection, fixed once authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub server_identification: String,
    pub host_key_type: &'static str,
    pub host_key_fingerprint_sha256: Vec<u8>,
    pub negotiated: NegotiatedAlgorithms,
    /// Whether the server got what it needs to act as the user (`KerberosSettings::delegate`), which a login
    /// succeeds without.
    pub is_delegated: bool,
}

/// An authenticated SSH connection, from [`connect`]. Clones are handles to the same connection, which works
/// while its [`Connection`] runs and ends when the last handle and channel are dropped, or on
/// [`disconnect`](Self::disconnect).
#[derive(Debug, Clone)]
pub struct Client {
    commands: mpsc::UnboundedSender<Command>,
    info: ConnectionInfo,
    banners: Vec<String>,
    host_keys: driver::SharedHostKeys,
}

async fn call<T>(
    commands: &mpsc::UnboundedSender<Command>,
    command: impl FnOnce(oneshot::Sender<Result<T>>) -> Command,
) -> Result<T> {
    let (reply, response) = oneshot::channel();
    commands.unbounded_send(command(reply)).map_err(|_| Error::closed())?;
    response.await.map_err(|_| Error::closed())?
}

/// Runs a command whose reply `make` turns into a value to drop, even when this future is dropped with the
/// reply on its way.
async fn claim<T, R>(
    commands: &mpsc::UnboundedSender<Command>,
    command: impl FnOnce(oneshot::Sender<Result<T>>) -> Command,
    make: impl FnOnce(T) -> R,
) -> Result<R> {
    let (reply, response) = oneshot::channel();
    commands.unbounded_send(command(reply)).map_err(|_| Error::closed())?;
    let mut unclaimed = Unclaimed {
        response,
        make: Some(make),
    };
    let value = (&mut unclaimed.response).await.map_err(|_| Error::closed())??;
    let make = unclaimed.make.take().ok_or_else(Error::closed)?;
    Ok(make(value))
}

/// A reply that may come after the call waiting for it was dropped: what it holds is then made and dropped.
struct Unclaimed<T, R, F: FnOnce(T) -> R> {
    response: oneshot::Receiver<Result<T>>,
    make: Option<F>,
}

impl<T, R, F: FnOnce(T) -> R> Drop for Unclaimed<T, R, F> {
    fn drop(&mut self) {
        // From here on the driver's reply fails, and it cleans up itself.
        self.response.close();
        if let Some(make) = self.make.take()
            && let Ok(Some(Ok(value))) = self.response.try_recv()
        {
            drop(make(value));
        }
    }
}

impl Client {
    pub fn info(&self) -> &ConnectionInfo {
        &self.info
    }

    /// Banners the server sent during authentication.
    pub fn banners(&self) -> &[String] {
        &self.banners
    }

    /// With [`Config::update_host_keys`]: every host key the server holds (`hostkeys-00@openssh.com`), each
    /// proven, as plain key blobs, once the server has sent them. Record them for the host, in place of the
    /// ones known before.
    pub fn host_keys(&self) -> Option<Vec<Vec<u8>>> {
        self.host_keys.lock().ok().and_then(|state| state.keys.clone())
    }

    /// Waits for [`host_keys`](Self::host_keys): `None` if the connection ends first (a server that never
    /// sends them keeps this waiting while the connection lasts).
    pub async fn wait_host_keys(&self) -> Option<Vec<Vec<u8>>> {
        let waiter = {
            let mut state = self.host_keys.lock().ok()?;
            if let Some(keys) = &state.keys {
                return Some(keys.clone());
            }
            if state.ended {
                return None;
            }
            let (sender, receiver) = oneshot::channel();
            state.waiters.push(sender);
            receiver
        };
        waiter.await.ok()
    }

    /// Opens a session channel.
    pub async fn open_session(&self) -> Result<Channel> {
        self.open_channel(ChannelType::Session).await
    }

    /// Opens a `direct-tcpip` channel: the server connects to `host:port` and the channel carries that
    /// connection. `originator` is the forwarded client's address and port, for the server's logs.
    pub async fn open_direct_tcpip(&self, host: &str, port: u16, originator: (&str, u16)) -> Result<Channel> {
        self.open_channel(ChannelType::DirectTcpip {
            host_to_connect: host.to_owned(),
            port_to_connect: u32::from(port),
            originator_address: originator.0.to_owned(),
            originator_port: u32::from(originator.1),
        })
        .await
    }

    /// Opens a `direct-streamlocal@openssh.com` channel: the server connects to its Unix socket
    /// `socket_path` and the channel carries that connection.
    pub async fn open_direct_streamlocal(&self, socket_path: &str) -> Result<Channel> {
        self.open_channel(ChannelType::DirectStreamlocal {
            socket_path: socket_path.to_owned(),
        })
        .await
    }

    /// Remote port forwarding (`tcpip-forward`): the server listens on `address:port` (port 0 lets it choose)
    /// and each connection to it comes from [`RemoteListener::accept`]. Fails with [`Error::RequestRefused`]
    /// if the server refuses; dropping the listener cancels the forwarding.
    pub async fn forward_remote(&self, address: &str, port: u32) -> Result<RemoteListener> {
        self.listen(driver::RemoteTarget::Port {
            address: address.to_owned(),
            port,
        })
        .await
    }

    /// Remote forwarding of a Unix socket on the server (`streamlocal-forward@openssh.com`), like
    /// [`forward_remote`](Self::forward_remote).
    pub async fn forward_remote_socket(&self, socket_path: &str) -> Result<RemoteListener> {
        self.listen(driver::RemoteTarget::Socket(socket_path.to_owned())).await
    }

    async fn listen(&self, target: driver::RemoteTarget) -> Result<RemoteListener> {
        let (incoming, receiver) = mpsc::unbounded();
        let requested = target.clone();
        let command = |reply| Command::ForwardRemote {
            target: requested,
            incoming,
            reply,
        };
        let listener = |port| {
            let target = match target {
                driver::RemoteTarget::Port { address, .. } => driver::RemoteTarget::Port { address, port },
                socket => socket,
            };
            RemoteListener {
                canceller: RemoteCanceller {
                    target: std::sync::Arc::new(std::sync::Mutex::new(Some(target))),
                    commands: self.commands.clone(),
                },
                port,
                incoming: receiver,
                commands: self.commands.clone(),
            }
        };
        claim(&self.commands, command, listener).await
    }

    async fn open_channel(&self, channel_type: ChannelType) -> Result<Channel> {
        let channel = |(id, events)| Channel {
            id,
            commands: self.commands.clone(),
            events,
            buffered: VecDeque::new(),
            closed: false,
            unanswered: 0,
        };
        claim(&self.commands, |reply| Command::Open { channel_type, reply }, channel).await
    }

    /// Starts an SFTP session on a new channel.
    pub async fn sftp(&self) -> Result<SftpClient> {
        SftpClient::start(self.open_session().await?).await
    }

    /// Runs `command` on a new session channel and collects its output.
    pub async fn exec(&self, command: &str) -> Result<ExecOutput> {
        let mut channel = self.open_session().await?;
        channel.exec(command).await?;
        channel.collect().await
    }

    /// Sends a keepalive (a global request the server must answer). After `keepalive_count_max` unanswered
    /// ones, the connection ends. Call it from the caller's timer: this crate keeps none.
    pub async fn keepalive(&self) -> Result<()> {
        call(&self.commands, |reply| Command::Keepalive { reply }).await
    }

    /// Starts a key exchange.
    pub async fn rekey(&self) -> Result<()> {
        call(&self.commands, |reply| Command::Rekey { reply }).await
    }

    /// Sends `SSH_MSG_DISCONNECT` and closes the connection, without waiting for the end. What was written goes out before. What
    /// still waits for a window of the server does only with [`Connection::run_with_timer`]; without it, read a channel until
    /// its end to know that the server took it all.
    pub async fn disconnect(self) -> Result<()> {
        call(&self.commands, |reply| Command::Disconnect { reply }).await
    }
}

/// A channel. Its events come in order from [`next_event`](Self::next_event).
///
/// Data is credited back to the server's window as `next_event` hands it out. Writes return once the data is
/// queued, and wait while more than 256 KiB is queued for lack of window.
#[derive(Debug)]
pub struct Channel {
    id: ChannelId,
    commands: mpsc::UnboundedSender<Command>,
    events: Events,
    /// Events read while waiting for a request result.
    buffered: VecDeque<ChannelEvent>,
    closed: bool,
    /// Requests whose answer is still to come, those of dropped `request` calls included.
    unanswered: usize,
}

impl Channel {
    pub fn id(&self) -> ChannelId {
        self.id
    }

    /// The next event, or `None` once the channel is closed.
    pub async fn next_event(&mut self) -> Option<ChannelEvent> {
        let event = if let Some(event) = self.buffered.pop_front() {
            Some(event)
        } else if self.closed {
            None
        } else {
            let event = self.events.next().await;
            if matches!(event, Some(ChannelEvent::Closed) | None) {
                self.closed = true;
            }
            event
        };
        if matches!(event, Some(ChannelEvent::RequestResult { .. })) {
            self.unanswered = self.unanswered.saturating_sub(1);
        }
        if let Some(ChannelEvent::Data(data) | ChannelEvent::ExtendedData { data, .. }) = &event {
            let _ = self.commands.unbounded_send(Command::Consumed {
                id: self.id,
                len: data.len(),
            });
        }
        event
    }

    /// Sends a channel request; with `want_reply`, waits for the answer and returns whether it succeeded.
    pub async fn request(&mut self, request: ChannelRequestKind, want_reply: bool) -> Result<bool> {
        let id = self.id;
        // Counted before the first wait: a call dropped there is still answered.
        self.unanswered += usize::from(want_reply);
        let sent = call(&self.commands, |reply| Command::Request {
            id,
            request,
            want_reply,
            reply,
        })
        .await;
        if let Err(e) = sent {
            self.unanswered -= usize::from(want_reply);
            return Err(e);
        }
        if !want_reply {
            return Ok(true);
        }
        loop {
            if self.closed {
                return Err(Error::closed());
            }
            match self.events.next().await {
                Some(ChannelEvent::RequestResult { success }) => {
                    self.unanswered = self.unanswered.saturating_sub(1);
                    // Answers come in order: those before ours are to requests whose caller gave up.
                    if self.unanswered == 0 {
                        return Ok(success);
                    }
                }
                Some(event) => {
                    if event == ChannelEvent::Closed {
                        self.closed = true;
                    }
                    self.buffered.push_back(event);
                }
                None => {
                    self.closed = true;
                    return Err(Error::closed());
                }
            }
        }
    }

    /// Sends a request with `want_reply` and fails with [`Error::RequestRefused`] if the server refuses.
    async fn require(&mut self, request: ChannelRequestKind) -> Result<()> {
        if self.request(request, true).await? {
            Ok(())
        } else {
            Err(Error::RequestRefused)
        }
    }

    /// Starts `command` (`exec`); fails if the server refuses it.
    pub async fn exec(&mut self, command: &str) -> Result<()> {
        self.require(ChannelRequestKind::Exec {
            command: command.to_owned(),
        })
        .await
    }

    /// Asks for a pseudo-terminal (`pty-req`) of `width` columns and `height` rows, with the `TERM` value
    /// `term` and no terminal modes. Call before [`shell`](Self::shell) or [`exec`](Self::exec).
    pub async fn request_pty(&mut self, term: &str, width: u32, height: u32) -> Result<()> {
        self.request_pty_with(PtyRequest {
            term: term.to_owned(),
            width_chars: width,
            height_rows: height,
            ..PtyRequest::default()
        })
        .await
    }

    /// [`request_pty`](Self::request_pty) with everything there is to say, such as the terminal modes.
    pub async fn request_pty_with(&mut self, request: PtyRequest) -> Result<()> {
        self.require(ChannelRequestKind::Pty(request)).await
    }

    /// Sends a break of `length` to the terminal of the session ([RFC 4335]), as to a serial console. The server may use
    /// another length; `Ok(false)` when it cannot send one.
    ///
    /// [RFC 4335]: https://www.rfc-editor.org/rfc/rfc4335
    pub async fn send_break(&mut self, length: core::time::Duration) -> Result<bool> {
        let millis = u32::try_from(length.as_millis()).unwrap_or(u32::MAX);
        self.request(
            ChannelRequestKind::Other {
                name: "break".to_owned(),
                data: millis.to_be_bytes().to_vec(),
            },
            true,
        )
        .await
    }

    /// Starts the user's default shell.
    pub async fn shell(&mut self) -> Result<()> {
        self.require(ChannelRequestKind::Shell).await
    }

    /// Starts a subsystem, such as `sftp`.
    pub async fn subsystem(&mut self, name: &str) -> Result<()> {
        self.require(ChannelRequestKind::Subsystem { name: name.to_owned() })
            .await
    }

    /// Sets an environment variable for the command or shell to come; a refusal is `Ok(false)`.
    pub async fn env(&mut self, name: &str, value: &str) -> Result<bool> {
        self.request(
            ChannelRequestKind::Env {
                name: name.to_owned(),
                value: value.to_owned(),
            },
            true,
        )
        .await
    }

    /// Tells the server the terminal's new size (`window-change`, no reply).
    pub async fn window_change(&mut self, width: u32, height: u32) -> Result<()> {
        self.request(
            ChannelRequestKind::WindowChange {
                width_chars: width,
                height_rows: height,
                width_pixels: 0,
                height_pixels: 0,
            },
            false,
        )
        .await
        .map(drop)
    }

    /// Sends a signal (such as `INT`, without the `SIG` prefix) to the remote process.
    pub async fn signal(&mut self, name: &str) -> Result<()> {
        self.request(
            ChannelRequestKind::Signal {
                signal_name: name.to_owned(),
            },
            false,
        )
        .await
        .map(drop)
    }

    /// Queues data for the server; this waits while too much is queued.
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        let id = self.id;
        let data = data.to_vec();
        call(&self.commands, |reply| Command::Data { id, data, reply }).await
    }

    /// Sends EOF after the queued data.
    pub async fn eof(&self) -> Result<()> {
        let id = self.id;
        call(&self.commands, |reply| Command::Eof { id, reply }).await
    }

    /// Closes the channel; [`ChannelEvent::Closed`] follows.
    pub async fn close(&self) -> Result<()> {
        let id = self.id;
        call(&self.commands, |reply| Command::Close { id, reply }).await
    }

    /// A handle that writes to the channel while another task waits for its events (a terminal's input and
    /// output).
    pub fn writer(&self) -> ChannelWriter {
        ChannelWriter {
            id: self.id,
            commands: self.commands.clone(),
        }
    }

    /// Reads events until the channel closes and collects the output and exit status.
    pub async fn collect(&mut self) -> Result<ExecOutput> {
        let mut output = ExecOutput::default();
        while let Some(event) = self.next_event().await {
            match event {
                ChannelEvent::Data(data) => output.stdout.extend_from_slice(&data),
                ChannelEvent::ExtendedData { data_type: 1, data } => output.stderr.extend_from_slice(&data),
                ChannelEvent::ExitStatus(status) => output.exit_status = Some(status),
                ChannelEvent::ExitSignal { signal, .. } => output.exit_signal = Some(signal),
                ChannelEvent::Closed => return Ok(output),
                _ => {}
            }
        }
        Err(Error::closed())
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        if !self.closed {
            let (reply, _) = oneshot::channel();
            let _ = self.commands.unbounded_send(Command::Close { id: self.id, reply });
        }
    }
}

/// What the server listens on for this client (remote forwarding), from [`Client::forward_remote`] or
/// [`Client::forward_remote_socket`]. Dropping it cancels the forwarding.
#[derive(Debug)]
pub struct RemoteListener {
    canceller: RemoteCanceller,
    port: u32,
    incoming: mpsc::UnboundedReceiver<driver::Incoming>,
    commands: mpsc::UnboundedSender<Command>,
}

impl RemoteListener {
    /// The port the server listens on (0 for a socket).
    pub fn port(&self) -> u32 {
        self.port
    }

    /// A handle that cancels the forwarding from elsewhere, such as while [`accept`](Self::accept) waits
    /// (which then returns `None`).
    pub fn canceller(&self) -> RemoteCanceller {
        self.canceller.clone()
    }

    /// The next forwarded connection, as an open channel and the address and port of the peer that connected
    /// to the server (empty and 0 for a socket); `None` once the connection to the server is gone.
    pub async fn accept(&mut self) -> Option<(Channel, (String, u32))> {
        let incoming = self.incoming.next().await?;
        Some(self.channel(incoming))
    }

    fn channel(&self, incoming: driver::Incoming) -> (Channel, (String, u32)) {
        (
            Channel {
                id: incoming.id,
                commands: self.commands.clone(),
                events: incoming.events,
                buffered: VecDeque::new(),
                closed: false,
                unanswered: 0,
            },
            incoming.originator,
        )
    }
}

impl Drop for RemoteListener {
    fn drop(&mut self) {
        self.canceller.cancel();
        // The connections nobody accepted: dropping their channel closes it.
        self.incoming.close();
        while let Ok(incoming) = self.incoming.try_recv() {
            drop(self.channel(incoming));
        }
    }
}

/// Cancels the forwarding of a [`RemoteListener`], from [`RemoteListener::canceller`]. Clones share it.
#[derive(Debug, Clone)]
pub struct RemoteCanceller {
    target: std::sync::Arc<std::sync::Mutex<Option<driver::RemoteTarget>>>,
    commands: mpsc::UnboundedSender<Command>,
}

impl RemoteCanceller {
    /// Asks the server to stop listening; connections already accepted stay. Later calls do nothing.
    pub fn cancel(&self) {
        let target = self.target.lock().ok().and_then(|mut target| target.take());
        if let Some(target) = target {
            let _ = self.commands.unbounded_send(Command::CancelForwardRemote { target });
        }
    }
}

/// Writes to a [`Channel`] from elsewhere than its reader, from [`Channel::writer`]. Clones share the channel.
/// Once the channel is closed, calls fail.
#[derive(Debug, Clone)]
pub struct ChannelWriter {
    id: ChannelId,
    commands: mpsc::UnboundedSender<Command>,
}

impl ChannelWriter {
    /// Queues data for the server; this waits while too much is queued.
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        let id = self.id;
        let data = data.to_vec();
        call(&self.commands, |reply| Command::Data { id, data, reply }).await
    }

    /// Sends EOF after the queued data.
    pub async fn eof(&self) -> Result<()> {
        let id = self.id;
        call(&self.commands, |reply| Command::Eof { id, reply }).await
    }

    /// Closes the channel.
    pub async fn close(&self) -> Result<()> {
        let id = self.id;
        call(&self.commands, |reply| Command::Close { id, reply }).await
    }

    /// Sends a request without waiting for an answer.
    async fn notify(&self, request: ChannelRequestKind) -> Result<()> {
        let id = self.id;
        call(&self.commands, |reply| Command::Request {
            id,
            request,
            want_reply: false,
            reply,
        })
        .await
    }

    /// Tells the server the terminal's new size (`window-change`).
    pub async fn window_change(&self, width: u32, height: u32) -> Result<()> {
        self.notify(ChannelRequestKind::WindowChange {
            width_chars: width,
            height_rows: height,
            width_pixels: 0,
            height_pixels: 0,
        })
        .await
    }

    /// Sends a signal (such as `INT`) to the remote process.
    pub async fn signal(&self, name: &str) -> Result<()> {
        self.notify(ChannelRequestKind::Signal {
            signal_name: name.to_owned(),
        })
        .await
    }
}
