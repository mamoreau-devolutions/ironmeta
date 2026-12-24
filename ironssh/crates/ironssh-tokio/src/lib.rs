#![doc = include_str!("../README.md")]

mod accept;
mod agent;
mod config_file;
mod driver;
mod error;
mod kdc_proxy;
mod login;
mod outbound_proxy;
#[cfg(windows)]
mod pageant;
#[cfg(any(windows, unix))]
mod pkcs11;
pub mod proxy;
mod scp;
mod sftp;
mod signer;
mod socks;
mod stream;
mod tcp;
#[cfg(windows)]
mod windows_keys;
mod x11;

use std::collections::VecDeque;

#[cfg(windows)]
pub use agent::WINDOWS_AGENT_PIPE;
pub use agent::{Agent, AgentIdentity};
pub use config_file::{expand_home, load_ssh_config, local_user};
pub use error::{TokioError, TokioResult};
pub use ironssh_connector::{
    AlgorithmKind, Algorithms, AuthMethodKind, ChannelId, Config, ConnectorError, Credentials, CurrentUser, HostConfig,
    HostKey, HostKeyPolicy, KerberosSettings, KeyFileFormat, KnownAlgorithm, KnownHostStatus, KnownHosts, MatchContext,
    NegotiatedAlgorithms, Prompt, PublicKeyFormat, SshConfig, SshConfigWarning, SspiBackend, UserCertificateOptions,
    UserKey, UserKeyKind, Zeroizing, host_name,
};
pub use login::{ConnectOptions, HostKeyQuestion, PromptQuestion};
use std::net::SocketAddr;

pub use ironssh_connector::{MIT_MAGIC_COOKIE, X11Cookie};
use ironssh_pdu::{ChannelRequestKind, ChannelType};
pub use ironssh_pdu::{PtyRequest, TerminalModes};
pub use ironssh_sftp::extensions::{Limits, StatVfs};
pub use ironssh_sftp::{FileAttributes, NameEntry, OpenFlags, SftpPath, StatusCode};
pub use outbound_proxy::{CommandStream, OutboundProxy, OutboundProxyKind, ProxiedStream, ProxyCommand};
#[cfg(any(windows, unix))]
pub use pkcs11::Pkcs11Keys;
pub use scp::{ScpEntry, ScpOptions, ScpReceiver, ScpSender, ScpTimes};
pub use sftp::{SftpClient, SftpFile};
pub use signer::Signer;
pub use stream::ChannelStream;
pub use tcp::AddressOrder;
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::{mpsc, oneshot, watch};
#[cfg(windows)]
pub use windows_keys::WindowsKeys;
pub use x11::X11Display;

use crate::driver::Command;
use crate::login::LoginTimer;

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

/// X11 forwarding set up by [`Client::forward_x11`]: the fake cookie sessions send to the server, and the
/// task joining X11 channels to the display.
#[derive(Debug)]
pub struct X11Forwarding {
    fake: X11Cookie,
    screen: u32,
    task: tokio::task::JoinHandle<()>,
}

impl X11Forwarding {
    /// Stops joining new X11 channels to the display (those open stay).
    pub fn abort(&self) {
        self.task.abort();
    }
}

/// An authenticated SSH connection. Cloning gives another handle to the same connection; it closes when the
/// last handle and channel are dropped, or on [`disconnect`](Self::disconnect).
#[derive(Debug, Clone)]
pub struct Client {
    commands: mpsc::UnboundedSender<Command>,
    info: ConnectionInfo,
    banners: Vec<String>,
    host_keys: watch::Receiver<Option<Vec<Vec<u8>>>>,
}

impl Client {
    /// Connects over TCP, runs the key exchange and authenticates, within [`ConnectOptions::DEFAULT_TIMEOUT`].
    pub async fn connect(addr: impl ToSocketAddrs, config: Config) -> TokioResult<Self> {
        Self::connect_with(addr, ConnectOptions::new(config)).await
    }

    /// Connects over TCP, runs the key exchange and authenticates, asking the application on the way, and within
    /// [`ConnectOptions::timeout`].
    pub async fn connect_with(addr: impl ToSocketAddrs, options: ConnectOptions) -> TokioResult<Self> {
        let timer = options.start_timer();
        let (order, keepalive) = (options.address_order, options.tcp_keepalive);
        let stream = timer
            .run(async { Ok(tcp::connect(addr, order, keepalive).await?) })
            .await?;
        Self::start(stream, options, timer).await
    }

    /// [`connect_with`](Self::connect_with) over an established stream.
    pub async fn connect_stream_with<S>(stream: S, options: ConnectOptions) -> TokioResult<Self>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let timer = options.start_timer();
        Self::start(stream, options, timer).await
    }

    /// Like [`connect`](Self::connect), with the keys of an SSH `agent` tried for `publickey` after
    /// [`Credentials::private_keys`] (list [`AuthMethodKind::PublicKey`] in the configuration).
    pub async fn connect_with_agent(addr: impl ToSocketAddrs, config: Config, agent: Agent) -> TokioResult<Self> {
        Self::connect_with(addr, ConnectOptions::new(config).agent(agent)).await
    }

    /// [`connect`](Self::connect) over an established stream.
    pub async fn connect_stream<S>(stream: S, config: Config) -> TokioResult<Self>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        Self::connect_stream_with(stream, ConnectOptions::new(config)).await
    }

    /// [`connect_stream`](Self::connect_stream) with an SSH agent, as for
    /// [`connect_with_agent`](Self::connect_with_agent).
    pub async fn connect_stream_with_agent<S>(stream: S, config: Config, agent: Agent) -> TokioResult<Self>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        Self::connect_stream_with(stream, ConnectOptions::new(config).agent(agent)).await
    }

    async fn start<S>(stream: S, mut options: ConnectOptions, mut timer: LoginTimer) -> TokioResult<Self>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        options.list_agent_keys(&mut timer).await?;
        let (commands, receiver) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (host_keys_tx, host_keys) = watch::channel(None);
        tokio::spawn(driver::run(stream, options, timer, receiver, ready_tx, host_keys_tx));
        let (info, banners) = ready_rx.await.map_err(|_| TokioError::closed())??;
        Ok(Self {
            commands,
            info,
            banners,
            host_keys,
        })
    }

    pub fn info(&self) -> &ConnectionInfo {
        &self.info
    }

    /// Banners the server sent during authentication.
    pub fn banners(&self) -> &[String] {
        &self.banners
    }

    /// With [`Config::update_host_keys`]: every host key the server holds, each proven, as plain key blobs,
    /// once the server listed them (OpenSSH servers do right after the login); see
    /// [`Event::HostKeys`](ironssh_connector::Event::HostKeys). Record them for the host, in place of the
    /// keys known for it, to follow the server's key rotation (`KnownHosts::line` builds the lines).
    pub fn host_keys(&self) -> Option<Vec<Vec<u8>>> {
        self.host_keys.borrow().clone()
    }

    /// Waits for [`host_keys`](Self::host_keys): `None` if the connection ends first (a server that never
    /// lists its keys, or a list whose proofs fail, leaves it waiting until then).
    pub async fn wait_host_keys(&self) -> Option<Vec<Vec<u8>>> {
        let mut receiver = self.host_keys.clone();
        receiver
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|keys| keys.clone())
    }

    async fn call<T>(&self, command: impl FnOnce(oneshot::Sender<TokioResult<T>>) -> Command) -> TokioResult<T> {
        let (reply, response) = oneshot::channel();
        self.commands.send(command(reply)).map_err(|_| TokioError::closed())?;
        response.await.map_err(|_| TokioError::closed())?
    }

    /// The next connection to `listener`, or an error once the connection to the server is gone.
    async fn accept_local(&self, listener: &TcpListener) -> TokioResult<(TcpStream, SocketAddr)> {
        tokio::select! {
            accepted = accept::next(|| listener.accept()) => Ok(accepted?),
            () = self.commands.closed() => Err(TokioError::closed()),
        }
    }

    /// Opens a session channel.
    pub async fn open_session(&self) -> TokioResult<Channel> {
        self.open_channel(ChannelType::Session).await
    }

    /// Opens a `direct-tcpip` channel: the server connects to `host:port` and the channel carries that
    /// connection (local port forwarding). `originator` is the forwarded client's address, for the server's
    /// logs. Use [`Channel::into_stream`] for an `AsyncRead + AsyncWrite` over it.
    pub async fn open_direct_tcpip(&self, host: &str, port: u16, originator: SocketAddr) -> TokioResult<Channel> {
        self.open_channel(ChannelType::DirectTcpip {
            host_to_connect: host.to_owned(),
            port_to_connect: u32::from(port),
            originator_address: originator.ip().to_string(),
            originator_port: u32::from(originator.port()),
        })
        .await
    }

    /// Opens a `direct-streamlocal@openssh.com` channel: the server connects to its Unix socket `socket_path`
    /// (a Docker or database socket, say), and the channel carries that connection.
    pub async fn open_direct_streamlocal(&self, socket_path: &str) -> TokioResult<Channel> {
        self.open_channel(ChannelType::DirectStreamlocal {
            socket_path: socket_path.to_owned(),
        })
        .await
    }

    /// Local forwarding to a Unix socket on the server (`ssh -L port:/path/to.sock`): each connection
    /// accepted on `listener` is joined to a new `direct-streamlocal@openssh.com` channel to `socket_path`.
    /// Connections the server refuses are dropped; the task runs until the listener fails or the connection
    /// ends.
    pub fn forward_local_to_socket(
        &self,
        listener: TcpListener,
        socket_path: &str,
    ) -> tokio::task::JoinHandle<TokioResult<()>> {
        let client = self.clone();
        let socket_path = socket_path.to_owned();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = client.accept_local(&listener).await?;
                let (client, socket_path) = (client.clone(), socket_path.clone());
                tokio::spawn(async move {
                    let Ok(channel) = client.open_direct_streamlocal(&socket_path).await else {
                        return;
                    };
                    let mut stream = channel.into_stream();
                    let closed = stream.closed();
                    let _ = stream::join(&mut socket, &mut stream, closed).await;
                });
            }
        })
    }

    /// Connects to the SSH server at `host:port` through this one, as OpenSSH's `ProxyJump` does: the new
    /// connection runs over a `direct-tcpip` channel, end to end encrypted, with its own host key check and
    /// authentication from `config`. It ends when this connection does.
    pub async fn connect_via(&self, host: &str, port: u16, config: Config) -> TokioResult<Client> {
        let channel = self
            .open_direct_tcpip(host, port, SocketAddr::from(([127, 0, 0, 1], 0)))
            .await?;
        Self::connect_stream(channel.into_stream(), config).await
    }

    /// Forwards the connections `listener` accepts to `host:port` through the server, until the connection
    /// to the server ends or the returned task is aborted. Each accepted connection gets its own
    /// `direct-tcpip` channel; one the server refuses is closed.
    pub fn forward_local(
        &self,
        listener: TcpListener,
        host: &str,
        port: u16,
    ) -> tokio::task::JoinHandle<TokioResult<()>> {
        let client = self.clone();
        let host = host.to_owned();
        tokio::spawn(async move {
            loop {
                let (mut socket, peer) = client.accept_local(&listener).await?;
                let (client, host) = (client.clone(), host.clone());
                // Each on its own: a destination slow to answer does not hold the next connections back.
                tokio::spawn(async move {
                    let Ok(channel) = client.open_direct_tcpip(&host, port, peer).await else {
                        return;
                    };
                    let mut stream = channel.into_stream();
                    // Either side's EOF is passed on; the copy ends when both directions are done.
                    let closed = stream.closed();
                    let _ = stream::join(&mut socket, &mut stream, closed).await;
                });
            }
        })
    }

    /// Dynamic port forwarding (`ssh -D`): serves SOCKS5 (`CONNECT`, no authentication) and SOCKS4 / SOCKS4a
    /// clients on `listener`, and joins each to a `direct-tcpip` channel to the destination it names, which the
    /// server connects to. A destination the server refuses gets the protocol's refusal; host names are
    /// passed to the server unresolved. A client that has not said where after 30 seconds is hung up on. The task runs until the listener fails or the connection ends.
    pub fn forward_dynamic(&self, listener: TcpListener) -> tokio::task::JoinHandle<TokioResult<()>> {
        let client = self.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, peer) = client.accept_local(&listener).await?;
                let client = client.clone();
                tokio::spawn(async move {
                    let Ok(request) = socks::accept(&mut socket).await else {
                        return;
                    };
                    let channel = client.open_direct_tcpip(&request.host, request.port, peer).await;
                    if request.reply(&mut socket, channel.is_ok()).await.is_err() {
                        return;
                    }
                    if let Ok(channel) = channel {
                        let mut stream = channel.into_stream();
                        let closed = stream.closed();
                        let _ = stream::join(&mut socket, &mut stream, closed).await;
                    }
                });
            }
        })
    }

    /// Asks the server to listen on `address:port` (port 0 lets it choose) and forward each connection back
    /// as a channel (remote port forwarding). The listener's [`RemoteListener::port`] is the bound port.
    pub async fn forward_remote(&self, address: &str, port: u32) -> TokioResult<RemoteListener> {
        let (incoming, receiver) = mpsc::unbounded_channel();
        let command = |reply| Command::ForwardRemote {
            address: address.to_owned(),
            port,
            incoming,
            reply,
        };
        let listener = |bound| RemoteListener {
            address: address.to_owned(),
            port: bound,
            socket_path: None,
            incoming: receiver,
            commands: self.commands.clone(),
        };
        self.claim(command, listener).await
    }

    /// Remote forwarding of a Unix socket (`streamlocal-forward@openssh.com`, as `ssh -R /path/on/server:...`):
    /// the server listens on its socket `socket_path`, and each connection to it comes from
    /// [`RemoteListener::accept`] (with no peer address). Fails with [`TokioError::RequestRefused`] if the
    /// server refuses; dropping the listener cancels the forwarding.
    pub async fn forward_remote_socket(&self, socket_path: &str) -> TokioResult<RemoteListener> {
        let (incoming, receiver) = mpsc::unbounded_channel();
        let command = |reply| Command::ForwardRemoteSocket {
            socket_path: socket_path.to_owned(),
            incoming,
            reply,
        };
        let listener = |_| RemoteListener {
            address: String::new(),
            port: 0,
            socket_path: Some(socket_path.to_owned()),
            incoming: receiver,
            commands: self.commands.clone(),
        };
        self.claim(command, listener).await
    }

    /// Agent forwarding: each agent connection a program on the server makes, on a session where
    /// [`Channel::request_agent_forwarding`] was sent, is joined to a new connection from `connect` (such as
    /// [`Agent::connect_default`]). Runs until the connection to the server ends or the task is aborted; until
    /// this is called, agent channels are refused.
    ///
    /// The server's programs can then use the agent's keys (not read them) while the session lasts: forward
    /// the agent only to servers trusted with that.
    pub fn forward_agent<F, Fut>(&self, connect: F) -> tokio::task::JoinHandle<()>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = TokioResult<Agent>> + Send + 'static,
    {
        let (incoming, mut receiver) = mpsc::unbounded_channel();
        let _ = self.commands.send(Command::ForwardAgent {
            incoming: Some(incoming),
        });
        let commands = self.commands.clone();
        let connect = std::sync::Arc::new(connect);
        tokio::spawn(async move {
            while let Some(incoming) = receiver.recv().await {
                let channel = Channel {
                    id: incoming.id,
                    commands: commands.clone(),
                    events: incoming.events,
                    buffered: VecDeque::new(),
                    closed: false,
                    unanswered: 0,
                    lost: false,
                };
                let connect = std::sync::Arc::clone(&connect);
                tokio::spawn(async move {
                    // An agent that cannot be reached closes the channel (dropping it).
                    if let Ok(agent) = connect().await {
                        let mut agent = agent.into_stream();
                        let mut stream = channel.into_stream();
                        let closed = stream.closed();
                        let _ = stream::join(&mut agent, &mut stream, closed).await;
                    }
                });
            }
        })
    }

    /// X11 forwarding to the local X server at `display`: each X client on the server, on a session where
    /// [`Channel::request_x11_forwarding`] was sent with the returned [`X11Forwarding`], is joined to a new
    /// connection to the display, its fake cookie replaced with `cookie` (the display's real one, from
    /// `xauth list`; `None` for a server without access control). The real cookie never reaches the server.
    /// Until this is called, X11 channels are refused; abort the task to refuse them again.
    pub fn forward_x11(&self, display: X11Display, cookie: Option<X11Cookie>) -> TokioResult<X11Forwarding> {
        let fake = X11Cookie::random()?;
        let (incoming, mut receiver) = mpsc::unbounded_channel();
        let _ = self.commands.send(Command::ForwardX11 {
            incoming: Some(incoming),
        });
        let commands = self.commands.clone();
        let screen = display.screen;
        let task_fake = fake.clone();
        let task = tokio::spawn(async move {
            let shared = std::sync::Arc::new((display, task_fake, cookie));
            while let Some(incoming) = receiver.recv().await {
                let channel = Channel {
                    id: incoming.id,
                    commands: commands.clone(),
                    events: incoming.events,
                    buffered: VecDeque::new(),
                    closed: false,
                    unanswered: 0,
                    lost: false,
                };
                let shared = std::sync::Arc::clone(&shared);
                tokio::spawn(async move {
                    let (display, fake, real) = &*shared;
                    // A display that cannot be reached, or a client with another cookie, closes the channel.
                    if let Ok(server) = display.connect().await {
                        let stream = channel.into_stream();
                        let closed = stream.closed();
                        let _ = x11::join(stream, server, fake, real.as_ref(), closed).await;
                    }
                });
            }
        });
        Ok(X11Forwarding { fake, screen, task })
    }

    /// Remote port forwarding to a local service: the server listens on `address:port`, and each connection
    /// to it is joined to a new TCP connection to `target` from this machine. Returns the bound port and the
    /// task, which runs until the connection to the server ends or it is aborted.
    pub async fn forward_remote_to(
        &self,
        address: &str,
        port: u32,
        target: String,
    ) -> TokioResult<(u32, tokio::task::JoinHandle<()>)> {
        let mut listener = self.forward_remote(address, port).await?;
        let bound = listener.port();
        let task = tokio::spawn(async move {
            while let Some((channel, _)) = listener.accept().await {
                let target = target.clone();
                tokio::spawn(async move {
                    // A target that refuses the connection closes the channel (dropping it).
                    if let Ok(mut socket) = TcpStream::connect(target).await {
                        let mut stream = channel.into_stream();
                        let closed = stream.closed();
                        let _ = stream::join(&mut socket, &mut stream, closed).await;
                    }
                });
            }
        });
        Ok((bound, task))
    }

    async fn open_channel(&self, channel_type: ChannelType) -> TokioResult<Channel> {
        let channel = |(id, events)| Channel {
            id,
            commands: self.commands.clone(),
            events,
            buffered: VecDeque::new(),
            closed: false,
            unanswered: 0,
            lost: false,
        };
        self.claim(|reply| Command::Open { channel_type, reply }, channel).await
    }

    /// Runs a command whose reply `make` turns into a value to drop, even when this future is dropped with
    /// the reply on its way.
    async fn claim<T, R>(
        &self,
        command: impl FnOnce(oneshot::Sender<TokioResult<T>>) -> Command,
        make: impl FnOnce(T) -> R,
    ) -> TokioResult<R> {
        let (reply, response) = oneshot::channel();
        self.commands.send(command(reply)).map_err(|_| TokioError::closed())?;
        let mut unclaimed = Unclaimed {
            response,
            make: Some(make),
        };
        let value = (&mut unclaimed.response).await.map_err(|_| TokioError::closed())??;
        let make = unclaimed.make.take().ok_or_else(TokioError::closed)?;
        Ok(make(value))
    }

    /// Starts an SFTP session on a new channel.
    pub async fn sftp(&self) -> TokioResult<SftpClient> {
        SftpClient::start(self.open_session().await?).await
    }

    /// Runs `command` on a new session channel and collects its output.
    pub async fn exec(&self, command: &str) -> TokioResult<ExecOutput> {
        let mut channel = self.open_session().await?;
        channel.exec(command).await?;
        channel.collect().await
    }

    /// Starts a key exchange.
    pub async fn rekey(&self) -> TokioResult<()> {
        self.call(|reply| Command::Rekey { reply }).await
    }

    /// Sends `SSH_MSG_DISCONNECT` and closes the connection, without waiting for the end: what is queued still goes out
    /// meanwhile. That may take two minutes, but not five seconds without any progress.
    pub async fn disconnect(self) -> TokioResult<()> {
        self.call(|reply| Command::Disconnect { reply }).await
    }
}

/// A channel. Its events come in order from [`next_event`](Self::next_event).
///
/// The server may send at most 2 MiB beyond what the application has read: data is credited back to the
/// server's window as `next_event` (or the [`ChannelStream`]) hands it out. Writes return once the data is
/// queued, and wait while more than 256 KiB is queued for lack of window.
#[derive(Debug)]
pub struct Channel {
    pub(crate) id: ChannelId,
    pub(crate) commands: mpsc::UnboundedSender<Command>,
    pub(crate) events: mpsc::UnboundedReceiver<ChannelEvent>,
    /// Events read while waiting for a request result.
    pub(crate) buffered: VecDeque<ChannelEvent>,
    pub(crate) closed: bool,
    /// Requests whose answer is still to come, those of dropped `request` calls included.
    pub(crate) unanswered: usize,
    /// The connection ended before the channel did.
    pub(crate) lost: bool,
}

impl Channel {
    pub fn id(&self) -> ChannelId {
        self.id
    }

    async fn call<T>(&self, command: impl FnOnce(oneshot::Sender<TokioResult<T>>) -> Command) -> TokioResult<T> {
        let (reply, response) = oneshot::channel();
        self.commands.send(command(reply)).map_err(|_| TokioError::closed())?;
        response.await.map_err(|_| TokioError::closed())?
    }

    /// The next event, or `None` once the channel is closed.
    pub async fn next_event(&mut self) -> Option<ChannelEvent> {
        core::future::poll_fn(|cx| self.poll_event(cx)).await
    }

    /// Polls for the next event, crediting the server's window for the data handed out.
    pub(crate) fn poll_event(&mut self, cx: &mut core::task::Context<'_>) -> core::task::Poll<Option<ChannelEvent>> {
        let event = if let Some(event) = self.buffered.pop_front() {
            Some(event)
        } else if self.closed {
            None
        } else {
            let event = core::task::ready!(self.events.poll_recv(cx));
            if matches!(event, Some(ChannelEvent::Closed) | None) {
                self.closed = true;
                self.lost = event.is_none();
            }
            event
        };
        if matches!(event, Some(ChannelEvent::RequestResult { .. })) {
            self.unanswered = self.unanswered.saturating_sub(1);
        }
        if let Some(ChannelEvent::Data(data) | ChannelEvent::ExtendedData { data, .. }) = &event {
            let _ = self.commands.send(Command::Consumed {
                id: self.id,
                len: data.len(),
            });
        }
        core::task::Poll::Ready(event)
    }

    /// Turns the channel into an [`AsyncRead`](tokio::io::AsyncRead) / [`AsyncWrite`](tokio::io::AsyncWrite)
    /// stream over its standard input and output.
    pub fn into_stream(self) -> ChannelStream {
        ChannelStream::new(self)
    }

    /// Sends a channel request; with `want_reply`, waits for the answer and returns whether it succeeded.
    pub async fn request(&mut self, request: ChannelRequestKind, want_reply: bool) -> TokioResult<bool> {
        let id = self.id;
        // Counted before the first wait: a call dropped there is still answered.
        self.unanswered += usize::from(want_reply);
        let sent = self
            .call(|reply| Command::Request {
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
                return Err(TokioError::closed());
            }
            match self.events.recv().await {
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
                    self.lost = true;
                    return Err(TokioError::closed());
                }
            }
        }
    }

    /// Starts `command` (`exec`); fails if the server refuses it.
    pub async fn exec(&mut self, command: &str) -> TokioResult<()> {
        self.require(ChannelRequestKind::Exec {
            command: command.to_owned(),
        })
        .await
    }

    /// Asks the server to forward X11 connections from this session (`x11-req`) to the display of
    /// `forwarding` (from [`Client::forward_x11`]): its programs see a `DISPLAY` leading there. Call before
    /// [`shell`](Self::shell) or [`exec`](Self::exec); fails if the server refuses.
    pub async fn request_x11_forwarding(&mut self, forwarding: &X11Forwarding) -> TokioResult<()> {
        self.require(ChannelRequestKind::X11 {
            single_connection: false,
            auth_protocol: forwarding.fake.protocol.clone(),
            auth_cookie: forwarding.fake.hex(),
            screen_number: forwarding.screen,
        })
        .await
    }

    /// Asks the server to forward agent connections from this session (`auth-agent-req@openssh.com`): its
    /// programs see an `SSH_AUTH_SOCK` leading to the agent given to [`Client::forward_agent`]. Call before
    /// [`shell`](Self::shell) or [`exec`](Self::exec); fails if the server refuses.
    pub async fn request_agent_forwarding(&mut self) -> TokioResult<()> {
        self.require(ChannelRequestKind::Other {
            name: ironssh_connector::AUTH_AGENT_REQUEST.to_owned(),
            data: Vec::new(),
        })
        .await
    }

    /// Asks for a pseudo-terminal (`pty-req`) of `width` columns and `height` rows, with the `TERM` value
    /// `term` (such as `xterm-256color`) and no terminal modes. Call before [`shell`](Self::shell) or
    /// [`exec`](Self::exec).
    pub async fn request_pty(&mut self, term: &str, width: u32, height: u32) -> TokioResult<()> {
        self.request_pty_with(PtyRequest {
            term: term.to_owned(),
            width_chars: width,
            height_rows: height,
            ..PtyRequest::default()
        })
        .await
    }

    /// [`request_pty`](Self::request_pty) with everything there is to say, such as the terminal modes.
    pub async fn request_pty_with(&mut self, request: PtyRequest) -> TokioResult<()> {
        self.require(ChannelRequestKind::Pty(request)).await
    }

    /// Sends a break of `length` to the terminal of the session ([RFC 4335]), as to a serial console. The server may use
    /// another length; `Ok(false)` when it cannot send one.
    ///
    /// [RFC 4335]: https://www.rfc-editor.org/rfc/rfc4335
    pub async fn send_break(&mut self, length: core::time::Duration) -> TokioResult<bool> {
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
    pub async fn shell(&mut self) -> TokioResult<()> {
        self.require(ChannelRequestKind::Shell).await
    }

    /// Starts a subsystem, such as `sftp`.
    pub async fn subsystem(&mut self, name: &str) -> TokioResult<()> {
        self.require(ChannelRequestKind::Subsystem { name: name.to_owned() })
            .await
    }

    /// Sets an environment variable for the command or shell to come; servers accept only those their
    /// configuration lists (`AcceptEnv`), so a refusal is `Ok(false)`.
    pub async fn env(&mut self, name: &str, value: &str) -> TokioResult<bool> {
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
    pub async fn window_change(&mut self, width: u32, height: u32) -> TokioResult<()> {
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

    /// Sends a signal (such as `INT` or `TERM`, without the `SIG` prefix) to the remote process. Many
    /// servers, Windows OpenSSH among them, ignore it.
    pub async fn signal(&mut self, name: &str) -> TokioResult<()> {
        self.request(
            ChannelRequestKind::Signal {
                signal_name: name.to_owned(),
            },
            false,
        )
        .await
        .map(drop)
    }

    /// Sends a request with `want_reply` and fails with [`TokioError::RequestRefused`] if the server refuses.
    async fn require(&mut self, request: ChannelRequestKind) -> TokioResult<()> {
        if self.request(request, true).await? {
            Ok(())
        } else {
            Err(TokioError::RequestRefused)
        }
    }

    /// Queues data for the server; it goes out as the server's window allows, and this waits while too much
    /// is queued.
    pub async fn write(&self, data: &[u8]) -> TokioResult<()> {
        let id = self.id;
        let data = data.to_vec();
        self.call(|reply| Command::Data { id, data, reply }).await
    }

    /// Sends EOF after the queued data.
    pub async fn eof(&self) -> TokioResult<()> {
        let id = self.id;
        self.call(|reply| Command::Eof { id, reply }).await
    }

    /// Closes the channel; [`ChannelEvent::Closed`] follows.
    pub async fn close(&self) -> TokioResult<()> {
        let id = self.id;
        self.call(|reply| Command::Close { id, reply }).await
    }

    /// Reads events until the channel closes and collects the output and exit status.
    pub async fn collect(&mut self) -> TokioResult<ExecOutput> {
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
        Err(TokioError::closed())
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        if !self.closed {
            let (reply, _) = oneshot::channel();
            let _ = self.commands.send(Command::Close { id: self.id, reply });
        }
    }
}

/// A reply that may come after the call waiting for it was dropped: what it holds is then made and dropped.
struct Unclaimed<T, R, F: FnOnce(T) -> R> {
    response: oneshot::Receiver<TokioResult<T>>,
    make: Option<F>,
}

impl<T, R, F: FnOnce(T) -> R> Drop for Unclaimed<T, R, F> {
    fn drop(&mut self) {
        // From here on the driver's reply fails, and it cleans up itself.
        self.response.close();
        if let Some(make) = self.make.take()
            && let Ok(Ok(value)) = self.response.try_recv()
        {
            drop(make(value));
        }
    }
}

/// A port the server listens on for this client (remote port forwarding), from [`Client::forward_remote`].
/// Dropping it cancels the forwarding.
#[derive(Debug)]
pub struct RemoteListener {
    address: String,
    port: u32,
    /// For a socket forwarded with [`Client::forward_remote_socket`]: its path.
    socket_path: Option<String>,
    incoming: mpsc::UnboundedReceiver<driver::Incoming>,
    commands: mpsc::UnboundedSender<Command>,
}

impl RemoteListener {
    /// The port the server listens on (0 for a socket).
    pub fn port(&self) -> u32 {
        self.port
    }

    /// The Unix socket the server listens on, for [`Client::forward_remote_socket`].
    pub fn socket_path(&self) -> Option<&str> {
        self.socket_path.as_deref()
    }

    /// The next forwarded connection, as an open channel and the address and port of the peer that connected
    /// to the server; `None` once the connection to the server is gone.
    pub async fn accept(&mut self) -> Option<(Channel, (String, u32))> {
        let incoming = self.incoming.recv().await?;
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
                lost: false,
            },
            (incoming.originator_address, incoming.originator_port),
        )
    }
}

impl Drop for RemoteListener {
    fn drop(&mut self) {
        // The connections nobody accepted: dropping their channel closes it.
        self.incoming.close();
        while let Ok(incoming) = self.incoming.try_recv() {
            drop(self.channel(incoming));
        }
        let command = match self.socket_path.take() {
            Some(socket_path) => Command::CancelForwardRemoteSocket { socket_path },
            None => Command::CancelForwardRemote {
                address: core::mem::take(&mut self.address),
                port: self.port,
            },
        };
        let _ = self.commands.send(command);
    }
}
