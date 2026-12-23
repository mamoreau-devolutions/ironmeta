//! An in-process stand-in for Devolutions Gateway's `/jet/jmux` route, for tests of DCOM through JMUX (such as
//! ironwmi-web's in Node.js): it accepts a WebSocket, checks the association token if one is configured, and
//! serves the JMUX protocol on it, opening each channel to `tcp://<host>:<port>` as the gateway would, with
//! flow control both ways.
//!
//! A DCOM client reaches the object resolver (135) and then the object exporter's port of the same host, so
//! the stand-in sends every channel to one host name, whatever the port, to one address: a [`WmiDcomServer`]
//! answering as both. Channels to `127.0.0.1` go where they say.
//!
//! [`WmiDcomServer`]: crate::WmiDcomServer

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _, WriteHalf};
use ironmsrpc_async::jmux::proto::{self, Message};
use ironmsrpc_tokio::{ByteStream, Connector};
use ironwmi_winrm::websocket::{self, WebSocketStream};
use tokio::io::{
    AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, ReadHalf as TargetReader, WriteHalf as TargetWriter,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, mpsc};

use crate::WmiDcomServer;
use crate::compat::TokioIo;

/// The stand-in's window and packet size per channel: small, so that flow control matters.
const WINDOW: u32 = 64 * 1024;
const MAX_PACKET: u16 = 4096;

type Stream = Box<dyn ByteStream>;
type Writer = Arc<Mutex<WriteHalf<WebSocketStream<TokioIo<Stream>>>>>;

/// A `/jet/jmux` stand-in on a local port.
#[derive(Debug)]
pub struct JmuxForwarder {
    address: SocketAddr,
    channels: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for JmuxForwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl JmuxForwarder {
    /// Listens on a free local port. Channels to `host` (any port, case ignored) go to `target`; with `token`,
    /// the WebSocket request must carry `?token=<token>` (answered 401 otherwise).
    pub async fn start(host: &str, target: SocketAddr, token: Option<String>) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let channels = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&channels);
        let host = host.to_owned();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = crate::accept(|| listener.accept()).await;
                let route = Route {
                    host: host.clone(),
                    target: Target::Address(target),
                };
                let token = token.clone();
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    if let Err(error) = serve(Box::new(stream), route, token.as_deref(), &counter).await {
                        tracing::debug!(%error, "jmux stand-in: connection ended");
                    }
                });
            }
        });
        Ok(Self {
            address,
            channels,
            task,
        })
    }

    /// The listening address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The WebSocket URL with `token`: `ws://127.0.0.1:port/jet/jmux?token=...`.
    pub fn url(&self, token: &str) -> String {
        format!("ws://{}/jet/jmux?token={token}", self.address)
    }

    /// How many channels were opened.
    pub fn channels(&self) -> usize {
        self.channels.load(Ordering::Relaxed)
    }
}

/// A `/jet/jmux` stand-in without a port, before a [`WmiDcomServer`] in memory: for tests that are not about TCP.
pub struct JmuxInMemory {
    route: Route,
    token: Option<String>,
    channels: Arc<AtomicUsize>,
}

impl core::fmt::Debug for JmuxInMemory {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JmuxInMemory")
            .field("host", &self.route.host)
            .field("channels", &self.channels())
            .finish_non_exhaustive()
    }
}

impl JmuxInMemory {
    /// Channels to `host` go to `server`; `token` is as for [`JmuxForwarder::start`].
    pub fn new(host: &str, server: &WmiDcomServer, token: Option<String>) -> Self {
        Self {
            route: Route {
                host: host.to_owned(),
                target: Target::Memory(server.connector()),
            },
            token,
            channels: Arc::default(),
        }
    }

    /// A connection to the stand-in, for a WebSocket.
    pub fn connect(&self) -> DuplexStream {
        let (client, stream) = tokio::io::duplex(64 * 1024);
        let (route, token, channels) = (self.route.clone(), self.token.clone(), Arc::clone(&self.channels));
        tokio::spawn(async move {
            if let Err(error) = serve(Box::new(stream), route, token.as_deref(), &channels).await {
                tracing::debug!(%error, "jmux stand-in: connection ended");
            }
        });
        client
    }

    /// How many channels were opened.
    pub fn channels(&self) -> usize {
        self.channels.load(Ordering::Relaxed)
    }
}

#[derive(Clone)]
enum Target {
    Address(SocketAddr),
    Memory(Arc<dyn Connector>),
}

#[derive(Clone)]
struct Route {
    host: String,
    target: Target,
}

impl Route {
    /// Connects to a channel's `tcp://host:port`, if the stand-in opens it; otherwise what the client is told.
    async fn connect(&self, url: &str) -> Result<Stream, String> {
        let (host, port) = url
            .strip_prefix("tcp://")
            .and_then(|rest| rest.rsplit_once(':'))
            .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
            .ok_or_else(|| format!("{url} is not allowed"))?;
        let address = if host.eq_ignore_ascii_case(&self.host) {
            match &self.target {
                Target::Address(address) => *address,
                Target::Memory(server) => return server.connect(host, port).await.map_err(|e| e.to_string()),
            }
        } else if host == "127.0.0.1" {
            SocketAddr::from(([127, 0, 0, 1], port))
        } else {
            return Err(format!("{url} is not allowed"));
        };
        match TcpStream::connect(address).await {
            Ok(stream) => Ok(Box::new(stream)),
            Err(error) => Err(format!("{url} cannot be reached: {error}")),
        }
    }
}

struct Channel {
    /// The client's ID of the channel.
    client_id: u32,
    to_target: mpsc::UnboundedSender<Option<Vec<u8>>>,
    /// What the client still accepts.
    window: Arc<AtomicU32>,
    window_changed: Arc<Notify>,
}

async fn send(writer: &Writer, message: Message) -> std::io::Result<()> {
    let bytes = message.encode()?;
    let mut writer = writer.lock().await;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

async fn serve(stream: Stream, route: Route, token: Option<&str>, counter: &AtomicUsize) -> std::io::Result<()> {
    let refuse = |path: &str| {
        let given = path
            .split_once("token=")
            .map(|(_, t)| t.split('&').next().unwrap_or(""));
        if !path.starts_with("/jet/jmux") {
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
    let (mut reader, writer) = ws.split();
    let writer: Writer = Arc::new(Mutex::new(writer));
    let mut channels: HashMap<u32, Channel> = HashMap::new();
    let mut next_id = 1000u32;
    loop {
        let message = proto::read_message(&mut reader).await?;
        match message {
            Message::Open {
                sender,
                window,
                max_packet,
                url,
            } => {
                let target = match route.connect(&url).await {
                    Ok(target) => target,
                    Err(description) => {
                        let failure = Message::OpenFailure {
                            recipient: sender,
                            reason: 2,
                            description,
                        };
                        send(&writer, failure).await?;
                        continue;
                    }
                };
                counter.fetch_add(1, Ordering::Relaxed);
                let id = next_id;
                next_id += 1;
                let client_window = Arc::new(AtomicU32::new(window));
                let window_changed = Arc::new(Notify::new());
                let (to_target, from_client) = mpsc::unbounded_channel();
                channels.insert(
                    id,
                    Channel {
                        client_id: sender,
                        to_target,
                        window: Arc::clone(&client_window),
                        window_changed: Arc::clone(&window_changed),
                    },
                );
                let success = Message::OpenSuccess {
                    recipient: sender,
                    sender: id,
                    window: WINDOW,
                    max_packet: MAX_PACKET,
                };
                send(&writer, success).await?;
                let (target_reader, target_writer) = tokio::io::split(target);
                tokio::spawn(upstream(from_client, target_writer, Arc::clone(&writer), sender));
                let downstream = Downstream {
                    writer: Arc::clone(&writer),
                    recipient: sender,
                    max_packet,
                    window: client_window,
                    window_changed,
                };
                tokio::spawn(downstream.run(target_reader));
            }
            Message::Data { recipient, data } => {
                if data.len() > usize::from(MAX_PACKET) {
                    return Err(std::io::Error::other("the client exceeded the packet size"));
                }
                if let Some(channel) = channels.get(&recipient) {
                    let _ = channel.to_target.send(Some(data));
                }
            }
            Message::WindowAdjust { recipient, adjustment } => {
                if let Some(channel) = channels.get(&recipient) {
                    channel.window.fetch_add(adjustment, Ordering::SeqCst);
                    channel.window_changed.notify_one();
                }
            }
            Message::Eof { recipient } => {
                if let Some(channel) = channels.get(&recipient) {
                    let _ = channel.to_target.send(None);
                }
            }
            Message::Close { recipient } => {
                if let Some(channel) = channels.remove(&recipient) {
                    let _ = channel.to_target.send(None);
                    send(
                        &writer,
                        Message::Close {
                            recipient: channel.client_id,
                        },
                    )
                    .await?;
                }
            }
            other => return Err(std::io::Error::other(format!("unexpected {other:?} from the client"))),
        }
    }
}

/// Client to target, granting the window back as it is written.
async fn upstream(
    mut from_client: mpsc::UnboundedReceiver<Option<Vec<u8>>>,
    mut target: TargetWriter<Stream>,
    writer: Writer,
    recipient: u32,
) {
    while let Some(Some(data)) = from_client.recv().await {
        if target.write_all(&data).await.is_err() {
            break;
        }
        let Ok(adjustment) = u32::try_from(data.len()) else {
            break;
        };
        // The client may have left, and what it wrote last is still for the target.
        let _ = send(&writer, Message::WindowAdjust { recipient, adjustment }).await;
    }
    let _ = target.shutdown().await;
}

/// Target to client, within the client's window and packet size.
struct Downstream {
    writer: Writer,
    recipient: u32,
    max_packet: u16,
    window: Arc<AtomicU32>,
    window_changed: Arc<Notify>,
}

impl Downstream {
    async fn run(self, mut target: TargetReader<Stream>) {
        let mut buffer = vec![0; usize::from(self.max_packet.max(1))];
        loop {
            let n = match target.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut rest = buffer.get(..n).unwrap_or_default();
            while !rest.is_empty() {
                let available = usize::try_from(self.window.load(Ordering::SeqCst)).unwrap_or(usize::MAX);
                if available == 0 {
                    self.window_changed.notified().await;
                    continue;
                }
                let (chunk, tail) = rest.split_at(rest.len().min(available));
                // The chunk is at most max_packet bytes, so it fits in a u32.
                self.window
                    .fetch_sub(u32::try_from(chunk.len()).unwrap_or(u32::MAX), Ordering::SeqCst);
                let data = Message::Data {
                    recipient: self.recipient,
                    data: chunk.to_vec(),
                };
                if send(&self.writer, data).await.is_err() {
                    // The client left. A socket closed with something left to read would reset the connection, and the
                    // target lose what the client wrote last.
                    let mut dropped = tokio::io::sink();
                    let ending = tokio::io::copy(&mut target, &mut dropped);
                    let _ = tokio::time::timeout(crate::http::ENDING_TIMEOUT, ending).await;
                    return;
                }
                rest = tail;
            }
        }
        let recipient = self.recipient;
        let _ = send(&self.writer, Message::Eof { recipient }).await;
        let _ = send(&self.writer, Message::Close { recipient }).await;
    }
}
