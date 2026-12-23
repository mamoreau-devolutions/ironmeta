//! A JMUX server, as Devolutions Gateway's `/jet/jmux`, for tests.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use ironmsrpc_async::jmux::proto::{self, Message};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify, mpsc};

use super::{Compat, Connection, connect, memory};

/// The server's window and packet size: small, so that flow control matters.
const SERVER_WINDOW: u32 = 64 * 1024;
const SERVER_MAX_PACKET: u16 = 4096;

#[derive(Default)]
pub(crate) struct JmuxStats {
    pub(crate) opened: AtomicUsize,
    pub(crate) refused: AtomicUsize,
}

/// A JMUX server, as the gateway: opens channels to the addresses of [`memory`] and to 127.0.0.1 only, respects the client's window and
/// packet size, grants its own as it writes to the target.
pub(crate) fn start_jmux_server() -> (SocketAddr, Arc<JmuxStats>) {
    start_jmux_server_allowing(None)
}

/// [`start_jmux_server`] that also opens channels to `host` (as a token's `dst_hst` would allow; several hosts are
/// separated by commas).
pub(crate) fn start_jmux_server_allowing(host: Option<String>) -> (SocketAddr, Arc<JmuxStats>) {
    start_jmux_server_routing(host, None)
}

/// [`start_jmux_server_allowing`] that also sends every channel to `alias` (`tcp://<name>:<any port>`) to one
/// address, as a gateway resolving a name: a DCOM test server answers as both the object resolver (135) and the
/// object exporter.
pub(crate) fn start_jmux_server_routing(
    host: Option<String>,
    alias: Option<(String, SocketAddr)>,
) -> (SocketAddr, Arc<JmuxStats>) {
    let stats = Arc::new(JmuxStats::default());
    let shared = Arc::clone(&stats);
    let address = memory::serve(move |stream| serve_jmux(stream, Arc::clone(&shared), host.clone(), alias.clone()));
    (address, stats)
}

struct ServerChannel {
    /// The client's channel ID.
    client_id: u32,
    to_target: mpsc::UnboundedSender<Option<Vec<u8>>>,
    window: Arc<AtomicU32>,
    window_changed: Arc<Notify>,
}

async fn serve_jmux(
    stream: DuplexStream,
    stats: Arc<JmuxStats>,
    allowed: Option<String>,
    alias: Option<(String, SocketAddr)>,
) {
    let (reader, writer) = tokio::io::split(stream);
    let mut reader = Compat(reader);
    let writer = Arc::new(Mutex::new(writer));
    let send = |writer: Arc<Mutex<WriteHalf<DuplexStream>>>, message: Message| async move {
        let bytes = message.encode().unwrap();
        writer.lock().await.write_all(&bytes).await
    };
    let mut channels: HashMap<u32, ServerChannel> = HashMap::new();
    let mut next_id = 1000u32;
    while let Ok(message) = proto::read_message(&mut reader).await {
        match message {
            Message::Open {
                sender,
                window,
                max_packet,
                url,
            } => {
                let target = url
                    .strip_prefix("tcp://")
                    .and_then(|target| target.rsplit_once(':'))
                    .and_then(|(host, port)| Some((host.to_owned(), port.parse::<u16>().ok()?)));
                let routed = target.as_ref().and_then(|(host, _)| {
                    alias
                        .as_ref()
                        .filter(|(name, _)| name.eq_ignore_ascii_case(host))
                        .map(|(_, address)| *address)
                });
                let target = target.filter(|(host, _)| {
                    host == "127.0.0.1"
                        || *host == memory::HOST.to_string()
                        || allowed
                            .as_deref()
                            .is_some_and(|a| a.split(',').any(|a| a.trim().eq_ignore_ascii_case(host)))
                });
                let connected = match (routed, target) {
                    (Some(address), _) => connect(address).await.ok(),
                    (None, Some((host, port))) => match host.parse() {
                        Ok(ip) => connect(SocketAddr::new(ip, port)).await.ok(),
                        Err(_) => TcpStream::connect((host, port))
                            .await
                            .ok()
                            .map(|stream| Box::new(stream) as Box<dyn Connection>),
                    },
                    (None, None) => None,
                };
                let Some(target) = connected else {
                    stats.refused.fetch_add(1, Ordering::SeqCst);
                    let failure = Message::OpenFailure {
                        recipient: sender,
                        reason: 2,
                        description: format!("{url} is not allowed"),
                    };
                    send(Arc::clone(&writer), failure).await.unwrap();
                    continue;
                };
                stats.opened.fetch_add(1, Ordering::SeqCst);
                let id = next_id;
                next_id += 1;
                let (mut target_reader, mut target_writer) = tokio::io::split(target);
                let client_window = Arc::new(AtomicU32::new(window));
                let window_changed = Arc::new(Notify::new());
                let (to_target, mut from_client) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
                channels.insert(
                    id,
                    ServerChannel {
                        client_id: sender,
                        to_target,
                        window: Arc::clone(&client_window),
                        window_changed: Arc::clone(&window_changed),
                    },
                );
                let success = Message::OpenSuccess {
                    recipient: sender,
                    sender: id,
                    window: SERVER_WINDOW,
                    max_packet: SERVER_MAX_PACKET,
                };
                send(Arc::clone(&writer), success).await.unwrap();
                // Client -> target, granting the window back as it is written.
                let adjust_writer = Arc::clone(&writer);
                tokio::spawn(async move {
                    while let Some(Some(data)) = from_client.recv().await {
                        if target_writer.write_all(&data).await.is_err() {
                            break;
                        }
                        let adjustment = u32::try_from(data.len()).unwrap();
                        let _ = send(
                            Arc::clone(&adjust_writer),
                            Message::WindowAdjust {
                                recipient: sender,
                                adjustment,
                            },
                        )
                        .await;
                    }
                    let _ = target_writer.shutdown().await;
                });
                // Target -> client, within the client's window and packet size.
                let data_writer = Arc::clone(&writer);
                tokio::spawn(async move {
                    let mut buffer = vec![0; usize::from(max_packet)];
                    loop {
                        let n = match target_reader.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        let mut sent = 0;
                        while sent < n {
                            let available = client_window.load(Ordering::SeqCst);
                            if available == 0 {
                                window_changed.notified().await;
                                continue;
                            }
                            let chunk = (n - sent).min(usize::try_from(available).unwrap());
                            client_window.fetch_sub(u32::try_from(chunk).unwrap(), Ordering::SeqCst);
                            let data = Message::Data {
                                recipient: sender,
                                data: buffer[sent..sent + chunk].to_vec(),
                            };
                            if send(Arc::clone(&data_writer), data).await.is_err() {
                                return;
                            }
                            sent += chunk;
                        }
                    }
                    let _ = send(Arc::clone(&data_writer), Message::Eof { recipient: sender }).await;
                    let _ = send(data_writer, Message::Close { recipient: sender }).await;
                });
            }
            Message::Data { recipient, data } => {
                let channel = &channels[&recipient];
                assert!(
                    data.len() + proto::DATA_OVERHEAD <= usize::from(SERVER_MAX_PACKET),
                    "the client exceeded the packet size"
                );
                let _ = channel.to_target.send(Some(data));
            }
            Message::WindowAdjust { recipient, adjustment } => {
                let channel = &channels[&recipient];
                channel.window.fetch_add(adjustment, Ordering::SeqCst);
                channel.window_changed.notify_one();
            }
            Message::Eof { recipient } => {
                let _ = channels[&recipient].to_target.send(None);
            }
            Message::Close { recipient } => {
                if let Some(channel) = channels.remove(&recipient) {
                    let _ = channel.to_target.send(None);
                    let _ = send(
                        Arc::clone(&writer),
                        Message::Close {
                            recipient: channel.client_id,
                        },
                    )
                    .await;
                }
            }
            other => panic!("unexpected {other:?} from the client"),
        }
    }
}
