//! A JMUX client: many TCP channels over one connection to Devolutions Gateway (`/jet/jmux`), so that one
//! WebSocket reaches the endpoint mapper and then the dynamic port it names (`devolutions-gateway/docs/JMUX-spec.md`).
//!
//! [`connect`] returns a handle, [`Jmux`], and the future that drives the connection, which the caller runs:
//! `wasm_bindgen_futures::spawn_local` in a browser, `tokio::spawn` natively. Nothing is spawned here.
//! [`Jmux::open`] opens a channel (`tcp://host:port`), a [`JmuxChannel`] that is `AsyncRead + AsyncWrite`, so
//! [`AsyncRpcClient`](crate::AsyncRpcClient) binds over it like over any stream.
//!
//! Flow control: the client grants each channel a window and widens it as the application reads; it sends no more
//! than the gateway's window and maximum packet size allow.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_channel::{mpsc, oneshot};
use futures_util::StreamExt as _;
use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

pub mod proto {
    //! The JMUX messages.

    use std::io;

    use futures_util::io::{AsyncRead, AsyncReadExt as _};

    pub const CHANNEL_OPEN: u8 = 100;
    pub const CHANNEL_OPEN_SUCCESS: u8 = 101;
    pub const CHANNEL_OPEN_FAILURE: u8 = 102;
    pub const CHANNEL_WINDOW_ADJUST: u8 = 103;
    pub const CHANNEL_DATA: u8 = 104;
    pub const CHANNEL_EOF: u8 = 105;
    pub const CHANNEL_CLOSE: u8 = 106;
    /// `msgType`, `msgSize`, `msgFlags`.
    pub const HEADER_SIZE: usize = 4;
    /// The largest message: `msgSize` is 16 bits.
    pub const MAX_MESSAGE: usize = 0xFFFF;
    /// The most data one `CHANNEL_DATA` message carries.
    pub const MAX_DATA: usize = MAX_MESSAGE - DATA_OVERHEAD;
    /// What a `CHANNEL_DATA` message has besides its data: the header and the channel ID. A channel's maximum packet
    /// size counts them: the gateway drops a longer message, and goes on without its data.
    pub const DATA_OVERHEAD: usize = HEADER_SIZE + 4;

    /// A JMUX message.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Message {
        Open {
            sender: u32,
            window: u32,
            max_packet: u16,
            url: String,
        },
        OpenSuccess {
            recipient: u32,
            sender: u32,
            window: u32,
            max_packet: u16,
        },
        OpenFailure {
            recipient: u32,
            reason: u32,
            description: String,
        },
        WindowAdjust {
            recipient: u32,
            adjustment: u32,
        },
        Data {
            recipient: u32,
            data: Vec<u8>,
        },
        Eof {
            recipient: u32,
        },
        Close {
            recipient: u32,
        },
    }

    fn invalid(reason: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, format!("JMUX: {reason}"))
    }

    impl Message {
        pub fn encode(&self) -> io::Result<Vec<u8>> {
            let mut body = Vec::new();
            let kind = match self {
                Self::Open {
                    sender,
                    window,
                    max_packet,
                    url,
                } => {
                    body.extend_from_slice(&sender.to_be_bytes());
                    body.extend_from_slice(&window.to_be_bytes());
                    body.extend_from_slice(&max_packet.to_be_bytes());
                    body.extend_from_slice(url.as_bytes());
                    CHANNEL_OPEN
                }
                Self::OpenSuccess {
                    recipient,
                    sender,
                    window,
                    max_packet,
                } => {
                    body.extend_from_slice(&recipient.to_be_bytes());
                    body.extend_from_slice(&sender.to_be_bytes());
                    body.extend_from_slice(&window.to_be_bytes());
                    body.extend_from_slice(&max_packet.to_be_bytes());
                    CHANNEL_OPEN_SUCCESS
                }
                Self::OpenFailure {
                    recipient,
                    reason,
                    description,
                } => {
                    body.extend_from_slice(&recipient.to_be_bytes());
                    body.extend_from_slice(&reason.to_be_bytes());
                    body.extend_from_slice(description.as_bytes());
                    CHANNEL_OPEN_FAILURE
                }
                Self::WindowAdjust { recipient, adjustment } => {
                    body.extend_from_slice(&recipient.to_be_bytes());
                    body.extend_from_slice(&adjustment.to_be_bytes());
                    CHANNEL_WINDOW_ADJUST
                }
                Self::Data { recipient, data } => {
                    body.extend_from_slice(&recipient.to_be_bytes());
                    body.extend_from_slice(data);
                    CHANNEL_DATA
                }
                Self::Eof { recipient } => {
                    body.extend_from_slice(&recipient.to_be_bytes());
                    CHANNEL_EOF
                }
                Self::Close { recipient } => {
                    body.extend_from_slice(&recipient.to_be_bytes());
                    CHANNEL_CLOSE
                }
            };
            let size = u16::try_from(HEADER_SIZE + body.len()).map_err(|_| invalid("message too large"))?;
            let mut out = Vec::with_capacity(usize::from(size));
            out.push(kind);
            out.extend_from_slice(&size.to_be_bytes());
            out.push(0);
            out.extend_from_slice(&body);
            Ok(out)
        }

        /// Decodes one whole message.
        pub fn decode(message: &[u8]) -> io::Result<Self> {
            let (&kind, rest) = message.split_first().ok_or_else(|| invalid("empty message"))?;
            let body = rest.get(3..).ok_or_else(|| invalid("truncated header"))?;
            let u32_at = |at: usize| -> io::Result<u32> {
                body.get(at..at + 4)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_be_bytes)
                    .ok_or_else(|| invalid("truncated message"))
            };
            let u16_at = |at: usize| -> io::Result<u16> {
                body.get(at..at + 2)
                    .and_then(|b| b.try_into().ok())
                    .map(u16::from_be_bytes)
                    .ok_or_else(|| invalid("truncated message"))
            };
            let text = |at: usize| -> String {
                let bytes = body.get(at..).unwrap_or_default();
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                String::from_utf8_lossy(bytes.get(..end).unwrap_or_default()).into_owned()
            };
            Ok(match kind {
                CHANNEL_OPEN => Self::Open {
                    sender: u32_at(0)?,
                    window: u32_at(4)?,
                    max_packet: u16_at(8)?,
                    url: text(10),
                },
                CHANNEL_OPEN_SUCCESS => Self::OpenSuccess {
                    recipient: u32_at(0)?,
                    sender: u32_at(4)?,
                    window: u32_at(8)?,
                    max_packet: u16_at(12)?,
                },
                CHANNEL_OPEN_FAILURE => Self::OpenFailure {
                    recipient: u32_at(0)?,
                    reason: u32_at(4)?,
                    description: text(8),
                },
                CHANNEL_WINDOW_ADJUST => Self::WindowAdjust {
                    recipient: u32_at(0)?,
                    adjustment: u32_at(4)?,
                },
                CHANNEL_DATA => Self::Data {
                    recipient: u32_at(0)?,
                    data: body.get(4..).unwrap_or_default().to_vec(),
                },
                CHANNEL_EOF => Self::Eof { recipient: u32_at(0)? },
                CHANNEL_CLOSE => Self::Close { recipient: u32_at(0)? },
                other => return Err(invalid(&format!("unknown message type {other}"))),
            })
        }
    }

    /// Reads one message from a stream.
    pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Message> {
        let mut header = [0; HEADER_SIZE];
        reader.read_exact(&mut header).await?;
        let size = usize::from(u16::from_be_bytes([header[1], header[2]]));
        if size < HEADER_SIZE {
            return Err(invalid("msgSize shorter than the header"));
        }
        let mut message = vec![0; size];
        message[..HEADER_SIZE].copy_from_slice(&header);
        reader.read_exact(&mut message[HEADER_SIZE..]).await?;
        Message::decode(&message)
    }
}

use proto::Message;

/// The window the client grants each channel.
const LOCAL_WINDOW: u32 = 256 * 1024;
/// The largest data packet the client accepts.
const LOCAL_MAX_PACKET: u16 = 16 * 1024;

struct ChannelState {
    remote_id: u32,
    remote_window: u32,
    /// What is left of the window granted to the gateway.
    local_window: u32,
    /// The most data in one message.
    max_data: usize,
    incoming: Option<mpsc::UnboundedSender<Vec<u8>>>,
    write_waker: Option<Waker>,
    /// The client sent `CHANNEL_CLOSE`.
    close_sent: bool,
    /// The gateway sent `CHANNEL_CLOSE`.
    closed: bool,
}

struct Opened {
    id: u32,
    incoming: mpsc::UnboundedReceiver<Vec<u8>>,
}

#[derive(Default)]
struct Shared {
    next_id: u32,
    channels: HashMap<u32, ChannelState>,
    pending: HashMap<u32, oneshot::Sender<io::Result<Opened>>>,
    failure: Option<String>,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn broken(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, reason.into())
}

/// The messages to send; `None` once every handle is gone, after what they sent.
#[derive(Clone)]
struct Queue(mpsc::UnboundedSender<Option<Message>>);

impl Queue {
    fn send(&self, message: Message) -> io::Result<()> {
        self.0
            .unbounded_send(Some(message))
            .map_err(|_| broken("the JMUX connection ended"))
    }
}

/// The queue as [`Jmux`] and its channels share it: the driver, which answers the gateway through the queue too,
/// ends when they are all dropped.
struct Handles(Queue);

impl Drop for Handles {
    fn drop(&mut self) {
        let _ = self.0.0.unbounded_send(None);
    }
}

/// Sends `CHANNEL_CLOSE` for channel `id` unless it was sent.
fn close_channel(shared: &Mutex<Shared>, outgoing: &Queue, id: u32) {
    let mut state = lock(shared);
    let Some(channel) = state.channels.get_mut(&id) else {
        return;
    };
    if !channel.close_sent {
        channel.close_sent = true;
        let _ = outgoing.send(Message::Close {
            recipient: channel.remote_id,
        });
    }
    if channel.closed {
        state.channels.remove(&id);
    }
}

/// A JMUX connection: opens channels. The connection ends once it and its channels are dropped.
#[derive(Clone)]
pub struct Jmux {
    shared: Arc<Mutex<Shared>>,
    outgoing: Arc<Handles>,
}

impl core::fmt::Debug for Jmux {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let shared = lock(&self.shared);
        f.debug_struct("Jmux")
            .field("channels", &shared.channels.len())
            .field("failure", &shared.failure)
            .finish_non_exhaustive()
    }
}

/// Starts JMUX on `stream` (the `/jet/jmux` WebSocket): the handle, and the future that drives the connection,
/// to be run by the caller until it ends.
pub fn connect<S>(stream: S) -> (Jmux, impl Future<Output = io::Result<()>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let shared = Arc::new(Mutex::new(Shared::default()));
    let (outgoing, to_send) = mpsc::unbounded();
    let outgoing = Queue(outgoing);
    let jmux = Jmux {
        shared: Arc::clone(&shared),
        outgoing: Arc::new(Handles(outgoing.clone())),
    };
    let driver = drive(stream, shared, outgoing, to_send);
    (jmux, driver)
}

async fn drive<S>(
    stream: S,
    shared: Arc<Mutex<Shared>>,
    outgoing: Queue,
    mut to_send: mpsc::UnboundedReceiver<Option<Message>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = stream.split();
    let reading = async {
        loop {
            let message = proto::read_message(&mut reader).await?;
            dispatch(&shared, &outgoing, message);
        }
    };
    let writing = async {
        while let Some(Some(message)) = to_send.next().await {
            writer.write_all(&message.encode()?).await?;
            writer.flush().await?;
        }
        io::Result::Ok(())
    };
    let result = futures_util::future::select(Box::pin(reading), Box::pin(writing))
        .await
        .factor_first()
        .0;
    // Everything waiting on the connection learns that it is gone.
    {
        let mut state = lock(&shared);
        state.failure = Some(match &result {
            Ok(()) => String::from("the JMUX connection ended"),
            Err(e) => format!("the JMUX connection failed: {e}"),
        });
        state.pending.clear();
        for channel in state.channels.values_mut() {
            channel.incoming = None;
            channel.closed = true;
            if let Some(waker) = channel.write_waker.take() {
                waker.wake();
            }
        }
    }
    let _ = writer.close().await;
    match result {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
        other => other,
    }
}

fn dispatch(shared: &Mutex<Shared>, outgoing: &Queue, message: Message) {
    let mut state = lock(shared);
    match message {
        Message::OpenSuccess {
            recipient,
            sender,
            window,
            max_packet,
        } => {
            let Some(pending) = state.pending.remove(&recipient) else {
                // Its `open` was dropped: nobody else would close the connection the gateway made.
                tracing::debug!(recipient, "JMUX open success for no pending channel");
                let _ = outgoing.send(Message::Close { recipient: sender });
                return;
            };
            let max_data = usize::from(max_packet).saturating_sub(proto::DATA_OVERHEAD);
            if max_data == 0 {
                let _ = outgoing.send(Message::Close { recipient: sender });
                let _ = pending.send(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("a JMUX channel whose packets of {max_packet} bytes hold no data"),
                )));
                return;
            }
            let (incoming, receiver) = mpsc::unbounded();
            state.channels.insert(
                recipient,
                ChannelState {
                    remote_id: sender,
                    remote_window: window,
                    local_window: LOCAL_WINDOW,
                    max_data,
                    incoming: Some(incoming),
                    write_waker: None,
                    close_sent: false,
                    closed: false,
                },
            );
            let _ = pending.send(Ok(Opened {
                id: recipient,
                incoming: receiver,
            }));
        }
        Message::OpenFailure {
            recipient,
            reason,
            description,
        } => {
            if let Some(pending) = state.pending.remove(&recipient) {
                let _ = pending.send(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("JMUX channel refused ({reason}): {description}"),
                )));
            }
        }
        Message::WindowAdjust { recipient, adjustment } => {
            if let Some(channel) = state.channels.get_mut(&recipient) {
                channel.remote_window = channel.remote_window.saturating_add(adjustment);
                if let Some(waker) = channel.write_waker.take() {
                    waker.wake();
                }
            }
        }
        Message::Data { recipient, data } => {
            let Some(channel) = state.channels.get_mut(&recipient) else {
                return;
            };
            let left = u32::try_from(data.len())
                .ok()
                .and_then(|len| channel.local_window.checked_sub(len));
            let Some(left) = left else {
                tracing::warn!(recipient, "the gateway sends past the window of a JMUX channel");
                channel.incoming = None;
                if !channel.close_sent {
                    channel.close_sent = true;
                    let _ = outgoing.send(Message::Close {
                        recipient: channel.remote_id,
                    });
                }
                if let Some(waker) = channel.write_waker.take() {
                    waker.wake();
                }
                return;
            };
            channel.local_window = left;
            if let Some(incoming) = &channel.incoming {
                let _ = incoming.unbounded_send(data);
            }
        }
        Message::Eof { recipient } => {
            if let Some(channel) = state.channels.get_mut(&recipient) {
                channel.incoming = None;
            }
        }
        Message::Close { recipient } => {
            if let Some(channel) = state.channels.get_mut(&recipient) {
                channel.incoming = None;
                channel.closed = true;
                if let Some(waker) = channel.write_waker.take() {
                    waker.wake();
                }
                if channel.close_sent {
                    state.channels.remove(&recipient);
                } else {
                    channel.close_sent = true;
                    let _ = outgoing.send(Message::Close {
                        recipient: channel.remote_id,
                    });
                }
            }
        }
        Message::Open { sender, .. } => {
            // The gateway does not open channels towards a client; refuse any.
            let _ = outgoing.send(Message::OpenFailure {
                recipient: sender,
                reason: 1,
                description: String::from("the client accepts no channels"),
            });
        }
    }
}

/// A channel being opened: dropped before it is done, it takes the request back, or closes the channel if the
/// gateway answered already.
struct Opening<'a> {
    jmux: &'a Jmux,
    id: u32,
    done: bool,
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        if !self.done {
            lock(&self.jmux.shared).pending.remove(&self.id);
            close_channel(&self.jmux.shared, &self.jmux.outgoing.0, self.id);
        }
    }
}

impl Jmux {
    /// Opens a channel to `url` (`tcp://host:port`).
    pub async fn open(&self, url: &str) -> io::Result<JmuxChannel> {
        let (answer, opened) = oneshot::channel();
        let id = {
            let mut state = lock(&self.shared);
            if let Some(failure) = &state.failure {
                return Err(broken(failure.clone()));
            }
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            state.pending.insert(id, answer);
            id
        };
        let mut opening = Opening {
            jmux: self,
            id,
            done: false,
        };
        self.outgoing.0.send(Message::Open {
            sender: id,
            window: LOCAL_WINDOW,
            max_packet: LOCAL_MAX_PACKET,
            url: url.to_owned(),
        })?;
        let opened = opened.await.map_err(|_| broken("the JMUX connection ended"))??;
        opening.done = true;
        tracing::debug!(id = opened.id, url, "JMUX channel open");
        Ok(JmuxChannel {
            id: opened.id,
            shared: Arc::clone(&self.shared),
            outgoing: Arc::clone(&self.outgoing),
            incoming: opened.incoming,
            buffer: Vec::new(),
            position: 0,
            consumed: 0,
            eof_sent: false,
        })
    }
}

/// A JMUX channel: a TCP connection through the gateway.
pub struct JmuxChannel {
    id: u32,
    shared: Arc<Mutex<Shared>>,
    outgoing: Arc<Handles>,
    incoming: mpsc::UnboundedReceiver<Vec<u8>>,
    buffer: Vec<u8>,
    position: usize,
    /// Read since the last window adjustment.
    consumed: u32,
    eof_sent: bool,
}

impl core::fmt::Debug for JmuxChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("JmuxChannel")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl JmuxChannel {
    fn remote_id(&self) -> Option<u32> {
        lock(&self.shared).channels.get(&self.id).map(|c| c.remote_id)
    }

    /// Sends `CHANNEL_CLOSE` unless it was sent.
    fn send_close(&self) {
        close_channel(&self.shared, &self.outgoing.0, self.id);
    }
}

impl AsyncRead for JmuxChannel {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        while self.position == self.buffer.len() {
            match self.incoming.poll_next_unpin(cx) {
                Poll::Ready(Some(data)) => {
                    self.buffer = data;
                    self.position = 0;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(0)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.len().min(self.buffer.len() - self.position);
        let start = self.position;
        buf[..n].copy_from_slice(&self.buffer[start..start + n]);
        self.position += n;
        self.consumed = self.consumed.saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        if self.consumed >= LOCAL_WINDOW / 2 {
            let this = &mut *self;
            if let Some(channel) = lock(&this.shared).channels.get_mut(&this.id) {
                let adjustment = core::mem::take(&mut this.consumed);
                channel.local_window = channel.local_window.saturating_add(adjustment);
                let recipient = channel.remote_id;
                let _ = this.outgoing.0.send(Message::WindowAdjust { recipient, adjustment });
            }
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for JmuxChannel {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = lock(&self.shared);
        if let Some(failure) = &state.failure {
            return Poll::Ready(Err(broken(failure.clone())));
        }
        let Some(channel) = state.channels.get_mut(&self.id) else {
            return Poll::Ready(Err(broken("the JMUX channel is closed")));
        };
        if channel.closed || channel.close_sent {
            return Poll::Ready(Err(broken("the JMUX channel is closed")));
        }
        if channel.remote_window == 0 {
            channel.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf
            .len()
            .min(usize::try_from(channel.remote_window).unwrap_or(usize::MAX))
            .min(channel.max_data);
        channel.remote_window -= u32::try_from(n).unwrap_or(u32::MAX);
        let message = Message::Data {
            recipient: channel.remote_id,
            data: buf[..n].to_vec(),
        };
        self.outgoing.0.send(message)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.eof_sent {
            self.eof_sent = true;
            if let Some(recipient) = self.remote_id() {
                let _ = self.outgoing.0.send(Message::Eof { recipient });
            }
            self.send_close();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for JmuxChannel {
    fn drop(&mut self) {
        self.send_close();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::proto::Message;

    #[test]
    fn layout() {
        // CHANNEL_OPEN: type, size (big endian), flags, sender, window, max packet, URL.
        let open = Message::Open {
            sender: 1,
            window: 0x0004_0000,
            max_packet: 0x4000,
            url: String::from("tcp://a:1"),
        };
        let bytes = open.encode().unwrap();
        assert_eq!(
            bytes,
            [&[100, 0, 23, 0, 0, 0, 0, 1, 0, 4, 0, 0, 0x40, 0][..], b"tcp://a:1"].concat()
        );
        assert_eq!(Message::decode(&bytes).unwrap(), open);
        let data = Message::Data {
            recipient: 7,
            data: vec![1, 2, 3],
        };
        assert_eq!(data.encode().unwrap(), [104, 0, 11, 0, 0, 0, 0, 7, 1, 2, 3]);
        // A null-terminated URL, which implementations should accept.
        let mut terminated = bytes;
        terminated.push(0);
        terminated[2] += 1;
        assert_eq!(Message::decode(&terminated).unwrap(), open);
        assert!(Message::decode(&[99, 0, 4, 0]).is_err());
    }
}
