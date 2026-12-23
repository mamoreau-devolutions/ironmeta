//! Flow control of RPC over HTTP v2 channels ([MS-RPCH] 3.2.1.1.4, 3.2.1.4.1, 3.2.1.5.1): a sender keeps the RPC
//! PDUs it has sent and the recipient has not acknowledged within the recipient's receive window; a recipient
//! acknowledges what it received once half of its window is used. RTS PDUs are not counted.
//!
//! [MS-RPCH]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpch/

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::rts::FlowControlAck;
use ironmsrpc_pdu::rts::{RtsCommand, RtsPdu};
use tokio::io::AsyncRead;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::transport::read_pdu;

/// How long a sender waits for an acknowledgment before sending anyway (a peer that never acknowledges).
const ACK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Window {
    /// The cookie of the channel the acknowledgments name.
    cookie: Uuid,
    /// The recipient's receive window (`PeerReceiveWindow`).
    size: u32,
    /// `BytesSent` on this channel.
    sent: u32,
    /// `Sender AvailableWindow`.
    available: i64,
    /// The acknowledgments ended (their channel closed): no sender may wait for one.
    closed: bool,
}

/// The sending side of a channel: [`reserve`](Self::reserve) before each RPC PDU, [`acknowledged`](Self::acknowledged)
/// for each acknowledgment received.
#[derive(Debug)]
pub(crate) struct SendWindow {
    window: Mutex<Window>,
    changed: Notify,
}

impl SendWindow {
    pub(crate) fn new(cookie: Uuid, size: u32) -> Self {
        Self {
            window: Mutex::new(Window {
                cookie,
                size,
                sent: 0,
                available: i64::from(size),
                closed: false,
            }),
            changed: Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Window> {
        self.window.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new channel instance (recycling): nothing sent on it yet.
    pub(crate) fn reset(&self, cookie: Uuid, size: Option<u32>) {
        let mut window = self.lock();
        window.cookie = cookie;
        if let Some(size) = size {
            window.size = size;
        }
        window.sent = 0;
        window.available = i64::from(window.size);
        drop(window);
        self.changed.notify_waiters();
    }

    /// The acknowledgments ended: senders waiting for one, and later ones, fail at once instead of waiting
    /// [`ACK_TIMEOUT`] for each window.
    pub(crate) fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_waiters();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Waits until the recipient has room for `len` bytes (or has nothing unacknowledged, for a PDU larger than its
    /// window), and counts them as sent. Fails once the acknowledgments ended ([`close`](Self::close)).
    pub(crate) async fn reserve(&self, len: usize) -> crate::Result<()> {
        let deadline = Self::deadline();
        while let Some(changed) = self.try_reserve(len, deadline)? {
            changed.await;
        }
        Ok(())
    }

    /// When a sender that starts to wait now sends beyond the window.
    pub(crate) fn deadline() -> Instant {
        Instant::now() + ACK_TIMEOUT
    }

    /// [`reserve`](Self::reserve) without the wait: when there is no room, what to wait for before trying again.
    pub(crate) fn try_reserve(
        &self,
        len: usize,
        deadline: Instant,
    ) -> crate::Result<Option<impl Future<Output = ()> + Send + '_>> {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        let changed = self.changed.notified();
        let mut window = self.lock();
        if window.closed {
            return Err(crate::Error::protocol(
                "the flow control acknowledgments of the channel ended",
            ));
        }
        let idle = window.available >= i64::from(window.size);
        if window.available < i64::from(len) && !idle {
            if Instant::now() < deadline {
                return Ok(Some(async move {
                    let _ = tokio::time::timeout_at(deadline, changed).await;
                }));
            }
            tracing::warn!(
                sent = window.sent,
                "no flow control acknowledgment from the recipient: sending beyond its window"
            );
            window.available = i64::from(window.size);
        }
        window.sent = window.sent.wrapping_add(len);
        window.available -= i64::from(len);
        Ok(None)
    }

    /// Takes an acknowledgment: `false` if it is for another channel.
    pub(crate) fn acknowledged(&self, ack: &FlowControlAck) -> bool {
        let mut window = self.lock();
        if ack.channel_cookie != window.cookie {
            return false;
        }
        let unacknowledged = window.sent.wrapping_sub(ack.bytes_received);
        window.available = i64::from(ack.available_window) - i64::from(unacknowledged);
        if window.available < 0 || ack.available_window > window.size {
            tracing::debug!(
                ?ack,
                sent = window.sent,
                "a flow control acknowledgment out of the window"
            );
        }
        drop(window);
        self.changed.notify_waiters();
        true
    }
}

/// Applies the flow control acknowledgments of an RTS PDU to `window`; whether it had one.
pub(crate) fn acknowledge_sent(rts: &RtsPdu, window: &SendWindow) -> bool {
    let mut found = false;
    for command in &rts.commands {
        if let RtsCommand::FlowControlAck(ack) = command {
            found = true;
            if window.acknowledged(ack) {
                tracing::trace!(bytes_received = ack.bytes_received, "flow control acknowledgment");
            }
        }
    }
    found
}

/// Takes the acknowledgments a connection carries back to the sender (the rest of what it reads is dropped).
pub(crate) async fn read_acks<R: AsyncRead + Unpin>(mut stream: R, window: std::sync::Arc<SendWindow>) {
    while let Ok(pdu) = read_pdu(&mut stream).await {
        if let Ok(rts) = RtsPdu::decode(&pdu) {
            acknowledge_sent(&rts, &window);
        }
    }
    window.close();
}

/// The receive window an RTS PDU announces.
pub(crate) fn receive_window(rts: &RtsPdu) -> Option<u32> {
    rts.find(|c| match c {
        RtsCommand::ReceiveWindowSize(size) => Some(*size),
        _ => None,
    })
}

/// The channel cookie of a CONN/A1, CONN/A2, CONN/B1 or CONN/B2: the second cookie, after the connection's.
pub(crate) fn channel_cookie(rts: &RtsPdu) -> Option<Uuid> {
    rts.commands
        .iter()
        .filter_map(|c| match c {
            RtsCommand::Cookie(cookie) => Some(*cookie),
            _ => None,
        })
        .nth(1)
}

/// The receiving side of a channel.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReceiveWindow {
    cookie: Uuid,
    size: u32,
    received: u32,
    unacknowledged: u32,
}

impl ReceiveWindow {
    pub(crate) fn new(cookie: Uuid, size: u32) -> Self {
        Self {
            cookie,
            size,
            received: 0,
            unacknowledged: 0,
        }
    }

    /// Counts an RPC PDU consumed: the acknowledgment to send once half of the window is used.
    pub(crate) fn consumed(&mut self, len: usize) -> Option<FlowControlAck> {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        self.received = self.received.wrapping_add(len);
        self.unacknowledged = self.unacknowledged.saturating_add(len);
        if self.unacknowledged < self.size / 2 {
            return None;
        }
        self.unacknowledged = 0;
        Some(FlowControlAck {
            bytes_received: self.received,
            available_window: self.size,
            channel_cookie: self.cookie,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_sender_waits_for_room() {
        let cookie = Uuid::new(1, 2, 3, [4; 8]);
        let window = std::sync::Arc::new(SendWindow::new(cookie, 100));
        window.reserve(60).await.unwrap();
        window.reserve(40).await.unwrap();
        // Full: the next PDU waits for an acknowledgment.
        let waiting = tokio::spawn({
            let window = std::sync::Arc::clone(&window);
            async move { window.reserve(30).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        // Another channel's acknowledgment changes nothing.
        let other = FlowControlAck {
            bytes_received: 100,
            available_window: 100,
            channel_cookie: Uuid::new(9, 9, 9, [9; 8]),
        };
        assert!(!window.acknowledged(&other));
        assert!(window.acknowledged(&FlowControlAck {
            bytes_received: 60,
            available_window: 100,
            channel_cookie: cookie,
        }));
        waiting.await.unwrap().unwrap();
        // 130 sent, 60 acknowledged with a window of 100: 30 left.
        assert_eq!(window.lock().available, 30);
        // A PDU larger than the window goes once nothing is outstanding.
        window.reset(cookie, Some(10));
        window.reserve(50).await.unwrap();
        assert_eq!(window.lock().sent, 50);
    }

    /// A sender waiting for an acknowledgment that can no longer come (the channel carrying them closed) fails at
    /// once, instead of waiting 30 s for each window before sending into a dead connection.
    #[tokio::test(start_paused = true)]
    async fn a_closed_window_fails_its_senders() {
        let window = std::sync::Arc::new(SendWindow::new(Uuid::new(1, 2, 3, [4; 8]), 100));
        window.reserve(100).await.unwrap();
        let waiting = tokio::spawn({
            let window = std::sync::Arc::clone(&window);
            async move { window.reserve(30).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        window.close();
        let result = tokio::time::timeout(Duration::from_secs(1), waiting).await;
        assert!(result.expect("the sender still waits").unwrap().is_err());
        assert!(window.reserve(1).await.is_err());
    }

    #[test]
    fn the_recipient_acknowledges_half_windows() {
        let cookie = Uuid::new(1, 2, 3, [4; 8]);
        let mut window = ReceiveWindow::new(cookie, 100);
        assert!(window.consumed(30).is_none());
        let ack = window.consumed(30).unwrap();
        assert_eq!((ack.bytes_received, ack.available_window), (60, 100));
        assert!(window.consumed(49).is_none());
    }
}
