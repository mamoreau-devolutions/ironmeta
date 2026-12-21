//! The connection under every handle of a [`Client`](crate::Client): requests multiplexed by message ID, without
//! tasks.
//!
//! Nothing runs in the background: whichever request is polled moves the bytes. It writes what the handles
//! queued, reads what arrived, and queues each message for the request it answers, waking that request. A request
//! that gets its message wakes the others, so that one of them takes over watching the transport (a stream keeps
//! the waker of its last reader only). It runs on any executor, wasm-bindgen-futures included.

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use futures_util::io::{AsyncRead, AsyncWrite};
use ironldap_connector::SaslLayer;
use ironldap_pdu::extended::NOTICE_OF_DISCONNECTION_OID;
use ironldap_pdu::{LdapMessage, ProtocolOp, decode_exact, encode_vec, message_len};

use crate::{Error, Result};

/// The largest LDAP message accepted: 64 MiB.
const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

/// What a request received and has not read yet, and who waits for it.
#[derive(Debug, Default)]
struct Route {
    queue: VecDeque<LdapMessage>,
    waker: Option<Waker>,
}

#[derive(Debug)]
pub(crate) struct Mux<S> {
    pub(crate) stream: S,
    pub(crate) layer: Option<SaslLayer>,
    /// Received bytes the SASL layer has not unwrapped yet.
    raw: Vec<u8>,
    /// LDAP bytes not decoded yet.
    plain: Vec<u8>,
    next_id: u32,
    /// Set once the connection ended: every request fails with it.
    closed: Option<String>,
    /// The requests whose responses are awaited, by message ID.
    routes: HashMap<u32, Route>,
    /// Messages queued for the transport, and how much of the front one was written.
    outgoing: VecDeque<Vec<u8>>,
    written: usize,
    unflushed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Mux<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream,
            layer: None,
            raw: Vec::new(),
            plain: Vec::new(),
            next_id: 1,
            closed: None,
            routes: HashMap::new(),
            outgoing: VecDeque::new(),
            written: 0,
            unflushed: false,
        }
    }

    /// The same connection over another stream that wraps this one.
    pub(crate) fn map_stream<T>(self, wrap: impl FnOnce(S) -> T) -> Mux<T> {
        Mux {
            stream: wrap(self.stream),
            layer: self.layer,
            raw: self.raw,
            plain: self.plain,
            next_id: self.next_id,
            closed: self.closed,
            routes: self.routes,
            outgoing: self.outgoing,
            written: self.written,
            unflushed: self.unflushed,
        }
    }

    /// `true` when bytes were received and not decoded.
    pub(crate) fn has_buffered(&self) -> bool {
        !self.raw.is_empty() || !self.plain.is_empty()
    }

    fn take_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = if id >= i32::MAX as u32 { 1 } else { id + 1 };
        id
    }

    /// Queues `op` for the transport under a new message ID, which it returns; with `route`, the responses to it
    /// are kept for [`poll_next`](Self::poll_next) until [`finish`](Self::finish).
    pub(crate) fn enqueue(&mut self, op: ProtocolOp, controls: Vec<ironldap_pdu::Control>, route: bool) -> Result<u32> {
        if let Some(reason) = &self.closed {
            return Err(Error::Closed(reason.clone()));
        }
        let id = self.take_id();
        let bytes = encode_vec(&LdapMessage::new(id, op).with_controls(controls))?;
        let bytes = match &mut self.layer {
            Some(layer) => layer.wrap(&bytes)?,
            None => bytes,
        };
        self.outgoing.push_back(bytes);
        if route {
            self.routes.insert(id, Route::default());
        }
        Ok(id)
    }

    /// Stops keeping the responses to `id`, and wakes the other requests: one of them watches the transport.
    pub(crate) fn finish(&mut self, id: u32) {
        self.routes.remove(&id);
        self.wake_others(id);
    }

    fn wake_others(&mut self, id: u32) {
        for (other, route) in &mut self.routes {
            if *other != id
                && let Some(waker) = route.waker.take()
            {
                waker.wake();
            }
        }
    }

    fn fail(&mut self, reason: String) -> Error {
        self.closed.get_or_insert_with(|| reason.clone());
        for route in self.routes.values_mut() {
            if let Some(waker) = route.waker.take() {
                waker.wake();
            }
        }
        Error::Closed(reason)
    }

    /// Writes and flushes what is queued.
    pub(crate) fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        while let Some(front) = self.outgoing.front() {
            let Some(rest) = front.get(self.written..) else {
                return Poll::Ready(Err(Error::Protocol(String::from("outgoing buffer overrun"))));
            };
            match Pin::new(&mut self.stream).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(self.fail(String::from("the connection closed")))),
                Poll::Ready(Ok(n)) => {
                    self.written += n;
                    self.unflushed = true;
                    if self.written >= front.len() {
                        self.outgoing.pop_front();
                        self.written = 0;
                    }
                }
                Poll::Ready(Err(error)) => {
                    self.fail(format!("write failed: {error}"));
                    return Poll::Ready(Err(Error::Io(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.unflushed {
            match Pin::new(&mut self.stream).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.unflushed = false,
                Poll::Ready(Err(error)) => {
                    self.fail(format!("write failed: {error}"));
                    return Poll::Ready(Err(Error::Io(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    /// The next message answering `id`, moving the bytes of every request meanwhile.
    pub(crate) fn poll_next(&mut self, id: u32, cx: &mut Context<'_>) -> Poll<Result<LdapMessage>> {
        let mut buffer = [0; 16 * 1024];
        loop {
            let Some(route) = self.routes.get_mut(&id) else {
                return Poll::Ready(Err(Error::Protocol(format!("no request {id} is outstanding"))));
            };
            if let Some(message) = route.queue.pop_front() {
                // This request may have been watching the transport: hand it over.
                self.wake_others(id);
                return Poll::Ready(Ok(message));
            }
            if let Some(reason) = &self.closed {
                return Poll::Ready(Err(Error::Closed(reason.clone())));
            }
            if let Poll::Ready(Err(error)) = self.poll_write(cx) {
                return Poll::Ready(Err(error));
            }
            match self.next_message() {
                Ok(Some(message)) => {
                    self.dispatch(message);
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    self.fail(error.to_string());
                    return Poll::Ready(Err(error));
                }
            }
            match Pin::new(&mut self.stream).poll_read(cx, &mut buffer) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(self.fail(String::from("the server closed the connection"))));
                }
                Poll::Ready(Ok(n)) => {
                    let incoming = if self.layer.is_some() {
                        &mut self.raw
                    } else {
                        &mut self.plain
                    };
                    incoming.extend_from_slice(buffer.get(..n).unwrap_or_default());
                }
                Poll::Ready(Err(error)) => {
                    self.fail(format!("read failed: {error}"));
                    return Poll::Ready(Err(Error::Io(error)));
                }
                Poll::Pending => {
                    if let Some(route) = self.routes.get_mut(&id) {
                        route.waker = Some(cx.waker().clone());
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    /// Queues a message for its request; a notice of disconnection ends the connection.
    fn dispatch(&mut self, message: LdapMessage) {
        if message.is_unsolicited() {
            let reason = disconnection_reason(&message);
            self.fail(reason);
            return;
        }
        match self.routes.get_mut(&message.message_id) {
            Some(route) => {
                route.queue.push_back(message);
                if let Some(waker) = route.waker.take() {
                    waker.wake();
                }
            }
            None => tracing::debug!(id = message.message_id, "dropping a message for no outstanding request"),
        }
    }

    /// Replaces the security layer after a bind: bytes received but not unwrapped or decoded yet came after the
    /// bind response, so they belong to the new layer.
    pub(crate) fn replace_layer(&mut self, layer: Option<SaslLayer>) {
        let leftover = if self.layer.is_some() {
            core::mem::take(&mut self.raw)
        } else {
            core::mem::take(&mut self.plain)
        };
        self.layer = layer;
        if self.layer.is_some() {
            self.raw.extend_from_slice(&leftover);
        } else {
            self.plain.extend_from_slice(&leftover);
        }
    }

    /// Decodes the next complete message, if the buffers hold one.
    fn next_message(&mut self) -> Result<Option<LdapMessage>> {
        loop {
            match message_len(&self.plain) {
                Ok(len) if len > MAX_MESSAGE_LEN => {
                    return Err(Error::Protocol(format!("message of {len} bytes")));
                }
                Ok(len) if self.plain.len() >= len => {
                    let message = decode_exact(self.plain.get(..len).unwrap_or_default())?;
                    self.plain.drain(..len);
                    return Ok(Some(message));
                }
                Ok(_) => {}
                Err(e) if e.is_incomplete() => {}
                Err(e) => return Err(e.into()),
            }
            let Some(layer) = &mut self.layer else {
                return Ok(None);
            };
            match layer.buffer_len(&self.raw) {
                Ok(len) if self.raw.len() >= len => {
                    let plain = layer.unwrap(self.raw.get(..len).unwrap_or_default())?;
                    self.raw.drain(..len);
                    self.plain.extend_from_slice(&plain);
                }
                Ok(_) => return Ok(None),
                Err(e) if e.is_incomplete() => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }
}

fn disconnection_reason(message: &LdapMessage) -> String {
    match &message.protocol_op {
        ProtocolOp::ExtendedResponse(response)
            if response.response_name.as_deref() == Some(NOTICE_OF_DISCONNECTION_OID) =>
        {
            format!(
                "notice of disconnection: {} ({})",
                response.result.result_code, response.result.diagnostic_message
            )
        }
        op => format!("unsolicited {}", op.name()),
    }
}
