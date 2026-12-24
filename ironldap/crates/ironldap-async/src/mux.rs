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
use ironldap_connector::{ConnectorError, ReceiveBuffer, ResultLimits, SaslLayer};
use ironldap_pdu::extended::NOTICE_OF_DISCONNECTION_OID;
use ironldap_pdu::{LdapMessage, ProtocolOp, decode_exact, encode_vec, message_id, message_len};

use crate::{Error, Result};

/// The largest LDAP message accepted: 64 MiB.
const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

/// The most a request may have received and not read by default (its encoded messages): past it, the request is abandoned
/// and its next read fails, rather than the memory of a request nobody reads (a change notification search)
/// growing without end.
pub const MAX_UNREAD_BYTES: usize = 16 * 1024 * 1024;

/// Once another request has this much unread (or half the connection's limit), the request reading the transport
/// lets it run before reading on.
const YIELD_BYTES: usize = 256 * 1024;

/// What a request received and has not read yet (with its encoded size), and who waits for it.
#[derive(Debug, Default)]
struct Route {
    queue: VecDeque<(LdapMessage, usize)>,
    unread: usize,
    /// Why it was abandoned, for its reader once the queue is empty. Nothing more is kept.
    failure: Option<Error>,
    waker: Option<Waker>,
}

/// A message received.
struct Received {
    id: u32,
    /// The message, or why it cannot be read.
    message: Result<LdapMessage>,
    /// Its encoded size.
    len: usize,
}

#[derive(Debug)]
pub(crate) struct Mux<S> {
    pub(crate) stream: S,
    pub(crate) layer: Option<SaslLayer>,
    /// Received bytes the SASL layer has not unwrapped yet.
    raw: ReceiveBuffer,
    /// LDAP bytes not decoded yet.
    plain: ReceiveBuffer,
    next_id: u32,
    /// Set once the connection ended: every request fails with it.
    closed: Option<String>,
    /// Set once a write failed: no more requests are sent, while what the server sent before is still read.
    broken: Option<String>,
    /// The message ID of the bind in progress, and whether its response came: what follows it may use another security
    /// layer, and is not decoded before [`continue_bind`](Self::continue_bind) or [`end_bind`](Self::end_bind).
    bind: Option<(u32, bool)>,
    /// The requests sent during a bind, encoded, with their message IDs: they wait for the layer it ends with.
    held: Vec<(u32, Vec<u8>)>,
    /// The requests whose responses are awaited, by message ID.
    routes: HashMap<u32, Route>,
    /// Messages queued for the transport, and how much of the front one was written.
    outgoing: VecDeque<Vec<u8>>,
    written: usize,
    unflushed: bool,
    /// Who waits for [`poll_flush`](Self::poll_flush).
    flushers: Vec<Waker>,
    /// The most a request may have received and not read.
    pub(crate) max_unread: usize,
    /// The most a call gathers.
    pub(crate) result_limits: ResultLimits,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Mux<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream,
            layer: None,
            raw: ReceiveBuffer::default(),
            plain: ReceiveBuffer::default(),
            next_id: 1,
            closed: None,
            broken: None,
            bind: None,
            held: Vec::new(),
            routes: HashMap::new(),
            outgoing: VecDeque::new(),
            written: 0,
            unflushed: false,
            flushers: Vec::new(),
            max_unread: MAX_UNREAD_BYTES,
            result_limits: ResultLimits::default(),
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
            broken: self.broken,
            bind: self.bind,
            held: self.held,
            routes: self.routes,
            outgoing: self.outgoing,
            written: self.written,
            unflushed: self.unflushed,
            flushers: self.flushers,
            max_unread: self.max_unread,
            result_limits: self.result_limits,
        }
    }

    /// `true` when bytes were received and not decoded.
    #[cfg(feature = "rustls")]
    pub(crate) fn has_buffered(&self) -> bool {
        !self.raw.is_empty() || !self.plain.is_empty()
    }

    fn take_id(&mut self) -> u32 {
        loop {
            let id = self.next_id;
            self.next_id = if id >= i32::MAX as u32 { 1 } else { id + 1 };
            // After a wraparound, a long-lived request may still have the id.
            if !self.routes.contains_key(&id) {
                return id;
            }
        }
    }

    /// Queues `op` for the transport under a new message ID, which it returns; with `route`, the responses to it
    /// are kept for [`poll_next`](Self::poll_next) until [`finish`](Self::finish). During a bind, a request waits for
    /// its end (RFC 4511 4.2.1).
    pub(crate) fn enqueue(&mut self, op: ProtocolOp, controls: Vec<ironldap_pdu::Control>, route: bool) -> Result<u32> {
        if let Some(reason) = self.closed.as_ref().or(self.broken.as_ref()) {
            return Err(Error::Closed(reason.clone()));
        }
        let id = self.take_id();
        let is_bind = matches!(op, ProtocolOp::BindRequest(_));
        let bytes = encode_vec(&LdapMessage::new(id, op).with_controls(controls))?;
        if is_bind {
            self.push(&bytes)?;
            self.bind = Some((id, false));
        } else if self.bind.is_some() {
            self.held.push((id, bytes));
        } else {
            self.push(&bytes)?;
        }
        if route {
            self.routes.insert(id, Route::default());
        }
        Ok(id)
    }

    fn push(&mut self, bytes: &[u8]) -> Result<()> {
        let bytes = match &mut self.layer {
            Some(layer) => layer.wrap(bytes)?,
            None => bytes.to_vec(),
        };
        self.outgoing.push_back(bytes);
        Ok(())
    }

    /// The bind goes on with another request.
    pub(crate) fn continue_bind(&mut self) {
        if let Some((_, answered)) = &mut self.bind {
            *answered = false;
        }
        self.wake_all();
    }

    /// The bind is over, with this security layer (`None`: the one there was): the requests held go out.
    pub(crate) fn end_bind(&mut self, layer: Option<Option<SaslLayer>>) {
        if let Some(layer) = layer {
            self.replace_layer(layer);
        }
        self.bind = None;
        for (id, bytes) in core::mem::take(&mut self.held) {
            if self.closed.is_some() {
                break;
            }
            match self.push(&bytes) {
                Ok(()) => {}
                // Too large for the security layer: it fails alone.
                Err(error @ Error::Connector(ConnectorError::Config(_))) => {
                    if let Some(route) = self.routes.get_mut(&id) {
                        route.failure = Some(error);
                    }
                }
                Err(error) => {
                    self.fail(error.to_string());
                }
            }
        }
        self.wake_all();
    }

    /// Drops the request `id` if it waits for the end of a bind: the server never learns of it.
    pub(crate) fn drop_held(&mut self, id: u32) -> bool {
        let count = self.held.len();
        self.held.retain(|(held, _)| *held != id);
        self.held.len() != count
    }

    /// Stops keeping the responses to `id`, and wakes the other requests: one of them watches the transport. A handle
    /// that waits for these responses while another one abandons the request learns that they will not come.
    pub(crate) fn finish(&mut self, id: u32) {
        if let Some(waker) = self.routes.remove(&id).and_then(|route| route.waker) {
            waker.wake();
        }
        self.wake_others(id);
    }

    /// As [`finish`](Self::finish), for a request still in progress: asks the server to stop. The abandon request
    /// leaves with what the other requests, or the next one, write.
    pub(crate) fn abandon(&mut self, id: u32) {
        if self.routes.contains_key(&id) && !self.drop_held(id) {
            let abandon = ProtocolOp::AbandonRequest(ironldap_pdu::AbandonRequest { message_id: id });
            if let Err(error) = self.enqueue(abandon, Vec::new(), false) {
                tracing::debug!(%error, "abandoning a dropped request");
            }
        }
        self.finish(id);
    }

    /// Wakes everyone: one of them watches the transport from now on.
    pub(crate) fn wake_all(&mut self) {
        for route in self.routes.values_mut() {
            if let Some(waker) = route.waker.take() {
                waker.wake();
            }
        }
        self.wake_flushers();
    }

    fn wake_flushers(&mut self) {
        self.flushers.drain(..).for_each(Waker::wake);
    }

    fn wake_others(&mut self, id: u32) {
        self.wake_flushers();
        for (other, route) in &mut self.routes {
            if *other != id
                && let Some(waker) = route.waker.take()
            {
                waker.wake();
            }
        }
    }

    /// Takes no more requests, for this reason; those in progress fail.
    pub(crate) fn close(&mut self, reason: &str) {
        self.fail(reason.to_owned());
    }

    fn fail(&mut self, reason: String) -> Error {
        self.closed.get_or_insert_with(|| reason.clone());
        self.wake_all();
        Error::Closed(reason)
    }

    /// Sends nothing more. The others may still find their responses, or why the server left, in what it sent before.
    fn stop_writing(&mut self, reason: String) {
        self.broken = Some(reason);
        self.outgoing.clear();
        self.written = 0;
        self.unflushed = false;
        self.wake_all();
    }

    /// As [`poll_write`](Self::poll_write), for a caller that waits for nothing else: woken too when another one writes
    /// the rest.
    pub(crate) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let written = self.poll_write(cx);
        if written.is_pending() {
            if !self.flushers.iter().any(|waker| waker.will_wake(cx.waker())) {
                self.flushers.push(cx.waker().clone());
            }
        } else {
            self.wake_flushers();
        }
        written
    }

    /// Writes and flushes what is queued.
    pub(crate) fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        if let Some(reason) = &self.broken {
            return Poll::Ready(Err(Error::Closed(reason.clone())));
        }
        while let Some(front) = self.outgoing.front() {
            let Some(rest) = front.get(self.written..) else {
                return Poll::Ready(Err(Error::Protocol(String::from("outgoing buffer overrun"))));
            };
            match Pin::new(&mut self.stream).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => {
                    let reason = String::from("the connection closed");
                    self.stop_writing(reason.clone());
                    return Poll::Ready(Err(Error::Closed(reason)));
                }
                Poll::Ready(Ok(n)) => {
                    self.written += n;
                    self.unflushed = true;
                    if self.written >= front.len() {
                        self.outgoing.pop_front();
                        self.written = 0;
                    }
                }
                Poll::Ready(Err(error)) => {
                    self.stop_writing(format!("write failed: {error}"));
                    return Poll::Ready(Err(Error::Io(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.unflushed {
            match Pin::new(&mut self.stream).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.unflushed = false,
                Poll::Ready(Err(error)) => {
                    self.stop_writing(format!("write failed: {error}"));
                    return Poll::Ready(Err(Error::Io(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    /// The next message answering `id` and its encoded size, moving the bytes of every request meanwhile.
    pub(crate) fn poll_next(&mut self, id: u32, cx: &mut Context<'_>) -> Poll<Result<(LdapMessage, usize)>> {
        let mut buffer = [0; 16 * 1024];
        let mut write_error = None;
        loop {
            let Some(route) = self.routes.get_mut(&id) else {
                return Poll::Ready(Err(Error::Protocol(format!("no request {id} is outstanding"))));
            };
            if let Some((message, len)) = route.queue.pop_front() {
                route.unread -= len;
                // This request may have been watching the transport: hand it over.
                self.wake_others(id);
                return Poll::Ready(Ok((message, len)));
            }
            if let Some(error) = route.failure.take() {
                self.routes.remove(&id);
                self.wake_others(id);
                return Poll::Ready(Err(error));
            }
            if let Some(reason) = &self.closed {
                return Poll::Ready(Err(Error::Closed(reason.clone())));
            }
            match self.poll_write(cx) {
                Poll::Ready(Ok(())) => self.wake_flushers(),
                Poll::Ready(Err(error)) if self.broken.is_none() => return Poll::Ready(Err(error)),
                Poll::Ready(Err(error)) => {
                    write_error.get_or_insert(error);
                }
                Poll::Pending => {}
            }
            if matches!(self.bind, Some((_, true))) {
                if let Some(route) = self.routes.get_mut(&id) {
                    route.waker = Some(cx.waker().clone());
                }
                return Poll::Pending;
            }
            match self.next_message() {
                Ok(Some(Received {
                    id: other,
                    message,
                    len,
                })) => {
                    match message {
                        Ok(message) => self.dispatch(message, len),
                        // It may be why the server leaves, or what a bind changed.
                        Err(error) if other == 0 || self.bind.is_some_and(|(bind, _)| bind == other) => {
                            self.fail(error.to_string());
                            return Poll::Ready(Err(error));
                        }
                        Err(error) => self.give_up(other, error),
                    }
                    if other != id
                        && self
                            .routes
                            .get(&other)
                            .is_some_and(|route| route.unread > YIELD_BYTES.min(self.max_unread / 2))
                    {
                        // Its request reads it before this one reads on (it was woken).
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) => {
                    self.fail(error.to_string());
                    return Poll::Ready(Err(error));
                }
            }
            let read = Pin::new(&mut self.stream).poll_read(cx, &mut buffer);
            if let Some(reason) = &self.broken
                && !matches!(read, Poll::Ready(Ok(1..)))
            {
                let reason = reason.clone();
                let closed = self.fail(reason);
                return Poll::Ready(Err(write_error.unwrap_or(closed)));
            }
            match read {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(self.fail(String::from("the server closed the connection"))));
                }
                Poll::Ready(Ok(n)) => {
                    let incoming = if self.layer.is_some() {
                        &mut self.raw
                    } else {
                        &mut self.plain
                    };
                    incoming.tail().extend_from_slice(buffer.get(..n).unwrap_or_default());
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
    fn dispatch(&mut self, message: LdapMessage, len: usize) {
        if message.is_unsolicited() {
            let reason = disconnection_reason(&message);
            self.fail(reason);
            return;
        }
        let id = message.message_id;
        if let Some((bind, answered)) = &mut self.bind
            && *bind == id
            && matches!(message.protocol_op, ProtocolOp::BindResponse(_))
        {
            *answered = true;
        }
        match self.routes.get_mut(&id) {
            Some(route) if route.failure.is_some() => {}
            Some(route) => {
                route.unread += len;
                if route.unread > self.max_unread {
                    route.queue.clear();
                    route.unread = 0;
                    let error = Error::Protocol(format!(
                        "request {id} received more than {} bytes not read: it was abandoned",
                        self.max_unread
                    ));
                    self.give_up(id, error);
                } else {
                    route.queue.push_back((message, len));
                    if let Some(waker) = route.waker.take() {
                        waker.wake();
                    }
                }
            }
            None => tracing::debug!(id = message.message_id, "dropping a message for no outstanding request"),
        }
    }

    /// Fails the request `id` once what it received is read, and asks the server to stop.
    fn give_up(&mut self, id: u32, error: Error) {
        let Some(route) = self.routes.get_mut(&id).filter(|route| route.failure.is_none()) else {
            return;
        };
        route.failure = Some(error);
        if let Some(waker) = route.waker.take() {
            waker.wake();
        }
        let abandon = ProtocolOp::AbandonRequest(ironldap_pdu::AbandonRequest { message_id: id });
        if let Err(error) = self.enqueue(abandon, Vec::new(), false) {
            tracing::debug!(%error, "abandoning a request that failed");
        }
    }

    /// Replaces the security layer after a bind: bytes received but not unwrapped or decoded yet came after the
    /// bind response, so they belong to the new layer.
    fn replace_layer(&mut self, layer: Option<SaslLayer>) {
        let leftover = if self.layer.is_some() {
            core::mem::take(&mut self.raw)
        } else {
            core::mem::take(&mut self.plain)
        };
        self.layer = layer;
        if self.layer.is_some() {
            self.raw.tail().extend_from_slice(&leftover);
        } else {
            self.plain.tail().extend_from_slice(&leftover);
        }
    }

    /// The next complete message, if the buffers hold one. Fails when nothing after it can be read either.
    fn next_message(&mut self) -> Result<Option<Received>> {
        loop {
            match message_len(&self.plain) {
                Ok(len) if len > MAX_MESSAGE_LEN => {
                    return Err(Error::Protocol(format!("message of {len} bytes")));
                }
                Ok(len) if self.plain.len() >= len => {
                    let bytes = self.plain.get(..len).unwrap_or_default();
                    let received = Received {
                        id: message_id(bytes)?,
                        message: decode_exact(bytes).map_err(Error::Decode),
                        len,
                    };
                    self.plain.consume(len);
                    return Ok(Some(received));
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
                    self.raw.consume(len);
                    self.plain.tail().extend_from_slice(&plain);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// After the last message id, the ids of requests still in progress are skipped.
    #[test]
    fn message_ids_wrap_around_open_requests() {
        let mut mux = Mux::new(futures_util::io::Cursor::new(Vec::new()));
        let first = mux.enqueue(ProtocolOp::UnbindRequest, Vec::new(), true).unwrap();
        assert_eq!(first, 1);
        mux.next_id = i32::MAX as u32;
        assert_eq!(mux.take_id(), i32::MAX as u32);
        assert_eq!(mux.take_id(), 2);
    }
}
