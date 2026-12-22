//! The server end of a named pipe (`ncacn_np`), sans I/O: an SMB server hands it what the client wrote to the
//! pipe and takes back the messages to return, one per PDU.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::connection::{ConnectionConfig, Event, ServerConnection};
use crate::service::{CallInfo, Services};
#[cfg(feature = "tokio")]
use crate::{
    connection::{IncomingCall, ResponseStream},
    service::{InputParts, Outbox, OutputParts, StubInput, StubOutput},
};

/// The offset and size of `frag_length` in the common PDU header.
const FRAG_LENGTH: core::ops::Range<usize> = 8..10;
const HEADER_SIZE: usize = 16;

/// The RPC server of a named pipe: [`PipeEndpoint::open`] makes the [`PipeServer`] of each open of the pipe,
/// each its own association (and association group).
#[derive(Clone)]
pub struct PipeEndpoint {
    services: Services,
    config: Arc<ConnectionConfig>,
    next_group: Arc<AtomicU32>,
}

impl core::fmt::Debug for PipeEndpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PipeEndpoint")
            .field("services", &self.services)
            .finish_non_exhaustive()
    }
}

impl PipeEndpoint {
    /// The endpoint of `services`, with the interfaces of `config` set to theirs (as [`Server::new`](crate::Server)).
    pub fn new(services: Services, mut config: ConnectionConfig) -> Self {
        config.interfaces = services.interfaces();
        Self {
            services,
            config: Arc::new(config),
            next_group: Arc::new(AtomicU32::new(0x2000)),
        }
    }

    /// The server end of a new open of the pipe.
    pub fn open(&self) -> PipeServer {
        let group = self.next_group.fetch_add(1, Ordering::Relaxed);
        PipeServer::new(self.services.clone(), Arc::clone(&self.config), group)
    }
}

/// What the client may leave unread when it writes more: a large answer, and as much again.
const MAX_UNREAD: usize = 2 * ironmsrpc_connector::MAX_STUB_SIZE;

/// The messages the client has not read yet.
#[derive(Default)]
struct Output {
    messages: VecDeque<Vec<u8>>,
    size: usize,
}

impl Output {
    fn push(&mut self, message: Vec<u8>) {
        self.size += message.len();
        self.messages.push_back(message);
    }

    fn extend(&mut self, messages: impl IntoIterator<Item = Vec<u8>>) {
        for message in messages {
            self.push(message);
        }
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let message = self.messages.pop_front()?;
        self.size -= message.len();
        Some(message)
    }
}

/// One open of an RPC named pipe, serving `services` on its own association.
///
/// [`PipeServer::write`] takes the bytes of a WRITE (or the input of `FSCTL_PIPE_TRANSCEIVE`), which may hold part
/// of a PDU or several; [`PipeServer::next_message`] returns the PDUs to send back, each as one pipe message.
/// The calls run synchronously, inside `write`. ironsmb-server's `PipeHandler` has this shape.
///
/// With the `tokio` feature, operations a service marks as streaming ([`Service::streams`](crate::Service::streams))
/// run on a thread of their own from their first request fragment: `call_streaming` reads the request as the
/// client writes it, and what it writes before the end of the request comes out of
/// [`next_message`](Self::next_message) (the client reads while it writes). The write of the request's last
/// fragment returns once the call is done, its whole response queued, since a pipe READ waiting for a message
/// is only answered after a write. Other calls wait until it ends.
pub struct PipeServer {
    connection: ServerConnection,
    services: Services,
    input: Vec<u8>,
    output: Output,
    closed: bool,
    #[cfg(feature = "tokio")]
    stream: Option<PipeStream>,
    /// Events of other calls, while a call streams.
    #[cfg(feature = "tokio")]
    waiting: VecDeque<Event>,
    #[cfg(feature = "tokio")]
    waiting_size: usize,
}

/// A streaming call of a pipe.
#[cfg(feature = "tokio")]
struct PipeStream {
    call: IncomingCall,
    input: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    received: usize,
    outbox: Arc<std::sync::Mutex<Outbox>>,
    response: ResponseStream,
    worker: std::thread::JoinHandle<Result<(), u32>>,
}

impl core::fmt::Debug for PipeServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PipeServer")
            .field("services", &self.services)
            .field("buffered", &self.input.len())
            .field("pending", &self.output.messages.len())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl PipeServer {
    fn new(services: Services, config: Arc<ConnectionConfig>, assoc_group_id: u32) -> Self {
        Self {
            connection: ServerConnection::new(config, assoc_group_id),
            services,
            input: Vec::new(),
            output: Output::default(),
            closed: false,
            #[cfg(feature = "tokio")]
            stream: None,
            #[cfg(feature = "tokio")]
            waiting: VecDeque::new(),
            #[cfg(feature = "tokio")]
            waiting_size: 0,
        }
        .streaming()
    }

    #[cfg(feature = "tokio")]
    fn streaming(mut self) -> Self {
        let services = self.services.clone();
        self.connection.set_streaming(Arc::new(move |interface, opnum| {
            services.find(interface).is_some_and(|s| s.streams(opnum))
        }));
        self
    }

    #[cfg(not(feature = "tokio"))]
    fn streaming(self) -> Self {
        self
    }

    /// Whether the association ended (a protocol error, or the server closed it); later writes are ignored.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Takes bytes the client wrote, and runs the calls of the whole PDUs among them.
    pub fn write(&mut self, data: &[u8]) {
        if self.closed {
            return;
        }
        self.input.extend_from_slice(data);
        while let Some(pdu) = self.next_pdu() {
            if let Err(error) = self.handle(&pdu) {
                tracing::debug!(%error, "named pipe association ended");
                self.end();
                return;
            }
        }
    }

    /// The next PDU for the client, if one is ready.
    pub fn next_message(&mut self) -> Option<Vec<u8>> {
        #[cfg(feature = "tokio")]
        if self.output.messages.is_empty()
            && let Err(error) = self.drain_stream()
        {
            tracing::debug!(%error, "named pipe association ended");
            self.end();
        }
        self.output.pop()
    }

    fn end(&mut self) {
        self.closed = true;
        self.input.clear();
        #[cfg(feature = "tokio")]
        self.abort_stream();
    }

    fn next_pdu(&mut self) -> Option<Vec<u8>> {
        let length = usize::from(u16::from_le_bytes(self.input.get(FRAG_LENGTH)?.try_into().ok()?));
        if length < HEADER_SIZE {
            // Not a PDU: let the connection reject it.
            return Some(core::mem::take(&mut self.input));
        }
        if self.input.len() < length {
            return None;
        }
        let rest = self.input.split_off(length);
        Some(core::mem::replace(&mut self.input, rest))
    }

    fn handle(&mut self, pdu: &[u8]) -> crate::ServerResult<()> {
        if self.output.size > MAX_UNREAD {
            return Err(crate::ServerError::protocol(
                "the client writes without reading its answers",
            ));
        }
        let events = self.connection.receive(pdu)?;
        #[cfg(feature = "tokio")]
        {
            for event in events {
                self.event(event)?;
                self.resume()?;
            }
            self.drain_stream()
        }
        #[cfg(not(feature = "tokio"))]
        self.run(events)
    }

    #[cfg(feature = "tokio")]
    fn is_of_stream(&self, event: &Event) -> bool {
        let (Event::StreamPart { call_id, .. } | Event::StreamAborted { call_id }) = event else {
            return false;
        };
        self.stream.as_ref().is_some_and(|s| s.call.call_id == *call_id)
    }

    /// Handles an event now, or keeps it for the end of the streaming call.
    #[cfg(feature = "tokio")]
    fn event(&mut self, event: Event) -> crate::ServerResult<()> {
        if self.stream.is_some() && !self.is_of_stream(&event) {
            self.waiting_size = self.waiting_size.saturating_add(crate::driver::waiting_size(&event));
            if self.waiting_size > crate::driver::MAX_WAITING {
                return Err(crate::ServerError::protocol(
                    "too many calls sent during a streaming call",
                ));
            }
            self.waiting.push_back(event);
            return Ok(());
        }
        match event {
            Event::StreamStart { call, last } => self.start_stream(call, last),
            Event::StreamPart { stub, last, .. } if self.stream.is_some() => self.stream_part(stub, last),
            Event::StreamAborted { .. } if self.stream.is_some() => {
                self.abort_stream();
                Ok(())
            }
            // Parts of a call that ended.
            Event::StreamPart { .. } | Event::StreamAborted { .. } => Ok(()),
            other => self.run(vec![other]),
        }
    }

    /// Goes on with what waited for a streaming call that ended, up to the end of the next one that needs more.
    #[cfg(feature = "tokio")]
    fn resume(&mut self) -> crate::ServerResult<()> {
        while self.stream.is_none() && !self.closed {
            let Some(event) = self.waiting.pop_front() else {
                self.waiting_size = 0;
                break;
            };
            self.event(event)?;
            if self.stream.is_some() {
                // What came of this call meanwhile.
                for event in core::mem::take(&mut self.waiting) {
                    if self.is_of_stream(&event) {
                        self.event(event)?;
                    } else {
                        self.waiting.push_back(event);
                    }
                }
                self.waiting_size = self.waiting.iter().map(crate::driver::waiting_size).sum();
            }
        }
        Ok(())
    }

    fn run(&mut self, events: Vec<Event>) -> crate::ServerResult<()> {
        for event in events {
            match event {
                Event::Send(pdu) => self.output.push(pdu),
                Event::Refuse {
                    call_id,
                    context_id,
                    status,
                } => self.output.push(self.connection.refuse(call_id, context_id, status)?),
                Event::Close => {
                    self.end();
                    return Ok(());
                }
                Event::Call(call) => {
                    let client = self.connection.client_name();
                    let info = CallInfo {
                        call_id: call.call_id,
                        syntax: call.context.syntax,
                        object: call.object,
                        client: client.as_deref(),
                        auth_level: self.connection.auth_level(),
                        verified: call.verification.is_some(),
                    };
                    let result = self
                        .services
                        .dispatch(&call.context.interface, &info, call.opnum, &call.stub);
                    self.output.extend(self.connection.respond(&call, result)?);
                }
                // Handled before (with the `tokio` feature), or never sent.
                Event::StreamStart { .. } | Event::StreamPart { .. } | Event::StreamAborted { .. } => {}
            }
        }
        Ok(())
    }
}

/// The client closed the pipe: its streaming call learns so, as over the other transports.
#[cfg(feature = "tokio")]
impl Drop for PipeServer {
    fn drop(&mut self) {
        self.abort_stream();
    }
}

#[cfg(feature = "tokio")]
impl PipeServer {
    fn start_stream(&mut self, call: IncomingCall, last: bool) -> crate::ServerResult<()> {
        let Some(service) = self.services.find(&call.context.interface).cloned() else {
            let fragments = self
                .connection
                .respond(&call, Err(ironmsrpc_pdu::status::NCA_S_UNK_IF))?;
            self.output.extend(fragments);
            return Ok(());
        };
        let (input, parts) = tokio::sync::mpsc::unbounded_channel();
        let outbox = Arc::new(std::sync::Mutex::new(Outbox::default()));
        let client = self.connection.client_name();
        let auth_level = self.connection.auth_level();
        let (call_id, syntax, object, opnum) = (call.call_id, call.context.syntax, call.object, call.opnum);
        let shared = Arc::clone(&outbox);
        let worker = std::thread::Builder::new()
            .name("ironmsrpc-pipe-call".to_owned())
            .spawn(move || {
                let info = CallInfo {
                    call_id,
                    syntax,
                    object,
                    client: client.as_deref(),
                    auth_level,
                    verified: false,
                };
                service.call_streaming(
                    &info,
                    opnum,
                    &mut StubInput {
                        parts: InputParts::Unbounded(parts),
                    },
                    &mut StubOutput {
                        parts: OutputParts::Shared(shared),
                    },
                )
            })
            .map_err(|e| crate::ServerError::protocol(format!("cannot start a streaming call: {e}")))?;
        let response = self.connection.start_response(&call);
        let first = call.stub.clone();
        self.stream = Some(PipeStream {
            call,
            input: Some(input),
            received: 0,
            outbox,
            response,
            worker,
        });
        self.stream_part(first, last)
    }

    fn stream_part(&mut self, stub: Vec<u8>, last: bool) -> crate::ServerResult<()> {
        let Some(stream) = self.stream.as_mut() else {
            return Ok(());
        };
        stream.received += stub.len();
        if stream.received > ironmsrpc_connector::MAX_STUB_SIZE {
            return Err(crate::ServerError::protocol("request too large"));
        }
        if let Some(input) = &stream.input {
            // An error: the service stopped reading.
            let _ = input.send(stub);
        }
        if last {
            stream.input = None;
            self.finish_stream()?;
        }
        Ok(())
    }

    /// Turns what the streaming call wrote so far into response fragments.
    fn drain_stream(&mut self) -> crate::ServerResult<()> {
        let Some(stream) = self.stream.as_mut() else {
            return Ok(());
        };
        let parts: Vec<Vec<u8>> = {
            let mut outbox = stream.outbox.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            outbox.parts.drain(..).collect()
        };
        for part in parts {
            let fragments = self.connection.response_part(&mut stream.response, &part)?;
            self.output.extend(fragments);
        }
        Ok(())
    }

    /// Waits for the end of the streaming call, after the last fragment of its request, and queues the rest of its
    /// response. [`resume`](Self::resume) goes on with the calls that waited.
    fn finish_stream(&mut self) -> crate::ServerResult<()> {
        let Some(stream) = self.stream.take() else {
            return Ok(());
        };
        let result = stream
            .worker
            .join()
            .unwrap_or(Err(ironmsrpc_pdu::status::NCA_S_FAULT_UNSPEC));
        let mut response = stream.response;
        let parts: Vec<Vec<u8>> = {
            let mut outbox = stream.outbox.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            outbox.parts.drain(..).collect()
        };
        let fragments = match result {
            Ok(()) => {
                for part in parts {
                    let fragments = self.connection.response_part(&mut response, &part)?;
                    self.output.extend(fragments);
                }
                self.connection.finish_response(response, &[])?
            }
            Err(status) => {
                self.connection
                    .fault_fragments(stream.call.call_id, stream.call.context.context_id, status)?
            }
        };
        self.output.extend(fragments);
        Ok(())
    }

    /// The client orphaned the streaming call, or left: its thread ends on its own, unanswered.
    fn abort_stream(&mut self) {
        if let Some(stream) = self.stream.take() {
            stream
                .outbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .closed = true;
        }
    }
}
