//! The server end of a named pipe (`ncacn_np`), sans I/O: an SMB server hands it what the client wrote to the
//! pipe and takes back the messages to return, one per PDU.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::connection::{ConnectionConfig, Event, ServerConnection};
use crate::service::{CallInfo, Services};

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

/// One open of an RPC named pipe, serving `services` on its own association.
///
/// [`PipeServer::write`] takes the bytes of a WRITE (or the input of `FSCTL_PIPE_TRANSCEIVE`), which may hold part
/// of a PDU or several; [`PipeServer::next_message`] returns the PDUs to send back, each as one pipe message.
/// The calls run synchronously, inside `write`. ironsmb-server's `PipeHandler` has this shape.
pub struct PipeServer {
    connection: ServerConnection,
    services: Services,
    input: Vec<u8>,
    output: VecDeque<Vec<u8>>,
    closed: bool,
}

impl core::fmt::Debug for PipeServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PipeServer")
            .field("services", &self.services)
            .field("buffered", &self.input.len())
            .field("pending", &self.output.len())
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
            output: VecDeque::new(),
            closed: false,
        }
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
                self.closed = true;
                self.input.clear();
                return;
            }
        }
    }

    /// The next PDU for the client, if one is ready.
    pub fn next_message(&mut self) -> Option<Vec<u8>> {
        self.output.pop_front()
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
        for event in self.connection.receive(pdu)? {
            match event {
                Event::Send(pdu) => self.output.push_back(pdu),
                Event::Close => {
                    self.closed = true;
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
                // Calls stream only on connections that ask for it (the Tokio driver).
                Event::StreamStart { .. } | Event::StreamPart { .. } | Event::StreamAborted { .. } => {}
            }
        }
        Ok(())
    }
}
