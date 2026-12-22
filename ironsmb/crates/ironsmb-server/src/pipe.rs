//! Named pipes on `IPC$`. The server serves `\PIPE\srvsvc` itself (DCE/RPC with the one call clients use to
//! list shares, `NetrShareEnum` ([MS-SRVS] 3.1.4.8), at information level 1), and any pipe given to
//! [`ServerConfig::with_pipe`](crate::ServerConfig::with_pipe).

use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use ironsmb_pdu::NtStatus;
use ironsmb_pdu::rpc::{
    MAX_FRAGMENT, NCA_S_OP_RNG_ERROR, NCA_S_PROTO_ERROR, NDR, NetShareEnumRequest, NetShareEnumResponse,
    OPNUM_NETR_SHARE_ENUM, Pdu, SRVSVC, ShareInfo1,
};
use tokio::sync::{Notify, mpsc};
use tracing::debug;

/// `ERROR_INVALID_LEVEL`.
const ERROR_INVALID_LEVEL: u32 = 124;
/// Bind rejection reason: abstract syntax not supported.
const ABSTRACT_SYNTAX_NOT_SUPPORTED: u16 = 1;
/// Bind rejection reason: proposed transfer syntaxes not supported.
const TRANSFER_SYNTAXES_NOT_SUPPORTED: u16 = 2;

/// Largest stub of a fragmented request: a client may not make the server keep more.
const MAX_REQUEST: usize = 1024 * 1024;
/// Length of the common header of an RPC PDU, the least a fragment has.
const PDU_HEADER: usize = 16;

/// A named pipe served by the test server (message mode): what clients write reaches [`PipeHandler::write`],
/// and reads return the messages of [`PipeHandler::next_message`], in parts when a read is too small.
///
/// A READ or `FSCTL_PIPE_TRANSCEIVE` that finds no message waits for one (the response goes async). A handler
/// whose messages come later, from another task, wakes the connection with the [`PipeWaker`] it is given so that
/// the waiting requests are answered; [`async_pipe`] does all of this over channels.
pub trait PipeHandler: Send {
    /// Takes what the client wrote (one WRITE, or the input of `FSCTL_PIPE_TRANSCEIVE`).
    fn write(&mut self, data: &[u8]);
    /// The next message for the client, if one is ready.
    fn next_message(&mut self) -> Option<Vec<u8>>;
    /// Called once when the pipe is opened: `waker` makes the connection look for messages again.
    fn set_waker(&mut self, waker: PipeWaker) {
        let _ = waker;
    }
}

/// Makes a connection look at its pipes again, for the requests waiting on them.
#[derive(Debug, Clone)]
pub struct PipeWaker(pub(crate) Arc<Notify>);

impl PipeWaker {
    pub fn wake(&self) {
        // A stored permit covers a wake that comes before the connection waits.
        self.0.notify_one();
    }
}

/// The task side of an [`async_pipe`] open: what the client writes, and how to answer it.
#[derive(Debug)]
pub struct PipeEnd {
    /// Each WRITE (or `FSCTL_PIPE_TRANSCEIVE` input) of the client; `None` once the client closed the pipe.
    pub incoming: mpsc::UnboundedReceiver<Vec<u8>>,
    /// Sends messages to the client.
    pub outgoing: PipeSender,
}

/// Sends messages to the client of an [`async_pipe`] open.
#[derive(Debug, Clone)]
pub struct PipeSender {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    waker: Arc<Mutex<Option<PipeWaker>>>,
}

impl PipeSender {
    /// Queues `message` for the client's next READ or transceive, answering one that waits; `false` once the
    /// pipe is closed.
    pub fn send(&self, message: Vec<u8>) -> bool {
        if self.tx.send(message).is_err() {
            return false;
        }
        if let Some(waker) = self.waker.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            waker.wake();
        }
        true
    }
}

/// A pipe served by a task: each open spawns `serve` (on the current Tokio runtime) with its [`PipeEnd`], which
/// answers whenever it likes, for example after a round trip to another server. The task ends when the client
/// closes the pipe (its `incoming` ends) or on its own.
pub fn async_pipe<F, Fut>(serve: F) -> PipeFactory
where
    F: Fn(PipeEnd) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    Arc::new(move || {
        let (to_task, incoming) = mpsc::unbounded_channel();
        let (tx, from_task) = mpsc::unbounded_channel();
        let waker = Arc::new(Mutex::new(None));
        let end = PipeEnd {
            incoming,
            outgoing: PipeSender {
                tx,
                waker: Arc::clone(&waker),
            },
        };
        tokio::spawn(serve(end));
        Box::new(ChannelPipe {
            to_task,
            from_task,
            waker,
        })
    })
}

/// The server side of an [`async_pipe`] open.
struct ChannelPipe {
    to_task: mpsc::UnboundedSender<Vec<u8>>,
    from_task: mpsc::UnboundedReceiver<Vec<u8>>,
    waker: Arc<Mutex<Option<PipeWaker>>>,
}

impl PipeHandler for ChannelPipe {
    fn write(&mut self, data: &[u8]) {
        // A task that ended answers nothing more: the client's reads keep waiting, as on a silent pipe.
        let _ = self.to_task.send(data.to_vec());
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.from_task.try_recv().ok()
    }

    fn set_waker(&mut self, waker: PipeWaker) {
        *self.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(waker);
    }
}

/// Makes the handler of each open of a pipe.
pub type PipeFactory = Arc<dyn Fn() -> Box<dyn PipeHandler> + Send + Sync>;

/// A pipe that answers each write with the same bytes, as one message.
#[derive(Debug, Default)]
pub struct EchoPipe {
    messages: VecDeque<Vec<u8>>,
}

impl PipeHandler for EchoPipe {
    fn write(&mut self, data: &[u8]) {
        self.messages.push_back(data.to_vec());
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.messages.pop_front()
    }
}

/// `name` without a leading `\PIPE\`.
pub(crate) fn bare_name(name: &str) -> &str {
    let name = name.trim_start_matches('\\');
    name.get(..5)
        .filter(|p| p.eq_ignore_ascii_case("PIPE\\"))
        .map_or(name, |_| name.get(5..).unwrap_or_default())
}

/// Pipe names the server serves itself.
pub(crate) fn is_known(name: &str) -> bool {
    bare_name(name).eq_ignore_ascii_case("srvsvc")
}

/// What a client may write to a pipe without reading a message: the handler keeps it, or its answers.
const MAX_UNREAD: usize = 16 << 20;

/// An open pipe: its handler and the rest of a message read in parts.
pub(crate) struct OpenPipe {
    handler: Box<dyn PipeHandler>,
    current: Option<Vec<u8>>,
    /// The bytes written since the client last read a message, or found none.
    unread: usize,
}

impl OpenPipe {
    pub(crate) fn new(mut handler: Box<dyn PipeHandler>, waker: PipeWaker) -> Self {
        handler.set_waker(waker);
        Self {
            handler,
            current: None,
            unread: 0,
        }
    }

    /// Fails with `STATUS_INSUFFICIENT_RESOURCES` when the client only writes.
    pub(crate) fn write(&mut self, data: &[u8]) -> Result<(), NtStatus> {
        if self.unread + data.len() > MAX_UNREAD {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        self.unread += data.len();
        self.handler.write(data);
        Ok(())
    }

    /// Reads up to `max` bytes of the next message; `true` when the message has more (`STATUS_BUFFER_OVERFLOW`).
    pub(crate) fn read(&mut self, max: usize) -> Option<(Vec<u8>, bool)> {
        let mut message = match self.current.take() {
            Some(message) => message,
            None => {
                self.unread = 0;
                self.handler.next_message()?
            }
        };
        if message.len() > max {
            let rest = message.split_off(max);
            self.current = Some(rest);
            return Some((message, true));
        }
        Some((message, false))
    }
}

/// State of an open srvsvc pipe. Every PDU the server writes is one pipe message.
pub(crate) struct SrvsvcPipe {
    shares: Vec<ShareInfo1>,
    input: Vec<u8>,
    output: VecDeque<Vec<u8>>,
    /// The presentation contexts accepted by the bind.
    bound_contexts: Vec<u16>,
    max_xmit: u16,
    /// Stub of a fragmented request being received.
    request: Vec<u8>,
}

impl PipeHandler for SrvsvcPipe {
    fn write(&mut self, data: &[u8]) {
        self.take(data);
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.output.pop_front()
    }
}

impl SrvsvcPipe {
    pub(crate) fn new(shares: Vec<ShareInfo1>) -> Self {
        Self {
            shares,
            input: Vec::new(),
            output: VecDeque::new(),
            bound_contexts: Vec::new(),
            max_xmit: MAX_FRAGMENT,
            request: Vec::new(),
        }
    }

    /// Takes PDUs written by the client; answers each complete one.
    fn take(&mut self, data: &[u8]) {
        self.input.extend_from_slice(data);
        let input = std::mem::take(&mut self.input);
        let mut rest = input.as_slice();
        while let Some(len) = Pdu::frame_len(rest)
            && let Some((frame, after)) = rest.split_at_checked(len)
        {
            if len < PDU_HEADER {
                // Where the next PDU begins is unknown.
                self.refuse("fragment shorter than its header");
                return;
            }
            rest = after;
            let replies = match Pdu::decode(frame) {
                Ok(pdu) => self.handle(pdu),
                Err(error) => {
                    debug!(%error, "malformed RPC PDU");
                    vec![Pdu::Fault {
                        call_id: 0,
                        status: NCA_S_PROTO_ERROR,
                    }]
                }
            };
            for reply in replies {
                match reply.encode() {
                    Ok(bytes) => self.output.push_back(bytes),
                    Err(error) => debug!(%error, "failed to encode an RPC PDU"),
                }
            }
        }
        self.input = rest.to_vec();
    }

    /// Answers something that is not an RPC PDU.
    fn refuse(&mut self, reason: &str) {
        debug!(reason, "malformed RPC PDU");
        let fault = Pdu::Fault {
            call_id: 0,
            status: NCA_S_PROTO_ERROR,
        };
        self.output.extend(fault.encode().ok());
    }

    fn handle(&mut self, pdu: Pdu) -> Vec<Pdu> {
        match pdu {
            Pdu::Bind {
                call_id,
                max_recv_frag,
                contexts,
                ..
            } => {
                self.max_xmit = max_recv_frag.clamp(256, MAX_FRAGMENT);
                self.bound_contexts.clear();
                let results = contexts
                    .iter()
                    .map(|(id, abstract_syntax, transfer)| {
                        if *abstract_syntax != SRVSVC {
                            (
                                2,
                                ABSTRACT_SYNTAX_NOT_SUPPORTED,
                                ironsmb_pdu::rpc::SyntaxId {
                                    uuid: [0; 16],
                                    version: 0,
                                },
                            )
                        } else if transfer.contains(&NDR) {
                            self.bound_contexts.push(*id);
                            (0, 0, NDR)
                        } else {
                            (
                                2,
                                TRANSFER_SYNTAXES_NOT_SUPPORTED,
                                ironsmb_pdu::rpc::SyntaxId {
                                    uuid: [0; 16],
                                    version: 0,
                                },
                            )
                        }
                    })
                    .collect();
                vec![Pdu::BindAck {
                    call_id,
                    max_xmit_frag: self.max_xmit,
                    max_recv_frag: MAX_FRAGMENT,
                    assoc_group_id: 0x53F0,
                    secondary_address: "\\PIPE\\srvsvc".to_owned(),
                    results,
                }]
            }
            Pdu::Request {
                call_id,
                context_id,
                opnum,
                first,
                last,
                stub,
            } => {
                if !self.bound_contexts.contains(&context_id) {
                    return vec![Pdu::Fault {
                        call_id,
                        status: NCA_S_PROTO_ERROR,
                    }];
                }
                if first {
                    self.request.clear();
                }
                if self.request.len() + stub.len() > MAX_REQUEST {
                    self.request = Vec::new();
                    return vec![Pdu::Fault {
                        call_id,
                        status: NCA_S_PROTO_ERROR,
                    }];
                }
                self.request.extend(stub);
                if !last {
                    return Vec::new();
                }
                let stub = std::mem::take(&mut self.request);
                match opnum {
                    OPNUM_NETR_SHARE_ENUM => {
                        let response = self.share_enum(&stub);
                        Pdu::response_fragments(call_id, context_id, &response.encode(), self.max_xmit)
                    }
                    other => {
                        debug!(opnum = other, "srvsvc operation not implemented");
                        vec![Pdu::Fault {
                            call_id,
                            status: NCA_S_OP_RNG_ERROR,
                        }]
                    }
                }
            }
            other => vec![Pdu::Fault {
                call_id: other.call_id(),
                status: NCA_S_PROTO_ERROR,
            }],
        }
    }

    fn share_enum(&self, stub: &[u8]) -> NetShareEnumResponse {
        let level = NetShareEnumRequest::decode(stub).map_or(u32::MAX, |r| r.level);
        if level != 1 {
            return NetShareEnumResponse {
                shares: Vec::new(),
                total_entries: 0,
                resume_handle: None,
                status: ERROR_INVALID_LEVEL,
            };
        }
        NetShareEnumResponse {
            total_entries: u32::try_from(self.shares.len()).unwrap_or(u32::MAX),
            shares: self.shares.clone(),
            resume_handle: Some(0),
            status: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_names() {
        assert!(is_known("srvsvc"));
        assert!(is_known("\\PIPE\\SrvSvc"));
        assert!(!is_known("lsarpc"));
    }

    /// A fragment length of zero never moves past the PDU: the server used to answer it for ever.
    #[test]
    fn a_fragment_shorter_than_its_header_is_refused_once() {
        let mut pipe = SrvsvcPipe::new(Vec::new());
        pipe.write(&[0; 40]);
        let fault = pipe.next_message().expect("a fault");
        assert!(matches!(Pdu::decode(&fault), Ok(Pdu::Fault { .. })));
        assert_eq!(pipe.next_message(), None);
    }

    /// Every context the bind accepted can be used, not only the first.
    #[test]
    fn requests_use_any_accepted_context() {
        let mut pipe = SrvsvcPipe::new(Vec::new());
        let bind = Pdu::Bind {
            call_id: 1,
            max_xmit_frag: MAX_FRAGMENT,
            max_recv_frag: MAX_FRAGMENT,
            contexts: vec![(0, SRVSVC, vec![NDR]), (1, SRVSVC, vec![NDR])],
        };
        pipe.write(&bind.encode().expect("encode"));
        let ack = pipe.next_message().expect("answer");
        let Ok(Pdu::BindAck { results, .. }) = Pdu::decode(&ack) else {
            panic!("no BIND_ACK");
        };
        assert!(results.iter().all(|(result, _, _)| *result == 0));
        for context_id in [0, 1] {
            let request = Pdu::Request {
                call_id: 2,
                context_id,
                opnum: OPNUM_NETR_SHARE_ENUM,
                first: true,
                last: true,
                stub: NetShareEnumRequest::new("server").encode(),
            };
            pipe.write(&request.encode().expect("encode"));
            let answer = Pdu::decode(&pipe.next_message().expect("answer"));
            assert!(matches!(answer, Ok(Pdu::Response { .. })), "{context_id}: {answer:?}");
        }
    }

    /// Fragments without a last one do not pile up.
    #[test]
    fn a_fragmented_request_has_a_limit() {
        let mut pipe = SrvsvcPipe::new(Vec::new());
        pipe.bound_contexts = vec![0];
        let fragment = Pdu::Request {
            call_id: 1,
            context_id: 0,
            opnum: OPNUM_NETR_SHARE_ENUM,
            first: false,
            last: false,
            stub: vec![0; 4000],
        }
        .encode()
        .expect("encode");
        for _ in 0..400 {
            pipe.write(&fragment);
        }
        assert!(pipe.request.len() <= MAX_REQUEST);
        assert!(pipe.next_message().is_some(), "a fault");
    }

    #[test]
    fn long_messages_are_read_in_parts() {
        let mut pipe = OpenPipe::new(Box::new(EchoPipe::default()), PipeWaker(Arc::default()));
        pipe.write(&[1; 10]).unwrap();
        assert_eq!(pipe.read(4), Some((vec![1; 4], true)));
        assert_eq!(pipe.read(4), Some((vec![1; 4], true)));
        assert_eq!(pipe.read(4), Some((vec![1; 2], false)));
        assert_eq!(pipe.read(4), None);
    }
}
