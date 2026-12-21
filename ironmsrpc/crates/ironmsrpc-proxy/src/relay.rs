//! A sans-I/O relay between an RPC client and server ([C706] 12, [MS-RPCE] 3.3.1).
//!
//! The relay takes whole PDUs from either side ([`Relay::from_client`], [`Relay::from_server`]; a
//! [`PduFramer`] cuts them out of a byte stream) and says what to send to each side. It follows the association
//! from what passes: the contexts offered in binds and alter_contexts and the transfer syntaxes the server
//! accepts, the security package and level, the fragment sizes. It forwards each PDU as it is, byte for byte,
//! except where the [`Filter`] decides otherwise:
//!
//! - a denied bind gets a bind_nak, a denied alter_context a fault, and neither reaches the server;
//! - a denied request gets a fault, and none of its fragments reach the server. On an association that signs
//!   or seals its packets, the connection is then closed ([`Output::close`]): the security context numbers each
//!   protected PDU, so the server would reject the client's next one;
//! - a rewritten request (only when its stub is in the clear) is cut into fragments again.
//!
//! When the filter wants a request's stub, its fragments are held until the last one; otherwise each fragment
//! goes on as soon as it arrives. The filter gets the stub data without the verification trailer that ends a
//! signed request's stub ([MS-RPCE] 2.2.2.13), which goes to the server unchanged.

use std::collections::HashMap;

use ironmsrpc_core::{Decode as _, ReadCursor, encode_vec};
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::{
    AuthLevel, AuthType, BindNak, ContextElement, DEFAULT_MAX_FRAG, Fault, HEADER_SIZE, Pdu, PduBody, PfcFlags,
    REQUEST_HEADER_SIZE, RejectReason, Request, SyntaxId, VerificationTrailer, Version, frame_len,
};

use crate::filter::{BindInfo, Filter, RequestInfo, StubVisibility, Verdict};

/// Upper bound of a stub held for inspection.
pub const MAX_HELD_STUB: usize = 16 * 1024 * 1024;

/// Errors of the relay: the connection should be closed.
#[derive(Debug)]
#[non_exhaustive]
pub enum RelayError {
    /// A PDU could not be decoded or encoded.
    Pdu(String),
    /// A side broke the protocol.
    Protocol(String),
}

impl core::fmt::Display for RelayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pdu(reason) => write!(f, "PDU error: {reason}"),
            Self::Protocol(reason) => write!(f, "protocol error: {reason}"),
        }
    }
}

impl core::error::Error for RelayError {}

pub type RelayResult<T> = Result<T, RelayError>;

fn pdu_error(error: impl core::fmt::Display) -> RelayError {
    RelayError::Pdu(error.to_string())
}

/// What to send after a PDU, in order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Output {
    pub to_server: Vec<Vec<u8>>,
    pub to_client: Vec<Vec<u8>>,
    /// Close both connections once these are sent: a call was denied on an association that protects its
    /// packets, and the server's sequence numbers no longer match the client's.
    pub close: bool,
}

#[derive(Debug, Clone, Copy)]
struct Context {
    interface: SyntaxId,
    syntax: Option<NdrSyntax>,
}

#[derive(Debug)]
enum CallState {
    /// Fragments held until the last one, for the filter to see the stub.
    Holding {
        info: RequestInfo,
        fragments: Vec<Vec<u8>>,
        stub: Vec<u8>,
    },
    /// Forwarded: the server's answer is followed.
    Forwarded {
        info: RequestInfo,
        response: Option<Vec<u8>>,
    },
    /// Denied: the remaining fragments are dropped; `close` once the last one is in.
    Dropped { close: bool },
}

/// The relay of one connection.
pub struct Relay<F: Filter> {
    filter: F,
    contexts: HashMap<u16, Context>,
    /// The contexts offered by each bind or alter_context in flight.
    offers: HashMap<u32, Vec<ContextElement>>,
    auth: Option<(AuthType, AuthLevel)>,
    /// Largest fragment the server receives.
    max_server_recv: u16,
    calls: HashMap<u32, CallState>,
    /// Whether to reassemble responses for [`Filter::on_response`].
    reassemble_responses: bool,
}

impl<F: Filter> core::fmt::Debug for Relay<F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Relay")
            .field("contexts", &self.contexts)
            .field("auth", &self.auth)
            .field("calls", &self.calls.len())
            .finish_non_exhaustive()
    }
}

impl<F: Filter> Relay<F> {
    pub fn new(filter: F) -> Self {
        Self {
            filter,
            contexts: HashMap::new(),
            offers: HashMap::new(),
            auth: None,
            max_server_recv: DEFAULT_MAX_FRAG,
            calls: HashMap::new(),
            reassemble_responses: false,
        }
    }

    /// Reassembles the responses of forwarded calls to give their stubs to [`Filter::on_response`] (when they
    /// are not sealed). They are still forwarded fragment by fragment.
    #[must_use]
    pub fn with_response_stubs(mut self) -> Self {
        self.reassemble_responses = true;
        self
    }

    pub fn filter(&self) -> &F {
        &self.filter
    }

    pub fn filter_mut(&mut self) -> &mut F {
        &mut self.filter
    }

    /// The security package and level of the association, once the client bound with one.
    pub fn auth(&self) -> Option<(AuthType, AuthLevel)> {
        self.auth
    }

    fn level(&self) -> AuthLevel {
        self.auth.map_or(AuthLevel::NONE, |(_, level)| level)
    }

    /// A PDU from the client.
    pub fn from_client(&mut self, pdu: &[u8]) -> RelayResult<Output> {
        let decoded = Pdu::decode(&mut ReadCursor::new(pdu)).map_err(pdu_error)?;
        let call_id = decoded.call_id;
        match decoded.body {
            PduBody::Bind(ref bind) | PduBody::AlterContext(ref bind) => {
                let alter_context = matches!(decoded.body, PduBody::AlterContext(_));
                if let Some(auth) = &decoded.auth
                    && !alter_context
                {
                    self.auth = Some((auth.auth_type, auth.auth_level));
                }
                // Each interface once, though it is offered in one context per transfer syntax.
                let mut interfaces: Vec<SyntaxId> = Vec::new();
                for context in &bind.contexts {
                    let negotiation = context
                        .transfer_syntaxes
                        .iter()
                        .any(|s| s.bind_time_features().is_some());
                    if !negotiation && !interfaces.contains(&context.abstract_syntax) {
                        interfaces.push(context.abstract_syntax);
                    }
                }
                let info = BindInfo {
                    call_id,
                    alter_context,
                    interfaces,
                    auth: decoded.auth.as_ref().map(|a| (a.auth_type, a.auth_level)),
                };
                if !self.filter.on_bind(&info) {
                    tracing::debug!(?info, "bind denied");
                    let answer = if alter_context {
                        fault(call_id, 0, ironmsrpc_pdu::status::ERROR_ACCESS_DENIED)?
                    } else {
                        let nak = BindNak {
                            reject_reason: RejectReason::NOT_SPECIFIED,
                            versions: vec![Version { major: 5, minor: 0 }],
                            extended_error: None,
                        };
                        encode_vec(&Pdu::new(call_id, PduBody::BindNak(nak))).map_err(pdu_error)?
                    };
                    return Ok(Output {
                        to_server: Vec::new(),
                        to_client: vec![answer],
                        close: false,
                    });
                }
                self.offers.insert(call_id, bind.contexts.clone());
                Ok(Output {
                    to_server: vec![pdu.to_vec()],
                    to_client: Vec::new(),
                    close: false,
                })
            }
            PduBody::Request(ref request) => self.request(pdu, &decoded, request),
            PduBody::CoCancel | PduBody::Orphaned => {
                // A held or dropped call never reached the server.
                match self.calls.get(&call_id) {
                    Some(CallState::Holding { .. } | CallState::Dropped { .. }) => {
                        self.calls.remove(&call_id);
                        Ok(Output::default())
                    }
                    _ => Ok(Output {
                        to_server: vec![pdu.to_vec()],
                        to_client: Vec::new(),
                        close: false,
                    }),
                }
            }
            _ => Ok(Output {
                to_server: vec![pdu.to_vec()],
                to_client: Vec::new(),
                close: false,
            }),
        }
    }

    fn request(&mut self, bytes: &[u8], pdu: &Pdu, request: &Request) -> RelayResult<Output> {
        let call_id = pdu.call_id;
        if pdu.is_first_frag() {
            let context = self.contexts.get(&request.context_id).copied();
            let level = self.level();
            let info = RequestInfo {
                call_id,
                context_id: request.context_id,
                interface: context.map(|c| c.interface),
                syntax: context.and_then(|c| c.syntax),
                opnum: request.opnum,
                object: request.object,
                auth_level: level,
                visibility: StubVisibility::of(level),
            };
            if info.visibility != StubVisibility::Sealed && self.filter.wants_stub(&info) {
                self.calls.insert(
                    call_id,
                    CallState::Holding {
                        info,
                        fragments: Vec::new(),
                        stub: Vec::new(),
                    },
                );
            } else {
                let verdict = self.filter.on_request(&info, None);
                if let Some(mut output) = self.apply(verdict, info, None)? {
                    if pdu.is_last_frag()
                        && let Some(CallState::Dropped { close }) = self.calls.remove(&call_id)
                    {
                        output.close = close;
                    }
                    return Ok(output);
                }
            }
        }
        match self.calls.get_mut(&call_id) {
            Some(CallState::Forwarded { .. }) => Ok(Output {
                to_server: vec![bytes.to_vec()],
                to_client: Vec::new(),
                close: false,
            }),
            Some(CallState::Dropped { close }) => {
                let close = *close && pdu.is_last_frag();
                if pdu.is_last_frag() {
                    self.calls.remove(&call_id);
                }
                Ok(Output {
                    close,
                    ..Output::default()
                })
            }
            Some(CallState::Holding { fragments, stub, .. }) => {
                let data = pdu.stub_data().unwrap_or_default();
                if stub.len() + data.len() > MAX_HELD_STUB {
                    return Err(RelayError::Protocol(String::from("request too large to hold")));
                }
                stub.extend_from_slice(data);
                fragments.push(bytes.to_vec());
                if !pdu.is_last_frag() {
                    return Ok(Output::default());
                }
                let Some(CallState::Holding { info, fragments, stub }) = self.calls.remove(&call_id) else {
                    unreachable!()
                };
                // A protected stub may end with a verification trailer: the filter gets the stub data before it.
                let data = match VerificationTrailer::find(&stub) {
                    Some((offset, _)) if info.visibility != StubVisibility::Clear => &stub[..offset],
                    _ => &stub[..],
                };
                let verdict = self.filter.on_request(&info, Some(data));
                Ok(self.apply(verdict, info, Some(fragments))?.unwrap_or_default())
            }
            None => Err(RelayError::Protocol(format!(
                "request fragment of unknown call {call_id}"
            ))),
        }
    }

    /// Applies a verdict. `held` are the fragments of a held request; without them, the verdict is taken on
    /// the first fragment, which the caller then forwards (`None` is returned for an allowed call).
    fn apply(
        &mut self,
        verdict: Verdict,
        info: RequestInfo,
        held: Option<Vec<Vec<u8>>>,
    ) -> RelayResult<Option<Output>> {
        let call_id = info.call_id;
        let verdict = match verdict {
            Verdict::Rewrite(_) if info.visibility != StubVisibility::Clear => {
                tracing::warn!(call_id, "a protected stub cannot be rewritten: the call is denied");
                Verdict::deny()
            }
            Verdict::Rewrite(_) if held.is_none() => {
                tracing::warn!(call_id, "a stub not held cannot be rewritten: the call is denied");
                Verdict::deny()
            }
            verdict => verdict,
        };
        match verdict {
            Verdict::Allow => {
                self.calls
                    .insert(call_id, CallState::Forwarded { info, response: None });
                Ok(held.map(|fragments| Output {
                    to_server: fragments,
                    to_client: Vec::new(),
                    close: false,
                }))
            }
            Verdict::Deny(status) => {
                tracing::debug!(call_id, opnum = info.opnum, status, "request denied");
                // Signing numbers every protected PDU: once one is missing, the server rejects the next. The
                // connection is closed after the denied call's last fragment, so the client reads the fault.
                let protected = info.visibility != StubVisibility::Clear;
                // The rest of the call is dropped as it comes, unless it all came already.
                let close = protected && held.is_some();
                if held.is_none() {
                    self.calls.insert(call_id, CallState::Dropped { close: protected });
                }
                Ok(Some(Output {
                    to_server: Vec::new(),
                    to_client: vec![fault(call_id, info.context_id, status)?],
                    close,
                }))
            }
            Verdict::Rewrite(stub) => {
                let fragments = self.fragments(&info, &stub)?;
                self.calls
                    .insert(call_id, CallState::Forwarded { info, response: None });
                Ok(Some(Output {
                    to_server: fragments,
                    to_client: Vec::new(),
                    close: false,
                }))
            }
        }
    }

    /// The fragments of an unprotected request.
    fn fragments(&self, info: &RequestInfo, stub: &[u8]) -> RelayResult<Vec<Vec<u8>>> {
        let header = REQUEST_HEADER_SIZE + if info.object.is_some() { 16 } else { 0 };
        let chunk_size = usize::from(self.max_server_recv).saturating_sub(header).max(16);
        let chunks: Vec<&[u8]> = if stub.is_empty() {
            vec![stub]
        } else {
            stub.chunks(chunk_size).collect()
        };
        let mut remaining = stub.len();
        let mut fragments = Vec::with_capacity(chunks.len());
        for (index, chunk) in chunks.iter().enumerate() {
            let mut flags = PfcFlags::empty();
            flags.set(PfcFlags::FIRST_FRAG, index == 0);
            flags.set(PfcFlags::LAST_FRAG, index + 1 == chunks.len());
            let request = Request {
                alloc_hint: u32::try_from(remaining).unwrap_or(u32::MAX),
                context_id: info.context_id,
                opnum: info.opnum,
                object: info.object,
                stub_data: chunk.to_vec(),
            };
            remaining -= chunk.len();
            let pdu = Pdu::new(info.call_id, PduBody::Request(request)).with_flags(flags);
            fragments.push(encode_vec(&pdu).map_err(pdu_error)?);
        }
        Ok(fragments)
    }

    /// A PDU from the server.
    pub fn from_server(&mut self, pdu: &[u8]) -> RelayResult<Output> {
        let decoded = Pdu::decode(&mut ReadCursor::new(pdu)).map_err(pdu_error)?;
        let call_id = decoded.call_id;
        match &decoded.body {
            PduBody::BindAck(ack) | PduBody::AlterContextResponse(ack) => {
                if matches!(decoded.body, PduBody::BindAck(_)) {
                    self.max_server_recv = ack.max_recv_frag;
                }
                if let Some(offered) = self.offers.remove(&call_id) {
                    for (element, result) in offered.iter().zip(&ack.results) {
                        if result.is_accepted() {
                            self.contexts.insert(
                                element.context_id,
                                Context {
                                    interface: element.abstract_syntax,
                                    syntax: result.transfer_syntax.ndr_syntax(),
                                },
                            );
                        }
                    }
                }
            }
            PduBody::BindNak(_) => {
                self.offers.remove(&call_id);
            }
            PduBody::Response(_) => {
                let reassemble = self.reassemble_responses;
                let sealed = StubVisibility::of(self.level()) == StubVisibility::Sealed;
                if let Some(CallState::Forwarded { response, .. }) = self.calls.get_mut(&call_id) {
                    if reassemble && !sealed {
                        response
                            .get_or_insert_with(Vec::new)
                            .extend_from_slice(decoded.stub_data().unwrap_or_default());
                    }
                    if decoded.is_last_frag()
                        && let Some(CallState::Forwarded { info, response }) = self.calls.remove(&call_id)
                    {
                        self.filter.on_response(&info, Ok(response.as_deref()));
                    }
                }
            }
            PduBody::Fault(fault) => {
                if let Some(CallState::Forwarded { info, .. }) = self.calls.remove(&call_id) {
                    self.filter.on_response(&info, Err(fault.status));
                }
            }
            _ => {}
        }
        Ok(Output {
            to_server: Vec::new(),
            to_client: vec![pdu.to_vec()],
            close: false,
        })
    }
}

/// A fault for a call the relay answers itself. It is not protected: clients accept unauthenticated faults.
fn fault(call_id: u32, context_id: u16, status: u32) -> RelayResult<Vec<u8>> {
    let fault = Fault {
        alloc_hint: 0,
        context_id,
        cancel_count: 0,
        extended_error: false,
        status,
        stub_data: Vec::new(),
    };
    let pdu = Pdu::new(call_id, PduBody::Fault(fault)).with_flags(PfcFlags::SINGLE_FRAG | PfcFlags::DID_NOT_EXECUTE);
    encode_vec(&pdu).map_err(pdu_error)
}

/// Cuts whole PDUs out of a byte stream, by their `frag_length`.
#[derive(Debug, Default)]
pub struct PduFramer {
    buffer: Vec<u8>,
}

impl PduFramer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds received bytes and returns the PDUs they complete.
    pub fn push(&mut self, bytes: &[u8]) -> RelayResult<Vec<Vec<u8>>> {
        self.buffer.extend_from_slice(bytes);
        let mut pdus = Vec::new();
        while let Some(len) = frame_len(&self.buffer) {
            if len < HEADER_SIZE {
                return Err(RelayError::Protocol(String::from(
                    "frag_length shorter than the PDU header",
                )));
            }
            if self.buffer.len() < len {
                break;
            }
            pdus.push(self.buffer.drain(..len).collect());
        }
        Ok(pdus)
    }

    /// Bytes received that do not make a whole PDU yet.
    pub fn pending(&self) -> usize {
        self.buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pdu(call_id: u32, stub: &[u8]) -> Vec<u8> {
        let request = Request {
            alloc_hint: 0,
            context_id: 0,
            opnum: 1,
            object: None,
            stub_data: stub.to_vec(),
        };
        encode_vec(&Pdu::new(call_id, PduBody::Request(request))).unwrap_or_default()
    }

    #[test]
    fn framer_cuts_pdus_out_of_a_stream() {
        let (a, b) = (pdu(1, b"first"), pdu(2, &[7; 300]));
        let mut stream = a.clone();
        stream.extend_from_slice(&b);
        let mut framer = PduFramer::new();
        // Byte by byte up to the middle of the second PDU, then the rest.
        let split = a.len() + 10;
        let mut pdus = Vec::new();
        for byte in &stream[..split] {
            pdus.extend(framer.push(&[*byte]).unwrap_or_default());
        }
        assert_eq!(pdus, vec![a]);
        assert_eq!(framer.pending(), 10);
        assert_eq!(framer.push(&stream[split..]).unwrap_or_default(), vec![b]);
        assert_eq!(framer.pending(), 0);
        // A frag_length shorter than the header.
        let mut bad = pdu(3, b"");
        bad[8..10].copy_from_slice(&4u16.to_le_bytes());
        assert!(PduFramer::new().push(&bad).is_err());
    }

    #[test]
    fn requests_on_unseen_calls_and_unknown_contexts() {
        let mut relay = Relay::new(crate::AllowAll);
        // A middle fragment of a call never started.
        let mut middle = pdu(9, b"x");
        middle[3] = 0;
        assert!(relay.from_client(&middle).is_err());
        // A request on a context the relay did not see bound is still forwarded, without an interface.
        let output = relay.from_client(&pdu(10, b"y")).unwrap_or_default();
        assert_eq!(output.to_server.len(), 1);
    }
}
