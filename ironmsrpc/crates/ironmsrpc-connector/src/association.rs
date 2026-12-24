//! An established association: calls, their fragments and their protection ([C706] 12.4, [MS-RPCE] 3.3.1.5).

use std::collections::{HashMap, HashSet};

use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_ndr::{NdrDecode, NdrEncode, NdrSyntax};
use ironmsrpc_pdu::{
    AUTH_LENGTH_OFFSET, AuthLevel, AuthVerifier, Bind, BindAck, BindTimeFeatures, ContextElement, DATA_REPRESENTATION,
    HEADER_SIZE, PacketType, Pdu, PduBody, PfcFlags, REQUEST_HEADER_SIZE, RESPONSE_HEADER_SIZE, Request,
    SEC_TRAILER_SIZE, SyntaxId, VerificationTrailer, verification,
};

use crate::bind::{alter_offers, select_altered};
use crate::security::{ProtectedPdu, SecurityProvider};
use crate::{ConnectorError, ConnectorResult};

/// Size of the fixed fields of a fault PDU, header included.
const FAULT_HEADER_SIZE: usize = 32;
/// Size of an object UUID in a request.
const OBJECT_SIZE: usize = 16;
/// Upper bound of a reassembled stub, against servers that never send the last fragment.
pub const MAX_STUB_SIZE: usize = 64 * 1024 * 1024;

/// A presentation context of the association: an interface and the transfer syntax its calls use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationContext {
    pub context_id: u16,
    pub interface: SyntaxId,
    pub syntax: NdrSyntax,
}

/// The security context of an association.
#[derive(Debug)]
pub(crate) struct Security {
    pub(crate) provider: Box<dyn SecurityProvider>,
    pub(crate) level: AuthLevel,
    pub(crate) sign_header: bool,
    /// The bind offered header signing (whether or not the server agreed).
    pub(crate) offered_header_sign: bool,
    /// Requests carry a verification trailer ([`BindConfig::verification_trailer`](crate::BindConfig)).
    pub(crate) verification_trailer: bool,
    /// Size of the token of a protected PDU; 0 below packet integrity.
    pub(crate) token_size: usize,
}

impl Security {
    fn protects_packets(&self) -> bool {
        self.level >= AuthLevel::PKT_INTEGRITY
    }
}

/// The fragments of one request, to be sent in order: protected fragments carry sequence numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub call_id: u32,
    pub fragments: Vec<Vec<u8>>,
}

/// A request whose stub data is sent as it is produced ([`Association::start_request`]), for `[in]` pipes.
#[derive(Debug)]
pub struct RequestStream {
    call_id: u32,
    context_id: u16,
    opnum: u16,
    object: Option<Uuid>,
    /// Stub data not sent yet: at least the last fragment's.
    pending: Vec<u8>,
    first: bool,
}

impl RequestStream {
    pub fn call_id(&self) -> u32 {
        self.call_id
    }
}

/// How a request on this association is cut into fragments.
struct RequestLayout {
    header_len: usize,
    protected: bool,
    token_size: usize,
    /// The stub data of a fragment but the last one.
    chunk_size: usize,
}

/// What a received PDU amounts to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// A fragment of a response: more follow. Also the answer, or part of it, to a call abandoned with
    /// [`Association::orphan`], which is discarded.
    Fragment { call_id: u32 },
    /// The whole response of a call, reassembled and unprotected.
    Response {
        call_id: u32,
        context_id: u16,
        stub_data: Vec<u8>,
    },
    /// A fragment of the response of a call whose response streams ([`Association::stream_response`]): its stub
    /// data, unprotected, and whether it is the last.
    ResponsePart {
        call_id: u32,
        stub_data: Vec<u8>,
        last: bool,
    },
    /// The call failed. With `NCA_S_OUT_ARGS_TOO_BIG` the server may still be sending a response over
    /// [`MAX_STUB_SIZE`], whose rest is discarded: [`Association::orphan`] gives what tells it to stop.
    Fault { call_id: u32, status: u32 },
    /// The server answered an alter_context: these contexts were added (none if it rejected the interface).
    ContextsAltered(Vec<PresentationContext>),
    /// The server asks the client to close the connection.
    Shutdown,
}

#[derive(Debug)]
struct Outstanding {
    context_id: u16,
    stub: Vec<u8>,
    started: bool,
    /// Response fragments are handed over one by one, not reassembled.
    streaming: bool,
    /// The response went over [`MAX_STUB_SIZE`]: the call failed, and the rest is discarded.
    too_big: bool,
}

#[derive(Debug)]
struct PendingAlter {
    call_id: u32,
    offered: Vec<ContextElement>,
}

/// A bound association: presentation contexts, negotiated fragment sizes and the security context.
#[derive(Debug)]
pub struct Association {
    contexts: Vec<PresentationContext>,
    /// The contexts that others of the same interface replaced: the server still knows them, and calls that started on
    /// them go on.
    replaced: Vec<PresentationContext>,
    assoc_group_id: u32,
    secondary_address: String,
    max_xmit_frag: u16,
    max_recv_frag: u16,
    features: BindTimeFeatures,
    security: Option<Security>,
    next_call_id: u32,
    outstanding: HashMap<u32, Outstanding>,
    alter: Option<PendingAlter>,
    /// The first context ID no PDU has offered.
    next_context_id: u16,
    /// A verification trailer stated the bitmask (sent on the first request only, as Windows does).
    sent_bitmask: bool,
    /// The contexts a verification trailer stated (on the first request of each, as Windows does).
    sent_pcontexts: Vec<u16>,
    /// Calls abandoned before their answer, whose answer is discarded.
    orphaned: HashSet<u32>,
}

impl Association {
    pub(crate) fn new(
        contexts: Vec<PresentationContext>,
        ack: &BindAck,
        max_xmit_frag: u16,
        max_recv_frag: u16,
        features: BindTimeFeatures,
        security: Option<Security>,
        next_context_id: u16,
    ) -> Self {
        Self {
            contexts,
            replaced: Vec::new(),
            assoc_group_id: ack.assoc_group_id,
            secondary_address: ack.secondary_address.clone(),
            // The server receives at most its max_recv_frag and sends at most its max_xmit_frag.
            max_xmit_frag: max_xmit_frag.min(ack.max_recv_frag),
            max_recv_frag: max_recv_frag.min(ack.max_xmit_frag),
            features,
            security,
            next_call_id: 2,
            outstanding: HashMap::new(),
            alter: None,
            next_context_id,
            sent_bitmask: false,
            sent_pcontexts: Vec::new(),
            orphaned: HashSet::new(),
        }
    }

    /// The presentation contexts, one per interface.
    pub fn contexts(&self) -> &[PresentationContext] {
        &self.contexts
    }

    /// The presentation context of `interface`, if the server accepted it.
    pub fn context(&self, interface: &SyntaxId) -> Option<&PresentationContext> {
        self.contexts.iter().find(|c| c.interface == *interface)
    }

    /// The association group, to join from another connection.
    pub fn assoc_group_id(&self) -> u32 {
        self.assoc_group_id
    }

    /// The server's secondary address (its port or pipe name).
    pub fn secondary_address(&self) -> &str {
        &self.secondary_address
    }

    /// Largest fragment the client sends.
    pub fn max_xmit_frag(&self) -> u16 {
        self.max_xmit_frag
    }

    /// Largest fragment the server sends.
    pub fn max_recv_frag(&self) -> u16 {
        self.max_recv_frag
    }

    /// The bind time features both sides support.
    pub fn bind_time_features(&self) -> BindTimeFeatures {
        self.features
    }

    /// The authentication level; `NONE` without a security context.
    pub fn auth_level(&self) -> AuthLevel {
        self.security.as_ref().map_or(AuthLevel::NONE, |s| s.level)
    }

    /// Header signing was negotiated.
    pub fn is_header_signed(&self) -> bool {
        self.security.as_ref().is_some_and(|s| s.sign_header)
    }

    /// Calls sent and not answered yet.
    pub fn outstanding_calls(&self) -> usize {
        self.outstanding.len()
    }

    fn allocate_call_id(&mut self) -> u32 {
        let call_id = self.next_call_id;
        self.next_call_id = self.next_call_id.checked_add(1).unwrap_or(2);
        call_id
    }

    /// Encodes `value` in the transfer syntax of the context and builds the request.
    pub fn request_ndr<T: NdrEncode + ?Sized>(
        &mut self,
        context_id: u16,
        opnum: u16,
        object: Option<Uuid>,
        value: &T,
    ) -> ConnectorResult<Call> {
        let syntax = self.context_syntax(context_id)?;
        let stub = ironmsrpc_ndr::encode(syntax, value)?;
        self.request(context_id, opnum, object, &stub)
    }

    /// Decodes a response stub in the transfer syntax of the context.
    pub fn decode_ndr<T: NdrDecode>(&self, context_id: u16, stub_data: &[u8]) -> ConnectorResult<T> {
        let syntax = self.context_syntax(context_id)?;
        Ok(ironmsrpc_ndr::decode(syntax, stub_data)?)
    }

    /// A presentation context by its number, even if another one replaced it.
    fn context_by_id(&self, context_id: u16) -> Option<&PresentationContext> {
        self.contexts
            .iter()
            .chain(&self.replaced)
            .find(|c| c.context_id == context_id)
    }

    /// The transfer syntax of a context.
    pub fn context_syntax(&self, context_id: u16) -> ConnectorResult<NdrSyntax> {
        self.context_by_id(context_id)
            .map(|c| c.syntax)
            .ok_or_else(|| ConnectorError::protocol(format!("no presentation context {context_id}")))
    }

    /// The verification trailer of a request ([MS-RPCE] 2.2.2.13), on a protected association: the bitmask on the
    /// first request (when the bind offered header signing), the presentation context on the first request of each
    /// context, and the header fields on every request when the header is not signed. The server checks them
    /// against what it received, which detects a bind or alter_context changed on the way (those are not
    /// protected) and, without header signing, a request header changed on the way.
    fn verification_trailer(&mut self, context_id: u16, call_id: u32, opnum: u16) -> Option<VerificationTrailer> {
        let security = self
            .security
            .as_ref()
            .filter(|s| s.protects_packets() && s.verification_trailer)?;
        let context = *self.context_by_id(context_id)?;
        let mut trailer = VerificationTrailer::default();
        if !self.sent_bitmask && security.offered_header_sign {
            trailer.bitmask = Some(verification::CLIENT_SUPPORT_HEADER_SIGNING);
        }
        if !self.sent_pcontexts.contains(&context_id) {
            trailer.pcontext = Some((context.interface, SyntaxId::from(context.syntax)));
        }
        if !security.sign_header {
            trailer.header2 = Some(verification::Header2 {
                packet_type: PacketType::Request as u8,
                data_representation: DATA_REPRESENTATION,
                call_id,
                context_id,
                opnum,
            });
        }
        self.sent_bitmask = true;
        if !self.sent_pcontexts.contains(&context_id) {
            self.sent_pcontexts.push(context_id);
        }
        (!trailer.is_empty()).then_some(trailer)
    }

    fn request_layout(&self, object: bool) -> ConnectorResult<RequestLayout> {
        let header_len = REQUEST_HEADER_SIZE + if object { OBJECT_SIZE } else { 0 };
        let (protected, token_size) = match &self.security {
            Some(security) if security.protects_packets() => (true, security.token_size),
            _ => (false, 0),
        };
        let overhead = header_len + if protected { SEC_TRAILER_SIZE + token_size } else { 0 };
        let mut chunk_size = usize::from(self.max_xmit_frag)
            .checked_sub(overhead)
            .filter(|&size| size >= 16)
            .ok_or_else(|| ConnectorError::protocol("max_xmit_frag is too small for a request"))?;
        if protected {
            // Only the last fragment is padded: the others hold a multiple of the padding alignment.
            chunk_size -= chunk_size % ironmsrpc_pdu::AUTH_PAD_ALIGNMENT;
        }
        Ok(RequestLayout {
            header_len,
            protected,
            token_size,
            chunk_size,
        })
    }

    /// Splits a request into fragments and protects them.
    pub fn request(&mut self, context_id: u16, opnum: u16, object: Option<Uuid>, stub: &[u8]) -> ConnectorResult<Call> {
        let stream = self.start_request(context_id, opnum, object)?;
        let call_id = stream.call_id;
        let fragments = self.finish_request(stream, stub)?;
        Ok(Call { call_id, fragments })
    }

    /// Starts a request whose stub data is sent in parts ([`request_part`](Self::request_part), then
    /// [`finish_request`](Self::finish_request)), as `[in]` pipes are: the fragments of the call must go out in
    /// order, and no other request's fragment between them.
    pub fn start_request(
        &mut self,
        context_id: u16,
        opnum: u16,
        object: Option<Uuid>,
    ) -> ConnectorResult<RequestStream> {
        self.context_syntax(context_id)?;
        self.request_layout(object.is_some())?;
        let call_id = self.allocate_call_id();
        self.outstanding.insert(
            call_id,
            Outstanding {
                context_id,
                stub: Vec::new(),
                started: false,
                streaming: false,
                too_big: false,
            },
        );
        Ok(RequestStream {
            call_id,
            context_id,
            opnum,
            object,
            pending: Vec::new(),
            first: true,
        })
    }

    /// Adds stub data to a request: returns the fragments it completes (possibly none), protected. The last
    /// fragment is held back until [`finish_request`](Self::finish_request).
    pub fn request_part(&mut self, stream: &mut RequestStream, stub: &[u8]) -> ConnectorResult<Vec<Vec<u8>>> {
        let layout = self.request_layout(stream.object.is_some())?;
        stream.pending.extend_from_slice(stub);
        // Whole fragments, as long as more than a fragment's worth remains (the verification trailer goes in the
        // last one, with what is left).
        let whole = (stream.pending.len().saturating_sub(1) / layout.chunk_size) * layout.chunk_size;
        let ready: Vec<u8> = stream.pending.drain(..whole).collect();
        let mut fragments = Vec::new();
        for chunk in ready.chunks(layout.chunk_size) {
            // The size of the request is not known yet: an allocation hint of 0.
            fragments.push(self.request_fragment(stream, &layout, chunk, false, 0)?);
        }
        Ok(fragments)
    }

    /// Ends a request with its last stub data: returns its remaining fragments, the last one flagged.
    pub fn finish_request(&mut self, mut stream: RequestStream, stub: &[u8]) -> ConnectorResult<Vec<Vec<u8>>> {
        let layout = self.request_layout(stream.object.is_some())?;
        let mut pending = core::mem::take(&mut stream.pending);
        pending.extend_from_slice(stub);
        let trailer_start = match self.verification_trailer(stream.context_id, stream.call_id, stream.opnum) {
            Some(trailer) => {
                let start = pending.len();
                trailer.append_to(&mut pending);
                Some(start)
            }
            None => None,
        };
        let chunks = split_stub(&pending, layout.chunk_size, trailer_start);
        let mut remaining = pending.len();
        let mut fragments = Vec::with_capacity(chunks.len());
        for (index, chunk) in chunks.iter().enumerate() {
            let last = index + 1 == chunks.len();
            fragments.push(self.request_fragment(&mut stream, &layout, chunk, last, remaining)?);
            remaining -= chunk.len();
        }
        Ok(fragments)
    }

    fn request_fragment(
        &mut self,
        stream: &mut RequestStream,
        layout: &RequestLayout,
        chunk: &[u8],
        last: bool,
        alloc_hint: usize,
    ) -> ConnectorResult<Vec<u8>> {
        let mut flags = PfcFlags::empty();
        flags.set(PfcFlags::FIRST_FRAG, stream.first);
        flags.set(PfcFlags::LAST_FRAG, last);
        stream.first = false;
        let mut stub_data = chunk.to_vec();
        let auth = layout.protected.then(|| {
            let pad_length = AuthVerifier::pad_length_for(chunk.len());
            stub_data.resize(chunk.len() + usize::from(pad_length), 0);
            self.verifier(pad_length, layout.token_size)
        });
        let request = Request {
            alloc_hint: u32::try_from(alloc_hint).unwrap_or(u32::MAX),
            context_id: stream.context_id,
            opnum: stream.opnum,
            object: stream.object,
            stub_data,
        };
        let mut pdu = Pdu::new(stream.call_id, PduBody::Request(request)).with_flags(flags);
        pdu.auth = auth;
        let mut bytes = encode_vec(&pdu)?;
        if let Some(security) = self.security.as_mut().filter(|s| s.protects_packets()) {
            protect(security, &mut bytes, layout.header_len, true)?;
        }
        Ok(bytes)
    }

    /// Hands the response of `call_id` over fragment by fragment ([`Received::ResponsePart`]) instead of
    /// reassembled, as `[out]` pipes are read: its size is then not limited to [`MAX_STUB_SIZE`].
    pub fn stream_response(&mut self, call_id: u32) -> ConnectorResult<()> {
        let outstanding = self
            .outstanding
            .get_mut(&call_id)
            .ok_or_else(|| ConnectorError::protocol(format!("no outstanding call {call_id}")))?;
        outstanding.streaming = true;
        Ok(())
    }

    fn verifier(&self, pad_length: u8, token_size: usize) -> AuthVerifier {
        let security = self.security.as_ref();
        AuthVerifier {
            auth_type: security.map(|s| s.provider.auth_type()).unwrap_or_default(),
            auth_level: self.auth_level(),
            pad_length,
            context_id: 0,
            token: vec![0; token_size],
        }
    }

    /// Abandons a call sent and not answered yet (its caller gave up, after a timeout): its answer will be
    /// discarded. Returns the orphaned PDU to send when the server keeps the connection open after one
    /// (`KEEP_CONNECTION_ON_ORPHAN`, [MS-RPCE] 3.3.1.5.10), so that it can stop the call; `None` otherwise, or when
    /// the call is not outstanding.
    ///
    /// Without that bind time feature, a client that sends an orphaned PDU must close the connection; this one sends
    /// none and keeps the connection, whose server still answers the call.
    pub fn orphan(&mut self, call_id: u32) -> Option<Vec<u8>> {
        self.outstanding.remove(&call_id)?;
        self.orphaned.insert(call_id);
        if !self.features.contains(BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN) {
            return None;
        }
        let pdu = Pdu::new(call_id, PduBody::Orphaned).with_flags(PfcFlags::FIRST_FRAG | PfcFlags::LAST_FRAG);
        encode_vec(&pdu).ok()
    }

    /// Adds a presentation context for `interface` with an alter_context PDU, offering NDR20 and, with `ndr64`,
    /// NDR64; the answer comes back through [`Association::receive`] as [`Received::ContextsAltered`], empty when
    /// the server rejected the interface.
    ///
    /// One interface per alter_context: Windows accepts at most one context of those offered together
    /// ([MS-RPCE] 3.3.1.5.6).
    pub fn alter_context(&mut self, interface: SyntaxId, ndr64: bool) -> ConnectorResult<Vec<u8>> {
        if self.alter.is_some() {
            return Err(ConnectorError::InvalidState("an alter_context is already in progress"));
        }
        let first_id = self.next_context_id;
        let offered = alter_offers(interface, ndr64, first_id)?;
        self.next_context_id = first_id
            .checked_add(u16::try_from(offered.len()).unwrap_or(u16::MAX))
            .ok_or_else(|| ConnectorError::config("too many presentation contexts"))?;
        let call_id = self.allocate_call_id();
        let pdu = Pdu::new(
            call_id,
            PduBody::AlterContext(Bind {
                max_xmit_frag: self.max_xmit_frag,
                max_recv_frag: self.max_recv_frag,
                assoc_group_id: self.assoc_group_id,
                contexts: offered.clone(),
            }),
        );
        self.alter = Some(PendingAlter { call_id, offered });
        Ok(encode_vec(&pdu)?)
    }

    /// Processes one PDU from the server.
    pub fn receive(&mut self, input: &[u8]) -> ConnectorResult<Received> {
        let packet_type = input.get(2).copied();
        let mut bytes = input.to_vec();
        let header_len = match packet_type {
            Some(2) => Some(RESPONSE_HEADER_SIZE),
            Some(3) => Some(FAULT_HEADER_SIZE),
            _ => None,
        };
        let mut verified = true;
        if let (Some(header_len), Some(security)) = (header_len, self.security.as_mut())
            && security.protects_packets()
        {
            let auth_length = input
                .get(AUTH_LENGTH_OFFSET..AUTH_LENGTH_OFFSET + 2)
                .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
            if auth_length == 0 {
                // Faults may come unprotected; responses may not (a downgrade).
                if packet_type == Some(2) {
                    return Err(ConnectorError::protocol(
                        "unprotected response on a protected association",
                    ));
                }
                verified = false;
            } else {
                let result = protect(security, &mut bytes, header_len, false);
                if packet_type == Some(2) {
                    result?;
                } else if let Err(error) = result {
                    tracing::warn!(%error, "fault verification failed");
                    verified = false;
                }
            }
        }
        let pdu = Pdu::decode(&mut ReadCursor::new(&bytes))?;
        if verified && header_len.is_some() && self.security.as_ref().is_some_and(Security::protects_packets) {
            let auth = pdu
                .auth
                .as_ref()
                .ok_or_else(|| ConnectorError::protocol("missing sec_trailer"))?;
            if auth.auth_level != self.auth_level() {
                return Err(ConnectorError::protocol(
                    "the server answered at another authentication level",
                ));
            }
        }
        let call_id = pdu.call_id;
        if self.orphaned.contains(&call_id) && matches!(pdu.body, PduBody::Response(_) | PduBody::Fault(_)) {
            // The answer to an abandoned call (unprotected above, which keeps the sequence numbers in step).
            if pdu.is_last_frag() || matches!(pdu.body, PduBody::Fault(_)) {
                self.orphaned.remove(&call_id);
            }
            return Ok(Received::Fragment { call_id });
        }
        match &pdu.body {
            PduBody::Response(response) => {
                let outstanding = self
                    .outstanding
                    .get_mut(&call_id)
                    .ok_or_else(|| ConnectorError::protocol(format!("response to unknown call {call_id}")))?;
                if response.context_id != outstanding.context_id {
                    return Err(ConnectorError::protocol("response on another presentation context"));
                }
                if pdu.is_first_frag() {
                    outstanding.stub.clear();
                    outstanding.started = true;
                } else if !outstanding.started {
                    return Err(ConnectorError::protocol("response fragment without its first fragment"));
                }
                let stub = pdu.stub_data().unwrap_or_default();
                if outstanding.streaming {
                    let last = pdu.is_last_frag();
                    if last {
                        self.outstanding.remove(&call_id);
                    }
                    return Ok(Received::ResponsePart {
                        call_id,
                        stub_data: stub.to_vec(),
                        last,
                    });
                }
                if outstanding.too_big || outstanding.stub.len() + stub.len() > MAX_STUB_SIZE {
                    let is_known = core::mem::replace(&mut outstanding.too_big, true);
                    outstanding.stub = Vec::new();
                    if pdu.is_last_frag() {
                        self.outstanding.remove(&call_id);
                    }
                    if is_known {
                        return Ok(Received::Fragment { call_id });
                    }
                    return Ok(Received::Fault {
                        call_id,
                        status: ironmsrpc_pdu::status::NCA_S_OUT_ARGS_TOO_BIG,
                    });
                }
                outstanding.stub.extend_from_slice(stub);
                if !pdu.is_last_frag() {
                    return Ok(Received::Fragment { call_id });
                }
                let outstanding = self.outstanding.remove(&call_id).unwrap_or_else(|| unreachable!());
                Ok(Received::Response {
                    call_id,
                    context_id: outstanding.context_id,
                    stub_data: outstanding.stub,
                })
            }
            PduBody::Fault(fault) => {
                if self.alter.as_ref().is_some_and(|alter| alter.call_id == call_id) {
                    self.alter = None;
                } else if self.outstanding.remove(&call_id).is_none() && call_id != 0 {
                    return Err(ConnectorError::protocol(format!("fault for unknown call {call_id}")));
                }
                Ok(Received::Fault {
                    call_id,
                    status: fault.status,
                })
            }
            PduBody::AlterContextResponse(ack) => {
                let alter = self
                    .alter
                    .take()
                    .filter(|alter| alter.call_id == call_id)
                    .ok_or_else(|| ConnectorError::protocol("unexpected alter_context_resp"))?;
                let added = match select_altered(&alter.offered, &ack.results) {
                    Err(ConnectorError::NoContextAccepted) => Vec::new(),
                    result => result?,
                };
                for context in &added {
                    self.replaced
                        .extend(self.contexts.extract_if(.., |c| c.interface == context.interface));
                    self.contexts.push(*context);
                }
                Ok(Received::ContextsAltered(added))
            }
            PduBody::Shutdown => Ok(Received::Shutdown),
            other => Err(ConnectorError::protocol(format!(
                "unexpected {:?} PDU on an association",
                other.packet_type()
            ))),
        }
    }
}

/// Splits a stub into fragments of `chunk_size` bytes (a multiple of the padding alignment when protected), the
/// verification trailer that starts at `trailer_start` whole in the last one ([MS-RPCE] 2.2.2.13): the fragment
/// before it is then shorter, still a multiple of the alignment.
fn split_stub(stub: &[u8], chunk_size: usize, trailer_start: Option<usize>) -> Vec<&[u8]> {
    if stub.is_empty() {
        return vec![stub];
    }
    let last_start = (stub.len() - 1) / chunk_size * chunk_size;
    match trailer_start.map(|start| start - start % ironmsrpc_pdu::AUTH_PAD_ALIGNMENT) {
        Some(tail) if tail < last_start && stub.len() - tail <= chunk_size => {
            let (head, tail) = stub.split_at(tail);
            head.chunks(chunk_size).chain(core::iter::once(tail)).collect()
        }
        _ => stub.chunks(chunk_size).collect(),
    }
}

/// Signs and seals (`outgoing`) or verifies and unseals a request, response or fault in place.
pub(crate) fn protect(
    security: &mut Security,
    bytes: &mut [u8],
    header_len: usize,
    outgoing: bool,
) -> ConnectorResult<()> {
    let auth_length = bytes
        .get(AUTH_LENGTH_OFFSET..AUTH_LENGTH_OFFSET + 2)
        .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
        .ok_or_else(|| ConnectorError::protocol("PDU too short"))?;
    let trailer_offset = Pdu::sec_trailer_offset(bytes.len(), auth_length)
        .filter(|&offset| offset >= header_len && header_len >= HEADER_SIZE)
        .ok_or_else(|| ConnectorError::protocol("invalid auth_length"))?;
    let (header, rest) = bytes.split_at_mut(header_len);
    let (body, rest) = rest.split_at_mut(trailer_offset - header_len);
    let (trailer, token) = rest.split_at_mut(SEC_TRAILER_SIZE);
    let pdu = ProtectedPdu {
        header,
        body,
        trailer,
        token,
        sign_header: security.sign_header,
        seal: security.level >= AuthLevel::PKT_PRIVACY,
    };
    if outgoing {
        security.provider.protect(pdu)
    } else {
        security.provider.unprotect(pdu)
    }
}
