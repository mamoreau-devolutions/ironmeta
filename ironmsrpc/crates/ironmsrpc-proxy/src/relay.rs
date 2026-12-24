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
use std::time::Duration;

use ironmsrpc_core::{Decode as _, ReadCursor, encode_vec};
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::{
    AuthLevel, AuthType, BindNak, ContextElement, DEFAULT_MAX_FRAG, Fault, Pdu, PduBody, PfcFlags, REQUEST_HEADER_SIZE,
    RejectReason, Request, SyntaxId, VerificationTrailer, Version, frame_len,
};

use crate::filter::{BindInfo, Filter, RequestInfo, StubVisibility, Verdict};

/// Upper bound of a stub held for inspection.
pub const MAX_HELD_STUB: usize = 16 * 1024 * 1024;

/// Upper bound of the PDUs held for inspection on a connection, all its calls together.
pub(crate) const MAX_HELD: usize = 4 * MAX_HELD_STUB;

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

/// The most calls followed at a time. Each takes memory besides what is held of it, and a client may start calls that
/// the server never sees, or never answers.
const MAX_CALLS: usize = 4096;

/// The most binds and alter_contexts that wait for their answer. Clients send one at a time.
const MAX_OFFERS: usize = 32;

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
        /// Whether the last fragment of the request was forwarded.
        sent: bool,
        /// The response so far, when it is reassembled for the filter.
        response: Option<Vec<u8>>,
        /// The response was too long to keep.
        too_long: bool,
    },
    /// Denied: the remaining fragments are dropped; `close` once the last one is in.
    Dropped { close: bool },
    /// Answered before its last fragment: the rest is forwarded.
    Answered,
}

/// A bind or alter_context the server has not answered.
#[derive(Debug)]
struct Offer {
    contexts: Vec<ContextElement>,
    /// Whether it is a bind.
    bind: bool,
    /// The security context it asks for, with its `auth_context_id`.
    auth: Option<(u32, AuthType, AuthLevel)>,
}

/// Default of [`Relay::login_timeout`], as that of a terminating proxy.
const DEFAULT_LOGIN_TIMEOUT: Duration = Duration::from_secs(45);

/// The relay of one connection.
pub struct Relay<F: Filter> {
    filter: F,
    contexts: HashMap<u16, Context>,
    /// The contexts offered by each bind or alter_context in flight.
    offers: HashMap<u32, Offer>,
    /// What the client bound with, once the server accepted it.
    auth: Option<(AuthType, AuthLevel)>,
    /// The security contexts by `auth_context_id`: those of the bind and alter_contexts the server accepted. One
    /// that it or the filter refused does not count, or a client could pass clear stubs off as sealed ones.
    auth_contexts: HashMap<u32, (AuthType, AuthLevel)>,
    /// The bytes of the PDUs in [`CallState::Holding`].
    held: usize,
    /// The bytes of the responses being reassembled.
    kept: usize,
    /// Largest fragment the server receives.
    max_server_recv: u16,
    calls: HashMap<u32, CallState>,
    /// Whether to reassemble responses for [`Filter::on_response`].
    reassemble_responses: bool,
    login: Login,
    login_timeout: Option<Duration>,
}

/// How far the login of the client is, as far as a relay can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Login {
    /// The server has not accepted a bind.
    Unbound,
    /// It has, and the client has the next leg of the authentication.
    Answered,
    Done,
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
            auth_contexts: HashMap::new(),
            held: 0,
            kept: 0,
            max_server_recv: DEFAULT_MAX_FRAG,
            calls: HashMap::new(),
            reassemble_responses: false,
            login: Login::Unbound,
            login_timeout: Some(DEFAULT_LOGIN_TIMEOUT),
        }
    }

    /// Reassembles the responses of forwarded calls to give their stubs to [`Filter::on_response`] (when they
    /// are not sealed). They are still forwarded fragment by fragment.
    #[must_use]
    pub fn with_response_stubs(mut self) -> Self {
        self.reassemble_responses = true;
        self
    }

    /// How long the client and the server may take, in all, until the client has bound and authenticated, before the driver
    /// ([`relay`](crate::relay())) closes both connections: 45 seconds by default, `None` for no limit.
    #[must_use]
    pub fn with_login_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.login_timeout = timeout;
        self
    }

    pub fn login_timeout(&self) -> Option<Duration> {
        self.login_timeout
    }

    /// The server accepted a bind, and the client went on after the answer if it authenticates: its login has a leg after
    /// that one, but for the Netlogon secure channel. Whether the server took the login shows at the calls.
    pub fn is_logged_in(&self) -> bool {
        self.login == Login::Done
    }

    pub fn filter(&self) -> &F {
        &self.filter
    }

    pub fn filter_mut(&mut self) -> &mut F {
        &mut self.filter
    }

    /// The security package and level of the association, once the server accepted a bind with one.
    pub fn auth(&self) -> Option<(AuthType, AuthLevel)> {
        self.auth
    }

    /// The protection of a PDU: that of the security context its trailer names, else the bind's.
    fn level(&self, pdu: &Pdu) -> AuthLevel {
        pdu.auth
            .as_ref()
            .and_then(|auth| self.auth_contexts.get(&auth.context_id))
            .or(self.auth.as_ref())
            .map_or(AuthLevel::NONE, |(_, level)| *level)
    }

    /// Forgets a call, and what is held of it.
    fn forget(&mut self, call_id: u32) -> Option<CallState> {
        let call = self.calls.remove(&call_id);
        match &call {
            Some(CallState::Holding { fragments, .. }) => {
                self.held = self.held.saturating_sub(fragments.iter().map(Vec::len).sum());
            }
            Some(CallState::Forwarded {
                response: Some(response),
                ..
            }) => self.kept = self.kept.saturating_sub(response.len()),
            _ => {}
        }
        call
    }

    /// Ends a call that the server answered, if it is followed: forgotten once its request is whole. A server may answer
    /// before that, as when it refuses the call, while the rest is on its way.
    fn answered(&mut self, call_id: u32) -> Option<(RequestInfo, Option<Vec<u8>>)> {
        if !matches!(self.calls.get(&call_id), Some(CallState::Forwarded { .. })) {
            return None;
        }
        let Some(CallState::Forwarded {
            info, sent, response, ..
        }) = self.forget(call_id)
        else {
            unreachable!()
        };
        if !sent {
            self.calls.insert(call_id, CallState::Answered);
        }
        Some((info, response))
    }

    /// Makes room: a client may leave a request unfinished once it has the answer.
    fn forget_answered(&mut self) -> bool {
        let answered = self
            .calls
            .iter()
            .find_map(|(id, call)| matches!(call, CallState::Answered).then_some(*id));
        answered.is_some_and(|call_id| self.calls.remove(&call_id).is_some())
    }

    /// Refuses the binds and alter_contexts that could make the relay and the server disagree about a context, and
    /// calls of one interface pass for those of another: a call ID that is in use, whose answer could be taken for
    /// another's, and a context ID with another interface than the one it has, or is being given.
    fn check_offer(&self, call_id: u32, offered: &[ContextElement]) -> RelayResult<()> {
        if self.offers.contains_key(&call_id) || self.calls.contains_key(&call_id) {
            return Err(RelayError::Protocol(format!("call ID {call_id} is in use")));
        }
        for (index, element) in offered.iter().enumerate() {
            let same_id = self
                .offers
                .values()
                .flat_map(|offer| &offer.contexts)
                .chain(offered.iter().take(index))
                .filter(|other| other.context_id == element.context_id)
                .map(|other| other.abstract_syntax);
            let current = self.contexts.get(&element.context_id).map(|c| c.interface);
            if same_id.chain(current).any(|other| other != element.abstract_syntax) {
                return Err(RelayError::Protocol(format!(
                    "context {} is given another interface",
                    element.context_id
                )));
            }
        }
        Ok(())
    }

    /// A PDU from the client.
    pub fn from_client(&mut self, pdu: &[u8]) -> RelayResult<Output> {
        let decoded = Pdu::decode(&mut ReadCursor::new(pdu)).map_err(pdu_error)?;
        let call_id = decoded.call_id;
        if self.login == Login::Answered {
            self.login = Login::Done;
        }
        match decoded.body {
            PduBody::Bind(ref bind) | PduBody::AlterContext(ref bind) => {
                let alter_context = matches!(decoded.body, PduBody::AlterContext(_));
                self.check_offer(call_id, &bind.contexts)?;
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
                if self.offers.len() >= MAX_OFFERS {
                    return Err(RelayError::Protocol(String::from("too many binds without an answer")));
                }
                let auth = decoded.auth.as_ref().map(|a| (a.context_id, a.auth_type, a.auth_level));
                self.offers.insert(
                    call_id,
                    Offer {
                        contexts: bind.contexts.clone(),
                        bind: !alter_context,
                        auth,
                    },
                );
                Ok(Output {
                    to_server: vec![pdu.to_vec()],
                    to_client: Vec::new(),
                    close: false,
                })
            }
            PduBody::Request(ref request) => self.request(pdu, &decoded, request),
            PduBody::CoCancel | PduBody::Orphaned => {
                let orphaned = matches!(decoded.body, PduBody::Orphaned);
                // A held or dropped call never reached the server.
                match self.calls.get_mut(&call_id) {
                    Some(CallState::Holding { info, .. }) if orphaned => {
                        // The server misses protected PDUs: it would reject the next one.
                        let close = info.visibility != StubVisibility::Clear;
                        self.forget(call_id);
                        Ok(Output {
                            close,
                            ..Output::default()
                        })
                    }
                    Some(CallState::Dropped { close }) if orphaned => {
                        let close = *close;
                        self.forget(call_id);
                        Ok(Output {
                            close,
                            ..Output::default()
                        })
                    }
                    // A cancel asks for the call to end early: it goes on, and is answered.
                    Some(CallState::Holding { fragments, .. }) => {
                        if self.held + pdu.len() > MAX_HELD {
                            return Err(RelayError::Protocol(String::from("too many requests to hold")));
                        }
                        self.held += pdu.len();
                        fragments.push(pdu.to_vec());
                        Ok(Output::default())
                    }
                    Some(CallState::Dropped { .. }) => Ok(Output::default()),
                    // The server may never answer it: nothing is kept for it any more, and what still comes passes.
                    Some(CallState::Forwarded { .. } | CallState::Answered) if orphaned => {
                        self.forget(call_id);
                        Ok(Output {
                            to_server: vec![pdu.to_vec()],
                            ..Output::default()
                        })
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
        let output = self.request_part(bytes, pdu, request)?;
        // The client wants no answer, and gets none: nothing is followed after the request.
        if pdu.is_last_frag()
            && pdu.flags.contains(PfcFlags::MAYBE)
            && matches!(self.calls.get(&pdu.call_id), Some(CallState::Forwarded { .. }))
        {
            self.forget(pdu.call_id);
        }
        Ok(output)
    }

    fn request_part(&mut self, bytes: &[u8], pdu: &Pdu, request: &Request) -> RelayResult<Output> {
        let call_id = pdu.call_id;
        if pdu.is_first_frag() {
            if matches!(self.calls.get(&call_id), Some(CallState::Holding { .. })) {
                return Err(RelayError::Protocol(format!(
                    "call {call_id} starts again before its last fragment"
                )));
            }
            if self.offers.contains_key(&call_id) {
                return Err(RelayError::Protocol(format!("call ID {call_id} is in use")));
            }
            self.forget(call_id);
            if self.calls.len() >= MAX_CALLS && !self.forget_answered() {
                return Err(RelayError::Protocol(String::from("too many calls without an answer")));
            }
            let context = self.contexts.get(&request.context_id).copied();
            let level = self.level(pdu);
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
            Some(CallState::Forwarded { sent, .. }) => {
                *sent = pdu.is_last_frag();
                Ok(Output {
                    to_server: vec![bytes.to_vec()],
                    ..Output::default()
                })
            }
            Some(CallState::Answered) => {
                if pdu.is_last_frag() {
                    self.calls.remove(&call_id);
                }
                Ok(Output {
                    to_server: vec![bytes.to_vec()],
                    ..Output::default()
                })
            }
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
                // Whole PDUs: fragments without stub data take room too.
                if self.held + bytes.len() > MAX_HELD {
                    return Err(RelayError::Protocol(String::from("too many requests to hold")));
                }
                self.held += bytes.len();
                stub.extend_from_slice(data);
                fragments.push(bytes.to_vec());
                if !pdu.is_last_frag() {
                    return Ok(Output::default());
                }
                let Some(CallState::Holding { info, fragments, stub }) = self.forget(call_id) else {
                    unreachable!()
                };
                // A protected stub may end with a verification trailer: the filter gets the stub data before it.
                let data = match VerificationTrailer::find(&stub) {
                    Some((offset, _)) if info.visibility != StubVisibility::Clear => &stub[..offset],
                    _ => &stub[..],
                };
                let verdict = self.filter.on_request(&info, Some(data));
                let rewritten = matches!(verdict, Verdict::Rewrite(_));
                let mut output = self.apply(verdict, info, Some(fragments))?.unwrap_or_default();
                if rewritten && pdu.flags.contains(PfcFlags::MAYBE) {
                    for flags in output.to_server.iter_mut().filter_map(|fragment| fragment.get_mut(3)) {
                        *flags |= PfcFlags::MAYBE.bits();
                    }
                }
                Ok(output)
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
                self.forwarded(info, held.is_some());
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
                self.forwarded(info, true);
                Ok(Some(Output {
                    to_server: fragments,
                    to_client: Vec::new(),
                    close: false,
                }))
            }
        }
    }

    fn forwarded(&mut self, info: RequestInfo, sent: bool) {
        let call_id = info.call_id;
        let state = CallState::Forwarded {
            info,
            sent,
            response: None,
            too_long: false,
        };
        self.calls.insert(call_id, state);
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
                    // The protection is what both say it is: a client may claim more than the server applies.
                    let answered = decoded.auth.as_ref().map(|auth| auth.auth_level);
                    let auth = offered.auth.map(|(context_id, auth_type, auth_level)| {
                        let level = answered.map_or(auth_level, |answered| answered.min(auth_level));
                        (context_id, (auth_type, level))
                    });
                    if offered.bind {
                        self.login = match auth {
                            Some((_, (auth_type, _))) if auth_type != AuthType::NETLOGON => Login::Answered,
                            _ => Login::Done,
                        };
                        self.auth = auth.map(|(_, auth)| auth);
                        self.auth_contexts.clear();
                    }
                    // A further leg of a context's exchange does not change its level. And a new context has a token
                    // from the server: without one, the server took the leg for the end of another's exchange.
                    if let Some((context_id, auth)) = auth
                        && (offered.bind || answered.is_some())
                    {
                        self.auth_contexts.entry(context_id).or_insert(auth);
                    }
                    for (element, result) in offered.contexts.iter().zip(&ack.results) {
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
                let sealed = StubVisibility::of(self.level(&decoded)) == StubVisibility::Sealed;
                if let Some(CallState::Forwarded { response, too_long, .. }) = self.calls.get_mut(&call_id) {
                    if reassemble && !sealed && !*too_long {
                        let data = decoded.stub_data().unwrap_or_default();
                        let kept = response.get_or_insert_with(Vec::new);
                        if kept.len() + data.len() > MAX_HELD_STUB || self.kept + data.len() > MAX_HELD {
                            tracing::warn!(call_id, "a response too long to give to the filter");
                            self.kept = self.kept.saturating_sub(kept.len());
                            *response = None;
                            *too_long = true;
                        } else {
                            self.kept += data.len();
                            kept.extend_from_slice(data);
                        }
                    }
                    if decoded.is_last_frag()
                        && let Some((info, response)) = self.answered(call_id)
                    {
                        self.filter.on_response(&info, Ok(response.as_deref()));
                    }
                }
            }
            PduBody::Fault(fault) => {
                // An alter_context may be answered by a fault.
                self.offers.remove(&call_id);
                if let Some((info, _)) = self.answered(call_id) {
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
        while let Some(len) = frame_len(&self.buffer).map_err(|e| RelayError::Protocol(e.to_string()))? {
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
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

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
        // Another protocol, before what would be its length is there.
        assert!(PduFramer::new().push(b"RPC_CON").is_err());
    }

    /// A filter that asks for every stub and keeps what it saw.
    #[derive(Default)]
    struct Seen(Vec<(AuthLevel, Option<Vec<u8>>)>);

    impl Filter for Seen {
        fn wants_stub(&mut self, _: &RequestInfo) -> bool {
            true
        }

        fn on_request(&mut self, info: &RequestInfo, stub: Option<&[u8]>) -> Verdict {
            self.0.push((info.auth_level, stub.map(<[u8]>::to_vec)));
            Verdict::Allow
        }
    }

    /// Calls held for inspection share one bound; it used to be 16 MiB for each of any number of calls, and none
    /// for fragments without stub data.
    #[test]
    fn held_calls_are_bounded_together() {
        for stub in [vec![0; 60_000], Vec::new()] {
            let mut relay = Relay::new(Seen::default());
            let mut sent = 0;
            let mut refused = false;
            for call_id in 0.. {
                let mut first = pdu(call_id % 1000, &stub);
                first[3] = u8::from(call_id < 1000);
                sent += first.len();
                if relay.from_client(&first).is_err() {
                    refused = true;
                    break;
                }
                assert!(sent <= MAX_HELD);
            }
            assert!(refused);
        }
        // What is let go of makes room.
        let mut relay = Relay::new(Seen::default());
        for call_id in 0..3 * u32::try_from(MAX_HELD / 60_000).unwrap() {
            relay.from_client(&pdu(call_id, &[0; 60_000])).unwrap();
        }
        assert_eq!(relay.held, 0);
    }

    fn with_auth(mut pdu: Pdu, auth_level: AuthLevel, context_id: u32) -> Vec<u8> {
        pdu.auth = Some(ironmsrpc_pdu::AuthVerifier {
            auth_type: AuthType::WINNT,
            auth_level,
            pad_length: 0,
            context_id,
            token: vec![0; 16],
        });
        encode_vec(&pdu).unwrap()
    }

    fn sealed_request(call_id: u32) -> Vec<u8> {
        let request = Request {
            alloc_hint: 0,
            context_id: 0,
            opnum: 1,
            object: None,
            stub_data: vec![7; 16],
        };
        with_auth(Pdu::new(call_id, PduBody::Request(request)), AuthLevel::PKT_PRIVACY, 5)
    }

    fn altered() -> PduBody {
        PduBody::AlterContextResponse(ironmsrpc_pdu::BindAck {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 1,
            secondary_address: String::new(),
            results: Vec::new(),
        })
    }

    /// The last leg of an exchange at a level that leaves the stubs clear names another context, sealed: a server that
    /// takes it for the leg it waits for goes on at the first level, and the filter was told that the stubs are sealed.
    #[test]
    fn a_level_the_server_does_not_apply_hides_nothing() {
        let bind = || ironmsrpc_pdu::Bind {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 0,
            contexts: Vec::new(),
        };
        let answers = [
            with_auth(Pdu::new(2, altered()), AuthLevel::PKT, 0),
            encode_vec(&Pdu::new(2, altered())).unwrap(),
        ];
        for answer in answers {
            let mut relay = Relay::new(Seen::default());
            relay
                .from_client(&with_auth(Pdu::new(1, PduBody::Bind(bind())), AuthLevel::PKT, 0))
                .unwrap();
            let ack = PduBody::BindAck(ironmsrpc_pdu::BindAck::default());
            relay
                .from_server(&with_auth(Pdu::new(1, ack), AuthLevel::PKT, 0))
                .unwrap();
            let leg = Pdu::new(2, PduBody::AlterContext(bind()));
            relay.from_client(&with_auth(leg, AuthLevel::PKT_PRIVACY, 5)).unwrap();
            relay.from_server(&answer).unwrap();
            relay.from_client(&sealed_request(3)).unwrap();
            let (level, stub) = &relay.filter().0[0];
            assert_eq!(*level, AuthLevel::PKT);
            assert!(stub.is_some(), "the filter does not see the stub");
        }
    }

    /// A security context added by an alter_context protects the requests that name it, once the server accepted
    /// it: their stubs were given to the filter as clear ones. One the server refused hides nothing.
    #[test]
    fn a_context_added_by_an_alter_context_seals_its_requests() {
        let bind = || ironmsrpc_pdu::Bind {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 0,
            contexts: Vec::new(),
        };
        for accepted in [true, false] {
            let mut relay = Relay::new(Seen::default());
            relay
                .from_client(&encode_vec(&Pdu::new(1, PduBody::Bind(bind()))).unwrap())
                .unwrap();
            relay
                .from_client(&with_auth(
                    Pdu::new(2, PduBody::AlterContext(bind())),
                    AuthLevel::PKT_PRIVACY,
                    5,
                ))
                .unwrap();
            let answer = if accepted {
                with_auth(Pdu::new(2, altered()), AuthLevel::PKT_PRIVACY, 5)
            } else {
                fault(2, 0, ironmsrpc_pdu::status::ERROR_ACCESS_DENIED).unwrap()
            };
            relay.from_server(&answer).unwrap();
            assert_eq!(relay.offers.len(), 1, "only the bind is unanswered");
            relay.from_client(&sealed_request(3)).unwrap();
            relay.from_client(&pdu(4, b"clear")).unwrap();
            let seen = &relay.filter().0;
            if accepted {
                assert_eq!(seen[0], (AuthLevel::PKT_PRIVACY, None));
            } else {
                assert_eq!(seen[0].0, AuthLevel::NONE);
                assert!(seen[0].1.is_some());
            }
            assert_eq!(seen[1], (AuthLevel::NONE, Some(b"clear".to_vec())));
        }
    }

    const A: SyntaxId = SyntaxId::new(ironmsrpc_core::Uuid::new(0xA, 0, 0, [0; 8]), 1, 0);
    const B: SyntaxId = SyntaxId::new(ironmsrpc_core::Uuid::new(0xB, 0, 0, [0; 8]), 1, 0);

    fn offer(contexts: &[(u16, SyntaxId)]) -> ironmsrpc_pdu::Bind {
        ironmsrpc_pdu::Bind {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 0,
            contexts: contexts
                .iter()
                .map(|(context_id, interface)| ContextElement {
                    context_id: *context_id,
                    abstract_syntax: *interface,
                    transfer_syntaxes: vec![ironmsrpc_pdu::NDR20],
                })
                .collect(),
        }
    }

    fn bind_pdu(call_id: u32, contexts: &[(u16, SyntaxId)]) -> Vec<u8> {
        encode_vec(&Pdu::new(call_id, PduBody::Bind(offer(contexts)))).unwrap()
    }

    fn alter_pdu(call_id: u32, contexts: &[(u16, SyntaxId)]) -> Vec<u8> {
        encode_vec(&Pdu::new(call_id, PduBody::AlterContext(offer(contexts)))).unwrap()
    }

    fn ack(call_id: u32, accepted: usize) -> Vec<u8> {
        let ack = ironmsrpc_pdu::BindAck {
            max_xmit_frag: 4280,
            max_recv_frag: 4280,
            assoc_group_id: 1,
            secondary_address: String::new(),
            results: vec![ironmsrpc_pdu::ContextResult::accepted(ironmsrpc_pdu::NDR20); accepted],
        };
        encode_vec(&Pdu::new(call_id, PduBody::BindAck(ack))).unwrap()
    }

    /// The server's answer to one alter_context was read with the contexts of the next one, sent with the same call
    /// ID: a context of a forbidden interface passed for one of the interface allowed.
    #[test]
    fn a_context_cannot_pass_for_another_interface() {
        let bound = || {
            let mut relay = Relay::new(crate::Policy::new().allow_interface(A));
            relay.from_client(&bind_pdu(1, &[(0, A)])).unwrap();
            relay.from_server(&ack(1, 1)).unwrap();
            relay
        };
        // The same call ID twice.
        let mut relay = bound();
        relay.from_client(&alter_pdu(5, &[(10, B), (11, A)])).unwrap();
        assert!(relay.from_client(&alter_pdu(5, &[(10, A)])).is_err());
        assert!(relay.from_client(&pdu(5, b"")).is_err());
        // The same context, in another call: in flight, bound, and twice in one offer.
        assert!(relay.from_client(&alter_pdu(6, &[(10, A)])).is_err());
        assert!(bound().from_client(&alter_pdu(5, &[(0, B), (1, A)])).is_err());
        assert!(bound().from_client(&alter_pdu(5, &[(1, B), (1, A)])).is_err());
        // Offered again as it is, as each leg of an authentication does.
        let mut relay = bound();
        relay.from_client(&alter_pdu(5, &[(0, A)])).unwrap();
        relay.from_server(&ack(5, 1)).unwrap();
        relay.from_client(&alter_pdu(5, &[(0, A), (1, A)])).unwrap();
    }

    /// The level of a bind that was refused does not hide the stubs of the next one.
    #[test]
    fn a_refused_bind_leaves_no_authentication() {
        struct OnlyA(Seen);
        impl Filter for OnlyA {
            fn on_bind(&mut self, bind: &BindInfo) -> bool {
                bind.interfaces.contains(&A)
            }

            fn wants_stub(&mut self, info: &RequestInfo) -> bool {
                self.0.wants_stub(info)
            }

            fn on_request(&mut self, info: &RequestInfo, stub: Option<&[u8]>) -> Verdict {
                self.0.on_request(info, stub)
            }
        }
        let mut relay = Relay::new(OnlyA(Seen::default()));
        let sealed = with_auth(Pdu::new(1, PduBody::Bind(offer(&[(0, B)]))), AuthLevel::PKT_PRIVACY, 0);
        assert!(relay.from_client(&sealed).unwrap().to_server.is_empty());
        relay.from_client(&bind_pdu(2, &[(0, A)])).unwrap();
        relay.from_server(&ack(2, 1)).unwrap();
        relay.from_client(&pdu(3, b"clear")).unwrap();
        assert_eq!(relay.filter().0.0, [(AuthLevel::NONE, Some(b"clear".to_vec()))]);
    }

    fn fragment(call_id: u32, flags: PfcFlags, stub: &[u8]) -> Vec<u8> {
        let request = Request {
            alloc_hint: 0,
            context_id: 0,
            opnum: 1,
            object: None,
            stub_data: stub.to_vec(),
        };
        encode_vec(&Pdu::new(call_id, PduBody::Request(request)).with_flags(flags)).unwrap()
    }

    /// Calls that the server never sees, or never answers, and binds without an answer: each is small, and there was no
    /// end to them.
    #[test]
    fn what_is_followed_is_bounded() {
        fn fill<F: Filter>(filter: F, flags: PfcFlags) {
            let mut relay = Relay::new(filter);
            let max = u32::try_from(MAX_CALLS).unwrap();
            for call_id in 0..max {
                relay.from_client(&fragment(call_id, flags, b"")).unwrap();
            }
            // The calls in progress go on.
            relay.from_client(&fragment(0, PfcFlags::LAST_FRAG, b"")).unwrap();
            relay.from_client(&fragment(0, flags, b"")).unwrap();
            assert!(relay.from_client(&fragment(max, flags, b"")).is_err());
        }
        fill(crate::Policy::new().allow_interface(A), PfcFlags::FIRST_FRAG);
        fill(Seen::default(), PfcFlags::FIRST_FRAG);
        fill(crate::AllowAll, PfcFlags::SINGLE_FRAG);

        let mut relay = Relay::new(crate::AllowAll);
        let max = u32::try_from(MAX_OFFERS).unwrap();
        for call_id in 0..max {
            relay.from_client(&alter_pdu(call_id, &[(0, A)])).unwrap();
        }
        assert!(relay.from_client(&alter_pdu(max, &[(0, A)])).is_err());
    }

    /// A call without an answer was followed for as long as the connection.
    #[test]
    fn a_call_that_wants_no_answer_is_forgotten() {
        fn send<F: Filter>(filter: F) {
            let mut relay = Relay::new(filter);
            let maybe = PfcFlags::MAYBE;
            relay
                .from_client(&fragment(1, PfcFlags::FIRST_FRAG | maybe, b"a"))
                .unwrap();
            assert_eq!(relay.calls.len(), 1);
            let last = relay
                .from_client(&fragment(1, PfcFlags::LAST_FRAG | maybe, b"b"))
                .unwrap();
            assert!(!last.to_server.is_empty());
            let whole = relay
                .from_client(&fragment(2, PfcFlags::SINGLE_FRAG | maybe, b"c"))
                .unwrap();
            assert!(!whole.to_server.is_empty());
            assert!(relay.calls.is_empty() && relay.held == 0);
        }
        send(crate::AllowAll);
        send(Seen::default());
    }

    /// A server may answer before it has the whole request, as when it refuses it: the rest of it, which the client had
    /// already sent, was of an unknown call, and ended the connection.
    #[test]
    fn a_call_answered_before_its_last_fragment() {
        let fault = |call_id| fault(call_id, 0, 5).unwrap();
        let response = |call_id| {
            let response = ironmsrpc_pdu::Response {
                alloc_hint: 0,
                context_id: 0,
                cancel_count: 0,
                stub_data: vec![1],
            };
            encode_vec(&Pdu::new(call_id, PduBody::Response(response))).unwrap()
        };
        for answer in [fault(1), response(1)] {
            let mut relay = Relay::new(crate::AllowAll);
            relay.from_client(&fragment(1, PfcFlags::FIRST_FRAG, b"a")).unwrap();
            assert_eq!(relay.from_server(&answer).unwrap().to_client, [answer]);
            for flags in [PfcFlags::empty(), PfcFlags::LAST_FRAG] {
                let rest = fragment(1, flags, b"b");
                assert_eq!(relay.from_client(&rest).unwrap().to_server, [rest]);
            }
            assert!(relay.calls.is_empty());
            assert!(relay.from_client(&fragment(1, PfcFlags::LAST_FRAG, b"b")).is_err());

            // A client may also leave its requests there: they do not add up.
            for call_id in 0..=u32::try_from(MAX_CALLS).unwrap() {
                relay
                    .from_client(&fragment(call_id, PfcFlags::FIRST_FRAG, b""))
                    .unwrap();
                relay.from_server(&response(call_id)).unwrap();
            }
        }
    }

    /// A cancel leaves a held call as it is, and follows it; an orphaned one is dropped, and ends a connection whose
    /// packets are numbered.
    #[test]
    fn held_calls_cancelled_and_orphaned() {
        let mut relay = Relay::new(Seen::default());
        let cancel = encode_vec(&Pdu::new(1, PduBody::CoCancel)).unwrap();
        relay.from_client(&fragment(1, PfcFlags::FIRST_FRAG, b"ab")).unwrap();
        assert_eq!(relay.from_client(&cancel).unwrap(), Output::default());
        let output = relay.from_client(&fragment(1, PfcFlags::LAST_FRAG, b"cd")).unwrap();
        assert_eq!(output.to_server.len(), 3);
        assert_eq!(relay.filter().0, [(AuthLevel::NONE, Some(b"abcd".to_vec()))]);
        assert_eq!(relay.held, 0);

        let orphaned = encode_vec(&Pdu::new(2, PduBody::Orphaned)).unwrap();
        for (level, close) in [(None, false), (Some(AuthLevel::PKT_INTEGRITY), true)] {
            let mut relay = Relay::new(Seen::default());
            relay.auth = level.map(|level| (AuthType::WINNT, level));
            relay.from_client(&fragment(2, PfcFlags::FIRST_FRAG, b"ab")).unwrap();
            let output = relay.from_client(&orphaned).unwrap();
            assert_eq!((output.close, output.to_server.len()), (close, 0));
            assert_eq!(relay.held, 0);
        }
    }

    /// A response that never ends was kept whole for the filter.
    #[test]
    fn responses_kept_for_the_filter_are_bounded() {
        let mut relay = Relay::new(crate::AllowAll).with_response_stubs();
        relay.from_client(&pdu(1, b"")).unwrap();
        let response = ironmsrpc_pdu::Response {
            alloc_hint: 0,
            context_id: 0,
            cancel_count: 0,
            stub_data: vec![0; 60_000],
        };
        let part = |flags| encode_vec(&Pdu::new(1, PduBody::Response(response.clone())).with_flags(flags)).unwrap();
        let middle = part(PfcFlags::empty());
        relay.from_server(&part(PfcFlags::FIRST_FRAG)).unwrap();
        for _ in 0..MAX_HELD_STUB / 60_000 + 2 {
            assert_eq!(relay.from_server(&middle).unwrap().to_client.len(), 1);
            assert!(relay.kept <= MAX_HELD_STUB);
        }
        assert_eq!(relay.kept, 0);
        relay.from_server(&part(PfcFlags::LAST_FRAG)).unwrap();
        assert!(relay.calls.is_empty());
    }

    /// The start of a response whose call was orphaned was kept for as long as the connection.
    #[test]
    fn an_orphaned_call_keeps_nothing() {
        let mut relay = Relay::new(crate::AllowAll).with_response_stubs();
        relay.from_client(&pdu(1, b"")).unwrap();
        let response = ironmsrpc_pdu::Response {
            alloc_hint: 0,
            context_id: 0,
            cancel_count: 0,
            stub_data: vec![0; 1000],
        };
        let part = |flags| encode_vec(&Pdu::new(1, PduBody::Response(response.clone())).with_flags(flags)).unwrap();
        relay.from_server(&part(PfcFlags::FIRST_FRAG)).unwrap();
        let orphaned = encode_vec(&Pdu::new(1, PduBody::Orphaned)).unwrap();
        assert_eq!(relay.from_client(&orphaned).unwrap().to_server, [orphaned]);
        assert_eq!((relay.kept, relay.calls.len()), (0, 0));
        // What was on its way still passes.
        let last = part(PfcFlags::LAST_FRAG);
        assert_eq!(relay.from_server(&last).unwrap().to_client, [last]);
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
