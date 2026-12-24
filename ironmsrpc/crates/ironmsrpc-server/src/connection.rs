//! The server side of a connection-oriented association, sans I/O (\[C706\] 12.4, [MS-RPCE] 3.3.3).
//!
//! [`ServerConnection::receive`] takes each PDU from the client and returns what to do: PDUs to send (bind_ack,
//! bind_nak, alter_context_resp, faults) and whole calls to dispatch, reassembled and unprotected.
//! [`ServerConnection::respond`] turns a call's result into the fragments of its response, protected.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_connector::{MAX_STUB_SIZE, PresentationContext, ProtectedPdu};
use ironmsrpc_core::{Decode as _, ReadCursor, Uuid, encode_vec};
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::{
    AUTH_LENGTH_OFFSET, AUTH_PAD_ALIGNMENT, AuthLevel, AuthVerifier, Bind, BindAck, BindNak, BindTimeFeatures,
    ContextResult, DEFAULT_MAX_FRAG, Fault, HEADER_SIZE, MIN_MAX_FRAG, Pdu, PduBody, PfcFlags, ProviderReason,
    REQUEST_HEADER_SIZE, RESPONSE_HEADER_SIZE, RejectReason, Response, SEC_TRAILER_SIZE, SyntaxId, VerificationTrailer,
    Version, status, verification,
};

use crate::security::{Authenticator, ServerSecurityProvider};
use crate::{ServerError, ServerResult};

/// Size of the fixed fields of a fault PDU, header included.
const FAULT_HEADER_SIZE: usize = 32;
/// Size of an object UUID in a request.
const OBJECT_SIZE: usize = 16;
/// The most calls whose request fragments are being reassembled on one connection at a time.
const MAX_PARTIAL_CALLS: usize = 32;
/// The most stub bytes reserved for a call from its `alloc_hint`, which the client chooses: the stub grows with
/// the fragments that actually arrive.
const MAX_PREALLOCATED_STUB: usize = 64 * 1024;

/// What the server offers on its connections.
#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    /// The interfaces the server accepts presentation contexts for.
    pub interfaces: Vec<SyntaxId>,
    /// Accepts a presentation context for any interface, whatever `interfaces` lists: for a proxy that terminates
    /// the association and leaves the answer to the server behind it.
    pub accept_any_interface: bool,
    /// The transfer syntaxes accepted: NDR20 and NDR64 by default.
    pub syntaxes: Vec<NdrSyntax>,
    /// The bind time features supported: keeping the connection on orphaned calls by default. Not security
    /// context multiplexing ([MS-RPCE] 3.3.1.5.2.2): an association has one security context, and a second one
    /// fails it.
    pub bind_time_features: BindTimeFeatures,
    /// The largest fragment the server sends or receives.
    pub max_frag: u16,
    /// `sec_addr` of the bind_ack: the port or pipe name.
    pub secondary_address: String,
    /// Makes the security context of authenticated binds; without one, they are refused.
    pub authenticator: Option<Arc<dyn Authenticator>>,
    /// Calls on an association below this level fail with `ERROR_ACCESS_DENIED`.
    pub min_auth_level: AuthLevel,
    /// How long a client may take to bind, and to authenticate if it starts to or `min_auth_level` asks for it, before the
    /// connection is closed: 45 seconds by default, `None` for no limit. [`PipeServer`](crate::PipeServer)
    /// does not apply it: the SMB session has a limit of its own.
    pub login_timeout: Option<Duration>,
    /// For a proxy that terminates the association: how long the server behind it may take to be connected and bound, and
    /// then for each interface bound later, before the call that waits for it fails: 30 seconds by default, `None` for no
    /// limit.
    pub outbound_timeout: Option<Duration>,
}

impl ConnectionConfig {
    pub fn new(interfaces: Vec<SyntaxId>) -> Self {
        Self {
            interfaces,
            accept_any_interface: false,
            syntaxes: vec![NdrSyntax::Ndr20, NdrSyntax::Ndr64],
            bind_time_features: BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN,
            max_frag: DEFAULT_MAX_FRAG,
            secondary_address: String::new(),
            authenticator: None,
            min_auth_level: AuthLevel::NONE,
            login_timeout: Some(Duration::from_secs(45)),
            outbound_timeout: Some(Duration::from_secs(30)),
        }
    }

    #[must_use]
    pub fn with_authenticator(mut self, authenticator: Arc<dyn Authenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Accepts a presentation context for any interface ([`accept_any_interface`](Self::accept_any_interface)).
    #[must_use]
    pub fn with_any_interface(mut self) -> Self {
        self.accept_any_interface = true;
        self
    }

    #[must_use]
    pub fn with_min_auth_level(mut self, level: AuthLevel) -> Self {
        self.min_auth_level = level;
        self
    }

    /// Limits the time to log in ([`login_timeout`](Self::login_timeout)).
    #[must_use]
    pub fn with_login_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.login_timeout = timeout;
        self
    }

    /// Limits the time a proxy waits for the server's binds ([`outbound_timeout`](Self::outbound_timeout)).
    #[must_use]
    pub fn with_outbound_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.outbound_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_max_frag(mut self, max_frag: u16) -> Self {
        self.max_frag = max_frag.max(MIN_MAX_FRAG);
        self
    }

    #[must_use]
    pub fn with_secondary_address(mut self, address: impl Into<String>) -> Self {
        self.secondary_address = address.into();
        self
    }

    #[must_use]
    pub fn with_syntaxes(mut self, syntaxes: Vec<NdrSyntax>) -> Self {
        self.syntaxes = syntaxes;
        self
    }
}

/// A call to dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingCall {
    pub call_id: u32,
    pub context: PresentationContext,
    pub opnum: u16,
    pub object: Option<Uuid>,
    /// The stub data. When a verification trailer followed it, the trailer is removed, but not the 0 to 3 bytes
    /// that aligned it (the server cannot tell them from the stub before unmarshaling it): NDR ignores them.
    pub stub: Vec<u8>,
    /// The verification trailer of the request ([MS-RPCE] 2.2.2.13), checked against the bind and the request.
    ///
    /// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
    pub verification: Option<VerificationTrailer>,
}

/// What the driver does after a PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Send this PDU.
    Send(Vec<u8>),
    /// Dispatch this call, then send what [`ServerConnection::respond`] returns.
    Call(IncomingCall),
    /// A streaming call starts ([`ServerConnection::set_streaming`]): `call.stub` is the stub data of its first
    /// fragment, the whole request when `last`. Answer with [`ServerConnection::start_response`].
    StreamStart { call: IncomingCall, last: bool },
    /// More stub data of a streaming call's request; `last` ends it.
    StreamPart { call_id: u32, stub: Vec<u8>, last: bool },
    /// A streaming call ends without its response: the client orphaned it, or its verification trailer failed (a
    /// fault follows then). An orphaned call whose request was whole gives one too, streaming or not, answered or not:
    /// ignore it then, unless its answer is still being sent.
    StreamAborted { call_id: u32 },
    /// Refuse this call: send what [`ServerConnection::refuse`] returns. It is protected then, and not before, as the
    /// PDUs of an association are numbered in the order they are sent.
    Refuse { call_id: u32, context_id: u16, status: u32 },
    /// Close the connection (after sending what came before).
    Close,
}

/// The security context of the association.
#[derive(Debug)]
struct Security {
    provider: Box<dyn ServerSecurityProvider>,
    level: AuthLevel,
    /// The `auth_context_id` the client chose.
    context_id: u32,
    sign_header: bool,
    /// The context is established.
    complete: bool,
    /// The exchange failed: calls are denied.
    failed: bool,
    token_size: usize,
}

impl Security {
    fn protects_packets(&self) -> bool {
        self.complete && self.level >= AuthLevel::PKT_INTEGRITY
    }
}

/// A request being reassembled.
#[derive(Debug)]
struct Partial {
    context: PresentationContext,
    opnum: u16,
    object: Option<Uuid>,
    stub: Vec<u8>,
    /// The request is handed over fragment by fragment.
    streaming: bool,
}

/// Which operations stream: `(interface, opnum)`.
pub type StreamingPredicate = Arc<dyn Fn(&SyntaxId, u16) -> bool + Send + Sync>;

/// The response of a streaming call, sent as it is produced ([`ServerConnection::start_response`]).
#[derive(Debug)]
pub struct ResponseStream {
    call_id: u32,
    context_id: u16,
    pending: Vec<u8>,
    first: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    AwaitingBind,
    Bound,
    Closed,
}

/// The server side of one connection.
#[derive(Debug)]
pub struct ServerConnection {
    config: Arc<ConnectionConfig>,
    state: State,
    contexts: Vec<PresentationContext>,
    /// Largest fragment the server sends.
    max_xmit_frag: u16,
    /// Largest fragment the server receives.
    max_recv_frag: u16,
    assoc_group_id: u32,
    features: BindTimeFeatures,
    security: Option<Security>,
    partial: HashMap<u32, Partial>,
    streaming: Option<Streaming>,
}

struct Streaming(StreamingPredicate);

impl core::fmt::Debug for Streaming {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Streaming")
    }
}

impl ServerConnection {
    /// A connection; `assoc_group_id` is the group a bind that asks for none joins.
    pub fn new(config: Arc<ConnectionConfig>, assoc_group_id: u32) -> Self {
        Self {
            max_xmit_frag: config.max_frag,
            max_recv_frag: config.max_frag,
            config,
            state: State::AwaitingBind,
            contexts: Vec::new(),
            assoc_group_id,
            features: BindTimeFeatures::empty(),
            security: None,
            partial: HashMap::new(),
            streaming: None,
        }
    }

    /// Makes the operations `streams` selects streaming calls: their requests come fragment by fragment
    /// ([`Event::StreamStart`], [`Event::StreamPart`]) instead of whole.
    pub fn set_streaming(&mut self, streams: StreamingPredicate) {
        self.streaming = Some(Streaming(streams));
    }

    /// The presentation contexts accepted so far.
    pub fn contexts(&self) -> &[PresentationContext] {
        &self.contexts
    }

    pub fn assoc_group_id(&self) -> u32 {
        self.assoc_group_id
    }

    /// The authentication level; `NONE` without a security context.
    pub fn auth_level(&self) -> AuthLevel {
        self.security.as_ref().map_or(AuthLevel::NONE, |s| s.level)
    }

    /// The authenticated client, once the security context is established.
    pub fn client_name(&self) -> Option<String> {
        self.security
            .as_ref()
            .filter(|s| s.complete && !s.failed)
            .and_then(|s| s.provider.client_name())
    }

    /// The security package of the established context (the `auth_type` of the bind).
    pub fn auth_type(&self) -> Option<ironmsrpc_pdu::AuthType> {
        self.security
            .as_ref()
            .filter(|s| s.complete && !s.failed)
            .map(|s| s.provider.auth_type())
    }

    /// The client has bound, and authenticated if it started to or must: [`ConnectionConfig::login_timeout`] is over.
    pub fn is_logged_in(&self) -> bool {
        self.state == State::Bound
            && match &self.security {
                Some(security) => security.complete && !security.failed,
                None => self.config.min_auth_level == AuthLevel::NONE,
            }
    }

    /// The bind time features both sides support.
    pub fn bind_time_features(&self) -> BindTimeFeatures {
        self.features
    }

    /// Header signing was negotiated.
    pub fn is_header_signed(&self) -> bool {
        self.security.as_ref().is_some_and(|s| s.sign_header)
    }

    /// Largest fragment the server sends.
    pub fn max_xmit_frag(&self) -> u16 {
        self.max_xmit_frag
    }

    /// Processes one PDU from the client.
    pub fn receive(&mut self, input: &[u8]) -> ServerResult<Vec<Event>> {
        if self.state == State::Closed {
            return Err(ServerError::protocol("the connection is closed"));
        }
        match input.get(2).copied() {
            // Requests are unprotected before they are decoded.
            Some(0) => self.receive_request(input),
            _ => {
                let pdu = Pdu::decode(&mut ReadCursor::new(input))?;
                let call_id = pdu.call_id;
                match pdu.body {
                    PduBody::Bind(bind) if self.state == State::AwaitingBind => {
                        self.bind(call_id, pdu.flags, &bind, pdu.auth)
                    }
                    PduBody::Bind(_) => Err(ServerError::protocol("second bind on the connection")),
                    _ if self.state == State::AwaitingBind => {
                        Err(ServerError::protocol("the first PDU of a connection must be a bind"))
                    }
                    PduBody::AlterContext(alter) => self.alter_context(call_id, &alter, pdu.auth),
                    PduBody::Auth3 => self.auth3(pdu.auth),
                    // The client asks for the call to end early, and waits for its answer: it goes on.
                    PduBody::CoCancel => Ok(Vec::new()),
                    PduBody::Orphaned => {
                        // The call is abandoned; its fragments so far are dropped. One whose request is whole may be
                        // streaming its answer.
                        let partial = self.partial.remove(&call_id);
                        Ok(if partial.is_none_or(|p| p.streaming) {
                            vec![Event::StreamAborted { call_id }]
                        } else {
                            Vec::new()
                        })
                    }
                    other => Err(ServerError::protocol(format!(
                        "unexpected {:?} PDU from a client",
                        other.packet_type()
                    ))),
                }
            }
        }
    }

    /// The results of the contexts of a bind or alter_context, adding the accepted ones.
    fn negotiate_contexts(&mut self, bind: &Bind) -> Vec<ContextResult> {
        let mut results = Vec::with_capacity(bind.contexts.len());
        for element in &bind.contexts {
            let result = if let Some(features) = element.transfer_syntaxes.iter().find_map(SyntaxId::bind_time_features)
            {
                self.features = features & self.config.bind_time_features;
                ContextResult::negotiate_ack(self.features)
            } else if !self.config.accept_any_interface
                && !self
                    .config
                    .interfaces
                    .iter()
                    .any(|i| i.uuid == element.abstract_syntax.uuid && i.major() == element.abstract_syntax.major())
            {
                ContextResult::rejected(ProviderReason::ABSTRACT_SYNTAX_NOT_SUPPORTED)
            } else if let Some((id, syntax)) = element.transfer_syntaxes.iter().find_map(|id| {
                id.ndr_syntax()
                    .filter(|syntax| self.config.syntaxes.contains(syntax))
                    .map(|syntax| (*id, syntax))
            }) {
                let context = PresentationContext {
                    context_id: element.context_id,
                    interface: element.abstract_syntax,
                    syntax,
                };
                match self.contexts.iter_mut().find(|c| c.context_id == element.context_id) {
                    // A context ID keeps its meaning for the life of the association.
                    Some(existing) if *existing != context => {
                        ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED)
                    }
                    Some(_) => ContextResult::accepted(id),
                    None => {
                        self.contexts.push(context);
                        ContextResult::accepted(id)
                    }
                }
            } else {
                ContextResult::rejected(ProviderReason::PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED)
            };
            results.push(result);
        }
        results
    }

    fn bind_nak(call_id: u32, reason: RejectReason) -> ServerResult<Vec<Event>> {
        let nak = BindNak {
            reject_reason: reason,
            versions: vec![Version { major: 5, minor: 0 }],
            extended_error: None,
        };
        let pdu = Pdu::new(call_id, PduBody::BindNak(nak));
        Ok(vec![Event::Send(encode_vec(&pdu)?), Event::Close])
    }

    fn bind(
        &mut self,
        call_id: u32,
        flags: PfcFlags,
        bind: &Bind,
        auth: Option<AuthVerifier>,
    ) -> ServerResult<Vec<Event>> {
        if bind.max_xmit_frag < MIN_MAX_FRAG || bind.max_recv_frag < MIN_MAX_FRAG {
            self.state = State::Closed;
            return Self::bind_nak(call_id, RejectReason::LOCAL_LIMIT_EXCEEDED);
        }
        let mut token = None;
        if let Some(auth) = auth {
            let acceptor = self
                .config
                .authenticator
                .as_ref()
                .and_then(|a| a.acceptor(auth.auth_type));
            let Some(provider) = acceptor else {
                self.state = State::Closed;
                return Self::bind_nak(call_id, RejectReason::AUTHENTICATION_TYPE_NOT_RECOGNIZED);
            };
            if auth.auth_level < AuthLevel::CONNECT || auth.auth_level > AuthLevel::PKT_PRIVACY {
                self.state = State::Closed;
                return Self::bind_nak(call_id, RejectReason::NOT_SPECIFIED);
            }
            let mut security = Security {
                provider,
                level: auth.auth_level,
                context_id: auth.context_id,
                sign_header: flags.contains(PfcFlags::SUPPORT_HEADER_SIGN),
                complete: false,
                failed: false,
                token_size: 0,
            };
            match security.provider.accept(&auth.token) {
                Ok(output) => {
                    token = Some(output.token);
                    if output.complete {
                        Self::established(&mut security)?;
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, "authentication failed in the bind");
                    self.state = State::Closed;
                    return Self::bind_nak(call_id, RejectReason::NOT_SPECIFIED);
                }
            }
            self.security = Some(security);
        }
        self.max_xmit_frag = self.config.max_frag.min(bind.max_recv_frag);
        self.max_recv_frag = self.config.max_frag.min(bind.max_xmit_frag);
        if bind.assoc_group_id != 0 {
            self.assoc_group_id = bind.assoc_group_id;
        }
        let results = self.negotiate_contexts(bind);
        let ack = BindAck {
            max_xmit_frag: self.max_xmit_frag,
            max_recv_frag: self.max_recv_frag,
            assoc_group_id: self.assoc_group_id,
            secondary_address: self.config.secondary_address.clone(),
            results,
        };
        let mut ack_flags = PfcFlags::SINGLE_FRAG | (flags & PfcFlags::CONC_MPX);
        if self.is_header_signed() {
            ack_flags |= PfcFlags::SUPPORT_HEADER_SIGN;
        }
        let mut pdu = Pdu::new(call_id, PduBody::BindAck(ack)).with_flags(ack_flags);
        if let (Some(token), Some(security)) = (token, &self.security) {
            pdu.auth = Some(verifier(security, token, 0));
        }
        self.state = State::Bound;
        tracing::debug!(contexts = ?self.contexts, features = ?self.features, "bound");
        Ok(vec![Event::Send(encode_vec(&pdu)?)])
    }

    fn established(security: &mut Security) -> ServerResult<()> {
        security.complete = true;
        if security.level >= AuthLevel::PKT_INTEGRITY {
            security.token_size = security.provider.token_size(security.level)?;
        }
        tracing::debug!(client = ?security.provider.client_name(), level = security.level.0, "authenticated");
        Ok(())
    }

    /// Runs a leg of the authentication carried by an auth3 or alter_context; returns the token to answer with.
    fn continue_authentication(&mut self, auth: Option<AuthVerifier>) -> Option<Vec<u8>> {
        let auth = auth?;
        let Some(security) = self.security.as_mut() else {
            tracing::debug!("authentication leg on an unauthenticated association");
            return None;
        };
        // The legs of an exchange are those of one security context: a client that names another one, or another level,
        // would have a proxy believe that its calls are protected as they are not.
        let same = auth.auth_type == security.provider.auth_type()
            && auth.auth_level == security.level
            && auth.context_id == security.context_id;
        if security.complete || security.failed || !same {
            security.failed = true;
            return None;
        }
        match security.provider.accept(&auth.token) {
            Ok(output) => {
                if output.complete
                    && let Err(error) = Self::established(security)
                {
                    tracing::debug!(%error, "failed to finish the security context");
                    security.failed = true;
                }
                Some(output.token)
            }
            Err(error) => {
                tracing::debug!(%error, "authentication failed");
                security.failed = true;
                None
            }
        }
    }

    fn auth3(&mut self, auth: Option<AuthVerifier>) -> ServerResult<Vec<Event>> {
        // Not answered: a failure shows when the calls are denied.
        self.continue_authentication(auth);
        Ok(Vec::new())
    }

    fn alter_context(&mut self, call_id: u32, alter: &Bind, auth: Option<AuthVerifier>) -> ServerResult<Vec<Event>> {
        let authenticating = auth.is_some();
        let token = self.continue_authentication(auth);
        // Without a security context since the bind, there is none to go on with either.
        if authenticating && self.security.as_ref().is_none_or(|s| s.failed) {
            return Ok(vec![Event::Send(self.fault(
                call_id,
                0,
                status::ERROR_ACCESS_DENIED,
                false,
            )?)]);
        }
        let results = self.negotiate_contexts(alter);
        let ack = BindAck {
            max_xmit_frag: self.max_xmit_frag,
            max_recv_frag: self.max_recv_frag,
            assoc_group_id: self.assoc_group_id,
            secondary_address: String::new(),
            results,
        };
        let mut flags = PfcFlags::SINGLE_FRAG;
        if self.is_header_signed() {
            flags |= PfcFlags::SUPPORT_HEADER_SIGN;
        }
        let mut pdu = Pdu::new(call_id, PduBody::AlterContextResponse(ack)).with_flags(flags);
        if let (Some(token), Some(security)) = (token.filter(|t| !t.is_empty()), &self.security) {
            pdu.auth = Some(verifier(security, token, 0));
        }
        Ok(vec![Event::Send(encode_vec(&pdu)?)])
    }

    fn receive_request(&mut self, input: &[u8]) -> ServerResult<Vec<Event>> {
        if self.state != State::Bound {
            return Err(ServerError::protocol("request before the bind"));
        }
        let call_id = input
            .get(12..16)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| ServerError::protocol("request header truncated"))?;
        let has_object = input.get(3).is_some_and(|f| f & PfcFlags::OBJECT_UUID.bits() != 0);
        let header_len = REQUEST_HEADER_SIZE + if has_object { OBJECT_SIZE } else { 0 };
        let mut bytes = input.to_vec();
        let mut denied = false;
        if let Some(security) = self.security.as_mut() {
            if !security.complete || security.failed {
                denied = true;
            } else if security.protects_packets() {
                let auth_length = bytes
                    .get(AUTH_LENGTH_OFFSET..AUTH_LENGTH_OFFSET + 2)
                    .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
                if auth_length == 0 {
                    return Err(ServerError::protocol("unprotected request on a protected association"));
                }
                protect(security, &mut bytes, header_len, false)?;
            }
        }
        let pdu = Pdu::decode(&mut ReadCursor::new(&bytes))?;
        let PduBody::Request(request) = &pdu.body else {
            return Err(ServerError::protocol("not a request"));
        };
        if let Some(security) = self.security.as_ref().filter(|s| s.protects_packets()) {
            let level = pdu.auth.as_ref().map(|a| a.auth_level);
            if level != Some(security.level) {
                return Err(ServerError::protocol("request at another authentication level"));
            }
        }
        if denied || self.auth_level() < self.config.min_auth_level {
            self.partial.remove(&call_id);
            return if pdu.is_last_frag() {
                Ok(vec![Event::Refuse {
                    call_id,
                    context_id: request.context_id,
                    status: status::ERROR_ACCESS_DENIED,
                }])
            } else {
                Ok(Vec::new())
            };
        }
        let Some(context) = self
            .contexts
            .iter()
            .find(|c| c.context_id == request.context_id)
            .copied()
        else {
            self.partial.remove(&call_id);
            return if pdu.is_last_frag() {
                Ok(vec![Event::Refuse {
                    call_id,
                    context_id: request.context_id,
                    status: status::NCA_S_UNK_IF,
                }])
            } else {
                Ok(Vec::new())
            };
        };
        let stub = pdu.stub_data().unwrap_or_default();
        if pdu.is_first_frag() {
            let streaming = self
                .streaming
                .as_ref()
                .is_some_and(|streams| (streams.0)(&context.interface, request.opnum));
            let capacity = if streaming {
                0
            } else {
                usize::try_from(request.alloc_hint)
                    .unwrap_or(0)
                    .min(MAX_PREALLOCATED_STUB)
            };
            if !self.partial.contains_key(&call_id) && self.partial.len() >= MAX_PARTIAL_CALLS {
                return Err(ServerError::protocol(format!(
                    "more than {MAX_PARTIAL_CALLS} calls in fragments at once"
                )));
            }
            self.partial.insert(
                call_id,
                Partial {
                    context,
                    opnum: request.opnum,
                    object: request.object,
                    stub: Vec::with_capacity(capacity),
                    streaming,
                },
            );
        }
        let partial = self
            .partial
            .get_mut(&call_id)
            .ok_or_else(|| ServerError::protocol(format!("request fragment of unknown call {call_id}")))?;
        if partial.context != context || partial.opnum != request.opnum {
            return Err(ServerError::protocol(
                "request fragments of different calls share a call ID",
            ));
        }
        if partial.streaming {
            let first = pdu.is_first_frag();
            let last = pdu.is_last_frag();
            if !last {
                let stub = stub.to_vec();
                return Ok(vec![if first {
                    Event::StreamStart {
                        call: IncomingCall {
                            call_id,
                            context,
                            opnum: request.opnum,
                            object: request.object,
                            stub,
                            verification: None,
                        },
                        last,
                    }
                } else {
                    Event::StreamPart { call_id, stub, last }
                }]);
            }
            // The verification trailer is whole in the last fragment.
            partial.stub = stub.to_vec();
        } else {
            if partial.stub.len() + stub.len() > MAX_STUB_SIZE {
                return Err(ServerError::protocol("request too large"));
            }
            partial.stub.extend_from_slice(stub);
            if !pdu.is_last_frag() {
                return Ok(Vec::new());
            }
        }
        let mut partial = self.partial.remove(&call_id).unwrap_or_else(|| unreachable!());
        let mut verification = None;
        // Only under packet protection: elsewhere a trailer protects nothing, and stub data may look like one.
        if let Some(security) = self.security.as_ref().filter(|s| s.protects_packets())
            && let Some((offset, trailer)) = VerificationTrailer::find(&partial.stub)
        {
            let header = verification::Header2 {
                packet_type: input[2],
                data_representation: [input[4], input[5], input[6], input[7]],
                call_id,
                context_id: request.context_id,
                opnum: request.opnum,
            };
            if let Err(reason) = check_trailer(&trailer, security.sign_header, &partial.context, &header) {
                tracing::warn!(call_id, reason, "verification trailer mismatch");
                let mut events = Vec::new();
                if partial.streaming && !pdu.is_first_frag() {
                    events.push(Event::StreamAborted { call_id });
                }
                events.push(Event::Refuse {
                    call_id,
                    context_id: request.context_id,
                    status: status::ERROR_ACCESS_DENIED,
                });
                return Ok(events);
            }
            partial.stub.truncate(offset);
            verification = Some(trailer);
        }
        if partial.streaming && !pdu.is_first_frag() {
            return Ok(vec![Event::StreamPart {
                call_id,
                stub: partial.stub,
                last: true,
            }]);
        }
        let call = IncomingCall {
            call_id,
            context: partial.context,
            opnum: partial.opnum,
            object: partial.object,
            stub: partial.stub,
            verification,
        };
        Ok(vec![if partial.streaming {
            Event::StreamStart { call, last: true }
        } else {
            Event::Call(call)
        }])
    }

    /// The fragments of a call's response, or its fault: `Err(status)`.
    pub fn respond(&mut self, call: &IncomingCall, result: Result<Vec<u8>, u32>) -> ServerResult<Vec<Vec<u8>>> {
        match result {
            Ok(stub) => {
                let stream = self.start_response(call);
                self.finish_response(stream, &stub)
            }
            Err(status) => self.fault_fragments(call.call_id, call.context.context_id, status),
        }
    }

    /// The fault of a call, as PDUs to send.
    pub fn fault_fragments(&mut self, call_id: u32, context_id: u16, status: u32) -> ServerResult<Vec<Vec<u8>>> {
        Ok(vec![self.fault(call_id, context_id, status, false)?])
    }

    /// The fault of a call refused before it was executed ([`Event::Refuse`]), to send at once.
    pub fn refuse(&mut self, call_id: u32, context_id: u16, status: u32) -> ServerResult<Vec<u8>> {
        self.fault(call_id, context_id, status, true)
    }

    /// Starts the response of a call whose stub data is sent as it is produced: [`response_part`](Self::response_part),
    /// then [`finish_response`](Self::finish_response) (or [`fault_fragments`](Self::fault_fragments)).
    pub fn start_response(&mut self, call: &IncomingCall) -> ResponseStream {
        ResponseStream {
            call_id: call.call_id,
            context_id: call.context.context_id,
            pending: Vec::new(),
            first: true,
        }
    }

    fn response_chunk_size(&self) -> ServerResult<(bool, usize, usize)> {
        let (protected, token_size) = match &self.security {
            Some(security) if security.protects_packets() => (true, security.token_size),
            _ => (false, 0),
        };
        let overhead = RESPONSE_HEADER_SIZE + if protected { SEC_TRAILER_SIZE + token_size } else { 0 };
        let mut chunk_size = usize::from(self.max_xmit_frag)
            .checked_sub(overhead)
            .filter(|&size| size >= 16)
            .ok_or_else(|| ServerError::protocol("max_xmit_frag is too small for a response"))?;
        if protected {
            chunk_size -= chunk_size % AUTH_PAD_ALIGNMENT;
        }
        Ok((protected, token_size, chunk_size))
    }

    /// Adds stub data to a response: the fragments it completes (the last one waits for
    /// [`finish_response`](Self::finish_response)), with an allocation hint of 0.
    pub fn response_part(&mut self, stream: &mut ResponseStream, stub: &[u8]) -> ServerResult<Vec<Vec<u8>>> {
        let (_, _, chunk_size) = self.response_chunk_size()?;
        stream.pending.extend_from_slice(stub);
        let whole = (stream.pending.len().saturating_sub(1) / chunk_size) * chunk_size;
        let ready: Vec<u8> = stream.pending.drain(..whole).collect();
        ready
            .chunks(chunk_size)
            .map(|chunk| self.response_fragment(stream, chunk, false, 0))
            .collect()
    }

    /// Ends a response with its last stub data.
    pub fn finish_response(&mut self, mut stream: ResponseStream, stub: &[u8]) -> ServerResult<Vec<Vec<u8>>> {
        let (_, _, chunk_size) = self.response_chunk_size()?;
        let mut pending = core::mem::take(&mut stream.pending);
        pending.extend_from_slice(stub);
        let chunks: Vec<&[u8]> = if pending.is_empty() {
            vec![&pending[..]]
        } else {
            pending.chunks(chunk_size).collect()
        };
        let mut remaining = pending.len();
        let mut fragments = Vec::with_capacity(chunks.len());
        for (index, chunk) in chunks.iter().enumerate() {
            fragments.push(self.response_fragment(&mut stream, chunk, index + 1 == chunks.len(), remaining)?);
            remaining -= chunk.len();
        }
        Ok(fragments)
    }

    fn response_fragment(
        &mut self,
        stream: &mut ResponseStream,
        chunk: &[u8],
        last: bool,
        alloc_hint: usize,
    ) -> ServerResult<Vec<u8>> {
        let (protected, token_size, _) = self.response_chunk_size()?;
        let mut flags = PfcFlags::empty();
        flags.set(PfcFlags::FIRST_FRAG, stream.first);
        flags.set(PfcFlags::LAST_FRAG, last);
        stream.first = false;
        let mut stub_data = chunk.to_vec();
        let mut pdu_auth = None;
        if let Some(security) = self.security.as_ref().filter(|_| protected) {
            let pad_length = AuthVerifier::pad_length_for(chunk.len());
            stub_data.resize(chunk.len() + usize::from(pad_length), 0);
            pdu_auth = Some(verifier(security, vec![0; token_size], pad_length));
        }
        let response = Response {
            alloc_hint: u32::try_from(alloc_hint).unwrap_or(u32::MAX),
            context_id: stream.context_id,
            cancel_count: 0,
            stub_data,
        };
        let mut pdu = Pdu::new(stream.call_id, PduBody::Response(response)).with_flags(flags);
        pdu.auth = pdu_auth;
        let mut bytes = encode_vec(&pdu)?;
        if let Some(security) = self.security.as_mut().filter(|_| protected) {
            protect(security, &mut bytes, RESPONSE_HEADER_SIZE, true)?;
        }
        Ok(bytes)
    }

    /// A fault for a call, protected when the association protects its packets.
    fn fault(&mut self, call_id: u32, context_id: u16, status: u32, did_not_execute: bool) -> ServerResult<Vec<u8>> {
        let mut flags = PfcFlags::SINGLE_FRAG;
        if did_not_execute {
            flags |= PfcFlags::DID_NOT_EXECUTE;
        }
        let fault = Fault {
            alloc_hint: 0,
            context_id,
            cancel_count: 0,
            extended_error: false,
            status,
            stub_data: Vec::new(),
        };
        let mut pdu = Pdu::new(call_id, PduBody::Fault(fault)).with_flags(flags);
        let protected = self.security.as_ref().is_some_and(Security::protects_packets);
        if let Some(security) = self.security.as_ref().filter(|_| protected) {
            pdu.auth = Some(verifier(security, vec![0; security.token_size], 0));
        }
        let mut bytes = encode_vec(&pdu)?;
        if let Some(security) = self.security.as_mut().filter(|_| protected) {
            protect(security, &mut bytes, FAULT_HEADER_SIZE, true)?;
        }
        Ok(bytes)
    }

    /// A `shutdown` PDU, asking the client to close the connection.
    pub fn shutdown(&mut self) -> ServerResult<Vec<u8>> {
        self.state = State::Closed;
        Ok(encode_vec(&Pdu::new(0, PduBody::Shutdown))?)
    }
}

/// Checks a verification trailer against what the server received ([MS-RPCE] 2.2.2.13): the bind's header signing
/// offer, the presentation context of the request, its header.
///
/// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
fn check_trailer(
    trailer: &VerificationTrailer,
    bind_offered_header_sign: bool,
    context: &PresentationContext,
    header: &verification::Header2,
) -> Result<(), &'static str> {
    if trailer.has_unknown_mandatory_command() {
        return Err("an unknown command the server must process");
    }
    if trailer
        .bitmask
        .is_some_and(|bits| bits & verification::CLIENT_SUPPORT_HEADER_SIGNING != 0)
        && !bind_offered_header_sign
    {
        return Err("the client offered header signing, the bind received did not");
    }
    if let Some((interface, transfer)) = &trailer.pcontext
        && (*interface != context.interface || *transfer != SyntaxId::from(context.syntax))
    {
        return Err("another presentation context");
    }
    if let Some(sent) = &trailer.header2
        && sent != header
    {
        return Err("another request header");
    }
    Ok(())
}

fn verifier(security: &Security, token: Vec<u8>, pad_length: u8) -> AuthVerifier {
    AuthVerifier {
        auth_type: security.provider.auth_type(),
        auth_level: security.level,
        pad_length,
        context_id: security.context_id,
        token,
    }
}

/// Signs and seals (`outgoing`) or verifies and unseals a request, response or fault in place.
fn protect(security: &mut Security, bytes: &mut [u8], header_len: usize, outgoing: bool) -> ServerResult<()> {
    let auth_length = bytes
        .get(AUTH_LENGTH_OFFSET..AUTH_LENGTH_OFFSET + 2)
        .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
        .ok_or_else(|| ServerError::protocol("PDU too short"))?;
    let trailer_offset = Pdu::sec_trailer_offset(bytes.len(), auth_length)
        .filter(|&offset| offset >= header_len && header_len >= HEADER_SIZE)
        .ok_or_else(|| ServerError::protocol("invalid auth_length"))?;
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

#[cfg(test)]
mod tests {
    use ironmsrpc_core::encode_vec;
    use ironmsrpc_pdu::{Bind, ContextElement, NDR20, Pdu, PduBody, PfcFlags, Request, SyntaxId};

    use super::*;

    const ECHO: SyntaxId = SyntaxId::new(Uuid::new(1, 2, 3, [4; 8]), 1, 0);

    fn bound() -> ServerConnection {
        let mut connection = ServerConnection::new(Arc::new(ConnectionConfig::new(vec![ECHO])), 1);
        let bind = Bind {
            contexts: vec![ContextElement::new(0, ECHO, vec![NDR20])],
            ..Bind::default()
        };
        connection
            .receive(&encode_vec(&Pdu::new(1, PduBody::Bind(bind))).unwrap())
            .unwrap();
        connection
    }

    fn first_fragment(call_id: u32, alloc_hint: u32) -> Vec<u8> {
        let request = Request {
            alloc_hint,
            context_id: 0,
            opnum: 0,
            object: None,
            stub_data: vec![0; 8],
        };
        encode_vec(&Pdu::new(call_id, PduBody::Request(request)).with_flags(PfcFlags::FIRST_FRAG)).unwrap()
    }

    /// A client offering security context multiplexing is told the server does not do it: a second context on
    /// the association (a new `auth_context_id`) would fail it, and every call after with it.
    #[test]
    fn multiplexing_is_not_advertised() {
        let mut connection = ServerConnection::new(Arc::new(ConnectionConfig::new(vec![ECHO])), 1);
        let offered = BindTimeFeatures::SECURITY_CONTEXT_MULTIPLEXING | BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN;
        let bind = Bind {
            contexts: vec![
                ContextElement::new(0, ECHO, vec![NDR20]),
                ContextElement::bind_time_feature_negotiation(1, ECHO, offered),
            ],
            ..Bind::default()
        };
        connection
            .receive(&encode_vec(&Pdu::new(1, PduBody::Bind(bind))).unwrap())
            .unwrap();
        assert_eq!(
            connection.bind_time_features(),
            BindTimeFeatures::KEEP_CONNECTION_ON_ORPHAN
        );
    }

    /// A first fragment claiming a huge stub reserves little, and a client cannot keep more than
    /// `MAX_PARTIAL_CALLS` calls in fragments: each would otherwise hold up to 64 MiB for 24 bytes sent.
    #[test]
    fn calls_in_fragments_are_bounded() {
        let mut connection = bound();
        for call_id in 0..MAX_PARTIAL_CALLS {
            let call_id = u32::try_from(call_id).unwrap() + 2;
            connection.receive(&first_fragment(call_id, u32::MAX)).unwrap();
            assert!(connection.partial[&call_id].stub.capacity() <= MAX_PREALLOCATED_STUB);
        }
        assert!(connection.receive(&first_fragment(1000, u32::MAX)).is_err());
    }
}
