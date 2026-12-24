//! The client side of a terminated session: the proxy negotiates, authenticates the client and protects the
//! messages itself, and hands every other request over as a [`Call`] to make again on its own session.

use core::fmt;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ironsmb_crypto::{Cipher, EncryptionKey, PreauthHash, SessionKeys, SigningAlgorithm};
use ironsmb_pdu::fscc::fsctl;
use ironsmb_pdu::{
    Capabilities, CipherId, Command, Dialect, ErrorResponse, FLAGS_OFFSET, FrameKind, HashAlgorithm, Header,
    HeaderFlags, IoctlRequest, IoctlResponse, Message, NegotiateContext, NegotiateRequest, NegotiateResponse, NtStatus,
    ReadCursor, RequestBody, ResponseBody, SecurityMode, SequenceWindow, SessionFlags, SessionSetupFlags,
    SessionSetupRequest, SessionSetupResponse, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse,
    chain_compound, split_compound,
};

/// Credits a client may hold at once.
const MAX_CREDITS: u32 = 512;
/// Sessions a client may be setting up at the same time: they cost memory before anybody authenticated.
const MAX_AUTHENTICATING: usize = 64;

/// One step of an inbound authentication.
pub enum AuthStep {
    /// Send this token with `STATUS_MORE_PROCESSING_REQUIRED`.
    Continue(Vec<u8>),
    /// The client is authenticated as `user`, and may use the proxy's session, credentials included. A valid Kerberos
    /// ticket is not enough for that: any user of the realm can get one, and so can those of the realms it trusts, where
    /// the same user name is someone else. Compare the realm too.
    Done {
        token: Vec<u8>,
        user: String,
        session_key: Vec<u8>,
    },
}

/// Without the session key, and only the length of the token.
impl fmt::Debug for AuthStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continue(token) => f
                .debug_tuple("Continue")
                .field(&format_args!("{} bytes", token.len()))
                .finish(),
            Self::Done { token, user, .. } => f
                .debug_struct("Done")
                .field("token", &format_args!("{} bytes", token.len()))
                .field("user", user)
                .finish_non_exhaustive(),
        }
    }
}

/// Authenticates clients to the proxy (an SPNEGO acceptor), one per session setup.
pub trait Authenticator: Send {
    fn step(&mut self, token: &[u8]) -> Result<AuthStep, String>;
}

/// Makes an [`Authenticator`] for each session a client sets up.
pub type AuthenticatorFactory = Arc<dyn Fn() -> Result<Box<dyn Authenticator>, String> + Send + Sync>;

/// How the proxy presents itself to clients.
#[derive(Clone)]
pub struct InboundConfig {
    /// Dialects offered to clients (the highest common one is chosen).
    pub dialects: Vec<Dialect>,
    pub server_guid: [u8; 16],
    /// Encryption ciphers, in order of preference (3.x).
    pub ciphers: Vec<Cipher>,
    pub signing_algorithms: Vec<SigningAlgorithm>,
    pub require_signing: bool,
    /// Asks clients to encrypt every message of their sessions (3.x clients that support it; others are refused).
    pub encrypt_sessions: bool,
    /// Largest read, write and transaction (with `LARGE_MTU`), at most what the proxy's own session allows
    /// ([`reoriginate`](crate::reoriginate) lowers it to that).
    pub max_io_size: u32,
    /// How long a client may take to log in, 45 seconds by default as on Windows: [`reoriginate`](crate::reoriginate)
    /// closes a connection on which nobody has by then ([MS-SMB2] 3.3.6.3).
    pub login_timeout: Duration,
    pub authenticator: AuthenticatorFactory,
}

impl fmt::Debug for InboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundConfig")
            .field("dialects", &self.dialects)
            .field("ciphers", &self.ciphers)
            .field("require_signing", &self.require_signing)
            .field("encrypt_sessions", &self.encrypt_sessions)
            .field("max_io_size", &self.max_io_size)
            .finish_non_exhaustive()
    }
}

impl InboundConfig {
    /// SMB 2.0.2 to 3.1.1, signing required, no session encryption, 1 MiB I/O.
    pub fn new(authenticator: AuthenticatorFactory) -> Self {
        let mut server_guid = [0u8; 16];
        let _ = getrandom::fill(&mut server_guid);
        Self {
            dialects: vec![
                Dialect::SMB_2_0_2,
                Dialect::SMB_2_1,
                Dialect::SMB_3_0,
                Dialect::SMB_3_0_2,
                Dialect::SMB_3_1_1,
            ],
            server_guid,
            ciphers: vec![
                Cipher::Aes128Gcm,
                Cipher::Aes256Gcm,
                Cipher::Aes128Ccm,
                Cipher::Aes256Ccm,
            ],
            signing_algorithms: vec![SigningAlgorithm::AesGmac, SigningAlgorithm::AesCmac],
            require_signing: true,
            encrypt_sessions: false,
            max_io_size: 1024 * 1024,
            login_timeout: Duration::from_secs(45),
            authenticator,
        }
    }

    pub fn with_encrypted_sessions(mut self, encrypt: bool) -> Self {
        self.encrypt_sessions = encrypt;
        self
    }

    pub fn with_signing_required(mut self, required: bool) -> Self {
        self.require_signing = required;
        self
    }
}

/// A request from the client, to make again on the proxy's own session.
#[derive(Debug, Clone)]
pub struct Call {
    /// The client's header: its message ID, session and tree.
    pub header: Header,
    pub body: RequestBody,
    /// The user the client authenticated as.
    pub user: String,
    /// `true` when this request is related to the previous call of its frame ([MS-SMB2] 3.2.4.1.4): a handle of
    /// `FileId::RELATED` is the one the previous call opened.
    pub related: bool,
    /// `true` when the client encrypted it: its answer is encrypted too.
    pub encrypted: bool,
}

/// What the driver does after a frame from the client.
#[derive(Debug)]
pub enum Event {
    /// Send this frame to the client.
    Send(Vec<u8>),
    /// Make these calls, in order when related. Answer each with [`Terminator::respond`].
    Calls(Vec<Call>),
    /// The client cancels a call ([MS-SMB2] 3.3.5.16): by message ID, or by the async ID of its interim response.
    Cancel { message_id: u64, async_id: Option<u64> },
    /// The client logged this session off: end what it left on the server, then send the answer.
    Logoff { session_id: u64, answer: Vec<u8> },
    /// Close the connection.
    Close(&'static str),
}

#[derive(Debug, Clone)]
struct Negotiated {
    /// What the client offered, without its contexts.
    offer: ValidateNegotiateInfoRequest,
    dialect: Dialect,
    cipher: Option<Cipher>,
    signing: SigningAlgorithm,
    security_mode: SecurityMode,
    capabilities: Capabilities,
    max_io: u32,
}

struct InSession {
    authenticator: Option<Box<dyn Authenticator>>,
    preauth: PreauthHash,
    keys: Option<SessionKeys>,
    signing_required: bool,
    encrypt: bool,
    user: String,
}

/// The client side of a terminated connection, sans I/O.
pub struct Terminator {
    config: Arc<InboundConfig>,
    negotiated: Option<Negotiated>,
    preauth: PreauthHash,
    sessions: HashMap<u64, InSession>,
    next_session_id: u64,
    next_async_id: u64,
    /// The message ids the client may use: its credits.
    window: SequenceWindow,
    /// The credits that the calls without any response cost.
    in_flight: u32,
    /// The session a SESSION_SETUP being answered created.
    pending_session: Option<u64>,
}

impl fmt::Debug for Terminator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Terminator")
            .field("dialect", &self.negotiated.as_ref().map(|n| n.dialect))
            .field("sessions", &self.sessions.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

fn fail(status: NtStatus) -> Result<ResponseBody, NtStatus> {
    Err(status)
}

impl Terminator {
    pub fn new(config: Arc<InboundConfig>) -> Self {
        Self {
            config,
            negotiated: None,
            preauth: PreauthHash::default(),
            sessions: HashMap::new(),
            next_session_id: 0x0000_1000_0000_0041,
            next_async_id: 1,
            window: SequenceWindow::default(),
            in_flight: 0,
            pending_session: None,
        }
    }

    /// The negotiated dialect, once the client negotiated.
    pub fn dialect(&self) -> Option<Dialect> {
        self.negotiated.as_ref().map(|n| n.dialect)
    }

    /// Whether somebody is logged in.
    pub fn has_session(&self) -> bool {
        self.sessions.values().any(|session| session.keys.is_some())
    }

    /// Largest read and write the client was offered.
    pub fn max_io_size(&self) -> u32 {
        self.negotiated.as_ref().map_or(65536, |n| n.max_io)
    }

    /// A frame from the client (without its 4-byte header).
    pub fn receive(&mut self, frame: &[u8]) -> Vec<Event> {
        match self.receive_inner(frame) {
            Ok(events) => events,
            Err(reason) => vec![Event::Close(reason)],
        }
    }

    fn receive_inner(&mut self, frame: &[u8]) -> Result<Vec<Event>, &'static str> {
        let (plain, encrypted_by) = match FrameKind::detect(frame).map_err(|_| "not an SMB2 frame")? {
            FrameKind::Smb2 => (frame.to_vec(), None),
            FrameKind::Transform => {
                let session_id = ironsmb_crypto::transform_session_id(frame).ok_or("bad transform header")?;
                let key = self
                    .sessions
                    .get(&session_id)
                    .and_then(|s| s.keys.as_ref())
                    .and_then(|k| k.client_to_server.as_ref())
                    .ok_or("encrypted message for an unknown session")?;
                (key.decrypt(frame).map_err(|_| "decryption failed")?, Some(session_id))
            }
            FrameKind::Smb1 => return Ok(vec![Event::Send(self.smb1_negotiate(frame)?)]),
            FrameKind::Compressed => return Err("compressed messages are not supported"),
        };
        let encrypted = encrypted_by.is_some();
        let mut events = Vec::new();
        let mut calls = Vec::new();
        let mut previous: Option<Header> = None;
        let messages = split_compound(&plain).map_err(|_| "bad compound")?;
        // The whole chain is paid with the credits the client holds now ([MS-SMB2] 3.3.5.2.3).
        let mut charged = 0u32;
        for raw in &messages {
            let header = Header::decode(&mut ReadCursor::new(raw)).map_err(|_| "bad header")?;
            if header.command != Command::Cancel as u16 {
                charged = charged.saturating_add(u32::from(header.credit_charge.max(1)));
            }
        }
        if charged > self.window.credits() {
            return Err("requests beyond the credits granted");
        }
        for raw in messages {
            let mut header = Header::decode(&mut ReadCursor::new(raw)).map_err(|_| "bad header")?;
            let related = header.flags.contains(HeaderFlags::RELATED_OPERATIONS);
            if related && let Some(previous) = &previous {
                header.session_id = previous.session_id;
                header.tree_id = previous.tree_id;
            }
            // An encrypted message belongs to the session whose key decrypted it ([MS-SMB2] 3.3.5.2.1.1).
            if encrypted_by.is_some_and(|session_id| session_id != header.session_id) {
                return Err("the encrypted message names another session");
            }
            previous = Some(header.clone());
            if header.command == Command::Cancel as u16 {
                events.push(Event::Cancel {
                    message_id: header.message_id,
                    async_id: header.is_async().then_some(header.async_id),
                });
                continue;
            }
            if !self.window.take(header.message_id, header.credit_charge) {
                return Err("a message id not granted, or used before");
            }
            if header.command().is_none() {
                return Err("unknown command");
            }
            let body = match Message::decode_request(raw) {
                Ok(message) => message.body,
                Err(_) => {
                    let credits = self.grant(&header);
                    events.push(Event::Send(self.error(
                        &header,
                        credits,
                        NtStatus::INVALID_PARAMETER,
                        encrypted,
                    )?));
                    continue;
                }
            };
            // [MS-SMB2] 3.3.5.2.5: the charge covers the payload, which is no larger than the client was told.
            let negotiated = self.negotiated.as_ref();
            if negotiated.is_some_and(|n| {
                body.payload_size() > n.max_io as usize
                    || (n.dialect >= Dialect::SMB_2_1 && body.credit_charge() > header.credit_charge.max(1))
            }) {
                let credits = self.grant(&header);
                events.push(Event::Send(self.error(
                    &header,
                    credits,
                    NtStatus::INVALID_PARAMETER,
                    encrypted,
                )?));
                continue;
            }
            match self.local(raw, &header, &body, encrypted) {
                Local::Answer(result) => {
                    let credits = self.grant(&header);
                    let logoff = matches!(body, RequestBody::Logoff) && result.is_ok();
                    let frame = self.answer(&header, credits, result, encrypted)?;
                    if logoff {
                        self.sessions.remove(&header.session_id);
                        events.push(Event::Logoff {
                            session_id: header.session_id,
                            answer: frame,
                        });
                    } else {
                        events.push(Event::Send(frame));
                    }
                }
                Local::Close(reason) => return Err(reason),
                Local::Forward(user) => {
                    self.in_flight += u32::from(header.credit_charge.max(1));
                    calls.push(Call {
                        header,
                        body,
                        user,
                        related,
                        encrypted,
                    });
                }
            }
        }
        // Those of a session that this frame logged off end unanswered, like its other calls.
        calls.retain(|call| {
            let stays = self.sessions.contains_key(&call.header.session_id);
            if !stays {
                self.in_flight = self
                    .in_flight
                    .saturating_sub(u32::from(call.header.credit_charge.max(1)));
            }
            stays
        });
        if !calls.is_empty() {
            events.push(Event::Calls(calls));
        }
        Ok(events)
    }

    fn grant(&mut self, header: &Header) -> u16 {
        let requested = u32::from(header.credits.max(1));
        // A client gets back the credits of a call with its answer, not before: they bound what the proxy holds.
        let held = self.window.credits().saturating_add(self.in_flight);
        let mut grant = requested.min(MAX_CREDITS.saturating_sub(held));
        if self.window.credits() + grant == 0 {
            grant = 1;
        }
        self.window.grant(grant);
        u16::try_from(grant).unwrap_or(u16::MAX)
    }

    /// The credits that the first response to a call grants.
    fn settle(&mut self, call: &Call) -> u16 {
        self.abandon(call, None);
        self.grant(&call.header)
    }

    /// Forgets a call that ends unanswered; `async_id` is that of its interim response, if one was sent.
    pub fn abandon(&mut self, call: &Call, async_id: Option<u64>) {
        if async_id.is_none() {
            self.in_flight = self
                .in_flight
                .saturating_sub(u32::from(call.header.credit_charge.max(1)));
        }
    }

    /// What the proxy answers itself, and checks every other request goes through.
    fn local(&mut self, raw: &[u8], header: &Header, body: &RequestBody, encrypted: bool) -> Local {
        match body {
            RequestBody::Negotiate(request) => return Local::Answer(self.negotiate(raw, request)),
            RequestBody::SessionSetup(request) => return Local::Answer(self.session_setup(raw, header, request)),
            RequestBody::Echo => return Local::Answer(Ok(ResponseBody::Echo)),
            _ => {}
        }
        let Some(session) = self.sessions.get(&header.session_id).filter(|s| s.keys.is_some()) else {
            return Local::Answer(fail(NtStatus::USER_SESSION_DELETED));
        };
        // [MS-SMB2] 3.3.5.7: signed whatever the session requires.
        if matches!(body, RequestBody::TreeConnect(_))
            && !encrypted
            && !header.flags.contains(HeaderFlags::SIGNED)
            && self
                .negotiated
                .as_ref()
                .is_some_and(|n| n.dialect == Dialect::SMB_3_1_1)
        {
            return Local::Answer(fail(NtStatus::ACCESS_DENIED));
        }
        if session.encrypt && !encrypted {
            return Local::Answer(fail(NtStatus::ACCESS_DENIED));
        }
        if !encrypted {
            let signed = header.flags.contains(HeaderFlags::SIGNED);
            let valid = signed && session.keys.as_ref().is_some_and(|k| k.signer.verify(raw));
            if (signed && !valid) || (!signed && session.signing_required) {
                return Local::Answer(fail(NtStatus::ACCESS_DENIED));
            }
        }
        match body {
            // The session goes once its answer is signed.
            RequestBody::Logoff => Local::Answer(Ok(ResponseBody::Logoff)),
            RequestBody::Ioctl(ioctl) if ioctl.ctl_code == fsctl::VALIDATE_NEGOTIATE_INFO => {
                self.validate_negotiate(ioctl)
            }
            // The proxy offers no multichannel: the interfaces are those of the proxy, not of the server.
            RequestBody::Ioctl(ioctl) if ioctl.ctl_code == fsctl::QUERY_NETWORK_INTERFACE_INFO => {
                Local::Answer(fail(NtStatus::NOT_SUPPORTED))
            }
            RequestBody::OplockBreak(_) => Local::Answer(fail(NtStatus::INVALID_OPLOCK_PROTOCOL)),
            _ => Local::Forward(session.user.clone()),
        }
    }

    /// The answer to an SMB1 NEGOTIATE that offers SMB2 ([MS-SMB2] 3.3.5.3): the client negotiates again, in SMB2,
    /// unless SMB 2.0.2 is all there is.
    fn smb1_negotiate(&mut self, frame: &[u8]) -> Result<Vec<u8>, &'static str> {
        const UNSUPPORTED: &str = "SMB1 is not supported: the client must negotiate SMB2";

        let request = NegotiateRequest::from_smb1(frame).ok_or(UNSUPPORTED)?;
        if self.negotiated.is_some() || !self.window.take(0, 1) {
            return Err("an SMB1 NEGOTIATE on a connection that has begun");
        }
        let config = &self.config;
        let body = if request.dialects.contains(&Dialect::WILDCARD)
            && config.dialects.iter().any(|d| *d >= Dialect::SMB_2_1)
        {
            let mut security_mode = SecurityMode::SIGNING_ENABLED;
            if config.require_signing {
                security_mode |= SecurityMode::SIGNING_REQUIRED;
            }
            ResponseBody::Negotiate(NegotiateResponse {
                security_mode,
                dialect: Dialect::WILDCARD,
                server_guid: config.server_guid,
                capabilities: Capabilities::DFS | Capabilities::LARGE_MTU,
                max_transact_size: config.max_io_size,
                max_read_size: config.max_io_size,
                max_write_size: config.max_io_size,
                ..NegotiateResponse::default()
            })
        } else {
            self.negotiate(frame, &request).map_err(|_| UNSUPPORTED)?
        };
        let header = Header {
            command: Command::Negotiate as u16,
            ..Header::default()
        };
        let credits = self.grant(&header);
        self.answer(&header, credits, Ok(body), false)
    }

    fn negotiate(&mut self, raw: &[u8], request: &NegotiateRequest) -> Result<ResponseBody, NtStatus> {
        if self.negotiated.is_some() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let config = Arc::clone(&self.config);
        let dialect = request
            .dialects
            .iter()
            .copied()
            .filter(|d| d.is_known() && config.dialects.contains(d))
            .max()
            .ok_or(NtStatus::NOT_SUPPORTED)?;
        let mut security_mode = SecurityMode::SIGNING_ENABLED;
        if config.require_signing {
            security_mode |= SecurityMode::SIGNING_REQUIRED;
        }
        let large_mtu = dialect >= Dialect::SMB_2_1;
        let mut capabilities = Capabilities::DFS;
        if large_mtu {
            capabilities |= Capabilities::LARGE_MTU;
        }
        let mut cipher = None;
        let mut signing_id = None;
        let mut contexts = Vec::new();
        if dialect == Dialect::SMB_3_1_1 {
            let mut has_preauth = false;
            for context in &request.contexts {
                match context {
                    NegotiateContext::PreauthIntegrity { hash_algorithms, .. } => {
                        has_preauth = hash_algorithms.contains(&HashAlgorithm::SHA_512);
                    }
                    NegotiateContext::Encryption { ciphers } => {
                        cipher = config.ciphers.iter().copied().find(|c| ciphers.contains(&c.id()));
                        contexts.push(NegotiateContext::Encryption {
                            ciphers: vec![cipher.map_or(CipherId::NONE, Cipher::id)],
                        });
                    }
                    NegotiateContext::Signing { algorithms } => {
                        let selected = config
                            .signing_algorithms
                            .iter()
                            .copied()
                            .find(|a| algorithms.contains(&a.id()))
                            .unwrap_or(SigningAlgorithm::AesCmac);
                        signing_id = Some(selected.id());
                        contexts.push(NegotiateContext::Signing {
                            algorithms: vec![selected.id()],
                        });
                    }
                    _ => {}
                }
            }
            if !has_preauth {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let mut salt = vec![0u8; 32];
            getrandom::fill(&mut salt).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            contexts.insert(
                0,
                NegotiateContext::PreauthIntegrity {
                    hash_algorithms: vec![HashAlgorithm::SHA_512],
                    salt,
                },
            );
        } else if dialect.is_smb3()
            && request.capabilities.contains(Capabilities::ENCRYPTION)
            && config.ciphers.contains(&Cipher::Aes128Ccm)
        {
            cipher = Some(Cipher::Aes128Ccm);
            capabilities |= Capabilities::ENCRYPTION;
        }
        let max_io = if large_mtu {
            config.max_io_size
        } else {
            config.max_io_size.min(65536)
        };
        self.negotiated = Some(Negotiated {
            offer: ValidateNegotiateInfoRequest {
                capabilities: request.capabilities,
                guid: request.client_guid,
                security_mode: request.security_mode,
                dialects: request.dialects.clone(),
            },
            dialect,
            cipher,
            signing: SigningAlgorithm::for_dialect(dialect, signing_id),
            security_mode,
            capabilities,
            max_io,
        });
        if dialect == Dialect::SMB_3_1_1 {
            self.preauth.update(raw);
        }
        tracing::debug!(?dialect, ?cipher, "client negotiated with the proxy");
        Ok(ResponseBody::Negotiate(NegotiateResponse {
            security_mode,
            dialect,
            server_guid: config.server_guid,
            capabilities,
            max_transact_size: max_io,
            max_read_size: max_io,
            max_write_size: max_io,
            system_time: 0,
            server_start_time: 0,
            security_buffer: Vec::new(),
            contexts,
        }))
    }

    fn session_setup(
        &mut self,
        raw: &[u8],
        header: &Header,
        request: &SessionSetupRequest,
    ) -> Result<ResponseBody, NtStatus> {
        let negotiated = self.negotiated.clone().ok_or(NtStatus::INVALID_PARAMETER)?;
        if request.flags.contains(SessionSetupFlags::BINDING) {
            return Err(NtStatus::REQUEST_NOT_ACCEPTED);
        }
        let session_id = if header.session_id == 0 {
            if self.sessions.values().filter(|s| s.keys.is_none()).count() >= MAX_AUTHENTICATING {
                return Err(NtStatus::INSUFFICIENT_RESOURCES);
            }
            let id = self.next_session_id;
            self.next_session_id += 1;
            let authenticator = (self.config.authenticator)().map_err(|e| {
                tracing::debug!(error = e, "no inbound authenticator");
                NtStatus::INSUFFICIENT_RESOURCES
            })?;
            self.sessions.insert(
                id,
                InSession {
                    authenticator: Some(authenticator),
                    preauth: self.preauth.clone(),
                    keys: None,
                    signing_required: false,
                    encrypt: false,
                    user: String::new(),
                },
            );
            id
        } else {
            match self.sessions.get(&header.session_id) {
                Some(s) if s.authenticator.is_some() => header.session_id,
                // Reauthentication is not offered: the proxy's own session stays as it is.
                Some(_) => return Err(NtStatus::REQUEST_NOT_ACCEPTED),
                None => return Err(NtStatus::USER_SESSION_DELETED),
            }
        };
        let encrypt_sessions = self.config.encrypt_sessions;
        let require_signing = self.config.require_signing;
        let session = self
            .sessions
            .get_mut(&session_id)
            .ok_or(NtStatus::USER_SESSION_DELETED)?;
        if negotiated.dialect == Dialect::SMB_3_1_1 {
            session.preauth.update(raw);
        }
        let authenticator = session.authenticator.as_mut().ok_or(NtStatus::INVALID_PARAMETER)?;
        let step = authenticator.step(&request.security_buffer);
        self.pending_session = Some(session_id);
        match step {
            Ok(AuthStep::Continue(token)) => Ok(ResponseBody::SessionSetup(SessionSetupResponse {
                session_flags: SessionFlags::empty(),
                security_buffer: token,
            })),
            Ok(AuthStep::Done {
                token,
                user,
                session_key,
            }) => {
                if encrypt_sessions && negotiated.cipher.is_none() {
                    self.sessions.remove(&session_id);
                    return Err(NtStatus::ACCESS_DENIED);
                }
                let preauth = (negotiated.dialect == Dialect::SMB_3_1_1).then_some(&session.preauth);
                session.keys = Some(SessionKeys::derive(
                    negotiated.dialect,
                    &session_key,
                    preauth,
                    negotiated.cipher,
                    negotiated.signing,
                ));
                session.authenticator = None;
                session.signing_required =
                    require_signing || request.security_mode.contains(SecurityMode::SIGNING_REQUIRED);
                session.encrypt = encrypt_sessions;
                tracing::info!(user, session_id, "client authenticated to the proxy");
                session.user = user;
                let mut flags = SessionFlags::empty();
                if encrypt_sessions {
                    flags |= SessionFlags::ENCRYPT_DATA;
                }
                Ok(ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: flags,
                    security_buffer: token,
                }))
            }
            Err(error) => {
                tracing::debug!(error, "client authentication failed");
                self.sessions.remove(&session_id);
                Err(NtStatus::LOGON_FAILURE)
            }
        }
    }

    /// The connection ends when somebody changed the NEGOTIATE on its way ([MS-SMB2] 3.3.5.15.12).
    fn validate_negotiate(&self, request: &IoctlRequest) -> Local {
        let Some(negotiated) = &self.negotiated else {
            return Local::Answer(fail(NtStatus::INVALID_PARAMETER));
        };
        if negotiated.dialect == Dialect::SMB_3_1_1 {
            return Local::Close("VALIDATE_NEGOTIATE_INFO on 3.1.1");
        }
        if ValidateNegotiateInfoRequest::decode(&request.input).ok().as_ref() != Some(&negotiated.offer) {
            return Local::Close("VALIDATE_NEGOTIATE_INFO mismatch");
        }
        Local::Answer(Ok(ResponseBody::Ioctl(IoctlResponse {
            ctl_code: fsctl::VALIDATE_NEGOTIATE_INFO,
            file_id: request.file_id,
            input: Vec::new(),
            output: ValidateNegotiateInfoResponse {
                capabilities: negotiated.capabilities,
                guid: self.config.server_guid,
                security_mode: negotiated.security_mode,
                dialect: negotiated.dialect,
            }
            .encode(),
        })))
    }

    /// Encodes and protects a local answer; follows the preauth hash and the session setup.
    fn answer(
        &mut self,
        request: &Header,
        credits: u16,
        result: Result<ResponseBody, NtStatus>,
        encrypted: bool,
    ) -> Result<Vec<u8>, &'static str> {
        let pending_session = self.pending_session.take();
        let session_id = pending_session.unwrap_or(request.session_id);
        let (status, body) = match result {
            Ok(body) => {
                let more = matches!(&body, ResponseBody::SessionSetup(_))
                    && self
                        .sessions
                        .get(&session_id)
                        .is_some_and(|s| s.authenticator.is_some());
                let status = if more {
                    NtStatus::MORE_PROCESSING_REQUIRED
                } else {
                    NtStatus::SUCCESS
                };
                (status, body)
            }
            Err(status) => (status, ResponseBody::Error(ErrorResponse::default())),
        };
        let header = Header {
            credit_charge: request.credit_charge,
            status,
            command: request.command,
            credits,
            flags: HeaderFlags::SERVER_TO_REDIR,
            message_id: request.message_id,
            session_id,
            tree_id: request.tree_id,
            ..Header::default()
        };
        let message = Message::response(header, body)
            .encode()
            .map_err(|_| "encoding failed")?;
        let command = Command::from_u16(request.command);
        if command == Some(Command::Negotiate) && self.dialect() == Some(Dialect::SMB_3_1_1) {
            self.preauth.update(&message);
        }
        if command == Some(Command::SessionSetup) {
            if status == NtStatus::MORE_PROCESSING_REQUIRED {
                if self.dialect() == Some(Dialect::SMB_3_1_1)
                    && let Some(session) = self.sessions.get_mut(&session_id)
                {
                    session.preauth.update(&message);
                }
                return Ok(message);
            }
            if status == NtStatus::SUCCESS {
                // [MS-SMB2] 3.3.5.5.3: the final SESSION_SETUP response is signed.
                return self.seal(vec![message], session_id, false, true);
            }
        }
        self.seal(vec![message], session_id, encrypted, false)
    }

    fn error(
        &mut self,
        request: &Header,
        credits: u16,
        status: NtStatus,
        encrypted: bool,
    ) -> Result<Vec<u8>, &'static str> {
        self.answer(request, credits, Err(status), encrypted)
    }

    /// Signs or encrypts responses of a session, chained into one frame.
    fn seal(
        &self,
        mut messages: Vec<Vec<u8>>,
        session_id: u64,
        encrypted: bool,
        force_sign: bool,
    ) -> Result<Vec<u8>, &'static str> {
        chain_compound(&mut messages);
        let Some(session) = self.sessions.get(&session_id) else {
            return Ok(messages.concat());
        };
        let Some(keys) = &session.keys else {
            return Ok(messages.concat());
        };
        // The final SESSION_SETUP response is signed, not encrypted: the client has no keys before it.
        if (encrypted || session.encrypt) && !force_sign {
            let key: &EncryptionKey = keys.server_to_client.as_ref().ok_or("no encryption key")?;
            return key
                .encrypt(session_id, &messages.concat())
                .map_err(|_| "encryption failed");
        }
        if force_sign || session.signing_required || self.negotiated.as_ref().is_some_and(|n| n.dialect.is_smb3()) {
            for message in &mut messages {
                let flags = u32::from_le_bytes([
                    message[FLAGS_OFFSET],
                    message[FLAGS_OFFSET + 1],
                    message[FLAGS_OFFSET + 2],
                    message[FLAGS_OFFSET + 3],
                ]) | HeaderFlags::SIGNED.bits();
                message[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&flags.to_le_bytes());
                keys.signer.sign(message).map_err(|_| "signing failed")?;
            }
        }
        Ok(messages.concat())
    }

    /// An interim response (`STATUS_PENDING`) for a call that takes time: its async ID, and the frame. The final
    /// response then goes with [`Terminator::respond`] and the async ID.
    pub fn interim(&mut self, call: &Call) -> Result<(u64, Vec<u8>), &'static str> {
        let async_id = self.next_async_id;
        self.next_async_id += 1;
        let credits = self.settle(call);
        let header = Header {
            credit_charge: call.header.credit_charge,
            status: NtStatus::PENDING,
            command: call.header.command,
            credits,
            flags: HeaderFlags::SERVER_TO_REDIR | HeaderFlags::ASYNC_COMMAND,
            message_id: call.header.message_id,
            async_id,
            session_id: call.header.session_id,
            ..Header::default()
        };
        let message = Message::response(header, ResponseBody::Error(ErrorResponse::default()))
            .encode()
            .map_err(|_| "encoding failed")?;
        // Interim responses are not signed ([MS-SMB2] 3.3.4.1.1).
        let frame = if call.encrypted || self.sessions.get(&call.header.session_id).is_some_and(|s| s.encrypt) {
            self.seal(vec![message], call.header.session_id, true, false)?
        } else {
            message
        };
        Ok((async_id, frame))
    }

    /// The final response to a call: `tree_id` as the server answered it (a TREE_CONNECT's new tree), and the
    /// async ID of its interim response if one was sent.
    pub fn respond(
        &mut self,
        call: &Call,
        status: NtStatus,
        tree_id: u32,
        body: ResponseBody,
        async_id: Option<u64>,
    ) -> Result<Vec<u8>, &'static str> {
        let credits = if async_id.is_some() { 0 } else { self.settle(call) };
        let mut header = Header {
            credit_charge: call.header.credit_charge,
            status,
            command: call.header.command,
            credits,
            flags: HeaderFlags::SERVER_TO_REDIR,
            message_id: call.header.message_id,
            session_id: call.header.session_id,
            tree_id,
            ..Header::default()
        };
        if let Some(async_id) = async_id {
            header.flags |= HeaderFlags::ASYNC_COMMAND;
            header.async_id = async_id;
            header.tree_id = 0;
        }
        let message = Message::response(header, body)
            .encode()
            .map_err(|_| "encoding failed")?;
        self.seal(vec![message], call.header.session_id, call.encrypted, false)
    }

    /// The final error response to a call.
    pub fn respond_error(
        &mut self,
        call: &Call,
        status: NtStatus,
        async_id: Option<u64>,
    ) -> Result<Vec<u8>, &'static str> {
        self.respond(
            call,
            status,
            call.header.tree_id,
            ResponseBody::Error(ErrorResponse::default()),
            async_id,
        )
    }
}

enum Local {
    /// End the connection.
    Close(&'static str),
    Answer(Result<ResponseBody, NtStatus>),
    Forward(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_has_no_keys_or_tokens() {
        let done = AuthStep::Done {
            token: vec![201, 202],
            user: String::from("alice"),
            session_key: vec![203, 204],
        };
        let text = format!("{done:?} {:?}", AuthStep::Continue(vec![205, 206]));
        assert!(text.contains("alice"), "{text}");
        assert!(!["201", "203", "205"].iter().any(|byte| text.contains(byte)), "{text}");
    }
}
