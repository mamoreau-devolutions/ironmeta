//! Command handlers.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ironsmb_core::{ReadCursor, WriteBuf};
use ironsmb_crypto::{Cipher, PreauthHash, SessionKeys, SigningAlgorithm};
use ironsmb_pdu::compression::{CompressionAlgorithm, CompressionCapabilities, CompressionContext};
use ironsmb_pdu::copychunk::{
    CopyChunk, CopyChunkRequest, CopyChunkResponse, RESUME_KEY_RESPONSE_SIZE, ResumeKey, encode_resume_key,
};
use ironsmb_pdu::dfs::{
    self, DfsReferral, DfsReferralRequest, DfsReferralResponse, ReferralEntryFlags, ReferralHeaderFlags,
};
use ironsmb_pdu::durable::{
    DurableReconnectV2, DurableRequestV2, DurableResponseV2, decode_durable_reconnect_v1, durable_response_v1,
};
use ironsmb_pdu::fscc::{
    AccessMask, CreateAction, CreateDisposition, CreateOptions, DirectoryEntry, FileAction, FileAllInformation,
    FileAttributes, FileBasicInformation, FileFsAttributeInformation, FileFsFullSizeInformation, FileFsSizeInformation,
    FileFsVolumeInformation, FileInformationClass, FileNotifyInformation, FileRenameInformation, FileTime,
    FsInformationClass, InfoType, OplockLevel, SecurityInformation, ShareAccess, fsctl,
};
use ironsmb_pdu::network::{InterfaceCapability, NetworkInterfaceInfo};
use ironsmb_pdu::oplock::{
    LeaseBreakAck, LeaseContext, LeaseState, OplockBreak, OplockBreakRequest, OplockBreakResponse,
};
use ironsmb_pdu::rpc::{self, ShareInfo1};
use ironsmb_pdu::{
    Capabilities, ChangeNotifyFlags, ChangeNotifyRequest, CipherId, CloseFlags, CloseResponse, Command,
    CompletionFilter, CreateContext, CreateRequest, CreateResponse, CreateResponseFlags, Dialect, ErrorResponse,
    FileId, HashAlgorithm, Header, HeaderFlags, IoctlFlags, IoctlRequest, IoctlResponse, LockFlags, LockRequest,
    NegotiateContext, NegotiateRequest, NegotiateResponse, NtStatus, OutputBufferResponse, QueryDirectoryFlags,
    QueryDirectoryRequest, QueryInfoRequest, ReadRequest, ReadResponse, ResponseBody, SecurityMode, SessionFlags,
    SessionSetupFlags, SessionSetupRequest, SessionSetupResponse, SetInfoRequest, ShareCapabilities, ShareFlags,
    ShareType, TreeConnectRequest, TreeConnectResponse, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse,
    WriteRequest, WriteResponse, find_create_context,
};
use tracing::{debug, info, warn};

use crate::auth::{Acceptor, AuthStep};
use crate::config::Share;
use crate::connection::{
    Binding, Connection, Fail, HandlerResult, Negotiated, Open, PendingLock, PendingNotify, PendingPipeRead, Reply,
    Search, Session, TreeConnect,
};
use crate::durable::{DurableInfo, DurableTable, Parked, next_file_id};
use crate::fs::{self as sfs, Attributes, CLUSTER_SIZE, status_from_io};
use crate::locks::{LockSequences, LockTable, Owner, Range};
use crate::notify::{ChangeHub, Watch};
use crate::oplocks::{Actor, OpenInfo, OplockTable, Requested, Requester};
use crate::pipe::{self, OpenPipe, PipeWaker, SrvsvcPipe};
use crate::security::SecurityDescriptor;

/// Capacity reported for every share, in allocation units.
const TOTAL_UNITS: u64 = 1 << 28;
const AVAILABLE_UNITS: u64 = 1 << 27;

/// `FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK | FILE_PERSISTENT_ACLS`.
const FILE_SYSTEM_ATTRIBUTES: u32 = 0x0000_000F;

/// Expands generic access rights to file-specific ones.
fn normalize_access(access: AccessMask) -> AccessMask {
    let mut out = access & !(AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE | AccessMask::GENERIC_EXECUTE);
    if access.intersects(AccessMask::GENERIC_ALL | AccessMask::MAXIMUM_ALLOWED) {
        out |= AccessMask::FILE_ALL_ACCESS;
    }
    if access.contains(AccessMask::GENERIC_READ) {
        out |= AccessMask::FILE_GENERIC_READ;
    }
    if access.contains(AccessMask::GENERIC_WRITE) {
        out |= AccessMask::FILE_GENERIC_WRITE;
    }
    if access.contains(AccessMask::GENERIC_EXECUTE) {
        out |= AccessMask::FILE_EXECUTE | AccessMask::FILE_READ_ATTRIBUTES | AccessMask::SYNCHRONIZE;
    }
    out & !(AccessMask::GENERIC_ALL | AccessMask::MAXIMUM_ALLOWED)
}

const WRITE_ACCESS: AccessMask = AccessMask::FILE_WRITE_DATA
    .union(AccessMask::FILE_APPEND_DATA)
    .union(AccessMask::FILE_WRITE_ATTRIBUTES)
    .union(AccessMask::FILE_WRITE_EA)
    .union(AccessMask::DELETE);

fn info_buffer(build: impl FnOnce(&mut WriteBuf) -> Result<(), Fail>) -> Result<Vec<u8>, Fail> {
    let mut buffer = WriteBuf::new();
    build(&mut buffer)?;
    Ok(buffer.into_inner())
}

fn encode_failed<E>(_: E) -> Fail {
    Fail::Status(NtStatus::INVALID_PARAMETER)
}

impl Connection {
    pub(crate) fn negotiate(&mut self, request: &NegotiateRequest) -> HandlerResult {
        if self.negotiated.is_some() {
            return Err(Fail::Disconnect("second NEGOTIATE"));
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
        let large_mtu = config.large_mtu && dialect >= Dialect::SMB_2_1;
        let mut capabilities = Capabilities::empty();
        if large_mtu {
            capabilities |= Capabilities::LARGE_MTU;
        }
        if config.leasing && dialect >= Dialect::SMB_2_1 {
            capabilities |= Capabilities::LEASING;
        }
        if config.multichannel && dialect.is_smb3() {
            capabilities |= Capabilities::MULTI_CHANNEL;
        }
        if config.shares.iter().any(Share::is_dfs) {
            capabilities |= Capabilities::DFS;
        }
        if config.persistent_handles
            && dialect.is_smb3()
            && request.capabilities.contains(Capabilities::PERSISTENT_HANDLES)
        {
            capabilities |= Capabilities::PERSISTENT_HANDLES;
        }
        // [MS-SMB2] 3.3.5.4: 3.x, when the client supports it too.
        if config.leasing
            && config.directory_leasing
            && dialect.is_smb3()
            && request.capabilities.contains(Capabilities::DIRECTORY_LEASING)
        {
            capabilities |= Capabilities::DIRECTORY_LEASING;
        }

        let mut cipher = None;
        let mut signing_id = None;
        let mut compression = None;
        let mut accept_transport_security = false;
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
                    // [MS-SMB2] 3.3.5.4: the algorithms both support, in the client's order.
                    NegotiateContext::Compression(offer) if config.compression.is_some() => {
                        if offer.algorithms.is_empty() {
                            return Err(NtStatus::INVALID_PARAMETER.into());
                        }
                        compression = config
                            .compression
                            .as_ref()
                            .and_then(|ours| CompressionContext::negotiate(offer, ours));
                        contexts.push(NegotiateContext::Compression(CompressionCapabilities {
                            algorithms: compression
                                .as_ref()
                                .map_or_else(|| vec![CompressionAlgorithm::NONE], |c| c.algorithms.clone()),
                            chained: compression.as_ref().is_some_and(|c| c.chained),
                        }));
                    }
                    // [MS-SMB2] 3.3.5.4: SMB2_TRANSPORT_CAPABILITIES.
                    other => match other.transport_flags() {
                        Some(Ok(flags)) => {
                            accept_transport_security = self.over_quic
                                && config.disable_encryption_over_secure_transport
                                && flags & NegotiateContext::ACCEPT_TRANSPORT_LEVEL_SECURITY != 0;
                            contexts.push(NegotiateContext::transport_capabilities(if accept_transport_security {
                                NegotiateContext::ACCEPT_TRANSPORT_LEVEL_SECURITY
                            } else {
                                0
                            }));
                        }
                        Some(Err(())) => return Err(NtStatus::INVALID_PARAMETER.into()),
                        None => {}
                    },
                }
            }
            if !has_preauth {
                return Err(NtStatus::INVALID_PARAMETER.into());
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

        let max_io = if large_mtu { config.max_io_size } else { 65536 };
        self.negotiated = Some(Negotiated {
            dialect,
            cipher,
            signing: SigningAlgorithm::for_dialect(dialect, signing_id),
            client_capabilities: request.capabilities,
            client_guid: request.client_guid,
            client_security_mode: request.security_mode,
            client_dialects: request.dialects.clone(),
            server_capabilities: capabilities,
            server_security_mode: security_mode,
            max_io,
            compression,
            accept_transport_security,
        });
        debug!(?dialect, ?cipher, "negotiated");

        let now = FileTime::now().0;
        Ok(Reply::ok(ResponseBody::Negotiate(NegotiateResponse {
            security_mode,
            dialect,
            server_guid: config.server_guid,
            capabilities,
            max_transact_size: max_io,
            max_read_size: max_io,
            max_write_size: max_io,
            system_time: now,
            server_start_time: 0,
            security_buffer: Vec::new(),
            contexts,
        })))
    }

    /// SMB 2.1 or later: the client says which in an SMB2 NEGOTIATE ([MS-SMB2] 3.3.5.3.1).
    pub(crate) fn wildcard_response(&self) -> ResponseBody {
        let config = &self.config;
        let mut security_mode = SecurityMode::SIGNING_ENABLED;
        if config.require_signing {
            security_mode |= SecurityMode::SIGNING_REQUIRED;
        }
        let mut capabilities = Capabilities::empty();
        capabilities.set(Capabilities::LARGE_MTU, config.large_mtu);
        capabilities.set(Capabilities::LEASING, config.leasing);
        capabilities.set(Capabilities::DFS, config.shares.iter().any(Share::is_dfs));
        let max_io = if config.large_mtu { config.max_io_size } else { 65536 };
        ResponseBody::Negotiate(NegotiateResponse {
            security_mode,
            dialect: Dialect::WILDCARD,
            server_guid: config.server_guid,
            capabilities,
            max_transact_size: max_io,
            max_read_size: max_io,
            max_write_size: max_io,
            system_time: FileTime::now().0,
            ..NegotiateResponse::default()
        })
    }

    pub(crate) fn session_setup(
        &mut self,
        raw: &[u8],
        header: &Header,
        request: &SessionSetupRequest,
    ) -> HandlerResult {
        let negotiated = self.negotiated()?;
        let dialect = negotiated.dialect;
        let cipher = negotiated.cipher;
        let signing = negotiated.signing;
        let client_guid = negotiated.client_guid;
        let transport_security = negotiated.accept_transport_security;
        if request.flags.contains(SessionSetupFlags::BINDING) {
            return self.bind_session(raw, header, request);
        }

        let session_id = if header.session_id == 0 {
            let authenticating = self
                .sessions
                .iter()
                .filter(|(_, s)| s.keys.is_none() && s.channels.contains_key(&self.id))
                .count();
            if authenticating >= MAX_AUTHENTICATING {
                return Err(NtStatus::INSUFFICIENT_RESOURCES.into());
            }
            let acceptor = Acceptor::new(&self.config).map_err(|e| {
                debug!(%e, "failed to create the security context");
                NtStatus::INSUFFICIENT_RESOURCES
            })?;
            let id = self.allocate_session_id();
            self.sessions.insert(
                id,
                Session {
                    acceptor: Some(acceptor),
                    preauth: self.preauth.clone(),
                    keys: None,
                    unproven: false,
                    signing_required: false,
                    encrypt_data: false,
                    user: String::new(),
                    trees: HashMap::new(),
                    next_tree_id: 1,
                    opens: HashMap::new(),
                    expires_at: None,
                    channels: HashMap::from([(self.id, None)]),
                    dialect,
                    client_guid,
                },
            );
            id
        } else {
            let connection = self.id;
            let session = self
                .sessions
                .get_mut(&header.session_id)
                .filter(|s| s.channels.contains_key(&connection));
            match session {
                Some(session) if session.acceptor.is_some() => header.session_id,
                // [MS-SMB2] 3.3.5.5.2: reauthentication of an established (or expired) session; the session
                // keeps its keys.
                Some(session) => {
                    let acceptor = Acceptor::new(&self.config).map_err(|e| {
                        debug!(%e, "failed to create the security context");
                        NtStatus::INSUFFICIENT_RESOURCES
                    })?;
                    debug!(session_id = header.session_id, "reauthentication");
                    session.acceptor = Some(acceptor);
                    header.session_id
                }
                None => return Err(NtStatus::USER_SESSION_DELETED.into()),
            }
        };

        let config = Arc::clone(&self.config);
        let session = self.session(session_id)?;
        let reauthentication = session.keys.is_some();
        if dialect == Dialect::SMB_3_1_1 && !reauthentication {
            session.preauth.update(raw);
        }
        let Some(acceptor) = session.acceptor.as_mut() else {
            return Err(NtStatus::INVALID_PARAMETER.into());
        };

        let step = acceptor.step(&request.security_buffer);
        let mut reply = match step {
            Ok(AuthStep::Continue(token)) => Reply::with_status(
                NtStatus::MORE_PROCESSING_REQUIRED,
                ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: SessionFlags::empty(),
                    security_buffer: token,
                }),
            ),
            Ok(AuthStep::Done {
                token,
                user,
                session_key,
                domain,
                unproven,
            }) if reauthentication => {
                let known = !unproven.is_empty() || config.find_user(&user).is_some();
                let user = identity(domain.as_deref(), user);
                // The same user must reauthenticate; the keys stay those of the first authentication.
                if !user.eq_ignore_ascii_case(&session.user) || !known || session.unproven == unproven.is_empty() {
                    debug!(user, session_user = session.user, "reauthentication rejected");
                    // Its keys still protect the response.
                    session.acceptor = None;
                    self.logged_off.push(session_id);
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
                drop(session_key);
                session.acceptor = None;
                session.expires_at = config.session_lifetime.map(|d| Instant::now() + d);
                info!(user, session_id, "session reauthenticated");
                let mut flags = unproven;
                if session.encrypt_data {
                    flags |= SessionFlags::ENCRYPT_DATA;
                }
                let mut reply = Reply::ok(ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: flags,
                    security_buffer: token,
                }));
                reply.force_sign = !session.unproven;
                reply
            }
            Ok(AuthStep::Done {
                token,
                user,
                session_key,
                domain,
                unproven,
            }) => {
                let known = !unproven.is_empty() || config.find_user(&user).is_some();
                let user = identity(domain.as_deref(), user);
                let encrypt = config.encrypt_sessions && !transport_security;
                if !known || (encrypt && (cipher.is_none() || !unproven.is_empty())) {
                    debug!(user, known, "session rejected");
                    self.sessions.remove(&session_id);
                    let status = if known {
                        NtStatus::ACCESS_DENIED
                    } else {
                        NtStatus::LOGON_FAILURE
                    };
                    return Err(status.into());
                }
                let preauth: Option<&PreauthHash> = (dialect == Dialect::SMB_3_1_1).then_some(&session.preauth);
                let keys = SessionKeys::derive(dialect, &session_key, preauth, cipher, signing);
                session.keys = Some(keys);
                session.acceptor = None;
                session.unproven = !unproven.is_empty();
                session.signing_required = !session.unproven
                    && (config.require_signing || request.security_mode.contains(SecurityMode::SIGNING_REQUIRED));
                session.encrypt_data = encrypt;
                session.expires_at = config.session_lifetime.map(|d| Instant::now() + d);
                info!(user, session_id, ?dialect, "session established");
                session.user = user;
                let mut flags = unproven;
                if encrypt {
                    flags |= SessionFlags::ENCRYPT_DATA;
                }
                let mut reply = Reply::ok(ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: flags,
                    security_buffer: token,
                }));
                reply.force_sign = !session.unproven && (dialect.is_smb3() || session.signing_required);
                reply
            }
            Err(error) => {
                debug!(%error, "authentication failed");
                session.acceptor = None;
                self.logged_off.push(session_id);
                return Err(NtStatus::LOGON_FAILURE.into());
            }
        };
        if reply.status == NtStatus::SUCCESS {
            self.logged_in.store(true, Ordering::Relaxed);
        }
        if reply.status == NtStatus::SUCCESS
            && request.previous_session_id != 0
            && request.previous_session_id != session_id
        {
            self.end_previous_session(request.previous_session_id, session_id);
        }
        reply.session_id = Some(session_id);
        Ok(reply)
    }

    /// A client that lost its connection established a new session naming the old one ([MS-SMB2] 3.3.5.5.3):
    /// the connections of the old session close now, so its durable opens wait for the client to reclaim them
    /// at once instead of when the server notices the old connection is gone. Only for the same user.
    fn end_previous_session(&mut self, previous: u64, session_id: u64) {
        let Some(user) = self.sessions.get(&session_id).map(|s| s.user.clone()) else {
            return;
        };
        let Some(old) = self
            .sessions
            .get(&previous)
            .filter(|old| old.acceptor.is_none() && old.user.eq_ignore_ascii_case(&user))
        else {
            debug!(previous, "previous session not ended: unknown or another user");
            return;
        };
        let connections: Vec<u64> = old.channels.keys().copied().filter(|c| *c != self.id).collect();
        info!(previous, session_id, ?connections, "previous session ended");
        for connection in connections {
            self.close_connection(connection);
        }
    }

    /// Binds an established session to this connection, a new channel ([MS-SMB2] 3.3.5.5). The session's key
    /// signs the requests and the intermediate responses; the channel's own key, derived from this
    /// authentication of the same user, signs the final response and what follows on this connection.
    fn bind_session(&mut self, raw: &[u8], header: &Header, request: &SessionSetupRequest) -> HandlerResult {
        let negotiated = self.negotiated()?;
        let (dialect, client_guid, signing) = (negotiated.dialect, negotiated.client_guid, negotiated.signing);
        if !dialect.is_smb3() || !self.config.multichannel {
            return Err(NtStatus::REQUEST_NOT_ACCEPTED.into());
        }
        let session_id = header.session_id;
        let connection = self.id;
        let session = self.sessions.get(&session_id).ok_or(NtStatus::USER_SESSION_DELETED)?;
        if session.unproven {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        if session.dialect != dialect || !header.flags.contains(HeaderFlags::SIGNED) {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if session.client_guid != client_guid {
            return Err(NtStatus::USER_SESSION_DELETED.into());
        }
        if !session.is_valid() || session.channels.contains_key(&connection) {
            return Err(NtStatus::REQUEST_NOT_ACCEPTED.into());
        }
        if session.is_expired() {
            return Err(NtStatus::NETWORK_SESSION_EXPIRED.into());
        }
        let session_signer = session
            .keys
            .as_ref()
            .map(|keys| keys.signer.clone())
            .ok_or(NtStatus::REQUEST_NOT_ACCEPTED)?;
        if !session_signer.verify(raw) {
            warn!(session_id, "bad signature on a session binding");
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let user = session.user.clone();
        let binding = match self.bindings.entry(session_id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let acceptor = Acceptor::new(&self.config).map_err(|e| {
                    debug!(%e, "failed to create the security context");
                    NtStatus::INSUFFICIENT_RESOURCES
                })?;
                entry.insert(Binding {
                    acceptor,
                    preauth: self.preauth.clone(),
                })
            }
        };
        if dialect == Dialect::SMB_3_1_1 {
            binding.preauth.update(raw);
        }
        let mut reply = match binding.acceptor.step(&request.security_buffer) {
            Ok(AuthStep::Continue(token)) => {
                let mut reply = Reply::with_status(
                    NtStatus::MORE_PROCESSING_REQUIRED,
                    ResponseBody::SessionSetup(SessionSetupResponse {
                        session_flags: SessionFlags::empty(),
                        security_buffer: token,
                    }),
                );
                reply.signer = Some(session_signer);
                reply
            }
            Ok(AuthStep::Done {
                token,
                user: bound_user,
                session_key,
                domain,
                ..
            }) => {
                let bound_user = identity(domain.as_deref(), bound_user);
                let binding = self.bindings.remove(&session_id).ok_or(NtStatus::INVALID_PARAMETER)?;
                if !bound_user.eq_ignore_ascii_case(&user) {
                    debug!(bound_user, user, "session binding by another user");
                    return Err(NtStatus::NOT_SUPPORTED.into());
                }
                let preauth = (dialect == Dialect::SMB_3_1_1).then_some(&binding.preauth);
                let signer = SessionKeys::derive(dialect, &session_key, preauth, None, signing).signer;
                let session = self
                    .sessions
                    .get_mut(&session_id)
                    .ok_or(NtStatus::USER_SESSION_DELETED)?;
                session.channels.insert(connection, Some(signer.clone()));
                self.logged_in.store(true, Ordering::Relaxed);
                info!(
                    user,
                    session_id,
                    channels = session.channels.len(),
                    "session bound to a new channel"
                );
                let mut reply = Reply::ok(ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: SessionFlags::empty(),
                    security_buffer: token,
                }));
                reply.signer = Some(signer);
                reply
            }
            Err(error) => {
                debug!(%error, "session binding failed");
                self.bindings.remove(&session_id);
                return Err(NtStatus::LOGON_FAILURE.into());
            }
        };
        reply.session_id = Some(session_id);
        Ok(reply)
    }

    /// FSCTL_QUERY_NETWORK_INTERFACE_INFO ([MS-SMB2] 3.3.5.15.11): the address the client reached.
    fn network_interfaces(&self, request: &IoctlRequest) -> HandlerResult {
        if !self.negotiated()?.dialect.is_smb3() || !self.config.multichannel {
            return Err(NtStatus::INVALID_DEVICE_REQUEST.into());
        }
        let interfaces = self
            .shared_sessions
            .network_interfaces()
            .unwrap_or_else(|| self.config.network_interfaces.clone());
        let output = if interfaces.is_empty() {
            let address = self.local_addr.ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
            NetworkInterfaceInfo::encode_list(&[NetworkInterfaceInfo {
                if_index: 1,
                capability: InterfaceCapability::RSS_CAPABLE,
                link_speed: 10_000_000_000,
                address,
            }])
        } else {
            NetworkInterfaceInfo::encode_list(&interfaces)
        };
        if output.len() > request.max_output_response as usize {
            return Err(NtStatus::BUFFER_TOO_SMALL.into());
        }
        Ok(Reply::ok(ResponseBody::Ioctl(IoctlResponse {
            ctl_code: request.ctl_code,
            file_id: request.file_id,
            input: Vec::new(),
            output,
        })))
    }

    /// Removes a session that ended, or whose (re)authentication failed, closing its opens ([MS-SMB2] 3.3.5.5.3).
    pub(crate) fn remove_session(&mut self, session_id: u64) {
        if let Some(mut session) = self.sessions.remove(&session_id) {
            for (id, open) in session.opens.drain() {
                finish_open(&self.locks, &self.changes, &self.oplocks, id, open);
            }
        }
    }

    pub(crate) fn logoff(&mut self, session_id: u64) -> HandlerResult {
        let (locks, changes, oplocks) = (Arc::clone(&self.locks), self.changes.clone(), Arc::clone(&self.oplocks));
        let session = self.session(session_id)?;
        let opens: Vec<u64> = session.opens.keys().copied().collect();
        for id in opens {
            if let Some(open) = session.opens.remove(&id) {
                finish_open(&locks, &changes, &oplocks, id, open);
            }
        }
        self.logged_off.push(session_id);
        Ok(Reply::ok(ResponseBody::Logoff))
    }

    pub(crate) fn tree_connect(&mut self, session_id: u64, request: &TreeConnectRequest) -> HandlerResult {
        let negotiated = self.negotiated()?;
        let can_encrypt = negotiated.dialect.is_smb3()
            && negotiated.cipher.is_some()
            && !self.channel_session(session_id).is_some_and(|session| session.unproven);
        // `\\server\share`, and nothing after it: a proxy between must not read another share in it than we do.
        let mut parts = request.path.trim_matches('\\').split('\\');
        let (Some(_), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(NtStatus::BAD_NETWORK_NAME.into());
        };

        let (tree, response) = if name.eq_ignore_ascii_case("IPC$") {
            (
                TreeConnect {
                    share: None,
                    encrypt: false,
                },
                TreeConnectResponse {
                    share_type: ShareType::PIPE,
                    share_flags: ShareFlags::NO_CACHING,
                    capabilities: ShareCapabilities::empty(),
                    maximal_access: AccessMask::FILE_GENERIC_READ | AccessMask::FILE_GENERIC_WRITE,
                },
            )
        } else {
            let share = self
                .config
                .find_share(name)
                .cloned()
                .ok_or(NtStatus::BAD_NETWORK_NAME)?;
            // QUIC's security in place of SMB encryption: the share is not encrypted on this connection.
            let share_encrypt = share.encrypt && !self.negotiated()?.accept_transport_security;
            if share_encrypt && !can_encrypt {
                return Err(NtStatus::ACCESS_DENIED.into());
            }
            let mut flags = ShareFlags::MANUAL_CACHING;
            if share_encrypt {
                flags |= ShareFlags::ENCRYPT_DATA;
            }
            if share.compress_data && self.negotiated.as_ref().is_some_and(|n| n.compression.is_some()) {
                flags |= ShareFlags::COMPRESS_DATA;
            }
            let mut share_capabilities = ShareCapabilities::empty();
            if share.is_dfs() {
                flags |= ShareFlags::DFS | ShareFlags::DFS_ROOT;
                share_capabilities |= ShareCapabilities::DFS;
            }
            if share.continuously_available && self.negotiated()?.dialect.is_smb3() {
                share_capabilities |= ShareCapabilities::CONTINUOUS_AVAILABILITY;
            }
            let maximal_access = if share.read_only {
                AccessMask::FILE_GENERIC_READ | AccessMask::FILE_EXECUTE
            } else {
                AccessMask::FILE_ALL_ACCESS
            };
            let encrypt = share_encrypt;
            (
                TreeConnect {
                    share: Some(share),
                    encrypt,
                },
                TreeConnectResponse {
                    share_type: ShareType::DISK,
                    share_flags: flags,
                    capabilities: share_capabilities,
                    maximal_access,
                },
            )
        };

        let session = self.session(session_id)?;
        let tree_id = session.next_tree_id;
        session.next_tree_id += 1;
        session.trees.insert(tree_id, tree);
        let mut reply = Reply::ok(ResponseBody::TreeConnect(response));
        reply.tree_id = Some(tree_id);
        Ok(reply)
    }

    pub(crate) fn tree_disconnect(&mut self, session_id: u64, tree_id: u32) -> HandlerResult {
        let (locks, changes, oplocks) = (Arc::clone(&self.locks), self.changes.clone(), Arc::clone(&self.oplocks));
        let session = self.session(session_id)?;
        session.trees.remove(&tree_id).ok_or(NtStatus::NETWORK_NAME_DELETED)?;
        let opens: Vec<u64> = session
            .opens
            .iter()
            .filter(|(_, open)| open.tree_id == tree_id)
            .map(|(id, _)| *id)
            .collect();
        for id in opens {
            if let Some(open) = session.opens.remove(&id) {
                finish_open(&locks, &changes, &oplocks, id, open);
            }
        }
        Ok(Reply::ok(ResponseBody::TreeDisconnect))
    }

    pub(crate) fn create(
        &mut self,
        session_id: u64,
        tree_id: u32,
        request: &CreateRequest,
        dfs_operation: bool,
        may_wait: bool,
        replay: bool,
    ) -> HandlerResult {
        let tree_encrypt = self.tree(session_id, tree_id)?.encrypt;
        let Some(share) = self.tree(session_id, tree_id)?.share.clone() else {
            return self.create_pipe(session_id, tree_id, request);
        };
        let durable = self.durable_request(request)?;
        if let DurableRequest::Reconnect { file_id, create_guid } = durable {
            return self.reconnect_durable(session_id, tree_id, &share, request, file_id, create_guid);
        }
        // [MS-SMB2] 3.3.5.9.10: a CREATE whose CreateGuid names an open is a replay, or a mistake.
        if let DurableRequest::V2(v2) = &durable
            && let Some(id) = self.replayable(session_id, v2.create_guid)
        {
            if !replay {
                return Err(NtStatus::DUPLICATE_OBJECTID.into());
            }
            return self.replay_create(session_id, id, request);
        }
        let name = if share.is_dfs() {
            dfs_normalize(&share, &request.name, dfs_operation)?
        } else {
            request.name.clone()
        };
        let (path, relative) = sfs::resolve(&share.path, &name)?;
        // [MS-SMB2] 3.3.5.9.
        if request.desired_access.is_empty() {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let mut access = normalize_access(request.desired_access);
        if share.read_only {
            access &= !(WRITE_ACCESS | AccessMask::FILE_DELETE_CHILD);
        }
        let options = request.create_options;
        let disposition = request.create_disposition;
        let wants_dir = options.contains(CreateOptions::DIRECTORY_FILE);
        let wants_file = options.contains(CreateOptions::NON_DIRECTORY_FILE);
        if wants_dir && wants_file {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if disposition.0 > CreateDisposition::OVERWRITE_IF.0 {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let overwrite = matches!(
            disposition,
            CreateDisposition::SUPERSEDE | CreateDisposition::OVERWRITE | CreateDisposition::OVERWRITE_IF
        );
        // [MS-FSA] 2.1.5.1: a directory is opened or created, there is nothing in it to overwrite.
        if wants_dir && overwrite {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let delete_on_close = options.contains(CreateOptions::DELETE_ON_CLOSE);
        if share.read_only && (delete_on_close || overwrite || disposition == CreateDisposition::CREATE) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if delete_on_close
            && !request
                .desired_access
                .intersects(AccessMask::DELETE | AccessMask::GENERIC_ALL | AccessMask::MAXIMUM_ALLOWED)
        {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }

        let existing = match fs::metadata(&path) {
            Ok(metadata) => Some(metadata),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(status_from_io(&e).into()),
        };

        // [MS-FSA] 2.1.5.1.1, 2.1.5.1.2: a read-only file is not deleted.
        let read_only = request.file_attributes.contains(FileAttributes::READONLY);
        if delete_on_close && read_only && existing.is_none() && !wants_dir {
            return Err(NtStatus::CANNOT_DELETE.into());
        }
        if delete_on_close
            && existing
                .as_ref()
                .is_some_and(|metadata| metadata.is_file() && metadata.permissions().readonly())
        {
            return Err(NtStatus::CANNOT_DELETE.into());
        }
        // OPEN_IF creates the file too.
        if share.read_only && existing.is_none() && disposition == CreateDisposition::OPEN_IF {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if self.oplocks.is_delete_pending(&path) {
            return Err(NtStatus::DELETE_PENDING.into());
        }

        // Oplocks and leases of other opens break before this open goes ahead ([MS-SMB2] 3.3.5.9).
        let requested = self.requested_caching(request);
        let client_guid = self.negotiated()?.client_guid;
        let requester = Requester {
            client_guid,
            lease_key: match requested {
                Requested::Lease(lease) => Some(lease.key),
                _ => None,
            },
        };
        // [MS-SMB2] 3.3.5.9.8: a lease is on one file.
        if let Some(key) = requester.lease_key
            && self.oplocks.lease_elsewhere(&path, client_guid, key)
        {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        // One that fails whatever the others do disturbs nobody ([MS-FSA] 2.1.5.1.2).
        if let Some(metadata) = &existing {
            if disposition == CreateDisposition::CREATE {
                return Err(NtStatus::OBJECT_NAME_COLLISION.into());
            }
            if metadata.is_dir() && wants_file {
                return Err(NtStatus::FILE_IS_A_DIRECTORY.into());
            }
            if !metadata.is_dir() && wants_dir {
                return Err(NtStatus::NOT_A_DIRECTORY.into());
            }
        }
        // [MS-FSA] 2.1.4.12: an open for attributes only breaks nothing, one for the security descriptor no lease.
        let attributes = AccessMask::FILE_READ_ATTRIBUTES | AccessMask::FILE_WRITE_ATTRIBUTES | AccessMask::SYNCHRONIZE;
        let breaks_oplocks = overwrite || !attributes.contains(access);
        let breaks_leases = overwrite || !(attributes | AccessMask::READ_CONTROL).contains(access);
        if breaks_oplocks && existing.as_ref().is_some_and(fs::Metadata::is_file) {
            let wait = self
                .oplocks
                .break_for_open(&path, requester, self.config.oplock_break_timeout, breaks_leases);
            self.close_lost_durable(&path);
            if let Some(deadline) = wait
                && may_wait
            {
                debug!(path = %path.display(), "create waits for oplock breaks");
                return Err(Fail::Wait { path, deadline });
            }
        }

        let action = match existing {
            Some(metadata) => {
                if self.oplocks.sharing_violation(&path, access, request.share_access) {
                    let wait = self
                        .oplocks
                        .break_handles(&path, requester, self.config.oplock_break_timeout);
                    self.close_lost_durable(&path);
                    if let Some(deadline) = wait
                        && may_wait
                    {
                        debug!(path = %path.display(), "create waits for handle caching to break");
                        return Err(Fail::Wait { path, deadline });
                    }
                }
                if self.oplocks.sharing_violation(&path, access, request.share_access) {
                    return Err(NtStatus::SHARING_VIOLATION.into());
                }
                if overwrite {
                    if metadata.is_dir() {
                        return Err(NtStatus::INVALID_PARAMETER.into());
                    }
                    OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&path)
                        .map_err(|e| status_from_io(&e))?;
                    // The content others cached for reading is gone.
                    self.oplocks.break_for_overwrite(&path, requester);
                    self.close_lost_durable(&path);
                    if disposition == CreateDisposition::SUPERSEDE {
                        CreateAction::SUPERSEDED
                    } else {
                        CreateAction::OVERWRITTEN
                    }
                } else {
                    CreateAction::OPENED
                }
            }
            None => {
                if matches!(disposition, CreateDisposition::OPEN | CreateDisposition::OVERWRITE) {
                    let parent_exists = path.parent().is_some_and(|p| p.is_dir());
                    return Err(if parent_exists {
                        NtStatus::OBJECT_NAME_NOT_FOUND
                    } else {
                        NtStatus::OBJECT_PATH_NOT_FOUND
                    }
                    .into());
                }
                if !path.parent().is_some_and(|p| p.is_dir()) {
                    return Err(NtStatus::OBJECT_PATH_NOT_FOUND.into());
                }
                if wants_dir {
                    fs::create_dir(&path).map_err(|e| status_from_io(&e))?;
                } else {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .map_err(|e| status_from_io(&e))?;
                }
                CreateAction::CREATED
            }
        };

        let metadata = fs::metadata(&path).map_err(|e| status_from_io(&e))?;
        let is_dir = metadata.is_dir();
        if action != CreateAction::OPENED {
            self.oplocks
                .break_parent(&path, Actor::of_request(client_guid, requested));
        }
        if action == CreateAction::CREATED {
            self.security.forget(&path);
            self.changes.one(&path, FileAction::ADDED, name_filter(is_dir));
        } else if action != CreateAction::OPENED {
            self.changes.one(
                &path,
                FileAction::MODIFIED,
                CompletionFilter::SIZE | CompletionFilter::LAST_WRITE,
            );
        }
        if delete_on_close && is_dir {
            if relative.is_empty() {
                return Err(NtStatus::ACCESS_DENIED.into());
            }
            let mut entries = fs::read_dir(&path).map_err(|e| status_from_io(&e))?;
            if entries.next().is_some() {
                return Err(NtStatus::DIRECTORY_NOT_EMPTY.into());
            }
        }
        let file = if is_dir {
            None
        } else {
            let writable = access.intersects(AccessMask::FILE_WRITE_DATA | AccessMask::FILE_APPEND_DATA);
            let file = OpenOptions::new()
                .read(true)
                .write(writable)
                .open(&path)
                .map_err(|e| status_from_io(&e))?;
            Some(file)
        };
        // The open that creates a read-only file may write to it.
        let metadata = if read_only && !is_dir && action != CreateAction::OPENED {
            sfs::set_read_only(&path, &metadata, true).map_err(|e| status_from_io(&e))?;
            fs::metadata(&path).map_err(|e| status_from_io(&e))?
        } else {
            metadata
        };

        let attributes = Attributes::from_metadata(&metadata, &relative);
        let mut contexts = Vec::new();
        if find_create_context(&request.contexts, CreateContext::QUERY_MAXIMAL_ACCESS).is_some() {
            let maximal = if share.read_only {
                AccessMask::FILE_GENERIC_READ | AccessMask::FILE_EXECUTE
            } else {
                AccessMask::FILE_ALL_ACCESS
            };
            let mut data = Vec::with_capacity(8);
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&maximal.bits().to_le_bytes());
            contexts.push(CreateContext::new(CreateContext::QUERY_MAXIMAL_ACCESS, data));
        }

        let id = next_file_id();
        let file_id = FileId {
            persistent: id,
            volatile: id,
        };
        let encrypt = tree_encrypt || self.session(session_id)?.encrypt_data;
        let directory_leasing = self
            .negotiated
            .as_ref()
            .is_some_and(|n| n.server_capabilities.contains(Capabilities::DIRECTORY_LEASING));
        let (oplock_level, lease) = if is_dir && !(directory_leasing && matches!(requested, Requested::Lease(_))) {
            (OplockLevel::NONE, None)
        } else {
            let info = OpenInfo {
                owner: Owner {
                    connection: self.id,
                    file: id,
                },
                session_id,
                file_id,
                client_guid,
                encrypt,
                access,
                share: request.share_access,
            };
            self.oplocks.grant(&path, info, requested, is_dir)
        };
        if let Some(lease) = lease {
            contexts.push(CreateContext::new(CreateContext::REQUEST_LEASE, lease.encode()));
        }
        // Durable when asked for, with a batch oplock or handle caching ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.10).
        let caching_allows =
            oplock_level == OplockLevel::BATCH || lease.is_some_and(|lease| lease.state.contains(LeaseState::HANDLE));
        let persistent = matches!(&durable, DurableRequest::V2(v2) if v2.persistent)
            && share.continuously_available
            && self
                .negotiated
                .as_ref()
                .is_some_and(|n| n.server_capabilities.contains(Capabilities::PERSISTENT_HANDLES));
        let replay_guid = match &durable {
            DurableRequest::V2(v2)
                if persistent
                    || (!is_dir
                        && access.intersects(
                            AccessMask::FILE_READ_DATA
                                | AccessMask::FILE_EXECUTE
                                | AccessMask::FILE_WRITE_DATA
                                | AccessMask::FILE_APPEND_DATA
                                | AccessMask::DELETE,
                        )) =>
            {
                Some(v2.create_guid)
            }
            _ => None,
        };
        let durable = match durable {
            DurableRequest::V2(_) if is_dir => None,
            DurableRequest::V1 | DurableRequest::V2(_) if !persistent && (is_dir || !caching_allows) => None,
            DurableRequest::V1 => {
                contexts.push(CreateContext::new(
                    CreateContext::DURABLE_HANDLE_REQUEST,
                    durable_response_v1(),
                ));
                Some((None, self.config.durable_handle_timeout))
            }
            DurableRequest::V2(request) => {
                let timeout = match request.timeout_ms {
                    0 => self.config.durable_handle_timeout,
                    ms => Duration::from_millis(u64::from(ms)).min(MAX_DURABLE_TIMEOUT),
                };
                let response = DurableResponseV2 {
                    timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
                    persistent,
                };
                contexts.push(CreateContext::new(
                    CreateContext::DURABLE_HANDLE_REQUEST_V2,
                    response.encode(),
                ));
                Some((Some(request.create_guid), timeout))
            }
            DurableRequest::None | DurableRequest::Reconnect { .. } => None,
        };
        let user = self.session(session_id)?.user.clone();
        let durable = durable.map(|(create_guid, timeout)| DurableInfo {
            create_guid,
            timeout,
            user,
            share: share.name.clone(),
            client_guid,
            lease_key: lease.map(|lease| lease.key),
            persistent,
        });
        let owner = self.id;
        self.session(session_id)?.opens.insert(
            id,
            Open {
                tree_id,
                persistent: id,
                durable,
                owner,
                path,
                relative,
                file,
                is_dir,
                access,
                delete_on_close,
                search: None,
                pipe: None,
                watch: None,
                replay_guid,
                lock_sequences: LockSequences::default(),
                channel_sequence: 0,
                outstanding: 0,
                outstanding_pre: 0,
            },
        );

        let mut reply = Reply::ok(ResponseBody::Create(CreateResponse {
            oplock_level,
            flags: CreateResponseFlags::empty(),
            create_action: action,
            creation_time: attributes.creation_time,
            last_access_time: attributes.last_access_time,
            last_write_time: attributes.last_write_time,
            change_time: attributes.change_time,
            allocation_size: attributes.allocation_size,
            end_of_file: attributes.end_of_file,
            file_attributes: attributes.file_attributes,
            file_id,
            contexts,
        }));
        reply.file_id = Some(file_id);
        Ok(reply)
    }

    /// The durable handle contexts of a CREATE ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.7, 3.3.5.9.10, 3.3.5.9.12).
    fn durable_request(&self, request: &CreateRequest) -> Result<DurableRequest, Fail> {
        let invalid = |_| Fail::Status(NtStatus::INVALID_PARAMETER);
        let context = |name| find_create_context(&request.contexts, name).map(|c| c.data.as_slice());
        let smb3 = self.negotiated()?.dialect.is_smb3();
        let v1 = context(CreateContext::DURABLE_HANDLE_REQUEST).is_some();
        let v1_reconnect = context(CreateContext::DURABLE_HANDLE_RECONNECT)
            .map(decode_durable_reconnect_v1)
            .transpose()
            .map_err(invalid)?;
        let (v2, v2_reconnect) = if smb3 {
            (
                context(CreateContext::DURABLE_HANDLE_REQUEST_V2)
                    .map(DurableRequestV2::decode)
                    .transpose()
                    .map_err(invalid)?,
                context(CreateContext::DURABLE_HANDLE_RECONNECT_V2)
                    .map(DurableReconnectV2::decode)
                    .transpose()
                    .map_err(invalid)?,
            )
        } else {
            (None, None)
        };
        let request = match (v1, v1_reconnect, v2, v2_reconnect) {
            (_, Some(file_id), None, None) => DurableRequest::Reconnect {
                file_id,
                create_guid: None,
            },
            (false, None, None, Some(reconnect)) => DurableRequest::Reconnect {
                file_id: reconnect.file_id,
                create_guid: Some(reconnect.create_guid),
            },
            (true, None, None, None) => DurableRequest::V1,
            (false, None, Some(request), None) => DurableRequest::V2(request),
            (false, None, None, None) => DurableRequest::None,
            _ => return Err(NtStatus::INVALID_PARAMETER.into()),
        };
        Ok(match request {
            DurableRequest::V1 | DurableRequest::V2(_) if !self.config.durable_handles => DurableRequest::None,
            request => request,
        })
    }

    /// Reclaims a durable open after its connection broke ([MS-SMB2] 3.3.5.9.7, 3.3.5.9.12).
    fn reconnect_durable(
        &mut self,
        session_id: u64,
        tree_id: u32,
        share: &Share,
        request: &CreateRequest,
        file_id: FileId,
        create_guid: Option<[u8; 16]>,
    ) -> HandlerResult {
        let client_guid = self.negotiated()?.client_guid;
        let tree_encrypt = self.tree(session_id, tree_id)?.encrypt;
        let session = self.session(session_id)?;
        let (user, encrypt) = (session.user.clone(), tree_encrypt || session.encrypt_data);
        let requested = self.requested_caching(request);
        let (lease_key, lease_v2) = match requested {
            Requested::Lease(lease) => (Some(lease.key), lease.v2),
            _ => (None, false),
        };
        let oplocks = Arc::clone(&self.oplocks);
        let accept = |parked: &Parked| {
            let info = &parked.info;
            if info.create_guid != create_guid
                || !info.share.eq_ignore_ascii_case(&share.name)
                || info.lease_key != lease_key
                || (info.lease_key.is_some() && info.client_guid != client_guid)
                || !(info.persistent || oplocks.durable_qualifies(&parked.open.path, parked.owner))
            {
                return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
            }
            if !info.user.eq_ignore_ascii_case(&user) {
                return Err(NtStatus::ACCESS_DENIED);
            }
            Ok(())
        };
        let Parked {
            mut open,
            mut info,
            owner,
            ..
        } = match self.durable.take(file_id.persistent, accept) {
            Some(Ok(parked)) => parked,
            Some(Err(status)) => return Err(status.into()),
            None => return Err(NtStatus::OBJECT_NAME_NOT_FOUND.into()),
        };
        let id = next_file_id();
        let file_id = FileId {
            persistent: open.persistent,
            volatile: id,
        };
        let open_info = OpenInfo {
            owner: Owner {
                connection: self.id,
                file: id,
            },
            session_id,
            file_id,
            client_guid,
            encrypt,
            // Those of the open are kept.
            access: AccessMask::empty(),
            share: ShareAccess::empty(),
        };
        let metadata = fs::metadata(&open.path);
        let granted = self.oplocks.reattach(&open.path, owner, open_info, lease_v2);
        let (Ok(metadata), Some((oplock_level, lease))) = (metadata, granted) else {
            let path = open.path.clone();
            finish_open(&self.locks, &self.changes, &self.oplocks, owner.file, open);
            debug!(path = %path.display(), "durable open vanished");
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND.into());
        };
        self.locks.rehome(owner, open_info.owner);
        debug!(path = %open.path.display(), "durable open reclaimed");
        let mut contexts = Vec::new();
        if let Some(lease) = lease {
            contexts.push(CreateContext::new(CreateContext::REQUEST_LEASE, lease.encode()));
        }
        if create_guid.is_some() {
            let response = DurableResponseV2 {
                timeout_ms: u32::try_from(info.timeout.as_millis()).unwrap_or(u32::MAX),
                persistent: info.persistent,
            };
            contexts.push(CreateContext::new(
                CreateContext::DURABLE_HANDLE_REQUEST_V2,
                response.encode(),
            ));
        } else {
            contexts.push(CreateContext::new(
                CreateContext::DURABLE_HANDLE_REQUEST,
                durable_response_v1(),
            ));
        }
        let attributes = Attributes::from_metadata(&metadata, &open.relative);
        info.client_guid = client_guid;
        open.tree_id = tree_id;
        open.owner = self.id;
        open.durable = Some(info);
        self.session(session_id)?.opens.insert(id, open);
        let mut reply = Reply::ok(ResponseBody::Create(CreateResponse {
            oplock_level,
            flags: CreateResponseFlags::empty(),
            create_action: CreateAction::OPENED,
            creation_time: attributes.creation_time,
            last_access_time: attributes.last_access_time,
            last_write_time: attributes.last_write_time,
            change_time: attributes.change_time,
            allocation_size: attributes.allocation_size,
            end_of_file: attributes.end_of_file,
            file_attributes: attributes.file_attributes,
            file_id,
            contexts,
        }));
        reply.file_id = Some(file_id);
        Ok(reply)
    }

    /// The open of the session a CREATE with this `CreateGuid` replays ([MS-SMB2] 3.3.5.9.10).
    fn replayable(&mut self, session_id: u64, create_guid: [u8; 16]) -> Option<u64> {
        let session = self.session(session_id).ok()?;
        session
            .opens
            .iter()
            .find(|(_, open)| open.replay_guid == Some(create_guid))
            .map(|(id, _)| *id)
    }

    /// Answers a replayed CREATE with the open it made the first time, which moves to this connection.
    fn replay_create(&mut self, session_id: u64, id: u64, request: &CreateRequest) -> HandlerResult {
        let connection = self.id;
        let lease_v2 = matches!(self.requested_caching(request), Requested::Lease(lease) if lease.v2);
        let (path, relative, previous, persistent_id, durable) = {
            let open = self
                .session(session_id)?
                .opens
                .get_mut(&id)
                .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            let previous = open.owner;
            open.owner = connection;
            (
                open.path.clone(),
                open.relative.clone(),
                previous,
                open.persistent,
                open.durable.clone(),
            )
        };
        let owner = Owner {
            connection: previous,
            file: id,
        };
        let (oplock_level, lease) = self.oplocks.current(&path, owner, connection, lease_v2);
        self.locks.rehome(owner, Owner { connection, file: id });
        debug!(path = %path.display(), "CREATE replayed");
        let metadata = fs::metadata(&path).map_err(|e| status_from_io(&e))?;
        let attributes = Attributes::from_metadata(&metadata, &relative);
        let mut contexts = Vec::new();
        if let Some(lease) = lease {
            contexts.push(CreateContext::new(CreateContext::REQUEST_LEASE, lease.encode()));
        }
        if let Some(info) = durable {
            let response = DurableResponseV2 {
                timeout_ms: u32::try_from(info.timeout.as_millis()).unwrap_or(u32::MAX),
                persistent: info.persistent,
            };
            contexts.push(CreateContext::new(
                CreateContext::DURABLE_HANDLE_REQUEST_V2,
                response.encode(),
            ));
        }
        let file_id = FileId {
            persistent: persistent_id,
            volatile: id,
        };
        let mut reply = Reply::ok(ResponseBody::Create(CreateResponse {
            oplock_level,
            flags: CreateResponseFlags::empty(),
            create_action: CreateAction::OPENED,
            creation_time: attributes.creation_time,
            last_access_time: attributes.last_access_time,
            last_write_time: attributes.last_write_time,
            change_time: attributes.change_time,
            allocation_size: attributes.allocation_size,
            end_of_file: attributes.end_of_file,
            file_attributes: attributes.file_attributes,
            file_id,
            contexts,
        }));
        reply.file_id = Some(file_id);
        Ok(reply)
    }

    /// What a CREATE asks for: a lease (when the server grants them), an oplock or nothing.
    fn requested_caching(&self, request: &CreateRequest) -> Requested {
        let Some(negotiated) = self.negotiated.as_ref() else {
            return Requested::None;
        };
        match request.requested_oplock_level {
            OplockLevel::LEASE => {
                let leasing = self.config.leasing && negotiated.dialect >= Dialect::SMB_2_1;
                find_create_context(&request.contexts, CreateContext::REQUEST_LEASE)
                    .filter(|_| leasing)
                    .and_then(|context| LeaseContext::decode(&context.data).ok())
                    .map_or(Requested::None, |mut lease| {
                        lease.v2 &= negotiated.dialect.is_smb3();
                        Requested::Lease(lease)
                    })
            }
            level @ (OplockLevel::II | OplockLevel::EXCLUSIVE | OplockLevel::BATCH) => Requested::Oplock(level),
            _ => Requested::None,
        }
    }

    /// SMB2 OPLOCK_BREAK acknowledgments ([MS-SMB2] 3.3.5.22).
    pub(crate) fn oplock_break(
        &mut self,
        session_id: u64,
        tree_id: u32,
        request: &OplockBreakRequest,
    ) -> HandlerResult {
        match *request {
            OplockBreakRequest::Oplock(ack) => {
                let open = self.open(session_id, tree_id, ack.file_id)?;
                let path = open.path.clone();
                let owner = Owner {
                    connection: open.owner,
                    file: ack.file_id.volatile,
                };
                let level = self.oplocks.acknowledge_oplock(&path, owner, ack.oplock_level)?;
                Ok(Reply::ok(ResponseBody::OplockBreak(OplockBreakResponse::Oplock(
                    OplockBreak {
                        oplock_level: level,
                        file_id: ack.file_id,
                    },
                ))))
            }
            OplockBreakRequest::Lease(ack) => {
                let client_guid = self.negotiated()?.client_guid;
                let state = self.oplocks.acknowledge_lease(client_guid, ack.lease_key, ack.state)?;
                Ok(Reply::ok(ResponseBody::OplockBreak(OplockBreakResponse::Lease(
                    LeaseBreakAck {
                        lease_key: ack.lease_key,
                        state,
                    },
                ))))
            }
        }
    }

    /// Opens a named pipe of `IPC$`: `srvsvc`, or one of the configured pipes.
    fn create_pipe(&mut self, session_id: u64, tree_id: u32, request: &CreateRequest) -> HandlerResult {
        let configured = self.config.find_pipe(pipe::bare_name(&request.name));
        if configured.is_none() && !pipe::is_known(&request.name) {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND.into());
        }
        let mut shares: Vec<ShareInfo1> = self
            .config
            .shares
            .iter()
            .map(|share| ShareInfo1 {
                name: share.name.clone(),
                share_type: rpc::STYPE_DISKTREE,
                remark: share.remark.clone(),
            })
            .collect();
        shares.push(ShareInfo1 {
            name: "IPC$".to_owned(),
            share_type: rpc::STYPE_IPC | rpc::STYPE_SPECIAL,
            remark: "Remote IPC".to_owned(),
        });
        let id = next_file_id();
        let file_id = FileId {
            persistent: id,
            volatile: id,
        };
        let owner = self.id;
        let waker = PipeWaker(Arc::clone(&self.pipe_wake));
        self.session(session_id)?.opens.insert(
            id,
            Open {
                tree_id,
                persistent: id,
                durable: None,
                owner,
                path: std::path::PathBuf::new(),
                relative: request.name.clone(),
                file: None,
                is_dir: false,
                access: normalize_access(request.desired_access),
                delete_on_close: false,
                search: None,
                pipe: Some(OpenPipe::new(
                    match configured {
                        Some(factory) => factory(),
                        None => Box::new(SrvsvcPipe::new(shares)),
                    },
                    waker,
                )),
                watch: None,
                replay_guid: None,
                lock_sequences: LockSequences::default(),
                channel_sequence: 0,
                outstanding: 0,
                outstanding_pre: 0,
            },
        );
        let mut reply = Reply::ok(ResponseBody::Create(CreateResponse {
            oplock_level: OplockLevel::NONE,
            flags: CreateResponseFlags::empty(),
            create_action: CreateAction::OPENED,
            creation_time: FileTime::default(),
            last_access_time: FileTime::default(),
            last_write_time: FileTime::default(),
            change_time: FileTime::default(),
            allocation_size: 4096,
            end_of_file: 0,
            file_attributes: FileAttributes::NORMAL,
            file_id,
            contexts: Vec::new(),
        }));
        reply.file_id = Some(file_id);
        Ok(reply)
    }

    pub(crate) fn close(&mut self, session_id: u64, tree_id: u32, file_id: FileId, flags: CloseFlags) -> HandlerResult {
        self.open(session_id, tree_id, file_id)?;
        let open = self
            .session(session_id)?
            .opens
            .remove(&file_id.volatile)
            .ok_or(NtStatus::FILE_CLOSED)?;
        let mut response = CloseResponse::default();
        if flags.contains(CloseFlags::POSTQUERY_ATTRIB)
            && let Ok(metadata) = fs::metadata(&open.path)
        {
            {
                let attributes = Attributes::from_metadata(&metadata, &open.relative);
                response = CloseResponse {
                    flags: CloseFlags::POSTQUERY_ATTRIB,
                    creation_time: attributes.creation_time,
                    last_access_time: attributes.last_access_time,
                    last_write_time: attributes.last_write_time,
                    change_time: attributes.change_time,
                    allocation_size: attributes.allocation_size,
                    end_of_file: attributes.end_of_file,
                    file_attributes: attributes.file_attributes,
                };
            }
        }
        finish_open(&self.locks, &self.changes, &self.oplocks, file_id.volatile, open);
        Ok(Reply::ok(ResponseBody::Close(response)))
    }

    pub(crate) fn flush(&mut self, session_id: u64, tree_id: u32, file_id: FileId) -> HandlerResult {
        let open = self.open(session_id, tree_id, file_id)?;
        // The same bits are FILE_ADD_FILE and FILE_ADD_SUBDIRECTORY on a directory.
        if open.pipe.is_none()
            && !open
                .access
                .intersects(AccessMask::FILE_WRITE_DATA | AccessMask::FILE_APPEND_DATA)
        {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if let Some(file) = open.file.as_ref() {
            file.sync_data().map_err(|e| status_from_io(&e))?;
        }
        Ok(Reply::ok(ResponseBody::Flush))
    }

    /// Whether earlier requests wait for a message of this pipe: the next one is theirs.
    fn waits_for_pipe(&self, session_id: u64, file_id: FileId) -> bool {
        self.pending_pipe_reads.iter().any(|waiting| {
            waiting.request.session_id == session_id && waiting.request.file_id.volatile == file_id.volatile
        })
    }

    pub(crate) fn read(&mut self, header: &Header, encrypted: bool, request: &ReadRequest) -> HandlerResult {
        let (session_id, tree_id) = (header.session_id, header.tree_id);
        let in_compound = self.in_compound;
        let locks = Arc::clone(&self.locks);
        let max_io = self.negotiated()?.max_io;
        if request.length > max_io {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let others_wait = self.waits_for_pipe(session_id, request.file_id);
        let open = self.open(session_id, tree_id, request.file_id)?;
        if !open
            .access
            .intersects(AccessMask::FILE_READ_DATA | AccessMask::FILE_EXECUTE)
        {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if let Some(pipe) = open.pipe.as_mut() {
            if !others_wait && let Some((data, more)) = pipe.read(request.length as usize) {
                let (status, body) = pipe_read_response(data, more);
                return Ok(Reply::with_status(status, body));
            }
            // Nothing to read yet: the READ waits for a message, as on a blocking-mode pipe ([MS-SMB2]
            // 3.3.5.12, [MS-FSCC] 2.1.2.x). Inside a compound it fails at once.
            if in_compound {
                return Err(NtStatus::PIPE_EMPTY.into());
            }
            let (pending, reply) = self.go_async(header, Command::Read, request.file_id, encrypted)?;
            self.pending_pipe_reads.push(PendingPipeRead {
                request: pending,
                length: request.length,
                transceive: None,
            });
            return Ok(reply);
        }
        let owner = Owner {
            connection: open.owner,
            file: request.file_id.volatile,
        };
        if past_the_largest_file(request.offset, u64::from(request.length)) {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if locks.conflicts(&open.path, owner, request.offset, u64::from(request.length), false) {
            return Err(NtStatus::FILE_LOCK_CONFLICT.into());
        }
        let file = open.file.as_mut().ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        file.seek(SeekFrom::Start(request.offset))
            .map_err(|e| status_from_io(&e))?;
        let mut data = vec![0u8; request.length as usize];
        let mut filled = 0;
        while filled < data.len() {
            match file.read(&mut data[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(status_from_io(&e).into()),
            }
        }
        data.truncate(filled);
        if (filled == 0 && request.length > 0) || filled < request.minimum_count as usize {
            return Err(NtStatus::END_OF_FILE.into());
        }
        Ok(Reply::ok(ResponseBody::Read(ReadResponse {
            data_remaining: 0,
            data,
        })))
    }

    pub(crate) fn write(&mut self, session_id: u64, tree_id: u32, request: &WriteRequest) -> HandlerResult {
        let (locks, changes, oplocks) = (Arc::clone(&self.locks), self.changes.clone(), Arc::clone(&self.oplocks));
        let durable = Arc::clone(&self.durable);
        let max_io = self.negotiated()?.max_io;
        if request.data.len() > max_io as usize {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let open = self.open(session_id, tree_id, request.file_id)?;
        if !open
            .access
            .intersects(AccessMask::FILE_WRITE_DATA | AccessMask::FILE_APPEND_DATA)
        {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if let Some(pipe) = open.pipe.as_mut() {
            pipe.write(&request.data)?;
            return Ok(Reply::ok(ResponseBody::Write(WriteResponse {
                count: u32::try_from(request.data.len()).unwrap_or(u32::MAX),
                remaining: 0,
            })));
        }
        let file = open.file.as_mut().ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        let at_the_end = request.offset == u64::MAX;
        if !at_the_end && past_the_largest_file(request.offset, request.data.len() as u64) {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        // [MS-FSA] 2.1.5.4: nothing is written, so nothing changes for the others.
        if request.data.is_empty() {
            return Ok(Reply::ok(ResponseBody::Write(WriteResponse { count: 0, remaining: 0 })));
        }
        let offset = if at_the_end {
            file.metadata().map_err(|e| status_from_io(&e))?.len()
        } else {
            request.offset
        };
        let owner = Owner {
            connection: open.owner,
            file: request.file_id.volatile,
        };
        if locks.conflicts(&open.path, owner, offset, request.data.len() as u64, true) {
            return Err(NtStatus::FILE_LOCK_CONFLICT.into());
        }
        let position = SeekFrom::Start(offset);
        file.seek(position).map_err(|e| status_from_io(&e))?;
        file.write_all(&request.data).map_err(|e| status_from_io(&e))?;
        oplocks.break_for_write(&open.path, owner);
        close_lost_durable(&durable, &locks, &changes, &oplocks, &open.path);
        changes.one(
            &open.path,
            FileAction::MODIFIED,
            CompletionFilter::SIZE | CompletionFilter::LAST_WRITE,
        );
        Ok(Reply::ok(ResponseBody::Write(WriteResponse {
            count: u32::try_from(request.data.len()).unwrap_or(u32::MAX),
            remaining: 0,
        })))
    }

    /// SMB2 LOCK ([MS-SMB2] 3.3.5.14). A lock that has to wait gets an interim response; the connection
    /// completes it when the range is released, or with `STATUS_CANCELLED` on CANCEL.
    pub(crate) fn lock(&mut self, header: &Header, encrypted: bool, request: &LockRequest) -> HandlerResult {
        let (session_id, tree_id) = (header.session_id, header.tree_id);
        let file_id = request.file_id;
        let (keeps_sequences, multichannel) = {
            let negotiated = self.negotiated()?;
            (
                negotiated.dialect != Dialect::SMB_2_0_2,
                negotiated.dialect.is_smb3() && negotiated.server_capabilities.contains(Capabilities::MULTI_CHANNEL),
            )
        };
        let open = self.open(session_id, tree_id, file_id)?;
        // [MS-FSA] 2.1.5.8: directories have no ranges to lock.
        if open.is_dir {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if open.file.is_none() {
            return Err(NtStatus::INVALID_DEVICE_REQUEST.into());
        }
        let sequence = (keeps_sequences && (open.durable.is_some() || multichannel)).then_some(request.lock_sequence);
        if sequence.is_some_and(|sequence| open.lock_sequences.is_repeated(sequence)) {
            return Ok(Reply::ok(ResponseBody::Lock));
        }
        let path = open.path.clone();
        let owner = Owner {
            connection: open.owner,
            file: file_id.volatile,
        };
        let first = request.locks.first().ok_or(NtStatus::INVALID_PARAMETER)?;

        if first.flags.contains(LockFlags::UNLOCK) {
            for element in &request.locks {
                if element
                    .flags
                    .intersects(LockFlags::SHARED_LOCK | LockFlags::EXCLUSIVE_LOCK)
                {
                    return Err(NtStatus::INVALID_PARAMETER.into());
                }
                if !self.locks.unlock(&path, owner, element.offset, element.length) {
                    return Err(NtStatus::RANGE_NOT_LOCKED.into());
                }
            }
            if let Some(sequence) = sequence {
                self.open(session_id, tree_id, file_id)?
                    .lock_sequences
                    .succeeded(sequence);
            }
            return Ok(Reply::ok(ResponseBody::Lock));
        }

        let mut ranges = Vec::with_capacity(request.locks.len());
        for element in &request.locks {
            let shared = element.flags.contains(LockFlags::SHARED_LOCK);
            let exclusive = element.flags.contains(LockFlags::EXCLUSIVE_LOCK);
            if element.flags.contains(LockFlags::UNLOCK)
                || shared == exclusive
                || (request.locks.len() > 1 && !element.flags.contains(LockFlags::FAIL_IMMEDIATELY))
            {
                return Err(NtStatus::INVALID_PARAMETER.into());
            }
            // [MS-FSA] 2.1.5.7: a range whose last byte is past 2^64 - 1.
            if element.length != 0 && element.offset.checked_add(element.length - 1).is_none() {
                return Err(NtStatus::INVALID_LOCK_RANGE.into());
            }
            ranges.push(Range {
                offset: element.offset,
                length: element.length,
                exclusive,
            });
        }
        // [MS-FSA] 2.1.5.8: the others may no longer read the range from their caches.
        self.oplocks.break_for_write(&path, owner);
        self.close_lost_durable(&path);
        if !self.locks.has_room(&path, ranges.len()) {
            return Err(NtStatus::INSUFFICIENT_RESOURCES.into());
        }
        if self.locks.try_lock(&path, owner, &ranges) {
            if let Some(sequence) = sequence {
                self.open(session_id, tree_id, file_id)?
                    .lock_sequences
                    .succeeded(sequence);
            }
            return Ok(Reply::ok(ResponseBody::Lock));
        }
        let wait = !first.flags.contains(LockFlags::FAIL_IMMEDIATELY) && !self.in_compound;
        if !wait {
            return Err(NtStatus::LOCK_NOT_GRANTED.into());
        }
        let (request, reply) = self.go_async(header, Command::Lock, file_id, encrypted)?;
        self.pending_locks.push(PendingLock {
            request,
            owner,
            range: ranges[0],
            sequence,
        });
        Ok(reply)
    }

    /// SMB2 CHANGE_NOTIFY ([MS-SMB2] 3.3.5.19). The first request on a directory handle starts watching it;
    /// changes are buffered between requests. A request with nothing to report yet gets an interim response
    /// and completes when changes come, when the handle is closed (`STATUS_NOTIFY_CLEANUP`) or on CANCEL.
    pub(crate) fn change_notify(
        &mut self,
        header: &Header,
        encrypted: bool,
        request: &ChangeNotifyRequest,
    ) -> HandlerResult {
        let in_compound = self.in_compound;
        let oplocks = Arc::clone(&self.oplocks);
        let seq = self.changes.seq();
        let open = self.open(header.session_id, header.tree_id, request.file_id)?;
        if !open.is_dir || open.pipe.is_some() {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if !open.access.contains(AccessMask::FILE_LIST_DIRECTORY) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let recursive = request.flags.contains(ChangeNotifyFlags::WATCH_TREE);
        let delete_pending = open.delete_on_close || oplocks.is_delete_pending(&open.path);
        let watch = open
            .watch
            .get_or_insert_with(|| Watch::new(open.path.clone(), recursive, request.completion_filter).since(seq));
        // [MS-FSA] 2.1.5.11: the first request on the handle says what it watches, the later ones do not change it.
        if delete_pending {
            return Err(NtStatus::DELETE_PENDING.into());
        }
        if watch.has_news() {
            let (status, body) = notify_response(watch, request.output_buffer_length);
            return Ok(Reply::with_status(status, body));
        }
        if in_compound {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        let (pending, reply) = self.go_async(header, Command::ChangeNotify, request.file_id, encrypted)?;
        self.pending_notifies.push(PendingNotify {
            request: pending,
            output_buffer_length: request.output_buffer_length,
        });
        Ok(reply)
    }

    /// FSCTL_DFS_GET_REFERRALS ([MS-DFSC] 3.2.5.5): a link referral for paths under a link, else a root
    /// referral to the share itself.
    fn dfs_referral(&self, request: &IoctlRequest) -> HandlerResult {
        let input = DfsReferralRequest::decode(&request.input).map_err(|_| NtStatus::INVALID_PARAMETER)?;
        if input.max_referral_level < 3 {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        let version = input.max_referral_level.min(dfs::MAX_REFERRAL_LEVEL);
        let components: Vec<&str> = input.request_file_name.split('\\').filter(|c| !c.is_empty()).collect();
        if let Some(response) = self.domain_referral(&components, version) {
            return Self::referral_reply(request, &response?);
        }
        let [server, share_name, rest @ ..] = components.as_slice() else {
            return Err(NtStatus::NOT_FOUND.into());
        };
        let share = self
            .config
            .find_share(share_name)
            .filter(|s| s.is_dfs())
            .ok_or(NtStatus::NOT_FOUND)?;
        let (consumed, server_type, mut header_flags, targets, sets, ttl) = match share.find_link(rest) {
            Some((link, depth)) => (
                2 + depth,
                0,
                ReferralHeaderFlags::STORAGE_SERVERS,
                link.targets.clone(),
                link.target_sets.clone(),
                link.time_to_live,
            ),
            None => (
                2,
                dfs::SERVER_TYPE_ROOT,
                ReferralHeaderFlags::REFERRAL_SERVERS | ReferralHeaderFlags::STORAGE_SERVERS,
                vec![format!("\\{server}\\{}", share.name)],
                vec![0],
                300,
            ),
        };
        if share.find_link(rest).is_some_and(|(link, _)| link.target_failback) {
            header_flags |= ReferralHeaderFlags::TARGET_FAILBACK;
        }
        let dfs_path = format!("\\{}", components[..consumed].join("\\"));
        let referrals = targets
            .into_iter()
            .enumerate()
            .map(|(index, target)| DfsReferral {
                version,
                server_type,
                // The first target of each set ([MS-DFSC] 3.2.5.5.4), in V4 referrals.
                flags: if version == 4 && (index == 0 || sets.get(index) != sets.get(index - 1)) {
                    ReferralEntryFlags::TARGET_SET_BOUNDARY
                } else {
                    ReferralEntryFlags::empty()
                },
                time_to_live: ttl,
                dfs_path: dfs_path.clone(),
                dfs_alternate_path: dfs_path.clone(),
                network_address: target,
                expanded_names: Vec::new(),
            })
            .collect();
        let response = DfsReferralResponse {
            path_consumed: u16::try_from(dfs_path.encode_utf16().count() * 2).unwrap_or(u16::MAX),
            header_flags,
            referrals,
        };
        Self::referral_reply(request, &response)
    }

    /// Domain ([MS-DFSC] 3.2.5.5.1), DC (3.2.5.5.2) and domain root (3.2.5.5.3) referrals, when the server is a
    /// domain controller (`ServerConfig::dfs_domain`) and the path names its domain.
    fn domain_referral(&self, components: &[&str], version: u16) -> Option<Result<DfsReferralResponse, NtStatus>> {
        let domain = self.config.dfs_domain.as_ref()?;
        let name_list = |special: String, expanded: Vec<String>| DfsReferral {
            version: 3,
            flags: ReferralEntryFlags::NAME_LIST_REFERRAL,
            time_to_live: 600,
            dfs_path: special,
            expanded_names: expanded,
            ..DfsReferral::default()
        };
        match components {
            [] => Some(Ok(DfsReferralResponse {
                path_consumed: 0,
                header_flags: ReferralHeaderFlags::empty(),
                referrals: vec![
                    name_list(format!("\\{}", domain.netbios_name()), Vec::new()),
                    name_list(format!("\\{}", domain.name), Vec::new()),
                ],
            })),
            [name] if domain.is(name) => {
                // The DC names in the form of the request's domain name (NetBIOS or FQDN).
                let fqdn = name.contains('.');
                let controllers = domain
                    .controllers
                    .iter()
                    .map(|dc| {
                        let dc = if fqdn {
                            dc.as_str()
                        } else {
                            dc.split('.').next().unwrap_or_default()
                        };
                        format!("\\{dc}")
                    })
                    .collect();
                Some(Ok(DfsReferralResponse {
                    path_consumed: 0,
                    header_flags: ReferralHeaderFlags::empty(),
                    referrals: vec![name_list(format!("\\{name}"), controllers)],
                }))
            }
            [name, namespace, ..] if domain.is(name) => {
                let Some((_, targets)) = domain
                    .namespaces
                    .iter()
                    .find(|(ns, _)| ns.eq_ignore_ascii_case(namespace))
                else {
                    return Some(Err(NtStatus::NOT_FOUND));
                };
                let dfs_path = format!("\\{name}\\{namespace}");
                Some(Ok(DfsReferralResponse {
                    path_consumed: u16::try_from(dfs_path.encode_utf16().count() * 2).unwrap_or(u16::MAX),
                    header_flags: ReferralHeaderFlags::REFERRAL_SERVERS | ReferralHeaderFlags::STORAGE_SERVERS,
                    referrals: targets
                        .iter()
                        .map(|target| DfsReferral {
                            version,
                            server_type: dfs::SERVER_TYPE_ROOT,
                            time_to_live: 300,
                            dfs_path: dfs_path.clone(),
                            dfs_alternate_path: dfs_path.clone(),
                            network_address: format!("\\{}", target.trim_start_matches('\\')),
                            ..DfsReferral::default()
                        })
                        .collect(),
                }))
            }
            _ => None,
        }
    }

    fn referral_reply(request: &IoctlRequest, response: &DfsReferralResponse) -> HandlerResult {
        // [MS-DFSC] 3.2.5.1: as many whole entries as fit, one at least.
        let mut response = response.clone();
        let output = loop {
            let output = response.encode().map_err(|_| NtStatus::INVALID_PARAMETER)?;
            if output.len() <= request.max_output_response as usize {
                break output;
            }
            if response.referrals.len() <= 1 {
                return Err(NtStatus::BUFFER_OVERFLOW.into());
            }
            response.referrals.pop();
        };
        Ok(Reply::ok(ResponseBody::Ioctl(IoctlResponse {
            ctl_code: request.ctl_code,
            file_id: request.file_id,
            input: Vec::new(),
            output,
        })))
    }

    pub(crate) fn ioctl(&mut self, header: &Header, encrypted: bool, request: &IoctlRequest) -> HandlerResult {
        let (session_id, tree_id) = (header.session_id, header.tree_id);
        // [MS-SMB2] 3.3.5.15: only FSCTLs, and those that are about no file name none.
        if request.flags != IoctlFlags::IS_FSCTL {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        let about_no_file = matches!(
            request.ctl_code,
            fsctl::DFS_GET_REFERRALS | fsctl::QUERY_NETWORK_INTERFACE_INFO | fsctl::VALIDATE_NEGOTIATE_INFO
        );
        if about_no_file && request.file_id != FileId::RELATED {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        match request.ctl_code {
            fsctl::VALIDATE_NEGOTIATE_INFO => {
                let negotiated = self.negotiated()?;
                if negotiated.dialect == Dialect::SMB_3_1_1 {
                    return Err(Fail::Disconnect("VALIDATE_NEGOTIATE_INFO on 3.1.1"));
                }
                if request.max_output_response < 24 {
                    return Err(Fail::Disconnect("no room for the VALIDATE_NEGOTIATE_INFO response"));
                }
                let info = ValidateNegotiateInfoRequest::decode(&request.input)
                    .map_err(|_| Fail::Disconnect("malformed VALIDATE_NEGOTIATE_INFO"))?;
                let matches = info.capabilities == negotiated.client_capabilities
                    && info.guid == negotiated.client_guid
                    && info.security_mode == negotiated.client_security_mode
                    && info.dialects == negotiated.client_dialects;
                if !matches {
                    return Err(Fail::Disconnect("VALIDATE_NEGOTIATE_INFO mismatch"));
                }
                let output = ValidateNegotiateInfoResponse {
                    capabilities: negotiated.server_capabilities,
                    guid: self.config.server_guid,
                    security_mode: negotiated.server_security_mode,
                    dialect: negotiated.dialect,
                }
                .encode();
                Ok(Reply::ok(ResponseBody::Ioctl(IoctlResponse {
                    ctl_code: request.ctl_code,
                    file_id: request.file_id,
                    input: Vec::new(),
                    output,
                })))
            }
            fsctl::DFS_GET_REFERRALS => self.dfs_referral(request),
            fsctl::QUERY_NETWORK_INTERFACE_INFO => self.network_interfaces(request),
            fsctl::PIPE_TRANSCEIVE => {
                let in_compound = self.in_compound;
                let others_wait = self.waits_for_pipe(session_id, request.file_id);
                let open = self.open(session_id, tree_id, request.file_id)?;
                let pipe = open.pipe.as_mut().ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
                pipe.write(&request.input)?;
                if !others_wait && let Some((output, more)) = pipe.read(request.max_output_response as usize) {
                    let (status, body) = transceive_response(request.ctl_code, request.file_id, output, more);
                    return Ok(Reply::with_status(status, body));
                }
                // The answer comes later (a pipe served by another task): the transceive waits for it, as a
                // READ does. Inside a compound it gets what there is: nothing.
                if in_compound {
                    let (status, body) = transceive_response(request.ctl_code, request.file_id, Vec::new(), false);
                    return Ok(Reply::with_status(status, body));
                }
                let (pending, reply) = self.go_async(header, Command::Ioctl, request.file_id, encrypted)?;
                self.pending_pipe_reads.push(PendingPipeRead {
                    request: pending,
                    length: request.max_output_response,
                    transceive: Some(request.ctl_code),
                });
                Ok(reply)
            }
            fsctl::SRV_REQUEST_RESUME_KEY if self.config.copy_limits.is_some() => {
                self.open(session_id, tree_id, request.file_id)?;
                if (request.max_output_response as usize) < RESUME_KEY_RESPONSE_SIZE {
                    return Err(NtStatus::INVALID_PARAMETER.into());
                }
                Ok(ioctl_reply(
                    NtStatus::SUCCESS,
                    request,
                    encode_resume_key(&resume_key(request.file_id)),
                ))
            }
            fsctl::SRV_COPYCHUNK | fsctl::SRV_COPYCHUNK_WRITE if self.config.copy_limits.is_some() => {
                self.copy_chunks(session_id, tree_id, request)
            }
            _ => {
                if request.file_id != FileId::RELATED {
                    self.open(session_id, tree_id, request.file_id)?;
                }
                Err(NtStatus::NOT_SUPPORTED.into())
            }
        }
    }

    /// Copies between two files of the session ([MS-SMB2] 3.3.5.15.6).
    fn copy_chunks(&mut self, session_id: u64, tree_id: u32, request: &IoctlRequest) -> HandlerResult {
        let limits = self.config.copy_limits.unwrap_or_default();
        self.open(session_id, tree_id, request.file_id)?;
        if (request.max_output_response as usize) < CopyChunkResponse::SIZE {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let over_the_limits = || {
            Ok(ioctl_reply(
                NtStatus::INVALID_PARAMETER,
                request,
                CopyChunkResponse::from(limits).encode(),
            ))
        };
        let Ok(copy) = CopyChunkRequest::decode(&mut ReadCursor::new(&request.input)) else {
            return over_the_limits();
        };
        let source_id = self
            .session(session_id)?
            .opens
            .iter()
            .map(|(&volatile, open)| FileId {
                persistent: open.persistent,
                volatile,
            })
            .find(|id| resume_key(*id) == copy.source_key)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let total: u64 = copy.chunks.iter().map(|chunk| u64::from(chunk.length)).sum();
        if copy.chunks.len() > limits.chunks as usize
            || total > u64::from(limits.total)
            || copy.chunks.iter().any(|chunk| {
                chunk.length == 0
                    || chunk.length > limits.chunk_size
                    || (chunk.target_offset != u64::MAX && i64::try_from(chunk.target_offset).is_err())
            })
        {
            return over_the_limits();
        }

        let source_tree = self
            .session(session_id)?
            .opens
            .get(&source_id.volatile)
            .map(|open| open.tree_id)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let source = self.open(session_id, source_tree, source_id)?;
        if source.pipe.is_some() {
            return over_the_limits();
        }
        if !source.access.contains(AccessMask::FILE_READ_DATA) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let mut from = CopySide::new(source, source_id)?;
        let target = self.open(session_id, tree_id, request.file_id)?;
        if target.pipe.is_some() {
            return over_the_limits();
        }
        if !target
            .access
            .intersects(AccessMask::FILE_WRITE_DATA | AccessMask::FILE_APPEND_DATA)
            || (request.ctl_code == fsctl::SRV_COPYCHUNK && !target.access.contains(AccessMask::FILE_READ_DATA))
        {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let mut to = CopySide::new(target, request.file_id)?;

        let mut written = CopyChunkResponse::default();
        let mut status = NtStatus::SUCCESS;
        for chunk in &copy.chunks {
            if let Err(error) = copy_chunk(&self.locks, &mut from, &mut to, chunk) {
                status = error;
                break;
            }
            written.chunks_written += 1;
            written.total_bytes_written += chunk.length;
        }
        if written.chunks_written > 0 {
            self.oplocks.break_for_write(&to.path, to.owner);
            close_lost_durable(&self.durable, &self.locks, &self.changes, &self.oplocks, &to.path);
            self.changes.one(
                &to.path,
                FileAction::MODIFIED,
                CompletionFilter::SIZE | CompletionFilter::LAST_WRITE,
            );
        }
        Ok(ioctl_reply(status, request, written.encode()))
    }

    pub(crate) fn query_directory(
        &mut self,
        session_id: u64,
        tree_id: u32,
        request: &QueryDirectoryRequest,
    ) -> HandlerResult {
        let class = request.file_information_class;
        if !DirectoryEntry::supports(class) {
            return Err(NtStatus::INVALID_INFO_CLASS.into());
        }
        let open = self.open(session_id, tree_id, request.file_id)?;
        if !open.is_dir {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if !open.access.contains(AccessMask::FILE_LIST_DIRECTORY) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }

        // [MS-FSA] 2.1.5.6.3: the pattern stays that of the first request, but for a restart with another one.
        let restart = request
            .flags
            .intersects(QueryDirectoryFlags::RESTART_SCANS | QueryDirectoryFlags::REOPEN);
        let first = open.search.is_none();
        if first || restart {
            let pattern = match &open.search {
                Some(search) if request.pattern.is_empty() => search.pattern.clone(),
                None if request.pattern.is_empty() => "*".to_owned(),
                _ => request.pattern.clone(),
            };
            if pattern.contains(['\\', '/', ':', '|']) || pattern.chars().any(char::is_control) {
                return Err(NtStatus::OBJECT_NAME_INVALID.into());
            }
            let entries = list_directory(open, &pattern)?;
            open.search = Some(Search {
                pattern,
                entries,
                position: 0,
            });
        }
        let Some(search) = open.search.as_mut() else {
            return Err(NtStatus::INVALID_PARAMETER.into());
        };

        let remaining = &search.entries[search.position..];
        if remaining.is_empty() {
            let status = if first {
                NtStatus::NO_SUCH_FILE
            } else {
                NtStatus::NO_MORE_FILES
            };
            return Err(status.into());
        }
        let remaining = if request.flags.contains(QueryDirectoryFlags::RETURN_SINGLE_ENTRY) {
            &remaining[..1]
        } else {
            remaining
        };
        let max_len = request.output_buffer_length as usize;
        let (buffer, count) = DirectoryEntry::encode_list(class, remaining, max_len).map_err(encode_failed)?;
        if count == 0 {
            return Err(NtStatus::INFO_LENGTH_MISMATCH.into());
        }
        search.position += count;
        Ok(Reply::ok(ResponseBody::QueryDirectory(OutputBufferResponse { buffer })))
    }

    pub(crate) fn query_info(&mut self, session_id: u64, tree_id: u32, request: &QueryInfoRequest) -> HandlerResult {
        let share_name = self
            .tree(session_id, tree_id)?
            .share
            .as_ref()
            .map(|s| s.name.clone())
            .unwrap_or_default();
        if request.info_type == InfoType::SECURITY {
            return self.query_security(session_id, tree_id, request);
        }
        let oplocks = Arc::clone(&self.oplocks);
        let open = self.open(session_id, tree_id, request.file_id)?;
        let metadata = fs::metadata(&open.path).map_err(|e| status_from_io(&e))?;
        let attributes = Attributes::from_metadata(&metadata, &open.relative);
        let delete_pending = open.delete_on_close || oplocks.is_delete_pending(&open.path);

        // Variable-size classes are truncated with STATUS_BUFFER_OVERFLOW; fixed-size ones fail.
        let buffer = match request.info_type {
            InfoType::FILE => {
                let class = FileInformationClass(request.file_info_class);
                // [MS-SMB2] 3.3.5.20.1.
                let about_attributes = matches!(
                    class,
                    FileInformationClass::BASIC
                        | FileInformationClass::ALL
                        | FileInformationClass::NETWORK_OPEN
                        | FileInformationClass::ATTRIBUTE_TAG
                );
                if about_attributes && !open.access.contains(AccessMask::FILE_READ_ATTRIBUTES) {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
                match class {
                    FileInformationClass::BASIC => info_buffer(|b| {
                        attributes.basic().encode(b);
                        Ok(())
                    })?,
                    FileInformationClass::STANDARD => info_buffer(|b| {
                        attributes.standard(delete_pending).encode(b);
                        Ok(())
                    })?,
                    FileInformationClass::INTERNAL => attributes.file_id.to_le_bytes().to_vec(),
                    FileInformationClass::EA | FileInformationClass::MODE | FileInformationClass::ALIGNMENT => {
                        0u32.to_le_bytes().to_vec()
                    }
                    FileInformationClass::ACCESS => open.access.bits().to_le_bytes().to_vec(),
                    FileInformationClass::POSITION => 0u64.to_le_bytes().to_vec(),
                    FileInformationClass::NETWORK_OPEN => info_buffer(|b| {
                        attributes.network_open().encode(b);
                        Ok(())
                    })?,
                    FileInformationClass::ATTRIBUTE_TAG => {
                        let mut out = attributes.file_attributes.bits().to_le_bytes().to_vec();
                        out.extend_from_slice(&0u32.to_le_bytes());
                        out
                    }
                    FileInformationClass::NAME => {
                        let name = ironsmb_core::utf16le(&format!("\\{}", open.relative));
                        let mut out = u32::try_from(name.len()).unwrap_or(0).to_le_bytes().to_vec();
                        out.extend_from_slice(&name);
                        return finish_query(out, true, request.output_buffer_length, 4);
                    }
                    FileInformationClass::ALL => {
                        let all = FileAllInformation {
                            basic: attributes.basic(),
                            standard: attributes.standard(delete_pending),
                            index_number: attributes.file_id,
                            ea_size: 0,
                            access_flags: open.access,
                            current_byte_offset: 0,
                            mode: 0,
                            alignment_requirement: 0,
                            name: format!("\\{}", open.relative),
                        };
                        let buffer = info_buffer(|b| all.encode(b).map_err(encode_failed))?;
                        return finish_query(buffer, true, request.output_buffer_length, 100);
                    }
                    _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
                }
            }
            InfoType::FILESYSTEM => {
                let class = FsInformationClass(request.file_info_class);
                match class {
                    FsInformationClass::VOLUME => {
                        let info = FileFsVolumeInformation {
                            volume_creation_time: FileTime::ZERO,
                            volume_serial_number: 0x1BAD_5EED,
                            supports_objects: false,
                            volume_label: share_name,
                        };
                        let buffer = info_buffer(|b| info.encode(b).map_err(encode_failed))?;
                        return finish_query(buffer, true, request.output_buffer_length, 24);
                    }
                    FsInformationClass::SIZE => {
                        let info = FileFsSizeInformation {
                            total_allocation_units: TOTAL_UNITS,
                            available_allocation_units: AVAILABLE_UNITS,
                            sectors_per_allocation_unit: (CLUSTER_SIZE / 512) as u32,
                            bytes_per_sector: 512,
                        };
                        info_buffer(|b| {
                            info.encode(b);
                            Ok(())
                        })?
                    }
                    FsInformationClass::FULL_SIZE => {
                        let info = FileFsFullSizeInformation {
                            total_allocation_units: TOTAL_UNITS,
                            caller_available_allocation_units: AVAILABLE_UNITS,
                            actual_available_allocation_units: AVAILABLE_UNITS,
                            sectors_per_allocation_unit: (CLUSTER_SIZE / 512) as u32,
                            bytes_per_sector: 512,
                        };
                        info_buffer(|b| {
                            info.encode(b);
                            Ok(())
                        })?
                    }
                    FsInformationClass::ATTRIBUTE => {
                        let info = FileFsAttributeInformation {
                            file_system_attributes: FILE_SYSTEM_ATTRIBUTES,
                            maximum_component_name_length: 255,
                            file_system_name: "NTFS".to_owned(),
                        };
                        let buffer = info_buffer(|b| info.encode(b).map_err(encode_failed))?;
                        return finish_query(buffer, true, request.output_buffer_length, 12);
                    }
                    FsInformationClass::DEVICE => {
                        // FILE_DEVICE_DISK, no characteristics.
                        let mut out = 7u32.to_le_bytes().to_vec();
                        out.extend_from_slice(&0u32.to_le_bytes());
                        out
                    }
                    _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
                }
            }
            _ => return Err(NtStatus::NOT_SUPPORTED.into()),
        };
        let minimum = buffer.len();
        finish_query(buffer, false, request.output_buffer_length, minimum)
    }

    /// [MS-SMB2] 3.3.5.20.3.
    fn query_security(&mut self, session_id: u64, tree_id: u32, request: &QueryInfoRequest) -> HandlerResult {
        let is_311 = self
            .negotiated
            .as_ref()
            .is_some_and(|negotiated| negotiated.dialect == Dialect::SMB_3_1_1);
        let security = Arc::clone(&self.security);
        let open = self.open(session_id, tree_id, request.file_id)?;
        let parts = SecurityInformation::from_bits_retain(request.additional_information);
        let mut needed = AccessMask::empty();
        needed.set(
            AccessMask::ACCESS_SYSTEM_SECURITY,
            parts.contains(SecurityInformation::SACL),
        );
        needed.set(
            AccessMask::READ_CONTROL,
            !parts.difference(SecurityInformation::SACL).is_empty(),
        );
        if !open.access.contains(needed) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let buffer = security.get(&open.path).encode(parts);
        if buffer.len() <= request.output_buffer_length as usize {
            return Ok(Reply::ok(ResponseBody::QueryInfo(OutputBufferResponse { buffer })));
        }
        // Never a part of it: the client learns the size it takes, in an error context with 3.1.1.
        let mut error_data = Vec::new();
        if is_311 {
            error_data.extend_from_slice(&4u32.to_le_bytes());
            error_data.extend_from_slice(&0u32.to_le_bytes());
        }
        error_data.extend_from_slice(&u32::try_from(buffer.len()).unwrap_or(u32::MAX).to_le_bytes());
        Ok(Reply::with_status(
            NtStatus::BUFFER_TOO_SMALL,
            ResponseBody::Error(ErrorResponse {
                error_context_count: u8::from(is_311),
                error_data,
            }),
        ))
    }

    /// [MS-SMB2] 3.3.5.21.3.
    fn set_security(&mut self, session_id: u64, tree_id: u32, request: &SetInfoRequest) -> HandlerResult {
        let security = Arc::clone(&self.security);
        let changes = self.changes.clone();
        let oplocks = Arc::clone(&self.oplocks);
        let open = self.open(session_id, tree_id, request.file_id)?;
        let parts = SecurityInformation::from_bits_retain(request.additional_information);
        // Windows looks at the descriptor before the access.
        let descriptor = SecurityDescriptor::decode(&request.buffer)
            .and_then(|given| security.get(&open.path).with(parts, given))
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        let ownership = SecurityInformation::OWNER | SecurityInformation::GROUP | SecurityInformation::LABEL;
        let mut needed = AccessMask::empty();
        needed.set(
            AccessMask::ACCESS_SYSTEM_SECURITY,
            parts.contains(SecurityInformation::SACL),
        );
        needed.set(AccessMask::WRITE_DAC, parts.contains(SecurityInformation::DACL));
        needed.set(AccessMask::WRITE_OWNER, parts.intersects(ownership));
        if !open.access.contains(needed) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        security.set(&open.path, descriptor);
        let owner = Owner {
            connection: open.owner,
            file: request.file_id.volatile,
        };
        oplocks.break_parent(&open.path, oplocks.actor(&open.path, owner));
        changes.one(&open.path, FileAction::MODIFIED, CompletionFilter::SECURITY);
        Ok(Reply::ok(ResponseBody::SetInfo))
    }

    pub(crate) fn set_info(&mut self, session_id: u64, tree_id: u32, request: &SetInfoRequest) -> HandlerResult {
        let break_timeout = self.config.oplock_break_timeout;
        let share = self
            .tree(session_id, tree_id)?
            .share
            .clone()
            .ok_or(NtStatus::INVALID_HANDLE)?;
        if share.read_only {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if request.info_type == InfoType::SECURITY {
            return self.set_security(session_id, tree_id, request);
        }
        if request.info_type != InfoType::FILE {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        let class = FileInformationClass(request.file_info_class);
        let mut cursor = ReadCursor::new(&request.buffer);
        let changes = self.changes.clone();
        let oplocks = Arc::clone(&self.oplocks);
        let (durable, locks) = (Arc::clone(&self.durable), Arc::clone(&self.locks));
        {
            let open = self.open(session_id, tree_id, request.file_id)?;
            match class {
                FileInformationClass::BASIC => {
                    if !open.access.contains(AccessMask::FILE_WRITE_ATTRIBUTES) {
                        return Err(NtStatus::ACCESS_DENIED.into());
                    }
                    let info = FileBasicInformation::decode(&mut cursor).map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
                    let changed = set_basic(open, &info)?;
                    if changed.is_empty() {
                        return Ok(Reply::ok(ResponseBody::SetInfo));
                    }
                    let owner = Owner {
                        connection: open.owner,
                        file: request.file_id.volatile,
                    };
                    oplocks.break_parent(&open.path, oplocks.actor(&open.path, owner));
                    changes.one(&open.path, FileAction::MODIFIED, changed);
                    return Ok(Reply::ok(ResponseBody::SetInfo));
                }
                FileInformationClass::END_OF_FILE | FileInformationClass::ALLOCATION => {
                    let size = cursor.read_u64().map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
                    if !open.access.contains(AccessMask::FILE_WRITE_DATA) {
                        return Err(NtStatus::ACCESS_DENIED.into());
                    }
                    let file = open.file.as_mut().ok_or(NtStatus::INVALID_PARAMETER)?;
                    if past_the_largest_file(size, 0) {
                        return Err(NtStatus::INVALID_PARAMETER.into());
                    }
                    // An allocation smaller than the file truncates it ([MS-FSA] 2.1.5.15.1), at a cluster boundary.
                    let size = if class == FileInformationClass::ALLOCATION {
                        size.checked_next_multiple_of(CLUSTER_SIZE)
                            .ok_or(NtStatus::INVALID_PARAMETER)?
                    } else {
                        size
                    };
                    let current = file.metadata().map_err(|e| status_from_io(&e))?.len();
                    if class == FileInformationClass::END_OF_FILE || size < current {
                        file.set_len(size).map_err(|e| status_from_io(&e))?;
                        let owner = Owner {
                            connection: open.owner,
                            file: request.file_id.volatile,
                        };
                        oplocks.break_for_write(&open.path, owner);
                        oplocks.break_parent(&open.path, oplocks.actor(&open.path, owner));
                        close_lost_durable(&durable, &locks, &changes, &oplocks, &open.path);
                        changes.one(&open.path, FileAction::MODIFIED, CompletionFilter::SIZE);
                    }
                    return Ok(Reply::ok(ResponseBody::SetInfo));
                }
                FileInformationClass::DISPOSITION | FileInformationClass::DISPOSITION_EX => {
                    let delete = if class == FileInformationClass::DISPOSITION {
                        cursor.read_u8().map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)? != 0
                    } else {
                        cursor.read_u32().map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)? & 1 != 0
                    };
                    if !open.access.contains(AccessMask::DELETE) {
                        return Err(NtStatus::ACCESS_DENIED.into());
                    }
                    if delete && open.is_dir {
                        if open.relative.is_empty() {
                            return Err(NtStatus::ACCESS_DENIED.into());
                        }
                        let mut entries = fs::read_dir(&open.path).map_err(|e| status_from_io(&e))?;
                        if entries.next().is_some() {
                            return Err(NtStatus::DIRECTORY_NOT_EMPTY.into());
                        }
                    }
                    let read_only = !open.is_dir
                        && fs::metadata(&open.path).is_ok_and(|metadata| metadata.permissions().readonly());
                    if delete && read_only {
                        return Err(NtStatus::CANNOT_DELETE.into());
                    }
                    if delete {
                        // [MS-FSA] 2.1.4.12: the others may keep the file open only to use it again.
                        let owner = Owner {
                            connection: open.owner,
                            file: request.file_id.volatile,
                        };
                        if let Some(requester) = oplocks.requester(&open.path, owner) {
                            oplocks.break_handles(&open.path, requester, break_timeout);
                            close_lost_durable(&durable, &locks, &changes, &oplocks, &open.path);
                        }
                    }
                    open.delete_on_close = delete;
                    if oplocks.set_delete_pending(&open.path, delete) {
                        open.delete_on_close = false;
                    }
                    if delete && open.is_dir {
                        changes.marked_deleted(&open.path);
                    }
                    return Ok(Reply::ok(ResponseBody::SetInfo));
                }
                FileInformationClass::POSITION | FileInformationClass::MODE => {
                    return Ok(Reply::ok(ResponseBody::SetInfo));
                }
                FileInformationClass::RENAME => {}
                _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
            }
            if !open.access.contains(AccessMask::DELETE) {
                return Err(NtStatus::ACCESS_DENIED.into());
            }
        }

        // Rename.
        let info = FileRenameInformation::decode(&mut cursor).map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
        if info.root_directory != 0 {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let (target, target_relative) = sfs::resolve(&share.path, &info.file_name)?;
        if target_relative.is_empty() {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let (source, source_relative, owner) = {
            let open = self.open(session_id, tree_id, request.file_id)?;
            let owner = Owner {
                connection: open.owner,
                file: request.file_id.volatile,
            };
            (open.path.clone(), open.relative.clone(), owner)
        };
        if source_relative.is_empty() {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        // [MS-FSA] 2.1.5.15.12: its own name changes nothing.
        if source == target {
            return Ok(Reply::ok(ResponseBody::SetInfo));
        }
        let same_file = sfs::file_key(&source) == sfs::file_key(&target);
        // Handles kept only to be used again go ([MS-FSA] 2.1.4.12); nothing waits for them here.
        let requester = self.oplocks.requester(&source, owner);
        if !same_file && let Ok(existing) = fs::metadata(&target) {
            {
                if !info.replace_if_exists {
                    return Err(NtStatus::OBJECT_NAME_COLLISION.into());
                }
                if existing.permissions().readonly() {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
                if let Some(requester) = requester {
                    self.oplocks.break_handles(&target, requester, break_timeout);
                    self.close_lost_durable(&target);
                }
                // [MS-FSA] 2.1.5.15.11: nor does a file that is open go.
                if existing.is_dir() || self.oplocks.is_open(&target) {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
            }
        }
        if !target.parent().is_some_and(|p| p.is_dir()) {
            return Err(NtStatus::OBJECT_PATH_NOT_FOUND.into());
        }
        if let Some(requester) = requester {
            self.oplocks.break_handles(&source, requester, break_timeout);
            self.close_lost_durable(&source);
        }
        let replaced = (!same_file).then(|| sfs::name_on_disk(&target)).flatten();
        let is_dir = fs::metadata(&source).is_ok_and(|metadata| metadata.is_dir());
        let actor = self.oplocks.actor(&source, owner);
        fs::rename(&source, &target).map_err(|e| status_from_io(&e))?;
        self.oplocks.break_parent(&source, actor);
        self.oplocks.break_parent(&target, actor);
        // [MS-FSA] 2.1.5.15.12: a move to another directory is no rename to those who watch either.
        let moved = source.parent().map(sfs::file_key) != target.parent().map(sfs::file_key);
        let (left, came) = if moved {
            (FileAction::REMOVED, FileAction::ADDED)
        } else {
            (FileAction::RENAMED_OLD_NAME, FileAction::RENAMED_NEW_NAME)
        };
        match replaced {
            // The replaced file becomes the source, which goes.
            Some(old) if old == target => {
                self.changes.one(&source, FileAction::REMOVED, name_filter(is_dir));
                let everything = CompletionFilter::ATTRIBUTES
                    | CompletionFilter::SIZE
                    | CompletionFilter::LAST_WRITE
                    | CompletionFilter::LAST_ACCESS
                    | CompletionFilter::CREATION
                    | CompletionFilter::SECURITY
                    | CompletionFilter::EA;
                self.changes.one(&target, FileAction::MODIFIED, everything);
            }
            replaced => {
                if let Some(old) = replaced {
                    self.changes.one(&old, FileAction::REMOVED, name_filter(false));
                }
                self.changes.send(
                    name_filter(is_dir),
                    vec![(source.clone(), left), (target.clone(), came)],
                );
            }
        }

        let renamed = self.changes.seq();
        // The opens under the old path, of every session, follow the rename.
        self.locks.renamed(&source, &target);
        self.security.renamed(&source, &target);
        self.oplocks.renamed(&source, &target);
        for session in self.sessions.values_mut() {
            for open in session.opens.values_mut() {
                let Some(path) = sfs::renamed_path(&open.path, &source, &target) else {
                    continue;
                };
                let root = session.trees.get(&open.tree_id).and_then(|t| t.share.as_ref());
                if let Some(relative) = root.and_then(|share| sfs::relative_to(&share.path, &path)) {
                    open.relative = relative;
                }
                if let Some(watch) = open.watch.as_mut() {
                    watch.moved(path.clone(), renamed);
                }
                open.path = path;
            }
        }
        let config = Arc::clone(&self.config);
        self.durable.renamed(&source, &target, |share, path| {
            let share = config.shares.iter().find(|s| s.name.eq_ignore_ascii_case(share))?;
            sfs::relative_to(&share.path, path)
        });
        Ok(Reply::ok(ResponseBody::SetInfo))
    }
}

/// Whether a range goes beyond what a file can hold: offsets are signed ([MS-FSA] 2.1.5.3, 2.1.5.4).
/// The key that names an open as the source of a copy.
fn resume_key(id: FileId) -> ResumeKey {
    let mut key = ResumeKey::default();
    key[..8].copy_from_slice(&id.persistent.to_le_bytes());
    key[8..16].copy_from_slice(&id.volatile.to_le_bytes());
    key
}

fn ioctl_reply(status: NtStatus, request: &IoctlRequest, output: Vec<u8>) -> Reply {
    Reply::with_status(
        status,
        ResponseBody::Ioctl(IoctlResponse {
            ctl_code: request.ctl_code,
            file_id: request.file_id,
            input: Vec::new(),
            output,
        }),
    )
}

/// One of the two files of a copy.
struct CopySide {
    file: fs::File,
    path: std::path::PathBuf,
    owner: Owner,
}

impl CopySide {
    fn new(open: &Open, id: FileId) -> Result<Self, NtStatus> {
        let file = open.file.as_ref().ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        Ok(Self {
            file: file.try_clone().map_err(|e| status_from_io(&e))?,
            path: open.path.clone(),
            owner: Owner {
                connection: open.owner,
                file: id.volatile,
            },
        })
    }
}

fn copy_chunk(locks: &LockTable, from: &mut CopySide, to: &mut CopySide, chunk: &CopyChunk) -> Result<(), NtStatus> {
    let io = |e: io::Error| status_from_io(&e);
    let length = u64::from(chunk.length);
    let size = from.file.metadata().map_err(io)?.len();
    if chunk.source_offset.checked_add(length).is_none_or(|end| end > size) {
        return Err(NtStatus::INVALID_VIEW_SIZE);
    }
    let target_offset = if chunk.target_offset == u64::MAX {
        to.file.metadata().map_err(io)?.len()
    } else {
        chunk.target_offset
    };
    if past_the_largest_file(target_offset, length) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if locks.conflicts(&from.path, from.owner, chunk.source_offset, length, false)
        || locks.conflicts(&to.path, to.owner, target_offset, length, true)
    {
        return Err(NtStatus::FILE_LOCK_CONFLICT);
    }
    let mut data = vec![0u8; chunk.length as usize];
    from.file.seek(SeekFrom::Start(chunk.source_offset)).map_err(io)?;
    from.file.read_exact(&mut data).map_err(io)?;
    to.file.seek(SeekFrom::Start(target_offset)).map_err(io)?;
    to.file.write_all(&data).map_err(io)
}

fn past_the_largest_file(offset: u64, length: u64) -> bool {
    offset.checked_add(length).is_none_or(|end| i64::try_from(end).is_err())
}

fn finish_query(mut buffer: Vec<u8>, variable: bool, max: u32, minimum: usize) -> HandlerResult {
    let max = max as usize;
    if buffer.len() <= max {
        return Ok(Reply::ok(ResponseBody::QueryInfo(OutputBufferResponse { buffer })));
    }
    if !variable || max < minimum {
        return Err(NtStatus::INFO_LENGTH_MISMATCH.into());
    }
    buffer.truncate(max);
    Ok(Reply::with_status(
        NtStatus::BUFFER_OVERFLOW,
        ResponseBody::QueryInfo(OutputBufferResponse { buffer }),
    ))
}

fn list_directory(open: &Open, pattern: &str) -> Result<Vec<DirectoryEntry>, Fail> {
    let metadata = fs::metadata(&open.path).map_err(|e| status_from_io(&e))?;
    let own = Attributes::from_metadata(&metadata, &open.relative);
    let mut entries = Vec::new();
    for dot in [".", ".."] {
        if sfs::matches_pattern(pattern, dot) {
            entries.push(own.directory_entry(dot.to_owned()));
        }
    }
    let mut children = Vec::new();
    for entry in fs::read_dir(&open.path).map_err(|e| status_from_io(&e))? {
        let entry = entry.map_err(|e| status_from_io(&e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !sfs::matches_pattern(pattern, &name) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else { continue };
        let relative = if open.relative.is_empty() {
            name.clone()
        } else {
            format!("{}\\{name}", open.relative)
        };
        children.push(Attributes::from_metadata(&metadata, &relative).directory_entry(name));
    }
    children.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    entries.extend(children);
    Ok(entries)
}

/// Changes the attributes and times of a file or directory ([MS-FSA] 2.1.5.15.2); returns what changed.
fn set_basic(open: &Open, info: &FileBasicInformation) -> Result<CompletionFilter, Fail> {
    // Zero leaves a time as it is; -1 and -2 stop and resume its automatic updates, which is not emulated.
    let time = |time: FileTime| match time.0.cast_signed() {
        -2..=0 => Ok(None),
        ..-2 => Err(Fail::from(NtStatus::INVALID_PARAMETER)),
        _ => time
            .to_system_time()
            .map(Some)
            .ok_or_else(|| NtStatus::INVALID_PARAMETER.into()),
    };
    let created = time(info.creation_time)?;
    let accessed = time(info.last_access_time)?;
    let modified = time(info.last_write_time)?;
    time(info.change_time)?;
    let wrong = if open.is_dir {
        FileAttributes::TEMPORARY
    } else {
        FileAttributes::DIRECTORY
    };
    if info.file_attributes.contains(wrong) {
        return Err(NtStatus::INVALID_PARAMETER.into());
    }

    let mut changed = CompletionFilter::empty();
    let mut times = fs::FileTimes::new();
    if let Some(time) = accessed {
        times = times.set_accessed(time);
        changed |= CompletionFilter::LAST_ACCESS;
    }
    if let Some(time) = modified {
        times = times.set_modified(time);
        changed |= CompletionFilter::LAST_WRITE;
    }
    // Only Windows lets the creation time be changed.
    if let Some(_time) = created {
        #[cfg(windows)]
        {
            times = std::os::windows::fs::FileTimesExt::set_created(times, _time);
            changed |= CompletionFilter::CREATION;
        }
    }
    if !changed.is_empty() {
        let file = sfs::open_for_attributes(&open.path).map_err(|e| status_from_io(&e))?;
        file.set_times(times).map_err(|e| status_from_io(&e))?;
    }
    // Zero leaves the attributes as they are.
    if !info.file_attributes.is_empty() && !open.is_dir {
        let read_only = info.file_attributes.contains(FileAttributes::READONLY);
        let metadata = fs::metadata(&open.path).map_err(|e| status_from_io(&e))?;
        if metadata.permissions().readonly() != read_only {
            sfs::set_read_only(&open.path, &metadata, read_only).map_err(|e| status_from_io(&e))?;
            changed |= CompletionFilter::ATTRIBUTES;
        }
    }
    Ok(changed)
}

/// Releases an open, deleting the file when it was marked for deletion.
/// What tells the users of a server apart: accounts of two domains may have the same name.
fn identity(domain: Option<&str>, user: String) -> String {
    match domain {
        Some(domain) => format!("{domain}\\{user}"),
        None => user,
    }
}

/// DFS name normalization ([MS-DFSC] 3.2.4.1): drops the `server\share` prefix of a DFS operation, and
/// fails paths that a link covers with `STATUS_PATH_NOT_COVERED`.
fn dfs_normalize(share: &Share, name: &str, dfs_operation: bool) -> Result<String, Fail> {
    let mut components: Vec<&str> = name.split('\\').filter(|c| !c.is_empty()).collect();
    if dfs_operation && components.len() >= 2 && components[1].eq_ignore_ascii_case(&share.name) {
        components.drain(..2);
    }
    if share.find_link(&components).is_some() {
        return Err(NtStatus::PATH_NOT_COVERED.into());
    }
    Ok(components.join("\\"))
}

/// Closes the disconnected durable opens of `path` that a break left without what keeps them durable
/// ([MS-SMB2] 3.3.4.6).
pub(crate) fn close_lost_durable(
    durable: &DurableTable,
    locks: &LockTable,
    changes: &ChangeHub,
    oplocks: &OplockTable,
    path: &Path,
) {
    let key = sfs::file_key(path);
    for parked in durable.take_where(|p| {
        sfs::file_key(&p.open.path) == key && !p.info.persistent && !oplocks.durable_qualifies(path, p.owner)
    }) {
        debug!(path = %path.display(), "durable open lost its caching");
        finish_open(locks, changes, oplocks, parked.owner.file, parked.open);
    }
}

/// Sessions a connection may be setting up at the same time: they cost memory before anybody authenticated.
const MAX_AUTHENTICATING: usize = 64;

/// The longest a version 2 durable handle waits for its client ([MS-SMB2] 3.3.5.9.10).
const MAX_DURABLE_TIMEOUT: Duration = Duration::from_secs(300);

/// The durable handle part of a CREATE.
enum DurableRequest {
    None,
    V1,
    V2(DurableRequestV2),
    /// Reclaims the open with this `FileId`; a version 2 reconnection names its `CreateGuid`.
    Reconnect {
        file_id: FileId,
        create_guid: Option<[u8; 16]>,
    },
}

/// Releases the locks of an open, closes it and deletes the file when asked to.
pub(crate) fn finish_open(locks: &LockTable, changes: &ChangeHub, oplocks: &OplockTable, id: u64, open: Open) {
    locks.release(open.owner, Some(id));
    let owner = Owner {
        connection: open.owner,
        file: id,
    };
    let actor = oplocks.actor(&open.path, owner);
    let delete = oplocks.close(&open.path, owner, open.delete_on_close);
    let Open { path, file, is_dir, .. } = open;
    drop(file);
    if delete {
        let result = if is_dir {
            fs::remove_dir(&path)
        } else {
            fs::remove_file(&path)
        };
        match result {
            Ok(()) => {
                oplocks.break_parent(&path, actor);
                changes.one(&path, FileAction::REMOVED, name_filter(is_dir));
            }
            Err(error) => debug!(%error, path = %path.display(), "delete on close failed"),
        }
    }
}

/// `FILE_NAME` or `DIR_NAME`.
fn name_filter(is_dir: bool) -> CompletionFilter {
    if is_dir {
        CompletionFilter::DIR_NAME
    } else {
        CompletionFilter::FILE_NAME
    }
}

/// Takes the buffered changes of a watch as a CHANGE_NOTIFY response: `STATUS_NOTIFY_ENUM_DIR` when changes
/// were lost or do not fit in `output_buffer_length`.
pub(crate) fn notify_response(watch: &mut Watch, output_buffer_length: u32) -> (NtStatus, ResponseBody) {
    let overflow = std::mem::take(&mut watch.overflow);
    let entries = std::mem::take(&mut watch.buffered);
    let buffer = if overflow {
        None
    } else {
        FileNotifyInformation::encode_list(&entries)
            .ok()
            .filter(|b| b.len() <= output_buffer_length as usize)
    };
    match buffer {
        Some(buffer) => (
            NtStatus::SUCCESS,
            ResponseBody::ChangeNotify(OutputBufferResponse { buffer }),
        ),
        None => (
            NtStatus::NOTIFY_ENUM_DIR,
            ResponseBody::ChangeNotify(OutputBufferResponse::default()),
        ),
    }
}

/// The response to a READ on a pipe: `STATUS_BUFFER_OVERFLOW` when the message has more.
/// The response to an `FSCTL_PIPE_TRANSCEIVE` carrying `output`.
pub(crate) fn transceive_response(
    ctl_code: u32,
    file_id: FileId,
    output: Vec<u8>,
    more: bool,
) -> (NtStatus, ResponseBody) {
    let status = if more {
        NtStatus::BUFFER_OVERFLOW
    } else {
        NtStatus::SUCCESS
    };
    (
        status,
        ResponseBody::Ioctl(IoctlResponse {
            ctl_code,
            file_id,
            input: Vec::new(),
            output,
        }),
    )
}

pub(crate) fn pipe_read_response(data: Vec<u8>, more: bool) -> (NtStatus, ResponseBody) {
    let status = if more {
        NtStatus::BUFFER_OVERFLOW
    } else {
        NtStatus::SUCCESS
    };
    (
        status,
        ResponseBody::Read(ReadResponse {
            data_remaining: 0,
            data,
        }),
    )
}
