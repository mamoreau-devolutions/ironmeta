//! The server: accepts connections and answers each one's requests in order.

mod adws;

use std::io;
use std::sync::{Arc, PoisonError, RwLock};

use ironldap_pdu::ad::{
    Asq, AsqResponse, DirSyncExRequest, DirSyncFlags, DirSyncRequest, DirSyncRequestValue, DirSyncResponse,
    ExpectedEntryCount, ExtendedDn, ExtendedDnFormat, GetStats, GetStatsFlags, GetStatsResponse, LDAP_SERVER_ASQ_OID,
    LDAP_SERVER_BYPASS_QUOTA_OID, LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID, LDAP_SERVER_DIRSYNC_EX_OID,
    LDAP_SERVER_DIRSYNC_OID, LDAP_SERVER_DN_INPUT_OID, LDAP_SERVER_DOMAIN_SCOPE_OID,
    LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID, LDAP_SERVER_EXTENDED_DN_OID, LDAP_SERVER_FORCE_UPDATE_OID,
    LDAP_SERVER_GET_STATS_OID, LDAP_SERVER_LAZY_COMMIT_OID, LDAP_SERVER_LINK_TTL_OID, LDAP_SERVER_NOTIFICATION_OID,
    LDAP_SERVER_PERMISSIVE_MODIFY_OID, LDAP_SERVER_POLICY_HINTS_DEPRECATED_OID, LDAP_SERVER_POLICY_HINTS_OID,
    LDAP_SERVER_QUOTA_CONTROL_OID, LDAP_SERVER_RANGE_OPTION_OID, LDAP_SERVER_RANGE_RETRIEVAL_NOERR_OID,
    LDAP_SERVER_SD_FLAGS_OID, LDAP_SERVER_SEARCH_HINTS_OID, LDAP_SERVER_SEARCH_OPTIONS_OID,
    LDAP_SERVER_SET_CORRELATION_ID_OID, LDAP_SERVER_SET_OWNER_OID, LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID,
    LDAP_SERVER_SHOW_DELETED_OID, LDAP_SERVER_SHOW_RECYCLED_OID, LDAP_SERVER_THREAD_TRACE_OVERRIDE_OID,
    LDAP_SERVER_TREE_DELETE_EX_OID, LDAP_SERVER_TREE_DELETE_OID, LDAP_SERVER_UPDATE_STATS_OID,
    LDAP_SERVER_VERIFY_NAME_OID, NetlogonResponse, PolicyHints, PolicyHintsDeprecated, Quota, SdFlags, SearchOptions,
    SearchOptionsFlags, SetOwner, Stat, StatName, StatValue, TreeDeleteEx, UNICODE_PWD, UpdateStat,
    UpdateStatsResponse, VerifyName, decode_unicode_pwd, extended_dn, filter_security_descriptor,
    security_descriptor_with_owner, sid_from_string,
};
use ironldap_pdu::controls::{
    MANAGE_DSA_IT_OID, PAGED_RESULTS_OID, PagedResults, SORT_REQUEST_OID, SortRequest, SortResponse, VLV_REQUEST_OID,
    VlvRequest, VlvResponse, VlvTarget,
};
use ironldap_pdu::extended::{
    BatchResponse, LDAP_SERVER_BATCH_REQUEST_OID, LDAP_SERVER_FAST_BIND_OID, LDAP_TTL_REFRESH_OID,
    NOTICE_OF_DISCONNECTION_OID, START_TLS_OID, TtlRefreshResponse, WHO_AM_I_OID, decode_batch_request,
    decode_ttl_refresh_request,
};
use ironldap_pdu::{
    Authentication, BindRequest, BindResponse, Change, Control, ExtendedRequest, ExtendedResponse, Filter, LdapMessage,
    LdapResult, ModifyOperation, PartialAttribute, ProtocolOp, ResultCode, SearchRequest, SearchResultEntry,
    SearchResultReference, SearchScope, ValueRange, decode_exact, encode_sicily_response, encode_vec, find_control,
    message_len,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::directory::{Directory, Entry, LINKED_ATTRIBUTES, TIME_TO_DIE_ATTRIBUTE, entry_ttl};
use crate::{dn, last_writes, matching};
use ironldap_connector::ReceiveBuffer;
use ironldap_connector::acceptor::{
    Acceptor, AuthPackage, AuthStep, ChannelBindingCheck, KerberosService, NtlmUser, authenticate_user,
};

/// The attribute that holds a user's password, for simple and NTLM binds; never returned by searches.
pub const PASSWORD_ATTRIBUTE: &str = "userPassword";
/// The attribute a DirSync result always carries, when the entry has it.
const GUID_ATTRIBUTE: &str = "objectGUID";
/// The attribute that holds a user's account name, for NTLM binds.
pub const ACCOUNT_ATTRIBUTE: &str = "sAMAccountName";
/// The attribute that holds a user's TLS client certificates (DER), for `EXTERNAL` binds.
pub const CERTIFICATE_ATTRIBUTE: &str = "userCertificate";
/// The SASL mechanism of NTLM through SPNEGO.
const GSS_SPNEGO: &str = "GSS-SPNEGO";
const GSSAPI: &str = "GSSAPI";
/// The SASL mechanism of the TLS client certificate.
const EXTERNAL: &str = "EXTERNAL";

/// How the server behaves.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// The most values of one attribute a search returns before it switches to ranged retrieval ([MS-ADTS]
    /// 3.1.1.3.1.3.3); `MaxValRange`, 1500 in Active Directory.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub max_value_range: u32,
    /// The most entries a search returns (`MaxPageSize` for paged searches).
    pub size_limit: u32,
    /// Whether an anonymous client may search; writes always need a bind.
    pub anonymous_search: bool,
    /// The NetBIOS names NTLM uses in its challenge: the server's and the domain's.
    pub computer_name: String,
    pub netbios_domain: String,
    /// A Kerberos service whose tickets `GSS-SPNEGO` binds accept, next to NTLM; `None` for NTLM only. The client is the
    /// entry with the account name of its ticket, which must be of the service's realm: the user of that name in a trusted
    /// realm is someone else.
    pub kerberos: Option<KerberosService>,
    /// The password history (`pwdHistoryLength`), counting the current password: a user's change to one of
    /// these passwords fails, and so does an administrator's reset with `LDAP_SERVER_POLICY_HINTS_OID`. 0, the
    /// default, keeps none.
    pub password_history: usize,
    /// The global catalogs an add or modify may name in `LDAP_SERVER_VERIFY_NAME_OID` (DNS names, case
    /// ignored); naming any other fails the operation with `unavailable`, as Active Directory does with a GC it
    /// cannot reach.
    pub global_catalogs: Vec<String>,
    /// The DC's `invocationId`, which `LDAP_SERVER_UPDATE_STATS_OID` returns (in little-endian GUID order).
    pub invocation_id: [u8; 16],
    /// The largest request, in bytes, of a bound client (`MaxReceiveBuffer`, [MS-ADTS] 3.1.1.3.4.6): a larger
    /// one drops the connection, as does a SASL buffer that large.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub max_receive_buffer: usize,
    /// The largest request, in bytes, before a bind (`MaxPreAuthReceiveBuffer`).
    pub max_pre_auth_receive_buffer: usize,
    /// The most change notification searches a connection may have running (`MaxNotificationPerConn`): the next
    /// one ends at once with `adminLimitExceeded`.
    pub max_notifications_per_connection: usize,
    /// The most messages a batch request returns (`MaxBatchReturnMessages`): one that would return more fails as
    /// a whole with `sizeLimitExceeded`, and its changes are rolled back.
    pub max_batch_return_messages: usize,
    /// The check of the channel binding of NTLM and Kerberos binds on TLS to the server's certificate
    /// (`LdapEnforceChannelBinding`): a wrong binding fails the bind with `invalidCredentials` (data `80090346`),
    /// a missing one only with [`ChannelBindingCheck::Always`]. `WhenSupported` by default.
    pub channel_binding: ChannelBindingCheck,
    /// What the server answers to LDAP pings, as a domain controller of
    /// [`dns_domain_name`](NetlogonResponse::dns_domain_name); the rootDSE has the name of the controller. `None`,
    /// the default, for a server that is no domain controller.
    pub netlogon: Option<NetlogonResponse>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_value_range: 1500,
            size_limit: 1000,
            anonymous_search: true,
            computer_name: String::from("DC"),
            netbios_domain: String::from("EXAMPLE"),
            kerberos: None,
            password_history: 0,
            global_catalogs: vec![String::from("dc.example.com")],
            invocation_id: *b"IronLDAP-invocat",
            max_receive_buffer: 10_485_760,
            max_pre_auth_receive_buffer: 262_144,
            max_notifications_per_connection: 5,
            max_batch_return_messages: 1100,
            channel_binding: ChannelBindingCheck::WhenSupported,
            netlogon: None,
        }
    }
}

/// The byte stream of a connection: TCP, or TLS over it.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

/// An in-memory LDAP server.
#[derive(Clone)]
pub struct Server {
    directory: Arc<RwLock<Directory>>,
    config: Arc<ServerConfig>,
    tls: Option<TlsAcceptor>,
    /// The `tls-server-end-point` channel binding data of the server's certificate.
    tls_binding: Option<Vec<u8>>,
    /// Signals every change of the directory, to the connections that watch for changes.
    changes: broadcast::Sender<()>,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Server")
            .field("config", &self.config)
            .field("tls", &self.tls.is_some())
            .finish_non_exhaustive()
    }
}

impl Server {
    pub fn new(directory: Directory, config: ServerConfig) -> Self {
        Self {
            directory: Arc::new(RwLock::new(directory)),
            config: Arc::new(config),
            tls: None,
            tls_binding: None,
            changes: broadcast::channel(16).0,
        }
    }

    /// Enables TLS, for [`Server::listen_ldaps`] and StartTLS: `certificates` is the DER chain, the server's
    /// certificate first, and `private_key` its PKCS#8 DER key. With `client_ca` (DER), the server asks for a
    /// client certificate issued by that CA, for SASL `EXTERNAL` binds; clients without one are still served.
    pub fn with_tls(
        mut self,
        certificates: Vec<Vec<u8>>,
        private_key: Vec<u8>,
        client_ca: Option<Vec<u8>>,
    ) -> io::Result<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        self.tls_binding = certificates
            .first()
            .map(|leaf| ironldap_connector::tls_server_end_point(&certificate_hash(leaf)));
        let certificates = certificates.into_iter().map(CertificateDer::from).collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(private_key));
        let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(invalid_data)?;
        let builder = match client_ca {
            Some(ca) => {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(CertificateDer::from(ca)).map_err(invalid_data)?;
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                    .allow_unauthenticated()
                    .build()
                    .map_err(invalid_data)?;
                builder.with_client_cert_verifier(verifier)
            }
            None => builder.with_no_client_auth(),
        };
        let config = builder.with_single_cert(certificates, key).map_err(invalid_data)?;
        self.tls = Some(TlsAcceptor::from(Arc::new(config)));
        Ok(self)
    }

    /// Accepts LDAPS connections (TLS from the first byte) until the listener fails; needs
    /// [`Server::with_tls`].
    pub async fn listen_ldaps(&self, listener: TcpListener) -> io::Result<()> {
        if self.tls.is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "TLS is not configured"));
        }
        loop {
            let (stream, peer) = accept(&listener).await?;
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(error) = server.serve_ldaps(stream).await {
                    tracing::debug!(%peer, %error, "connection ended");
                }
            });
        }
    }

    /// Serves one LDAPS connection; needs [`Server::with_tls`].
    pub async fn serve_ldaps<S>(&self, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(acceptor) = &self.tls else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "TLS is not configured"));
        };
        let stream = acceptor.accept(stream).await?;
        let certificate = client_certificate(&stream);
        self.serve_tls(Box::new(stream), Some(certificate)).await
    }

    /// Runs `f` on the directory, to look at it or change it from outside LDAP.
    pub fn with_directory<T>(&self, f: impl FnOnce(&mut Directory) -> T) -> T {
        f(&mut self.directory.write().unwrap_or_else(PoisonError::into_inner))
    }

    /// Accepts connections until the listener fails, each served by its own task.
    pub async fn listen(&self, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, peer) = accept(&listener).await?;
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(error) = server.serve(stream).await {
                    tracing::debug!(%peer, %error, "connection ended");
                }
            });
        }
    }

    /// Serves one connection until the client unbinds or closes it.
    pub async fn serve<S>(&self, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_tls(Box::new(stream), None).await
    }

    /// Serves a connection, then ends it once the client has the answers; `tls` is `Some` on a TLS connection, with the client's certificate, if any.
    async fn serve_tls(&self, stream: Box<dyn Stream>, tls: Option<Option<Vec<u8>>>) -> io::Result<()> {
        let mut stream = Some(stream);
        let result = self.run(&mut stream, tls).await;
        let is_over = match &result {
            Ok(()) => true,
            Err(error) => error.kind() == io::ErrorKind::InvalidData,
        };
        if is_over && let Some(stream) = &mut stream {
            last_writes::close(stream, &[]).await;
        }
        result
    }

    /// Serves the connection in `slot`, and leaves it there unless StartTLS failed.
    async fn run(&self, slot: &mut Option<Box<dyn Stream>>, tls: Option<Option<Vec<u8>>>) -> io::Result<()> {
        let mut connection = Connection::new(self);
        connection.tls = tls.is_some();
        connection.client_certificate = tls.flatten();
        let mut changes = self.changes.subscribe();
        // Bytes as received, and LDAP messages once a security layer has unwrapped them.
        let mut raw = Vec::new();
        let mut plain = ReceiveBuffer::default();
        while let Some(stream) = slot.as_mut() {
            connection.unwrap_layer(&mut raw, &mut plain)?;
            // Active Directory drops a connection whose request is larger than it accepts, or unreadable, without
            // an answer.
            let len = match message_len(&plain) {
                Ok(len) if len > connection.max_receive() => {
                    return Err(invalid_data(format!("a request of {len} bytes")));
                }
                Err(error) if !error.is_incomplete() => return Err(invalid_data(error)),
                Ok(len) if plain.len() >= len => len,
                _ => {
                    // While change notifications are in progress, a change of the directory wakes the
                    // connection too (reading is cancel safe: nothing is lost when the change comes first).
                    tokio::select! {
                        read = stream.read_buf(&mut raw) => {
                            if read? == 0 {
                                return Ok(());
                            }
                        }
                        _ = changes.recv(), if !connection.watches.is_empty() => {
                            for message in connection.notifications() {
                                connection.send(stream, &message).await?;
                            }
                        }
                    }
                    continue;
                }
            };
            let message: LdapMessage = match decode_exact(&plain[..len]) {
                Ok(message) => message,
                Err(error) => {
                    let notice = ExtendedResponse {
                        result: LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                        response_name: Some(NOTICE_OF_DISCONNECTION_OID.to_owned()),
                        response_value: None,
                    };
                    let notice = LdapMessage::new(0, ProtocolOp::ExtendedResponse(notice));
                    connection.send(stream, &notice).await?;
                    return Ok(());
                }
            };
            plain.consume(len);
            if matches!(message.protocol_op, ProtocolOp::UnbindRequest) {
                return Ok(());
            }
            for response in connection.handle(message) {
                connection.send(stream, &response).await?;
            }
            if let Some(bytes) = connection.raw_reply.take() {
                connection.send_bytes(stream, bytes).await?;
            }
            if connection.start_tls {
                connection.start_tls = false;
                let Some(acceptor) = self.tls.as_ref() else {
                    return Err(io::Error::other("StartTLS without TLS"));
                };
                if !raw.is_empty() || !plain.is_empty() {
                    return Err(invalid_data("data after the StartTLS request"));
                }
                let Some(stream) = slot.take() else {
                    break;
                };
                let tls = acceptor.accept(stream).await?;
                connection.client_certificate = client_certificate(&tls);
                *slot = Some(Box::new(tls));
                connection.tls = true;
            }
            // A bind changes the security layer after its response.
            if let Some(layer) = connection.next_layer.take() {
                connection.layer = layer;
                // A client that asked for a layer sends nothing in clear from here on (on TLS there is none).
                let protected = !connection.tls && connection.layer.as_ref().is_some_and(Acceptor::is_protected);
                if protected && !plain.is_empty() {
                    return Err(invalid_data("a message in clear after a bind with a security layer"));
                }
                connection.sealed = protected.then_some(true);
            }
        }
        Ok(())
    }

    fn read<T>(&self, f: impl FnOnce(&Directory) -> T) -> T {
        f(&self.directory.read().unwrap_or_else(PoisonError::into_inner))
    }
}

/// The length of a paged results cookie: the offset of the next page, then the fingerprint of the search.
const PAGED_COOKIE_LEN: usize = 12;

/// What a paged results cookie ties it to: the base, scope, filter and attributes of the search (FNV-1a).
fn paged_fingerprint(request: &SearchRequest) -> [u8; 8] {
    let attributes: Vec<String> = request.attributes.iter().map(|a| a.to_ascii_lowercase()).collect();
    let text = format!(
        "{}|{:?}|{:?}|{attributes:?}",
        request.base_object.to_ascii_lowercase(),
        request.scope,
        request.filter
    );
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    hash.to_be_bytes()
}

fn invalid_data(error: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

struct Connection<'a> {
    server: &'a Server,
    /// Whether the connection runs TLS.
    tls: bool,
    /// Whether to start TLS once the responses are sent.
    start_tls: bool,
    /// Fast concurrent bind mode (`LDAP_SERVER_FAST_BIND_OID`): binds only check simple credentials, and the
    /// connection stays anonymous.
    fast_bind: bool,
    /// The certificate the client authenticated with in the TLS handshake (DER).
    client_certificate: Option<Vec<u8>>,
    /// The DN of the bound user; `None` when anonymous.
    bound: Option<String>,
    /// The security context of a bind in progress, with its mechanism: a step of another mechanism starts over.
    negotiation: Option<(Mechanism, Acceptor)>,
    /// The security context of the SASL security layer.
    layer: Option<Acceptor>,
    /// Whether the client wraps its messages in the layer: known from its first bytes after the bind (a SASL
    /// buffer starts with its length, an LDAP message with `0x30`), since a `GSS-SPNEGO` client chooses.
    sealed: Option<bool>,
    /// The layer to use once the responses of the current request are sent.
    next_layer: Option<Option<Acceptor>>,
    /// An encoded response that [`LdapMessage`] cannot express (a Sicily challenge).
    raw_reply: Option<Vec<u8>>,
    /// The change notification searches in progress (`LDAP_SERVER_NOTIFICATION_OID`).
    watches: Vec<Watch>,
}

/// A change notification search: the entries in its scope that change after `seen` go to the client.
struct Watch {
    id: u32,
    request: SearchRequest,
    /// The normalized base.
    base: String,
    /// The highest USN already reported.
    seen: u64,
}

fn reply(id: u32, op: ProtocolOp) -> Vec<LdapMessage> {
    vec![LdapMessage::new(id, op)]
}

fn outcome(result: Result<(), LdapResult>) -> LdapResult {
    result.err().unwrap_or_else(LdapResult::success)
}

impl<'a> Connection<'a> {
    fn new(server: &'a Server) -> Self {
        Self {
            tls: false,
            client_certificate: None,
            start_tls: false,
            fast_bind: false,
            server,
            bound: None,
            negotiation: None,
            layer: None,
            sealed: None,
            next_layer: None,
            raw_reply: None,
            watches: Vec::new(),
        }
    }
}

impl Connection<'_> {
    /// The largest request the client may send now: more once it is bound.
    fn max_receive(&self) -> usize {
        let config = &self.server.config;
        if self.bound.is_some() {
            config.max_receive_buffer
        } else {
            config.max_pre_auth_receive_buffer
        }
    }

    /// Moves the LDAP bytes of `raw` to `plain`, unwrapping complete SASL buffers when the layer is in use.
    fn unwrap_layer(&mut self, raw: &mut Vec<u8>, plain: &mut ReceiveBuffer) -> io::Result<()> {
        let max = self.max_receive();
        let Some(layer) = self.layer.as_mut() else {
            plain.tail().append(raw);
            return Ok(());
        };
        if self.sealed.is_none()
            && let Some(&first) = raw.first()
        {
            self.sealed = Some(first != 0x30);
        }
        if self.sealed != Some(true) {
            plain.tail().append(raw);
            return Ok(());
        }
        while let Some(header) = raw.get(..4) {
            let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
            let len = usize::try_from(len).map_err(invalid_data)?;
            if len > max {
                return Err(invalid_data(format!("a SASL buffer of {len} bytes")));
            }
            let Some(token) = raw.get(4..4 + len) else {
                break;
            };
            plain.tail().extend(layer.unseal(token).map_err(invalid_data)?);
            raw.drain(..4 + len);
        }
        Ok(())
    }

    async fn send<S: AsyncWrite + Unpin + ?Sized>(&mut self, stream: &mut S, message: &LdapMessage) -> io::Result<()> {
        let bytes = encode_vec(message).map_err(invalid_data)?;
        self.send_bytes(stream, bytes).await
    }

    async fn send_bytes<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        stream: &mut S,
        mut bytes: Vec<u8>,
    ) -> io::Result<()> {
        if self.sealed == Some(true)
            && let Some(layer) = self.layer.as_mut()
        {
            bytes = layer.wrap(&bytes).map_err(invalid_data)?;
        }
        stream.write_all(&bytes).await?;
        stream.flush().await
    }

    /// Answers a message, with the response controls that report on the operation: `LDAP_SERVER_GET_STATS_OID`
    /// on a search, `LDAP_SERVER_UPDATE_STATS_OID` on anything; and the quota a search of `CN=NTDS Quotas` asks
    /// for.
    fn handle(&mut self, message: LdapMessage) -> Vec<LdapMessage> {
        let id = message.message_id;
        let search = match &message.protocol_op {
            ProtocolOp::SearchRequest(request) => Some(request.clone()),
            _ => None,
        };
        let get_stats = search
            .as_ref()
            .and_then(|_| find_control::<GetStats>(&message.controls).ok().flatten());
        let quota = search
            .as_ref()
            .and_then(|_| find_control::<Quota>(&message.controls).ok().flatten());
        let update_stats = message
            .controls
            .iter()
            .any(|c| c.control_type == LDAP_SERVER_UPDATE_STATS_OID);
        let usn = self.server.read(Directory::highest_usn);
        let started = std::time::Instant::now();
        let mut messages = self.handle_operation(message);
        if let Some(request) = &search {
            self.quota_attributes(&mut messages, request, quota.as_ref());
        }
        if let (Some(request), Some(stats)) = (&search, get_stats) {
            self.search_stats(&mut messages, request, stats.flags, started);
        }
        if update_stats && let Some(last) = messages.iter_mut().rev().find(|m| m.message_id == id) {
            // Highest USN Allocated: 0 when the operation wrote nothing.
            let after = self.server.read(Directory::highest_usn);
            let allocated = if after > usn { after } else { 0 };
            let response = UpdateStatsResponse {
                stats: vec![
                    UpdateStat {
                        stat_id: format!("{INVOCATION_ID_STAT}\0"),
                        stat_value: self.server.config.invocation_id.to_vec(),
                    },
                    UpdateStat {
                        stat_id: format!("{HIGHEST_USN_STAT}\0"),
                        stat_value: allocated.to_le_bytes().to_vec(),
                    },
                ],
            };
            last.controls.extend(Control::from_value(&response, false));
        }
        messages
    }

    /// `LDAP_SERVER_GET_STATS_OID` ([MS-ADTS] 3.1.1.3.4.1.6) on a search: the `StatsResponseValueV3` of Windows
    /// Server 2008 and later (or, with `SO_EXTENDED_FMT`, its named form), as a domain controller fills it: one
    /// thread, the time spent, the entries returned and those in the search's scope, the filter; no index, page
    /// or log figures. With `SO_ONLY_OPTIMIZE` the entries are not returned.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    fn search_stats(
        &self,
        messages: &mut Vec<LdapMessage>,
        request: &SearchRequest,
        flags: Option<GetStatsFlags>,
        started: std::time::Instant,
    ) {
        let bits = flags.map_or(1, |f| f.bits());
        let only_optimize = bits & 2 != 0;
        let extended = bits & 4 != 0;
        // The filter and indexes come with SO_STATS: without it, a domain controller leaves them empty (0 in the
        // positional format).
        let with_filter = bits & 1 != 0;
        let is_result = |m: &LdapMessage| {
            matches!(
                m.protocol_op,
                ProtocolOp::SearchResultEntry(_) | ProtocolOp::SearchResultReference(_)
            )
        };
        let (returned, visited) = if only_optimize {
            messages.retain(|m| !is_result(m));
            (0, 0)
        } else {
            let returned = messages
                .iter()
                .filter(|m| matches!(m.protocol_op, ProtocolOp::SearchResultEntry(_)))
                .count();
            let visited = self.server.read(|d| scope_len(d, request));
            (returned, visited)
        };
        let int = |n: usize| StatValue::Integer(i64::try_from(n).unwrap_or(i64::MAX));
        let call_time = StatValue::Integer(i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX));
        let filter = request.filter.to_string();
        let stats = if extended {
            let filter = if with_filter {
                format!(" {filter} ")
            } else {
                String::new()
            };
            let mut stats = vec![
                ("Thread count", StatValue::Integer(1)),
                ("Call time (in ms)", call_time),
                ("Entries Returned", int(returned)),
                ("Entries Visited", int(visited)),
                ("Used Filter", StatValue::String(filter.into_bytes())),
                ("Used Indexes", StatValue::String(Vec::new())),
            ];
            for name in [
                "Pages Referenced",
                "Pages Read From Disk",
                "Pages Pre-read From Disk",
                "Clean Pages Modified",
                "Dirty Pages Modified",
                "Log Records Generated",
                "Log Record Bytes Generated",
            ] {
                stats.push((name, StatValue::Integer(0)));
            }
            stats
                .into_iter()
                .map(|(name, value)| Stat {
                    name: StatName::Name(name.to_owned()),
                    value,
                })
                .collect()
        } else {
            let mut stats = vec![
                (1, StatValue::Integer(1)),
                (3, call_time),
                (5, int(returned)),
                (6, int(visited)),
            ];
            if with_filter {
                stats.push((7, StatValue::String(format!(" {filter} \0").into_bytes())));
                stats.push((8, StatValue::String(b"\0".to_vec())));
            } else {
                stats.push((7, StatValue::Integer(0)));
                stats.push((8, StatValue::Integer(0)));
            }
            stats.extend((9..=15).map(|tag| (tag, StatValue::Integer(0))));
            stats
                .into_iter()
                .map(|(tag, value)| Stat {
                    name: StatName::Tag(tag),
                    value,
                })
                .collect()
        };
        if let Some(done) = messages
            .iter_mut()
            .rev()
            .find(|m| matches!(m.protocol_op, ProtocolOp::SearchResultDone(_)))
        {
            done.controls
                .extend(Control::from_value(&GetStatsResponse { stats }, false));
        }
    }

    /// The constructed quota attributes of `CN=NTDS Quotas` under a naming context ([MS-ADTS] 3.1.1.3.4.1.19),
    /// when a search asks for them by name: `msDS-QuotaUsed` counts the objects, live or deleted, whose security
    /// descriptor the SID owns (the bound user's, or the one `LDAP_SERVER_QUOTA_CONTROL_OID` names), and
    /// `msDS-QuotaEffective` is -1, as with no quota set.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    fn quota_attributes(&self, messages: &mut [LdapMessage], request: &SearchRequest, quota: Option<&Quota>) {
        const USED: &str = "msDS-QuotaUsed";
        const EFFECTIVE: &str = "msDS-QuotaEffective";
        let asked = |name: &str| request.attributes.iter().any(|a| a.eq_ignore_ascii_case(name));
        if !asked(USED) && !asked(EFFECTIVE) {
            return;
        }
        let bound = self.bound.clone();
        self.server.read(|directory| {
            let contexts: Vec<String> = directory
                .naming_contexts()
                .iter()
                .filter_map(|c| dn::normalize(c))
                .collect();
            let sid = match quota {
                Some(quota) => Some(quota.query_sid.clone()),
                None => bound
                    .as_deref()
                    .and_then(|dn| directory.get(dn))
                    .and_then(|entry| entry.values("objectSid").first().cloned()),
            };
            for message in messages.iter_mut() {
                let ProtocolOp::SearchResultEntry(entry) = &mut message.protocol_op else {
                    continue;
                };
                let Some(key) = dn::normalize(&entry.object_name) else {
                    continue;
                };
                let is_quotas = dn::rdns(&key).first().is_some_and(|rdn| *rdn == "cn=ntds quotas")
                    && dn::parent(&key).is_some_and(|parent| contexts.iter().any(|c| c == parent));
                if !is_quotas {
                    continue;
                }
                if asked(EFFECTIVE) {
                    entry.attributes.push(PartialAttribute::new(EFFECTIVE, ["-1"]));
                }
                if asked(USED) {
                    let used = sid.as_deref().map_or(0, |sid| directory.owned_by(sid));
                    entry.attributes.push(PartialAttribute::new(USED, [used.to_string()]));
                }
            }
        });
    }

    fn handle_operation(&mut self, message: LdapMessage) -> Vec<LdapMessage> {
        // Expired dynamic objects go before each operation.
        if self.server.read(Directory::has_expired) {
            self.server.with_directory(Directory::remove_expired);
        }
        let id = message.message_id;
        let controls = message.controls;
        // Active Directory reads them in order, and refuses one that it knows and has read already.
        let refused = controls.iter().enumerate().find_map(|(index, control)| {
            let oid = &control.control_type;
            if !is_supported(oid) {
                let code = ResultCode::UNAVAILABLE_CRITICAL_EXTENSION;
                return control
                    .criticality
                    .then(|| LdapResult::new(code, format!("unsupported critical control {oid}")));
            }
            controls
                .iter()
                .take(index)
                .any(|before| before.control_type == *oid)
                .then(|| LdapResult::new(ResultCode::PROTOCOL_ERROR, format!("control {oid} is there twice")))
        });
        if let Some(result) = refused {
            return match response_op(&message.protocol_op, result) {
                Some(op) => reply(id, op),
                None => Vec::new(),
            };
        }
        // RFC 3296: an operation on a referral object or below one goes to the server its URLs name, unless the
        // client manages referral objects as entries (ManageDsaIT).
        let manage = controls.iter().any(|c| c.control_type == MANAGE_DSA_IT_OID);
        if !manage
            && let Some(target) = target_dn(&message.protocol_op)
            && let Some(result) = self.server.read(|d| referral(d, target))
        {
            return match response_op(&message.protocol_op, result) {
                Some(op) => reply(id, op),
                None => Vec::new(),
            };
        }
        // RFC 3296 5.6.2: nor can this server move an entry to another one.
        if !manage
            && let ProtocolOp::ModifyDnRequest(request) = &message.protocol_op
            && let Some(superior) = &request.new_superior
            && self.server.read(|d| referral(d, superior)).is_some()
        {
            let result = LdapResult::new(
                ResultCode::AFFECTS_MULTIPLE_DSAS,
                "the new superior is held by another server",
            );
            return match response_op(&message.protocol_op, result) {
                Some(op) => reply(id, op),
                None => Vec::new(),
            };
        }
        if matches!(
            message.protocol_op,
            ProtocolOp::AddRequest(_) | ProtocolOp::ModifyRequest(_)
        ) && let Some(result) = self.verify_name(&controls)
        {
            return match response_op(&message.protocol_op, result) {
                Some(op) => reply(id, op),
                None => Vec::new(),
            };
        }
        match message.protocol_op {
            ProtocolOp::BindRequest(request) => match self.bind(id, &request) {
                Some(response) => reply(id, ProtocolOp::BindResponse(response)),
                None => Vec::new(),
            },
            ProtocolOp::SearchRequest(request) => self.search(id, &request, &controls),
            ProtocolOp::AddRequest(mut request) => {
                // LDAP_SERVER_SET_OWNER_OID: the owner of the new object's security descriptor.
                let prepared = set_owner(&mut request.attributes, &controls)
                    .and_then(|()| self.added_password(&mut request.attributes));
                let result = match prepared {
                    Ok(()) => self.write(|d| d.add(&request.entry, request.attributes)),
                    Err(result) => result,
                };
                reply(id, ProtocolOp::AddResponse(result))
            }
            ProtocolOp::DelRequest(request) => {
                // The tree delete control removes the entry's subtree with it; the extended one at most so many
                // objects at a time ([MS-ADTS] 3.1.1.3.4.1.31: between 2 and 16384).
                let tree = controls.iter().any(|c| c.control_type == LDAP_SERVER_TREE_DELETE_OID);
                let result = match find_control::<TreeDeleteEx>(&controls) {
                    Ok(Some(limit)) => {
                        let limit = limit.count_of_objects_to_delete.clamp(2, 16_384);
                        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
                        self.write(|d| d.delete_tree_limited(&request.entry, limit))
                    }
                    Ok(None) if tree => self.write(|d| d.delete_tree(&request.entry)),
                    Ok(None) => self.write(|d| d.delete(&request.entry)),
                    Err(error) => LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                };
                reply(id, ProtocolOp::DelResponse(result))
            }
            ProtocolOp::ModifyRequest(request)
                if shows_deleted(&controls) && undelete_request(&request.changes).is_some() =>
            {
                let result = match undelete_request(&request.changes) {
                    Some((dn, changes)) => match self.password_changes(&request.object, changes, &controls) {
                        Ok(changes) => self.write(|d| d.undelete(&request.object, &dn, &changes)),
                        Err(result) => result,
                    },
                    None => LdapResult::new(ResultCode::UNWILLING_TO_PERFORM, "not a restore"),
                };
                reply(id, ProtocolOp::ModifyResponse(result))
            }
            ProtocolOp::ModifyRequest(request) => {
                let permissive = controls
                    .iter()
                    .any(|c| c.control_type == LDAP_SERVER_PERMISSIVE_MODIFY_OID);
                let sets_password = request
                    .changes
                    .iter()
                    .any(|c| c.modification.attr_type.eq_ignore_ascii_case(UNICODE_PWD));
                let result = match self.password_changes(&request.object, request.changes, &controls) {
                    Ok(changes) => self.write(|d| {
                        let replaced = d
                            .get(&request.object)
                            .and_then(|entry| entry.values(PASSWORD_ATTRIBUTE).first().cloned())
                            .filter(|_| sets_password);
                        d.modify_permissive(&request.object, &changes, permissive)?;
                        if let Some(replaced) = replaced {
                            d.remember_password(&request.object, replaced);
                        }
                        Ok(())
                    }),
                    Err(result) => result,
                };
                reply(id, ProtocolOp::ModifyResponse(result))
            }
            ProtocolOp::ModifyDnRequest(request)
                if controls
                    .iter()
                    .any(|c| c.control_type == LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID) =>
            {
                // A move to another domain goes through a DC of that domain, which the test server knows none
                // of: as on a domain controller, a move within its own naming contexts is unwillingToPerform,
                // and one elsewhere finds no such object.
                let inside = self.server.read(|d| match &request.new_superior {
                    None => true,
                    Some(superior) => dn::normalize(superior).is_some_and(|key| {
                        d.naming_contexts()
                            .iter()
                            .filter_map(|c| dn::normalize(c))
                            .any(|context| dn::is_under(&key, &context))
                    }),
                });
                let result = if inside {
                    LdapResult::new(
                        ResultCode::UNWILLING_TO_PERFORM,
                        "a cross-domain move needs a target in another domain",
                    )
                } else {
                    LdapResult::new(ResultCode::NO_SUCH_OBJECT, "no domain controller of the target domain")
                };
                reply(id, ProtocolOp::ModifyDnResponse(result))
            }
            ProtocolOp::ModifyDnRequest(request) => {
                let result = self.write(|d| {
                    d.modify_dn(
                        &request.entry,
                        &request.new_rdn,
                        request.delete_old_rdn,
                        request.new_superior.as_deref(),
                    )
                });
                reply(id, ProtocolOp::ModifyDnResponse(result))
            }
            ProtocolOp::CompareRequest(request) => {
                let result = if request.ava.attribute_desc.eq_ignore_ascii_case(PASSWORD_ATTRIBUTE) {
                    LdapResult::new(ResultCode::NO_SUCH_ATTRIBUTE, "")
                } else if self.may_read() {
                    match self.server.read(|d| {
                        d.compare(
                            &request.entry,
                            &request.ava.attribute_desc,
                            &request.ava.assertion_value,
                        )
                    }) {
                        Ok(true) => LdapResult::new(ResultCode::COMPARE_TRUE, ""),
                        Ok(false) => LdapResult::new(ResultCode::COMPARE_FALSE, ""),
                        Err(result) => result,
                    }
                } else {
                    insufficient_access()
                };
                reply(id, ProtocolOp::CompareResponse(result))
            }
            ProtocolOp::ExtendedRequest(request) => reply(id, ProtocolOp::ExtendedResponse(self.extended(&request))),
            // Requests are answered in order, so there is nothing left to abandon.
            ProtocolOp::AbandonRequest(request) => {
                self.watches.retain(|watch| watch.id != request.message_id);
                Vec::new()
            }
            ProtocolOp::UnbindRequest => Vec::new(),
            ProtocolOp::BindResponse(_)
            | ProtocolOp::SearchResultEntry(_)
            | ProtocolOp::SearchResultDone(_)
            | ProtocolOp::SearchResultReference(_)
            | ProtocolOp::ModifyResponse(_)
            | ProtocolOp::AddResponse(_)
            | ProtocolOp::DelResponse(_)
            | ProtocolOp::ModifyDnResponse(_)
            | ProtocolOp::CompareResponse(_)
            | ProtocolOp::ExtendedResponse(_)
            | ProtocolOp::IntermediateResponse(_) => Vec::new(),
        }
    }

    fn may_read(&self) -> bool {
        self.bound.is_some() || self.server.config.anonymous_search
    }

    /// Turns the `unicodePwd` changes of a modify into changes of [`PASSWORD_ATTRIBUTE`], as Active Directory
    /// does ([MS-ADTS] 3.1.1.3.1.5.1): a delete of the old password followed by an add of the new one changes it
    /// (the old one must match), a replace resets it. Either needs an encrypted connection, and may come with
    /// changes of other attributes, which stay as they are.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    fn password_changes(
        &self,
        dn: &str,
        changes: Vec<Change>,
        controls: &[Control],
    ) -> Result<Vec<Change>, LdapResult> {
        let is_password = |change: &Change| change.modification.attr_type.eq_ignore_ascii_case(UNICODE_PWD);
        if !changes.iter().any(is_password) {
            return Ok(changes);
        }
        if !self.is_encrypted() {
            return Err(password_in_clear());
        }
        let (passwords, mut changes): (Vec<Change>, Vec<Change>) = changes.into_iter().partition(is_password);
        let value = |change: &Change| password_value(&change.modification);
        let new_password = match passwords.as_slice() {
            [delete, add] if delete.operation == ModifyOperation::Delete && add.operation == ModifyOperation::Add => {
                let old_password = value(delete)?;
                let current = self.server.read(|d| {
                    d.get(dn)
                        .and_then(|entry| entry.values(PASSWORD_ATTRIBUTE).first().cloned())
                });
                if current.as_deref() != Some(old_password.as_bytes()) {
                    // ERROR_INVALID_PASSWORD, as a domain controller answers.
                    return Err(LdapResult::new(
                        ResultCode::CONSTRAINT_VIOLATION,
                        "00000056: AtrErr: DSID-03190F80, #1: the old password does not match",
                    ));
                }
                let new_password = value(add)?;
                if self.in_history(dn, &new_password) {
                    return Err(LdapResult::new(
                        ResultCode::CONSTRAINT_VIOLATION,
                        "0000052D: Constr: DSID-03191083, problem 1005 (CONSTRAINT_ATT_TYPE): the password is in \
                         the history",
                    ));
                }
                new_password
            }
            [replace] if replace.operation == ModifyOperation::Replace => {
                let new_password = value(replace)?;
                // An administrator's reset ignores the history, unless the policy hints ask for it.
                let hints = find_control::<PolicyHints>(controls)
                    .ok()
                    .flatten()
                    .map(|h| h.flags)
                    .or_else(|| {
                        find_control::<PolicyHintsDeprecated>(controls)
                            .ok()
                            .flatten()
                            .map(|h| h.flags)
                    })
                    .unwrap_or_default();
                if hints & PolicyHints::ENFORCE != 0 && self.in_history(dn, &new_password) {
                    return Err(LdapResult::new(
                        ResultCode::UNWILLING_TO_PERFORM,
                        "0000052D: SvcErr: DSID-031A126C, problem 5003 (WILL_NOT_PERFORM): the password is in the \
                         history",
                    ));
                }
                new_password
            }
            _ => {
                return Err(LdapResult::new(
                    ResultCode::UNWILLING_TO_PERFORM,
                    "unicodePwd is changed by a delete and an add, or reset by a replace",
                ));
            }
        };
        changes.push(Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new(PASSWORD_ATTRIBUTE, [new_password]),
        ));
        Ok(changes)
    }

    /// Turns the `unicodePwd` of an add into [`PASSWORD_ATTRIBUTE`]; it needs an encrypted connection too.
    fn added_password(&self, attributes: &mut [PartialAttribute]) -> Result<(), LdapResult> {
        for attribute in attributes {
            if attribute.attr_type.eq_ignore_ascii_case(UNICODE_PWD) {
                if !self.is_encrypted() {
                    return Err(password_in_clear());
                }
                *attribute = PartialAttribute::new(PASSWORD_ATTRIBUTE, [password_value(attribute)?]);
            }
        }
        Ok(())
    }

    /// Whether TLS or a security layer in use encrypts the connection.
    fn is_encrypted(&self) -> bool {
        self.tls || (self.layer.is_some() && self.sealed == Some(true))
    }

    /// Whether `password` is in the entry's password history, as long as the configuration keeps.
    fn in_history(&self, dn: &str, password: &str) -> bool {
        let length = self.server.config.password_history;
        length > 0
            && self
                .server
                .read(|d| d.in_password_history(dn, password.as_bytes(), length))
    }

    /// The failure of an add or modify whose `LDAP_SERVER_VERIFY_NAME_OID` control names a global catalog the
    /// server does not know, or carries a malformed value.
    fn verify_name(&self, controls: &[Control]) -> Option<LdapResult> {
        match find_control::<VerifyName>(controls) {
            Ok(None) => None,
            Ok(Some(verify)) => {
                let known = self
                    .server
                    .config
                    .global_catalogs
                    .iter()
                    .any(|gc| gc.eq_ignore_ascii_case(&verify.server_name));
                (!known).then(|| {
                    LdapResult::new(
                        ResultCode::UNAVAILABLE,
                        format!("global catalog {} unavailable", verify.server_name),
                    )
                })
            }
            Err(error) => Some(LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string())),
        }
    }

    fn write(&self, f: impl FnOnce(&mut Directory) -> Result<(), LdapResult>) -> LdapResult {
        if self.bound.is_none() {
            return insufficient_access();
        }
        let result = outcome(self.server.with_directory(f));
        if result.result_code == ResultCode::SUCCESS {
            let _ = self.server.changes.send(());
        }
        result
    }

    /// Registers a change notification search ([MS-ADTS] 3.1.1.3.4.1.9): nothing is sent until an entry in its
    /// scope changes. As on a domain controller, the filter must be `(objectClass=*)`, and a connection has at most
    /// `max_notifications_per_connection` of them.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    fn watch(&mut self, id: u32, request: &SearchRequest) -> Vec<LdapMessage> {
        let done = |result| vec![LdapMessage::new(id, ProtocolOp::SearchResultDone(result))];
        if !matches!(&request.filter, Filter::Present(attribute) if attribute.eq_ignore_ascii_case("objectClass")) {
            return done(LdapResult::new(
                ResultCode::UNWILLING_TO_PERFORM,
                "change notifications need the filter (objectClass=*)",
            ));
        }
        if self.watches.len() >= self.server.config.max_notifications_per_connection {
            // As the lab's domain controller answers the sixth.
            return done(LdapResult::new(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                "00002024: LdapErr: DSID-0C090B2A, comment: Error processing notification request, data 0, v65f4",
            ));
        }
        let Some(base) = dn::normalize(&request.base_object) else {
            return done(LdapResult::new(ResultCode::INVALID_DN_SYNTAX, "invalid DN"));
        };
        let seen = match self.server.read(|d| match d.entry_by_key(&base) {
            Some(_) => Ok(d.highest_usn()),
            None => Err(d.no_such_object(&base, &request.base_object)),
        }) {
            Ok(seen) => seen,
            Err(result) => return done(result),
        };
        self.watches.push(Watch {
            id,
            request: request.clone(),
            base,
            seen,
        });
        Vec::new()
    }

    /// The entries that changed in the scope of the change notification searches since they last looked.
    fn notifications(&mut self) -> Vec<LdapMessage> {
        let mut messages = Vec::new();
        let mut watches = core::mem::take(&mut self.watches);
        for watch in &mut watches {
            let (changed, highest) = self.server.read(|d| {
                let depth = dn::rdns(&watch.base).len();
                let in_scope = |key: &str| {
                    dn::is_under(key, &watch.base) && {
                        let below = dn::rdns(key).len() - depth;
                        match watch.request.scope {
                            SearchScope::BaseObject => below == 0,
                            SearchScope::SingleLevel => below == 1,
                            _ => true,
                        }
                    }
                };
                let mut changed: Vec<SearchResultEntry> = d
                    .changed_since(watch.seen)
                    .filter(|(key, _)| in_scope(key))
                    .map(|(_, entry)| self.project(entry, &watch.request))
                    .collect();
                // As on a domain controller, a deletion in scope comes under the deleted object's name, whether
                // the search shows deleted objects or not.
                changed.extend(
                    d.tombstones_after(watch.seen)
                        .filter(|t| dn::normalize(&t.entry.dn).is_some_and(|key| in_scope(&key)))
                        .filter_map(|t| t.deleted.as_ref())
                        .map(|deleted| self.project(deleted, &watch.request)),
                );
                (changed, d.highest_usn())
            });
            watch.seen = highest;
            messages.extend(changed.into_iter().map(|entry| entry_message(watch.id, entry)));
        }
        self.watches = watches;
        messages
    }

    /// Answers a bind; `None` when the response is in [`Connection::raw_reply`].
    fn bind(&mut self, id: u32, request: &BindRequest) -> Option<BindResponse> {
        // A bind, failed or not, makes the connection anonymous; when it ends, the layer goes with it, unless a
        // `GSS-SPNEGO` or Sicily bind succeeds and replaces it.
        self.bound = None;
        self.next_layer = Some(None);
        // RFC 4511 4.2.1: the operations in progress are abandoned.
        self.watches.clear();
        if self.fast_bind {
            // [MS-ADTS] 3.1.1.3.4.2.1: simple binds are checked and leave the connection anonymous; others are
            // refused.
            let result = match &request.authentication {
                Authentication::Simple(_) => self.simple_bind(request),
                _ => LdapResult::new(
                    ResultCode::UNWILLING_TO_PERFORM,
                    "00000005: SvcErr: DSID-031A1254, problem 5003 (WILL_NOT_PERFORM): only simple binds in fast \
                     bind mode",
                ),
            };
            self.bound = None;
            self.negotiation = None;
            return Some(BindResponse {
                result,
                server_sasl_creds: None,
            });
        }
        if let Authentication::Sasl(sasl) = &request.authentication
            && request.version == 3
        {
            let gssapi = sasl.mechanism.eq_ignore_ascii_case(GSSAPI) && self.server.config.kerberos.is_some();
            if gssapi || sasl.mechanism.eq_ignore_ascii_case(GSS_SPNEGO) {
                return Some(self.spnego_bind(sasl.credentials.as_deref().unwrap_or_default(), gssapi));
            }
        }
        match &request.authentication {
            Authentication::SicilyPackageDiscovery(_) => {
                self.negotiation = None;
                self.next_layer = None;
                return self.sicily_reply(id, ResultCode::SUCCESS, b"NTLM");
            }
            Authentication::SicilyNegotiate(token) => {
                let mut acceptor = Acceptor::ntlm(&self.server.config.computer_name);
                self.check_channel_binding(&mut acceptor);
                return match acceptor.step(token) {
                    Ok(AuthStep::Continue(challenge)) => {
                        // The layer in effect stays until the bind ends.
                        self.next_layer = None;
                        self.negotiation = Some((Mechanism::Sicily, acceptor));
                        self.sicily_reply(id, ResultCode::SUCCESS, &challenge)
                    }
                    Ok(AuthStep::Done { .. }) => Some(failed_bind("unexpected end of the NTLM exchange")),
                    Err(error) => Some(failed_bind(&accept_error(&error))),
                };
            }
            Authentication::SicilyResponse(token) => return Some(self.sicily_authenticate(token)),
            _ => {}
        }
        if let Authentication::Sasl(sasl) = &request.authentication
            && sasl.mechanism.eq_ignore_ascii_case(EXTERNAL)
            && request.version == 3
        {
            self.negotiation = None;
            return Some(BindResponse {
                result: self.external_bind(sasl.credentials.as_deref().unwrap_or_default()),
                server_sasl_creds: None,
            });
        }
        self.negotiation = None;
        Some(BindResponse {
            result: self.simple_bind(request),
            server_sasl_creds: None,
        })
    }

    /// A Sicily response with `server_creds` in place of the matchedDN ([MS-ADTS] 5.1.1.1.3).
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    fn sicily_reply(&mut self, id: u32, result_code: ResultCode, server_creds: &[u8]) -> Option<BindResponse> {
        match encode_sicily_response(id, result_code, "", server_creds) {
            Ok(bytes) => {
                self.raw_reply = Some(bytes);
                None
            }
            Err(error) => Some(failed_bind(&error.to_string())),
        }
    }

    /// The AUTHENTICATE step of a Sicily bind: the user it names must have an account name and a password.
    fn sicily_authenticate(&mut self, token: &[u8]) -> BindResponse {
        let Some((Mechanism::Sicily, mut acceptor)) = self.negotiation.take() else {
            return failed_bind("no Sicily negotiation in progress");
        };
        let Some((user, domain)) = authenticate_user(token) else {
            return failed_bind("not an NTLM AUTHENTICATE message");
        };
        let found = self.server.read(|d| {
            d.subtree("").map(|(_, entry)| entry).find_map(|entry| {
                let account = entry.values(ACCOUNT_ATTRIBUTE).first()?;
                let password = entry.values(PASSWORD_ATTRIBUTE).first()?;
                account
                    .eq_ignore_ascii_case(user.as_bytes())
                    .then(|| Some((entry.dn.clone(), String::from_utf8(password.clone()).ok()?)))
                    .flatten()
            })
        });
        let Some((dn, password)) = found else {
            return failed_bind("unknown user");
        };
        if let Err(error) = acceptor.set_ntlm_user(&user, &domain, &password) {
            return failed_bind(&accept_error(&error));
        }
        match acceptor.step(token) {
            Ok(AuthStep::Done { .. }) => {
                self.bound = Some(dn);
                self.next_layer = Some(Some(acceptor));
                BindResponse {
                    result: LdapResult::success(),
                    server_sasl_creds: None,
                }
            }
            Ok(AuthStep::Continue(_)) => failed_bind("unexpected NTLM step"),
            Err(error) => failed_bind(&accept_error(&error)),
        }
    }

    /// On TLS, makes a new acceptor check the client's channel binding to the server's certificate.
    fn check_channel_binding(&self, acceptor: &mut Acceptor) {
        if let Some(binding) = self.server.tls_binding.as_ref().filter(|_| self.tls) {
            acceptor.check_channel_binding(binding.clone(), self.server.config.channel_binding);
        }
    }

    /// The security context of a new client: SPNEGO, or raw Kerberos with `gssapi`.
    fn new_acceptor(&self, gssapi: bool) -> sspi::Result<Acceptor> {
        let config = &self.server.config;
        match config.kerberos.as_ref().filter(|_| gssapi) {
            Some(kerberos) => Acceptor::gssapi(&config.computer_name, kerberos),
            None => Acceptor::new(
                &config.computer_name,
                &config.netbios_domain,
                &self.server.read(ntlm_users),
                config.kerberos.as_ref(),
            ),
        }
    }

    /// The DN of the authenticated user, or why it is refused.
    fn user_of(&self, account: &str, domain: &str, package: AuthPackage) -> Result<String, &'static str> {
        let service = self.server.config.kerberos.as_ref();
        if package == AuthPackage::Kerberos && !service.is_some_and(|service| service.is_own_realm(domain)) {
            return Err("the client is of another realm");
        }
        let is_it = |entry: &Entry| {
            let names = entry.values(ACCOUNT_ATTRIBUTE);
            names.iter().any(|name| name.eq_ignore_ascii_case(account.as_bytes()))
        };
        let user = self.server.read(|d| {
            let mut entries = d.subtree("").map(|(_, entry)| entry);
            entries.find(|entry| is_it(entry)).map(|entry| entry.dn.clone())
        });
        user.ok_or("the account has no entry")
    }

    /// A `GSS-SPNEGO` bind, or a `GSSAPI` one (raw Kerberos, then the security layer negotiation).
    fn spnego_bind(&mut self, token: &[u8], gssapi: bool) -> BindResponse {
        let failed = |message: String| BindResponse {
            result: LdapResult::new(ResultCode::INVALID_CREDENTIALS, message),
            server_sasl_creds: None,
        };
        let mechanism = if gssapi {
            Mechanism::Gssapi
        } else {
            Mechanism::GssSpnego
        };
        let mut acceptor = match self.negotiation.take() {
            Some((ongoing, acceptor)) if ongoing == mechanism => acceptor,
            _ => match self.new_acceptor(gssapi) {
                Ok(mut acceptor) => {
                    acceptor.set_max_buffer(self.server.config.max_receive_buffer);
                    self.check_channel_binding(&mut acceptor);
                    acceptor
                }
                Err(error) => return failed(error.to_string()),
            },
        };
        match acceptor.step(token) {
            Ok(AuthStep::Continue(token)) => {
                // The layer in effect stays until the bind ends.
                self.next_layer = None;
                self.negotiation = Some((mechanism, acceptor));
                BindResponse {
                    result: LdapResult::new(ResultCode::SASL_BIND_IN_PROGRESS, ""),
                    server_sasl_creds: Some(token),
                }
            }
            Ok(AuthStep::Done {
                token,
                account,
                domain,
                package,
            }) => {
                match self.user_of(&account, &domain, package) {
                    Ok(user) => self.bound = Some(user),
                    Err(reason) => return failed(reason.to_owned()),
                }
                self.next_layer = Some(Some(acceptor));
                BindResponse {
                    result: LdapResult::success(),
                    server_sasl_creds: (!token.is_empty()).then_some(token),
                }
            }
            Err(error) => failed(accept_error(&error)),
        }
    }

    /// SASL `EXTERNAL` ([RFC 4422] appendix A): the identity of the TLS client certificate, which an entry
    /// holds in `userCertificate`. An authorization identity must name that entry (`dn:<DN>`).
    ///
    /// [RFC 4422]: https://www.rfc-editor.org/rfc/rfc4422
    fn external_bind(&mut self, authorization_id: &[u8]) -> LdapResult {
        let Some(certificate) = self.client_certificate.as_deref() else {
            return LdapResult::new(ResultCode::INAPPROPRIATE_AUTHENTICATION, "no TLS client certificate");
        };
        let user = self.server.read(|d| {
            d.subtree("")
                .map(|(_, entry)| entry)
                .find(|entry| entry.values(CERTIFICATE_ATTRIBUTE).iter().any(|v| v == certificate))
                .map(|entry| entry.dn.clone())
        });
        let Some(user) = user else {
            return LdapResult::new(
                ResultCode::INVALID_CREDENTIALS,
                "the client certificate maps to no entry",
            );
        };
        if !authorization_id.is_empty() {
            let requested = core::str::from_utf8(authorization_id)
                .ok()
                .and_then(|id| id.strip_prefix("dn:"))
                .and_then(dn::normalize);
            if requested != dn::normalize(&user) {
                return LdapResult::new(ResultCode::INSUFFICIENT_ACCESS_RIGHTS, "cannot assume this identity");
            }
        }
        self.bound = Some(user);
        LdapResult::success()
    }

    fn simple_bind(&mut self, request: &BindRequest) -> LdapResult {
        if request.version != 3 {
            return LdapResult::new(ResultCode::PROTOCOL_ERROR, "only LDAP version 3 is supported");
        }
        let Authentication::Simple(password) = &request.authentication else {
            return LdapResult::new(
                ResultCode::AUTH_METHOD_NOT_SUPPORTED,
                "only simple, GSS-SPNEGO and EXTERNAL binds are supported",
            );
        };
        match (request.name.is_empty(), password.is_empty()) {
            (true, true) => return LdapResult::success(),
            (false, true) => {
                return LdapResult::new(
                    ResultCode::UNWILLING_TO_PERFORM,
                    "unauthenticated binds are not allowed",
                );
            }
            _ => {}
        }
        let user = self.server.read(|d| {
            d.get(&request.name)
                .filter(|entry| entry.values(PASSWORD_ATTRIBUTE).iter().any(|v| v == password))
                .map(|entry| entry.dn.clone())
        });
        match user {
            Some(dn) => {
                self.bound = Some(dn);
                LdapResult::success()
            }
            None => LdapResult::new(ResultCode::INVALID_CREDENTIALS, "invalid credentials"),
        }
    }

    /// A batch request ([MS-ADTS] 3.1.1.3.4.2.5): searches, modifies, adds and deletes, run in order until one
    /// fails; then the changes of the batch are undone. The response holds every message the requests produced,
    /// the failed one's included, each in an `OCTET STRING` as a domain controller sends them; the batch itself
    /// succeeds. Any other operation refuses the whole batch with `unwillingToPerform`, as on a domain controller.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    fn batch(&mut self, request: &ExtendedRequest) -> ExtendedResponse {
        let response = |result: LdapResult, value: Option<Vec<u8>>| ExtendedResponse {
            result,
            response_name: Some(LDAP_SERVER_BATCH_REQUEST_OID.to_owned()),
            response_value: value,
        };
        let requests = match decode_batch_request(request) {
            Ok(requests) => requests,
            Err(error) => return response(LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()), None),
        };
        let supported = |op: &ProtocolOp| {
            matches!(
                op,
                ProtocolOp::SearchRequest(_)
                    | ProtocolOp::ModifyRequest(_)
                    | ProtocolOp::AddRequest(_)
                    | ProtocolOp::DelRequest(_)
            )
        };
        if !requests.iter().all(|m| supported(&m.protocol_op)) {
            let result = LdapResult::new(
                ResultCode::UNWILLING_TO_PERFORM,
                "The requested batch operation has unsupported operations.",
            );
            return response(result, None);
        }
        // The batch runs on a copy, which replaces the directory if every request succeeds; the other connections
        // wait meanwhile, so that neither outcome loses their changes.
        let mut directory = self.server.directory.write().unwrap_or_else(PoisonError::into_inner);
        let copy = Server {
            directory: Arc::new(RwLock::new(directory.clone())),
            ..self.server.clone()
        };
        let mut batch = Connection::new(&copy);
        // The batch came through the connection's security layer, if any.
        batch.tls = self.is_encrypted();
        batch.bound.clone_from(&self.bound);
        let mut messages = Vec::new();
        let mut rolled_back = false;
        for request in requests {
            let answers = batch.handle(request);
            let failed = answers.last().is_some_and(|last| match &last.protocol_op {
                ProtocolOp::SearchResultDone(result)
                | ProtocolOp::ModifyResponse(result)
                | ProtocolOp::AddResponse(result)
                | ProtocolOp::DelResponse(result) => !result.is_success(),
                _ => false,
            });
            messages.extend(answers);
            if failed || messages.len() > self.server.config.max_batch_return_messages {
                rolled_back = true;
                break;
            }
        }
        if !rolled_back {
            *directory = copy.read(Clone::clone);
        }
        drop(directory);
        if messages.len() > self.server.config.max_batch_return_messages {
            // As the lab's domain controller answers it: no messages, and nothing changed.
            let result = LdapResult::new(
                ResultCode::SIZE_LIMIT_EXCEEDED,
                "00002023: LdapErr: DSID-0C091C5D, comment: The requested batch operation has exceeded the allowed \
                 size limit., data 0, v65f4",
            );
            return response(result, None);
        }
        match (BatchResponse { messages }).encode_value() {
            Ok(value) => response(LdapResult::success(), Some(value)),
            Err(error) => response(LdapResult::new(ResultCode::OPERATIONS_ERROR, error.to_string()), None),
        }
    }

    fn extended(&mut self, request: &ExtendedRequest) -> ExtendedResponse {
        if request.request_name == START_TLS_OID {
            let refused = if self.server.tls.is_none() {
                Some("TLS is not configured")
            } else if self.tls {
                Some("TLS is already in effect")
            } else if self.layer.is_some() {
                Some("a SASL security layer is in effect")
            } else if self.negotiation.is_some() {
                // RFC 4511 4.14.1.
                Some("a bind is in progress")
            } else if !self.watches.is_empty() {
                Some("requests are in progress")
            } else {
                None
            };
            let result = match refused {
                Some(reason) => LdapResult::new(ResultCode::OPERATIONS_ERROR, reason),
                None => {
                    self.start_tls = true;
                    LdapResult::success()
                }
            };
            return ExtendedResponse {
                result,
                response_name: Some(START_TLS_OID.to_owned()),
                response_value: None,
            };
        }
        if request.request_name == LDAP_SERVER_BATCH_REQUEST_OID {
            return self.batch(request);
        }
        if request.request_name == LDAP_SERVER_FAST_BIND_OID {
            let result = if self.bound.is_some() {
                LdapResult::new(ResultCode::UNWILLING_TO_PERFORM, "the connection is already bound")
            } else {
                self.fast_bind = true;
                LdapResult::success()
            };
            return ExtendedResponse {
                result,
                response_name: Some(LDAP_SERVER_FAST_BIND_OID.to_owned()),
                response_value: None,
            };
        }
        if request.request_name == LDAP_TTL_REFRESH_OID {
            let response = |result: LdapResult, ttl: Option<u32>| ExtendedResponse {
                result,
                response_name: Some(LDAP_TTL_REFRESH_OID.to_owned()),
                response_value: ttl.map(|response_ttl| TtlRefreshResponse { response_ttl }.encode_value()),
            };
            let (dn, ttl) = match decode_ttl_refresh_request(request) {
                Ok(request) => request,
                Err(error) => return response(LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()), None),
            };
            if self.bound.is_none() {
                return response(insufficient_access(), None);
            }
            let mut granted = None;
            let result = self.write(|d| {
                granted = Some(d.refresh_ttl(&dn, ttl)?);
                Ok(())
            });
            return response(result, granted);
        }
        if request.request_name == WHO_AM_I_OID {
            let identity = self.bound.as_ref().map(|dn| format!("dn:{dn}")).unwrap_or_default();
            return ExtendedResponse {
                result: LdapResult::success(),
                response_name: None,
                response_value: Some(identity.into_bytes()),
            };
        }
        ExtendedResponse {
            result: LdapResult::new(
                ResultCode::PROTOCOL_ERROR,
                format!("unsupported extended operation {}", request.request_name),
            ),
            response_name: None,
            response_value: None,
        }
    }

    fn search(&mut self, id: u32, request: &SearchRequest, controls: &[Control]) -> Vec<LdapMessage> {
        let done = |result: LdapResult, controls: Vec<Control>| {
            LdapMessage::new(id, ProtocolOp::SearchResultDone(result)).with_controls(controls)
        };
        if !self.may_read() {
            return vec![done(insufficient_access(), Vec::new())];
        }
        if controls.iter().any(|c| c.control_type == LDAP_SERVER_NOTIFICATION_OID) {
            return self.watch(id, request);
        }
        let dirsync = find_control::<DirSyncRequest>(controls).map(|d| d.map(|d| (d.0, false)));
        let dirsync = match dirsync {
            Ok(None) => find_control::<DirSyncExRequest>(controls).map(|d| d.map(|d| (d.0, true))),
            other => other,
        };
        match dirsync {
            Ok(Some((value, ex))) => return self.dirsync(id, request, &value, ex),
            Ok(None) => {}
            Err(error) => {
                return vec![done(
                    LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                    Vec::new(),
                )];
            }
        }
        let paged = match find_control::<PagedResults>(controls) {
            Ok(paged) => paged,
            Err(error) => {
                return vec![done(
                    LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                    Vec::new(),
                )];
            }
        };
        // A cookie this server did not make: a critical control fails the search, a non-critical one is ignored
        // and the search is not paged (as a domain controller does).
        let paged = match paged {
            Some(paged) if !paged.cookie.is_empty() && paged.cookie.len() != PAGED_COOKIE_LEN => {
                let critical = controls
                    .iter()
                    .any(|c| c.control_type == PAGED_RESULTS_OID && c.criticality);
                if critical {
                    let result = LdapResult::new(
                        ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                        "00000057: LdapErr: DSID-0C090E41, comment: Error processing control, data 0, v65f4",
                    );
                    return vec![done(result, Vec::new())];
                }
                None
            }
            paged => paged,
        };
        let sort = match find_control::<SortRequest>(controls) {
            Ok(sort) => sort,
            Err(error) => {
                return vec![done(
                    LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                    Vec::new(),
                )];
            }
        };
        let vlv = match find_control::<VlvRequest>(controls) {
            Ok(vlv) => vlv,
            Err(error) => {
                return vec![done(
                    LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                    Vec::new(),
                )];
            }
        };
        let asq = match find_control::<Asq>(controls) {
            Ok(asq) => asq,
            Err(error) => {
                return vec![done(
                    LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                    Vec::new(),
                )];
            }
        };
        // As on a domain controller, an attribute scoped query that cannot run fails the search, critical or
        // not, with the reason in its response control.
        if let Some(asq) = &asq {
            let refusal = if request.scope == SearchScope::BaseObject {
                self.server
                    .read(|d| asq_refusal(d, &request.base_object, &asq.source_attribute))
            } else {
                Some(ResultCode::UNWILLING_TO_PERFORM)
            };
            if let Some(code) = refusal {
                let controls = Control::from_value(&AsqResponse { result: code }, false)
                    .into_iter()
                    .collect();
                let message = format!("attribute scoped query: {code}");
                return vec![done(
                    LdapResult::new(ResultCode::UNAVAILABLE_CRITICAL_EXTENSION, message),
                    controls,
                )];
            }
        }
        // A virtual list view needs a sort, and is a way of paging of its own.
        if let Some(vlv) = &vlv {
            let refusal = match (&sort, &paged) {
                (None, _) => Some((ResultCode::SORT_CONTROL_MISSING, "a virtual list view needs a sort")),
                (_, Some(_)) => Some((
                    ResultCode::UNWILLING_TO_PERFORM,
                    "a virtual list view and paged results do not combine",
                )),
                _ => None,
            };
            if let Some((code, message)) = refusal {
                let response = VlvResponse {
                    target_position: 0,
                    content_count: 0,
                    result: code,
                    context_id: vlv.context_id.clone(),
                };
                let controls = Control::from_value(&response, false).into_iter().collect();
                return vec![done(LdapResult::new(code, message), controls)];
            }
        }
        let config = &self.server.config;
        let manage = controls.iter().any(|c| c.control_type == MANAGE_DSA_IT_OID);
        let show_deleted = shows_deleted(controls);
        let asq_attribute = asq.as_ref().map(|asq| asq.source_attribute.as_str());
        let sd_flags = match find_control::<SdFlags>(controls) {
            Ok(flags) => flags.map(|f| f.flags),
            Err(error) => {
                return vec![done(
                    LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                    Vec::new(),
                )];
            }
        };
        let extended = match find_control::<ExtendedDn>(controls) {
            Ok(extended) => extended.map(|e| e.format.unwrap_or(ExtendedDnFormat::Hex)),
            Err(error) => {
                return vec![done(
                    LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string()),
                    Vec::new(),
                )];
            }
        };
        let Selection {
            entries,
            view,
            references,
            asq,
        } = match self.server.read(|d| {
            let (domain_scope, phantom_root) = search_options(controls)?;
            let scoping = Scoping {
                manage,
                show_deleted,
                asq: asq_attribute,
                domain_scope,
                phantom_root,
            };
            let mut selection = self.select(d, request, sort.as_ref(), vlv.as_ref(), &scoping)?;
            if let Some(format) = extended {
                for entry in &mut selection.entries {
                    extend_dns(d, format, entry);
                }
            }
            // LDAP_SERVER_SD_FLAGS_OID: the parts of nTSecurityDescriptor it names, as a domain controller
            // returns them.
            if let Some(flags) = sd_flags {
                for value in selection
                    .entries
                    .iter_mut()
                    .flat_map(|entry| entry.attributes.iter_mut())
                    .filter(|a| a.attr_type.eq_ignore_ascii_case("nTSecurityDescriptor"))
                    .flat_map(|a| a.values.iter_mut())
                {
                    if let Some(filtered) = filter_security_descriptor(value, flags) {
                        *value = filtered;
                    }
                }
            }
            Ok(selection)
        }) {
            Ok(selected) => selected,
            Err(result) => return vec![done(result, Vec::new())],
        };
        // RFC 2891: a sorted search answers with the sort result, next to the paged results control if any.
        let sorted = sort.map(|_| {
            let response = SortResponse {
                sort_result: ResultCode::SUCCESS,
                attribute_type: None,
            };
            Control::from_value(&response, false)
        });
        // The response controls every answer carries: the sort's and the attribute scoped query's.
        let asq = asq.map(|result| Control::from_value(&AsqResponse { result }, false));
        let sorted: Vec<Control> = match sorted.transpose().and_then(|sort| Ok((sort, asq.transpose()?))) {
            Ok((sort, asq)) => sort.into_iter().chain(asq).collect(),
            Err(error) => {
                return vec![done(
                    LdapResult::new(ResultCode::OPERATIONS_ERROR, error.to_string()),
                    Vec::new(),
                )];
            }
        };

        let mut messages = Vec::new();
        if let Some(view) = view {
            let result = view.result;
            messages.extend(entries.into_iter().map(|e| entry_message(id, e)));
            let controls = match Control::from_value(&view, false) {
                Ok(control) => sorted.into_iter().chain([control]).collect(),
                Err(_) => sorted,
            };
            messages.push(done(LdapResult::new(result, ""), controls));
            return messages;
        }
        let Some(paged) = paged else {
            let limit = match request.size_limit {
                0 => config.size_limit,
                limit => limit.min(config.size_limit),
            };
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);
            let exceeded = entries.len() > limit;
            let returned = u32::try_from(entries.len().min(limit)).unwrap_or(u32::MAX);
            messages.extend(entries.into_iter().take(limit).map(|e| entry_message(id, e)));
            messages.extend(references.into_iter().map(|uris| reference_message(id, uris)));
            // LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID ([MS-ADTS] 3.1.1.3.4.1.33) turns a success with a count out of
            // its range into a constraint violation; the entries are sent all the same.
            let expected = find_control::<ExpectedEntryCount>(controls).ok().flatten();
            let result = if exceeded {
                // A domain controller sends no diagnostic message, and the references all the same.
                LdapResult::new(ResultCode::SIZE_LIMIT_EXCEEDED, "")
            } else if let Some(expected) = expected
                && !(expected.min..=expected.max).contains(&returned)
            {
                LdapResult::new(
                    ResultCode::CONSTRAINT_VIOLATION,
                    format!("{returned} entries, expected {} to {}", expected.min, expected.max),
                )
            } else {
                LdapResult::success()
            };
            messages.push(done(result, sorted));
            return messages;
        };

        // The cookie is the offset of the next page and a fingerprint of the search (base, scope, filter and
        // attributes, not the page size), which a domain controller also checks; the result set is computed again
        // for each page.
        let fingerprint = paged_fingerprint(request);
        let offset = match paged.cookie.as_slice() {
            [] => 0,
            cookie => {
                let (offset, print) = cookie.split_at(4);
                if print != fingerprint {
                    let result = LdapResult::new(
                        ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                        "00002040: SvcErr: DSID-03140489, problem 5010 (UNAVAIL_EXTENSION), data 0\n",
                    );
                    return vec![done(result, Vec::new())];
                }
                let offset = <[u8; 4]>::try_from(offset).map_or(0, u32::from_be_bytes);
                usize::try_from(offset).unwrap_or(usize::MAX)
            }
        };
        let total = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let page = paged.size.clamp(1, config.size_limit.max(1));
        let page = usize::try_from(page).unwrap_or(usize::MAX);
        let end = if paged.size == 0 {
            // A size of 0 ends the paged search.
            entries.len()
        } else {
            offset.saturating_add(page).min(entries.len())
        };
        if paged.size > 0 {
            messages.extend(
                entries
                    .into_iter()
                    .skip(offset)
                    .take(end.saturating_sub(offset))
                    .map(|e| entry_message(id, e)),
            );
        }
        let last_page = end >= usize::try_from(total).unwrap_or(usize::MAX);
        if last_page {
            messages.extend(references.into_iter().map(|uris| reference_message(id, uris)));
        }
        let cookie = if last_page {
            Vec::new()
        } else {
            let offset = u32::try_from(end).unwrap_or(u32::MAX).to_be_bytes();
            [offset.as_slice(), &fingerprint].concat()
        };
        let response = PagedResults { size: total, cookie };
        match Control::from_value(&response, false) {
            Ok(control) => messages.push(done(
                LdapResult::success(),
                sorted.into_iter().chain([control]).collect(),
            )),
            Err(error) => messages.push(done(
                LdapResult::new(ResultCode::OPERATIONS_ERROR, error.to_string()),
                Vec::new(),
            )),
        }
        messages
    }

    /// A DirSync search ([MS-ADTS] 3.1.1.3.4.1.3): the entries of the naming context that changed since the
    /// cookie (a USN), with only their changed attributes among those asked for (an attribute that went away
    /// comes back without values), then the entries deleted since, as tombstones with `isDeleted: TRUE` under
    /// their deleted name (`CN=<name>\0ADEL:<guid>,CN=Deleted Objects,...`). As on a
    /// domain controller, an entry comes back only if an attribute asked for changed: a search for
    /// `description` misses a deletion, a search for every attribute does not. The new cookie is the highest USN.
    /// The base must be a naming context; the scope is always the subtree.
    ///
    /// With `ex` (`LDAP_SERVER_DIRSYNC_EX_OID`, 3.1.1.3.4.1.29), an attribute asked for as
    /// `name;dirSyncAlwaysReturn` comes back with every entry returned, changed or not.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    fn dirsync(&self, id: u32, request: &SearchRequest, value: &DirSyncRequestValue, ex: bool) -> Vec<LdapMessage> {
        let done = |result: LdapResult, controls: Vec<Control>| {
            LdapMessage::new(id, ProtocolOp::SearchResultDone(result)).with_controls(controls)
        };
        let since = match value.cookie.as_slice() {
            [] => 0,
            cookie => match <[u8; 8]>::try_from(cookie) {
                Ok(bytes) => u64::from_be_bytes(bytes),
                Err(_) => {
                    let result = LdapResult::new(ResultCode::UNWILLING_TO_PERFORM, "invalid DirSync cookie");
                    return vec![done(result, Vec::new())];
                }
            },
        };
        let incremental = value.flags.contains(DirSyncFlags::INCREMENTAL_VALUES);
        const ALWAYS_RETURN: &str = ";dirsyncalwaysreturn";
        let always_return = |attribute: &str| -> Option<String> {
            let split = attribute.len().checked_sub(ALWAYS_RETURN.len())?;
            let (name, suffix) = (attribute.get(..split)?, attribute.get(split..)?);
            suffix.eq_ignore_ascii_case(ALWAYS_RETURN).then(|| name.to_owned())
        };
        let names: Vec<String> = request
            .attributes
            .iter()
            .map(|a| {
                if ex {
                    always_return(a).unwrap_or_else(|| a.clone())
                } else {
                    a.clone()
                }
            })
            .collect();
        let always: Vec<String> = if ex {
            request.attributes.iter().filter_map(|a| always_return(a)).collect()
        } else {
            Vec::new()
        };
        let wanted = |name: &str| {
            !name.eq_ignore_ascii_case(PASSWORD_ATTRIBUTE)
                && !name.eq_ignore_ascii_case(TIME_TO_DIE_ATTRIBUTE)
                && (names.is_empty() || names.iter().any(|a| a == "*" || a.eq_ignore_ascii_case(name)))
        };
        let selected = self.server.read(|directory| {
            let Some(base) = dn::normalize(&request.base_object) else {
                return Err(LdapResult::new(ResultCode::INVALID_DN_SYNTAX, "invalid base DN"));
            };
            let is_context = directory
                .naming_contexts()
                .iter()
                .any(|context| dn::normalize(context).as_deref() == Some(base.as_str()));
            if !is_context {
                return Err(LdapResult::new(
                    ResultCode::UNWILLING_TO_PERFORM,
                    "a DirSync search starts at the root of a naming context",
                ));
            }
            // Each entry with the USN of its last change that the search asks for.
            let mut entries: Vec<(u64, SearchResultEntry)> = Vec::new();
            for (key, entry) in directory.subtree(&base) {
                let changed = directory.changed_attributes(key, since);
                let usn = changed
                    .iter()
                    .filter(|name| wanted(name))
                    .filter_map(|name| directory.changed_at(key, name))
                    .max()
                    .unwrap_or_default();
                if changed.is_empty() || !matching::matches(&request.filter, entry) {
                    continue;
                }
                let mut attributes = Vec::new();
                for name in changed.into_iter().filter(|name| wanted(name)) {
                    let linked = LINKED_ATTRIBUTES.iter().any(|l| l.eq_ignore_ascii_case(name));
                    if incremental && linked {
                        // The changed values only: added ones as `;range=1-1`, removed ones as `;range=0-0`.
                        let changes = directory.value_changes(key, name, since);
                        let attribute = entry.attribute(name).map_or(name, |a| a.attr_type.as_str());
                        if !changes.added.is_empty() {
                            attributes.push(PartialAttribute::new(format!("{attribute};range=1-1"), changes.added));
                        }
                        if !changes.removed.is_empty() {
                            attributes.push(PartialAttribute::new(format!("{attribute};range=0-0"), changes.removed));
                        }
                        continue;
                    }
                    attributes.push(match entry.attribute(name) {
                        Some(attribute) => attribute.clone(),
                        None => PartialAttribute::new(name, Vec::<Vec<u8>>::new()),
                    });
                }
                // As on a domain controller, an entry comes back only when an attribute asked for changed, with
                // its objectGUID (when it has one) first.
                if attributes.is_empty() {
                    continue;
                }
                for name in &always {
                    if !attributes.iter().any(|a| a.attr_type.eq_ignore_ascii_case(name))
                        && let Some(attribute) = entry.attribute(name)
                    {
                        attributes.push(attribute.clone());
                    }
                }
                if !attributes
                    .iter()
                    .any(|a| a.attr_type.eq_ignore_ascii_case(GUID_ATTRIBUTE))
                    && let Some(guid) = entry.attribute(GUID_ATTRIBUTE)
                {
                    attributes.insert(0, guid.clone());
                }
                entries.push((
                    usn,
                    SearchResultEntry {
                        object_name: entry.dn.clone(),
                        attributes,
                    },
                ));
            }
            // A deletion comes back under the deleted object's name, unless the object was restored since.
            for tombstone in directory.tombstones_after(since) {
                let Some(deleted) = &tombstone.deleted else {
                    continue;
                };
                let under = dn::normalize(&deleted.dn).is_some_and(|key| dn::is_under(&key, &base));
                let attributes: Vec<PartialAttribute> = tombstone
                    .entry
                    .attributes
                    .iter()
                    .filter(|a| wanted(&a.attr_type))
                    .cloned()
                    .collect();
                if under && !attributes.is_empty() && matching::matches(&request.filter, &tombstone.entry) {
                    entries.push((
                        tombstone.usn,
                        SearchResultEntry {
                            object_name: deleted.dn.clone(),
                            attributes,
                        },
                    ));
                }
            }
            Ok((entries, directory.highest_usn()))
        });
        let (mut entries, highest) = match selected {
            Ok(selected) => selected,
            Err(result) => return vec![done(result, Vec::new())],
        };
        // A round returns at most the size limit's worth of entries, oldest changes first, and never splits the
        // changes of one USN: its cookie is the USN it stopped at, and the next round goes on from there.
        entries.sort_by_key(|(usn, _)| *usn);
        let limit = usize::try_from(self.server.config.size_limit.max(1)).unwrap_or(usize::MAX);
        let (end, usn) = match entries.get(limit.saturating_sub(1)) {
            Some(&(boundary, _)) if entries.len() > limit => {
                (entries.iter().take_while(|(usn, _)| *usn <= boundary).count(), boundary)
            }
            _ => (entries.len(), highest),
        };
        let more_results = end < entries.len();
        let usn = if more_results { usn } else { highest };
        entries.truncate(end);
        let mut messages: Vec<LdapMessage> = entries.into_iter().map(|(_, e)| entry_message(id, e)).collect();
        let response = DirSyncResponse {
            more_results,
            cookie: usn.to_be_bytes().to_vec(),
        };
        match Control::from_value(&response, false) {
            Ok(control) => messages.push(done(LdapResult::success(), vec![control])),
            Err(error) => messages.push(done(
                LdapResult::new(ResultCode::OPERATIONS_ERROR, error.to_string()),
                Vec::new(),
            )),
        }
        messages
    }

    /// The entries a search returns, with the attributes it asks for.
    fn select(
        &self,
        directory: &Directory,
        request: &SearchRequest,
        sort: Option<&SortRequest>,
        vlv: Option<&VlvRequest>,
        scoping: &Scoping<'_>,
    ) -> Result<Selection, LdapResult> {
        let (manage, asq) = (scoping.manage, scoping.asq);
        let Some(base) = dn::normalize(&request.base_object) else {
            return Err(LdapResult::new(
                ResultCode::INVALID_DN_SYNTAX,
                format!("invalid DN: {}", request.base_object),
            ));
        };
        if base.is_empty() && request.scope == SearchScope::BaseObject {
            if let Some(netlogon) = &self.server.config.netlogon
                && let [asked] = request.attributes.as_slice()
                && asked.eq_ignore_ascii_case(NetlogonResponse::ATTRIBUTE)
            {
                return Ok(Selection {
                    entries: vec![ping(netlogon, &request.filter)?],
                    view: None,
                    references: Vec::new(),
                    asq: None,
                });
            }
            let mut root = root_dse(directory, self.server.config.netlogon.as_ref());
            if request
                .attributes
                .iter()
                .any(|asked| asked.eq_ignore_ascii_case("tokenGroups"))
            {
                root.attributes.extend(token_groups(directory, self.bound.as_deref()));
            }
            let entries = matching::matches(&request.filter, &root)
                .then(|| self.project(&root, request))
                .into_iter()
                .collect();
            return Ok(Selection {
                entries,
                view: None,
                references: Vec::new(),
                asq: None,
            });
        }
        // With deleted objects shown, a base may be a deleted object or hold some (`CN=Deleted Objects`).
        let deleted: Vec<(String, &Entry)> = if scoping.show_deleted {
            directory
                .deleted()
                .filter_map(|entry| Some((dn::normalize(&entry.dn)?, entry)))
                .filter(|(key, _)| dn::is_under(key, &base))
                .collect()
        } else {
            Vec::new()
        };
        // As on a domain controller's port 389, the empty base holds nothing below it unless the phantom root
        // flag asks for every naming context.
        if (base.is_empty() && !scoping.phantom_root)
            || (!base.is_empty() && directory.entry_by_key(&base).is_none() && deleted.is_empty())
        {
            return Err(directory.no_such_object(&base, &request.base_object));
        }
        let depth = dn::rdns(&base).len();
        // RFC 3296: a referral object in scope is a continuation reference, whatever the filter, and what lies
        // below it is held by another server; ManageDsaIT makes referral objects plain entries.
        let reference_scope = match request.scope {
            SearchScope::BaseObject => None,
            SearchScope::SingleLevel => Some("base"),
            _ => Some("sub"),
        };
        let mut entries: Vec<&Entry> = Vec::new();
        let mut references = Vec::new();
        // An attribute scoped query searches the entries that the base's attribute names instead of the
        // subtree; one it names that the directory does not hold makes the result partial.
        let mut asq_result = None;
        if let Some(attribute) = asq {
            let mut result = ResultCode::SUCCESS;
            let named = directory
                .entry_by_key(&base)
                .map_or(&[][..], |entry| entry.values(attribute));
            for value in named {
                let entry = dn::normalize(&String::from_utf8_lossy(value)).and_then(|key| directory.entry_by_key(&key));
                match entry {
                    Some(entry) if matching::matches(&request.filter, entry) => entries.push(entry),
                    Some(_) => {}
                    None => result = ResultCode::AFFECTS_MULTIPLE_DSAS,
                }
            }
            asq_result = Some(result);
        }
        let subtree = if asq.is_some() {
            None
        } else {
            Some(directory.subtree(&base))
        };
        for (key, entry) in subtree.into_iter().flatten() {
            let below = dn::rdns(key).len() - depth;
            let in_scope = match request.scope {
                SearchScope::BaseObject => below == 0,
                SearchScope::SingleLevel => below == 1,
                _ => true,
            };
            if !in_scope {
                continue;
            }
            if !manage && let Some((at, urls)) = directory.referral_above(key) {
                let nested = dn::parent(key)
                    .and_then(|parent| directory.referral_above(parent))
                    .is_some();
                if at == key && !nested {
                    references.push(urls.iter().map(|url| retarget(url, "", reference_scope)).collect());
                }
                continue;
            }
            if matching::matches(&request.filter, entry) {
                entries.push(entry);
            }
        }
        if asq.is_none() {
            for (key, entry) in &deleted {
                let below = dn::rdns(key).len().saturating_sub(depth);
                let in_scope = match request.scope {
                    SearchScope::BaseObject => below == 0,
                    SearchScope::SingleLevel => below == 1,
                    _ => true,
                };
                if in_scope && matching::matches(&request.filter, entry) {
                    entries.push(entry);
                }
            }
        }
        if let Some(sort) = sort {
            // A stable sort: entries that compare equal keep the directory's order.
            entries.sort_by(|a, b| {
                sort.keys
                    .iter()
                    .map(|key| {
                        let order = compare_by(a, b, &key.attribute_type);
                        if key.reverse_order { order.reverse() } else { order }
                    })
                    .find(|order| order.is_ne())
                    .unwrap_or(core::cmp::Ordering::Equal)
            });
        }
        let view = match (vlv, sort) {
            (Some(vlv), Some(sort)) => {
                let (range, response) = view(&entries, vlv, sort);
                entries = entries.get(range).unwrap_or_default().to_vec();
                Some(response)
            }
            _ => None,
        };
        let entries = entries.into_iter().map(|entry| self.project(entry, request)).collect();
        Ok(Selection {
            entries,
            view,
            references: if scoping.domain_scope { Vec::new() } else { references },
            asq: asq_result,
        })
    }

    /// The attributes of `entry` that the search asks for, cut to ranges of values.
    fn project(&self, entry: &Entry, request: &SearchRequest) -> SearchResultEntry {
        let max = self.server.config.max_value_range.max(1);
        let all = request.attributes.is_empty() || request.attributes.iter().any(|a| a == "*" || a == "+");
        let mut attributes = Vec::new();
        for attribute in &entry.attributes {
            if attribute.attr_type.eq_ignore_ascii_case(PASSWORD_ATTRIBUTE)
                || attribute.attr_type.eq_ignore_ascii_case(TIME_TO_DIE_ATTRIBUTE)
            {
                continue;
            }
            let asked = request.attributes.iter().find_map(|asked| {
                if asked.eq_ignore_ascii_case(&attribute.attr_type) {
                    return Some(ValueRange::from(0));
                }
                let (name, range) = ValueRange::parse_description(asked)?;
                name.eq_ignore_ascii_case(&attribute.attr_type).then_some(range)
            });
            let range = match asked {
                Some(range) => range,
                None if all => ValueRange::from(0),
                None => continue,
            };
            if let Some(attribute) = cut(attribute, range, max, request.types_only) {
                attributes.push(attribute);
            }
        }
        // entryTTL is constructed: only when asked for by name.
        if request.attributes.iter().any(|a| a.eq_ignore_ascii_case("entryTTL"))
            && let Some(ttl) = entry_ttl(entry)
        {
            let values: Vec<Vec<u8>> = if request.types_only {
                Vec::new()
            } else {
                vec![ttl.to_string().into_bytes()]
            };
            attributes.push(PartialAttribute::new("entryTTL", values));
        }
        SearchResultEntry {
            object_name: entry.dn.clone(),
            attributes,
        }
    }
}

/// The values of `attribute` in `range`, at most `max`; `None` when the range starts past the last value.
fn cut(attribute: &PartialAttribute, range: ValueRange, max: u32, types_only: bool) -> Option<PartialAttribute> {
    let count = u32::try_from(attribute.values.len()).unwrap_or(u32::MAX);
    let ranged = range != ValueRange::from(0) || count > max;
    if !ranged {
        let values = if types_only {
            Vec::new()
        } else {
            attribute.values.clone()
        };
        return Some(PartialAttribute {
            attr_type: attribute.attr_type.clone(),
            values,
        });
    }
    if range.low >= count {
        return None;
    }
    let high = range
        .high
        .unwrap_or(u32::MAX)
        .min(count - 1)
        .min(range.low.saturating_add(max - 1));
    let returned = if high == count - 1 {
        ValueRange::from(range.low)
    } else {
        ValueRange {
            low: range.low,
            high: Some(high),
        }
    };
    let (low, high) = (
        usize::try_from(range.low).unwrap_or(usize::MAX),
        usize::try_from(high).unwrap_or(usize::MAX),
    );
    let values = if types_only {
        Vec::new()
    } else {
        attribute.values.get(low..=high).unwrap_or_default().to_vec()
    };
    Some(PartialAttribute {
        attr_type: returned.describe(&attribute.attr_type),
        values,
    })
}

/// The next connection of `listener`. Errors that concern one connection (aborted or reset before it was
/// accepted, which a loaded Windows machine reports) or a passing shortage (no socket or file handle left, retried
/// after a pause) do not end the listener; others do.
pub(crate) async fn accept(listener: &TcpListener) -> io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
    // EMFILE and ENFILE, and Windows' WSAEMFILE and WSAENOBUFS.
    const SHORTAGES: [i32; 4] = [24, 23, 10024, 10055];
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // The last segment of a response does not wait for the client to acknowledge those before it.
                let _ = stream.set_nodelay(true);
                return Ok((stream, peer));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                tracing::debug!(%error, "a connection failed before it was accepted");
            }
            Err(error) if error.raw_os_error().is_some_and(|code| SHORTAGES.contains(&code)) => {
                tracing::debug!(%error, "accepting again shortly");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// The hash of a certificate for `tls-server-end-point` ([RFC 5929] 4.1): with the hash of its signature
/// algorithm, and SHA-256 when that is MD5 or SHA-1, or when the algorithm names no
/// hash (ML-DSA, for which the RFC defines none) or cannot be determined.
///
/// [RFC 5929]: https://www.rfc-editor.org/rfc/rfc5929
fn certificate_hash(der: &[u8]) -> Vec<u8> {
    use picky::hash::HashAlgorithm;
    use picky::signature::SignatureAlgorithm;

    let signature = picky::x509::Cert::from_der(der)
        .ok()
        .and_then(|cert| SignatureAlgorithm::from_algorithm_identifier(cert.signature_algorithm()).ok());
    let hash = match signature.map(|signature| signature.hash_algorithm()) {
        None | Some(HashAlgorithm::MD5 | HashAlgorithm::SHA1) => HashAlgorithm::SHA2_256,
        Some(hash) => hash,
    };
    hash.digest(der)
}

/// The certificate the client sent in the TLS handshake, if any.
fn client_certificate<S>(stream: &tokio_rustls::server::TlsStream<S>) -> Option<Vec<u8>> {
    let (_, connection) = stream.get_ref();
    connection
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|certificate| certificate.to_vec())
}

fn entry_message(id: u32, entry: SearchResultEntry) -> LdapMessage {
    LdapMessage::new(id, ProtocolOp::SearchResultEntry(entry))
}

fn reference_message(id: u32, uris: Vec<String>) -> LdapMessage {
    LdapMessage::new(id, ProtocolOp::SearchResultReference(SearchResultReference { uris }))
}

/// The extended DN control (`LDAP_SERVER_EXTENDED_DN_OID`): the entry's DN and the values of its DN-valued
/// attributes ([`DN_ATTRIBUTES`]) that name entries of the directory become `<GUID=…>;<SID=…>;dn`, from those
/// entries' `objectGUID` and `objectSid`.
fn extend_dns(directory: &Directory, format: ExtendedDnFormat, entry: &mut SearchResultEntry) {
    let extend = |dn: &str| {
        let entry = directory.entry_by_key(&dn::normalize(dn)?)?;
        let first = |name| entry.values(name).first().map(Vec::as_slice);
        Some(extended_dn(format, first("objectGUID"), first("objectSid"), &entry.dn))
    };
    if let Some(name) = extend(&entry.object_name) {
        entry.object_name = name;
    }
    for attribute in &mut entry.attributes {
        let name = attribute.attr_type.split(';').next().unwrap_or_default();
        if !DN_ATTRIBUTES.iter().any(|a| a.eq_ignore_ascii_case(name)) {
            continue;
        }
        for value in &mut attribute.values {
            if let Some(extended) = core::str::from_utf8(value).ok().and_then(extend) {
                *value = extended.into_bytes();
            }
        }
    }
}

/// What changes the set of entries a search looks at.
struct Scoping<'a> {
    /// ManageDsaIT: referral objects are plain entries.
    manage: bool,
    /// `LDAP_SERVER_SHOW_DELETED` (or `SHOW_RECYCLED`): deleted objects are searched too.
    show_deleted: bool,
    /// The source attribute of an attribute scoped query.
    asq: Option<&'a str>,
    /// `LDAP_SERVER_DOMAIN_SCOPE_OID`, or the domain scope flag of `LDAP_SERVER_SEARCH_OPTIONS_OID`: no
    /// continuation references.
    domain_scope: bool,
    /// The phantom root flag of `LDAP_SERVER_SEARCH_OPTIONS_OID`: a search from the empty base covers every
    /// naming context.
    phantom_root: bool,
}

/// The domain scope and phantom root a search's controls ask for: `LDAP_SERVER_DOMAIN_SCOPE_OID` and the flags
/// of `LDAP_SERVER_SEARCH_OPTIONS_OID`.
fn search_options(controls: &[Control]) -> Result<(bool, bool), LdapResult> {
    let options = find_control::<SearchOptions>(controls)
        .map_err(|e| LdapResult::new(ResultCode::PROTOCOL_ERROR, format!("search options control: {e}")))?
        .map(|options| options.flags)
        .unwrap_or_default();
    let domain_scope = options.contains(SearchOptionsFlags::DOMAIN_SCOPE)
        || controls.iter().any(|c| c.control_type == LDAP_SERVER_DOMAIN_SCOPE_OID);
    Ok((domain_scope, options.contains(SearchOptionsFlags::PHANTOM_ROOT)))
}

/// Whether the controls ask to see deleted objects.
fn shows_deleted(controls: &[Control]) -> bool {
    controls
        .iter()
        .any(|c| c.control_type == LDAP_SERVER_SHOW_DELETED_OID || c.control_type == LDAP_SERVER_SHOW_RECYCLED_OID)
}

/// A modify that restores a deleted object ([MS-ADTS] 3.1.1.5.3.7): it removes `isDeleted` and replaces
/// `distinguishedName` with the new DN. Returns that DN and the other changes.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
fn undelete_request(changes: &[Change]) -> Option<(String, Vec<Change>)> {
    let is = |change: &Change, name: &str| change.modification.attr_type.eq_ignore_ascii_case(name);
    let removes_flag = changes
        .iter()
        .any(|c| is(c, "isDeleted") && c.operation == ModifyOperation::Delete);
    let new_dn = changes.iter().find_map(|c| {
        (is(c, "distinguishedName") && c.operation == ModifyOperation::Replace)
            .then(|| c.modification.values.first())
            .flatten()
            .map(|value| String::from_utf8_lossy(value).into_owned())
    })?;
    let rest = changes
        .iter()
        .filter(|c| !is(c, "isDeleted") && !is(c, "distinguishedName"))
        .cloned()
        .collect();
    removes_flag.then_some((new_dn, rest))
}

/// What a search selects.
struct Selection {
    entries: Vec<SearchResultEntry>,
    /// The virtual list view's response, for a virtual list view.
    view: Option<VlvResponse>,
    /// Continuation references (RFC 3296).
    references: Vec<Vec<String>>,
    /// The result of an attribute scoped query, for one.
    asq: Option<ResultCode>,
}

/// The attributes whose values are DNs, which an attribute scoped query may follow when an entry has no value.
const DN_ATTRIBUTES: [&str; 8] = [
    "member",
    "memberOf",
    "manager",
    "directReports",
    "managedBy",
    "owner",
    "seeAlso",
    "distinguishedName",
];

/// Why an attribute scoped query on `attribute` of the entry at `base` cannot run: `invalidAttributeSyntax`
/// when the attribute is not DN-valued (this server has no schema: it is DN-valued when every value of the
/// entry is a DN, or, without values, when it is one of [`DN_ATTRIBUTES`]). `None` when it can run, or when the
/// base does not exist, which the search reports.
fn asq_refusal(directory: &Directory, base: &str, attribute: &str) -> Option<ResultCode> {
    let entry = directory.entry_by_key(&dn::normalize(base)?)?;
    let values = entry.values(attribute);
    let dn_valued = if values.is_empty() {
        DN_ATTRIBUTES.iter().any(|a| a.eq_ignore_ascii_case(attribute))
    } else {
        values.iter().all(|value| {
            core::str::from_utf8(value)
                .ok()
                .and_then(dn::normalize)
                .is_some_and(|key| !key.is_empty())
        })
    };
    (!dn_valued).then_some(ResultCode::INVALID_ATTRIBUTE_SYNTAX)
}

/// The DN an operation acts on, which a referral object may hold elsewhere.
fn target_dn(op: &ProtocolOp) -> Option<&str> {
    match op {
        ProtocolOp::SearchRequest(r) => Some(&r.base_object),
        ProtocolOp::AddRequest(r) => Some(&r.entry),
        ProtocolOp::DelRequest(r) => Some(&r.entry),
        ProtocolOp::ModifyRequest(r) => Some(&r.object),
        ProtocolOp::ModifyDnRequest(r) => Some(&r.entry),
        ProtocolOp::CompareRequest(r) => Some(&r.entry),
        _ => None,
    }
}

/// The `referral` result of an operation on `dn` when a referral object holds it ([RFC 3296] 5.6.1): the
/// object's URLs, each with the RDNs of `dn` below the object put before the URL's DN.
///
/// [RFC 3296]: https://www.rfc-editor.org/rfc/rfc3296
fn referral(directory: &Directory, dn: &str) -> Option<LdapResult> {
    let key = dn::normalize(dn)?;
    let (at, urls) = directory.referral_above(&key)?;
    let below = dn::rdns(&key).len().saturating_sub(dn::rdns(at).len());
    let rdns = dn::rdns(dn);
    let prefix = rdns.get(..below).unwrap_or_default().join(",");
    let mut result = LdapResult::new(ResultCode::REFERRAL, "the entry is held by another server");
    result.referral = Some(urls.iter().map(|url| retarget(url, &prefix, None)).collect());
    Some(result)
}

/// An LDAP URL ([RFC 4516]) with `prefix` (RDNs) put before its DN, when it has one, and its scope set to
/// `scope`, when given.
///
/// [RFC 4516]: https://www.rfc-editor.org/rfc/rfc4516
fn retarget(url: &str, prefix: &str, scope: Option<&str>) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let mut parts: Vec<String> = path.split('?').map(str::to_owned).collect();
    if let Some(dn) = parts.first_mut()
        && !dn.is_empty()
        && !prefix.is_empty()
    {
        *dn = format!("{},{dn}", percent_encode(prefix));
    }
    if let Some(scope) = scope {
        if parts.len() < 3 {
            parts.resize(3, String::new());
        }
        if let Some(part) = parts.get_mut(2) {
            *part = scope.to_owned();
        }
    }
    let path = parts.join("?");
    let path = path.trim_end_matches('?');
    format!("{scheme}://{authority}/{path}")
}

/// Percent-encodes what an LDAP URL's DN may not hold as is ([RFC 4516] 2.1).
///
/// [RFC 4516]: https://www.rfc-editor.org/rfc/rfc4516
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~,=+;".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The mechanism of a bind in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mechanism {
    Sicily,
    GssSpnego,
    Gssapi,
}

/// The diagnostic of a failed security context step; a wrong or missing channel binding as Active Directory
/// words it.
fn accept_error(error: &sspi::Error) -> String {
    if error.error_type == sspi::ErrorKind::BadBindings {
        String::from("80090346: LdapErr: DSID-0C09071F, comment: AcceptSecurityContext error, data 80090346, v65f4")
    } else {
        error.to_string()
    }
}

fn failed_bind(message: &str) -> BindResponse {
    BindResponse {
        result: LdapResult::new(ResultCode::INVALID_CREDENTIALS, message),
        server_sasl_creds: None,
    }
}

fn insufficient_access() -> LdapResult {
    LdapResult::new(ResultCode::INSUFFICIENT_ACCESS_RIGHTS, "bind first")
}

fn password_in_clear() -> LdapResult {
    LdapResult::new(
        ResultCode::UNWILLING_TO_PERFORM,
        "0000001F: SvcErr: DSID-031A126C, problem 5003 (WILL_NOT_PERFORM): unicodePwd needs an encrypted connection",
    )
}

/// The password of a `unicodePwd` attribute.
fn password_value(attribute: &PartialAttribute) -> Result<String, LdapResult> {
    match attribute.values.as_slice() {
        [value] => decode_unicode_pwd(value)
            .ok_or_else(|| LdapResult::new(ResultCode::CONSTRAINT_VIOLATION, "the password is not in quotes")),
        _ => Err(LdapResult::new(
            ResultCode::CONSTRAINT_VIOLATION,
            "one password value is needed",
        )),
    }
}

/// Applies `LDAP_SERVER_SET_OWNER_OID` ([MS-ADTS] 3.1.1.3.4.1.34) to the attributes of an add: the owner of
/// `nTSecurityDescriptor` becomes the control's SID, with the rest of a given descriptor kept.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
fn set_owner(attributes: &mut Vec<PartialAttribute>, controls: &[Control]) -> Result<(), LdapResult> {
    const DESCRIPTOR: &str = "nTSecurityDescriptor";
    let owner = match find_control::<SetOwner>(controls) {
        Ok(Some(owner)) => owner,
        Ok(None) => return Ok(()),
        Err(error) => return Err(LdapResult::new(ResultCode::PROTOCOL_ERROR, error.to_string())),
    };
    let unwilling = |message: String| LdapResult::new(ResultCode::UNWILLING_TO_PERFORM, message);
    let sid = sid_from_string(&owner.sid).ok_or_else(|| unwilling(format!("{:?} is not a SID", owner.sid)))?;
    let index = attributes
        .iter()
        .position(|a| a.attr_type.eq_ignore_ascii_case(DESCRIPTOR));
    let given = index.and_then(|i| attributes[i].values.first().cloned());
    let descriptor = security_descriptor_with_owner(given.as_deref(), &sid)
        .ok_or_else(|| unwilling(String::from("malformed nTSecurityDescriptor")))?;
    match index {
        Some(i) => attributes[i].values = vec![descriptor],
        None => attributes.push(PartialAttribute::new(DESCRIPTOR, [descriptor])),
    }
    Ok(())
}

/// The controls the test server knows, which the rootDSE lists as `supportedControl`; a critical control not
/// among them is `unavailableCriticalExtension`, as `LDAP_SERVER_SHUTDOWN_NOTIFY_OID` is from a domain controller
/// to a remote client.
const SUPPORTED_CONTROLS: &[&str] = &[
    PAGED_RESULTS_OID,
    SORT_REQUEST_OID,
    VLV_REQUEST_OID,
    LDAP_SERVER_RANGE_OPTION_OID,
    LDAP_SERVER_DIRSYNC_OID,
    LDAP_SERVER_DIRSYNC_EX_OID,
    LDAP_SERVER_ASQ_OID,
    LDAP_SERVER_EXTENDED_DN_OID,
    LDAP_SERVER_TREE_DELETE_OID,
    LDAP_SERVER_TREE_DELETE_EX_OID,
    LDAP_SERVER_SET_OWNER_OID,
    LDAP_SERVER_SHOW_DELETED_OID,
    LDAP_SERVER_SHOW_RECYCLED_OID,
    LDAP_SERVER_PERMISSIVE_MODIFY_OID,
    LDAP_SERVER_NOTIFICATION_OID,
    LDAP_SERVER_DOMAIN_SCOPE_OID,
    LDAP_SERVER_SEARCH_OPTIONS_OID,
    LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID,
    LDAP_SERVER_POLICY_HINTS_OID,
    LDAP_SERVER_POLICY_HINTS_DEPRECATED_OID,
    LDAP_SERVER_SD_FLAGS_OID,
    LDAP_SERVER_GET_STATS_OID,
    LDAP_SERVER_UPDATE_STATS_OID,
    LDAP_SERVER_QUOTA_CONTROL_OID,
    LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID,
    LDAP_SERVER_VERIFY_NAME_OID,
    // Accepted and ignored, as nothing a client sees depends on them (the input DN only matters to the
    // constructed attributes of read-only domain controllers, which the test server has none of).
    LDAP_SERVER_DN_INPUT_OID,
    LDAP_SERVER_LAZY_COMMIT_OID,
    LDAP_SERVER_SET_CORRELATION_ID_OID,
    // Also accepted and ignored: the test server keeps no replication stamps (force update), quotas (bypass
    // quota), search plans (hints), deactivated or expiring link values, traces; its ranged retrieval returns no error
    // past the last value anyway.
    LDAP_SERVER_FORCE_UPDATE_OID,
    LDAP_SERVER_BYPASS_QUOTA_OID,
    LDAP_SERVER_SEARCH_HINTS_OID,
    LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID,
    LDAP_SERVER_RANGE_RETRIEVAL_NOERR_OID,
    LDAP_SERVER_THREAD_TRACE_OVERRIDE_OID,
    LDAP_SERVER_LINK_TTL_OID,
    MANAGE_DSA_IT_OID,
];

fn is_supported(oid: &str) -> bool {
    SUPPORTED_CONTROLS.contains(&oid)
}

/// `statID`s of `LDAP_SERVER_UPDATE_STATS_OID`; a domain controller ends them with a NUL.
const HIGHEST_USN_STAT: &str = "1.2.840.113556.1.4.2208";
const INVOCATION_ID_STAT: &str = "1.2.840.113556.1.4.2209";

/// The number of entries in a search's scope: what a domain controller visits without an index.
fn scope_len(directory: &Directory, request: &SearchRequest) -> usize {
    let Some(base) = dn::normalize(&request.base_object) else {
        return 0;
    };
    if base.is_empty() && request.scope == SearchScope::BaseObject {
        return 1;
    }
    let depth = dn::rdns(&base).len();
    directory
        .subtree(&base)
        .filter(|(key, _)| match request.scope {
            SearchScope::BaseObject => *key == base,
            SearchScope::SingleLevel => dn::rdns(key).len() == depth + 1,
            _ => true,
        })
        .count()
}

/// The window of a virtual list view over the sorted `entries` ([draft-ietf-ldapext-ldapv3-vlv]), and the
/// response that describes it. The target is a 1-based position: an offset scaled from the client's estimate of
/// the list's size to the real one (0 and anything past the end are the last entry), or the first entry whose
/// first sort key is at least a value (one past the last when none is); the window
/// spans `before_count` entries before it and `after_count` after.
///
/// [draft-ietf-ldapext-ldapv3-vlv]: https://datatracker.ietf.org/doc/html/draft-ietf-ldapext-ldapv3-vlv-09
fn view(entries: &[&Entry], vlv: &VlvRequest, sort: &SortRequest) -> (core::ops::Range<usize>, VlvResponse) {
    let count = entries.len();
    let mut response = VlvResponse {
        target_position: 0,
        content_count: u32::try_from(count).unwrap_or(u32::MAX),
        result: ResultCode::SUCCESS,
        context_id: None,
    };
    let target = match &vlv.target {
        // An offset of 0 is the last entry, as Active Directory answers it.
        VlvTarget::ByOffset { offset: 0, .. } => count.max(1),
        VlvTarget::ByOffset { offset, content_count } => {
            let offset = usize::try_from(*offset).unwrap_or(usize::MAX);
            let estimate = usize::try_from(*content_count).unwrap_or(usize::MAX);
            let position = if estimate == 0 || estimate == count {
                offset
            } else if offset >= estimate {
                count
            } else {
                // Si = Sc * (Ci / Cc), rounded, at least 1.
                (offset.saturating_mul(count).saturating_add(estimate / 2) / estimate).max(1)
            };
            position.min(count.max(1))
        }
        VlvTarget::GreaterThanOrEqual(value) => {
            let key = sort.keys.first();
            let at_least = |entry: &&Entry| {
                key.is_some_and(|key| {
                    let smallest = matching::visible(entry, &key.attribute_type)
                        .iter()
                        .min_by(|x, y| compare_values(x, y))
                        .cloned();
                    smallest.is_some_and(|v| {
                        let order = compare_values(&v, value);
                        if key.reverse_order {
                            order.is_le()
                        } else {
                            order.is_ge()
                        }
                    })
                })
            };
            // Past the end when no entry qualifies.
            entries.iter().position(at_least).map_or(count + 1, |index| index + 1)
        }
    };
    response.target_position = u32::try_from(target).unwrap_or(u32::MAX);
    let first = target
        .saturating_sub(usize::try_from(vlv.before_count).unwrap_or(usize::MAX))
        .max(1);
    let last = target
        .saturating_add(usize::try_from(vlv.after_count).unwrap_or(usize::MAX))
        .min(count);
    (first - 1..last.max(first - 1), response)
}

/// Orders two values of an attribute: integers first, numerically, then the others, case-insensitively. (Comparing
/// an integer with another value as text would not be a total order: `9 < 10 < 1a < 9`.)
fn compare_values(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let integer = |v: &[u8]| core::str::from_utf8(v).ok()?.parse::<i64>().ok();
    match (integer(a), integer(b)) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => core::cmp::Ordering::Less,
        (None, Some(_)) => core::cmp::Ordering::Greater,
        (None, None) => a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()),
    }
}

/// Orders two entries by an attribute, as a server-side sort ([RFC 2891]) does: by the smallest value of each,
/// numerically when both are integers and case-insensitively otherwise; an entry without the attribute comes
/// after every entry with it.
///
/// [RFC 2891]: https://www.rfc-editor.org/rfc/rfc2891
fn compare_by(a: &Entry, b: &Entry, attribute: &str) -> core::cmp::Ordering {
    use core::cmp::Ordering;

    let smallest = |entry: &Entry| {
        matching::visible(entry, attribute)
            .iter()
            .min_by(|x, y| compare_values(x, y))
            .cloned()
    };
    match (smallest(a), smallest(b)) {
        (Some(a), Some(b)) => compare_values(&a, &b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// The response that carries `result` for a request, or `None` for a request without one.
fn response_op(request: &ProtocolOp, result: LdapResult) -> Option<ProtocolOp> {
    Some(match request {
        ProtocolOp::BindRequest(_) => ProtocolOp::BindResponse(BindResponse {
            result,
            server_sasl_creds: None,
        }),
        ProtocolOp::SearchRequest(_) => ProtocolOp::SearchResultDone(result),
        ProtocolOp::ModifyRequest(_) => ProtocolOp::ModifyResponse(result),
        ProtocolOp::AddRequest(_) => ProtocolOp::AddResponse(result),
        ProtocolOp::DelRequest(_) => ProtocolOp::DelResponse(result),
        ProtocolOp::ModifyDnRequest(_) => ProtocolOp::ModifyDnResponse(result),
        ProtocolOp::CompareRequest(_) => ProtocolOp::CompareResponse(result),
        ProtocolOp::ExtendedRequest(_) => ProtocolOp::ExtendedResponse(ExtendedResponse {
            result,
            response_name: None,
            response_value: None,
        }),
        _ => return None,
    })
}

/// The users NTLM can authenticate: the entries with an account name and a password.
fn ntlm_users(directory: &Directory) -> Vec<NtlmUser> {
    directory
        .subtree("")
        .filter_map(|(_, entry)| {
            let text = |attribute| {
                entry
                    .values(attribute)
                    .first()
                    .and_then(|v| String::from_utf8(v.clone()).ok())
            };
            Some(NtlmUser {
                account: text(ACCOUNT_ATTRIBUTE)?,
                password: text(PASSWORD_ATTRIBUTE)?,
            })
        })
        .collect()
}

/// `tokenGroups` of the rootDSE ([MS-ADTS] 3.1.1.3.2.41): the `objectSid` of the bound user, then those of its primary
/// group and of the groups that have it as a member, directly or not. `None` for a user without `objectSid`.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
fn token_groups(directory: &Directory, bound: Option<&str>) -> Option<PartialAttribute> {
    const ANONYMOUS: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0];
    let Some(bound) = bound else {
        return Some(PartialAttribute::new("tokenGroups", [ANONYMOUS.to_vec()]));
    };
    let key = dn::normalize(bound)?;
    let user = directory.entry_by_key(&key)?;
    let user_sid = user.values("objectSid").first()?;
    let mut sids = vec![user_sid.clone()];
    if let Some(rid) = user
        .values("primaryGroupID")
        .first()
        .and_then(|rid| core::str::from_utf8(rid).ok()?.parse::<u32>().ok())
        && let Some((domain, _)) = user_sid.split_last_chunk::<4>()
    {
        sids.push([domain, &rid.to_le_bytes()].concat());
    }
    let mut members = vec![key];
    let mut next = 0;
    while let Some(member) = members.get(next).cloned() {
        next += 1;
        for (group_key, group) in directory.subtree("") {
            let has_member = group
                .values("member")
                .iter()
                .filter_map(|dn| dn::normalize(core::str::from_utf8(dn).ok()?))
                .any(|dn| dn == member);
            if has_member && !members.iter().any(|known| known == group_key) {
                members.push(group_key.to_owned());
                sids.extend(group.values("objectSid").first().cloned());
            }
        }
    }
    Some(PartialAttribute::new("tokenGroups", sids))
}

/// The answer to an LDAP ping ([MS-ADTS] 6.3.3.2). The filter is no filter here: its items are the arguments. Without
/// the attribute, when they do not suit the server (section 6.3.3.3).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
fn ping(netlogon: &NetlogonResponse, filter: &Filter) -> Result<SearchResultEntry, LdapResult> {
    let items = if let Filter::And(items) = filter {
        items.as_slice()
    } else {
        &[]
    };
    let argument = |name: &str| {
        items.iter().find_map(|item| match item {
            Filter::EqualityMatch(ava) if ava.attribute_desc.eq_ignore_ascii_case(name) => {
                Some(ava.assertion_value.as_slice())
            }
            _ => None,
        })
    };
    // Only the kind of response of NETLOGON_NT_VERSION_5EX.
    let is_known = argument("NtVer")
        .and_then(<[u8]>::first)
        .is_some_and(|version| version & 4 != 0);
    let is_served =
        argument("DnsDomain").is_none_or(|domain| domain.eq_ignore_ascii_case(netlogon.dns_domain_name.as_bytes()));
    let mut attributes = Vec::new();
    if is_known && is_served {
        let value = netlogon
            .encode()
            .map_err(|error| LdapResult::new(ResultCode::OTHER, error.to_string()))?;
        attributes.push(PartialAttribute::new(NetlogonResponse::ATTRIBUTE, [value]));
    }
    Ok(SearchResultEntry {
        object_name: String::new(),
        attributes,
    })
}

/// The rootDSE, built from the directory.
fn root_dse(directory: &Directory, netlogon: Option<&NetlogonResponse>) -> Entry {
    let mut attributes = vec![
        PartialAttribute::new("objectClass", ["top"]),
        PartialAttribute::new("supportedLDAPVersion", ["3"]),
        PartialAttribute::new("supportedControl", SUPPORTED_CONTROLS.iter().copied()),
        PartialAttribute::new("highestCommittedUSN", [directory.highest_usn().to_string()]),
        PartialAttribute::new(
            "supportedExtension",
            [
                WHO_AM_I_OID,
                START_TLS_OID,
                LDAP_SERVER_FAST_BIND_OID,
                LDAP_TTL_REFRESH_OID,
                LDAP_SERVER_BATCH_REQUEST_OID,
            ],
        ),
        PartialAttribute::new("supportedSASLMechanisms", [GSSAPI, GSS_SPNEGO, EXTERNAL]),
        PartialAttribute::new("vendorName", ["IronLDAP test server"]),
    ];
    if let Some(netlogon) = netlogon.filter(|netlogon| !netlogon.dns_host_name.is_empty()) {
        attributes.push(PartialAttribute::new("dnsHostName", [netlogon.dns_host_name.as_str()]));
    }
    let contexts = directory.naming_contexts();
    if !contexts.is_empty() {
        attributes.push(PartialAttribute::new(
            "namingContexts",
            contexts.iter().map(String::as_str),
        ));
        attributes.push(PartialAttribute::new("defaultNamingContext", [contexts[0].as_str()]));
        // The configuration of a forest, when the directory has one.
        if let Some(configuration) = contexts.iter().find(|context| {
            dn::rdns(context)
                .first()
                .is_some_and(|rdn| rdn.eq_ignore_ascii_case("CN=Configuration"))
        }) {
            attributes.push(PartialAttribute::new(
                "configurationNamingContext",
                [configuration.as_str()],
            ));
        }
    }
    Entry {
        dn: String::new(),
        attributes,
    }
}

#[cfg(test)]
mod tests {
    use core::cmp::Ordering;

    use super::*;

    /// The order of values is total, as `sort_by` needs: integers, then the rest.
    #[test]
    fn values_have_a_total_order() {
        for pair in ["9", "10", "1a", "A", "b"].windows(2) {
            assert_eq!(compare_values(pair[0].as_bytes(), pair[1].as_bytes()), Ordering::Less);
        }
        assert_eq!(compare_values(b"9", b"1a"), Ordering::Less);
        assert_eq!(compare_values(b"1a", b"9"), Ordering::Greater);
    }
}
