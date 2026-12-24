//! The client handle: connection, operations and searches.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use ironldap_connector::{Bind, BindStep, ResultLimits, ResultTally, RootDse, request_refusal};
use ironldap_pdu::ad::{
    AccountName, DirSyncFlags, DirSyncRequest, DirSyncRequestValue, DirSyncResponse, DomainTrust, ForestDomain,
    LDAP_SERVER_RANGE_OPTION_OID, LapsEncryptedPassword, LapsPassword, LogonIdentity, ManagedPassword,
    NetlogonResponse, OptionalFeature, Principal, PrincipalKind, Site, SiteLink, SiteTopology,
};
use ironldap_pdu::controls::PagedResults;
use ironldap_pdu::extended::{BatchResponse, TtlRefreshResponse};
use ironldap_pdu::{
    AddRequest, BindResponse, CompareRequest, Control, DelRequest, ExtendedRequest, ExtendedResponse, Filter,
    LdapMessage, LdapResult, MAX_INT, ModifyDnRequest, ModifyRequest, PartialAttribute, ProtocolOp, ResultCode,
    SearchRequest, SearchResultEntry, SearchScope, ValueRange, find_control,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::config::{Auth, ClientConfig, TlsMode};
use crate::connection::{
    Command, Setup, Unread, UnreadLimit, blocking, bound_by_certificate, into_parts, is_final, needs_dns_host_name,
    new_bind, run, set_spn,
};
use crate::{Error, Result, tls, transport};

/// The final result of an operation and its response controls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub result: LdapResult,
    pub controls: Vec<Control>,
}

struct Inner {
    /// The host and port of the configuration.
    server: (String, u16),
    commands: mpsc::UnboundedSender<Command>,
    /// Set once the connection takes no more requests, though it may not be closed yet.
    is_ended: Arc<AtomicBool>,
    next_id: AtomicU32,
    operation_timeout: Option<Duration>,
    result_limits: ResultLimits,
    tls: bool,
    allow_cleartext_password: bool,
    sasl_layer: AtomicBool,
    /// What a rebind needs; the lock also keeps rebinds one at a time.
    rebind: tokio::sync::Mutex<RebindContext>,
}

struct RebindContext {
    config: ClientConfig,
    certificate_hash: Option<Vec<u8>>,
}

/// A connected (and bound) LDAP client. Clones share the connection; requests from all of them run
/// concurrently, each response going to its request.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for Client {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("tls", &self.inner.tls)
            .field("sasl_layer", &self.has_sasl_layer())
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// The host and port of the configuration it connected with.
    pub(crate) fn server(&self) -> (&str, u16) {
        (&self.inner.server.0, self.inner.server.1)
    }

    pub(crate) fn result_limits(&self) -> ResultLimits {
        self.inner.result_limits
    }

    /// For a call that gathers results.
    fn tally(&self) -> ResultTally {
        ResultTally::new(self.inner.result_limits)
    }

    /// Connects, runs StartTLS or the LDAPS handshake as configured, and binds.
    pub async fn connect(config: &ClientConfig) -> Result<Self> {
        // Before anything that waits, after which this may run on another thread.
        let config = config.for_current_user()?;
        tokio::time::timeout(config.connect_timeout, Self::connect_inner(&config))
            .await
            .map_err(|_| Error::Timeout)?
    }

    async fn connect_inner(config: &ClientConfig) -> Result<Self> {
        Self::over(transport::open(config).await?, config).await
    }

    /// As [`Client::connect`], over a connection to the server the caller opened (such as a gateway's outbound
    /// connection): StartTLS or the LDAPS handshake as `config.tls` says, then the bind. `config.port` is not used.
    pub async fn connect_over<S>(stream: S, config: &ClientConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let config = config.for_current_user()?;
        tokio::time::timeout(config.connect_timeout, Self::over(stream, &config))
            .await
            .map_err(|_| Error::Timeout)?
    }

    pub(crate) async fn over<S>(tcp: S, config: &ClientConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        match config.tls {
            TlsMode::None => Self::setup(Setup::new(tcp), config, None).await,
            TlsMode::StartTls => {
                let mut setup = Setup::new(tcp);
                setup.start_tls().await?;
                let next_id = setup.next_id;
                let stream = tls::connect(setup.stream, &config.host, &config.tls_options).await?;
                let hash = tls::peer_certificate(&stream).map(|der| tls::certificate_hash(&der));
                let mut setup = Setup::new(stream);
                setup.next_id = next_id;
                Self::setup(setup, config, hash).await
            }
            TlsMode::Ldaps => {
                let stream = tls::connect(tcp, &config.host, &config.tls_options).await?;
                let hash = tls::peer_certificate(&stream).map(|der| tls::certificate_hash(&der));
                Self::setup(Setup::new(stream), config, hash).await
            }
        }
    }

    /// Binds on a transport the caller opened (and protected, when `config.tls` is not [`TlsMode::None`]).
    /// `config.host` names the server for the SPN; `config.port` is not used.
    pub async fn connect_with_stream<S>(stream: S, config: &ClientConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let config = config.for_current_user()?;
        tokio::time::timeout(config.connect_timeout, Self::setup(Setup::new(stream), &config, None))
            .await
            .map_err(|_| Error::Timeout)?
    }

    async fn setup<S>(mut setup: Setup<S>, config: &ClientConfig, certificate_hash: Option<Vec<u8>>) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        setup.bind(config, certificate_hash.clone()).await?;
        let Setup {
            stream,
            framer,
            next_id,
        } = setup;
        let sasl_layer = framer.layer.is_some();
        let (commands, receiver) = mpsc::unbounded_channel();
        let is_ended = Arc::new(AtomicBool::new(false));
        let unread = UnreadLimit::new(config.max_unread_bytes);
        tokio::spawn(run(stream, framer, receiver, unread, Arc::clone(&is_ended)));
        Ok(Self {
            inner: Arc::new(Inner {
                server: (config.host.clone(), config.port()),
                commands,
                is_ended,
                next_id: AtomicU32::new(next_id),
                operation_timeout: config.operation_timeout,
                result_limits: config.result_limits,
                tls: config.tls.is_tls(),
                allow_cleartext_password: config.allow_cleartext_password,
                sasl_layer: AtomicBool::new(sasl_layer),
                rebind: tokio::sync::Mutex::new(RebindContext {
                    config: config.clone(),
                    certificate_hash,
                }),
            }),
        })
    }

    /// `true` when the connection is protected by TLS.
    pub fn is_tls(&self) -> bool {
        self.inner.tls
    }

    /// `true` when a SASL security layer signs and encrypts the messages.
    pub fn has_sasl_layer(&self) -> bool {
        self.inner.sasl_layer.load(Ordering::Relaxed)
    }

    /// Binds again on this connection, as `auth` says, with the TLS and SASL settings of the connection's
    /// configuration; a SASL bind replaces the security layer. The other operations started during the rebind are
    /// sent once it is over ([RFC 4511] 4.2.1). When the server refuses the
    /// bind, the connection is anonymous and, as Active Directory does, without security layer. A rebind given up
    /// before the server's answer (the operation timeout, or this future dropped) closes the connection, whose
    /// identity nobody knows.
    ///
    /// Active Directory accepts a new SASL bind on a connection with a security layer only when its rootDSE
    /// lists `LDAP_CAP_ACTIVE_DIRECTORY_LDAP_INTEG_OID`.
    ///
    /// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
    pub async fn rebind(&self, mut auth: Auth) -> Result<()> {
        auth.keep_current_user()?;
        let context = self.inner.rebind.lock().await;
        let mut config = context.config.clone();
        config.auth = auth;
        if needs_dns_host_name(&config) {
            let found = self.root_dse().await?.dns_host_name;
            set_spn(&mut config, found);
        }
        let bind = new_bind(&config, context.certificate_hash.clone())
            .await?
            .ok_or_else(|| Error::Config(String::from("a rebind needs authentication (not Auth::None)")))?;
        match self.run_rebind(bind).await {
            Err(error) if bound_by_certificate(&config, &error) => match self.who_am_i().await {
                Ok(identity) if !identity.is_empty() => Ok(()),
                _ => Err(error),
            },
            other => other,
        }
    }

    async fn run_rebind(&self, bind: Bind) -> Result<()> {
        // Until the end, a failure (or the future being dropped) lets the I/O task read again with its layer.
        let mut guard = EndBindGuard {
            client: self,
            armed: true,
            waiting: false,
            server_ended: false,
            accepted: false,
        };
        let (mut bind, request) = blocking(bind, Bind::start).await?;
        let mut request = request?;
        loop {
            guard.waiting = true;
            let response = self.bind_step(request).await?;
            guard.waiting = false;
            guard.server_ended = bind.is_final_response(&response);
            guard.accepted = guard.server_ended && response.result.result_code == ResultCode::SUCCESS;
            let (returned, step) = blocking(bind, |b: &mut Bind| b.handle_response(response)).await?;
            bind = returned;
            match step? {
                BindStep::Send(next) => {
                    self.command(Command::ContinueBind)?;
                    request = next;
                }
                BindStep::Done(bound) => {
                    let sasl_layer = bound.security_layer.is_some();
                    guard.armed = false;
                    self.command(Command::EndBind {
                        layer: Some(bound.security_layer),
                    })?;
                    self.inner.sasl_layer.store(sasl_layer, Ordering::Relaxed);
                    return Ok(());
                }
            }
        }
    }

    async fn bind_step(&self, request: ironldap_pdu::BindRequest) -> Result<BindResponse> {
        let id = self.next_id()?;
        let (route, receiver) = mpsc::unbounded_channel();
        self.command(Command::Send {
            message: LdapMessage::new(id, ProtocolOp::BindRequest(request)),
            route: Some(route),
            bind: true,
        })?;
        let mut pending = Pending {
            id,
            receiver,
            timeout: self.inner.operation_timeout,
        };
        match pending.recv().await?.protocol_op {
            ProtocolOp::BindResponse(response) => Ok(response),
            other => Err(Error::Protocol(format!("bind answered with {}", other.name()))),
        }
    }

    /// `true` once the connection takes no more requests: it is closed, or about to be.
    pub fn is_closed(&self) -> bool {
        self.inner.is_ended.load(Ordering::Relaxed) || self.inner.commands.is_closed()
    }

    /// Waits until the connection is closed. After [`Client::unbind`], the server then has the last requests: a program
    /// that ends before may lose them.
    pub async fn closed(&self) {
        self.inner.commands.closed().await;
    }

    /// The message id of the next request.
    fn next_id(&self) -> Result<u32> {
        if self.is_closed() {
            return Err(Error::Closed(String::from("the connection is closed")));
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 || id > MAX_INT {
            return Err(Error::Closed(String::from("message ids are exhausted")));
        }
        Ok(id)
    }

    fn command(&self, command: Command) -> Result<()> {
        self.inner
            .commands
            .send(command)
            .map_err(|_| Error::Closed(String::from("the connection is closed")))
    }

    /// Sends a request; returns its message id and the receiver of its responses.
    fn submit(&self, op: ProtocolOp, controls: Vec<Control>) -> Result<Pending> {
        let id = self.next_id()?;
        let (route, receiver) = mpsc::unbounded_channel();
        self.command(Command::Send {
            message: LdapMessage::new(id, op).with_controls(controls),
            route: Some(route),
            bind: false,
        })?;
        Ok(Pending {
            id,
            receiver,
            timeout: self.inner.operation_timeout,
        })
    }

    /// Sends any request and returns its responses as they come, the final one last: for a proxy, or for an
    /// operation the client has no method for. Binds ([`Client::rebind`]), unbind, abandon ([`Client::abandon`])
    /// and StartTLS are refused, since they change the connection itself. Each response must come within the
    /// operation timeout; for a long-lived search, such as a change notification, see [`Exchange::set_timeout`].
    pub fn send(&self, op: ProtocolOp, controls: Vec<Control>) -> Result<Exchange> {
        self.send_or_return(op, controls).map_err(Unsent::into_error)
    }

    /// As [`Client::send`]; gives the request back when the connection was closed before it, so that nothing was sent.
    pub(crate) fn send_or_return(
        &self,
        op: ProtocolOp,
        controls: Vec<Control>,
    ) -> core::result::Result<Exchange, Unsent> {
        if let Some(reason) = request_refusal(&op) {
            return Err(Unsent::Refused(Error::Config(reason.to_owned())));
        }
        let Ok(id) = self.next_id() else {
            return Err(Unsent::Closed(Box::new((op, controls))));
        };
        let (route, receiver) = mpsc::unbounded_channel();
        let command = Command::Send {
            message: LdapMessage::new(id, op).with_controls(controls),
            route: Some(route),
            bind: false,
        };
        if let Err(mpsc::error::SendError(command)) = self.inner.commands.send(command) {
            return Err(match command {
                Command::Send { message, .. } => Unsent::Closed(Box::new((message.protocol_op, message.controls))),
                _ => Unsent::Refused(Error::Closed(String::from("the connection is closed"))),
            });
        }
        Ok(Exchange {
            pending: Some(Pending {
                id,
                receiver,
                timeout: self.inner.operation_timeout,
            }),
            client: self.clone(),
        })
    }

    /// Sends a request and waits for its final response; what comes before it (intermediate responses, the results
    /// of a search) is dropped. Given up, by the operation timeout or because this future is dropped, the request is
    /// abandoned: the server may have run it all the same. Refuses what [`Client::send`] refuses, but for a bind
    /// made by hand, whose response is returned: one that negotiates a security layer needs [`Client::rebind`].
    pub async fn request(&self, op: ProtocolOp, controls: Vec<Control>) -> Result<LdapMessage> {
        if matches!(op, ProtocolOp::BindRequest(_)) {
            return self.submit(op, controls)?.recv().await;
        }
        let mut exchange = self.send(op, controls)?;
        while let Some(message) = exchange.next().await? {
            if is_final(&message.protocol_op) {
                return Ok(message);
            }
        }
        Err(Error::Protocol(String::from("a request without a response")))
    }

    async fn result_of(&self, operation: &'static str, op: ProtocolOp, controls: Vec<Control>) -> Result<Response> {
        let (op, controls) = into_parts(self.request(op, controls).await?);
        let result = op
            .result()
            .cloned()
            .ok_or_else(|| Error::Protocol(format!("{operation} answered with {}", op.name())))?;
        if !result.is_success() {
            return Err(Error::Operation {
                operation,
                result,
                controls,
            });
        }
        Ok(Response { result, controls })
    }

    pub async fn add(&self, request: AddRequest, controls: Vec<Control>) -> Result<Response> {
        self.result_of("add", ProtocolOp::AddRequest(request), controls).await
    }

    pub async fn modify(&self, request: ModifyRequest, controls: Vec<Control>) -> Result<Response> {
        self.result_of("modify", ProtocolOp::ModifyRequest(request), controls)
            .await
    }

    /// Changes a password in Active Directory, knowing the old one ([`ModifyRequest::change_password`]). The
    /// connection must be encrypted, by TLS or a SASL layer that seals: otherwise this is an error, unless
    /// [`ClientConfig::allow_cleartext_password`] is set, and nothing is sent.
    pub async fn change_password(&self, dn: impl Into<String>, old_password: &str, new_password: &str) -> Result<()> {
        self.check_encrypted()?;
        let request = ModifyRequest::change_password(dn, old_password, new_password);
        self.modify(request, Vec::new()).await.map(drop)
    }

    /// Resets a password in Active Directory ([`ModifyRequest::reset_password`]), which needs the "Reset
    /// Password" right on the account. The connection must be encrypted, as for [`Client::change_password`].
    pub async fn reset_password(&self, dn: impl Into<String>, new_password: &str) -> Result<()> {
        self.check_encrypted()?;
        let request = ModifyRequest::reset_password(dn, new_password);
        self.modify(request, Vec::new()).await.map(drop)
    }

    /// Active Directory refuses a password on a connection in clear, but only once it has it.
    fn check_encrypted(&self) -> Result<()> {
        if self.is_tls() || self.has_sasl_layer() || self.inner.allow_cleartext_password {
            return Ok(());
        }
        Err(Error::Config(String::from(
            "without TLS or a SASL layer the new password would go in clear (allow_cleartext_password)",
        )))
    }

    /// A DirSync search of Active Directory ([MS-ADTS] 3.1.1.3.4.1.3): what changed under `request`'s base (a
    /// naming context) since `cookie` (empty the first time), in as many rounds as the server needs. Returns the
    /// changed entries and the cookie to give the next call.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn dirsync(
        &self,
        request: SearchRequest,
        flags: DirSyncFlags,
        cookie: Vec<u8>,
    ) -> Result<(Vec<SearchResultEntry>, Vec<u8>)> {
        let mut cookie = cookie;
        let mut entries = Vec::new();
        let mut tally = self.tally();
        loop {
            let control = DirSyncRequest(DirSyncRequestValue {
                flags,
                max_bytes: 0,
                cookie: cookie.clone(),
            });
            let control = Control::from_value(&control, true).map_err(|e| Error::Protocol(e.to_string()))?;
            let search = self.search(request.clone(), vec![control]).await?;
            let (round, done) = search.collect_within(&mut tally).await?;
            entries.extend(round);
            let response: DirSyncResponse = find_control(&done.controls)
                .map_err(Error::Decode)?
                .ok_or_else(|| Error::Protocol(String::from("a DirSync search answered without its control")))?;
            if !response.more_results {
                return Ok((entries, response.cookie));
            }
            if response.cookie == cookie {
                return Err(Error::Protocol(String::from(
                    "a DirSync search with more results came back with the same cookie",
                )));
            }
            cookie = response.cookie;
        }
    }

    pub async fn delete(&self, entry: impl Into<String>, controls: Vec<Control>) -> Result<Response> {
        let request = DelRequest { entry: entry.into() };
        self.result_of("delete", ProtocolOp::DelRequest(request), controls)
            .await
    }

    pub async fn modify_dn(&self, request: ModifyDnRequest, controls: Vec<Control>) -> Result<Response> {
        self.result_of("modify DN", ProtocolOp::ModifyDnRequest(request), controls)
            .await
    }

    /// Compares an attribute value: `true` for `compareTrue`, `false` for `compareFalse`.
    pub async fn compare(&self, request: CompareRequest, controls: Vec<Control>) -> Result<bool> {
        let (op, controls) = into_parts(self.request(ProtocolOp::CompareRequest(request), controls).await?);
        match op {
            ProtocolOp::CompareResponse(result) if result.result_code == ResultCode::COMPARE_TRUE => Ok(true),
            ProtocolOp::CompareResponse(result) if result.result_code == ResultCode::COMPARE_FALSE => Ok(false),
            ProtocolOp::CompareResponse(result) => Err(Error::Operation {
                operation: "compare",
                result,
                controls,
            }),
            other => Err(Error::Protocol(format!("compare answered with {}", other.name()))),
        }
    }

    /// Runs an extended operation; fails unless the result is success.
    pub async fn extended(
        &self,
        request: ExtendedRequest,
        controls: Vec<Control>,
    ) -> Result<(ExtendedResponse, Vec<Control>)> {
        let (op, controls) = into_parts(self.request(ProtocolOp::ExtendedRequest(request), controls).await?);
        let ProtocolOp::ExtendedResponse(response) = op else {
            return Err(Error::Protocol(format!(
                "extended operation answered with {}",
                op.name()
            )));
        };
        if !response.result.is_success() {
            return Err(Error::Operation {
                operation: "extended operation",
                result: response.result,
                controls,
            });
        }
        Ok((response, controls))
    }

    /// Puts the connection in Active Directory's fast concurrent bind mode ([MS-ADTS] 3.1.1.3.4.2.1), before any
    /// bind: then [`Client::rebind`] with [`Auth::Simple`] checks a name and password without building a
    /// security context, and the connection stays anonymous whatever the binds. Other binds are refused. For
    /// validating many credentials on one connection, over TLS.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn fast_bind(&self) -> Result<()> {
        self.extended(ExtendedRequest::fast_bind(), Vec::new()).await.map(drop)
    }

    /// Refreshes the time to live of the dynamic object `dn` ([RFC 2589]) to `ttl` seconds; returns the time to
    /// live the server granted, which Active Directory raises to its `DynamicObjectMinTTL`.
    ///
    /// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
    pub async fn ttl_refresh(&self, dn: &str, ttl: u32) -> Result<u32> {
        let (response, _) = self.extended(ExtendedRequest::ttl_refresh(dn, ttl), Vec::new()).await?;
        let response = TtlRefreshResponse::decode(&response).map_err(Error::Decode)?;
        Ok(response.response_ttl)
    }

    /// Runs `requests` as one Active Directory batch ([MS-ADTS] 3.1.1.3.4.2.5), each with its controls; their
    /// message IDs in the batch are 1, 2, and so on. The domain controller runs searches, adds, modifies and
    /// deletes in order until one fails, and then undoes the changes of the batch: [`BatchResponse::failure`]
    /// names the request that failed. Another operation fails the whole batch with `unwillingToPerform`. Domain
    /// controllers support batches without listing them in the rootDSE.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn batch(&self, requests: Vec<(ProtocolOp, Vec<Control>)>) -> Result<BatchResponse> {
        let request = ExtendedRequest::batch(&batch_messages(requests)).map_err(Error::Encode)?;
        let (response, _) = self.extended(request, Vec::new()).await?;
        BatchResponse::decode(&response).map_err(Error::Decode)
    }

    /// The authorization identity of the connection ("Who am I?", [RFC 4532]), such as `u:DOMAIN\user`.
    ///
    /// [RFC 4532]: https://www.rfc-editor.org/rfc/rfc4532
    pub async fn who_am_i(&self) -> Result<String> {
        let (response, _) = self.extended(ExtendedRequest::who_am_i(), Vec::new()).await?;
        Ok(response.who_am_i()?)
    }

    /// Reads every value of `attribute` of the entry `dn`, with ranged retrieval ([MS-ADTS] 3.1.1.3.1.3.3): Active
    /// Directory returns at most `MaxValRange` values (1500 by default) of an attribute per search, such as the
    /// `member` attribute of a large group. `page` asks for that many values per search (the server may return
    /// fewer); `None` lets the server choose. The searches carry `LDAP_SERVER_RANGE_OPTION`, so that a last page
    /// that ends exactly at the last value is not an error.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn read_all_values(&self, dn: &str, attribute: &str, page: Option<u32>) -> Result<Vec<Vec<u8>>> {
        let mut values = Vec::new();
        let mut tally = self.tally();
        let mut low = 0u32;
        loop {
            let range = match page {
                Some(page) => ValueRange::sized(low, page.max(1)),
                None => ValueRange::from(low),
            };
            let request = SearchRequest::new(dn, SearchScope::BaseObject, Filter::present("objectClass"))
                .with_attributes([range.describe(attribute)]);
            let controls = vec![Control::new(LDAP_SERVER_RANGE_OPTION_OID, false, None)];
            let search = self.search(request, controls).await?;
            let (entries, _) = search.collect_within(&mut tally).await?;
            let Some(entry) = entries.first() else {
                return Err(Error::Protocol(format!("no entry {dn}")));
            };
            let Some((found, returned)) = entry.ranged_attribute(attribute) else {
                // No value in this range: the attribute is empty, or the last range ended at the last value.
                return Ok(values);
            };
            // A range may come empty: a filtering proxy removes values.
            let follows = returned.low == low && returned.high.is_none_or(|high| high >= low);
            if !follows {
                return Err(Error::Protocol(format!(
                    "the range {returned} of {attribute} does not go on from {low}"
                )));
            }
            values.extend(found.values.iter().cloned());
            match returned.high.and_then(|high| high.checked_add(1)) {
                None => return Ok(values),
                Some(next) => low = next,
            }
        }
    }

    /// Reads the rootDSE.
    pub async fn root_dse(&self) -> Result<RootDse> {
        let mut search = self.search(RootDse::request(), Vec::new()).await?;
        let mut root = None;
        while let Some(item) = search.next().await? {
            let SearchItem::Entry(entry) = item else {
                continue;
            };
            // Any server is asked, before it has shown who it is: it does not get to send entries without end.
            if root.replace(RootDse::from_entry(&entry)).is_some() {
                return Err(Error::Protocol(String::from("more than one rootDSE entry")));
            }
        }
        root.ok_or_else(|| Error::Protocol(String::from("no rootDSE entry")))
    }

    /// The account this connection is bound as and all its groups: with a new connection, that checks a name and a
    /// password. `None` when it is bound as nobody, which is a refused login ([`LogonIdentity::from_entry`]).
    pub async fn logon_identity(&self) -> Result<Option<LogonIdentity>> {
        let search = self.search(LogonIdentity::request(), Vec::new()).await?;
        let (entries, _) = search.collect().await?;
        let [entry] = entries.as_slice() else {
            return Err(Error::Protocol(String::from("not one rootDSE entry")));
        };
        Ok(LogonIdentity::from_entry(entry)?)
    }

    /// Asks a domain controller what it is, with an LDAP ping ([MS-ADTS] 6.3.3), for which it needs no bind: the
    /// names of its domain, its site and that of the client. `None` when the server does not serve `dns_domain`
    /// (`None` for its own domain), or is no domain controller.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn ping(&self, dns_domain: Option<&str>) -> Result<Option<NetlogonResponse>> {
        let search = self.search(NetlogonResponse::request(dns_domain), Vec::new()).await?;
        let (entries, _) = search.collect().await?;
        let value = entries
            .first()
            .and_then(|entry| entry.attribute(NetlogonResponse::ATTRIBUTE)?.values.first());
        Ok(value.map(|value| NetlogonResponse::decode(value)).transpose()?)
    }

    /// The users, computers and groups that `text` may mean, for a user to choose from: see
    /// [`Principal::request`]. At most `limit` of them, 0 for the server's limit. References to other servers are not
    /// followed.
    pub async fn find_principals(
        &self,
        base: &str,
        text: &str,
        kinds: &[PrincipalKind],
        limit: u32,
    ) -> Result<FoundPrincipals> {
        if text.is_empty() || kinds.is_empty() {
            return Err(Error::Config(String::from("no name or no kind to search for")));
        }
        let mut search = self
            .search(Principal::request(base, text, kinds, limit), Vec::new())
            .await?;
        let mut found = FoundPrincipals::default();
        let mut tally = self.tally();
        loop {
            match search.next_within(&mut tally).await {
                Ok(Some(SearchItem::Entry(entry))) => found.principals.extend(Principal::from_entry(&entry)),
                Ok(Some(SearchItem::Reference(_))) => {}
                Ok(None) => return Ok(found),
                Err(error) if error.result_code() == Some(ResultCode::SIZE_LIMIT_EXCEEDED) => {
                    found.has_more = true;
                    return Ok(found);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The users, computers and groups with exactly this name: `DOMAIN\user`, `user@domain`, or `user` alone, below
    /// `base` as for [`Client::find_principals`]. More than one only for a name alone in several domains.
    ///
    /// `domains` are those of the forest ([`Client::forest_domains`]), known by both of their names. For one that this
    /// server does not hold, the error is a referral: ask a global catalog, with an empty `base` and the same
    /// `domains`. For a domain that is not among them it finds nothing: ask a controller of that domain
    /// ([`Client::domain_trusts`]).
    pub async fn find_principals_by_name(
        &self,
        base: &str,
        name: &str,
        domains: &[ForestDomain],
    ) -> Result<Vec<Principal>> {
        let (domain, user) = match AccountName::parse(name) {
            None => return Err(Error::Config(format!("{name:?} is no name of an account"))),
            Some(AccountName::Local(user)) => {
                return self.principals_of(Principal::account_request(base, &user)).await;
            }
            Some(AccountName::DownLevel { domain, user }) => (domain, user),
            Some(AccountName::UserPrincipalName { user, suffix }) => {
                let found = self
                    .principals_of(Principal::user_principal_name_request(base, name))
                    .await?;
                if !found.is_empty() {
                    return Ok(found);
                }
                // Every account also has the name of its domain, which `userPrincipalName` need not say.
                (suffix, user)
            }
        };
        let Some(domain) = domains.iter().find(|known| known.is_named(&domain)) else {
            return Ok(Vec::new());
        };
        let mut found = self
            .principals_of(Principal::account_request(&domain.naming_context, &user))
            .await?;
        // On a global catalog, the search of a domain goes on in those below it.
        found.retain(|principal| ForestDomain::of_entry(domains, &principal.dn) == Some(domain));
        Ok(found)
    }

    async fn principals_of(&self, request: SearchRequest) -> Result<Vec<Principal>> {
        let (entries, _) = self.search(request, Vec::new()).await?.collect().await?;
        Ok(entries.iter().filter_map(Principal::from_entry).collect())
    }

    /// The password of the local administrator of a computer that Windows LAPS manages, from its entry: the clear one,
    /// or else the encrypted one, whose blob `decrypt` decrypts with DPAPI-NG (`NCryptUnprotectSecret`), for which this
    /// library has no function in Rust. `None` when the entry has neither, or does not show them to this account.
    ///
    /// The clear one is as visible as the connection: use TLS, or a bind that encrypts.
    pub async fn read_laps_password<F, D>(&self, computer: &str, decrypt: F) -> Result<Option<LapsPassword>>
    where
        F: FnOnce(Vec<u8>) -> D,
        D: Future<Output = Result<Vec<u8>>>,
    {
        let request = SearchRequest::new(computer, SearchScope::BaseObject, Filter::present("objectClass"))
            .with_attributes([LapsPassword::ATTRIBUTE, LapsEncryptedPassword::ATTRIBUTE]);
        let (entries, _) = self.search(request, Vec::new()).await?.collect().await?;
        let value = |name| {
            let attribute = entries.first()?.attribute(name)?;
            attribute.first_value()
        };
        if let Some(json) = value(LapsPassword::ATTRIBUTE) {
            return Ok(Some(LapsPassword::parse(json)?));
        }
        let Some(encrypted) = value(LapsEncryptedPassword::ATTRIBUTE) else {
            return Ok(None);
        };
        let plaintext = decrypt(LapsEncryptedPassword::decode(encrypted)?.blob).await?;
        Ok(Some(LapsPassword::parse_decrypted(&plaintext)?))
    }

    /// The password of the group managed service account whose entry is `account`. `None` when the entry has none, or does
    /// not show it to this account.
    ///
    /// The connection must be encrypted, with TLS or a bind that encrypts, or Active Directory does not give it.
    /// [`ManagedAccount`](crate::ManagedAccount) logs in with it, and reads it again when it changes.
    pub async fn read_managed_password(&self, account: &str) -> Result<Option<ManagedPassword>> {
        if !self.is_tls() && !self.has_sasl_layer() {
            return Err(Error::Config(String::from(
                "a managed password is read on an encrypted connection only",
            )));
        }
        let request = SearchRequest::new(account, SearchScope::BaseObject, Filter::present("objectClass"))
            .with_attributes([ManagedPassword::ATTRIBUTE]);
        let (entries, _) = self.search(request, Vec::new()).await?.collect().await?;
        let password = entries.into_iter().next().map(ManagedPassword::from_entry);
        Ok(password.transpose()?.flatten())
    }

    /// The domains of the forest, which every domain controller knows. None when the server has no configuration of a
    /// forest; an error on the port of a global catalog, which does not show them.
    pub async fn forest_domains(&self) -> Result<Vec<ForestDomain>> {
        let Some(configuration) = self.root_dse().await?.configuration_naming_context else {
            return Ok(Vec::new());
        };
        let search = self.search(ForestDomain::request(&configuration), Vec::new()).await?;
        let (entries, _) = search.collect().await?;
        let domains: Vec<_> = entries.iter().filter_map(ForestDomain::from_entry).collect();
        if domains.is_empty() {
            return Err(Error::Protocol(String::from(
                "the server shows no domain of the forest: a global catalog does so on its LDAP port only",
            )));
        }
        Ok(domains)
    }

    /// The optional features of the forest, and where they are enabled.
    pub async fn optional_features(&self) -> Result<Vec<OptionalFeature>> {
        let Some(configuration) = self.root_dse().await?.configuration_naming_context else {
            return Ok(Vec::new());
        };
        let search = self
            .search(OptionalFeature::request(&configuration), Vec::new())
            .await?;
        let (entries, _) = search.collect().await?;
        Ok(entries.iter().filter_map(OptionalFeature::from_entry).collect())
    }

    /// The trusts of the domain of this domain controller, inside its forest and outside: whose accounts can be used
    /// here ([`DomainTrust::is_outbound`]), and where those of this domain can.
    /// The port of a global catalog does not show their short names.
    pub async fn domain_trusts(&self) -> Result<Vec<DomainTrust>> {
        let domain = self
            .root_dse()
            .await?
            .default_naming_context
            .ok_or_else(|| Error::Protocol(String::from("the server names no domain")))?;
        let search = self.search(DomainTrust::request(&domain), Vec::new()).await?;
        let (entries, _) = search.collect().await?;
        Ok(entries.iter().filter_map(DomainTrust::from_entry).collect())
    }

    /// The sites of the forest, with their controllers, their subnets and the links between them. What it gives makes the
    /// requests that change them:
    ///
    /// ```ignore
    /// let topology = client.site_topology().await?;
    /// let subnet = SiteSubnet::new(&topology.configuration_naming_context, "10.1.0.0/16".parse()?, topology.site("Paris"));
    /// client.add(subnet.add_request(), Vec::new()).await?;
    /// let mut new = topology.links[0].clone();
    /// new.interval = 15;
    /// if let Some(request) = topology.links[0].changes_to(&new) {
    ///     client.modify(request, Vec::new()).await?;
    /// }
    /// ```
    ///
    /// A subnet and a link are removed with [`delete`](Self::delete); a site is created and removed with
    /// [`create_site`](Self::create_site) and [`remove_site`](Self::remove_site).
    pub async fn site_topology(&self) -> Result<SiteTopology> {
        let configuration = self
            .root_dse()
            .await?
            .configuration_naming_context
            .ok_or_else(|| Error::Protocol(String::from("the server has no configuration of a forest")))?;
        let request = SiteTopology::request(&configuration);
        let mut entries = self.search_paged(request, 500, Vec::new()).collect().await?;
        for entry in &mut entries {
            let attribute = SiteTopology::RANGED_ATTRIBUTE;
            let is_whole = |(_, range): (_, ValueRange)| range.high.is_none();
            if entry.ranged_attribute(attribute).is_none_or(is_whole) {
                continue;
            }
            let values = self.read_all_values(&entry.object_name, attribute, None).await?;
            entry
                .attributes
                .retain(|other| ValueRange::parse_description(&other.attr_type).is_none());
            entry
                .attributes
                .retain(|other| !other.attr_type.eq_ignore_ascii_case(attribute));
            entry.attributes.push(PartialAttribute::new(attribute, values));
        }
        Ok(SiteTopology::from_entries(&configuration, &entries))
    }

    /// Creates a site with its settings and the container of its servers, and adds it to a link, without which its
    /// controllers do not replicate with others. When a step fails, removes what the others created.
    pub async fn create_site(&self, site: &Site, link: Option<&SiteLink>) -> Result<()> {
        let mut created = Vec::new();
        let mut result = Ok(());
        for request in site.add_requests() {
            let dn = request.entry.clone();
            result = self.add(request, Vec::new()).await.map(drop);
            if result.is_err() {
                break;
            }
            created.push(dn);
        }
        if result.is_ok()
            && let Some(link) = link
        {
            let mut new = link.clone();
            new.sites.push(site.dn.clone());
            if let Some(request) = link.changes_to(&new) {
                result = self.modify(request, Vec::new()).await.map(drop);
            }
        }
        if result.is_err() {
            for dn in created.into_iter().rev() {
                // What matters is why the site was not created.
                if let Err(error) = self.delete(dn.as_str(), Vec::new()).await {
                    tracing::warn!(%dn, %error, "Cannot remove a part of a site that was not created");
                }
            }
        }
        result
    }

    /// Removes a site that has no controller; an error, with nothing removed, for one that has. Its subnets stay, without a
    /// site, and its links, without it.
    pub async fn remove_site(&self, dn: &str) -> Result<()> {
        let request = SearchRequest::new(dn, SearchScope::SingleLevel, Filter::present("objectClass"))
            .with_attributes(["objectClass"]);
        let (mut children, _) = self.search(request, Vec::new()).await?.collect().await?;
        // First the containers of servers: a server refuses to delete one that has any, and then nothing is lost.
        let is_container = |entry: &SearchResultEntry| {
            let classes = entry.attribute("objectClass");
            classes.is_some_and(|c| c.str_values().any(|c| c.eq_ignore_ascii_case("serversContainer")))
        };
        children.sort_by_key(|entry| !is_container(entry));
        for child in children {
            self.delete(child.object_name, Vec::new()).await?;
        }
        self.delete(dn, Vec::new()).await.map(drop)
    }

    /// Starts a search; its results arrive through the returned [`Search`]. Each must come within the operation
    /// timeout ([`Search::set_timeout`] changes that), except for a change notification search
    /// ([`Notification`](ironldap_pdu::ad::Notification)), which stays quiet until something changes.
    pub async fn search(&self, request: SearchRequest, controls: Vec<Control>) -> Result<Search> {
        let watches = controls
            .iter()
            .any(|control| control.control_type == ironldap_pdu::ad::LDAP_SERVER_NOTIFICATION_OID);
        let mut pending = self.submit(ProtocolOp::SearchRequest(request), controls)?;
        if watches {
            pending.timeout = None;
        }
        Ok(Search {
            client: self.clone(),
            pending: Some(pending),
            done: None,
        })
    }

    /// A paged search ([RFC 2696]): pages of `page_size` entries, the next one requested as the previous one
    /// ends. `controls` go with every page. A page size of 0 is an error, which the first read returns.
    ///
    /// [RFC 2696]: https://www.rfc-editor.org/rfc/rfc2696
    pub fn search_paged(&self, request: SearchRequest, page_size: u32, controls: Vec<Control>) -> PagedSearch {
        PagedSearch {
            client: self.clone(),
            request,
            page_size,
            controls,
            current: None,
            cookie: Vec::new(),
            pages: 0,
            finished: false,
            last_page: None,
        }
    }

    /// Abandons a request in progress ([RFC 4511] 4.11). The server sends nothing more for it.
    ///
    /// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
    pub fn abandon(&self, message_id: u32) -> Result<()> {
        let id = self.next_id()?;
        self.command(Command::Abandon {
            id: message_id,
            message_id: id,
        })
    }

    /// Sends an unbind request and closes the connection, for every clone of this client. The requests in progress fail.
    pub fn unbind(&self) -> Result<()> {
        let id = self.next_id()?;
        self.inner.is_ended.store(true, Ordering::Relaxed);
        self.command(Command::Unbind { message_id: id })
    }
}

/// Lets the I/O task read again after a failed rebind, unless disarmed. A bind the server ended (refused)
/// leaves the connection without security layer; one the client gave up keeps it, unless the server's answer was
/// still to come: whether the identity and the layer changed is then unknown, and the connection closes.
struct EndBindGuard<'a> {
    client: &'a Client,
    armed: bool,
    /// A bind request was sent and not answered.
    waiting: bool,
    server_ended: bool,
    /// The server ended the bind with success. What it then takes the client for is not what the client asked, when
    /// the client refuses the bind: the server failed to authenticate itself.
    accepted: bool,
}

impl Drop for EndBindGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.waiting {
            let _ = self.client.command(Command::Close {
                reason: "a bind was given up before the server answered it",
            });
            return;
        }
        if self.accepted {
            let _ = self.client.command(Command::Close {
                reason: "the server accepted a bind that the client refused",
            });
            return;
        }
        let layer = if self.server_ended {
            self.client.inner.sasl_layer.store(false, Ordering::Relaxed);
            Some(None)
        } else {
            None
        };
        let _ = self.client.command(Command::EndBind { layer });
    }
}

/// The responses to one request.
struct Pending {
    id: u32,
    receiver: mpsc::UnboundedReceiver<Result<Unread>>,
    timeout: Option<Duration>,
}

impl Pending {
    async fn recv(&mut self) -> Result<LdapMessage> {
        self.recv_sized().await.map(|(message, _)| message)
    }

    /// The next response, and its encoded size.
    async fn recv_sized(&mut self) -> Result<(LdapMessage, usize)> {
        let next = self.receiver.recv();
        let message = match self.timeout {
            Some(timeout) => tokio::time::timeout(timeout, next).await.map_err(|_| Error::Timeout)?,
            None => next.await,
        };
        message
            .unwrap_or_else(|| Err(Error::Closed(String::from("the connection is closed"))))
            .map(Unread::read)
    }
}

/// The responses of a request sent with [`Client::send`]. Dropped before the final one, it abandons the request.
#[derive(Debug)]
pub struct Exchange {
    client: Client,
    pending: Option<Pending>,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Some(pending) = &self.pending {
            let _ = self.client.abandon(pending.id);
        }
    }
}

impl Exchange {
    /// The message id of the request on this connection.
    pub fn message_id(&self) -> Option<u32> {
        self.pending.as_ref().map(|p| p.id)
    }

    /// How long [`Exchange::next`] waits for each response instead of the operation timeout; `None` for a request
    /// that may stay quiet, such as a change notification search.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) {
        if let Some(pending) = &mut self.pending {
            pending.timeout = timeout;
        }
    }

    /// The next response, the final one last; `None` after it. After [`Error::Timeout`] the request is still in
    /// progress: call this again to go on waiting.
    pub async fn next(&mut self) -> Result<Option<LdapMessage>> {
        let Some(pending) = &mut self.pending else {
            return Ok(None);
        };
        let message = pending.recv().await;
        let ended = match &message {
            Ok(message) => is_final(&message.protocol_op),
            Err(Error::Timeout) => false,
            Err(_) => {
                // Unless the connection closed, the server may go on.
                let _ = self.client.abandon(pending.id);
                true
            }
        };
        if ended {
            self.pending = None;
        }
        message.map(Some)
    }
}

/// One result of a search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchItem {
    Entry(SearchResultEntry),
    /// A continuation reference: URIs where the rest of the search can go on.
    Reference(Vec<String>),
}

/// What [`Client::find_principals`] found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FoundPrincipals {
    pub principals: Vec<Principal>,
    /// There are more than the limit: a longer text finds fewer.
    pub has_more: bool,
}

/// A search in progress. Dropping it before the end abandons the search.
#[derive(Debug)]
pub struct Search {
    client: Client,
    pending: Option<Pending>,
    done: Option<Response>,
}

impl core::fmt::Debug for Pending {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pending").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Search {
    /// The message id of the search request.
    pub fn message_id(&self) -> Option<u32> {
        self.pending.as_ref().map(|p| p.id)
    }

    /// How long [`Search::next`] waits for each result instead of the operation timeout; `None` for no limit.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) {
        if let Some(pending) = &mut self.pending {
            pending.timeout = timeout;
        }
    }

    /// The next entry or reference; `None` once the search is done. Fails when the search ends with a result
    /// other than success. After [`Error::Timeout`] the search is still in progress: call this again to go on
    /// waiting, or drop the search to abandon it.
    pub async fn next(&mut self) -> Result<Option<SearchItem>> {
        self.next_within(&mut ResultTally::default()).await
    }

    /// As [`Search::next`], counting what comes. Past the limits the search is still in progress: drop it.
    pub(crate) async fn next_within(&mut self, tally: &mut ResultTally) -> Result<Option<SearchItem>> {
        let Some(pending) = &mut self.pending else {
            return Ok(None);
        };
        let message = loop {
            match pending.recv_sized().await {
                Ok((message, size)) => {
                    if let Err(error) = tally.add(&message, size) {
                        if is_final(&message.protocol_op) {
                            self.pending = None;
                        }
                        return Err(error.into());
                    }
                    if !matches!(message.protocol_op, ProtocolOp::IntermediateResponse(_)) {
                        break message;
                    }
                }
                Err(Error::Timeout) => return Err(Error::Timeout),
                Err(e) => {
                    // Unless the connection closed, the server may go on.
                    let _ = self.client.abandon(pending.id);
                    self.pending = None;
                    return Err(e);
                }
            }
        };
        let (op, controls) = into_parts(message);
        match op {
            ProtocolOp::SearchResultEntry(entry) => Ok(Some(SearchItem::Entry(entry))),
            ProtocolOp::SearchResultReference(reference) => Ok(Some(SearchItem::Reference(reference.uris))),
            ProtocolOp::SearchResultDone(result) => {
                self.pending = None;
                if !result.is_success() {
                    return Err(Error::Operation {
                        operation: "search",
                        result,
                        controls,
                    });
                }
                self.done = Some(Response { result, controls });
                Ok(None)
            }
            other => {
                self.pending = None;
                Err(Error::Protocol(format!("search answered with {}", other.name())))
            }
        }
    }

    /// The final result and controls, once [`Search::next`] returned `None`.
    pub fn done(&self) -> Option<&Response> {
        self.done.as_ref()
    }

    /// Reads the rest of the search: its entries (references are dropped) and its final result.
    ///
    /// An error, such as `sizeLimitExceeded`, loses the entries before it: to keep them, call [`Search::next`].
    /// [`ClientConfig::result_limits`] limits how much it gathers.
    pub async fn collect(self) -> Result<(Vec<SearchResultEntry>, Response)> {
        let mut tally = self.client.tally();
        self.collect_within(&mut tally).await
    }

    async fn collect_within(mut self, tally: &mut ResultTally) -> Result<(Vec<SearchResultEntry>, Response)> {
        let mut entries = Vec::new();
        while let Some(item) = self.next_within(tally).await? {
            if let SearchItem::Entry(entry) = item {
                entries.push(entry);
            }
        }
        let done = self
            .done
            .take()
            .ok_or_else(|| Error::Protocol(String::from("search without a result")))?;
        Ok((entries, done))
    }
}

impl Drop for Search {
    fn drop(&mut self) {
        if let Some(pending) = &self.pending {
            let _ = self.client.abandon(pending.id);
        }
    }
}

/// A paged search: [`PagedSearch::next`] goes through the entries of every page.
#[derive(Debug)]
pub struct PagedSearch {
    client: Client,
    request: SearchRequest,
    page_size: u32,
    controls: Vec<Control>,
    current: Option<Search>,
    cookie: Vec<u8>,
    pages: usize,
    finished: bool,
    last_page: Option<Response>,
}

impl PagedSearch {
    /// The next entry or reference of any page; `None` after the last page.
    pub async fn next(&mut self) -> Result<Option<SearchItem>> {
        self.next_within(&mut ResultTally::default()).await
    }

    async fn next_within(&mut self, tally: &mut ResultTally) -> Result<Option<SearchItem>> {
        loop {
            if self.finished {
                return Ok(None);
            }
            if self.page_size == 0 {
                return Err(Error::Config(String::from("a page size of 0 asks for no entry")));
            }
            let search = match &mut self.current {
                Some(search) => search,
                None => {
                    let paged = PagedResults {
                        size: self.page_size,
                        cookie: core::mem::take(&mut self.cookie),
                    };
                    let mut controls = self.controls.clone();
                    controls.push(Control::from_value(&paged, true)?);
                    let search = self.client.search(self.request.clone(), controls).await?;
                    self.current.insert(search)
                }
            };
            match search.next_within(tally).await {
                Ok(Some(item)) => return Ok(Some(item)),
                Ok(None) => {}
                Err(error) => {
                    self.finished = search.pending.is_none();
                    return Err(error);
                }
            }
            self.last_page = search.done().cloned();
            let done = &self.last_page;
            self.current = None;
            self.pages += 1;
            let response: Option<PagedResults> = match done {
                // Without its cookie, the search would start again.
                Some(done) => find_control(&done.controls).inspect_err(|_| self.finished = true)?,
                None => None,
            };
            match response {
                Some(response) if response.has_more() => self.cookie = response.cookie,
                // The first page may lack it: Active Directory pages everything but its rootDSE.
                None if self.pages > 1 => {
                    self.finished = true;
                    return Err(Error::Protocol(String::from(
                        "a page of a search came without its control: the entries after it are missing",
                    )));
                }
                _ => self.finished = true,
            }
        }
    }

    /// The number of pages received so far.
    pub fn pages(&self) -> usize {
        self.pages
    }

    /// The end of the last page received, whose controls may say more about it; `None` before the first page ends.
    pub fn last_page(&self) -> Option<&Response> {
        self.last_page.as_ref()
    }

    /// Reads every remaining page and returns the entries. [`ClientConfig::result_limits`] limits how much it gathers,
    /// all pages together.
    pub async fn collect(mut self) -> Result<Vec<SearchResultEntry>> {
        let mut entries = Vec::new();
        let mut tally = self.client.tally();
        while let Some(item) = self.next_within(&mut tally).await? {
            if let SearchItem::Entry(entry) = item {
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

/// The messages of a batch: the requests with the message IDs 1, 2, and so on.
fn batch_messages(requests: Vec<(ProtocolOp, Vec<Control>)>) -> Vec<LdapMessage> {
    (1..)
        .zip(requests)
        .map(|(id, (op, controls))| LdapMessage::new(id, op).with_controls(controls))
        .collect()
}

/// Why [`Client::send_or_return`] sent nothing.
pub(crate) enum Unsent {
    /// Not a request to send this way.
    Refused(Error),
    /// The connection was closed before: the request.
    Closed(Box<(ProtocolOp, Vec<Control>)>),
}

impl Unsent {
    pub(crate) fn into_error(self) -> Error {
        match self {
            Self::Refused(error) => error,
            Self::Closed(..) => Error::Closed(String::from("the connection is closed")),
        }
    }
}
