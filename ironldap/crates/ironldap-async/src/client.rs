//! The client: requests over any `futures` stream, several at once through its handles.

use std::cell::{Ref, RefCell};
use std::rc::Rc;

use futures_util::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use ironldap_connector::sspi::{self, NetworkRequest};
use ironldap_connector::{
    AsyncNetworkClient, Bind, BindStep, ConnectorError, LocalBoxFuture, ResultLimits, ResultTally, RootDse,
    request_refusal,
};
use ironldap_pdu::ad::{
    DirSyncFlags, DirSyncRequest, DirSyncRequestValue, DirSyncResponse, LDAP_SERVER_RANGE_OPTION_OID, LogonIdentity,
};
use ironldap_pdu::controls::PagedResults;
use ironldap_pdu::extended::{BatchResponse, TtlRefreshResponse};
use ironldap_pdu::{
    AbandonRequest, AddRequest, CompareRequest, Control, DelRequest, ExtendedRequest, ExtendedResponse, Filter,
    LdapMessage, LdapResult, ModifyDnRequest, ModifyRequest, ProtocolOp, ResultCode, SearchRequest, SearchResultEntry,
    SearchScope, ValueRange, find_control,
};

use crate::mux::Mux;
use crate::{Error, Result};

/// An [`AsyncNetworkClient`] for binds that never reach a KDC (simple, NTLM): any request fails.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoNetwork;

impl AsyncNetworkClient for NoNetwork {
    fn send<'a>(&'a self, _request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        Box::pin(core::future::ready(Err(sspi::Error::new(
            sspi::ErrorKind::NoAuthenticatingAuthority,
            "no KDC is reachable: give a KDC proxy for Kerberos",
        ))))
    }
}

/// The entries, references and final result of a search.
#[derive(Debug, Clone, Default)]
pub struct SearchResult {
    pub entries: Vec<SearchResultEntry>,
    /// The URLs of each continuation reference.
    pub references: Vec<Vec<String>>,
    /// The `searchResDone` result (of the last page, for a paged search).
    pub result: LdapResult,
    /// The controls of the `searchResDone` message.
    pub controls: Vec<Control>,
}

/// An LDAP client over a `futures` stream (a TCP socket, a TLS stream, a browser WebSocket to Devolutions
/// Gateway's `/jet/fwd/tcp` or `/jet/fwd/tls`), with the SASL security layer of the bind when it negotiates one.
/// It spawns nothing and keeps no timer: wrap calls in the caller's timeouts.
///
/// A handle runs one request at a time; [`new_handle`](Self::new_handle) gives another handle on the same
/// connection, whose requests run at the same time (a change notification search on one, other operations on
/// another). Whichever request is polled moves the bytes of all of them: no task runs in the background. A bind
/// changes the identity (and security layer) of every handle: requests sent during a bind go out once it is over.
#[derive(Debug)]
pub struct Client<S> {
    mux: Rc<RefCell<Mux<S>>>,
}

/// Forgets the responses to a request once its exchange ends or is dropped.
struct RouteGuard<'a, S: AsyncRead + AsyncWrite + Unpin> {
    mux: &'a RefCell<Mux<S>>,
    id: u32,
    dropped: OnDrop,
}

/// What dropping an exchange does.
#[derive(Clone, Copy)]
enum OnDrop {
    /// The final response came.
    Finish,
    /// Nothing: the request goes on without this guard.
    Keep,
    /// It has not: ask the server to stop.
    Abandon,
    /// A bind or StartTLS without its answer, which cannot be abandoned (RFC 4511 4.11): the identity and the
    /// protection of the connection are unknown, so it takes no more requests.
    Close,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Drop for RouteGuard<'_, S> {
    fn drop(&mut self) {
        if let Ok(mut mux) = self.mux.try_borrow_mut() {
            match self.dropped {
                OnDrop::Finish => {}
                OnDrop::Keep => return,
                OnDrop::Abandon => return mux.abandon(self.id),
                OnDrop::Close => mux.close("a bind or StartTLS was given up before the server answered it"),
            }
            mux.finish(self.id);
        }
    }
}

/// Hands the transport over to the other handles when a wait is given up: the stream keeps one waker only.
struct WaitGuard<'a, S: AsyncRead + AsyncWrite + Unpin> {
    mux: &'a RefCell<Mux<S>>,
    waits: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Drop for WaitGuard<'_, S> {
    fn drop(&mut self) {
        if self.waits
            && let Ok(mut mux) = self.mux.try_borrow_mut()
        {
            mux.wake_all();
        }
    }
}

/// How far a bind went, for when it fails or is dropped.
enum BindState {
    /// Nothing was sent, or the server waits for the next step: the identity and the layer stay.
    Between,
    /// A request without its answer, or the server accepted a bind that the client did not: nobody knows the identity.
    Unknown,
    /// The server refused the bind: the connection is anonymous, without layer.
    Refused,
    Done,
}

struct BindGuard<'a, S: AsyncRead + AsyncWrite + Unpin> {
    mux: &'a RefCell<Mux<S>>,
    state: BindState,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Drop for BindGuard<'_, S> {
    fn drop(&mut self) {
        if let Ok(mut mux) = self.mux.try_borrow_mut() {
            match self.state {
                BindState::Between => mux.end_bind(None),
                BindState::Unknown => {
                    mux.close("a bind was given up before its end, or the client refused what the server accepted");
                }
                BindState::Refused => mux.end_bind(Some(None)),
                BindState::Done => {}
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// A client on a connected stream, before any bind.
    pub fn new(stream: S) -> Self {
        Self {
            mux: Rc::new(RefCell::new(Mux::new(stream))),
        }
    }

    /// Another handle on this connection: its requests run at the same time as this handle's.
    #[must_use]
    pub fn new_handle(&self) -> Self {
        Self {
            mux: Rc::clone(&self.mux),
        }
    }

    /// Sets the most a request may have received and not read ([`MAX_UNREAD_BYTES`](crate::MAX_UNREAD_BYTES) by default), for every handle
    /// of the connection: past it, the request is abandoned and its next read fails. A request being read never
    /// gets near it (the reader of the transport lets it catch up); one nobody reads, such as a forgotten change
    /// notification search, does.
    pub fn set_max_unread(&self, bytes: usize) {
        self.mux.borrow_mut().max_unread = bytes;
    }

    /// Sets limits on what each call gathers before it returns (a search with all its pages, a DirSync, every value of
    /// an attribute, the responses to a [`request`](Self::request)), for every handle of the connection. Past one, the
    /// call gives the request up and fails with [`Error::LimitExceeded`]. None by default: set them for a server you do
    /// not trust. [`next_response`](Self::next_response) gathers nothing: its caller decides when to stop.
    pub fn set_result_limits(&self, limits: ResultLimits) {
        self.mux.borrow_mut().result_limits = limits;
    }

    /// For a call that gathers results.
    fn tally(&self) -> ResultTally {
        ResultTally::new(self.mux.borrow().result_limits)
    }

    /// How many handles share the connection (this one included).
    pub fn handles(&self) -> usize {
        Rc::strong_count(&self.mux)
    }

    /// `true` once a bind negotiated a SASL security layer (signing and sealing).
    pub fn has_sasl_layer(&self) -> bool {
        self.mux.borrow().layer.is_some()
    }

    /// The connection's state, which this handle must hold alone.
    ///
    /// # Panics
    ///
    /// When other handles share the connection.
    fn into_mux(self) -> Mux<S> {
        match Rc::try_unwrap(self.mux) {
            Ok(mux) => mux.into_inner(),
            Err(_) => panic!("other handles share the LDAP connection"),
        }
    }

    /// The stream, giving up the connection.
    ///
    /// # Panics
    ///
    /// When other handles share the connection.
    pub fn into_inner(self) -> S {
        self.into_mux().stream
    }

    /// Runs a bind to its end: SASL (`GSS-SPNEGO`, `GSSAPI`), Sicily, simple or anonymous. Kerberos reaches the KDC
    /// through `network` (a KDC proxy client in a browser; [`NoNetwork`] when none is needed). A security layer
    /// the bind negotiates protects every message after it. A bind on a bound connection (a rebind) replaces its
    /// identity and layer; when the server refuses it, the connection is anonymous and, as Active Directory does,
    /// without security layer. A bind given up before the server's answer (this future dropped) closes the client,
    /// for every handle: nobody knows the connection's identity.
    pub async fn bind(&mut self, mut bind: Bind, network: &dyn AsyncNetworkClient) -> Result<LdapResult> {
        let mut request = bind.start_async(network).await?;
        let mux = Rc::clone(&self.mux);
        let mut guard = BindGuard {
            mux: &mux,
            state: BindState::Between,
        };
        loop {
            guard.state = BindState::Unknown;
            let messages = self.exchange(ProtocolOp::BindRequest(request), Vec::new()).await?;
            let Some(LdapMessage {
                protocol_op: ProtocolOp::BindResponse(response),
                ..
            }) = messages.into_iter().last()
            else {
                return Err(Error::Protocol(String::from(
                    "a bind request answered without a BindResponse",
                )));
            };
            guard.state = match (bind.is_final_response(&response), response.result.result_code) {
                (false, _) => BindState::Between,
                (true, ResultCode::SUCCESS) => BindState::Unknown,
                (true, _) => BindState::Refused,
            };
            match bind.handle_response_async(response, network).await? {
                BindStep::Send(next) => {
                    mux.borrow_mut().continue_bind();
                    request = next;
                }
                BindStep::Done(bound) => {
                    guard.state = BindState::Done;
                    mux.borrow_mut().end_bind(Some(bound.security_layer));
                    return Ok(bound.result);
                }
            }
        }
    }

    /// A simple bind; the password travels as is, so only over TLS (`/jet/fwd/tls`, LDAPS).
    pub async fn simple_bind(&mut self, name: &str, password: &str) -> Result<LdapResult> {
        self.bind(Bind::simple(name, password.as_bytes())?, &NoNetwork).await
    }

    /// Sends a request and returns every message answering it, the final response last. Refuses what has no
    /// response (unbind, abandon) and what changes the connection (a bind, StartTLS): those have their methods.
    pub async fn request(&mut self, op: ProtocolOp, controls: Vec<Control>) -> Result<Vec<LdapMessage>> {
        if let Some(reason) = request_refusal(&op) {
            return Err(Error::Protocol(reason.to_owned()));
        }
        self.exchange(op, controls).await
    }

    /// A search, read to its end.
    pub async fn search(&mut self, request: SearchRequest, controls: Vec<Control>) -> Result<SearchResult> {
        let mut tally = self.tally();
        self.search_within(request, controls, &mut tally).await
    }

    async fn search_within(
        &mut self,
        request: SearchRequest,
        controls: Vec<Control>,
        tally: &mut ResultTally,
    ) -> Result<SearchResult> {
        let messages = self
            .exchange_within(ProtocolOp::SearchRequest(request), controls, tally)
            .await?;
        let mut result = SearchResult::default();
        for message in messages {
            match message.protocol_op {
                ProtocolOp::SearchResultEntry(entry) => result.entries.push(entry),
                ProtocolOp::SearchResultReference(reference) => result.references.push(reference.uris),
                ProtocolOp::SearchResultDone(done) => {
                    result.result = done;
                    result.controls = message.controls;
                }
                _ => {}
            }
        }
        check("search", &result.result, &result.controls)?;
        Ok(result)
    }

    /// A search in pages of `page_size` entries (the paged results control, [RFC 2696]), every page read: how to
    /// read more entries than the server's size limit. A page size of 0 is an error.
    ///
    /// [RFC 2696]: https://www.rfc-editor.org/rfc/rfc2696
    pub async fn search_paged(
        &mut self,
        request: SearchRequest,
        controls: Vec<Control>,
        page_size: u32,
    ) -> Result<SearchResult> {
        if page_size == 0 {
            let reason = String::from("a page size of 0 asks for no entry");
            return Err(ConnectorError::Config(reason).into());
        }
        let mut all = SearchResult::default();
        let mut tally = self.tally();
        let mut cookie = Vec::new();
        loop {
            let first = cookie.is_empty();
            let mut page_controls = controls.clone();
            let paged = PagedResults {
                size: page_size,
                cookie: core::mem::take(&mut cookie),
            };
            page_controls.push(Control::from_value(&paged, true)?);
            let page = self.search_within(request.clone(), page_controls, &mut tally).await?;
            all.entries.extend(page.entries);
            all.references.extend(page.references);
            let response: Option<PagedResults> = find_control(&page.controls)?;
            all.result = page.result;
            all.controls = page.controls;
            match response {
                Some(response) if response.has_more() => cookie = response.cookie,
                // The first page may lack it: Active Directory pages everything but its rootDSE.
                None if !first => {
                    return Err(Error::Protocol(String::from(
                        "a page of a search came without its control: the entries after it are missing",
                    )));
                }
                _ => return Ok(all),
            }
        }
    }

    pub async fn modify(&mut self, request: ModifyRequest, controls: Vec<Control>) -> Result<LdapResult> {
        self.simple_operation("modify", ProtocolOp::ModifyRequest(request), controls)
            .await
    }

    pub async fn add(&mut self, request: AddRequest, controls: Vec<Control>) -> Result<LdapResult> {
        self.simple_operation("add", ProtocolOp::AddRequest(request), controls)
            .await
    }

    pub async fn delete(&mut self, dn: &str, controls: Vec<Control>) -> Result<LdapResult> {
        let request = DelRequest { entry: dn.to_owned() };
        self.simple_operation("delete", ProtocolOp::DelRequest(request), controls)
            .await
    }

    pub async fn modify_dn(&mut self, request: ModifyDnRequest, controls: Vec<Control>) -> Result<LdapResult> {
        self.simple_operation("modify DN", ProtocolOp::ModifyDnRequest(request), controls)
            .await
    }

    /// Whether the entry has the value: `compareTrue` or `compareFalse`.
    pub async fn compare(&mut self, request: CompareRequest, controls: Vec<Control>) -> Result<bool> {
        let (result, controls) = self.final_result(ProtocolOp::CompareRequest(request), controls).await?;
        match result.result_code {
            ResultCode::COMPARE_TRUE => Ok(true),
            ResultCode::COMPARE_FALSE => Ok(false),
            _ => Err(Error::Operation {
                operation: "compare",
                result,
                controls,
            }),
        }
    }

    /// An extended operation; its response, which succeeded.
    pub async fn extended(&mut self, request: ExtendedRequest, controls: Vec<Control>) -> Result<ExtendedResponse> {
        let messages = self.request(ProtocolOp::ExtendedRequest(request), controls).await?;
        match messages.into_iter().last() {
            Some(LdapMessage {
                protocol_op: ProtocolOp::ExtendedResponse(response),
                controls,
                ..
            }) => {
                check("extended operation", &response.result, &controls)?;
                Ok(response)
            }
            _ => Err(Error::Protocol(String::from(
                "an extended request answered without an ExtendedResponse",
            ))),
        }
    }

    /// The identity the server sees ("Who am I?", [RFC 4532]): `dn:...`, `u:DOMAIN\user` or empty.
    ///
    /// [RFC 4532]: https://www.rfc-editor.org/rfc/rfc4532
    pub async fn who_am_i(&mut self) -> Result<String> {
        let response = self.extended(ExtendedRequest::who_am_i(), Vec::new()).await?;
        Ok(String::from_utf8_lossy(&response.response_value.unwrap_or_default()).into_owned())
    }

    /// Puts the connection in Active Directory's fast concurrent bind mode ([MS-ADTS] 3.1.1.3.4.2.1), before any
    /// bind: then [`Client::simple_bind`] only checks a name and password, and the connection stays anonymous.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn fast_bind(&mut self) -> Result<()> {
        self.extended(ExtendedRequest::fast_bind(), Vec::new()).await.map(drop)
    }

    /// Refreshes the time to live of the dynamic object `dn` ([RFC 2589]) to `ttl` seconds; returns the time to
    /// live the server granted.
    ///
    /// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
    pub async fn ttl_refresh(&mut self, dn: &str, ttl: u32) -> Result<u32> {
        let response = self.extended(ExtendedRequest::ttl_refresh(dn, ttl), Vec::new()).await?;
        Ok(TtlRefreshResponse::decode(&response)?.response_ttl)
    }

    /// Runs `requests` as one Active Directory batch ([MS-ADTS] 3.1.1.3.4.2.5), each with its controls; their
    /// message IDs in the batch are 1, 2, and so on. The domain controller runs searches, adds, modifies and
    /// deletes in order until one fails, and then undoes the changes of the batch: [`BatchResponse::failure`]
    /// names the request that failed. Another operation fails the whole batch with `unwillingToPerform`. Domain
    /// controllers support batches without listing them in the rootDSE.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn batch(&mut self, requests: Vec<(ProtocolOp, Vec<Control>)>) -> Result<BatchResponse> {
        let messages: Vec<LdapMessage> = (1..)
            .zip(requests)
            .map(|(id, (op, controls))| LdapMessage::new(id, op).with_controls(controls))
            .collect();
        let response = self.extended(ExtendedRequest::batch(&messages)?, Vec::new()).await?;
        Ok(BatchResponse::decode(&response)?)
    }

    /// Changes a password in Active Directory, knowing the old one ([`ModifyRequest::change_password`]). The
    /// connection must be encrypted, which this client cannot check: a stream over TLS, or a SASL layer that seals
    /// ([`Client::has_sasl_layer`]). Otherwise the passwords go in clear, whatever the server answers.
    pub async fn change_password(&mut self, dn: &str, old_password: &str, new_password: &str) -> Result<()> {
        let request = ModifyRequest::change_password(dn, old_password, new_password);
        self.modify(request, Vec::new()).await.map(drop)
    }

    /// Resets a password in Active Directory ([`ModifyRequest::reset_password`]), which needs the "Reset
    /// Password" right on the account; `controls` may carry `LDAP_SERVER_POLICY_HINTS` to enforce the password
    /// history. The connection must be encrypted, as for [`Client::change_password`].
    pub async fn reset_password(&mut self, dn: &str, new_password: &str, controls: Vec<Control>) -> Result<()> {
        let request = ModifyRequest::reset_password(dn, new_password);
        self.modify(request, controls).await.map(drop)
    }

    /// A DirSync search of Active Directory ([MS-ADTS] 3.1.1.3.4.1.3): what changed under `request`'s base (a
    /// naming context) since `cookie` (empty the first time), in as many rounds as the server needs. Returns the
    /// changed entries and the cookie to give the next call.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn dirsync(
        &mut self,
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
            let controls = vec![Control::from_value(&control, true)?];
            let round = self.search_within(request.clone(), controls, &mut tally).await?;
            entries.extend(round.entries);
            let response: DirSyncResponse = find_control(&round.controls)?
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

    /// Reads every value of `attribute` of the entry `dn`, with ranged retrieval ([MS-ADTS] 3.1.1.3.1.3.3), such
    /// as the `member` attribute of a group larger than `MaxValRange`. `page` asks for that many values per search;
    /// `None` lets the server choose.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn read_all_values(&mut self, dn: &str, attribute: &str, page: Option<u32>) -> Result<Vec<Vec<u8>>> {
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
            let result = self.search_within(request, controls, &mut tally).await?;
            let Some(entry) = result.entries.first() else {
                return Err(Error::Protocol(format!("no entry {dn}")));
            };
            let Some((found, returned)) = entry.ranged_attribute(attribute) else {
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

    /// Runs StartTLS ([RFC 4511] 4.14), then the TLS handshake for `server_name`; the client continues over TLS.
    /// Run it before the bind: not after a bind with a SASL security layer, and with no other request outstanding.
    /// On failure the stream comes back with the error, for a caller that must close it (a browser WebSocket).
    ///
    /// # Panics
    ///
    /// When other handles share the connection.
    ///
    /// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
    #[cfg(feature = "rustls")]
    pub async fn start_tls(
        mut self,
        server_name: &str,
        options: &crate::tls::TlsOptions,
    ) -> core::result::Result<Client<crate::tls::TlsStream<S>>, crate::tls::StartTlsError<S>> {
        let exchanged = self.start_tls_exchange().await;
        let mux = self.into_mux();
        let (max_unread, result_limits) = (mux.max_unread, mux.result_limits);
        if let Err(error) = exchanged {
            return Err(crate::tls::StartTlsError {
                error,
                stream: mux.stream,
            });
        }
        match crate::tls::connect_fallible(mux.stream, server_name, options).await {
            Ok(stream) => {
                let client = Client::new(stream);
                client.set_max_unread(max_unread);
                client.set_result_limits(result_limits);
                Ok(client)
            }
            Err((error, stream)) => Err(crate::tls::StartTlsError {
                error: Error::Io(error),
                stream,
            }),
        }
    }

    #[cfg(feature = "rustls")]
    async fn start_tls_exchange(&mut self) -> Result<()> {
        if self.has_sasl_layer() {
            return Err(Error::Protocol(String::from(
                "StartTLS after a bind with a SASL security layer",
            )));
        }
        let messages = self
            .exchange(
                ProtocolOp::ExtendedRequest(ironldap_connector::start_tls_request()),
                Vec::new(),
            )
            .await?;
        let Some(LdapMessage {
            protocol_op: ProtocolOp::ExtendedResponse(response),
            ..
        }) = messages.into_iter().last()
        else {
            return Err(Error::Protocol(String::from(
                "a StartTLS request answered without an ExtendedResponse",
            )));
        };
        ironldap_connector::check_start_tls_response(&response)?;
        if self.mux.borrow().has_buffered() {
            return Err(Error::Protocol(String::from(
                "the server sent data before the TLS handshake",
            )));
        }
        Ok(())
    }

    /// The same client over another stream that wraps this one (no bytes may be pending in between).
    ///
    /// # Panics
    ///
    /// When other handles share the connection.
    pub fn map_stream<T: AsyncRead + AsyncWrite + Unpin>(self, wrap: impl FnOnce(S) -> T) -> Client<T> {
        Client {
            mux: Rc::new(RefCell::new(self.into_mux().map_stream(wrap))),
        }
    }

    /// The stream, by reference (to read a TLS stream's server certificate).
    pub fn get_ref(&self) -> Ref<'_, S> {
        Ref::map(self.mux.borrow(), |mux| &mux.stream)
    }

    /// The rootDSE.
    pub async fn root_dse(&mut self) -> Result<RootDse> {
        let result = self.search(RootDse::request(), Vec::new()).await?;
        let entry = result
            .entries
            .first()
            .ok_or_else(|| Error::Protocol(String::from("no rootDSE entry")))?;
        Ok(RootDse::from_entry(entry))
    }

    /// The account this connection is bound as and all its groups: with a new connection, that checks a name and a
    /// password. `None` when it is bound as nobody, which is a refused login ([`LogonIdentity::from_entry`]).
    pub async fn logon_identity(&mut self) -> Result<Option<LogonIdentity>> {
        let result = self.search(LogonIdentity::request(), Vec::new()).await?;
        let [entry] = result.entries.as_slice() else {
            return Err(Error::Protocol(String::from("not one rootDSE entry")));
        };
        Ok(LogonIdentity::from_entry(entry)?)
    }

    /// Sends an unbind request and closes the stream; returns it, closed, for a caller that must wait for the
    /// transport to finish closing (a browser WebSocket's close event comes later). A socket dropped before the server
    /// closed its side may lose the last requests: read it to its end first. Fails, without sending
    /// anything, when other handles share the connection: drop them first.
    pub async fn unbind(self) -> Result<S> {
        if self.handles() > 1 {
            return Err(Error::Protocol(String::from(
                "other handles share the connection: drop them before the unbind",
            )));
        }
        self.mux
            .borrow_mut()
            .enqueue(ProtocolOp::UnbindRequest, Vec::new(), false)?;
        self.flush().await?;
        let mut stream = self.into_mux().stream;
        stream.close().await?;
        Ok(stream)
    }

    /// Writes what the handles queued.
    async fn flush(&self) -> Result<()> {
        let mut guard = WaitGuard {
            mux: &self.mux,
            waits: true,
        };
        let result = core::future::poll_fn(|cx| self.mux.borrow_mut().poll_flush(cx)).await;
        guard.waits = false;
        result
    }

    async fn simple_operation(
        &mut self,
        operation: &'static str,
        op: ProtocolOp,
        controls: Vec<Control>,
    ) -> Result<LdapResult> {
        let (result, controls) = self.final_result(op, controls).await?;
        check(operation, &result, &controls)?;
        Ok(result)
    }

    async fn final_result(&mut self, op: ProtocolOp, controls: Vec<Control>) -> Result<(LdapResult, Vec<Control>)> {
        let message = self
            .exchange(op, controls)
            .await?
            .pop()
            .ok_or_else(|| Error::Protocol(String::from("no response")))?;
        let result = message
            .protocol_op
            .result()
            .cloned()
            .ok_or_else(|| Error::Protocol(format!("{} has no result", message.protocol_op.name())))?;
        Ok((result, message.controls))
    }

    /// Sends a search and returns its message ID, without reading its results: read them with
    /// [`next_response`](Self::next_response), and end it early with [`abandon`](Self::abandon). For a search that
    /// does not end by itself, such as a change notification search (`LDAP_SERVER_NOTIFICATION_OID`): run the
    /// other operations meanwhile on [another handle](Self::new_handle). Its responses are kept until it ends
    /// (a `searchResDone` read) or is abandoned, so read them.
    pub async fn start_search(&mut self, request: SearchRequest, controls: Vec<Control>) -> Result<u32> {
        let id = self
            .mux
            .borrow_mut()
            .enqueue(ProtocolOp::SearchRequest(request), controls, true)?;
        // Given up while it is being sent, the search is abandoned: the caller does not have its ID.
        let mut guard = RouteGuard {
            mux: &self.mux,
            id,
            dropped: OnDrop::Abandon,
        };
        self.flush().await?;
        guard.dropped = OnDrop::Keep;
        Ok(id)
    }

    /// The next message answering the search `id` from [`start_search`](Self::start_search). A notice of
    /// disconnection closes the client.
    pub async fn next_response(&mut self, id: u32) -> Result<LdapMessage> {
        let (message, _) = self.receive(id).await?;
        if matches!(message.protocol_op, ProtocolOp::SearchResultDone(_)) {
            self.mux.borrow_mut().finish(id);
        }
        Ok(message)
    }

    async fn receive(&self, id: u32) -> Result<(LdapMessage, usize)> {
        let mut guard = WaitGuard {
            mux: &self.mux,
            waits: true,
        };
        let result = core::future::poll_fn(|cx| self.mux.borrow_mut().poll_next(id, cx)).await;
        guard.waits = false;
        result
    }

    /// Asks the server to stop the request `id` (it sends no response to the abandon, and may send none more to
    /// the request); its responses are no longer kept.
    pub async fn abandon(&mut self, id: u32) -> Result<()> {
        let abandon = ProtocolOp::AbandonRequest(AbandonRequest { message_id: id });
        {
            let mut mux = self.mux.borrow_mut();
            mux.finish(id);
            if mux.drop_held(id) {
                return Ok(());
            }
            mux.enqueue(abandon, Vec::new(), false)?;
        }
        self.flush().await
    }

    /// Sends a request and reads messages until the final response to it.
    async fn exchange(&mut self, op: ProtocolOp, controls: Vec<Control>) -> Result<Vec<LdapMessage>> {
        let mut tally = self.tally();
        self.exchange_within(op, controls, &mut tally).await
    }

    async fn exchange_within(
        &mut self,
        op: ProtocolOp,
        controls: Vec<Control>,
        tally: &mut ResultTally,
    ) -> Result<Vec<LdapMessage>> {
        let searching = matches!(op, ProtocolOp::SearchRequest(_));
        let dropped = match &op {
            ProtocolOp::BindRequest(_) => OnDrop::Close,
            ProtocolOp::ExtendedRequest(request) if request.request_name == ironldap_pdu::extended::START_TLS_OID => {
                OnDrop::Close
            }
            _ => OnDrop::Abandon,
        };
        // Asked of any server, before it has shown who it is: it does not get to send entries without end.
        let mut root_dse_entries = matches!(&op, ProtocolOp::SearchRequest(search)
            if search.base_object.is_empty() && search.scope == SearchScope::BaseObject)
        .then_some(0);
        let id = self.mux.borrow_mut().enqueue(op, controls, true)?;
        let mut guard = RouteGuard {
            mux: &self.mux,
            id,
            dropped,
        };
        let mut messages = Vec::new();
        loop {
            let (message, size) = self.receive(id).await?;
            let last = match &message.protocol_op {
                ProtocolOp::SearchResultEntry(_)
                | ProtocolOp::SearchResultReference(_)
                | ProtocolOp::IntermediateResponse(_) => false,
                ProtocolOp::SearchResultDone(_) => true,
                _ => !searching,
            };
            if let (Some(entries), ProtocolOp::SearchResultEntry(_)) = (&mut root_dse_entries, &message.protocol_op) {
                *entries += 1;
                if *entries > 1 {
                    return Err(Error::Protocol(String::from("more than one rootDSE entry")));
                }
            }
            if last {
                guard.dropped = OnDrop::Finish;
            }
            tally.add(&message, size)?;
            messages.push(message);
            if last {
                return Ok(messages);
            }
        }
    }
}

fn check(operation: &'static str, result: &LdapResult, controls: &[Control]) -> Result<()> {
    if result.result_code == ResultCode::SUCCESS {
        Ok(())
    } else {
        Err(Error::Operation {
            operation,
            result: result.clone(),
            controls: controls.to_vec(),
        })
    }
}
