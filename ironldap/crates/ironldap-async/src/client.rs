//! The client: requests one at a time over any `futures` stream.

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ironldap_connector::sspi::{self, NetworkRequest};
use ironldap_connector::{AsyncNetworkClient, Bind, BindStep, LocalBoxFuture, RootDse, SaslLayer};
use ironldap_pdu::ad::{
    DirSyncFlags, DirSyncRequest, DirSyncRequestValue, DirSyncResponse, LDAP_SERVER_RANGE_OPTION_OID,
};
use ironldap_pdu::controls::PagedResults;
use ironldap_pdu::extended::{BatchResponse, NOTICE_OF_DISCONNECTION_OID, TtlRefreshResponse};
use ironldap_pdu::{
    AbandonRequest, AddRequest, CompareRequest, Control, DelRequest, ExtendedRequest, ExtendedResponse, Filter,
    LdapMessage, LdapResult, ModifyDnRequest, ModifyRequest, ProtocolOp, ResultCode, SearchRequest, SearchResultEntry,
    SearchScope, ValueRange, decode_exact, encode_vec, find_control, message_len,
};

use crate::{Error, Result};

/// The largest LDAP message accepted: 64 MiB.
const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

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
/// Gateway's `/jet/fwd/tcp` or `/jet/fwd/tls`): one request at a time, with the SASL security layer of the bind
/// when it negotiates one. It spawns nothing and keeps no timer: wrap calls in the caller's timeouts.
#[derive(Debug)]
pub struct Client<S> {
    stream: S,
    layer: Option<SaslLayer>,
    /// Received bytes the SASL layer has not unwrapped yet.
    raw: Vec<u8>,
    /// LDAP bytes not decoded yet.
    plain: Vec<u8>,
    next_id: u32,
    closed: Option<String>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// A client on a connected stream, before any bind.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            layer: None,
            raw: Vec::new(),
            plain: Vec::new(),
            next_id: 1,
            closed: None,
        }
    }

    /// `true` once a bind negotiated a SASL security layer (signing and sealing).
    pub fn has_sasl_layer(&self) -> bool {
        self.layer.is_some()
    }

    /// The stream, giving up the connection.
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Runs a bind to its end: SASL (`GSS-SPNEGO`, `GSSAPI`), Sicily, simple or anonymous. Kerberos reaches the KDC
    /// through `network` (a KDC proxy client in a browser; [`NoNetwork`] when none is needed). A security layer
    /// the bind negotiates protects every message after it. A bind on a bound connection (a rebind) replaces its
    /// identity and layer; when the server refuses it, the connection is anonymous and, as Active Directory does,
    /// without security layer.
    pub async fn bind(&mut self, mut bind: Bind, network: &dyn AsyncNetworkClient) -> Result<LdapResult> {
        let mut request = bind.start_async(network).await?;
        loop {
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
            let ended = response.result.result_code != ResultCode::SASL_BIND_IN_PROGRESS;
            let step = match bind.handle_response_async(response, network).await {
                Ok(step) => step,
                Err(error) => {
                    if ended {
                        // The server ended the bind: the old security layer is gone with the old identity.
                        self.replace_layer(None);
                    }
                    return Err(error.into());
                }
            };
            match step {
                BindStep::Send(next) => request = next,
                BindStep::Done(bound) => {
                    self.replace_layer(bound.security_layer);
                    return Ok(bound.result);
                }
            }
        }
    }

    /// A simple bind; the password travels as is, so only over TLS (`/jet/fwd/tls`, LDAPS).
    pub async fn simple_bind(&mut self, name: &str, password: &str) -> Result<LdapResult> {
        self.bind(Bind::simple(name, password.as_bytes())?, &NoNetwork).await
    }

    /// Sends a request and returns every message answering it, the final response last.
    pub async fn request(&mut self, op: ProtocolOp, controls: Vec<Control>) -> Result<Vec<LdapMessage>> {
        self.exchange(op, controls).await
    }

    /// A search, read to its end.
    pub async fn search(&mut self, request: SearchRequest, controls: Vec<Control>) -> Result<SearchResult> {
        let messages = self.exchange(ProtocolOp::SearchRequest(request), controls).await?;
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
    /// read more entries than the server's size limit.
    ///
    /// [RFC 2696]: https://www.rfc-editor.org/rfc/rfc2696
    pub async fn search_paged(
        &mut self,
        request: SearchRequest,
        controls: Vec<Control>,
        page_size: u32,
    ) -> Result<SearchResult> {
        let mut all = SearchResult::default();
        let mut cookie = Vec::new();
        loop {
            let mut page_controls = controls.clone();
            let paged = PagedResults {
                size: page_size,
                cookie: core::mem::take(&mut cookie),
            };
            page_controls.push(Control::from_value(&paged, true)?);
            let page = self.search(request.clone(), page_controls).await?;
            all.entries.extend(page.entries);
            all.references.extend(page.references);
            let response: Option<PagedResults> = find_control(&page.controls)?;
            all.result = page.result;
            all.controls = page.controls;
            match response {
                Some(response) if response.has_more() => cookie = response.cookie,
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
        let messages = self.exchange(ProtocolOp::ExtendedRequest(request), controls).await?;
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
    /// connection must be encrypted: TLS, or a SASL layer that seals.
    pub async fn change_password(&mut self, dn: &str, old_password: &str, new_password: &str) -> Result<()> {
        let request = ModifyRequest::change_password(dn, old_password, new_password);
        self.modify(request, Vec::new()).await.map(drop)
    }

    /// Resets a password in Active Directory ([`ModifyRequest::reset_password`]), which needs the "Reset
    /// Password" right on the account; `controls` may carry `LDAP_SERVER_POLICY_HINTS` to enforce the password
    /// history. The connection must be encrypted.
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
        loop {
            let control = DirSyncRequest(DirSyncRequestValue {
                flags,
                max_bytes: 0,
                cookie,
            });
            let round = self
                .search(request.clone(), vec![Control::from_value(&control, true)?])
                .await?;
            entries.extend(round.entries);
            let response: DirSyncResponse = find_control(&round.controls)?
                .ok_or_else(|| Error::Protocol(String::from("a DirSync search answered without its control")))?;
            cookie = response.cookie;
            if !response.more_results {
                return Ok((entries, cookie));
            }
        }
    }

    /// Reads every value of `attribute` of the entry `dn`, with ranged retrieval ([MS-ADTS] 3.1.1.3.1.3.3), such
    /// as the `member` attribute of a group larger than `MaxValRange`. `page` asks for that many values per search;
    /// `None` lets the server choose.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub async fn read_all_values(&mut self, dn: &str, attribute: &str, page: Option<u32>) -> Result<Vec<Vec<u8>>> {
        let mut values = Vec::new();
        let mut low = 0u32;
        loop {
            let range = match page {
                Some(page) => ValueRange::sized(low, page.max(1)),
                None => ValueRange::from(low),
            };
            let request = SearchRequest::new(dn, SearchScope::BaseObject, Filter::present("objectClass"))
                .with_attributes([range.describe(attribute)]);
            let controls = vec![Control::new(LDAP_SERVER_RANGE_OPTION_OID, false, None)];
            let result = self.search(request, controls).await?;
            let Some(entry) = result.entries.first() else {
                return Err(Error::Protocol(format!("no entry {dn}")));
            };
            let Some((found, returned)) = entry.ranged_attribute(attribute) else {
                return Ok(values);
            };
            values.extend(found.values.iter().cloned());
            match returned.high {
                None => return Ok(values),
                Some(high) if high >= low && !found.values.is_empty() => low = high.saturating_add(1),
                Some(_) => {
                    return Err(Error::Protocol(format!(
                        "the range {returned} of {attribute} does not go on from {low}"
                    )));
                }
            }
        }
    }

    /// Runs StartTLS ([RFC 4511] 4.14), then the TLS handshake for `server_name`; the client continues over TLS.
    /// Run it before the bind: not after a bind with a SASL security layer, and with no other request outstanding.
    /// On failure the stream comes back with the error, for a caller that must close it (a browser WebSocket).
    ///
    /// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
    #[cfg(feature = "rustls")]
    pub async fn start_tls(
        mut self,
        server_name: &str,
        options: &crate::tls::TlsOptions,
    ) -> core::result::Result<Client<crate::tls::TlsStream<S>>, crate::tls::StartTlsError<S>> {
        if let Err(error) = self.start_tls_exchange().await {
            return Err(crate::tls::StartTlsError {
                error,
                stream: self.stream,
            });
        }
        match crate::tls::connect_fallible(self.stream, server_name, options).await {
            Ok(stream) => Ok(Client {
                stream,
                layer: None,
                raw: Vec::new(),
                plain: Vec::new(),
                next_id: self.next_id,
                closed: None,
            }),
            Err((error, stream)) => Err(crate::tls::StartTlsError {
                error: Error::Io(error),
                stream,
            }),
        }
    }

    #[cfg(feature = "rustls")]
    async fn start_tls_exchange(&mut self) -> Result<()> {
        if self.layer.is_some() {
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
        if !self.raw.is_empty() || !self.plain.is_empty() {
            return Err(Error::Protocol(String::from(
                "the server sent data before the TLS handshake",
            )));
        }
        Ok(())
    }

    /// The same client over another stream that wraps this one (no bytes may be pending in between).
    pub fn map_stream<T>(self, wrap: impl FnOnce(S) -> T) -> Client<T> {
        Client {
            stream: wrap(self.stream),
            layer: self.layer,
            raw: self.raw,
            plain: self.plain,
            next_id: self.next_id,
            closed: self.closed,
        }
    }

    /// The stream, by reference (to read a TLS stream's server certificate).
    pub fn get_ref(&self) -> &S {
        &self.stream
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

    /// Sends an unbind request and closes the stream; returns it, closed, for a caller that must wait for the
    /// transport to finish closing (a browser WebSocket's close event comes later).
    pub async fn unbind(mut self) -> Result<S> {
        let id = self.take_id();
        self.send(&LdapMessage::new(id, ProtocolOp::UnbindRequest)).await?;
        self.stream.close().await?;
        Ok(self.stream)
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

    fn take_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = if id >= i32::MAX as u32 { 1 } else { id + 1 };
        id
    }

    async fn send(&mut self, message: &LdapMessage) -> Result<()> {
        if let Some(reason) = &self.closed {
            return Err(Error::Closed(reason.clone()));
        }
        let bytes = encode_vec(message)?;
        let bytes = match &mut self.layer {
            Some(layer) => layer.wrap(&bytes)?,
            None => bytes,
        };
        self.stream.write_all(&bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Sends a search and returns its message ID, without reading its results: read them with
    /// [`next_response`](Self::next_response), and end it early with [`abandon`](Self::abandon). For a search that
    /// does not end by itself, such as a change notification search (`LDAP_SERVER_NOTIFICATION_OID`), on a
    /// connection that runs nothing else meanwhile.
    pub async fn start_search(&mut self, request: SearchRequest, controls: Vec<Control>) -> Result<u32> {
        let id = self.take_id();
        let message = LdapMessage::new(id, ProtocolOp::SearchRequest(request)).with_controls(controls);
        self.send(&message).await?;
        Ok(id)
    }

    /// The next message answering the request `id`; those for other requests are dropped. A notice of
    /// disconnection closes the client.
    pub async fn next_response(&mut self, id: u32) -> Result<LdapMessage> {
        loop {
            let message = self.read_message().await?;
            if message.is_unsolicited() {
                let reason = disconnection_reason(&message);
                self.closed = Some(reason.clone());
                return Err(Error::Closed(reason));
            }
            if message.message_id == id {
                return Ok(message);
            }
            tracing::debug!(id = message.message_id, "dropping a message for another request");
        }
    }

    /// Asks the server to stop the request `id` (it sends no response to the abandon, and may send none more to
    /// the request).
    pub async fn abandon(&mut self, id: u32) -> Result<()> {
        let own = self.take_id();
        self.send(&LdapMessage::new(
            own,
            ProtocolOp::AbandonRequest(AbandonRequest { message_id: id }),
        ))
        .await
    }

    /// Sends a request and reads messages until the final response to it.
    async fn exchange(&mut self, op: ProtocolOp, controls: Vec<Control>) -> Result<Vec<LdapMessage>> {
        let id = self.take_id();
        let searching = matches!(op, ProtocolOp::SearchRequest(_));
        self.send(&LdapMessage::new(id, op).with_controls(controls)).await?;
        let mut messages = Vec::new();
        loop {
            let message = self.next_response(id).await?;
            let last = match &message.protocol_op {
                ProtocolOp::SearchResultEntry(_)
                | ProtocolOp::SearchResultReference(_)
                | ProtocolOp::IntermediateResponse(_) => false,
                ProtocolOp::SearchResultDone(_) => true,
                _ => !searching,
            };
            messages.push(message);
            if last {
                return Ok(messages);
            }
        }
    }

    /// Replaces the security layer after a bind: bytes received but not unwrapped or decoded yet came after the
    /// bind response, so they belong to the new layer.
    fn replace_layer(&mut self, layer: Option<SaslLayer>) {
        let leftover = if self.layer.is_some() {
            core::mem::take(&mut self.raw)
        } else {
            core::mem::take(&mut self.plain)
        };
        self.layer = layer;
        if self.layer.is_some() {
            self.raw.extend_from_slice(&leftover);
        } else {
            self.plain.extend_from_slice(&leftover);
        }
    }

    async fn read_message(&mut self) -> Result<LdapMessage> {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            if let Some(message) = self.next_message()? {
                return Ok(message);
            }
            let n = self.stream.read(&mut buffer).await?;
            if n == 0 {
                let reason = String::from("the server closed the connection");
                self.closed = Some(reason.clone());
                return Err(Error::Closed(reason));
            }
            let incoming = if self.layer.is_some() {
                &mut self.raw
            } else {
                &mut self.plain
            };
            incoming.extend_from_slice(&buffer[..n]);
        }
    }

    /// Decodes the next complete message, if the buffers hold one.
    fn next_message(&mut self) -> Result<Option<LdapMessage>> {
        loop {
            match message_len(&self.plain) {
                Ok(len) if len > MAX_MESSAGE_LEN => {
                    return Err(Error::Protocol(format!("message of {len} bytes")));
                }
                Ok(len) if self.plain.len() >= len => {
                    let message = decode_exact(&self.plain[..len])?;
                    self.plain.drain(..len);
                    return Ok(Some(message));
                }
                Ok(_) => {}
                Err(e) if e.is_incomplete() => {}
                Err(e) => return Err(e.into()),
            }
            let Some(layer) = &mut self.layer else {
                return Ok(None);
            };
            match layer.buffer_len(&self.raw) {
                Ok(len) if self.raw.len() >= len => {
                    let plain = layer.unwrap(&self.raw[..len])?;
                    self.raw.drain(..len);
                    self.plain.extend_from_slice(&plain);
                }
                Ok(_) => return Ok(None),
                Err(e) if e.is_incomplete() => return Ok(None),
                Err(e) => return Err(e.into()),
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

fn disconnection_reason(message: &LdapMessage) -> String {
    match &message.protocol_op {
        ProtocolOp::ExtendedResponse(response)
            if response.response_name.as_deref() == Some(NOTICE_OF_DISCONNECTION_OID) =>
        {
            format!(
                "notice of disconnection: {} ({})",
                response.result.result_code, response.result.diagnostic_message
            )
        }
        op => format!("unsolicited {}", op.name()),
    }
}
