//! A WinRM client over one byte stream that the caller opens: a TCP socket, a TLS stream, or a WebSocket
//! through Devolutions Gateway (`/jet/fwd/tcp` to port 5985, or `/jet/fwd/tls` to 5986, where the gateway
//! does TLS).
//!
//! Nothing here spawns tasks, sleeps or blocks: the client runs on any executor, and in a browser. Timeouts
//! are the caller's (wrap a call in its own timer); a connection that failed is not used again, and the caller
//! opens a new stream for a new client.

use std::collections::HashMap;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::atomic::{AtomicU64, Ordering};

use futures_util::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use ironmsrpc_connector::Credentials;
use ironwmi_wmio::CimValue;
use ironwmi_wsman::encryption;
use ironwmi_wsman::response::{self, Identity};
use ironwmi_wsman::schema::{self, ClassSchema, TypedInstance};
use ironwmi_wsman::{
    AssociationFilter, AssociationKind, EnumerationPage, Instance, Reference, Request, Settings, Value, WsOption,
    request,
};

use crate::error::{Error, Result, denied, http_error, no_message, unexpected_status};
use crate::http::{self, Reply};
use crate::security::{HttpSecurity, KdcSender};

/// The default WinRM HTTP port.
pub const HTTP_PORT: u16 = 5985;
/// The default WinRM HTTPS port.
pub const HTTPS_PORT: u16 = 5986;

/// The WinRM server a stream leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The server name: the `Host` header and the SPN `HTTP/server` (give the FQDN for Kerberos).
    pub server: String,
    /// The port.
    pub port: u16,
    /// Whether the stream carries HTTPS: TLS protects the messages, so WinRM message encryption is off. True
    /// over a gateway's `/jet/fwd/tls`, where the stream is plain text on the client side.
    pub https: bool,
    /// The server certificate (DER), when the client sees it: binds the authentication to the TLS session
    /// (`tls-server-end-point`). None over a gateway, which does TLS itself.
    pub certificate: Option<Vec<u8>>,
    /// The `tls-server-end-point` hash of the server certificate, when the client knows it without seeing
    /// the certificate (over a gateway's `/jet/fwd/tls`, the SHA-256 thumbprint its token pins): binds the
    /// authentication as [`Target::certificate`] does, which a server enforcing Extended Protection
    /// (WinRM `CbtHardeningLevel` Strict) requires. Used when `certificate` is None. See
    /// [`HttpSecurity::bind_to_end_point_hash`](crate::HttpSecurity::bind_to_end_point_hash) for which hash.
    pub end_point_hash: Option<Vec<u8>>,
}

impl Target {
    /// WinRM over HTTP on `server` (`server` or `server:port`, port 5985 by default), with message encryption.
    pub fn http(server: &str) -> Self {
        let (server, port) = split_host(server, HTTP_PORT);
        Self {
            server: server.to_owned(),
            port,
            https: false,
            certificate: None,
            end_point_hash: None,
        }
    }

    /// WinRM over HTTPS on `server` (`server` or `server:port`, port 5986 by default).
    pub fn https(server: &str) -> Self {
        let (server, port) = split_host(server, HTTPS_PORT);
        Self {
            server: server.to_owned(),
            port,
            https: true,
            certificate: None,
            end_point_hash: None,
        }
    }

    /// Binds the authentication to the TLS server certificate `der`.
    #[must_use]
    pub fn with_certificate(mut self, der: Vec<u8>) -> Self {
        self.certificate = Some(der);
        self
    }

    /// Binds the authentication to the TLS session with the precomputed `tls-server-end-point` hash `hash`
    /// (see [`Target::end_point_hash`]).
    #[must_use]
    pub fn with_end_point_hash(mut self, hash: Vec<u8>) -> Self {
        self.end_point_hash = Some(hash);
        self
    }

    /// The WS-Management endpoint, such as `http://server:5985/wsman`.
    pub fn endpoint(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}:{}/wsman", self.server, self.port)
    }
}

/// `server` or `server:port` (an IPv6 address in brackets) split into its parts.
pub fn split_host(host: &str, default_port: u16) -> (&str, u16) {
    match host.rsplit_once(':') {
        Some((server, port)) if !server.ends_with(':') && (!server.contains(':') || server.ends_with(']')) => {
            match port.parse() {
                Ok(port) => (server, port),
                Err(_) => (host, default_port),
            }
        }
        _ => (host, default_port),
    }
}

/// A WinRM client for one WMI namespace over one authenticated connection.
pub struct WinRmClient<S> {
    stream: S,
    security: HttpSecurity,
    /// WinRM message encryption (HTTP); off over TLS.
    encrypt: bool,
    settings: Settings,
    host: String,
    namespace: String,
    batch_size: u32,
    /// Class definitions fetched for typing, by lowercase name.
    classes: HashMap<String, ClassSchema>,
    /// The connection failed or the server closed it: not used again.
    broken: bool,
}

impl<S> core::fmt::Debug for WinRmClient<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WinRmClient")
            .field("endpoint", &self.settings.to)
            .field("namespace", &self.namespace)
            .field("encrypt", &self.encrypt)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WinRmClient<S> {
    /// Authenticates on `stream`, which leads to `target`, with the package of `credentials` (NTLM, Kerberos
    /// or Negotiate), sending sspi-rs's KDC requests through `kdc`. `namespace` is the WMI namespace of the
    /// queries, such as `root\\cimv2`.
    ///
    /// With the library of Windows, the login blocks the thread, also while Windows talks to the KDC. The current user is then
    /// that of the thread that polls, unless [`with_current_logon`](Credentials::with_current_logon) said before who that is.
    pub async fn connect(
        stream: S,
        target: &Target,
        credentials: &Credentials,
        namespace: &str,
        kdc: &mut impl KdcSender,
    ) -> Result<Self> {
        let mut security = HttpSecurity::new(credentials, format!("HTTP/{}", target.server))?;
        if let Some(certificate) = &target.certificate {
            security.bind_to_certificate(certificate);
        } else if let Some(hash) = &target.end_point_hash {
            security.bind_to_end_point_hash(hash);
        }
        let mut client = Self::with_security(stream, target, security, namespace);
        client.authenticate(kdc).await?;
        Ok(client)
    }

    /// A client over `stream` already authenticated by `security` (another handshake, such as CredSSP).
    pub fn with_security(stream: S, target: &Target, security: HttpSecurity, namespace: &str) -> Self {
        Self {
            stream,
            security,
            encrypt: !target.https,
            settings: Settings::new(target.endpoint()),
            host: format!("{}:{}", target.server, target.port),
            namespace: namespace.to_owned(),
            batch_size: 100,
            classes: HashMap::new(),
            broken: false,
        }
    }

    async fn authenticate(&mut self, kdc: &mut impl KdcSender) -> Result<()> {
        let scheme = self.security.scheme();
        let mut server_token: Option<Vec<u8>> = None;
        for _ in 0..8 {
            let token = self.security.step_async(server_token.as_deref(), kdc).await?;
            if token.is_empty() && self.security.is_complete() {
                return Ok(());
            }
            let header = format!("{scheme} {}", http::base64_encode(&token));
            let reply = self.exchange(&[("Authorization", &header)], &[]).await?;
            let reply_token = reply.token(scheme);
            if reply.status == 401 {
                if self.security.is_complete() || reply_token.is_none() {
                    return Err(denied("authentication failed (401)"));
                }
                server_token = reply_token;
                continue;
            }
            if !(200..300).contains(&reply.status) {
                return Err(Error::Http(no_message(reply.status)));
            }
            // Mutual authentication: the last token comes with the success.
            if let Some(token) = reply_token
                && !self.security.is_complete()
            {
                self.security.step_async(Some(&token), kdc).await?;
            }
            // A server that skips the rest did not prove what it is.
            if !self.security.is_complete() {
                break;
            }
            return Ok(());
        }
        Err(denied("authentication did not complete"))
    }

    /// The WMI namespace of the queries.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The address requests go to, such as `http://server:5985/wsman`.
    pub fn endpoint(&self) -> &str {
        &self.settings.to
    }

    /// Sets how many instances each `Pull` asks for (100 by default).
    pub fn set_batch_size(&mut self, batch_size: u32) {
        self.batch_size = batch_size.max(1);
    }

    /// Sets the `w:OperationTimeout` of requests, in seconds (60 by default).
    pub fn set_operation_timeout(&mut self, seconds: u32) {
        self.settings.operation_timeout = seconds.max(1);
    }

    /// Sets the options (`w:OptionSet`) sent with every request, after a request's own: the WMI context of
    /// the calls, as `wmi:` options ([`WsOption::wmi_int`]`("__ProviderArchitecture", 32)` and
    /// [`WsOption::wmi_bool`]`("__RequiredArchitecture", true)` for the 32-bit registry view). Empty to send
    /// none.
    pub fn set_options(&mut self, options: Vec<WsOption>) {
        self.settings.options = options;
    }

    /// Sets the `w:MaxEnvelopeSize` of requests (512,000 octets by default).
    pub fn set_max_envelope_size(&mut self, octets: u32) {
        self.settings.max_envelope_size = octets;
    }

    /// Whether the connection can carry more requests.
    pub fn is_usable(&self) -> bool {
        !self.broken
    }

    /// Sends `request` and returns the response envelope.
    pub async fn send(&mut self, request: &Request) -> Result<String> {
        let envelope = request.envelope(&self.settings, &new_message_id());
        self.send_envelope(envelope.into_bytes()).await
    }

    /// Sends the request envelope `envelope` as it is and returns the response envelope as it is, faults
    /// included: for a relay that checks requests with [`RequestInfo`](ironwmi_wsman::inspect::RequestInfo).
    pub async fn forward(&mut self, envelope: &str) -> Result<String> {
        self.send_envelope(envelope.as_bytes().to_vec()).await
    }

    /// What the server is (`Identify`, DSP0226 11), asked on the authenticated connection.
    pub async fn identify(&mut self) -> Result<Identity> {
        let document = self.send_envelope(request::identify_envelope().into_bytes()).await?;
        Identity::decode(&document).map_err(Error::WsMan)
    }

    async fn send_envelope(&mut self, mut plain: Vec<u8>) -> Result<String> {
        if self.broken {
            return Err(http_error("the connection is closed: open a new one"));
        }
        if !self.encrypt {
            let reply = self
                .exchange(&[("Content-Type", "application/soap+xml;charset=UTF-8")], &plain)
                .await?;
            return reply.into_envelope().map_err(Error::Http);
        }
        let plain_length = plain.len();
        let signature = self.security.seal(&mut plain)?;
        let protocol = self.security.protocol();
        let body = encryption::encode(protocol, plain_length, &signature, &plain);
        let content_type = protocol.content_type();
        let reply = self.exchange(&[("Content-Type", &content_type)], &body).await?;
        // After an answer that cannot be read, the sequence numbers may not match any more.
        let envelope = self.open_sealed(&reply);
        self.broken |= envelope.is_err();
        envelope
    }

    fn open_sealed(&mut self, reply: &Reply) -> Result<String> {
        if !reply
            .header("content-type")
            .is_some_and(|t| t.starts_with("multipart/"))
        {
            return Err(unexpected_status(reply.status));
        }
        let encrypted = encryption::decode(&reply.body).map_err(Error::WsMan)?;
        let mut signature = encrypted.signature.to_vec();
        let mut sealed = encrypted.sealed.to_vec();
        self.security.unseal(&mut signature, &mut sealed)?;
        sealed.truncate(encrypted.plain_length);
        String::from_utf8(sealed).map_err(|_| http_error("response envelope is not UTF-8"))
    }

    async fn exchange(&mut self, headers: &[(&str, &str)], body: &[u8]) -> Result<Reply> {
        let message = http::request(&self.host, headers, body);
        let mut received = false;
        // Broken until the reply has been read: if this future is dropped half way (a caller's timeout), the
        // reply of this request would otherwise be read as that of the next one.
        self.broken = true;
        let result = http::exchange(&mut self.stream, &message, &mut received).await;
        self.broken = result.as_ref().map_or(true, Reply::closes);
        result
    }

    /// Runs a WQL query and returns all its instances (`Enumerate`, then `Pull` until the end).
    pub async fn query(&mut self, wql: &str) -> Result<Vec<Instance>> {
        let enumerate = request::enumerate_wql(&self.namespace, wql, self.batch_size);
        self.enumerate_all(&enumerate).await
    }

    /// Runs a WQL query and has the server give the object path of each instance too.
    pub async fn query_with_references(&mut self, wql: &str) -> Result<Vec<Instance>> {
        let enumerate = request::enumerate_wql_with_references(&self.namespace, wql, self.batch_size);
        self.enumerate_all(&enumerate).await
    }

    /// The instances associated with the instance of `class` with `selectors` (`ASSOCIATORS OF`).
    pub async fn associators(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        filter: &AssociationFilter,
    ) -> Result<Vec<Instance>> {
        self.associated(class, selectors, AssociationKind::Associators, filter)
            .await
    }

    /// The association instances that refer to the instance of `class` with `selectors` (`REFERENCES OF`).
    pub async fn references(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        filter: &AssociationFilter,
    ) -> Result<Vec<Instance>> {
        self.associated(class, selectors, AssociationKind::References, filter)
            .await
    }

    async fn associated(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        kind: AssociationKind,
        filter: &AssociationFilter,
    ) -> Result<Vec<Instance>> {
        let object = Reference::new(&self.namespace, class, selectors);
        let enumerate = request::enumerate_associated(&self.namespace, &object, kind, filter, self.batch_size);
        self.enumerate_all(&enumerate).await
    }

    /// Enumerates with explicit options: the instances of `class`, or with `options.wql` the results of the
    /// query (`class` is then ignored); every page is read, pulling `options.max_elements` at a time. With
    /// [`EnumerationMode::References`](ironwmi_wsman::request::EnumerationMode::References) each instance has
    /// only its class and [`Instance::reference`].
    pub async fn enumerate(&mut self, class: &str, options: &request::EnumerateOptions) -> Result<Vec<Instance>> {
        let class = if options.wql.is_some() { "*" } else { class };
        let uri = ironwmi_wsman::wmi_resource_uri(&self.namespace, class);
        let enumerate = request::enumerate_with(&uri, options);
        self.enumerate_pages(&enumerate, options.max_elements).await
    }

    async fn enumerate_all(&mut self, enumerate: &Request) -> Result<Vec<Instance>> {
        self.enumerate_pages(enumerate, self.batch_size).await
    }

    async fn enumerate_pages(&mut self, enumerate: &Request, batch_size: u32) -> Result<Vec<Instance>> {
        let resource_uri = enumerate.resource_uri.clone();
        let mut page = EnumerationPage::decode(&self.send(enumerate).await?)?;
        let mut instances = core::mem::take(&mut page.items);
        let mut empty = 0;
        while let Some(context) = page.context.take() {
            let pull = request::pull(&resource_uri, &context, batch_size);
            page = EnumerationPage::decode(&self.send(&pull).await?)?;
            page.check_progress(&mut empty)?;
            instances.append(&mut page.items);
        }
        Ok(instances)
    }

    /// Gets the instance of `class` with `selectors` (none for a singleton).
    pub async fn get(&mut self, class: &str, selectors: &[(&str, &str)]) -> Result<Instance> {
        let uri = ironwmi_wsman::wmi_resource_uri(&self.namespace, class);
        Ok(response::instance(&self.send(&request::get(&uri, selectors)).await?)?)
    }

    /// Calls `method` on `class` (no selectors: a static method) or on its instance with `selectors`.
    pub async fn invoke(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        method: &str,
        parameters: &[(&str, Value)],
    ) -> Result<Instance> {
        let uri = ironwmi_wsman::wmi_resource_uri(&self.namespace, class);
        let request = request::invoke(&uri, selectors, method, parameters);
        Ok(response::method_output(&self.send(&request).await?)?)
    }

    /// The definition of `class`, fetched once per client.
    pub async fn class_schema(&mut self, class: &str) -> Result<ClassSchema> {
        let key = class.to_lowercase();
        if let Some(schema) = self.classes.get(&key) {
            return Ok(schema.clone());
        }
        let document = self.send(&request::get_class(&self.namespace, class)).await?;
        let schema = schema::decode_class(&document)?;
        self.classes.insert(key, schema.clone());
        Ok(schema)
    }

    /// Runs a WQL query and types the values of its instances with their class definitions.
    pub async fn query_typed(&mut self, wql: &str) -> Result<Vec<TypedInstance>> {
        let instances = self.query(wql).await?;
        let mut typed = Vec::with_capacity(instances.len());
        for instance in &instances {
            let class = instance
                .class_name
                .clone()
                .or_else(|| schema::wql_class(wql).map(str::to_owned))
                .ok_or_else(|| http_error("no class to type the instance with"))?;
            let schema = self.class_schema(&class).await?;
            typed.push(TypedInstance::new(&schema, instance));
        }
        Ok(typed)
    }

    /// Calls `method` with typed input parameters and returns the typed output parameters.
    pub async fn invoke_typed(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        method: &str,
        parameters: &[(&str, CimValue)],
    ) -> Result<Vec<(String, Option<CimValue>)>> {
        let schema = self.class_schema(class).await?;
        let signature = schema
            .method(method)
            .ok_or_else(|| http_error(format!("{class} has no method {method}")))?
            .clone();
        let mut inputs = Vec::with_capacity(parameters.len());
        for (name, value) in parameters {
            let value = Value::from_cim_in(value, &self.namespace)
                .ok_or_else(|| http_error(format!("parameter {name} cannot be sent over WinRM")))?;
            inputs.push((*name, value));
        }
        let output = self.invoke(class, selectors, &signature.name, &inputs).await?;
        Ok(signature.type_output(&output))
    }

    /// Subscribes to the WQL event query `wql` (WS-Eventing, pull delivery).
    pub async fn subscribe(&mut self, wql: &str) -> Result<Subscription> {
        self.subscribe_expiring(wql, None).await
    }

    /// [`WinRmClient::subscribe`] for a subscription that ends after `expires_ms` milliseconds unless
    /// renewed ([`WinRmClient::renew`]); `None` lets the server choose (WinRM: 10 minutes).
    pub async fn subscribe_expiring(&mut self, wql: &str, expires_ms: Option<u32>) -> Result<Subscription> {
        let request = request::subscribe_wql_expiring(&self.namespace, wql, expires_ms);
        let resource_uri = request.resource_uri.clone();
        let subscription = response::Subscription::decode(&self.send(&request).await?)?;
        Ok(Subscription {
            resource_uri,
            context: subscription.context,
            manager: subscription.manager,
            expires_ms: subscription.expires_ms,
        })
    }

    /// Extends `subscription` by `expires_ms` milliseconds (WS-Eventing `Renew`); returns the lifetime the
    /// server granted, when it says. WinRM refuses to renew (`e:UnableToRenew`): subscribe again before
    /// [`Subscription::expires_ms`] is over.
    pub async fn renew(&mut self, subscription: &mut Subscription, expires_ms: u32) -> Result<Option<u64>> {
        let request = request::renew(&subscription.manager_for_requests(), expires_ms);
        let granted = response::renewed(&self.send(&request).await?)?;
        subscription.expires_ms = granted;
        Ok(granted)
    }

    /// Waits at most `timeout_ms` milliseconds for up to `max` events of `subscription`.
    pub async fn next_events(
        &mut self,
        subscription: &mut Subscription,
        max: u32,
        timeout_ms: u32,
    ) -> Result<Vec<Instance>> {
        let request = request::pull_events(&subscription.resource_uri, &subscription.context, max, timeout_ms);
        let page = response::events(&self.send(&request).await?, &subscription.context)?;
        if let Some(context) = page.context {
            subscription.context = context;
        }
        Ok(page.items)
    }

    /// Ends `subscription`.
    pub async fn unsubscribe(&mut self, subscription: Subscription) -> Result<()> {
        let manager = subscription.manager_for_requests();
        response::body(&self.send(&request::unsubscribe(&manager)).await?)?;
        Ok(())
    }

    /// Creates an instance of `class` with `properties` and returns its reference.
    pub async fn create(&mut self, class: &str, properties: &[(&str, Value)]) -> Result<Reference> {
        let uri = ironwmi_wsman::wmi_resource_uri(&self.namespace, class);
        let request = request::create(&uri, ironwmi_wsman::instance_xml(class, &uri, properties));
        Ok(response::created(&self.send(&request).await?)?)
    }

    /// Replaces the properties `properties` of the instance of `class` with `selectors`.
    pub async fn put(
        &mut self,
        class: &str,
        selectors: &[(&str, &str)],
        properties: &[(&str, Value)],
    ) -> Result<Instance> {
        let uri = ironwmi_wsman::wmi_resource_uri(&self.namespace, class);
        let request = request::put(&uri, selectors, ironwmi_wsman::instance_xml(class, &uri, properties));
        Ok(response::instance(&self.send(&request).await?)?)
    }

    /// Deletes the instance of `class` with `selectors`.
    pub async fn delete(&mut self, class: &str, selectors: &[(&str, &str)]) -> Result<()> {
        let uri = ironwmi_wsman::wmi_resource_uri(&self.namespace, class);
        response::body(&self.send(&request::delete(&uri, selectors)).await?)?;
        Ok(())
    }

    /// Closes the stream.
    pub async fn close(mut self) -> Result<()> {
        self.stream.close().await.map_err(Error::Io)
    }

    /// The stream, for a caller that ends the connection itself.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// A pull-mode event subscription of a [`WinRmClient`].
#[derive(Debug, Clone)]
pub struct Subscription {
    resource_uri: String,
    context: String,
    manager: response::SubscriptionManager,
    expires_ms: Option<u64>,
}

impl Subscription {
    /// The lifetime the server last granted, in milliseconds from its `Subscribe` or `Renew` response.
    pub fn expires_ms(&self) -> Option<u64> {
        self.expires_ms
    }

    /// The subscription manager, addressed to the subscription's resource URI when it names none.
    fn manager_for_requests(&self) -> response::SubscriptionManager {
        let mut manager = self.manager.clone();
        if manager.resource_uri.is_empty() {
            manager.resource_uri.clone_from(&self.resource_uri);
        }
        manager
    }
}

/// Asks the server on `stream` (leading to `target`) what it is, without authenticating.
pub async fn identify<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, target: &Target) -> Result<Identity> {
    let body = request::identify_envelope();
    let host = format!("{}:{}", target.server, target.port);
    let message = http::request(
        &host,
        &[
            ("WSMANIDENTIFY", "unauthenticated"),
            ("Content-Type", "application/soap+xml;charset=UTF-8"),
        ],
        body.as_bytes(),
    );
    let reply = http::exchange(stream, &message, &mut false).await?;
    if reply.status == 401 {
        return Err(denied("the server refuses unauthenticated Identify requests (401)"));
    }
    let document = reply.into_envelope().map_err(Error::Http)?;
    Ok(Identity::decode(&document)?)
}

/// A fresh `uuid:` message ID. Unique within the process (a counter), and random across processes where the
/// platform seeds `RandomState`.
pub fn new_message_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let state = std::collections::hash_map::RandomState::new();
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut bytes = [0u8; 16];
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut hasher = state.build_hasher();
        hasher.write_u64(count);
        hasher.write_usize(i);
        chunk.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    // The counter itself, so that IDs stay distinct even where `RandomState` has fixed keys.
    for (byte, counter) in bytes[10..].iter_mut().zip(count.to_le_bytes()) {
        *byte ^= counter;
    }
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    let mut id = String::with_capacity(41);
    id.push_str("uuid:");
    for (i, byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_ids() {
        assert_eq!(split_host("server", 5985), ("server", 5985));
        assert_eq!(split_host("server:8080", 5985), ("server", 8080));
        assert_eq!(split_host("[::1]:8080", 5985), ("[::1]", 8080));
        assert_eq!(split_host("::1", 5985), ("::1", 5985));
        assert_eq!(Target::https("s").endpoint(), "https://s:5986/wsman");
        let (a, b) = (new_message_id(), new_message_id());
        assert_ne!(a, b);
        assert_eq!(a.len(), 41);
    }
}
