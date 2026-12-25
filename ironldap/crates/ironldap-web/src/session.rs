//! The JavaScript-facing API.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use futures_util::io::{AsyncReadExt as _, AsyncWriteExt};
use gloo_net::websocket::futures::WebSocket;
use ironldap_async::Client;
use ironldap_async::tls::{TlsOptions, peer_certificate_hash};
use ironldap_connector::{Bind, Credentials, SaslMechanism, SaslOptions, SecurityLayer, SspiPackage};
use ironldap_pdu::ad::{DirSyncFlags, Notification, PolicyHints, TreeDelete};
use ironldap_pdu::controls::VlvResponse;
use ironldap_pdu::{
    AddRequest, AttributeValueAssertion, Change, CompareRequest, Control, DelRequest, ExtendedRequest, Filter,
    ModifyDnRequest, ModifyOperation, ModifyRequest, PartialAttribute, ProtocolOp, ResultCode, SearchRequest,
    SearchResultEntry, SearchScope, find_control,
};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::JsCast as _;
use wasm_bindgen::prelude::*;

use crate::network::{FetchNetworkClient, NoBlockingNetwork};
use crate::search::SearchOptions;
use crate::transport::Transport;

pub(crate) fn js_error(e: impl core::fmt::Display) -> JsValue {
    JsError::new(&e.to_string()).into()
}

/// How to bind: the mechanism and the credentials.
#[wasm_bindgen]
#[derive(Clone, Default)]
pub struct LdapOptions {
    username: Option<String>,
    password: Option<String>,
    domain: Option<String>,
    mechanism: Option<String>,
    package: Option<String>,
    kdc_proxy_url: Option<String>,
    spn: Option<String>,
    server_name: Option<String>,
    tls: Option<bool>,
    start_tls: bool,
    ca_certificates: Vec<Vec<u8>>,
    end_point_hash: Option<Vec<u8>>,
}

#[wasm_bindgen]
impl LdapOptions {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds as `username`: `DOMAIN\user`, `user@REALM` or `user` with a domain (a DN for a simple bind).
    pub fn credentials(mut self, username: String, password: String) -> Self {
        self.username = Some(username);
        self.password = Some(password);
        self
    }

    pub fn domain(mut self, domain: String) -> Self {
        self.domain = Some(domain);
        self
    }

    /// `"gss-spnego"` (default with credentials), `"gssapi"` (Kerberos alone), `"sicily"` (NTLM), `"simple"` or
    /// `"anonymous"` (default without credentials).
    pub fn mechanism(mut self, mechanism: String) -> Self {
        self.mechanism = Some(mechanism);
        self
    }

    /// The security package of `gss-spnego`: `"negotiate"` (default), `"kerberos"` or `"ntlm"`.
    pub fn package(mut self, package: String) -> Self {
        self.package = Some(package);
        self
    }

    /// The KDC proxy for Kerberos: `https://gateway/jet/KdcProxy/{token}`.
    #[wasm_bindgen(js_name = kdcProxyUrl)]
    pub fn kdc_proxy_url(mut self, url: String) -> Self {
        self.kdc_proxy_url = Some(url);
        self
    }

    /// The server's SPN; `ldap/{serverName}` by default.
    pub fn spn(mut self, spn: String) -> Self {
        self.spn = Some(spn);
        self
    }

    /// The domain controller's DNS name, for the default SPN `ldap/{serverName}`.
    #[wasm_bindgen(js_name = serverName)]
    pub fn server_name(mut self, name: String) -> Self {
        self.server_name = Some(name);
        self
    }

    /// Whether the gateway speaks TLS to the server (`/jet/fwd/tls`, LDAPS): then the bind negotiates no SASL
    /// security layer, which Active Directory refuses on TLS. By default, guessed from the URL. Over
    /// `/jet/fwd/tcp`, SASL binds sign and seal every message.
    pub fn tls(mut self, tls: bool) -> Self {
        self.tls = Some(tls);
        self
    }

    /// Runs StartTLS over `/jet/fwd/tcp`, with TLS from the browser to the server (end to end, unlike
    /// `/jet/fwd/tls`): the certificate must name `serverName` and chain to a `caCertificate`. The bind then
    /// negotiates no SASL security layer and sends the TLS channel bindings; a simple bind is allowed.
    #[wasm_bindgen(js_name = startTls)]
    pub fn start_tls(mut self, start_tls: bool) -> Self {
        self.start_tls = start_tls;
        self
    }

    /// Over `/jet/fwd/tls`, binds NTLM and Kerberos to the TLS session the gateway runs with the server, which a
    /// domain controller enforcing channel binding (`LdapEnforceChannelBinding` 2) requires. `hex`: the
    /// `tls-server-end-point` hash of the server's certificate. For a certificate signed with SHA-256, SHA-1 or
    /// MD5 that is its SHA-256 thumbprint, the association token's `cert_thumb256`; one signed with SHA-384 or
    /// SHA-512 needs that hash of it instead. Ignored with `startTls`, whose TLS the browser sees itself.
    #[wasm_bindgen(js_name = endPointHash)]
    pub fn end_point_hash(mut self, hex: &str) -> Result<LdapOptions, JsValue> {
        self.end_point_hash = Some(crate::end_point_hash(hex).map_err(js_error)?);
        Ok(self)
    }

    /// A trusted root for StartTLS: DER bytes (`Uint8Array`) or PEM text, with one or more certificates.
    #[wasm_bindgen(js_name = caCertificate)]
    pub fn ca_certificate(mut self, certificate: JsValue) -> Result<LdapOptions, JsValue> {
        let bytes = if let Some(pem) = certificate.as_string() {
            pem.into_bytes()
        } else if certificate.is_instance_of::<Uint8Array>() {
            Uint8Array::from(certificate).to_vec()
        } else {
            return Err(js_error("a CA certificate is PEM text or DER bytes (Uint8Array)"));
        };
        self.ca_certificates.push(bytes);
        Ok(self)
    }
}

/// Without the password, nor the KDC proxy's URL, which has a token.
impl core::fmt::Debug for LdapOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LdapOptions")
            .field("username", &self.username)
            .field("mechanism", &self.mechanism)
            .field("package", &self.package)
            .field("server_name", &self.server_name)
            .field("tls", &self.tls)
            .field("start_tls", &self.start_tls)
            .finish_non_exhaustive()
    }
}

impl LdapOptions {
    /// The credentials for the web services, and the server's name. What only LDAP has is refused.
    pub(crate) fn for_adws(&self) -> Result<(Credentials, String), JsValue> {
        if self.start_tls || self.tls == Some(true) || self.end_point_hash.is_some() {
            return Err(js_error("the web services have no TLS: their messages are sealed"));
        }
        if self.mechanism.is_some() {
            return Err(js_error("the web services have no bind mechanism: choose a package"));
        }
        let (Some(username), Some(password)) = (&self.username, &self.password) else {
            return Err(js_error("the web services need credentials"));
        };
        let server_name = self
            .server_name
            .clone()
            .ok_or_else(|| js_error("the web services need the server's name (serverName)"))?;
        let mut credentials = Credentials::new(username.clone(), password.clone());
        credentials.domain.clone_from(&self.domain);
        credentials.kdc_url.clone_from(&self.kdc_proxy_url);
        credentials.spn.clone_from(&self.spn);
        credentials.package = self
            .package
            .as_deref()
            .unwrap_or("negotiate")
            .parse()
            .map_err(js_error)?;
        if credentials.package == SspiPackage::Kerberos && credentials.kdc_url.is_none() {
            return Err(js_error("Kerberos in a browser needs a KDC proxy URL"));
        }
        Ok((credentials, server_name))
    }

    /// The bind; `tls` when TLS protects the connection, with the server certificate's hash when that TLS is end
    /// to end (StartTLS), for the channel bindings.
    fn bind(&self, tls: bool, certificate_hash: Option<&[u8]>) -> Result<Bind, JsValue> {
        let has_credentials = self.username.is_some();
        let mechanism = self
            .mechanism
            .clone()
            .unwrap_or_else(|| String::from(if has_credentials { "gss-spnego" } else { "anonymous" }));
        let credentials = || -> Result<(String, String), JsValue> {
            match (&self.username, &self.password) {
                (Some(username), Some(password)) => Ok((username.clone(), password.clone())),
                _ => Err(js_error(format!("a {mechanism} bind needs credentials"))),
            }
        };
        let sasl = match mechanism.to_ascii_lowercase().as_str() {
            "anonymous" => return Ok(Bind::anonymous()),
            "simple" => {
                if !tls {
                    return Err(js_error(
                        "a simple bind sends the password in clear: use it only over /jet/fwd/tls or with StartTLS",
                    ));
                }
                let (name, password) = credentials()?;
                return Bind::simple(name, password.as_bytes()).map_err(js_error);
            }
            "gss-spnego" => Some(SaslMechanism::GssSpnego),
            "gssapi" => Some(SaslMechanism::Gssapi),
            "sicily" => None,
            other => return Err(js_error(format!("unknown bind mechanism {other:?}"))),
        };
        let (username, password) = credentials()?;
        let mut credentials = Credentials::new(username, password);
        credentials.domain.clone_from(&self.domain);
        credentials.kdc_url.clone_from(&self.kdc_proxy_url);
        credentials.spn.clone_from(&self.spn);
        credentials.package = match sasl {
            None => SspiPackage::Ntlm,
            Some(SaslMechanism::Gssapi) => SspiPackage::Kerberos,
            Some(_) => self
                .package
                .as_deref()
                .unwrap_or("negotiate")
                .parse()
                .map_err(js_error)?,
        };
        if credentials.package == SspiPackage::Kerberos && credentials.kdc_url.is_none() {
            return Err(js_error("Kerberos in a browser needs a KDC proxy URL"));
        }
        let server_name = self.server_name.clone().unwrap_or_default();
        if credentials.spn.is_none() && server_name.is_empty() && credentials.package != SspiPackage::Ntlm {
            return Err(js_error("Kerberos needs the server's name (serverName) or its SPN"));
        }
        let options = SaslOptions {
            mechanism: sasl.unwrap_or_default(),
            security_layer: if tls { SecurityLayer::None } else { SecurityLayer::Seal },
            channel_bindings: SaslOptions::tls(certificate_hash).channel_bindings,
            ..SaslOptions::default()
        };
        let network = Arc::new(NoBlockingNetwork);
        match sasl {
            Some(_) => Bind::sasl(&credentials, &server_name, &options, network),
            None => Bind::sicily(&credentials, &server_name, &options, network),
        }
        .map_err(js_error)
    }
}

/// An LDAP session over a WebSocket to Devolutions Gateway (`wss://gateway/jet/fwd/tcp/{id}?token=...` for LDAP,
/// `.../jet/fwd/tls/{id}?token=...` for LDAPS), or any WebSocket that carries the LDAP byte stream.
#[wasm_bindgen]
pub struct LdapSession {
    /// The session's handle on the connection; each call runs on a handle of its own, so calls run at once.
    client: RefCell<Option<Handle>>,
    /// Set once the session closed: the last handle to go unbinds and closes the connection.
    closing: Rc<Cell<bool>>,
    /// Whether the connection is TLS (from the gateway, or StartTLS), for the binds on it.
    tls: bool,
    /// The `tls-server-end-point` channel bindings of a StartTLS connection.
    certificate_hash: Option<Vec<u8>>,
    /// The key exchange group of a StartTLS connection.
    key_exchange: Option<String>,
}

#[wasm_bindgen]
impl LdapSession {
    /// Opens the WebSocket at `url`, runs StartTLS when asked, and binds.
    pub async fn connect(url: String, options: LdapOptions) -> Result<LdapSession, JsValue> {
        let gateway_tls = options.tls.unwrap_or_else(|| url.contains("/jet/fwd/tls/"));
        if options.start_tls && gateway_tls {
            return Err(js_error("StartTLS over /jet/fwd/tls: the connection is already TLS"));
        }
        let tls = if options.start_tls {
            let server_name = options
                .server_name
                .clone()
                .ok_or_else(|| js_error("StartTLS needs the server's name (serverName)"))?;
            let mut tls = TlsOptions::new(Arc::new(crate::tls_provider()));
            for certificate in &options.ca_certificates {
                tls = tls.with_roots(certificate).map_err(js_error)?;
            }
            if options.ca_certificates.is_empty() {
                return Err(js_error("StartTLS needs the server's CA (caCertificate)"));
            }
            Some((server_name, tls))
        } else {
            // Checks the options before the WebSocket opens.
            options.bind(gateway_tls, None)?;
            None
        };
        // Not the browser's text: it quotes the URL, and that of a gateway has a token.
        let socket = WebSocket::open(&url)
            .map_err(|error| js_error(format!("the browser refused the WebSocket's URL: {}", error.name)))?;
        let mut client = match tls {
            None => Client::new(socket).map_stream(Transport::Plain),
            Some((server_name, tls)) => match Client::new(socket).start_tls(&server_name, &tls).await {
                Ok(client) => client.map_stream(|stream| Transport::Tls(Box::new(stream))),
                Err(failure) => {
                    close(Transport::Plain(failure.stream)).await;
                    return Err(js_error(failure.error));
                }
            },
        };
        let hash = match &*client.get_ref() {
            Transport::Tls(stream) => peer_certificate_hash(stream),
            // The gateway's TLS with the server, as the page knows it.
            Transport::Plain(_) if gateway_tls => options.end_point_hash.clone(),
            Transport::Plain(_) => None,
        };
        let key_exchange = match &*client.get_ref() {
            Transport::Tls(stream) => stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| format!("{:?}", group.name())),
            Transport::Plain(_) => None,
        };
        let tls = gateway_tls || options.start_tls;
        let bound = match options.bind(tls, hash.as_deref()) {
            Ok(bind) => client.bind(bind, &FetchNetworkClient).await.map_err(js_error),
            Err(error) => Err(error),
        };
        if let Err(error) = bound {
            close(client.into_inner()).await;
            return Err(error);
        }
        let closing = Rc::new(Cell::new(false));
        Ok(Self {
            client: RefCell::new(Some(Handle {
                client,
                closing: Rc::clone(&closing),
            })),
            closing,
            tls,
            certificate_hash: hash,
            key_exchange,
        })
    }

    /// Binds again on this connection, with the credentials and mechanism of `options` (its connection settings,
    /// such as `startTls`, do not apply): a SASL bind replaces the security layer. When the server refuses the
    /// bind, the promise rejects and the connection is anonymous and without security layer, as Active Directory
    /// leaves it. Active Directory takes a new SASL bind on a connection with a security layer only when its
    /// rootDSE lists `LDAP_CAP_ACTIVE_DIRECTORY_LDAP_INTEG_OID`.
    pub async fn rebind(&self, options: LdapOptions) -> Result<(), JsValue> {
        let bind = options.bind(self.tls, self.certificate_hash.as_deref())?;
        self.client()?.bind(bind, &FetchNetworkClient).await.map_err(js_error)?;
        Ok(())
    }

    /// Active Directory refuses a password on a connection in clear, but only once it has it.
    fn check_encrypted(&self) -> Result<(), JsValue> {
        if self.tls || self.has_security_layer() {
            Ok(())
        } else {
            Err(js_error(
                "without TLS or a security layer, the password would go in clear",
            ))
        }
    }

    /// A handle of this call's own on the connection.
    fn client(&self) -> Result<Handle, JsValue> {
        let own = self.client.borrow();
        let own = own.as_ref().ok_or_else(|| js_error("the session is closed"))?;
        Ok(Handle {
            client: own.client.new_handle(),
            closing: Rc::clone(&self.closing),
        })
    }

    /// The key exchange group of the page's own TLS session (StartTLS): `X25519MLKEM768`, post-quantum, with a server
    /// that has it. `undefined` without StartTLS: the gateway's TLS with the server is not known here.
    #[wasm_bindgen(getter, js_name = keyExchange)]
    pub fn key_exchange(&self) -> Option<String> {
        self.key_exchange.clone()
    }

    /// Whether every message is signed and sealed by the bind's SASL security layer.
    #[wasm_bindgen(js_name = hasSecurityLayer)]
    pub fn has_security_layer(&self) -> bool {
        self.client
            .borrow()
            .as_ref()
            .is_some_and(|own| own.client.has_sasl_layer())
    }

    /// The identity the server sees: `u:DOMAIN\user`, `dn:...` or empty.
    #[wasm_bindgen(js_name = whoAmI)]
    pub async fn who_am_i(&self) -> Result<String, JsValue> {
        self.client()?.who_am_i().await.map_err(js_error)
    }

    /// The rootDSE, as an entry (`{ dn, attributes }`).
    #[wasm_bindgen(js_name = rootDse)]
    pub async fn root_dse(&self) -> Result<JsValue, JsValue> {
        let result = self
            .client()?
            .search(ironldap_connector::RootDse::request(), Vec::new())
            .await
            .map_err(js_error)?;
        result
            .entries
            .first()
            .map(entry_object)
            .ok_or_else(|| js_error("no rootDSE entry"))
    }

    /// Searches `base` with `scope` (`"base"`, `"one"` or `"sub"`) and an RFC 4515 filter; returns the entries as
    /// `{ dn, attributes: { name: [value, ...] } }`, each value a string, or a `Uint8Array` when it is not UTF-8
    /// (`objectSid`, `objectGUID`). With `pageSize`, reads every page of a paged search.
    pub async fn search(
        &self,
        base: String,
        scope: String,
        filter: String,
        attributes: Vec<String>,
        page_size: Option<u32>,
    ) -> Result<Array, JsValue> {
        let request = search_request(base, &scope, &filter, attributes)?;
        let mut client = self.client()?;
        let result = match page_size {
            Some(size) => client.search_paged(request, Vec::new(), size).await,
            None => client.search(request, Vec::new()).await,
        }
        .map_err(js_error)?;
        Ok(result.entries.iter().map(entry_object).collect())
    }

    /// A search with [`SearchOptions`] (taken by the call): returns `{ entries, references, vlv }`, `references`
    /// the URLs of each continuation reference, and `vlv` `{ targetPosition, contentCount }` for a virtual list
    /// view.
    #[wasm_bindgen(js_name = searchWith)]
    pub async fn search_with(
        &self,
        base: String,
        scope: String,
        filter: String,
        attributes: Vec<String>,
        options: SearchOptions,
    ) -> Result<Object, JsValue> {
        if options.page_size.is_some() && options.vlv.is_some() {
            return Err(js_error("a search is paged or a virtual list view, not both"));
        }
        let request = options.apply(search_request(base, &scope, &filter, attributes)?);
        let controls = options.controls().map_err(js_error)?;
        let mut client = self.client()?;
        let result = match options.page_size {
            Some(size) => client.search_paged(request, controls, size).await,
            None => client.search(request, controls).await,
        }
        .map_err(js_error)?;
        let object = Object::new();
        let entries: Array = result.entries.iter().map(entry_object).collect();
        set(&object, "entries", &entries);
        let references: Array = result
            .references
            .iter()
            .map(|urls| urls.iter().map(|url| JsValue::from_str(url)).collect::<Array>())
            .collect();
        set(&object, "references", &references);
        if let Some(vlv) = find_control::<VlvResponse>(&result.controls).map_err(js_error)? {
            let value = Object::new();
            set(&value, "targetPosition", &JsValue::from(vlv.target_position));
            set(&value, "contentCount", &JsValue::from(vlv.content_count));
            set(&object, "vlv", &value);
        }
        Ok(object)
    }

    /// What changed under `base` (a naming context) since `cookie` (`null` the first time), through Active
    /// Directory's DirSync control; `flags` as in `LDAP_SERVER_DIRSYNC_OID` (1: object security, 0x800: ancestors
    /// first, 0x80000000: incremental values). Returns `{ entries, cookie }`; give `cookie` to the next call.
    pub async fn dirsync(
        &self,
        base: String,
        filter: String,
        attributes: Vec<String>,
        cookie: Option<Uint8Array>,
        flags: u32,
    ) -> Result<Object, JsValue> {
        let request = search_request(base, "sub", &filter, attributes)?;
        let cookie = cookie.map(|cookie| cookie.to_vec()).unwrap_or_default();
        let (entries, cookie) = self
            .client()?
            .dirsync(request, DirSyncFlags::from_bits_retain(flags), cookie)
            .await
            .map_err(js_error)?;
        let object = Object::new();
        set(&object, "entries", &entries.iter().map(entry_object).collect::<Array>());
        set(&object, "cookie", &Uint8Array::from(cookie.as_slice()));
        Ok(object)
    }

    /// Every value of `attribute` of `dn`, through ranged retrieval (the members of a group larger than the
    /// server's `MaxValRange`).
    #[wasm_bindgen(js_name = readAllValues)]
    pub async fn read_all_values(&self, dn: String, attribute: String) -> Result<Array, JsValue> {
        let values = self
            .client()?
            .read_all_values(&dn, &attribute, None)
            .await
            .map_err(js_error)?;
        Ok(values.iter().map(|value| js_value(value)).collect())
    }

    /// Changes the password of `dn` in Active Directory, knowing the old one. The connection must be encrypted
    /// (TLS, or a sealing SASL bind).
    #[wasm_bindgen(js_name = changePassword)]
    pub async fn change_password(&self, dn: String, old_password: String, new_password: String) -> Result<(), JsValue> {
        self.check_encrypted()?;
        self.client()?
            .change_password(&dn, &old_password, &new_password)
            .await
            .map_err(js_error)
    }

    /// Resets the password of `dn` in Active Directory (the "Reset Password" right); with `enforceHistory`, the
    /// password history applies as to a change (`LDAP_SERVER_POLICY_HINTS_OID`).
    #[wasm_bindgen(js_name = resetPassword)]
    pub async fn reset_password(&self, dn: String, new_password: String, enforce_history: bool) -> Result<(), JsValue> {
        self.check_encrypted()?;
        let controls = if enforce_history {
            vec![
                Control::from_value(
                    &PolicyHints {
                        flags: PolicyHints::ENFORCE,
                    },
                    true,
                )
                .map_err(js_error)?,
            ]
        } else {
            Vec::new()
        };
        self.client()?
            .reset_password(&dn, &new_password, controls)
            .await
            .map_err(js_error)
    }

    /// Deletes `dn` and its whole subtree (`LDAP_SERVER_TREE_DELETE_OID`).
    #[wasm_bindgen(js_name = deleteTree)]
    pub async fn delete_tree(&self, dn: String) -> Result<(), JsValue> {
        let control = Control::from_value(&TreeDelete, true).map_err(js_error)?;
        self.client()?.delete(&dn, vec![control]).await.map_err(js_error)?;
        Ok(())
    }

    /// Refreshes the time to live of the dynamic object `dn` (RFC 2589) to `ttl` seconds; returns the time to
    /// live the server granted.
    #[wasm_bindgen(js_name = ttlRefresh)]
    pub async fn ttl_refresh(&self, dn: String, ttl: u32) -> Result<u32, JsValue> {
        self.client()?.ttl_refresh(&dn, ttl).await.map_err(js_error)
    }

    /// Modifies `dn` with `changes`: `[{ operation: "add" | "delete" | "replace", attribute, values: [...] }]`,
    /// values as strings or `Uint8Array`s.
    pub async fn modify(&self, dn: String, changes: Array) -> Result<(), JsValue> {
        let changes = parse_changes(&array(changes.into())?)?;
        let request = ModifyRequest { object: dn, changes };
        self.client()?.modify(request, Vec::new()).await.map_err(js_error)?;
        Ok(())
    }

    /// Adds `dn` with `attributes`: `{ name: [value, ...] }` (or a single value), values as strings or
    /// `Uint8Array`s.
    pub async fn add(&self, dn: String, attributes: Object) -> Result<(), JsValue> {
        let attributes = parse_attributes(&object(attributes.into())?)?;
        let request = AddRequest { entry: dn, attributes };
        self.client()?.add(request, Vec::new()).await.map_err(js_error)?;
        Ok(())
    }

    /// Applies `operations` all or nothing, with Active Directory's batch request
    /// (`LDAP_SERVER_BATCH_REQUEST_OID`): each `{ operation: "add", dn, attributes }`,
    /// `{ operation: "modify", dn, changes }` or `{ operation: "delete", dn }`, with `attributes` and `changes` as
    /// `add` and `modify` take them. When one fails the domain controller applies none, and the promise rejects
    /// with an error naming the operation (its index) and its result. A domain controller takes at most 1100.
    pub async fn batch(&self, operations: Array) -> Result<(), JsValue> {
        let operations = array(operations.into())?;
        let requests = operations
            .iter()
            .enumerate()
            .map(|(i, operation)| {
                let field = |name: &str| -> Result<JsValue, JsValue> { get(&operation, name) };
                let text = |name: &str| -> Result<String, JsValue> {
                    field(name)?
                        .as_string()
                        .ok_or_else(|| js_error(format!("operation {i} needs a {name}")))
                };
                let dn = text("dn")?;
                let op = match text("operation")?.to_ascii_lowercase().as_str() {
                    "add" => ProtocolOp::AddRequest(AddRequest {
                        entry: dn,
                        attributes: parse_attributes(&object(field("attributes")?)?)?,
                    }),
                    "modify" => ProtocolOp::ModifyRequest(ModifyRequest {
                        object: dn,
                        changes: parse_changes(&array(field("changes")?)?)?,
                    }),
                    "delete" => ProtocolOp::DelRequest(DelRequest { entry: dn }),
                    other => return Err(js_error(format!("operation {i}: unknown operation {other:?}"))),
                };
                Ok((op, Vec::new()))
            })
            .collect::<Result<Vec<_>, JsValue>>()?;
        let response = self.client()?.batch(requests).await.map_err(js_error)?;
        // The requests carry the message IDs 1 to n.
        if let Some((id, result)) = response.failure() {
            let index = id.saturating_sub(1);
            return Err(js_error(format!(
                "operation {index} failed, none applied: {} {}",
                result.result_code, result.diagnostic_message
            )));
        }
        Ok(())
    }

    pub async fn delete(&self, dn: String) -> Result<(), JsValue> {
        self.client()?.delete(&dn, Vec::new()).await.map_err(js_error)?;
        Ok(())
    }

    /// Renames `dn` to `newRdn` (such as `CN=New Name`), removing the old RDN value, and moves it under
    /// `newParent` when given.
    pub async fn rename(&self, dn: String, new_rdn: String, new_parent: Option<String>) -> Result<(), JsValue> {
        let request = ModifyDnRequest {
            entry: dn,
            new_rdn,
            delete_old_rdn: true,
            new_superior: new_parent,
        };
        self.client()?.modify_dn(request, Vec::new()).await.map_err(js_error)?;
        Ok(())
    }

    /// Whether `dn` has `value` (a string or a `Uint8Array`) in `attribute`.
    pub async fn compare(&self, dn: String, attribute: String, value: JsValue) -> Result<bool, JsValue> {
        let [value] = <[Vec<u8>; 1]>::try_from(values(&value)?).map_err(|_| js_error("compare needs one value"))?;
        let request = CompareRequest {
            entry: dn,
            ava: AttributeValueAssertion::new(attribute, value),
        };
        self.client()?.compare(request, Vec::new()).await.map_err(js_error)
    }

    /// An extended operation: `oid` and its value (a `Uint8Array`, or none); returns the response's
    /// `{ name, value }` (a string and a `Uint8Array`, each `null` when absent). Rejects unless it succeeded.
    pub async fn extended(&self, oid: String, value: Option<Uint8Array>) -> Result<JsValue, JsValue> {
        let request = ExtendedRequest {
            request_name: oid,
            request_value: value.map(|value| value.to_vec()),
        };
        let response = self.client()?.extended(request, Vec::new()).await.map_err(js_error)?;
        let object = Object::new();
        let name = response
            .response_name
            .map_or(JsValue::NULL, |name| JsValue::from_str(&name));
        let value = response
            .response_value
            .map_or(JsValue::NULL, |value| Uint8Array::from(value.as_slice()).into());
        Reflect::set(&object, &JsValue::from_str("name"), &name)?;
        Reflect::set(&object, &JsValue::from_str("value"), &value)?;
        Ok(object.into())
    }

    /// Starts a change notification search (`LDAP_SERVER_NOTIFICATION_OID`) on the session's connection: `next()`
    /// on the returned watch gives each entry under `base` as it changes, while the session runs other operations.
    /// Active Directory takes the scopes `"base"` and `"one"` only, the filter `(objectClass=*)` only, and at most
    /// 5 notification searches per connection. The connection closes once the session and its watches are closed.
    pub async fn watch(
        &self,
        base: String,
        scope: String,
        filter: String,
        attributes: Vec<String>,
    ) -> Result<LdapWatch, JsValue> {
        let request = search_request(base, &scope, &filter, attributes)?;
        let control = Control::from_value(&Notification, true).map_err(js_error)?;
        let mut client = self.client()?;
        let id = client.start_search(request, vec![control]).await.map_err(js_error)?;
        Ok(LdapWatch {
            client: RefCell::new(Some(client)),
            id,
        })
    }

    /// Closes the session. The connection closes (unbind, then the WebSocket) once the session, its calls in
    /// flight and its watches are done.
    pub async fn close(&self) -> Result<(), JsValue> {
        self.closing.set(true);
        let own = self.client.borrow_mut().take();
        release(own).await
    }
}

/// A handle on a session's connection. Once the session closed, the last handle to go unbinds and closes the
/// connection.
struct Handle {
    client: Client<Transport>,
    closing: Rc<Cell<bool>>,
}

impl core::ops::Deref for Handle {
    type Target = Client<Transport>;

    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl core::ops::DerefMut for Handle {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.client
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.closing.get() && self.client.handles() == 1 {
            // This one goes after the call; the new one is then the last.
            let last = self.client.new_handle();
            wasm_bindgen_futures::spawn_local(async move {
                let _ = unbind(last).await;
            });
        }
    }
}

/// Lets go of a handle, unbinding when it is the last one and the session closed.
async fn release(handle: Option<Handle>) -> Result<(), JsValue> {
    let Some(handle) = handle else {
        return Ok(());
    };
    // Taken out of the handle, whose drop then finds another handle and does nothing.
    let client = handle.client.new_handle();
    let last = handle.closing.get() && client.handles() == 2;
    drop(handle);
    if last { unbind(client).await } else { Ok(()) }
}

/// Unbinds and closes the connection, the last handle.
async fn unbind(client: Client<Transport>) -> Result<(), JsValue> {
    let transport = client.unbind().await.map_err(js_error)?;
    wasm_bindgen_futures::spawn_local(finish(transport.into_socket()));
    Ok(())
}

/// A change notification search, from [`LdapSession::watch`].
#[wasm_bindgen]
pub struct LdapWatch {
    /// The watch's handle; each `next()` waits on one of its own, so that `close()` can be called meanwhile.
    client: RefCell<Option<Handle>>,
    id: u32,
}

#[wasm_bindgen]
impl LdapWatch {
    /// The next entry that changed, as `{ dn, attributes }`; `null` once the search ended. Rejects when the server
    /// ends it with an error (such as `adminLimitExceeded` past 5 notification searches on a connection). A call that
    /// waits when `close()` is called gives `null`.
    pub async fn next(&self) -> Result<JsValue, JsValue> {
        let id = self.id;
        let mut client = match &*self.client.borrow() {
            Some(own) => Handle {
                client: own.client.new_handle(),
                closing: Rc::clone(&own.closing),
            },
            None => return Err(js_error("the watch is closed")),
        };
        loop {
            let message = match client.next_response(id).await {
                Ok(message) => message,
                Err(_) if self.client.borrow().is_none() => return Ok(JsValue::NULL),
                Err(error) => return Err(js_error(error)),
            };
            match message.protocol_op {
                ProtocolOp::SearchResultEntry(entry) => return Ok(entry_object(&entry)),
                ProtocolOp::SearchResultDone(result) if result.result_code == ResultCode::SUCCESS => {
                    return Ok(JsValue::NULL);
                }
                ProtocolOp::SearchResultDone(result) => {
                    return Err(js_error(format!(
                        "the notification search ended: {} {}",
                        result.result_code, result.diagnostic_message
                    )));
                }
                _ => {}
            }
        }
    }

    /// Abandons the search; the last of the session and its watches to close unbinds and closes the connection.
    pub async fn close(&self) -> Result<(), JsValue> {
        let mut own = self.client.borrow_mut().take();
        if let Some(client) = &mut own {
            client.abandon(self.id).await.map_err(js_error)?;
        }
        release(own).await
    }
}

/// Closes the transport, and waits for the WebSocket's close event in the background.
pub(crate) async fn close(mut transport: Transport) {
    let _ = AsyncWriteExt::close(&mut transport).await;
    wasm_bindgen_futures::spawn_local(finish(transport.into_socket()));
}

/// Reads a closing WebSocket to its end, in the background of the page, so that it is dropped only after its
/// close event: gloo-net's callbacks go with it, and a close event after them throws.
async fn finish(mut socket: WebSocket) {
    let mut buffer = [0; 4096];
    while let Ok(n) = socket.read(&mut buffer).await {
        if n == 0 {
            break;
        }
    }
}

fn set(object: &Object, key: &str, value: &JsValue) {
    let _ = Reflect::set(object, &JsValue::from_str(key), value);
}

pub(crate) fn search_request(
    base: String,
    scope: &str,
    filter: &str,
    attributes: Vec<String>,
) -> Result<SearchRequest, JsValue> {
    let scope = match scope.to_ascii_lowercase().as_str() {
        "base" => SearchScope::BaseObject,
        "one" | "onelevel" => SearchScope::SingleLevel,
        "sub" | "subtree" => SearchScope::WholeSubtree,
        other => return Err(js_error(format!("unknown search scope {other:?}"))),
    };
    let filter = Filter::parse(filter).map_err(js_error)?;
    Ok(SearchRequest::new(base, scope, filter).with_attributes(attributes))
}

/// A value as a string, or a `Uint8Array` when it is not UTF-8.
fn js_value(value: &[u8]) -> JsValue {
    match core::str::from_utf8(value) {
        Ok(text) => JsValue::from_str(text),
        Err(_) => Uint8Array::from(value).into(),
    }
}

/// The changes of a modify: `[{ operation, attribute, values }]`.
fn parse_changes(changes: &Array) -> Result<Vec<Change>, JsValue> {
    changes
        .iter()
        .map(|change| {
            let operation = get(&change, "operation")?
                .as_string()
                .ok_or_else(|| js_error("a change needs an operation"))?;
            let operation = match operation.to_ascii_lowercase().as_str() {
                "add" => ModifyOperation::Add,
                "delete" => ModifyOperation::Delete,
                "replace" => ModifyOperation::Replace,
                other => return Err(js_error(format!("unknown modify operation {other:?}"))),
            };
            let attribute = get(&change, "attribute")?
                .as_string()
                .ok_or_else(|| js_error("a change needs an attribute"))?;
            let values = values(&get(&change, "values")?)?;
            Ok(Change::new(
                operation,
                PartialAttribute {
                    attr_type: attribute,
                    values,
                },
            ))
        })
        .collect()
}

/// The attributes of an add: `{ name: [value, ...] }`, or a single value.
fn parse_attributes(attributes: &Object) -> Result<Vec<PartialAttribute>, JsValue> {
    Object::entries(attributes)
        .iter()
        .map(|pair| {
            let pair = Array::from(&pair);
            let name = pair.get(0).as_string().ok_or_else(|| js_error("bad attribute name"))?;
            Ok(PartialAttribute {
                attr_type: name,
                values: values(&pair.get(1))?,
            })
        })
        .collect()
}

/// `value` as an array. JavaScript does not check types: `undefined` taken for an array throws inside the
/// WebAssembly code, and the promise of the call never settles.
fn array(value: JsValue) -> Result<Array, JsValue> {
    if Array::is_array(&value) {
        Ok(Array::unchecked_from_js(value))
    } else {
        Err(js_error("an array is missing"))
    }
}

/// As [`array`], for an object.
fn object(value: JsValue) -> Result<Object, JsValue> {
    if value.is_object() {
        Ok(Object::unchecked_from_js(value))
    } else {
        Err(js_error("the attributes are missing: { name: [value, ...] }"))
    }
}

fn get(object: &JsValue, key: &str) -> Result<JsValue, JsValue> {
    Reflect::get(object, &JsValue::from_str(key))
}

/// The values of an attribute: an array, or a single value; each a string or a `Uint8Array`.
fn values(value: &JsValue) -> Result<Vec<Vec<u8>>, JsValue> {
    let one = |value: JsValue| -> Result<Vec<u8>, JsValue> {
        if let Some(text) = value.as_string() {
            Ok(text.into_bytes())
        } else if value.is_instance_of::<Uint8Array>() {
            Ok(Uint8Array::from(value).to_vec())
        } else {
            Err(js_error("an attribute value must be a string or a Uint8Array"))
        }
    };
    if Array::is_array(value) {
        Array::from(value).iter().map(one).collect()
    } else {
        Ok(vec![one(value.clone())?])
    }
}

/// `{ dn, attributes: { name: [value, ...] } }`.
pub(crate) fn entry_object(entry: &SearchResultEntry) -> JsValue {
    let attributes = Object::new();
    for attribute in &entry.attributes {
        let values: Array = attribute.values.iter().map(|value| js_value(value)).collect();
        let _ = Reflect::set(&attributes, &JsValue::from_str(&attribute.attr_type), &values);
    }
    let object = Object::new();
    let _ = Reflect::set(
        &object,
        &JsValue::from_str("dn"),
        &JsValue::from_str(&entry.object_name),
    );
    let _ = Reflect::set(&object, &JsValue::from_str("attributes"), &attributes);
    object.into()
}
