//! The JavaScript-facing API.

use std::sync::Arc;

use futures_util::io::{AsyncReadExt as _, AsyncWriteExt};
use gloo_net::websocket::futures::WebSocket;
use ironldap_async::Client;
use ironldap_connector::{Bind, Credentials, SaslMechanism, SaslOptions, SecurityLayer, SspiPackage};
use ironldap_pdu::{
    AddRequest, Change, Filter, ModifyOperation, ModifyRequest, PartialAttribute, SearchRequest, SearchResultEntry,
    SearchScope,
};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

use crate::network::{FetchNetworkClient, NoBlockingNetwork};

fn js_error(e: impl core::fmt::Display) -> JsValue {
    JsError::new(&e.to_string()).into()
}

/// How to bind: the mechanism and the credentials.
#[wasm_bindgen]
#[derive(Debug, Clone, Default)]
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
}

impl LdapOptions {
    fn bind(&self, tls: bool) -> Result<Bind, JsValue> {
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
                        "a simple bind sends the password in clear: use it only over /jet/fwd/tls",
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
    client: Option<Client<WebSocket>>,
}

#[wasm_bindgen]
impl LdapSession {
    /// Opens the WebSocket at `url` and binds.
    pub async fn connect(url: String, options: LdapOptions) -> Result<LdapSession, JsValue> {
        let tls = options.tls.unwrap_or_else(|| url.contains("/jet/fwd/tls/"));
        let bind = options.bind(tls)?;
        let socket = WebSocket::open(&url).map_err(js_error)?;
        let mut client = Client::new(socket);
        if let Err(error) = client.bind(bind, &FetchNetworkClient).await {
            let mut socket = client.into_inner();
            let _ = AsyncWriteExt::close(&mut socket).await;
            wasm_bindgen_futures::spawn_local(finish(socket));
            return Err(js_error(error));
        }
        Ok(Self { client: Some(client) })
    }

    fn client(&mut self) -> Result<&mut Client<WebSocket>, JsValue> {
        self.client.as_mut().ok_or_else(|| js_error("the session is closed"))
    }

    /// Whether every message is signed and sealed by the bind's SASL security layer.
    #[wasm_bindgen(js_name = hasSecurityLayer)]
    pub fn has_security_layer(&self) -> bool {
        self.client.as_ref().is_some_and(Client::has_sasl_layer)
    }

    /// The identity the server sees: `u:DOMAIN\user`, `dn:...` or empty.
    #[wasm_bindgen(js_name = whoAmI)]
    pub async fn who_am_i(&mut self) -> Result<String, JsValue> {
        self.client()?.who_am_i().await.map_err(js_error)
    }

    /// The rootDSE, as an entry (`{ dn, attributes }`).
    #[wasm_bindgen(js_name = rootDse)]
    pub async fn root_dse(&mut self) -> Result<JsValue, JsValue> {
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
        &mut self,
        base: String,
        scope: String,
        filter: String,
        attributes: Vec<String>,
        page_size: Option<u32>,
    ) -> Result<Array, JsValue> {
        let scope = match scope.to_ascii_lowercase().as_str() {
            "base" => SearchScope::BaseObject,
            "one" | "onelevel" => SearchScope::SingleLevel,
            "sub" | "subtree" => SearchScope::WholeSubtree,
            other => return Err(js_error(format!("unknown search scope {other:?}"))),
        };
        let filter = Filter::parse(&filter).map_err(js_error)?;
        let request = SearchRequest::new(base, scope, filter).with_attributes(attributes);
        let client = self.client()?;
        let result = match page_size {
            Some(size) => client.search_paged(request, Vec::new(), size).await,
            None => client.search(request, Vec::new()).await,
        }
        .map_err(js_error)?;
        Ok(result.entries.iter().map(entry_object).collect())
    }

    /// Modifies `dn` with `changes`: `[{ operation: "add" | "delete" | "replace", attribute, values: [...] }]`,
    /// values as strings or `Uint8Array`s.
    pub async fn modify(&mut self, dn: String, changes: Array) -> Result<(), JsValue> {
        let changes = changes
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
            .collect::<Result<Vec<_>, JsValue>>()?;
        let request = ModifyRequest { object: dn, changes };
        self.client()?.modify(request, Vec::new()).await.map_err(js_error)?;
        Ok(())
    }

    /// Adds `dn` with `attributes`: `{ name: [value, ...] }` (or a single value), values as strings or
    /// `Uint8Array`s.
    pub async fn add(&mut self, dn: String, attributes: Object) -> Result<(), JsValue> {
        let attributes = Object::entries(&attributes)
            .iter()
            .map(|pair| {
                let pair = Array::from(&pair);
                let name = pair.get(0).as_string().ok_or_else(|| js_error("bad attribute name"))?;
                Ok(PartialAttribute {
                    attr_type: name,
                    values: values(&pair.get(1))?,
                })
            })
            .collect::<Result<Vec<_>, JsValue>>()?;
        let request = AddRequest { entry: dn, attributes };
        self.client()?.add(request, Vec::new()).await.map_err(js_error)?;
        Ok(())
    }

    pub async fn delete(&mut self, dn: String) -> Result<(), JsValue> {
        self.client()?.delete(&dn, Vec::new()).await.map_err(js_error)?;
        Ok(())
    }

    /// Unbinds and closes the WebSocket.
    pub async fn close(&mut self) -> Result<(), JsValue> {
        match self.client.take() {
            Some(client) => {
                let socket = client.unbind().await.map_err(js_error)?;
                wasm_bindgen_futures::spawn_local(finish(socket));
                Ok(())
            }
            None => Ok(()),
        }
    }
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
fn entry_object(entry: &SearchResultEntry) -> JsValue {
    let attributes = Object::new();
    for attribute in &entry.attributes {
        let values: Array = attribute
            .values
            .iter()
            .map(|value| match core::str::from_utf8(value) {
                Ok(text) => JsValue::from_str(text),
                Err(_) => Uint8Array::from(value.as_slice()).into(),
            })
            .collect();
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
