//! The JavaScript API: a WinRM session over a gateway WebSocket.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use gloo_net::websocket::State;
use gloo_net::websocket::futures::WebSocket;
use ironwmi_winrm::sspi::generator::NetworkRequest;
use ironwmi_winrm::wsman::{AssociationFilter, Instance, Reference, Value};
use ironwmi_winrm::{Credentials, KdcSender, Subscription, Target, WinRmClient};
use js_sys::{Array, Object, Reflect};
use wasm_bindgen::prelude::*;

type Client = WinRmClient<WebSocket>;

fn error(message: impl core::fmt::Display) -> JsValue {
    JsValue::from(js_sys::Error::new(&message.to_string()))
}

/// sspi-rs's KDC requests POSTed to a KDC proxy with `fetch`.
struct FetchKdc;

impl KdcSender for FetchKdc {
    async fn send(&mut self, request: &NetworkRequest) -> ironwmi_winrm::Result<Vec<u8>> {
        let url = request.url.as_str();
        crate::check_kdc_url(url).map_err(|e| ironwmi_winrm::Error::Http(e.into()))?;
        let host = crate::host_of(url);
        let failed = |e: gloo_net::Error| {
            ironwmi_winrm::Error::Http(format!("KDC proxy {host}: {}", crate::without_token(&e, url)).into())
        };
        let body = js_sys::Uint8Array::from(request.data.as_slice());
        let response = gloo_net::http::Request::post(url)
            .header("Content-Type", "application/kerberos")
            .body(body)
            .map_err(failed)?
            .send()
            .await
            .map_err(failed)?;
        if !response.ok() {
            return Err(ironwmi_winrm::Error::Http(
                format!(
                    "KDC proxy {host}: HTTP {} {}",
                    response.status(),
                    response.status_text()
                )
                .into(),
            ));
        }
        response.binary().await.map_err(failed)
    }
}

/// How to reach and authenticate to a WinRM server through the gateway.
#[wasm_bindgen]
#[derive(Clone, Default)]
pub struct ConnectOptions {
    gateway_url: String,
    server: String,
    username: String,
    password: String,
    package: String,
    kdc_proxy_url: Option<String>,
    namespace: String,
    port: Option<u16>,
    end_point_hash: Option<Vec<u8>>,
    /// The WMI context of every call, sent as `wmi:` options.
    context: Vec<(String, ironwmi_async::pdu::ContextValue)>,
}

#[wasm_bindgen]
impl ConnectOptions {
    /// `gateway_url`: the gateway WebSocket URL with its association token,
    /// `wss://gateway/jet/fwd/tcp/{id}?token=...` (HTTP, port 5985) or `wss://gateway/jet/fwd/tls/{id}?token=...`
    /// (HTTPS, port 5986, TLS done by the gateway). `server`: the server's name for the SPN (its FQDN for
    /// Kerberos).
    #[wasm_bindgen(constructor)]
    pub fn new(gateway_url: String, server: String, username: String, password: String) -> Self {
        Self {
            gateway_url,
            server,
            username,
            password,
            package: "negotiate".to_owned(),
            kdc_proxy_url: None,
            namespace: "root\\cimv2".to_owned(),
            port: None,
            end_point_hash: None,
            context: Vec::new(),
        }
    }

    /// `negotiate` (default), `kerberos` or `ntlm`.
    #[wasm_bindgen(js_name = setPackage)]
    pub fn set_package(&mut self, package: String) {
        self.package = package;
    }

    /// The KDC proxy for Kerberos: the gateway's `https://gateway/jet/KdcProxy/{token}`.
    #[wasm_bindgen(js_name = setKdcProxyUrl)]
    pub fn set_kdc_proxy_url(&mut self, url: String) {
        self.kdc_proxy_url = Some(url);
    }

    /// The WMI context of every call (`{ __ProviderArchitecture: 32, __RequiredArchitecture: true }` for the
    /// 32-bit registry view), as `DcomConnectOptions.setContext` takes it: sent as typed `wmi:` options, which
    /// Windows hands to the provider as an `IWbemContext` (an array as `wmiarray:` options).
    #[wasm_bindgen(js_name = setContext)]
    pub fn set_context(&mut self, properties: Object) -> Result<(), JsValue> {
        self.context = crate::context::properties(&properties)?;
        Ok(())
    }

    /// The WMI namespace (`root\cimv2` by default).
    #[wasm_bindgen(js_name = setNamespace)]
    pub fn set_namespace(&mut self, namespace: String) {
        self.namespace = namespace;
    }

    /// Over `/jet/fwd/tls`, binds the authentication to the TLS session the gateway runs with the server,
    /// which a server enforcing Extended Protection (WinRM `CbtHardeningLevel` Strict) requires. `hex`: the
    /// `tls-server-end-point` hash of the server certificate. For a certificate signed with SHA-256, SHA-1 or
    /// MD5 that is its SHA-256 thumbprint, the token's `cert_thumb256`; a certificate signed with SHA-384 or
    /// SHA-512 needs its SHA-384 or SHA-512 hash instead, which the thumbprint cannot give.
    #[wasm_bindgen(js_name = setEndPointHash)]
    pub fn set_end_point_hash(&mut self, hex: &str) -> Result<(), JsValue> {
        self.end_point_hash = Some(crate::end_point_hash(hex).map_err(error)?);
        Ok(())
    }

    /// The server port the gateway dials, for the `Host` header (5985 or 5986 by default).
    #[wasm_bindgen(js_name = setPort)]
    pub fn set_port(&mut self, port: u16) {
        self.port = Some(port);
    }
}

/// A WinRM session in the browser.
#[wasm_bindgen]
#[derive(Clone)]
pub struct WinRmSession {
    client: Rc<RefCell<Option<Client>>>,
}

impl WinRmSession {
    async fn associated(
        &self,
        class: String,
        selectors: Object,
        filter: Option<Object>,
        references: bool,
    ) -> Result<Array, JsValue> {
        let selectors = string_pairs(&selectors)?;
        let selectors: Vec<(&str, &str)> = selectors.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let mut association = AssociationFilter::default();
        if let Some(filter) = &filter {
            for (name, value) in string_pairs(filter)? {
                let slot = match name.as_str() {
                    "associationClass" => &mut association.association_class,
                    "role" => &mut association.role,
                    "resultClass" => &mut association.result_class,
                    "resultRole" => &mut association.result_role,
                    other => return Err(error(format!("unknown association filter {other}"))),
                };
                *slot = Some(value);
            }
        }
        let mut client = self.take()?;
        let result = if references {
            client.references(&class, &selectors, &association).await
        } else {
            client.associators(&class, &selectors, &association).await
        };
        self.put(client);
        Ok(result.map_err(error)?.iter().map(instance_to_js).collect())
    }

    fn take(&self) -> Result<Client, JsValue> {
        self.client
            .borrow_mut()
            .take()
            .ok_or_else(|| error("the session is busy or closed"))
    }

    fn put(&self, client: Client) {
        if client.is_usable() {
            *self.client.borrow_mut() = Some(client);
        }
    }
}

#[wasm_bindgen]
impl WinRmSession {
    /// Opens the WebSocket and authenticates.
    pub async fn connect(options: ConnectOptions) -> Result<WinRmSession, JsValue> {
        let https = crate::gateway_route(&options.gateway_url).map_err(error)?;
        let package = crate::auth_package(&options.package)
            .ok_or_else(|| error(format!("unknown package {}", options.package)))?;
        let mut credentials =
            Credentials::new(options.username.clone(), options.password.clone()).with_package(package);
        if let Some(url) = &options.kdc_proxy_url {
            crate::check_kdc_url(url).map_err(error)?;
            credentials = credentials.with_kdc_url(url.clone());
        }
        let mut target = if https {
            Target::https(&options.server)
        } else {
            Target::http(&options.server)
        };
        if let Some(port) = options.port {
            target.port = port;
        }
        target.end_point_hash = options.end_point_hash.clone();
        let ws = open(&options.gateway_url).await?;
        let mut client = WinRmClient::connect(ws, &target, &credentials, &options.namespace, &mut FetchKdc)
            .await
            .map_err(error)?;
        client.set_options(ironwmi_winrm::context_options(&options.context));
        Ok(Self {
            client: Rc::new(RefCell::new(Some(client))),
        })
    }

    /// Runs a WQL query; resolves to an array of instances (`{ className, properties }`).
    pub async fn query(&self, wql: String) -> Result<Array, JsValue> {
        let mut client = self.take()?;
        let result = client.query(&wql).await;
        self.put(client);
        let instances = result.map_err(error)?;
        Ok(instances.iter().map(instance_to_js).collect())
    }

    /// Gets the instance of `class` with `selectors` (an object of key property names to values).
    pub async fn get(&self, class: String, selectors: Object) -> Result<JsValue, JsValue> {
        let selectors = string_pairs(&selectors)?;
        let selectors: Vec<(&str, &str)> = selectors.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let mut client = self.take()?;
        let result = client.get(&class, &selectors).await;
        self.put(client);
        Ok(instance_to_js(&result.map_err(error)?))
    }

    /// The definition of `class` (`{ name, superclass, properties, methods }`), inherited members included;
    /// the same shape as `WmiDcomSession.getClass`.
    #[wasm_bindgen(js_name = getClass)]
    pub async fn get_class(&self, class: String) -> Result<JsValue, JsValue> {
        let mut client = self.take()?;
        let result = client.class_schema(&class).await;
        self.put(client);
        Ok(crate::schema::schema_to_js(&result.map_err(error)?))
    }

    /// The instances associated with the instance of `class` with `selectors` (`ASSOCIATORS OF`); `filter`
    /// may name `associationClass`, `role`, `resultClass` and `resultRole`.
    pub async fn associators(
        &self,
        class: String,
        selectors: Object,
        filter: Option<Object>,
    ) -> Result<Array, JsValue> {
        self.associated(class, selectors, filter, false).await
    }

    /// The association instances that refer to the instance of `class` with `selectors` (`REFERENCES OF`);
    /// `filter` may name `role` and `resultClass` (the association class).
    pub async fn references(&self, class: String, selectors: Object, filter: Option<Object>) -> Result<Array, JsValue> {
        self.associated(class, selectors, filter, true).await
    }

    /// Calls `method` on `class` (empty `selectors`: a static method) or on the instance with `selectors`,
    /// with `parameters` (an object of names to strings, arrays of strings or null); resolves to the output
    /// parameters.
    pub async fn invoke(
        &self,
        class: String,
        selectors: Object,
        method: String,
        parameters: Object,
    ) -> Result<JsValue, JsValue> {
        let selectors = string_pairs(&selectors)?;
        let selectors: Vec<(&str, &str)> = selectors.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let parameters = values(&parameters)?;
        let parameters: Vec<(&str, Value)> = parameters.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        let mut client = self.take()?;
        let result = client.invoke(&class, &selectors, &method, &parameters).await;
        self.put(client);
        Ok(instance_to_js(&result.map_err(error)?))
    }

    /// Creates an instance of `class` with `properties` (an object of names to strings, numbers, booleans,
    /// arrays or null); resolves to its reference (`{ resourceUri, selectors }`).
    pub async fn create(&self, class: String, properties: Object) -> Result<JsValue, JsValue> {
        let properties = values(&properties)?;
        let properties: Vec<(&str, Value)> = properties.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        let mut client = self.take()?;
        let result = client.create(&class, &properties).await;
        self.put(client);
        Ok(reference_to_js(&result.map_err(error)?))
    }

    /// Changes `properties` of the instance of `class` with `selectors`; resolves to the updated instance.
    #[wasm_bindgen(js_name = put)]
    pub async fn put_instance(&self, class: String, selectors: Object, properties: Object) -> Result<JsValue, JsValue> {
        let selectors = string_pairs(&selectors)?;
        let selectors: Vec<(&str, &str)> = selectors.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let properties = values(&properties)?;
        let properties: Vec<(&str, Value)> = properties.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        let mut client = self.take()?;
        let result = client.put(&class, &selectors, &properties).await;
        self.put(client);
        Ok(instance_to_js(&result.map_err(error)?))
    }

    /// Deletes the instance of `class` with `selectors`.
    pub async fn delete(&self, class: String, selectors: Object) -> Result<(), JsValue> {
        let selectors = string_pairs(&selectors)?;
        let selectors: Vec<(&str, &str)> = selectors.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let mut client = self.take()?;
        let result = client.delete(&class, &selectors).await;
        self.put(client);
        result.map_err(error)
    }

    /// Subscribes to a WQL event query (WS-Eventing, pull delivery); the events are pulled over this session,
    /// one request at a time with its other requests. With `expiresMs` the subscription ends after that long
    /// unless renewed (the server chooses otherwise; WinRM: 10 minutes).
    pub async fn subscribe(&self, wql: String, expires_ms: Option<u32>) -> Result<WinRmEvents, JsValue> {
        let mut client = self.take()?;
        let result = client.subscribe_expiring(&wql, expires_ms).await;
        self.put(client);
        Ok(WinRmEvents {
            session: self.clone(),
            subscription: Rc::new(RefCell::new(Some(result.map_err(error)?))),
        })
    }

    /// What the server is (WS-Management `Identify`, on the authenticated session): `{ protocolVersions,
    /// productVendor, productVersion, securityProfiles }`.
    pub async fn identify(&self) -> Result<JsValue, JsValue> {
        let mut client = self.take()?;
        let result = client.identify().await;
        self.put(client);
        let identity = result.map_err(error)?;
        let strings = |items: &[String]| -> Array { items.iter().map(|s| JsValue::from_str(s)).collect() };
        let object = Object::new();
        set(&object, "protocolVersions", &strings(&identity.protocol_versions));
        set(&object, "productVendor", &JsValue::from_str(&identity.product_vendor));
        set(&object, "productVersion", &JsValue::from_str(&identity.product_version));
        set(&object, "securityProfiles", &strings(&identity.security_profiles));
        Ok(object.into())
    }

    /// Closes the session.
    pub async fn close(&self) -> Result<(), JsValue> {
        let Some(client) = self.client.borrow_mut().take() else {
            return Ok(());
        };
        client.close().await.map_err(error)
    }
}

/// The events of a WinRM subscription.
#[wasm_bindgen]
pub struct WinRmEvents {
    session: WinRmSession,
    subscription: Rc<RefCell<Option<Subscription>>>,
}

#[wasm_bindgen]
impl WinRmEvents {
    /// Waits at most `timeout_ms` milliseconds for up to `max` events; resolves to the events received (instances
    /// with `TargetInstance` among their properties for intrinsic events), possibly none.
    pub async fn next(&self, max: u32, timeout_ms: u32) -> Result<Array, JsValue> {
        let Some(mut subscription) = self.subscription.borrow_mut().take() else {
            return Err(error("the subscription is closed or already waiting"));
        };
        let result = match self.session.take() {
            Ok(mut client) => {
                let result = client.next_events(&mut subscription, max.max(1), timeout_ms).await;
                self.session.put(client);
                result.map_err(error)
            }
            Err(e) => Err(e),
        };
        *self.subscription.borrow_mut() = Some(subscription);
        Ok(result?.iter().map(instance_to_js).collect())
    }

    /// Extends the subscription by `expiresMs`; resolves to the lifetime the server granted, in milliseconds,
    /// when it says. WinRM refuses (`e:UnableToRenew`): subscribe again before `expiresMs` is over. The
    /// subscription is kept either way.
    pub async fn renew(&self, expires_ms: u32) -> Result<Option<f64>, JsValue> {
        let Some(mut subscription) = self.subscription.borrow_mut().take() else {
            return Err(error("the subscription is closed or busy"));
        };
        let result = match self.session.take() {
            Ok(mut client) => {
                let result = client.renew(&mut subscription, expires_ms).await;
                self.session.put(client);
                result.map_err(error)
            }
            Err(e) => Err(e),
        };
        *self.subscription.borrow_mut() = Some(subscription);
        #[expect(clippy::cast_precision_loss, reason = "a lifetime in milliseconds, far below 2^53")]
        Ok(result?.map(|ms| ms as f64))
    }

    /// The lifetime the server granted the subscription, in milliseconds, when it said.
    #[wasm_bindgen(getter, js_name = expiresMs)]
    pub fn expires_ms(&self) -> Option<f64> {
        #[expect(clippy::cast_precision_loss, reason = "a lifetime in milliseconds, far below 2^53")]
        self.subscription
            .borrow()
            .as_ref()
            .and_then(Subscription::expires_ms)
            .map(|ms| ms as f64)
    }

    /// Ends the subscription.
    pub async fn close(&self) -> Result<(), JsValue> {
        let Some(subscription) = self.subscription.borrow_mut().take() else {
            return Ok(());
        };
        let mut client = self.session.take()?;
        let result = client.unsubscribe(subscription).await;
        self.session.put(client);
        result.map_err(error)
    }
}

/// Opens a WebSocket and waits until it is open (gloo reports no error when the handshake fails, only the
/// state).
async fn open(url: &str) -> Result<WebSocket, JsValue> {
    let ws = WebSocket::open(url).map_err(|e| error(crate::without_token(&e, url)))?;
    loop {
        match ws.state() {
            State::Open => return Ok(ws),
            State::Connecting => gloo_timers::future::sleep(Duration::from_millis(20)).await,
            State::Closing | State::Closed => {
                return Err(error(format!("could not open a WebSocket to {}", crate::host_of(url))));
            }
        }
    }
}

pub(crate) fn set(object: &Object, key: &str, value: &JsValue) {
    let _ = Reflect::set(object, &JsValue::from_str(key), value);
}

fn instance_to_js(instance: &Instance) -> JsValue {
    let object = Object::new();
    set(
        &object,
        "className",
        &instance.class_name.as_deref().map_or(JsValue::NULL, JsValue::from_str),
    );
    let properties = Object::new();
    for (name, value) in &instance.properties {
        set(&properties, name, &value_to_js(value));
    }
    set(&object, "properties", &properties);
    if let Some(reference) = &instance.reference {
        set(&object, "reference", &reference_to_js(reference));
    }
    object.into()
}

fn reference_to_js(reference: &Reference) -> JsValue {
    let object = Object::new();
    set(&object, "resourceUri", &JsValue::from_str(&reference.resource_uri));
    let selectors = Object::new();
    for (name, value) in &reference.selectors {
        set(&selectors, name, &JsValue::from_str(value));
    }
    set(&object, "selectors", &selectors);
    object.into()
}

fn value_to_js(value: &Value) -> JsValue {
    match value {
        Value::Null => JsValue::NULL,
        Value::Text(text) | Value::DateTime(text) | Value::Interval(text) => JsValue::from_str(text),
        Value::Instance(instance) => instance_to_js(instance),
        Value::Reference(reference) => reference_to_js(reference),
        Value::Array(items) => items.iter().map(value_to_js).collect::<Array>().into(),
    }
}

fn string_pairs(object: &Object) -> Result<Vec<(String, String)>, JsValue> {
    Object::entries(object)
        .iter()
        .map(|entry| {
            let entry = Array::from(&entry);
            let key = entry.get(0).as_string().unwrap_or_default();
            let value = entry.get(1);
            let text = value
                .as_string()
                .or_else(|| value.as_f64().map(|n| n.to_string()))
                .or_else(|| value.as_bool().map(|b| b.to_string()))
                .ok_or_else(|| error(format!("selector {key} must be a string")))?;
            Ok((key, text))
        })
        .collect()
}

fn values(object: &Object) -> Result<Vec<(String, Value)>, JsValue> {
    fn value(key: &str, js: &JsValue) -> Result<Value, JsValue> {
        if js.is_null() || js.is_undefined() {
            Ok(Value::Null)
        } else if let Some(text) = js.as_string() {
            Ok(Value::Text(text))
        } else if let Some(n) = js.as_f64() {
            Ok(Value::Text(n.to_string()))
        } else if let Some(b) = js.as_bool() {
            Ok(Value::Text(b.to_string()))
        } else if Array::is_array(js) {
            Array::from(js)
                .iter()
                .map(|item| value(key, &item))
                .collect::<Result<_, _>>()
                .map(Value::Array)
        } else {
            Err(error(format!(
                "parameter {key}: strings, numbers, booleans, arrays or null"
            )))
        }
    }
    Object::entries(object)
        .iter()
        .map(|entry| {
            let entry = Array::from(&entry);
            let key = entry.get(0).as_string().unwrap_or_default();
            let v = value(&key, &entry.get(1))?;
            Ok((key, v))
        })
        .collect()
}
