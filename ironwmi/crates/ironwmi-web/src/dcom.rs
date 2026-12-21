//! The JavaScript API of WMI over DCOM: one JMUX WebSocket to the gateway (`wss://gateway/jet/jmux?token=...`)
//! carries the connections to the object resolver (135) and to the object exporter's dynamic port.

use std::rc::Rc;
use std::sync::Arc;

use gloo_net::websocket::futures::WebSocket;
use ironwmi_async::connector::Login;
use ironwmi_async::ironmsrpc_async::connector::sspi::network_client::NetworkClient;
use ironwmi_async::ironmsrpc_async::connector::sspi::{self, NetworkProtocol, NetworkRequest};
use ironwmi_async::ironmsrpc_async::connector::{
    AsyncNetworkClient, AuthPackage, BindConfig, Binder, Credentials, LocalBoxFuture, SspiProvider,
};
use ironwmi_async::ironmsrpc_async::jmux;
use ironwmi_async::ironmsrpc_async::pdu::AuthLevel;
use ironwmi_async::wmio::{CimValue, InstanceType};
use ironwmi_async::{DcomClient, JmuxConnect, MakeBinder, WmiClient};
use js_sys::{Array, Object, Reflect};
use wasm_bindgen::prelude::*;

/// The largest KDC proxy reply accepted; Kerberos replies are a few kilobytes.
const MAX_REPLY: usize = 1024 * 1024;

fn error(message: impl core::fmt::Display) -> JsValue {
    JsValue::from(js_sys::Error::new(&message.to_string()))
}

fn kdc_error(message: impl Into<String>) -> sspi::Error {
    sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, message.into())
}

/// Posts sspi-rs's KDC requests to a KDC proxy with `fetch`; refuses `tcp://` and `udp://` KDCs.
#[derive(Debug, Clone, Copy)]
struct FetchNetwork;

impl AsyncNetworkClient for FetchNetwork {
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        Box::pin(async move {
            if !matches!(request.protocol, NetworkProtocol::Http | NetworkProtocol::Https) {
                return Err(kdc_error(format!(
                    "{:?} KDC URLs cannot be reached from a browser: use a KDC proxy",
                    request.protocol
                )));
            }
            let url = request.url.as_str();
            let response = gloo_net::http::Request::post(url)
                .header("Content-Type", "application/kerberos")
                .body(js_sys::Uint8Array::from(request.data.as_slice()))
                .map_err(|e| kdc_error(format!("KDC proxy {url}: {e}")))?
                .send()
                .await
                .map_err(|e| kdc_error(format!("KDC proxy {url}: {e}")))?;
            if !response.ok() {
                return Err(kdc_error(format!("KDC proxy {url}: HTTP {}", response.status())));
            }
            let reply = response
                .binary()
                .await
                .map_err(|e| kdc_error(format!("KDC proxy {url}: {e}")))?;
            if reply.len() > MAX_REPLY {
                return Err(kdc_error("the KDC proxy reply is too large"));
            }
            Ok(reply)
        })
    }
}

/// The blocking client the security provider holds: never used, the browser binds asynchronously.
#[derive(Debug)]
struct NoBlockingNetwork;

impl NetworkClient for NoBlockingNetwork {
    fn send(&self, _request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        Err(kdc_error("the browser reaches the KDC only through a KDC proxy"))
    }
}

/// How to reach and authenticate to a WMI server over DCOM through the gateway.
#[wasm_bindgen]
#[derive(Clone)]
pub struct DcomConnectOptions {
    jmux_url: String,
    server: String,
    username: String,
    password: String,
    package: String,
    kdc_proxy_url: Option<String>,
    namespace: String,
    spn: Option<String>,
    auth_level: u8,
}

#[wasm_bindgen]
impl DcomConnectOptions {
    /// `jmux_url`: the gateway's JMUX WebSocket (`wss://gateway/jet/jmux?token=...`, a token allowing
    /// `tcp://server:*`); `server`: the host name the gateway connects to.
    #[wasm_bindgen(constructor)]
    pub fn new(jmux_url: String, server: String, username: String, password: String) -> Self {
        Self {
            jmux_url,
            server,
            username,
            password,
            package: "negotiate".into(),
            kdc_proxy_url: None,
            namespace: "root\\cimv2".into(),
            spn: None,
            auth_level: AuthLevel::PKT_PRIVACY.0,
        }
    }

    /// `negotiate` (the default), `kerberos` or `ntlm`.
    #[wasm_bindgen(js_name = setPackage)]
    pub fn set_package(&mut self, package: String) {
        self.package = package;
    }

    /// The KDC proxy Kerberos goes through (`https://gateway/jet/KdcProxy/{token}`).
    #[wasm_bindgen(js_name = setKdcProxyUrl)]
    pub fn set_kdc_proxy_url(&mut self, url: String) {
        self.kdc_proxy_url = Some(url);
    }

    #[wasm_bindgen(js_name = setNamespace)]
    pub fn set_namespace(&mut self, namespace: String) {
        self.namespace = namespace;
    }

    /// The service principal name of the server (`host/<server>` by default).
    #[wasm_bindgen(js_name = setSpn)]
    pub fn set_spn(&mut self, spn: String) {
        self.spn = Some(spn);
    }

    /// The RPC authentication level: 6 (packet privacy, the default) or 5 (packet integrity, so that a
    /// filtering gateway can read the calls).
    #[wasm_bindgen(js_name = setAuthLevel)]
    pub fn set_auth_level(&mut self, level: u8) {
        self.auth_level = level;
    }

    fn make_binder(&self) -> Result<MakeBinder, JsValue> {
        let package = match self.package.to_ascii_lowercase().as_str() {
            "negotiate" => AuthPackage::Negotiate,
            "kerberos" => AuthPackage::Kerberos,
            "ntlm" => AuthPackage::Ntlm,
            other => return Err(error(format!("unknown package {other}"))),
        };
        let mut credentials = Credentials::new(self.username.clone(), self.password.clone());
        credentials.package = package;
        if let Some(url) = &self.kdc_proxy_url {
            crate::check_kdc_url(url).map_err(error)?;
            credentials.kdc_url = Some(url.clone());
        } else if package == AuthPackage::Kerberos {
            return Err(error("Kerberos in a browser needs a KDC proxy URL"));
        }
        let spn = self.spn.clone().unwrap_or_else(|| format!("host/{}", self.server));
        let level = AuthLevel(self.auth_level);
        Ok(Box::new(move |interfaces| {
            let config = BindConfig::new(interfaces).with_ndr64(false).with_auth_level(level);
            let provider = SspiProvider::new(&credentials, &spn, Arc::new(NoBlockingNetwork))?;
            Binder::with_security(config, Box::new(provider))
        }))
    }
}

/// A WMI session over DCOM: `IWbemServices` of one namespace.
#[wasm_bindgen]
#[derive(Clone)]
pub struct WmiDcomSession {
    client: Rc<WmiClient<JmuxConnect>>,
}

#[wasm_bindgen]
impl WmiDcomSession {
    /// Opens the JMUX WebSocket (run in the background of the page), activates `WbemLevel1Login` and logs in.
    pub async fn connect(options: DcomConnectOptions) -> Result<WmiDcomSession, JsValue> {
        let make_binder = options.make_binder()?;
        let socket = WebSocket::open(&options.jmux_url).map_err(error)?;
        let (mux, driver) = jmux::connect(socket);
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(error) = driver.await {
                tracing::debug!(%error, "JMUX connection ended");
            }
        });
        let connect = JmuxConnect {
            jmux: mux,
            host: options.server.clone(),
        };
        let dcom = DcomClient::new(connect, make_binder, Some(Arc::new(FetchNetwork)));
        let client = WmiClient::connect_with(dcom, Login::new(&options.namespace))
            .await
            .map_err(error)?;
        Ok(Self {
            client: Rc::new(client),
        })
    }

    /// Runs a WQL query; resolves to an array of instances (`{ className, properties }`).
    pub async fn query(&self, wql: String) -> Result<Array, JsValue> {
        let instances = self.client.query_instances(&wql).await.map_err(error)?;
        Ok(instances.iter().map(instance_to_js).collect())
    }

    /// The instance at `path` (`Win32_Service.Name="WinRM"`).
    #[wasm_bindgen(js_name = getObject)]
    pub async fn get_object(&self, path: String) -> Result<JsValue, JsValue> {
        let instance = self.client.get_instance(&path).await.map_err(error)?;
        Ok(instance_to_js(&instance))
    }

    /// Pings the server's objects; call it more often than every 6 minutes to keep the session alive.
    pub async fn ping(&self) -> Result<bool, JsValue> {
        self.client.dcom().ping().await.map_err(error)
    }

    /// Releases `IWbemServices`.
    pub async fn close(self) -> Result<(), JsValue> {
        match Rc::try_unwrap(self.client) {
            Ok(client) => client.close().await.map_err(error),
            Err(_) => Err(error("the session is still in use")),
        }
    }
}

fn set(object: &Object, key: &str, value: &JsValue) {
    let _ = Reflect::set(object, &JsValue::from_str(key), value);
}

fn instance_to_js(instance: &InstanceType) -> JsValue {
    let object = Object::new();
    set(&object, "className", &JsValue::from_str(instance.class_name()));
    let properties = Object::new();
    for (name, value) in instance.properties() {
        set(&properties, name, &value.map_or(JsValue::NULL, cim_to_js));
    }
    set(&object, "properties", &properties);
    object.into()
}

fn cim_to_js(value: &CimValue) -> JsValue {
    match value {
        CimValue::Sint8(v) => f64::from(*v).into(),
        CimValue::Uint8(v) => f64::from(*v).into(),
        CimValue::Sint16(v) => f64::from(*v).into(),
        CimValue::Uint16(v) | CimValue::Char16(v) => f64::from(*v).into(),
        CimValue::Sint32(v) => f64::from(*v).into(),
        CimValue::Uint32(v) => f64::from(*v).into(),
        // As WMI scripting does: 64-bit integers do not fit a JavaScript number.
        CimValue::Sint64(v) => JsValue::from_str(&v.to_string()),
        CimValue::Uint64(v) => JsValue::from_str(&v.to_string()),
        CimValue::Real32(v) => f64::from(*v).into(),
        CimValue::Real64(v) => (*v).into(),
        CimValue::Boolean(v) => (*v).into(),
        CimValue::String(s) | CimValue::DateTime(s) | CimValue::Reference(s) => JsValue::from_str(s),
        CimValue::Object(block) => block
            .as_ref()
            .clone()
            .into_instance()
            .map_or(JsValue::NULL, |i| instance_to_js(&i)),
        CimValue::Array(items) => items.iter().map(cim_to_js).collect::<Array>().into(),
    }
}
