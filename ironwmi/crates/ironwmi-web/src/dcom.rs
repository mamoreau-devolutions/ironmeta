//! The JavaScript API of WMI over DCOM: one JMUX WebSocket to the gateway (`wss://gateway/jet/jmux?token=...`)
//! carries the connections to the object resolver (135) and to the object exporter's dynamic port.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use gloo_net::websocket::futures::WebSocket;
use ironwmi_async::connector::{Login, NotificationQuery, PutInstance};
use ironwmi_async::ironmsrpc_async::connector::sspi::network_client::NetworkClient;
use ironwmi_async::ironmsrpc_async::connector::sspi::{self, NetworkProtocol, NetworkRequest};
use ironwmi_async::ironmsrpc_async::connector::{
    AsyncNetworkClient, AuthPackage, BindConfig, Binder, Credentials, LocalBoxFuture, SspiProvider,
};
use ironwmi_async::ironmsrpc_async::jmux;
use ironwmi_async::ironmsrpc_async::pdu::AuthLevel;
use ironwmi_async::pdu::flags;
use ironwmi_async::pdu::{ContextValue, WbemContext};
use ironwmi_async::wmio::{CimValue, ClassType, InstanceType};
use ironwmi_async::{EventSubscription, Refresher};

use crate::values::{Loose, coerce};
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
    client_info: Option<(String, i32)>,
    /// The `IWbemContext` properties of every call, when any.
    context: Vec<(String, ContextValue)>,
}

#[wasm_bindgen]
impl DcomConnectOptions {
    /// `jmux_url`: the gateway's JMUX WebSocket (`wss://gateway/jet/jmux?token=...`, a token allowing
    /// `tcp://server:0`, any port: DCOM reaches port 135, then the dynamic port of the object exporter);
    /// `server`: the host name the gateway connects to.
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
            client_info: None,
            context: Vec::new(),
        }
    }

    /// The machine name and number the login sends with `IWbemLoginClientID::SetClientInfo`, for the server's
    /// logs (not sent by default; a server that refuses it does not stop the login).
    #[wasm_bindgen(js_name = setClientInfo)]
    pub fn set_client_info(&mut self, machine: String, process_id: i32) {
        self.client_info = Some((machine, process_id));
    }

    /// The `IWbemContext` sent with every call of the session and of the namespaces it opens: an object of
    /// property names to values (`{ __ProviderArchitecture: 32, __RequiredArchitecture: true }` for the
    /// 32-bit registry view). Booleans are `VT_BOOL`, integers that fit in 32 bits `VT_I4`, other numbers
    /// `VT_R8`, strings `VT_BSTR`, and non-empty arrays of one of those `VT_ARRAY`.
    #[wasm_bindgen(js_name = setContext)]
    pub fn set_context(&mut self, properties: Object) -> Result<(), JsValue> {
        let mut context = Vec::new();
        for entry in Object::entries(&properties).iter() {
            let entry = Array::from(&entry);
            let name = entry
                .get(0)
                .as_string()
                .ok_or_else(|| error("a context property name"))?;
            let value = context_value(&entry.get(1), true).map_err(|e| {
                error(format!(
                    "context property {name}: {}",
                    e.as_string().unwrap_or_default()
                ))
            })?;
            context.push((name, value));
        }
        self.context = context;
        Ok(())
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

    /// The DCOM client over a new JMUX WebSocket, whose connection runs in the background of the page.
    fn open(&self) -> Result<DcomClient<JmuxConnect>, JsValue> {
        let make_binder = self.make_binder()?;
        let socket = WebSocket::open(&self.jmux_url).map_err(error)?;
        let (mux, driver) = jmux::connect(socket);
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(error) = driver.await {
                tracing::debug!(%error, "JMUX connection ended");
            }
        });
        let connect = JmuxConnect {
            jmux: mux,
            host: self.server.clone(),
        };
        Ok(DcomClient::new(connect, make_binder, Some(Arc::new(FetchNetwork))))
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
    /// Class definitions fetched to type the values of calls, by lowercase name.
    classes: Rc<RefCell<HashMap<String, ClassType>>>,
}

#[wasm_bindgen]
impl WmiDcomSession {
    /// Opens the JMUX WebSocket (run in the background of the page), activates `WbemLevel1Login` and logs in.
    pub async fn connect(options: DcomConnectOptions) -> Result<WmiDcomSession, JsValue> {
        let dcom = options.open()?;
        let mut login = Login::new(&options.namespace);
        if let Some((machine, process_id)) = &options.client_info {
            login = login.with_client_info(machine.clone(), *process_id);
        }
        let mut client = WmiClient::connect_with(dcom, login).await.map_err(error)?;
        if !options.context.is_empty() {
            client.set_context(Some(WbemContext {
                guid: random_guid()?,
                properties: options.context.clone(),
            }));
        }
        Ok(Self::new(client))
    }

    fn new(client: WmiClient<JmuxConnect>) -> Self {
        Self {
            client: Rc::new(client),
            classes: Rc::default(),
        }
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

    /// Calls `method` on the class or instance at `path` (`Win32_Process`, `Win32_Service.Name="WinRM"`) with
    /// `parameters` (an object of input parameter names to values, typed by the method's signature: numbers or
    /// decimal strings for integers, strings for date-times and references, arrays for arrays, null for none);
    /// resolves to the output parameters (`{ className, properties }`, `ReturnValue` among them), or null.
    #[wasm_bindgen(js_name = callMethod)]
    pub async fn call_method(&self, path: String, method: String, parameters: Object) -> Result<JsValue, JsValue> {
        let input = self.method_input(&path, &method, &parameters).await?;
        let output = self.client.exec_method(&path, &method, input).await.map_err(error)?;
        Ok(output.as_ref().map_or(JsValue::NULL, instance_to_js))
    }

    /// Creates an instance of `class` with `properties` (typed by the class, as `callMethod` types parameters);
    /// fails when it exists.
    #[wasm_bindgen(js_name = createInstance)]
    pub async fn create_instance(&self, class: String, properties: Object) -> Result<(), JsValue> {
        let mut instance = self.class(&class).await?.spawn_instance();
        fill(&mut instance, entries(&properties)?)?;
        let mut request = PutInstance::new(instance);
        request.flags = flags::CREATE_ONLY;
        self.client.put_instance(&request).await.map_err(error)
    }

    /// Changes `properties` of the instance at `path`; the others keep their values.
    #[wasm_bindgen(js_name = updateInstance)]
    pub async fn update_instance(&self, path: String, properties: Object) -> Result<(), JsValue> {
        let mut instance = self.client.get_instance(&path).await.map_err(error)?;
        fill(&mut instance, entries(&properties)?)?;
        let mut request = PutInstance::new(instance);
        request.flags = flags::UPDATE_ONLY;
        self.client.put_instance(&request).await.map_err(error)
    }

    /// Deletes the class `name`, its subclasses and their instances.
    #[wasm_bindgen(js_name = deleteClass)]
    pub async fn delete_class(&self, name: String) -> Result<(), JsValue> {
        self.client.delete_class(&name).await.map_err(error)?;
        self.classes.borrow_mut().clear();
        Ok(())
    }

    /// Deletes the instance at `path`.
    #[wasm_bindgen(js_name = deleteInstance)]
    pub async fn delete_instance(&self, path: String) -> Result<(), JsValue> {
        self.client.delete_instance(&path).await.map_err(error)
    }

    /// Subscribes to the events of a WQL event query (`SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE
    /// TargetInstance ISA 'Win32_Process'`).
    pub async fn subscribe(&self, wql: String) -> Result<WmiDcomEvents, JsValue> {
        let subscription = self
            .client
            .exec_notification_query(&NotificationQuery::new(wql))
            .await
            .map_err(error)?;
        Ok(WmiDcomEvents {
            subscription: Rc::new(RefCell::new(Some(subscription))),
        })
    }

    /// A refresher on this session's namespace: objects and enumerations read again with one call, as
    /// performance counters (`Win32_PerfRawData_*`) are read. Close it before closing the session.
    pub async fn refresher(&self) -> Result<WmiDcomRefresher, JsValue> {
        let refresher = Refresher::with_client(Rc::clone(&self.client), "IRONWMI")
            .await
            .map_err(error)?;
        Ok(WmiDcomRefresher {
            refresher: Rc::new(RefCell::new(Some(refresher))),
        })
    }

    /// The names of the classes of the namespace, or of the subclasses of `superclass` (`shallow`: only the
    /// immediate ones), sorted.
    pub async fn classes(&self, superclass: Option<String>, shallow: Option<bool>) -> Result<Array, JsValue> {
        let mut request = ironwmi_async::connector::ClassEnum::new(superclass.unwrap_or_default());
        if shallow.unwrap_or(false) {
            request.flags |= flags::SHALLOW;
        }
        let mut results = self.client.class_enum(&request, 64).await.map_err(error)?;
        let mut names = Vec::new();
        while let Some(page) = results.next_page().await.map_err(error)? {
            names.extend(
                page.objects
                    .iter()
                    .filter_map(|unit| unit.object.as_class()?.name().map(str::to_owned)),
            );
        }
        names.sort_by_key(|name| name.to_ascii_lowercase());
        Ok(names.iter().map(|name| JsValue::from_str(name)).collect())
    }

    /// The definition of `class` (`{ name, superclass, properties, methods }`), inherited members included;
    /// the same shape as `WinRmSession.getClass`.
    #[wasm_bindgen(js_name = getClass)]
    pub async fn get_class(&self, class: String) -> Result<JsValue, JsValue> {
        let definition = self.client.get_class(&class).await.map_err(error)?;
        Ok(crate::schema::schema_to_js(
            &ironwmi_winrm::wsman::ClassSchema::from_class(&definition),
        ))
    }

    /// A session on a child namespace of this one (`Security` from `root\cimv2`), over the same connection.
    #[wasm_bindgen(js_name = openNamespace)]
    pub async fn open_namespace(&self, namespace: String) -> Result<WmiDcomSession, JsValue> {
        let client = self.client.open_namespace(&namespace).await.map_err(error)?;
        Ok(Self::new(client))
    }

    /// The namespace of the session.
    #[wasm_bindgen(getter)]
    pub fn namespace(&self) -> String {
        self.client.namespace().to_owned()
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

#[wasm_bindgen]
impl WmiDcomSession {
    /// Starts `GetObject` without waiting for it (semisynchronous, `WBEM_FLAG_RETURN_IMMEDIATELY`): the
    /// browser's stand-in for asynchronous calls, whose callbacks a page cannot receive. `poll` gives the
    /// object.
    #[wasm_bindgen(js_name = startGetObject)]
    pub async fn start_get_object(&self, path: String) -> Result<WmiDcomPendingCall, JsValue> {
        let call = self.client.get_object_semisync(&path).await.map_err(error)?;
        Ok(WmiDcomPendingCall::new(call, Gives::Object))
    }

    /// Starts `callMethod` without waiting for it; `poll` gives the output parameters.
    #[wasm_bindgen(js_name = startMethod)]
    pub async fn start_method(
        &self,
        path: String,
        method: String,
        parameters: Object,
    ) -> Result<WmiDcomPendingCall, JsValue> {
        let input = self.method_input(&path, &method, &parameters).await?;
        let call = self
            .client
            .exec_method_semisync(&path, &method, input)
            .await
            .map_err(error)?;
        Ok(WmiDcomPendingCall::new(call, Gives::Object))
    }

    /// Starts `deleteInstance` without waiting for it; `poll` gives null once it is done.
    #[wasm_bindgen(js_name = startDeleteInstance)]
    pub async fn start_delete_instance(&self, path: String) -> Result<WmiDcomPendingCall, JsValue> {
        let call = self.client.delete_instance_semisync(&path).await.map_err(error)?;
        Ok(WmiDcomPendingCall::new(call, Gives::Status))
    }

    /// Starts `createInstance` without waiting for it; `poll` gives the path of the new instance.
    #[wasm_bindgen(js_name = startCreateInstance)]
    pub async fn start_create_instance(
        &self,
        class: String,
        properties: Object,
    ) -> Result<WmiDcomPendingCall, JsValue> {
        let mut instance = self.class(&class).await?.spawn_instance();
        fill(&mut instance, entries(&properties)?)?;
        let mut request = PutInstance::new(instance);
        request.flags = flags::CREATE_ONLY;
        let call = self.client.put_instance_semisync(&request).await.map_err(error)?;
        Ok(WmiDcomPendingCall::new(call, Gives::Path))
    }

    /// Starts `updateInstance` without waiting for it; `poll` gives the path of the instance.
    #[wasm_bindgen(js_name = startUpdateInstance)]
    pub async fn start_update_instance(&self, path: String, properties: Object) -> Result<WmiDcomPendingCall, JsValue> {
        let mut instance = self.client.get_instance(&path).await.map_err(error)?;
        fill(&mut instance, entries(&properties)?)?;
        let mut request = PutInstance::new(instance);
        request.flags = flags::UPDATE_ONLY;
        let call = self.client.put_instance_semisync(&request).await.map_err(error)?;
        Ok(WmiDcomPendingCall::new(call, Gives::Path))
    }
}

impl WmiDcomSession {
    /// The input parameters of `method` on the class of `path`, filled from `parameters`.
    async fn method_input(
        &self,
        path: &str,
        method: &str,
        parameters: &Object,
    ) -> Result<Option<InstanceType>, JsValue> {
        let class = self.class(class_of(path)).await?;
        let signature = class
            .method(method)
            .ok_or_else(|| error(format!("{} has no method {method}", class_of(path))))?;
        let entries = entries(parameters)?;
        match signature.input_parameters() {
            Some(mut input) => {
                fill(&mut input, entries)?;
                Ok(Some(input))
            }
            None if !entries.is_empty() => Err(error(format!("{method} takes no input parameters"))),
            None => Ok(None),
        }
    }

    /// The definition of `name`, fetched once.
    async fn class(&self, name: &str) -> Result<ClassType, JsValue> {
        let key = name.to_lowercase();
        if let Some(class) = self.classes.borrow().get(&key) {
            return Ok(class.clone());
        }
        let class = self.client.get_class(name).await.map_err(error)?;
        self.classes.borrow_mut().insert(key, class.clone());
        Ok(class)
    }
}

/// The `WbemBackupRestore` object of a server ([MS-WMI] 3.1.4.10, 3.1.4.11), on its own JMUX connection. Its
/// calls need an administrator; file paths are the server's.
///
/// [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
#[wasm_bindgen]
pub struct WmiDcomBackupRestore {
    inner: ironwmi_async::WmiBackupRestore<JmuxConnect>,
}

#[wasm_bindgen]
impl WmiDcomBackupRestore {
    /// Activates `WbemBackupRestore` (the namespace of `options` is not used).
    pub async fn connect(options: DcomConnectOptions) -> Result<WmiDcomBackupRestore, JsValue> {
        let dcom = options.open()?;
        let inner = ironwmi_async::WmiBackupRestore::connect_with(dcom)
            .await
            .map_err(error)?;
        Ok(Self { inner })
    }

    /// Whether the server implements `IWbemBackupRestoreEx` (`pause` and `resume`).
    #[wasm_bindgen(getter, js_name = isExtended)]
    pub fn is_extended(&self) -> bool {
        self.inner.is_extended()
    }

    /// Writes the repository to `file`, a path on the server.
    pub async fn backup(&self, file: String) -> Result<(), JsValue> {
        self.inner.backup(&file).await.map_err(error)
    }

    /// Replaces the repository with the backup in `file`, shutting active clients down: every session,
    /// this page's included, must log in again.
    pub async fn restore(&self, file: String) -> Result<(), JsValue> {
        self.inner.restore(&file).await.map_err(error)
    }

    /// Holds the repository in a consistent state, so that it can be copied, until `resume`.
    pub async fn pause(&self) -> Result<(), JsValue> {
        self.inner.pause().await.map_err(error)
    }

    pub async fn resume(&self) -> Result<(), JsValue> {
        self.inner.resume().await.map_err(error)
    }

    /// Releases the object.
    pub async fn close(self) -> Result<(), JsValue> {
        self.inner.close().await.map_err(error)
    }
}

/// What a pending call gives when it is done.
#[derive(Debug, Clone, Copy)]
enum Gives {
    /// An object (`GetObject`, `ExecMethod`).
    Object,
    /// The path of an instance (`PutInstance`).
    Path,
    /// Only its status (`DeleteInstance`).
    Status,
}

/// A call started without waiting (`IWbemCallResult`).
#[wasm_bindgen]
pub struct WmiDcomPendingCall {
    call: RefCell<Option<ironwmi_async::PendingCall<JmuxConnect>>>,
    gives: Gives,
}

impl WmiDcomPendingCall {
    fn new(call: ironwmi_async::PendingCall<JmuxConnect>, gives: Gives) -> Self {
        Self {
            call: RefCell::new(Some(call)),
            gives,
        }
    }
}

#[wasm_bindgen]
impl WmiDcomPendingCall {
    /// Waits at most `timeoutMs` (-1: no limit) for the call; resolves to `{ done: false }` if it is still
    /// running, else `{ done: true, value }` (the object, or the output parameters, as `{ className,
    /// properties }`; the path of the instance a put wrote; or null). A failed call rejects with its error.
    pub async fn poll(&self, timeout_ms: i32) -> Result<JsValue, JsValue> {
        use ironwmi_async::connector::Poll;

        let call = self
            .call
            .borrow_mut()
            .take()
            .ok_or_else(|| error("the call is closed or already being polled"))?;
        let result = match self.gives {
            Gives::Object => call.object(timeout_ms).await.map(|poll| match poll {
                Poll::Pending => None,
                Poll::Ready(object) => Some(
                    object
                        .as_ref()
                        .and_then(|unit| unit.object.as_instance())
                        .map_or(JsValue::NULL, instance_to_js),
                ),
            }),
            Gives::Path => call.string(timeout_ms).await.map(|poll| match poll {
                Poll::Pending => None,
                Poll::Ready(path) => Some(JsValue::from_str(&path)),
            }),
            Gives::Status => call.status(timeout_ms).await.map(|poll| match poll {
                Poll::Pending => None,
                Poll::Ready(_) => Some(JsValue::NULL),
            }),
        };
        *self.call.borrow_mut() = Some(call);
        let value = result.map_err(error)?;
        let answer = Object::new();
        set(&answer, "done", &JsValue::from_bool(value.is_some()));
        if let Some(value) = value {
            set(&answer, "value", &value);
        }
        Ok(answer.into())
    }

    /// Releases the `IWbemCallResult`.
    pub async fn close(&self) -> Result<(), JsValue> {
        let call = self.call.borrow_mut().take();
        match call {
            Some(call) => call.release().await.map_err(error),
            None => Ok(()),
        }
    }
}

/// The events of a subscription.
#[wasm_bindgen]
pub struct WmiDcomEvents {
    subscription: Rc<RefCell<Option<EventSubscription<JmuxConnect>>>>,
}

#[wasm_bindgen]
impl WmiDcomEvents {
    /// Waits at most `timeout_ms` milliseconds for up to `max` events; resolves to the events received
    /// (`{ className, properties }`, `TargetInstance` among them for intrinsic events), possibly none.
    pub async fn next(&self, max: u32, timeout_ms: i32) -> Result<Array, JsValue> {
        let Some(mut subscription) = self.subscription.borrow_mut().take() else {
            return Err(error("the subscription is closed or already waiting"));
        };
        let result = subscription.next_events(max.max(1), timeout_ms).await;
        *self.subscription.borrow_mut() = Some(subscription);
        let events = result.map_err(error)?;
        Ok(events
            .into_iter()
            .filter_map(|unit| unit.object.into_instance())
            .map(|instance| instance_to_js(&instance))
            .collect())
    }

    /// Ends the subscription.
    pub async fn close(&self) -> Result<(), JsValue> {
        let Some(mut subscription) = self.subscription.borrow_mut().take() else {
            return Ok(());
        };
        subscription.close().await.map_err(error)
    }
}

type SharedRefresher = Refresher<JmuxConnect, Rc<WmiClient<JmuxConnect>>>;

/// A refresher (`IWbemRefreshingServices`): entries added once, all read again by `refresh`.
#[wasm_bindgen]
pub struct WmiDcomRefresher {
    refresher: Rc<RefCell<Option<SharedRefresher>>>,
}

impl WmiDcomRefresher {
    fn take(&self) -> Result<SharedRefresher, JsValue> {
        self.refresher
            .borrow_mut()
            .take()
            .ok_or_else(|| error("the refresher is closed or busy"))
    }

    fn put(&self, refresher: SharedRefresher) {
        *self.refresher.borrow_mut() = Some(refresher);
    }
}

#[wasm_bindgen]
impl WmiDcomRefresher {
    /// Adds the instance at `path` (`Win32_PerfRawData_PerfOS_Memory=@`); resolves to the entry's id.
    #[wasm_bindgen(js_name = addObject)]
    pub async fn add_object(&self, path: String) -> Result<u32, JsValue> {
        let mut refresher = self.take()?;
        let result = refresher.add_object(&path).await;
        self.put(refresher);
        result.map_err(error)
    }

    /// Adds every instance of `class` (`Win32_PerfRawData_PerfOS_Processor`); resolves to the entry's id.
    #[wasm_bindgen(js_name = addEnum)]
    pub async fn add_enum(&self, class: String) -> Result<u32, JsValue> {
        let mut refresher = self.take()?;
        let result = refresher.add_enum(&class).await;
        self.put(refresher);
        result.map_err(error)
    }

    /// Whether the server refreshes the entry `id` itself (one `RemoteRefresh` for all of them) rather than
    /// the session reading it again; undefined for an unknown id.
    #[wasm_bindgen(js_name = isRemote)]
    pub fn is_remote(&self, id: u32) -> Option<bool> {
        self.refresher.borrow().as_ref().and_then(|r| r.is_remote(id))
    }

    /// Reads every entry again; resolves to an array of `{ id, instances }`, `instances` an array of
    /// `{ className, properties }` (one for an object, empty if it could not be read).
    pub async fn refresh(&self) -> Result<Array, JsValue> {
        let mut refresher = self.take()?;
        let result = refresher.refresh().await;
        self.put(refresher);
        Ok(result
            .map_err(error)?
            .iter()
            .map(|refreshed| {
                let object = Object::new();
                set(&object, "id", &refreshed.id.into());
                let instances: Array = refreshed.instances.iter().map(instance_to_js).collect();
                set(&object, "instances", &instances);
                JsValue::from(object)
            })
            .collect())
    }

    /// Removes the entry `id`.
    pub async fn remove(&self, id: u32) -> Result<(), JsValue> {
        let mut refresher = self.take()?;
        let result = refresher.remove(id).await;
        self.put(refresher);
        result.map_err(error)
    }

    /// Releases the refresher's objects on the server.
    pub async fn close(&self) -> Result<(), JsValue> {
        let Some(refresher) = self.refresher.borrow_mut().take() else {
            return Ok(());
        };
        refresher.close().await.map_err(error)
    }
}

/// The class name of an object path (`\\server\root\cimv2:Win32_Service.Name="WinRM"` → `Win32_Service`).
/// A JavaScript value as an `IWbemContext` property value (`array`: whether an array is allowed here).
fn context_value(value: &JsValue, array: bool) -> Result<ContextValue, JsValue> {
    if let Some(flag) = value.as_bool() {
        return Ok(ContextValue::Bool(flag));
    }
    if let Some(number) = value.as_f64() {
        return Ok(
            if number.fract() == 0.0 && number >= f64::from(i32::MIN) && number <= f64::from(i32::MAX) {
                #[expect(clippy::cast_possible_truncation, reason = "an integer checked to fit in 32 bits")]
                ContextValue::I4(number as i32)
            } else {
                ContextValue::R8(number)
            },
        );
    }
    if let Some(text) = value.as_string() {
        return Ok(ContextValue::Bstr(text));
    }
    if array && Array::is_array(value) {
        let items = Array::from(value)
            .iter()
            .map(|item| context_value(&item, false))
            .collect::<Result<Vec<_>, _>>()?;
        if items.is_empty() {
            return Err(error("an empty array"));
        }
        return Ok(ContextValue::Array(items));
    }
    Err(error("not a boolean, number, string or array of them"))
}

/// A random GUID for a context buffer.
fn random_guid() -> Result<ironwmi_async::pdu::Uuid, JsValue> {
    let mut bytes = [0u8; 16];
    getrandom3::fill(&mut bytes).map_err(|e| error(format!("no random source: {e}")))?;
    let [a0, a1, a2, a3, b0, b1, c0, c1, d @ ..] = bytes;
    Ok(ironwmi_async::pdu::Uuid::new(
        u32::from_le_bytes([a0, a1, a2, a3]),
        u16::from_le_bytes([b0, b1]),
        u16::from_le_bytes([c0, c1]),
        d,
    ))
}

fn class_of(path: &str) -> &str {
    let path = path.rsplit_once(':').map_or(path, |(_, rest)| rest);
    path.split(['.', '=']).next().unwrap_or(path)
}

/// The own enumerable properties of `object`, as loose values.
fn entries(object: &Object) -> Result<Vec<(String, Loose)>, JsValue> {
    Object::entries(object)
        .iter()
        .map(|entry| {
            let entry = Array::from(&entry);
            let name = entry
                .get(0)
                .as_string()
                .ok_or_else(|| error("property names are strings"))?;
            Ok((name, loose(&entry.get(1))?))
        })
        .collect()
}

fn loose(value: &JsValue) -> Result<Loose, JsValue> {
    if value.is_null() || value.is_undefined() {
        Ok(Loose::Null)
    } else if let Some(b) = value.as_bool() {
        Ok(Loose::Bool(b))
    } else if let Some(n) = value.as_f64() {
        Ok(Loose::Number(n))
    } else if let Some(s) = value.as_string() {
        Ok(Loose::Text(s))
    } else if value.is_bigint() {
        let text = js_sys::BigInt::from(value.clone())
            .to_string(10)
            .map_err(|_| error("unreadable BigInt"))?;
        Ok(Loose::Text(String::from(text)))
    } else if Array::is_array(value) {
        Array::from(value)
            .iter()
            .map(|item| loose(&item))
            .collect::<Result<_, _>>()
            .map(Loose::List)
    } else {
        Err(error(
            "values are null, booleans, numbers, BigInts, strings or arrays of those",
        ))
    }
}

/// Sets `entries` on `instance`, typed by its class.
fn fill(instance: &mut InstanceType, entries: Vec<(String, Loose)>) -> Result<(), JsValue> {
    for (name, value) in entries {
        let ty = instance
            .class
            .property(&name)
            .map(|property| property.cim_type)
            .ok_or_else(|| error(format!("{} has no property {name}", instance.class_name())))?;
        let value = coerce(value, ty).map_err(|e| error(format!("{name}: {e}")))?;
        if let Some(value) = value {
            instance.set(&name, value).map_err(error)?;
        }
    }
    Ok(())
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
