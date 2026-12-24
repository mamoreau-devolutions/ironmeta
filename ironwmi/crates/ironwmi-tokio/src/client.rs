//! A WMI client over DCOM.

use ironmsrpc_tokio::connector::Credentials;
use ironmsrpc_tokio::dcom::{DcomClient, new_cid, orpc_this};
use ironmsrpc_tokio::dcom_pdu::ObjRef;
use ironwmi_connector::{
    CallResult, DeleteInstance, ExecMethod, GetObject, InstanceEnum, Login, Page, Poll, PutInstance, Query,
    QueryEnumeration, SmartEnumeration,
};
use ironwmi_connector::{ClassEnum, DeleteClass, EnumeratorControl, NotificationQuery, OpenNamespace, PutClass};
use ironwmi_pdu::{
    CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_FETCH_SMART_ENUM, IID_IWBEM_LEVEL1_LOGIN, WbemContext, WbemStatus,
};
use ironwmi_wmio::{AssociationQuery, CimValue, ClassType, Encoding, EncodingUnit, InstanceType, path_class};

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::KdcProxyConfig;
use crate::error::{Error, Result};
use crate::object::{Object, Timeouts};
use crate::row::{Home, Row};
use crate::scope::WithContext;

/// A connection to one WMI namespace of a server: the `IWbemServices` object of a login.
#[derive(Debug)]
pub struct WmiClient {
    dcom: DcomClient,
    services: Object,
    namespace: String,
    smart_enum: bool,
    context: Option<WbemContext>,
    /// Classes fetched for [`WmiClient::call_method`], by lowercase name.
    classes: Mutex<HashMap<String, ClassType>>,
    /// The address the callback server listens on; the one that reaches the server when `None`.
    #[cfg(feature = "async-calls")]
    callback_ip: Option<std::net::IpAddr>,
    /// The port of the callback server: any free one when 0.
    #[cfg(feature = "async-calls")]
    callback_port: u16,
    /// The server of the sinks of asynchronous calls, started by the first one.
    #[cfg(feature = "async-calls")]
    callbacks: tokio::sync::OnceCell<crate::callback::CallbackServer>,
}

impl WmiClient {
    /// Connects to `namespace` (such as `root\cimv2`) of `host` as `credentials`, at `PKT_PRIVACY`.
    ///
    /// Kerberos reaches the KDC URL of `credentials`: `tcp://`, `udp://`, or a KDC proxy (`https://`, see
    /// [`WmiClient::connect_with_kdc_proxy`]). The library of Windows takes the last only, of a proxy whose certificate
    /// the machine trusts.
    pub async fn connect(host: &str, credentials: Credentials, namespace: &str) -> Result<Self> {
        Self::connect_with_kdc_proxy(host, credentials, namespace, KdcProxyConfig::default()).await
    }

    /// [`WmiClient::connect`], reaching a KDC proxy ([MS-KKDCP]) as `kdc_proxy` says when the KDC URL of
    /// `credentials` is `https://server/KdcProxy` (or `http://`).
    ///
    /// [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
    pub async fn connect_with_kdc_proxy(
        host: &str,
        credentials: Credentials,
        namespace: &str,
        kdc_proxy: KdcProxyConfig,
    ) -> Result<Self> {
        let dcom = DcomClient::new(host, credentials).with_network_client(kdc_proxy.network_client());
        Self::connect_with(dcom, Login::new(namespace)).await
    }

    /// Logs in with `login` through `dcom`: activates `WbemLevel1Login`, calls `SetClientInfo` when the login
    /// has client information (its failure is only logged), `NTLMLogin`, and releases the login object.
    pub async fn connect_with(dcom: DcomClient, login: Login) -> Result<Self> {
        Self::connect_with_timeouts(dcom, login, Timeouts::default()).await
    }

    /// [`WmiClient::connect_with`] with other time limits. The client, its results and its subscriptions keep that of the
    /// requests.
    pub async fn connect_with_timeouts(dcom: DcomClient, login: Login, timeouts: Timeouts) -> Result<Self> {
        timeouts
            .connecting(Box::pin(Self::log_in(dcom, login, timeouts.request)))
            .await
    }

    async fn log_in(dcom: DcomClient, login: Login, limit: Option<Duration>) -> Result<Self> {
        let level1 = dcom.activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN).await?;
        let level1 = Object::new(level1, limit);
        if let Some(stub) = login.client_info_request(&orpc_this()) {
            match set_client_info(&level1, stub?).await {
                Ok(status) if !status.is_error() => {}
                Ok(status) => tracing::debug!(%status, "IWbemLoginClientID::SetClientInfo"),
                Err(error) => tracing::debug!(%error, "IWbemLoginClientID::SetClientInfo"),
            }
        }
        let result = async {
            let response = level1.call(Login::OPNUM, &login.request(&orpc_this())?).await?;
            let objref = Login::response(&response)?;
            level1.unmarshal(&objref).await
        }
        .await;
        if let Err(error) = level1.release().await {
            tracing::debug!(%error, "releasing IWbemLevel1Login");
        }
        Ok(Self {
            dcom,
            services: result?,
            namespace: login.namespace,
            smart_enum: true,
            context: None,
            classes: Mutex::default(),
            #[cfg(feature = "async-calls")]
            callback_ip: None,
            #[cfg(feature = "async-calls")]
            callback_port: 0,
            #[cfg(feature = "async-calls")]
            callbacks: tokio::sync::OnceCell::new(),
        })
    }

    /// Whether enumerations use the network-optimized enumerator (`IWbemWCOSmartEnum`) when the server
    /// offers it, which sends each class once per enumeration; on by default.
    pub fn set_smart_enum(&mut self, enabled: bool) {
        self.smart_enum = enabled;
    }

    /// The time that each call may take from now on: see [`Timeouts::request`].
    pub fn set_request_timeout(&mut self, timeout: Option<Duration>) {
        self.services.set_limit(timeout);
    }

    /// The `IWbemContext` sent with the calls of this client whose request has none; `None` by default.
    pub fn set_context(&mut self, context: Option<WbemContext>) {
        self.context = context;
    }

    /// This client with another `IWbemContext`, or none, until the value returned is dropped: for one call, say, whose
    /// provider takes options.
    pub fn with_context(&mut self, context: Option<WbemContext>) -> WithContext<'_, Self> {
        WithContext::new(self, context)
    }

    pub fn context(&self) -> Option<&WbemContext> {
        self.context.as_ref()
    }

    /// `context` if set, otherwise the context of the client.
    fn context_or_default(&self, context: &Option<WbemContext>) -> Option<WbemContext> {
        context.clone().or_else(|| self.context.clone())
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The address the server calls the sinks of asynchronous calls back on (by default the local address
    /// that reaches the server). Set it before the first asynchronous call.
    #[cfg(feature = "async-calls")]
    pub fn set_callback_address(&mut self, ip: std::net::IpAddr) {
        self.callback_ip = Some(ip);
    }

    /// The port of the callback server (by default any free port, which the sinks' OBJREFs name). A Windows
    /// server fails the call with `RPC_S_SERVER_UNAVAILABLE` for a sink whose address has a port, and resolves the
    /// others at the object resolver's well-known endpoint, 135 ([MS-DCOM] 3.2.4.1.2.2): for one, set 135, which
    /// a Windows client cannot listen on, as its RPCSS does. Set it before the first asynchronous call.
    ///
    /// [MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
    #[cfg(feature = "async-calls")]
    pub fn set_callback_port(&mut self, port: u16) {
        self.callback_port = port;
    }

    #[cfg(feature = "async-calls")]
    pub(crate) async fn callbacks(&self) -> Result<&crate::callback::CallbackServer> {
        self.callbacks
            .get_or_try_init(|| async {
                let ip = match self.callback_ip {
                    Some(ip) => ip,
                    None => crate::callback::local_address_toward(self.dcom.host()).await?,
                };
                crate::callback::CallbackServer::start(std::net::SocketAddr::new(ip, self.callback_port)).await
            })
            .await
    }

    #[cfg(feature = "async-calls")]
    pub(crate) fn callback_server(&self) -> Option<&crate::callback::CallbackServer> {
        self.callbacks.get()
    }

    pub(crate) fn services(&self) -> &Object {
        &self.services
    }

    pub fn dcom(&self) -> &DcomClient {
        &self.dcom
    }

    /// Starts a WQL query; read the results with [`QueryResults::next_page`].
    pub async fn exec_query(&self, query: &Query, batch_size: u32) -> Result<QueryResults> {
        let query = Query {
            context: self.context_or_default(&query.context),
            ..query.clone()
        };
        let response = self.services.call(Query::OPNUM, &query.request(&orpc_this())?).await?;
        self.enumerate(&Query::response(&response)?, batch_size).await
    }

    /// Enumerates the instances of `class` (`CreateInstanceEnum`); read the results with
    /// [`QueryResults::next_page`].
    pub async fn instance_enum(&self, request: &InstanceEnum, batch_size: u32) -> Result<QueryResults> {
        let request = InstanceEnum {
            context: self.context_or_default(&request.context),
            ..request.clone()
        };
        let response = self
            .services
            .call(InstanceEnum::OPNUM, &request.request(&orpc_this())?)
            .await?;
        self.enumerate(&InstanceEnum::response(&response)?, batch_size).await
    }

    /// Enumerates the subclasses of a class (`CreateClassEnum`); read the results with
    /// [`QueryResults::next_page`].
    pub async fn class_enum(&self, request: &ClassEnum, batch_size: u32) -> Result<QueryResults> {
        let request = ClassEnum {
            context: self.context_or_default(&request.context),
            ..request.clone()
        };
        let response = self
            .services
            .call(ClassEnum::OPNUM, &request.request(&orpc_this())?)
            .await?;
        self.enumerate(&ClassEnum::response(&response)?, batch_size).await
    }

    /// The classes derived from `superclass` (all classes of the namespace when empty).
    pub async fn classes(&self, superclass: &str) -> Result<Vec<ClassType>> {
        let mut results = self.class_enum(&ClassEnum::new(superclass), 64).await?;
        let mut classes = Vec::new();
        while let Some(page) = results.next_page().await? {
            classes.extend(page.objects.into_iter().filter_map(|unit| match unit.object.encoding {
                Encoding::Class(class) => Some(class),
                Encoding::Instance(_) => None,
            }));
        }
        Ok(classes)
    }

    /// Opens a namespace relative to this one (`OpenNamespace`), such as `subnamespace`, as a new client on
    /// the same DCOM connection.
    pub async fn open_namespace(&self, namespace: &str) -> Result<Self> {
        let request = OpenNamespace {
            context: self.context.clone(),
            ..OpenNamespace::new(namespace)
        };
        let response = self
            .services
            .call(OpenNamespace::OPNUM, &request.request(&orpc_this())?)
            .await?;
        let services = self.services.unmarshal(&OpenNamespace::response(&response)?).await?;
        Ok(Self::child(
            &self.dcom,
            services,
            format!("{}\\{namespace}", self.namespace),
            self.smart_enum,
            self.context.clone(),
        ))
    }

    /// Starts a semisynchronous `OpenNamespace`; read the client of the namespace with
    /// [`PendingNamespace::client`].
    pub async fn open_namespace_semisync(&self, namespace: &str) -> Result<PendingNamespace> {
        let request = OpenNamespace {
            context: self.context.clone(),
            ..OpenNamespace::new(namespace).semisync()
        };
        let response = self
            .services
            .call(OpenNamespace::OPNUM, &request.request(&orpc_this())?)
            .await?;
        Ok(PendingNamespace {
            call: self.pending(&OpenNamespace::call_result(&response)?).await?,
            dcom: self.dcom.clone(),
            namespace: format!("{}\\{namespace}", self.namespace),
            smart_enum: self.smart_enum,
            context: self.context.clone(),
        })
    }

    /// A client of another namespace on the same DCOM connection.
    fn child(
        dcom: &DcomClient,
        services: Object,
        namespace: String,
        smart_enum: bool,
        context: Option<WbemContext>,
    ) -> Self {
        Self {
            dcom: dcom.clone(),
            services,
            namespace,
            smart_enum,
            context,
            classes: Mutex::default(),
            #[cfg(feature = "async-calls")]
            callback_ip: None,
            #[cfg(feature = "async-calls")]
            callback_port: 0,
            #[cfg(feature = "async-calls")]
            callbacks: tokio::sync::OnceCell::new(),
        }
    }

    /// Subscribes to events (`ExecNotificationQuery`); read them with [`EventSubscription::next_events`].
    pub async fn exec_notification_query(&self, query: &NotificationQuery) -> Result<EventSubscription> {
        let query = NotificationQuery {
            context: self.context_or_default(&query.context),
            ..query.clone()
        };
        let response = self
            .services
            .call(NotificationQuery::OPNUM, &query.request(&orpc_this())?)
            .await?;
        let enumerator = self
            .services
            .unmarshal(&NotificationQuery::response(&response)?)
            .await?;
        Ok(EventSubscription {
            enumerator: Some(enumerator),
        })
    }

    /// All the instances of `class` and of its subclasses.
    pub async fn instances(&self, class: &str) -> Result<Vec<InstanceType>> {
        let mut results = self.instance_enum(&InstanceEnum::new(class), 64).await?;
        let mut instances = Vec::new();
        while let Some(page) = results.next_page().await? {
            instances.extend(page.objects.into_iter().filter_map(|unit| unit.object.into_instance()));
        }
        Ok(instances)
    }

    async fn enumerate(&self, objref: &ObjRef, batch_size: u32) -> Result<QueryResults> {
        let enumerator = self.services.unmarshal(objref).await?;
        let smart = if self.smart_enum {
            match smart_enum(&enumerator).await {
                Ok(smart) => Some(smart),
                Err(error @ Error::Timeout(_)) => return Err(error),
                Err(error) => {
                    tracing::debug!(%error, "no IWbemWCOSmartEnum, using IEnumWbemClassObject");
                    None
                }
            }
        } else {
            None
        };
        let paging = match smart {
            Some(_) => Paging::Smart(SmartEnumeration::new(new_cid(), batch_size)),
            None => Paging::Standard(QueryEnumeration::new(batch_size)),
        };
        Ok(QueryResults {
            enumerator: Some(enumerator),
            smart,
            paging,
        })
    }

    /// The class or instance at `path` (`GetObject`).
    pub async fn get_object(&self, path: &str) -> Result<EncodingUnit> {
        let mut request = GetObject::new(path);
        request.context = self.context.clone();
        let response = self
            .services
            .call(GetObject::OPNUM, &request.request(&orpc_this())?)
            .await?;
        Ok(GetObject::response(&response)?)
    }

    /// The class `name`, with its methods.
    pub async fn get_class(&self, name: &str) -> Result<ClassType> {
        match self.get_object(name).await?.object.encoding {
            Encoding::Class(class) => Ok(class),
            Encoding::Instance(_) => Err(Error::Wmi(ironwmi_connector::Error::Protocol(format!(
                "{name} is an instance, not a class"
            )))),
        }
    }

    /// The instance at `path`, such as `Win32_Process.Handle="4"`.
    pub async fn get_instance(&self, path: &str) -> Result<InstanceType> {
        self.get_object(path).await?.object.into_instance().ok_or_else(|| {
            Error::Wmi(ironwmi_connector::Error::Protocol(format!(
                "{path} is a class, not an instance"
            )))
        })
    }

    async fn pending(&self, objref: &ObjRef) -> Result<PendingCall> {
        Ok(PendingCall {
            call_result: self.services.unmarshal(objref).await?,
        })
    }

    /// Starts a semisynchronous `GetObject`; read the object with [`PendingCall::object`].
    pub async fn get_object_semisync(&self, path: &str) -> Result<PendingCall> {
        let mut request = GetObject::new(path).semisync();
        request.context = self.context.clone();
        let response = self
            .services
            .call(GetObject::OPNUM, &request.request(&orpc_this())?)
            .await?;
        self.pending(&GetObject::call_result(&response)?).await
    }

    /// Starts a semisynchronous `ExecMethod`; read the output parameters with [`PendingCall::object`].
    pub async fn exec_method_semisync(
        &self,
        path: &str,
        method: &str,
        input: Option<InstanceType>,
    ) -> Result<PendingCall> {
        let mut request = ExecMethod::new(path, method, input).semisync();
        request.context = self.context.clone();
        let response = self
            .services
            .call(ExecMethod::OPNUM, &request.request(&orpc_this())?)
            .await?;
        self.pending(&ExecMethod::call_result(&response)?).await
    }

    /// Starts a semisynchronous `PutInstance`; read the path of the instance with [`PendingCall::string`].
    pub async fn put_instance_semisync(&self, request: &PutInstance) -> Result<PendingCall> {
        let request = PutInstance {
            context: self.context_or_default(&request.context),
            ..request.clone()
        }
        .semisync();
        let response = self
            .services
            .call(PutInstance::OPNUM, &request.request(&orpc_this())?)
            .await?;
        self.pending(&PutInstance::call_result(&response)?).await
    }

    /// Starts a semisynchronous `DeleteInstance`; wait for it with [`PendingCall::status`].
    pub async fn delete_instance_semisync(&self, path: &str) -> Result<PendingCall> {
        let mut request = DeleteInstance::new(path).semisync();
        request.context = self.context.clone();
        let response = self
            .services
            .call(DeleteInstance::OPNUM, &request.request(&orpc_this())?)
            .await?;
        self.pending(&DeleteInstance::call_result(&response)?).await
    }

    /// Calls `method` on the class or instance at `path` with the input parameters `args`, and returns its
    /// output parameters: fetches the class named by `path` (once per client), fills an instance of the
    /// input signature of the method, then calls `ExecMethod`.
    ///
    /// ```rust,ignore
    /// let output = client
    ///     .call_method("Win32_Process", "Create", [("CommandLine", CimValue::String("notepad.exe".into()))])
    ///     .await?;
    /// ```
    pub async fn call_method<'a>(
        &self,
        path: &str,
        method: &str,
        args: impl IntoIterator<Item = (&'a str, CimValue)>,
    ) -> Result<Option<InstanceType>> {
        let input = self.method_input(path, method, args).await?;
        self.exec_method(path, method, input).await
    }

    /// The definition of a class, asked for once.
    pub(crate) async fn cached_class(&self, name: &str) -> Result<ClassType> {
        let key = name.to_lowercase();
        let cached = self.classes.lock().ok().and_then(|classes| classes.get(&key).cloned());
        if let Some(class) = cached {
            return Ok(class);
        }
        let class = self.get_class(name).await?;
        if let Ok(mut classes) = self.classes.lock() {
            classes.insert(key, class.clone());
        }
        Ok(class)
    }

    /// The input parameters of a method, for [`ExecMethod`].
    pub(crate) async fn method_input<'a>(
        &self,
        path: &str,
        method: &str,
        args: impl IntoIterator<Item = (&'a str, CimValue)>,
    ) -> Result<Option<InstanceType>> {
        let class_name = path_class(path)
            .ok_or_else(|| Error::Wmi(ironwmi_connector::Error::Protocol(format!("{path} names no class"))))?;
        let class = self.cached_class(class_name).await?;
        let signature = class
            .method(method)
            .ok_or_else(|| crate::admin::no_method(class_name, method))?;
        let mut args = args.into_iter().peekable();
        match signature.input_parameters() {
            Some(mut input) => {
                for (name, value) in args {
                    input.set(name, value)?;
                }
                Ok(Some(input))
            }
            None if args.peek().is_some() => Err(Error::Wmi(ironwmi_connector::Error::Protocol(format!(
                "{class_name}.{method} takes no input parameters"
            )))),
            None => Ok(None),
        }
    }

    /// Calls `method` on the class or instance at `path` and returns its output parameters (`ExecMethod`).
    ///
    /// Build `input` from the class: `client.get_class("Win32_Process").await?.method("Create")` then
    /// [`Method::input_parameters`](ironwmi_wmio::Method::input_parameters).
    pub async fn exec_method(
        &self,
        path: &str,
        method: &str,
        input: Option<InstanceType>,
    ) -> Result<Option<InstanceType>> {
        let mut request = ExecMethod::new(path, method, input);
        request.context = self.context.clone();
        self.execute(&request).await
    }

    /// `ExecMethod`, with the context of `request`.
    pub(crate) async fn execute(&self, request: &ExecMethod) -> Result<Option<InstanceType>> {
        let stub = request.request(&orpc_this())?;
        let response = self.services.call(ExecMethod::OPNUM, &stub).await?;
        Ok(ExecMethod::response(&response)?)
    }

    /// Creates or updates an instance (`PutInstance`), according to the flags of `request`.
    pub async fn put_instance(&self, request: &PutInstance) -> Result<()> {
        let request = PutInstance {
            context: self.context_or_default(&request.context),
            ..request.clone()
        };
        let response = self
            .services
            .call(PutInstance::OPNUM, &request.request(&orpc_this())?)
            .await?;
        Ok(PutInstance::response(&response)?)
    }

    /// Creates or updates a class (`PutClass`), according to the flags of `request`.
    pub async fn put_class(&self, request: &PutClass) -> Result<()> {
        let request = PutClass {
            context: self.context_or_default(&request.context),
            ..request.clone()
        };
        let response = self
            .services
            .call(PutClass::OPNUM, &request.request(&orpc_this())?)
            .await?;
        Ok(PutClass::response(&response)?)
    }

    /// Deletes the class `name`, its subclasses and their instances (`DeleteClass`).
    pub async fn delete_class(&self, name: &str) -> Result<()> {
        let mut request = DeleteClass::new(name);
        request.context = self.context.clone();
        let response = self
            .services
            .call(DeleteClass::OPNUM, &request.request(&orpc_this())?)
            .await?;
        Ok(DeleteClass::response(&response)?)
    }

    /// Deletes the instance at `path` (`DeleteInstance`).
    pub async fn delete_instance(&self, path: &str) -> Result<()> {
        let mut request = DeleteInstance::new(path);
        request.context = self.context.clone();
        let response = self
            .services
            .call(DeleteInstance::OPNUM, &request.request(&orpc_this())?)
            .await?;
        Ok(DeleteInstance::response(&response)?)
    }

    /// Runs a WQL query and returns all its objects.
    pub async fn query(&self, wql: &str) -> Result<Vec<EncodingUnit>> {
        self.read_all(&Query::new(wql)).await
    }

    async fn read_all(&self, query: &Query) -> Result<Vec<EncodingUnit>> {
        let mut results = self.exec_query(query, 64).await?;
        let mut objects = Vec::new();
        while let Some(page) = results.next_page().await? {
            objects.extend(page.objects);
        }
        Ok(objects)
    }

    /// Runs a WQL query and returns its instances.
    pub async fn query_instances(&self, wql: &str) -> Result<Vec<InstanceType>> {
        let objects = self.query(wql).await?;
        Ok(objects
            .into_iter()
            .filter_map(|unit| unit.object.into_instance())
            .collect())
    }

    /// Runs a WQL query and returns its instances as [`crate::WinRmClient`] gives them too: with their path, and with the
    /// keys even when the query selects other properties.
    pub async fn query_rows(&self, wql: &str) -> Result<Vec<Row>> {
        let mut query = Query::new(wql);
        query.flags |= ironwmi_pdu::flags::ENSURE_LOCATABLE;
        let instances = self.read_all(&query).await?.into_iter();
        let instances = instances.filter_map(|unit| unit.object.into_instance());
        Ok(instances.map(|i| Row::located(&i, self.home(), None)).collect())
    }

    /// Where the objects of this client are.
    pub(crate) fn home(&self) -> Home<'_> {
        Home {
            server_name: self.dcom.host(),
            namespace: &self.namespace,
        }
    }

    /// The objects associated with `object`, one that this client gave: through any association or only through
    /// `association_class`, of any class or only of `result_class` (and of its subclasses).
    /// [`WmiClient::query_associations`] has the other conditions.
    pub async fn associators(
        &self,
        object: &InstanceType,
        association_class: Option<&str>,
        result_class: Option<&str>,
    ) -> Result<Vec<InstanceType>> {
        let mut query = AssociationQuery::associators(path_of(object)?);
        if let Some(class) = association_class {
            query = query.association_class(class);
        }
        if let Some(class) = result_class {
            query = query.result_class(class);
        }
        self.query_associations(&query).await
    }

    /// The associations that refer to `object`, one that this client gave: all of them, or only those of
    /// `result_class`.
    pub async fn references(&self, object: &InstanceType, result_class: Option<&str>) -> Result<Vec<InstanceType>> {
        let mut query = AssociationQuery::references(path_of(object)?);
        if let Some(class) = result_class {
            query = query.result_class(class);
        }
        self.query_associations(&query).await
    }

    /// The instances that an association query gives.
    pub async fn query_associations(&self, query: &AssociationQuery) -> Result<Vec<InstanceType>> {
        let wql = query
            .to_wql()
            .ok_or_else(|| protocol("a condition of the association query is not a name"))?;
        self.query_instances(&wql).await
    }

    /// Releases `IWbemServices`.
    pub async fn close(self) -> Result<()> {
        self.services.release().await
    }
}

/// The path of an object that has its keys.
fn path_of(object: &InstanceType) -> Result<String> {
    object
        .relative_path()
        .ok_or_else(|| protocol("the object has no path: the query that gave it left out a key"))
}

fn protocol(message: &str) -> Error {
    Error::Wmi(ironwmi_connector::Error::Protocol(message.to_owned()))
}

/// The results of a query: an `IEnumWbemClassObject`, released once the last page is read.
#[derive(Debug)]
pub struct QueryResults {
    pub(crate) enumerator: Option<Object>,
    /// The `IWbemWCOSmartEnum` of the enumerator, when used.
    smart: Option<Object>,
    paging: Paging,
}

#[derive(Debug)]
enum Paging {
    Standard(QueryEnumeration),
    Smart(SmartEnumeration),
}

/// `IWbemFetchSmartEnum::GetSmartEnum` on the `IWbemFetchSmartEnum` of `enumerator`.
async fn smart_enum(enumerator: &Object) -> Result<Object> {
    let fetch = enumerator.query_interface(IID_IWBEM_FETCH_SMART_ENUM).await?;
    let result = async {
        let response = fetch
            .call(
                SmartEnumeration::FETCH_OPNUM,
                &SmartEnumeration::fetch_request(&orpc_this())?,
            )
            .await?;
        let objref = SmartEnumeration::fetch_response(&response)?;
        fetch.unmarshal(&objref).await
    }
    .await;
    if let Err(error) = fetch.release().await {
        tracing::debug!(%error, "releasing IWbemFetchSmartEnum");
    }
    result
}

impl QueryResults {
    /// Whether the results come through the network-optimized enumerator.
    pub fn is_smart(&self) -> bool {
        matches!(self.paging, Paging::Smart(_))
    }

    /// The next page of objects; `None` after the last one.
    pub async fn next_page(&mut self) -> Result<Option<Page>> {
        let orpc_this = orpc_this();
        let (object, opnum, request) = match &self.paging {
            Paging::Standard(paging) => (
                self.enumerator.as_ref(),
                QueryEnumeration::OPNUM,
                paging.request(&orpc_this)?,
            ),
            Paging::Smart(paging) => (
                self.smart.as_ref(),
                SmartEnumeration::OPNUM,
                paging.request(&orpc_this)?,
            ),
        };
        let (Some(object), Some(request)) = (object, request) else {
            return Ok(None);
        };
        let result = async {
            let response = object.call(opnum, &request).await?;
            Ok::<_, Error>(match &mut self.paging {
                Paging::Standard(paging) => paging.response(&response)?,
                Paging::Smart(paging) => paging.response(&response)?,
            })
        }
        .await;
        let done = match &self.paging {
            Paging::Standard(paging) => paging.is_done(),
            Paging::Smart(paging) => paging.is_done(),
        };
        if let Err(error) = result {
            if let Err(error) = self.close().await {
                tracing::debug!(%error, "releasing the enumerator");
            }
            return Err(error);
        }
        if done {
            self.close().await?;
        }
        result.map(Some)
    }

    /// The `IEnumWbemClassObject`, until the results end or are closed.
    fn enumerator(&self) -> Result<&Object> {
        self.enumerator
            .as_ref()
            .ok_or_else(|| Error::Wmi(ironwmi_connector::Error::Protocol("the enumeration is over".into())))
    }

    /// Restarts the results from the first object (`IEnumWbemClassObject::Reset`), before their end. A
    /// forward-only enumeration (the default flags) refuses it with `WBEM_E_INVALID_OPERATION`.
    pub async fn reset(&mut self) -> Result<()> {
        let response = self
            .enumerator()?
            .call(
                EnumeratorControl::RESET_OPNUM,
                &EnumeratorControl::reset_request(&orpc_this())?,
            )
            .await?;
        EnumeratorControl::reset_response(&response)?;
        match &mut self.paging {
            Paging::Standard(paging) => paging.restart(),
            Paging::Smart(paging) => paging.restart(),
        }
        Ok(())
    }

    /// Passes over `count` objects (`IEnumWbemClassObject::Skip`), waiting at most `timeout` milliseconds:
    /// `WBEM_S_FALSE` when fewer remained.
    pub async fn skip(&mut self, count: u32, timeout: i32) -> Result<WbemStatus> {
        let response = self
            .enumerator()?
            .call_waiting(
                EnumeratorControl::SKIP_OPNUM,
                &EnumeratorControl::skip_request(&orpc_this(), timeout, count)?,
                timeout,
            )
            .await?;
        Ok(EnumeratorControl::skip_response(&response)?)
    }

    /// A copy of the results at the same position (`IEnumWbemClassObject::Clone`), paged on its own. A
    /// forward-only enumeration refuses it.
    pub async fn try_clone(&self) -> Result<Self> {
        let enumerator = self.enumerator()?;
        let response = enumerator
            .call(
                EnumeratorControl::CLONE_OPNUM,
                &EnumeratorControl::clone_request(&orpc_this())?,
            )
            .await?;
        let copy = enumerator
            .unmarshal(&EnumeratorControl::clone_response(&response)?)
            .await?;
        let (smart, paging) = match &self.paging {
            Paging::Standard(paging) => (None, Paging::Standard(QueryEnumeration::new(paging.batch_size()))),
            Paging::Smart(paging) => match smart_enum(&copy).await {
                Ok(smart) => (
                    Some(smart),
                    Paging::Smart(SmartEnumeration::new(new_cid(), paging.batch_size())),
                ),
                Err(error) => {
                    tracing::debug!(%error, "no IWbemWCOSmartEnum on the copy, using IEnumWbemClassObject");
                    (None, Paging::Standard(QueryEnumeration::new(paging.batch_size())))
                }
            },
        };
        Ok(Self {
            enumerator: Some(copy),
            smart,
            paging,
        })
    }

    /// Releases the enumerator before the end of the results.
    pub async fn close(&mut self) -> Result<()> {
        if let Some(smart) = self.smart.take()
            && let Err(error) = smart.release().await
        {
            tracing::debug!(%error, "releasing IWbemWCOSmartEnum");
        }
        if let Some(enumerator) = self.enumerator.take() {
            enumerator.release().await?;
        }
        Ok(())
    }
}

/// A semisynchronous operation: the `IWbemCallResult` of a call made with `WBEM_FLAG_RETURN_IMMEDIATELY`.
/// Each method waits at most `timeout` milliseconds ([`WBEM_INFINITE`](ironwmi_pdu::WBEM_INFINITE) for no
/// limit) and returns [`Poll::Pending`] if the operation is still running; a failed operation returns the
/// error of the synchronous call.
#[derive(Debug)]
pub struct PendingCall {
    call_result: Object,
}

impl PendingCall {
    /// The object of `GetObject`, or the output parameters of `ExecMethod`.
    pub async fn object(&self, timeout: i32) -> Result<Poll<Option<EncodingUnit>>> {
        let response = self
            .call_result
            .call_waiting(
                CallResult::OBJECT_OPNUM,
                &CallResult::request(&orpc_this(), timeout)?,
                timeout,
            )
            .await?;
        Ok(CallResult::object_response(&response)?)
    }

    /// The path of the instance written by `PutInstance`.
    pub async fn string(&self, timeout: i32) -> Result<Poll<String>> {
        let response = self
            .call_result
            .call_waiting(
                CallResult::STRING_OPNUM,
                &CallResult::request(&orpc_this(), timeout)?,
                timeout,
            )
            .await?;
        Ok(CallResult::string_response(&response)?)
    }

    /// The status of the operation.
    pub async fn status(&self, timeout: i32) -> Result<Poll<WbemStatus>> {
        let response = self
            .call_result
            .call_waiting(
                CallResult::STATUS_OPNUM,
                &CallResult::request(&orpc_this(), timeout)?,
                timeout,
            )
            .await?;
        Ok(CallResult::status_response(&response)?)
    }

    /// [`PendingCall::string`] once the operation is over, for which it has the time of a call ([`Timeouts::request`]).
    pub(crate) async fn finished_string(&self) -> Result<String> {
        let limit = self.call_result.limit();
        // The server answers first, that it is not over.
        let wait = limit.map_or(ironwmi_pdu::WBEM_INFINITE, |limit| {
            i32::try_from(limit.as_millis()).unwrap_or(i32::MAX)
        });
        loop {
            match self.string(wait).await? {
                Poll::Ready(string) => return Ok(string),
                Poll::Pending if limit.is_some() => {
                    return Err(Error::Timeout("the operation was not over in time".to_owned()));
                }
                Poll::Pending => {}
            }
        }
    }

    /// Releases the `IWbemCallResult`.
    pub async fn release(self) -> Result<()> {
        self.call_result.release().await
    }
}

/// A semisynchronous `OpenNamespace` ([`WmiClient::open_namespace_semisync`]).
#[derive(Debug)]
pub struct PendingNamespace {
    call: PendingCall,
    dcom: DcomClient,
    namespace: String,
    smart_enum: bool,
    context: Option<WbemContext>,
}

impl PendingNamespace {
    /// `GetResultServices`: waits at most `timeout` milliseconds for the client of the namespace; a
    /// missing namespace is the error of `OpenNamespace` (`WBEM_E_INVALID_NAMESPACE`).
    pub async fn client(&self, timeout: i32) -> Result<Poll<WmiClient>> {
        let call_result = &self.call.call_result;
        let response = call_result
            .call_waiting(
                CallResult::SERVICES_OPNUM,
                &CallResult::request(&orpc_this(), timeout)?,
                timeout,
            )
            .await?;
        Ok(match CallResult::services_response(&response)? {
            Poll::Ready(objref) => Poll::Ready(WmiClient::child(
                &self.dcom,
                call_result.unmarshal(&objref).await?,
                self.namespace.clone(),
                self.smart_enum,
                self.context.clone(),
            )),
            Poll::Pending => Poll::Pending,
        })
    }

    /// The status of the operation.
    pub async fn status(&self, timeout: i32) -> Result<Poll<WbemStatus>> {
        self.call.status(timeout).await
    }

    /// Releases the `IWbemCallResult`.
    pub async fn release(self) -> Result<()> {
        self.call.release().await
    }
}

/// An event subscription: the `IEnumWbemClassObject` of an `ExecNotificationQuery`. The subscription lasts
/// until [`EventSubscription::close`].
#[derive(Debug)]
pub struct EventSubscription {
    pub(crate) enumerator: Option<Object>,
}

impl EventSubscription {
    /// Waits at most `timeout` milliseconds for up to `max` events; returns the events received, possibly
    /// none. The error is [`ironmsrpc_tokio::Error::Closed`] once the server has ended the subscription.
    pub async fn next_events(&mut self, max: u32, timeout: i32) -> Result<Vec<EncodingUnit>> {
        let Some(enumerator) = &self.enumerator else {
            return Ok(Vec::new());
        };
        let mut paging = QueryEnumeration::new(max).with_timeout(timeout);
        let Some(request) = paging.request(&orpc_this())? else {
            return Ok(Vec::new());
        };
        let response = enumerator
            .call_waiting(QueryEnumeration::OPNUM, &request, timeout)
            .await?;
        events_of(paging.response(&response)?)
    }

    /// Ends the subscription.
    pub async fn close(&mut self) -> Result<()> {
        if let Some(enumerator) = self.enumerator.take() {
            enumerator.release().await?;
        }
        Ok(())
    }
}

/// `IWbemLoginClientID::SetClientInfo` on the login object: its status.
async fn set_client_info(level1: &Object, stub: Vec<u8>) -> Result<WbemStatus> {
    let client_id = level1.query_interface(ironwmi_pdu::IID_IWBEM_LOGIN_CLIENT_ID).await?;
    let response = client_id.call(ironwmi_pdu::OPNUM_SET_CLIENT_INFO, &stub).await;
    if let Err(error) = client_id.release().await {
        tracing::debug!(%error, "releasing IWbemLoginClientID");
    }
    Ok(ironwmi_pdu::decode_status(&response?).map_err(ironwmi_connector::Error::from)?)
}

impl WmiClient {
    /// `IWbemServices::QueryObjectSink`: the server's `IWbemObjectSink` for the namespace. The objects
    /// indicated to it become events of the namespace (Windows: for an event provider, with write access).
    pub async fn query_object_sink(&self) -> Result<ObjectSink> {
        let stub = ironwmi_pdu::query_object_sink_request(&orpc_this()).map_err(ironwmi_connector::Error::from)?;
        let response = self.services.call(ironwmi_pdu::OPNUM_QUERY_OBJECT_SINK, &stub).await?;
        let response = ironwmi_pdu::InterfaceResponse::decode(&response).map_err(ironwmi_connector::Error::from)?;
        wbem("IWbemServices::QueryObjectSink", response.status)?;
        let objref = response.interface.ok_or_else(|| {
            ironwmi_connector::Error::Protocol("QueryObjectSink succeeded without IWbemObjectSink".into())
        })?;
        Ok(ObjectSink {
            sink: self.services.unmarshal(&objref).await?,
        })
    }
}

/// An `IWbemObjectSink` of the server ([`WmiClient::query_object_sink`]).
#[derive(Debug)]
pub struct ObjectSink {
    sink: Object,
}

impl ObjectSink {
    /// `Indicate`: delivers `objects` (event instances) to the server.
    pub async fn indicate(&self, objects: Vec<EncodingUnit>) -> Result<()> {
        let stub = ironwmi_pdu::Indicate { objects }
            .request(&orpc_this())
            .map_err(ironwmi_connector::Error::from)?;
        let response = self.sink.call(ironwmi_pdu::OPNUM_INDICATE, &stub).await?;
        wbem(
            "IWbemObjectSink::Indicate",
            ironwmi_pdu::decode_status(&response).map_err(ironwmi_connector::Error::from)?,
        )
    }

    /// `SetStatus` with `WBEM_STATUS_COMPLETE` and `status`: no more objects.
    pub async fn set_status(&self, status: WbemStatus) -> Result<()> {
        let stub = ironwmi_pdu::SetStatus::complete(status)
            .request(&orpc_this())
            .map_err(ironwmi_connector::Error::from)?;
        let response = self.sink.call(ironwmi_pdu::OPNUM_SET_STATUS, &stub).await?;
        wbem(
            "IWbemObjectSink::SetStatus",
            ironwmi_pdu::decode_status(&response).map_err(ironwmi_connector::Error::from)?,
        )
    }

    /// Releases the sink.
    pub async fn release(self) -> Result<()> {
        self.sink.release().await
    }
}

fn wbem(operation: &'static str, status: WbemStatus) -> Result<()> {
    if status.is_error() {
        return Err(ironwmi_connector::Error::Wbem { operation, status }.into());
    }
    Ok(())
}

/// A page without events is `done` when the server has ended the subscription, and not when none came in time.
fn events_of(page: Page) -> Result<Vec<EncodingUnit>> {
    if page.done && page.objects.is_empty() {
        return Err(ironmsrpc_tokio::Error::Closed.into());
    }
    Ok(page.objects)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_a_subscription_is_an_error() {
        let page = |done| Page {
            objects: Vec::new(),
            done,
        };
        assert!(events_of(page(false)).expect("no event in time").is_empty());
        assert!(events_of(page(true)).is_err());
    }
}
