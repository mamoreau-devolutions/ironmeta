//! WMI over DCOM ([MS-WMI]) on the test server, over the same [`Repository`] as the WinRM side: the
//! `WbemLevel1Login` class, and the objects its login returns.
//!
//! - `IWbemLevel1Login::NTLMLogin` to a namespace that holds instances or classes (`//./root/cimv2`);
//! - `IWbemServices`: `OpenNamespace` (a child namespace), `GetObject` (an instance by path, or a class),
//!   `ExecQuery` (the WQL of the WinRM side, `ASSOCIATORS OF` / `REFERENCES OF`, and `__NAMESPACE`),
//!   `CreateInstanceEnum`, `CreateClassEnum`, `ExecMethod` (the repository's method handlers), `PutInstance`
//!   (with `WBEM_FLAG_CREATE_ONLY` / `WBEM_FLAG_UPDATE_ONLY`), `DeleteInstance`, and
//!   `ExecNotificationQuery` (the events of [`Repository::raise_event`]); `WBEM_FLAG_RETURN_IMMEDIATELY` returns
//!   an `IWbemCallResult`;
//! - `IEnumWbemClassObject::Next`, which answers at once (`WBEM_S_TIMEDOUT` for an event enumerator with no
//!   event). There is no `IWbemFetchSmartEnum`: clients fall back to `Next`.
//!
//! Objects are typed by the CIM-XML classes of the repository ([`Repository::add_class`]): property types, keys
//! and method signatures. Without a class, properties are strings (date-times and references keep their type)
//! and the class is made from the instance.
//!
//! [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{MInterfacePointer, ObjRef};
use ironmsrpc_ndr::{ConformantVaryingArray, NdrDecoder, NdrEncoder, WideString};
use ironmsrpc_pdu::status;
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer, DcomStats};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, SspiAuthenticator};
use ironwmi_pdu::{
    Bstr, CLSID_WBEM_LEVEL1_LOGIN, IID_IENUM_WBEM_CLASS_OBJECT, IID_IWBEM_CALL_RESULT, IID_IWBEM_LEVEL1_LOGIN,
    IID_IWBEM_SERVICES, WbemStatus, class_object_from_interface, class_object_interface, flags,
};
use ironwmi_wmio::{
    CimBaseType, CimType, CimValue, ClassAndMethods, ClassPart, ClassType, Decoration, Encoding, EncodingUnit,
    InstanceType, Method, MethodFlags, ObjectBlock, Property, Qualifier, QualifierFlavor,
};
use ironwmi_wsman::{ClassSchema, Instance, PropertySchema, Value};
use tokio::task::JoinHandle;

use crate::repository::{Repository, normalize};
use crate::{ServerConfig, responder, wql};

/// The server name of the objects' decoration (`__SERVER`).
const SERVER_NAME: &str = "IRONWMI";

/// `IWbemServices` operations.
mod opnum {
    pub(super) const OPEN_NAMESPACE: u16 = 3;
    pub(super) const GET_OBJECT: u16 = 6;
    pub(super) const CREATE_CLASS_ENUM: u16 = 12;
    pub(super) const PUT_INSTANCE: u16 = 14;
    pub(super) const DELETE_INSTANCE: u16 = 16;
    pub(super) const CREATE_INSTANCE_ENUM: u16 = 18;
    pub(super) const EXEC_QUERY: u16 = 20;
    pub(super) const EXEC_NOTIFICATION_QUERY: u16 = 22;
    pub(super) const EXEC_METHOD: u16 = 24;
}

fn bad<E>(_: E) -> u32 {
    status::RPC_X_BAD_STUB_DATA
}

/// A WMI test server over DCOM: an RPC server on `127.0.0.1` serving the object resolver and the WMI objects,
/// NTLM with the accounts of a [`ServerConfig`]. Clients reach the resolver on [`WmiDcomServer::address`]'s
/// port instead of 135.
pub struct WmiDcomServer {
    address: SocketAddr,
    dcom: Arc<DcomServer>,
    repository: Arc<Mutex<Repository>>,
    task: JoinHandle<()>,
}

impl core::fmt::Debug for WmiDcomServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WmiDcomServer")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl WmiDcomServer {
    /// Listens on a free port of `127.0.0.1`.
    pub async fn start(config: ServerConfig, repository: Repository) -> std::io::Result<Self> {
        Self::start_shared(config, Arc::new(Mutex::new(repository))).await
    }

    /// As [`WmiDcomServer::start`], over a repository shared with the caller (or with a [`crate::WinRmServer`]).
    pub async fn start_shared(config: ServerConfig, repository: Arc<Mutex<Repository>>) -> std::io::Result<Self> {
        let dcom = wmi_dcom_server(Arc::clone(&repository));
        let users = config
            .users
            .iter()
            .map(|u| ironmsrpc_server::User::new(u.username.clone(), config.domain.clone(), u.password.clone()))
            .collect();
        let authenticator = SspiAuthenticator::new(config.computer_name.clone(), users);
        let connection = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
        let (address, task) = Server::new(ironmsrpc_server::Services::new(dcom.services()), connection)
            .spawn_local()
            .await?;
        dcom.set_endpoint("127.0.0.1", address.port());
        Ok(Self {
            address,
            dcom,
            repository,
            task,
        })
    }

    /// The address of the resolver and of the object exporter.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The repository, to change while clients are connected (add instances, raise events).
    pub fn repository(&self) -> Arc<Mutex<Repository>> {
        Arc::clone(&self.repository)
    }

    /// The counters of the DCOM side (activations, exports, pings).
    pub fn stats(&self) -> DcomStats {
        self.dcom.stats()
    }

    /// The DCOM objects alive (logins, `IWbemServices`, enumerators, call results).
    pub fn live_objects(&self) -> usize {
        self.dcom.live_objects()
    }
}

impl Drop for WmiDcomServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The DCOM side of a WMI test server, to add to an [`ironmsrpc_server::Server`] of the caller's (its
/// [`DcomServer::services`]); call [`DcomServer::set_endpoint`] with the server's address.
pub fn wmi_dcom_server(repository: Arc<Mutex<Repository>>) -> Arc<DcomServer> {
    let interfaces = vec![IID_IWBEM_SERVICES, IID_IENUM_WBEM_CLASS_OBJECT, IID_IWBEM_CALL_RESULT];
    DcomServer::new_cyclic(interfaces, move |dcom| {
        let context = Context {
            dcom: Weak::clone(dcom),
            repository,
        };
        vec![ComClass::new(
            CLSID_WBEM_LEVEL1_LOGIN,
            vec![IID_IWBEM_LEVEL1_LOGIN],
            move || Arc::new(Login(context.clone())),
        )]
    })
}

/// What every object reaches: the DCOM server (to export the objects it returns) and the repository.
#[derive(Clone)]
struct Context {
    dcom: Weak<DcomServer>,
    repository: Arc<Mutex<Repository>>,
}

impl Context {
    fn repository(&self) -> MutexGuard<'_, Repository> {
        self.repository.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn export(&self, object: Arc<dyn ComObject>, iid: Uuid) -> Result<MInterfacePointer, u32> {
        let dcom = self.dcom.upgrade().ok_or(status::RPC_X_BAD_STUB_DATA)?;
        let objref: ObjRef = dcom.export(object, vec![iid], iid)?;
        Ok(MInterfacePointer::from_objref(&objref))
    }

    fn services(&self, namespace: String) -> Result<MInterfacePointer, u32> {
        self.export(
            Arc::new(Services {
                context: self.clone(),
                namespace,
            }),
            IID_IWBEM_SERVICES,
        )
    }

    fn enumerator(&self, source: Source) -> Result<MInterfacePointer, u32> {
        self.export(
            Arc::new(Enumerator {
                context: self.clone(),
                source: Mutex::new(source),
            }),
            IID_IENUM_WBEM_CLASS_OBJECT,
        )
    }
}

/// A failed operation: its `WBEM_E_*` status.
type WbemResult<T> = Result<T, u32>;

const fn wbem(status: WbemStatus) -> u32 {
    status.0
}

/// `//server/root/cimv2`, `\\.\root\cimv2` and `root\cimv2` are the namespace `root/cimv2`.
fn login_namespace(namespace: &str) -> String {
    let namespace = namespace.replace('\\', "/");
    let local = match namespace.strip_prefix("//") {
        Some(rest) => rest.split_once('/').map_or("", |(_, path)| path),
        None => namespace.as_str(),
    };
    normalize(local)
}

/// `IWbemLevel1Login`.
struct Login(Context);

impl ComObject for Login {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid != IID_IWBEM_LEVEL1_LOGIN || opnum != ironwmi_pdu::OPNUM_NTLM_LOGIN {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let namespace: Option<WideString> = params.read_value().map_err(bad)?;
        let _locale: Option<WideString> = params.read_value().map_err(bad)?;
        let _flags = params.read_i32().map_err(bad)?;
        let _context: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
        let namespace = login_namespace(&namespace.map(|n| n.0).unwrap_or_default());
        let known = self.0.repository().has_namespace(&namespace);
        let (pointer, result) = if known {
            (Some(self.0.services(namespace)?), 0)
        } else {
            (None, wbem(WbemStatus::WBEM_E_INVALID_NAMESPACE))
        };
        results.write_value(&pointer).map_err(bad)?;
        results.write_u32(result);
        Ok(())
    }
}

/// `[in, out, unique] T**`: whether the client passed the pointer, so that the response carries it.
type InOut = Option<Option<MInterfacePointer>>;

fn write_in_out(results: &mut NdrEncoder, requested: bool, value: Option<MInterfacePointer>) -> Result<(), u32> {
    let value: InOut = requested.then_some(value);
    results.write_value(&value).map_err(bad)
}

/// `IWbemServices` of one namespace.
struct Services {
    context: Context,
    namespace: String,
}

impl ComObject for Services {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid != IID_IWBEM_SERVICES {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let text = |params: &mut NdrDecoder<'_>| Bstr::read(params).map(|b| b.0).map_err(bad);
        let header = |params: &mut NdrDecoder<'_>| -> Result<i32, u32> {
            let flags = params.read_i32().map_err(bad)?;
            let _context: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
            Ok(flags)
        };
        let in_out = |params: &mut NdrDecoder<'_>| -> Result<bool, u32> {
            let pointer: InOut = params.read_value().map_err(bad)?;
            Ok(pointer.is_some())
        };
        match opnum {
            opnum::OPEN_NAMESPACE => {
                let child = text(params)?;
                let flags = header(params)?;
                let (wants_services, wants_result) = (in_out(params)?, in_out(params)?);
                let namespace = format!("{}/{}", self.namespace, normalize(&child));
                let result = if self.context.repository().has_namespace(&namespace) {
                    Ok(namespace)
                } else {
                    Err(wbem(WbemStatus::WBEM_E_INVALID_NAMESPACE))
                };
                if semisync(flags) {
                    write_in_out(results, wants_services, None)?;
                    let call_result = CallResult::new(self.context.clone(), result.map(Outcome::Services));
                    write_in_out(results, wants_result, Some(call_result.export()?))?;
                    results.write_u32(0);
                    return Ok(());
                }
                let (services, hresult) = match result {
                    Ok(namespace) => (Some(self.context.services(namespace)?), 0),
                    Err(e) => (None, e),
                };
                write_in_out(results, wants_services, services)?;
                write_in_out(results, wants_result, None)?;
                results.write_u32(hresult);
            }
            opnum::GET_OBJECT => {
                let path = text(params)?;
                let flags = header(params)?;
                let (wants_object, wants_result) = (in_out(params)?, in_out(params)?);
                let result = self.get_object(&path);
                self.object_response(results, flags, wants_object, wants_result, result)?;
            }
            opnum::EXEC_METHOD => {
                let path = text(params)?;
                let method = text(params)?;
                let flags = header(params)?;
                let input: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                let (wants_object, wants_result) = (in_out(params)?, in_out(params)?);
                let result = self.exec_method(&path, &method, input.as_ref());
                self.object_response(results, flags, wants_object, wants_result, result)?;
            }
            opnum::PUT_INSTANCE | opnum::DELETE_INSTANCE => {
                let result = if opnum == opnum::PUT_INSTANCE {
                    let instance: Option<MInterfacePointer> = params.read_value().map_err(bad)?;
                    let flags = header(params)?;
                    (self.put_instance(instance.as_ref(), flags), flags)
                } else {
                    let path = text(params)?;
                    let flags = header(params)?;
                    (self.delete_instance(&path), flags)
                };
                let (result, flags) = result;
                let wants_result = in_out(params)?;
                if semisync(flags) {
                    let call_result = CallResult::new(self.context.clone(), result.map(|()| Outcome::Done));
                    write_in_out(results, wants_result, Some(call_result.export()?))?;
                    results.write_u32(0);
                } else {
                    write_in_out(results, wants_result, None)?;
                    results.write_u32(result.err().unwrap_or(0));
                }
            }
            opnum::CREATE_INSTANCE_ENUM
            | opnum::CREATE_CLASS_ENUM
            | opnum::EXEC_QUERY
            | opnum::EXEC_NOTIFICATION_QUERY => {
                let result = match opnum {
                    opnum::CREATE_INSTANCE_ENUM => {
                        let class = text(params)?;
                        header(params)?;
                        Ok(self.instances(&class))
                    }
                    opnum::CREATE_CLASS_ENUM => {
                        let superclass = text(params)?;
                        header(params)?;
                        Ok(self.classes(&superclass))
                    }
                    _ => {
                        let language = text(params)?;
                        let query = text(params)?;
                        header(params)?;
                        if language.eq_ignore_ascii_case("WQL") {
                            if opnum == opnum::EXEC_QUERY {
                                self.query(&query).map(Source::Objects)
                            } else {
                                self.notification_query(&query)
                            }
                        } else {
                            Err(wbem(WbemStatus::WBEM_E_INVALID_QUERY_TYPE))
                        }
                    }
                };
                let (pointer, hresult) = match result {
                    Ok(source) => (Some(self.context.enumerator(source)?), 0),
                    Err(e) => (None, e),
                };
                results.write_value(&pointer).map_err(bad)?;
                results.write_u32(hresult);
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(())
    }
}

fn semisync(flags: i32) -> bool {
    flags & flags::RETURN_IMMEDIATELY != 0
}

impl Services {
    /// The response of `GetObject` or `ExecMethod`: the object, or an `IWbemCallResult` holding it.
    fn object_response(
        &self,
        results: &mut NdrEncoder,
        flags: i32,
        wants_object: bool,
        wants_result: bool,
        result: WbemResult<Option<EncodingUnit>>,
    ) -> Result<(), u32> {
        if semisync(flags) {
            write_in_out(results, wants_object, None)?;
            let call_result = CallResult::new(
                self.context.clone(),
                result.map(|object| Outcome::Object(object.map(Box::new))),
            );
            write_in_out(results, wants_result, Some(call_result.export()?))?;
            results.write_u32(0);
            return Ok(());
        }
        let (object, hresult) = match result {
            Ok(object) => (object.as_ref().map(class_object_interface).transpose().map_err(bad)?, 0),
            Err(e) => (None, e),
        };
        write_in_out(results, wants_object, object)?;
        write_in_out(results, wants_result, None)?;
        results.write_u32(hresult);
        Ok(())
    }

    fn decorate(&self, object: ObjectBlock) -> EncodingUnit {
        EncodingUnit::new(ObjectBlock {
            decoration: Some(Decoration {
                server: SERVER_NAME.to_owned(),
                namespace: self.namespace.replace('/', "\\").to_uppercase(),
            }),
            ..object
        })
    }

    fn instance_unit(&self, repository: &Repository, instance: &Instance) -> EncodingUnit {
        self.decorate(ObjectBlock::instance(to_wmio(repository, &self.namespace, instance)))
    }

    /// `GetObject`: a class (`Win32_Process`) or an instance (`Win32_Process.Handle="4"`).
    fn get_object(&self, path: &str) -> WbemResult<Option<EncodingUnit>> {
        let repository = self.context.repository();
        if !path.contains(['.', '=']) {
            let class = class_type(&repository, &self.namespace, path).ok_or(wbem(WbemStatus::WBEM_E_NOT_FOUND))?;
            return Ok(Some(self.decorate(ObjectBlock::class(class))));
        }
        let instance = find(&repository, &self.namespace, path)?;
        Ok(Some(self.instance_unit(&repository, instance)))
    }

    fn instances(&self, class: &str) -> Source {
        let repository = self.context.repository();
        Source::Objects(
            repository
                .instances(&self.namespace, class)
                .map(|instance| self.instance_unit(&repository, instance))
                .collect(),
        )
    }

    /// `CreateClassEnum`: every class when `superclass` is empty, otherwise its direct subclasses.
    fn classes(&self, superclass: &str) -> Source {
        let repository = self.context.repository();
        let derives = |schema: &ClassSchema| {
            superclass.is_empty()
                || schema
                    .superclass
                    .as_deref()
                    .is_some_and(|parent| parent.eq_ignore_ascii_case(superclass))
        };
        Source::Objects(
            repository
                .classes_in(&self.namespace)
                .filter_map(schema_of)
                .filter(derives)
                .map(|schema| self.decorate(ObjectBlock::class(class_from_schema(&schema))))
                .collect(),
        )
    }

    /// `ExecQuery`: `SELECT`, `ASSOCIATORS OF`, `REFERENCES OF`, and the child namespaces (`__NAMESPACE`).
    fn query(&self, text: &str) -> WbemResult<VecDeque<EncodingUnit>> {
        let invalid = wbem(WbemStatus::WBEM_E_INVALID_QUERY);
        let repository = self.context.repository();
        if responder::is_association_query(text) {
            let query = wql::parse_association(text).ok_or(invalid)?;
            return Ok(responder::association_results(&repository, &self.namespace, &query)
                .iter()
                .map(|instance| self.instance_unit(&repository, instance))
                .collect());
        }
        let query = wql::parse(text).ok_or(invalid)?;
        let namespaces: Vec<Instance>;
        let instances: Box<dyn Iterator<Item = &Instance>> = if query.class.eq_ignore_ascii_case("__NAMESPACE") {
            namespaces = repository
                .child_namespaces(&self.namespace)
                .into_iter()
                .map(|name| Instance::new("__NAMESPACE", "").with("Name", Value::Text(name)))
                .collect();
            Box::new(namespaces.iter())
        } else {
            Box::new(repository.instances(&self.namespace, &query.class))
        };
        Ok(instances
            .filter(|instance| query.selects(instance))
            .map(|instance| {
                let mut projected = query.project(instance);
                projected.class_name.clone_from(&instance.class_name);
                self.instance_unit(&repository, &projected)
            })
            .collect())
    }

    fn notification_query(&self, text: &str) -> WbemResult<Source> {
        let query = wql::parse(text).ok_or(wbem(WbemStatus::WBEM_E_INVALID_QUERY))?;
        Ok(Source::Events {
            namespace: self.namespace.clone(),
            query,
        })
    }

    fn exec_method(
        &self,
        path: &str,
        method: &str,
        input: Option<&MInterfacePointer>,
    ) -> WbemResult<Option<EncodingUnit>> {
        let repository = self.context.repository();
        let (class, selectors) = if path.contains(['.', '=']) {
            let (class, selectors) =
                wql::parse_object_path(path).ok_or(wbem(WbemStatus::WBEM_E_INVALID_OBJECT_PATH))?;
            (class, Some(selectors))
        } else {
            (path.to_owned(), None)
        };
        let handler = repository
            .method(&self.namespace, &class, method)
            .ok_or(wbem(WbemStatus::WBEM_E_INVALID_METHOD))?;
        let target = match &selectors {
            Some(_) => Some(find(&repository, &self.namespace, path)?),
            None => None,
        };
        let input = match input {
            Some(pointer) => {
                let unit =
                    class_object_from_interface(pointer).map_err(|_| wbem(WbemStatus::WBEM_E_INVALID_PARAMETER))?;
                from_wmio(&unit, &self.namespace).ok_or(wbem(WbemStatus::WBEM_E_INVALID_PARAMETER))?
            }
            None => Instance::default(),
        };
        let output =
            handler(target, &input).map_err(|fault| fault.wsman_code.unwrap_or(wbem(WbemStatus::WBEM_E_FAILED)))?;
        let schema = repository
            .class(&self.namespace, &class)
            .and_then(schema_of)
            .and_then(|schema| schema.method(method).cloned());
        let output = Instance {
            properties: output,
            ..Instance::new("__PARAMETERS", "")
        };
        Ok(output_parameters(schema.as_ref(), &output).map(|o| self.decorate(ObjectBlock::instance(o))))
    }

    fn put_instance(&self, pointer: Option<&MInterfacePointer>, flags: i32) -> WbemResult<()> {
        let invalid = wbem(WbemStatus::WBEM_E_INVALID_PARAMETER);
        let unit = class_object_from_interface(pointer.ok_or(invalid)?).map_err(|_| invalid)?;
        let instance = from_wmio(&unit, &self.namespace).ok_or(invalid)?;
        let class = instance.class_name.clone().ok_or(invalid)?;
        let mut repository = self.context.repository();
        let keys = repository.keys(&self.namespace, &class).to_vec();
        let selectors: Vec<(String, String)> = instance
            .properties
            .iter()
            .filter(|(name, _)| keys.is_empty() || keys.iter().any(|k| k.eq_ignore_ascii_case(name)))
            .filter_map(|(name, value)| crate::repository::value_text(value).map(|t| (name.clone(), t.to_owned())))
            .collect();
        match repository.find_mut(&self.namespace, &class, &selectors) {
            Some(_) if flags & flags::CREATE_ONLY != 0 => Err(wbem(WbemStatus::WBEM_E_ALREADY_EXISTS)),
            Some(existing) => {
                for (name, value) in instance.properties {
                    match existing
                        .properties
                        .iter_mut()
                        .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                    {
                        Some((_, current)) => *current = value,
                        None => existing.properties.push((name, value)),
                    }
                }
                Ok(())
            }
            None if flags & flags::UPDATE_ONLY != 0 => Err(wbem(WbemStatus::WBEM_E_NOT_FOUND)),
            None => {
                repository.add(&self.namespace, instance);
                Ok(())
            }
        }
    }

    fn delete_instance(&self, path: &str) -> WbemResult<()> {
        let mut repository = self.context.repository();
        let (class, selectors) = resolve_path(&repository, &self.namespace, path)?;
        if repository.remove(&self.namespace, &class, &selectors) {
            Ok(())
        } else {
            Err(wbem(WbemStatus::WBEM_E_NOT_FOUND))
        }
    }
}

/// The class and selectors of an instance path; an unnamed key (`Class="value"`) names the class's only key.
fn resolve_path(repository: &Repository, namespace: &str, path: &str) -> WbemResult<(String, Vec<(String, String)>)> {
    let (class, mut selectors) = wql::parse_object_path(path).ok_or(wbem(WbemStatus::WBEM_E_INVALID_OBJECT_PATH))?;
    if let ([(name, _)], [key]) = (selectors.as_mut_slice(), repository.keys(namespace, &class))
        && name.is_empty()
    {
        name.clone_from(key);
    }
    Ok((class, selectors))
}

fn find<'a>(repository: &'a Repository, namespace: &str, path: &str) -> WbemResult<&'a Instance> {
    let (class, selectors) = resolve_path(repository, namespace, path)?;
    repository
        .find(namespace, &class, &selectors)
        .ok_or(wbem(WbemStatus::WBEM_E_NOT_FOUND))
}

/// What an enumerator returns.
enum Source {
    /// The results of a query or enumeration, in order.
    Objects(VecDeque<EncodingUnit>),
    /// The events of the namespace its query selects, as they are raised.
    Events { namespace: String, query: wql::Query },
}

/// `IEnumWbemClassObject`, forward-only.
struct Enumerator {
    context: Context,
    source: Mutex<Source>,
}

impl ComObject for Enumerator {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid != IID_IENUM_WBEM_CLASS_OBJECT {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        match opnum {
            // Reset: the enumerators are forward-only.
            ironwmi_pdu::OPNUM_ENUM_RESET => {
                results.write_u32(wbem(WbemStatus::WBEM_E_INVALID_OPERATION));
                Ok(())
            }
            ironwmi_pdu::OPNUM_ENUM_NEXT => {
                let _timeout = params.read_i32().map_err(bad)?;
                let count = params.read_u32().map_err(bad)? as usize;
                let mut source = self.source.lock().unwrap_or_else(PoisonError::into_inner);
                let (objects, events) = match &mut *source {
                    Source::Objects(objects) => {
                        let n = count.min(objects.len());
                        (objects.drain(..n).collect::<Vec<_>>(), false)
                    }
                    Source::Events { namespace, query } => (self.events(namespace, query, count), true),
                };
                drop(source);
                let items = objects
                    .iter()
                    .map(|object| class_object_interface(object).map(Some))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(bad)?;
                let returned = u32::try_from(items.len()).map_err(bad)?;
                let status = if items.len() == count {
                    WbemStatus::WBEM_S_NO_ERROR
                } else if events {
                    WbemStatus::WBEM_S_TIMEDOUT
                } else {
                    WbemStatus::WBEM_S_FALSE
                };
                results
                    .write_value(&ConformantVaryingArray {
                        max_count: count,
                        offset: 0,
                        items,
                    })
                    .map_err(bad)?;
                results.write_u32(returned);
                results.write_u32(wbem(status));
                Ok(())
            }
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

impl Enumerator {
    /// Takes up to `count` pending events of `namespace` that `query` selects.
    fn events(&self, namespace: &str, query: &wql::Query, count: usize) -> Vec<EncodingUnit> {
        let mut repository = self.context.repository();
        let pending = repository.events.entry(normalize(namespace)).or_default();
        let mut selected = Vec::new();
        let mut i = 0;
        while i < pending.len() && selected.len() < count {
            if crate::repository::is_of(&pending[i], &query.class) && query.selects(&pending[i]) {
                selected.push(pending.remove(i));
            } else {
                i += 1;
            }
        }
        selected
            .iter()
            .map(|event| {
                EncodingUnit::new(ObjectBlock::instance(to_wmio(
                    &repository,
                    namespace,
                    &query.project_event(event),
                )))
            })
            .collect()
    }
}

/// The result an `IWbemCallResult` holds.
enum Outcome {
    Object(Option<Box<EncodingUnit>>),
    Services(String),
    Done,
}

/// `IWbemCallResult` of a semisynchronous call, whose operation is already complete.
struct CallResult {
    context: Context,
    result: WbemResult<Outcome>,
}

impl CallResult {
    fn new(context: Context, result: WbemResult<Outcome>) -> Arc<Self> {
        Arc::new(Self { context, result })
    }

    fn export(self: Arc<Self>) -> Result<MInterfacePointer, u32> {
        let context = self.context.clone();
        context.export(self, IID_IWBEM_CALL_RESULT)
    }

    fn status(&self) -> u32 {
        self.result.as_ref().err().copied().unwrap_or(0)
    }
}

impl ComObject for CallResult {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        if iid != IID_IWBEM_CALL_RESULT {
            return Err(status::NCA_S_OP_RNG_ERROR);
        }
        let _timeout = params.read_i32().map_err(bad)?;
        match opnum {
            ironwmi_pdu::OPNUM_GET_RESULT_OBJECT => {
                let (object, hresult) = match &self.result {
                    Ok(Outcome::Object(Some(object))) => (Some(class_object_interface(object).map_err(bad)?), 0),
                    Ok(_) => (None, wbem(WbemStatus::WBEM_E_NOT_FOUND)),
                    Err(e) => (None, *e),
                };
                results.write_value(&object).map_err(bad)?;
                results.write_u32(hresult);
            }
            ironwmi_pdu::OPNUM_GET_RESULT_STRING => {
                Bstr::from("").write(results).map_err(bad)?;
                results.write_u32(self.status());
            }
            ironwmi_pdu::OPNUM_GET_RESULT_SERVICES => {
                let (services, hresult) = match &self.result {
                    Ok(Outcome::Services(namespace)) => (Some(self.context.services(namespace.clone())?), 0),
                    Ok(_) => (None, wbem(WbemStatus::WBEM_E_INVALID_OPERATION)),
                    Err(e) => (None, *e),
                };
                results.write_value(&services).map_err(bad)?;
                results.write_u32(hresult);
            }
            ironwmi_pdu::OPNUM_GET_CALL_STATUS => {
                results.write_u32(self.status());
                results.write_u32(0);
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        }
        Ok(())
    }
}

impl wql::Query {
    /// An event with the selected properties (`SELECT *` keeps it whole), keeping its class.
    fn project_event(&self, event: &Instance) -> Instance {
        let mut projected = self.project(event);
        projected.class_name.clone_from(&event.class_name);
        projected
    }
}

fn schema_of(xml: &str) -> Option<ClassSchema> {
    ClassSchema::from_element(&ironwmi_wsman::xml::parse(xml).ok()?).ok()
}

fn qualifier(name: &str, value: CimValue) -> Qualifier {
    let cim_type = match &value {
        CimValue::Boolean(_) => CimBaseType::Boolean,
        CimValue::Sint32(_) => CimBaseType::Sint32,
        _ => CimBaseType::String,
    };
    Qualifier::new(name, QualifierFlavor::empty(), cim_type.into(), value)
}

/// A class part named `name` with `properties` (name, type, qualifiers), in declaration order.
fn class_part(name: &str, superclass: Option<&str>, properties: Vec<(String, CimType, Vec<Qualifier>)>) -> ClassPart {
    let mut part = ClassPart {
        name: Some(name.to_owned()),
        derivation: superclass.map(str::to_owned).into_iter().collect(),
        ..ClassPart::default()
    };
    for (order, (property, cim_type, qualifiers)) in properties.into_iter().enumerate() {
        let mut property = Property::new(property, cim_type, u16::try_from(order).unwrap_or(u16::MAX), 0);
        property.qualifiers = qualifiers;
        part.properties.push(property);
    }
    part.sort_properties();
    part
}

fn property_type(property: &PropertySchema) -> CimType {
    if property.embedded {
        CimType {
            base: CimBaseType::Object,
            array: property.ty.array,
        }
    } else {
        property.ty
    }
}

/// The parameters class (`__PARAMETERS`) of a method signature.
fn parameters_class(properties: Vec<(String, CimType, Vec<Qualifier>)>) -> Option<ObjectBlock> {
    if properties.is_empty() {
        return None;
    }
    Some(ObjectBlock::class(ClassType {
        parent: ClassAndMethods::default(),
        current: ClassAndMethods {
            class: class_part("__PARAMETERS", None, properties),
            methods: Vec::new(),
        },
    }))
}

fn input_signature(method: &ironwmi_wsman::MethodSchema) -> Vec<(String, CimType, Vec<Qualifier>)> {
    method
        .parameters
        .iter()
        .enumerate()
        .filter(|(_, p)| p.input)
        .map(|(id, p)| {
            let id = i32::try_from(id).unwrap_or(i32::MAX);
            (
                p.name.clone(),
                property_type(p),
                vec![
                    qualifier("ID", CimValue::Sint32(id)),
                    qualifier("In", CimValue::Boolean(true)),
                ],
            )
        })
        .collect()
}

fn output_signature(method: &ironwmi_wsman::MethodSchema) -> Vec<(String, CimType, Vec<Qualifier>)> {
    let out = || vec![qualifier("Out", CimValue::Boolean(true))];
    let mut properties: Vec<_> = method
        .return_type
        .map(|ty| ("ReturnValue".to_owned(), ty, out()))
        .into_iter()
        .collect();
    properties.extend(
        method
            .parameters
            .iter()
            .filter(|p| p.output)
            .map(|p| (p.name.clone(), property_type(p), out())),
    );
    properties
}

/// A class with its methods, from its CIM-XML definition.
fn class_from_schema(schema: &ClassSchema) -> ClassType {
    let properties = schema
        .properties
        .iter()
        .map(|p| {
            let qualifiers = if p.key {
                vec![qualifier("key", CimValue::Boolean(true))]
            } else {
                Vec::new()
            };
            (p.name.clone(), property_type(p), qualifiers)
        })
        .collect();
    let methods = schema
        .methods
        .iter()
        .map(|method| Method {
            name: method.name.clone(),
            flags: MethodFlags::empty(),
            origin: 0,
            qualifiers: if method.is_static {
                vec![qualifier("Static", CimValue::Boolean(true))]
            } else {
                Vec::new()
            },
            input: parameters_class(input_signature(method)),
            output: parameters_class(output_signature(method)),
        })
        .collect();
    ClassType {
        parent: ClassAndMethods::default(),
        current: ClassAndMethods {
            class: class_part(&schema.name, schema.superclass.as_deref(), properties),
            methods,
        },
    }
}

/// The type of a value without a class: strings, but date-times, references, embedded objects and arrays keep
/// their kind.
fn untyped(value: &Value) -> CimType {
    let base = |value: &Value| match value {
        Value::DateTime(_) | Value::Interval(_) => CimBaseType::DateTime,
        Value::Reference(_) => CimBaseType::Reference,
        Value::Instance(_) => CimBaseType::Object,
        _ => CimBaseType::String,
    };
    match value {
        Value::Array(items) => CimType {
            base: items.first().map_or(CimBaseType::String, base),
            array: true,
        },
        other => base(other).into(),
    }
}

/// The class of `class` in `namespace`: its definition, or one made from its first instance.
fn class_type(repository: &Repository, namespace: &str, class: &str) -> Option<ClassType> {
    if let Some(schema) = repository.class(namespace, class).and_then(schema_of) {
        return Some(class_from_schema(&schema));
    }
    let instance = repository.instances(namespace, class).next()?;
    let name = instance.class_name.as_deref().unwrap_or(class);
    let properties = instance
        .properties
        .iter()
        .map(|(n, v)| (n.clone(), untyped(v), Vec::new()))
        .collect();
    Some(ClassType {
        parent: ClassAndMethods::default(),
        current: ClassAndMethods {
            class: class_part(name, None, properties),
            methods: Vec::new(),
        },
    })
}

/// `value` as a CIM value of type `ty`; embedded instances become embedded objects.
fn cim_value(repository: &Repository, namespace: &str, value: &Value, ty: CimType) -> Option<CimValue> {
    match value {
        Value::Instance(inner) => Some(CimValue::Object(Box::new(ObjectBlock::instance(to_wmio(
            repository, namespace, inner,
        ))))),
        Value::Array(items) if ty.base == CimBaseType::Object => Some(CimValue::Array(
            items
                .iter()
                .map(|item| cim_value(repository, namespace, item, CimBaseType::Object.into()))
                .collect::<Option<_>>()?,
        )),
        other => other.to_cim(ty),
    }
}

/// An instance of the repository as a WMIO instance, typed by its class when the repository has it.
fn to_wmio(repository: &Repository, namespace: &str, instance: &Instance) -> InstanceType {
    let class = instance.class_name.as_deref().unwrap_or_default();
    let schema = repository.class(namespace, class).and_then(schema_of);
    let properties = instance
        .properties
        .iter()
        .map(|(name, value)| {
            let ty = schema
                .as_ref()
                .and_then(|s| s.property(name))
                .map_or_else(|| untyped(value), property_type);
            (name.clone(), ty, Vec::new())
        })
        .collect::<Vec<_>>();
    // The class's own properties first (all of them, NULL when the instance does not carry them).
    let mut declared: Vec<(String, CimType, Vec<Qualifier>)> = schema
        .as_ref()
        .map(|s| {
            s.properties
                .iter()
                .map(|p| (p.name.clone(), property_type(p), Vec::new()))
                .collect()
        })
        .unwrap_or_default();
    for property in properties {
        if !declared.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&property.0)) {
            declared.push(property);
        }
    }
    let mut wmio = InstanceType::of_class(class_part(
        class,
        schema.as_ref().and_then(|s| s.superclass.as_deref()),
        declared,
    ));
    for (name, value) in &instance.properties {
        let Some(ty) = wmio.class.property(name).map(|p| p.cim_type) else {
            continue;
        };
        if let Some(value) = cim_value(repository, namespace, value, ty) {
            // A value that does not fit its declared type stays NULL.
            let _ = wmio.set(name, value);
        }
    }
    wmio
}

/// A WMIO instance (an input object) as an instance of the repository.
fn from_wmio(unit: &EncodingUnit, namespace: &str) -> Option<Instance> {
    let Encoding::Instance(instance) = &unit.object.encoding else {
        return None;
    };
    let mut converted = Instance::new(instance.class_name(), "");
    for (name, value) in instance.properties() {
        if let Some(value) = value {
            converted
                .properties
                .push((name.to_owned(), Value::from_cim_in(value, namespace)?));
        }
    }
    Some(converted)
}

/// The output parameters of a call, typed by the method's signature when known; `None` when there are none.
fn output_parameters(method: Option<&ironwmi_wsman::MethodSchema>, output: &Instance) -> Option<InstanceType> {
    let signature: Vec<(String, CimType, Vec<Qualifier>)> = match method {
        Some(method) => output_signature(method),
        None => output
            .properties
            .iter()
            .map(|(n, v)| (n.clone(), untyped(v), Vec::new()))
            .collect(),
    };
    if signature.is_empty() {
        return None;
    }
    let mut parameters = InstanceType::of_class(class_part("__PARAMETERS", None, signature));
    for (name, value) in &output.properties {
        let Some(ty) = parameters.class.property(name).map(|p| p.cim_type) else {
            continue;
        };
        if let Some(value) = value.to_cim(ty) {
            let _ = parameters.set(name, value);
        }
    }
    Some(parameters)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_namespaces() {
        assert_eq!(login_namespace("//./root/cimv2"), "root/cimv2");
        assert_eq!(login_namespace("\\\\SERVER\\ROOT\\CIMV2"), "root/cimv2");
        assert_eq!(login_namespace("root\\cimv2"), "root/cimv2");
    }
}
