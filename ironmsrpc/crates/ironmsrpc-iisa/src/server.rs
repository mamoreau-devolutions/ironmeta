//! An IIS of tests: the interfaces over a configuration in memory.
//!
//! [`IisStore`] holds sections as trees of [`Node`]; [`IisStore::server`] makes the DCOM server. Each manager that a
//! client activates has its own copy of the sections it reads, which a commit writes back.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{DualStringArray, MInterfacePointer, ObjRef, ObjRefKind, StringBinding, tower_id};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::status::{NCA_S_OP_RNG_ERROR, RPC_X_BAD_STUB_DATA};
use ironmsrpc_server::CallInfo;
use ironmsrpc_server::dcom::{ComClass, ComObject, DcomServer};

use crate::constants::{
    APPHOST, CLSID_ADMIN_MANAGER, CLSID_WRITABLE_ADMIN_MANAGER, IID_ADMIN_MANAGER, IID_CHILD_ELEMENT_COLLECTION,
    IID_ELEMENT, IID_ELEMENT_COLLECTION, IID_METHOD, IID_METHOD_COLLECTION, IID_METHOD_INSTANCE, IID_PROPERTY,
    IID_PROPERTY_COLLECTION, IID_WRITABLE_ADMIN_MANAGER, hresult, opnum,
};
use crate::value::{Value, read_bstr, write_bstr};

/// A property of a [`Node`].
#[derive(Debug, Clone, PartialEq)]
pub struct Setting {
    pub name: String,
    pub value: Value,
    pub default: Value,
    /// The names of the values of an enumeration, whose value is a [`Value::I32`].
    pub names: Vec<(String, i32)>,
}

/// An element of the configuration.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Node {
    pub name: String,
    pub settings: Vec<Setting>,
    pub children: Vec<Self>,
    /// The items of the collection, if the element has one.
    pub items: Option<Vec<Self>>,
    /// What a new item of the collection is, for each name of an item.
    pub templates: Vec<Self>,
    pub methods: Vec<String>,
}

impl Node {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            ..Self::default()
        }
    }

    /// Adds a property with its default value.
    #[must_use]
    pub fn with(mut self, name: &str, default: impl Into<Value>) -> Self {
        let value: Value = default.into();
        self.settings.push(Setting {
            name: name.to_owned(),
            value: value.clone(),
            default: value,
            names: Vec::new(),
        });
        self
    }

    /// Adds an enumeration, whose first name is the default.
    #[must_use]
    pub fn with_enum(mut self, name: &str, names: &[&str]) -> Self {
        let names: Vec<_> = (0..)
            .zip(names)
            .map(|(value, name)| ((*name).to_owned(), value))
            .collect();
        self.settings.push(Setting {
            name: name.to_owned(),
            value: Value::I32(0),
            default: Value::I32(0),
            names,
        });
        self
    }

    #[must_use]
    pub fn with_child(mut self, child: Self) -> Self {
        self.children.push(child);
        self
    }

    /// Gives the element a collection of items like `template`.
    #[must_use]
    pub fn with_items(mut self, template: Self) -> Self {
        self.items.get_or_insert_default();
        self.templates.push(template);
        self
    }

    #[must_use]
    pub fn with_methods(mut self, methods: &[&str]) -> Self {
        self.methods.extend(methods.iter().map(|method| (*method).to_owned()));
        self
    }

    /// Sets a property that the element has.
    #[must_use]
    pub fn set(mut self, name: &str, value: impl Into<Value>) -> Self {
        let value = value.into();
        if let Some(setting) = self.settings.iter_mut().find(|setting| setting.name == name) {
            setting.value = setting.accept(value).unwrap_or_default();
        }
        self
    }

    /// Changes a child that the element has.
    #[must_use]
    pub fn edit(mut self, child: &str, edit: impl FnOnce(Self) -> Self) -> Self {
        if let Some(child) = self.children.iter_mut().find(|node| node.name == child) {
            *child = edit(core::mem::take(child));
        }
        self
    }

    /// Adds an item like the template `name`.
    #[must_use]
    pub fn add(mut self, name: &str, edit: impl FnOnce(Self) -> Self) -> Self {
        if let Some(template) = self.templates.iter().find(|template| template.name == name) {
            let item = edit(template.clone());
            self.items.get_or_insert_default().push(item);
        }
        self
    }

    pub fn value(&self, name: &str) -> Option<&Value> {
        let setting = self.settings.iter().find(|setting| setting.name == name)?;
        Some(&setting.value)
    }

    pub fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|node| node.name == name)
    }

    /// The item whose property `key` is the text `value`.
    pub fn item(&self, key: &str, value: &str) -> Option<&Self> {
        let mut items = self.items.iter().flatten();
        items.find(|item| item.value(key).and_then(Value::as_str) == Some(value))
    }
}

impl Setting {
    /// The value to store for one that a client sends.
    fn accept(&self, value: Value) -> Result<Value, u32> {
        let same_type = core::mem::discriminant(&value) == core::mem::discriminant(&self.default);
        match &value {
            Value::String(name) if !self.names.is_empty() => {
                let named = self.names.iter().find(|(known, _)| known.eq_ignore_ascii_case(name));
                named.map(|(_, value)| Value::I32(*value)).ok_or(hresult::INVALID_DATA)
            }
            Value::I32(number) if !self.names.is_empty() => match self.names.iter().any(|(_, known)| known == number) {
                true => Ok(value),
                false => Err(hresult::INVALID_DATA),
            },
            _ if same_type => Ok(value),
            _ => Err(hresult::INVALID_DATA),
        }
    }

    fn text(&self) -> String {
        let name = |number: &i32| self.names.iter().find(|(_, value)| value == number);
        match &self.value {
            Value::String(text) => text.clone(),
            Value::Bool(value) => value.to_string(),
            Value::I32(number) => name(number).map_or_else(|| number.to_string(), |(name, _)| name.clone()),
            Value::U32(number) => number.to_string(),
            Value::I64(number) => number.to_string(),
            Value::U64(number) => number.to_string(),
            Value::F64(number) => number.to_string(),
            Value::Empty | Value::Null => String::new(),
        }
    }
}

/// The states of `state`, an application pool or a site.
const STATES: &[&str] = &["Starting", "Started", "Stopping", "Stopped", "Unknown"];
const STARTED: i32 = 1;
const STOPPED: i32 = 3;

/// The section of the application pools, without a pool.
pub fn application_pools() -> Node {
    let process = Node::new("processModel")
        .with_enum(
            "identityType",
            &[
                "LocalSystem",
                "LocalService",
                "NetworkService",
                "SpecificUser",
                "ApplicationPoolIdentity",
            ],
        )
        .set("identityType", "ApplicationPoolIdentity")
        .with("userName", "")
        .with("password", "");
    let pool = Node::new("add")
        .with("name", "")
        .with("autoStart", true)
        .with("managedRuntimeVersion", "v4.0")
        .with_enum("managedPipelineMode", &["Integrated", "Classic"])
        .with_enum("state", STATES)
        .set("state", STARTED)
        .with("queueLength", 1000u32)
        .with_child(process.clone())
        .with_methods(&["Start", "Stop", "Recycle"]);
    Node::new("applicationPools")
        .with_items(pool)
        .with_child(Node::new("applicationPoolDefaults").with_child(process))
}

/// The section of the sites, without a site.
pub fn sites() -> Node {
    let directory = |name: &str| {
        Node::new(name)
            .with("path", "")
            .with("physicalPath", "")
            .with("userName", "")
            .with("password", "")
    };
    let application = Node::new("application")
        .with("path", "")
        .with("applicationPool", "")
        .with_items(directory("virtualDirectory"));
    let binding = Node::new("binding").with("protocol", "").with("bindingInformation", "");
    let site = Node::new("site")
        .with("name", "")
        .with("id", 0u32)
        .with("serverAutoStart", true)
        .with_enum("state", STATES)
        .set("state", STARTED)
        .with_child(Node::new("bindings").with_items(binding))
        .with_items(application)
        .with_methods(&["Start", "Stop"]);
    Node::new("sites")
        .with_items(site)
        .with_child(directory("virtualDirectoryDefaults"))
}

/// The configuration of a server, shared by its managers.
#[derive(Debug, Default)]
pub struct IisStore {
    /// By section and configuration path, in lower case.
    sections: Mutex<BTreeMap<(String, String), Node>>,
    /// The methods that ran: the method and the `name` of the element.
    executed: Mutex<Vec<(String, String)>>,
    server: Mutex<Weak<DcomServer>>,
    /// The elements that clients hold, by OID, to know the one that `AddElement` gets.
    elements: Mutex<HashMap<u64, Weak<Live>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn key(section: &str, path: &str) -> (String, String) {
    (section.to_lowercase(), path.to_lowercase())
}

impl IisStore {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Sets a section at a configuration path.
    pub fn set_section(&self, section: &str, path: &str, node: Node) {
        lock(&self.sections).insert(key(section, path), node);
    }

    /// A section as it was committed, at `path` or the closest path above it.
    pub fn section(&self, section: &str, path: &str) -> Option<Node> {
        let (section, mut path) = key(section, path);
        let sections = lock(&self.sections);
        loop {
            if let Some(node) = sections.get(&(section.clone(), path.clone())) {
                return Some(node.clone());
            }
            path.truncate(path.rfind('/')?);
        }
    }

    /// The methods that ran, each with the name of its application pool or site.
    pub fn executed(&self) -> Vec<(String, String)> {
        lock(&self.executed).clone()
    }

    /// The DCOM server of this configuration.
    pub fn server(self: &Arc<Self>) -> Arc<DcomServer> {
        let interfaces = vec![
            IID_ELEMENT,
            IID_ELEMENT_COLLECTION,
            IID_CHILD_ELEMENT_COLLECTION,
            IID_PROPERTY_COLLECTION,
            IID_PROPERTY,
            IID_METHOD_COLLECTION,
            IID_METHOD,
            IID_METHOD_INSTANCE,
        ];
        let server = DcomServer::new_cyclic(interfaces, |_| {
            let class = |clsid, iids: Vec<Uuid>, writable| {
                let store = Arc::clone(self);
                ComClass::new(clsid, iids, move || {
                    Arc::new(Object {
                        manager: Arc::new(Manager {
                            store: Arc::clone(&store),
                            writable,
                            commit_path: Mutex::new(APPHOST.to_owned()),
                            sections: Mutex::default(),
                            changed: Mutex::new(false),
                        }),
                        kind: Kind::Manager,
                    })
                })
            };
            vec![
                class(CLSID_ADMIN_MANAGER, vec![IID_ADMIN_MANAGER], false),
                class(
                    CLSID_WRITABLE_ADMIN_MANAGER,
                    vec![IID_ADMIN_MANAGER, IID_WRITABLE_ADMIN_MANAGER],
                    true,
                ),
            ]
        });
        *lock(&self.server) = Arc::downgrade(&server);
        server
    }
}

/// An element that clients hold: a [`Node`] whose descendants are shared.
#[derive(Debug, Default)]
struct Live {
    name: String,
    settings: Mutex<Vec<Setting>>,
    children: Vec<Arc<Self>>,
    items: Option<Mutex<Vec<Arc<Self>>>>,
    templates: Vec<Node>,
    methods: Vec<String>,
}

impl Live {
    fn new(node: &Node) -> Arc<Self> {
        let all = |nodes: &[Node]| nodes.iter().map(Self::new).collect::<Vec<_>>();
        Arc::new(Self {
            name: node.name.clone(),
            settings: Mutex::new(node.settings.clone()),
            children: all(&node.children),
            items: node.items.as_deref().map(|items| Mutex::new(all(items))),
            templates: node.templates.clone(),
            methods: node.methods.clone(),
        })
    }

    fn node(&self) -> Node {
        let all = |nodes: &[Arc<Self>]| nodes.iter().map(|node| node.node()).collect::<Vec<_>>();
        Node {
            name: self.name.clone(),
            settings: lock(&self.settings).clone(),
            children: all(&self.children),
            items: self.items.as_ref().map(|items| all(&lock(items))),
            templates: self.templates.clone(),
            methods: self.methods.clone(),
        }
    }

    fn items(&self) -> Result<MutexGuard<'_, Vec<Arc<Self>>>, u32> {
        self.items.as_ref().map(lock).ok_or(hresult::INVALID_PARAMETER)
    }

    /// The text of the first property, which tells the items of a collection apart.
    fn key(&self) -> Option<String> {
        let settings = lock(&self.settings);
        settings.first().map(|setting| setting.text().to_lowercase())
    }
}

/// A manager that a client activated.
#[derive(Debug)]
struct Manager {
    store: Arc<IisStore>,
    writable: bool,
    commit_path: Mutex<String>,
    sections: Mutex<BTreeMap<(String, String), Arc<Live>>>,
    changed: Mutex<bool>,
}

/// An object of a manager.
struct Object {
    manager: Arc<Manager>,
    kind: Kind,
}

enum Kind {
    Manager,
    Element(Arc<Live>),
    Items(Arc<Live>),
    Children(Arc<Live>),
    Properties(Arc<Live>),
    /// A property of an element, by its place.
    Property(Arc<Live>, usize),
    Methods(Arc<Live>),
    /// A method of an element, by its place.
    Method(Arc<Live>, usize),
    Instance(Arc<Live>, usize),
}

impl Kind {
    const fn iid(&self) -> Uuid {
        match self {
            Self::Manager => IID_ADMIN_MANAGER,
            Self::Element(_) => IID_ELEMENT,
            Self::Items(_) => IID_ELEMENT_COLLECTION,
            Self::Children(_) => IID_CHILD_ELEMENT_COLLECTION,
            Self::Properties(_) => IID_PROPERTY_COLLECTION,
            Self::Property(..) => IID_PROPERTY,
            Self::Methods(_) => IID_METHOD_COLLECTION,
            Self::Method(..) => IID_METHOD,
            Self::Instance(..) => IID_METHOD_INSTANCE,
        }
    }
}

/// What a method returns.
enum Answer {
    Nothing,
    Count(usize),
    Text(String),
    Value(Value),
    Object(Option<Kind>),
}

/// The status of a call: a fault, or the HRESULT that the method returns.
enum Failure {
    Fault(u32),
    Hresult(u32),
}

impl From<u32> for Failure {
    fn from(hresult: u32) -> Self {
        Self::Hresult(hresult)
    }
}

fn bad<E>(_: E) -> Failure {
    Failure::Fault(RPC_X_BAD_STUB_DATA)
}

const RPC_S_SERVER_UNAVAILABLE: u32 = 0x0000_06BA;

/// The object resolver of the server. As Windows does, it takes for its own only the objects that come with it.
fn resolver_address() -> DualStringArray {
    DualStringArray {
        string_bindings: vec![StringBinding {
            tower_id: tower_id::NCACN_IP_TCP,
            network_address: String::from("testserver"),
        }],
        security_bindings: Vec::new(),
    }
}

/// The place that an index of a collection means: a number, or a name.
fn place(index: &Value, names: &[Option<String>]) -> Result<usize, u32> {
    let place = match index {
        Value::String(name) => names
            .iter()
            .position(|known| known.as_ref().is_some_and(|known| known.eq_ignore_ascii_case(name))),
        index => index.as_i64().and_then(|index| usize::try_from(index).ok()),
    };
    place.filter(|place| *place < names.len()).ok_or(hresult::INVALID_INDEX)
}

impl Object {
    fn check_writable(&self) -> Result<(), u32> {
        if !self.manager.writable {
            return Err(hresult::LOCK_VIOLATION);
        }
        *lock(&self.manager.changed) = true;
        Ok(())
    }

    fn manager(&self, opnum: u16, d: &mut NdrDecoder<'_>) -> Result<Answer, Failure> {
        let manager = &self.manager;
        match opnum {
            opnum::MANAGER_GET_ADMIN_SECTION => {
                let section = read_bstr(d).map_err(bad)?;
                let path = read_bstr(d).map_err(bad)?;
                let mut sections = lock(&manager.sections);
                let live = match sections.get(&key(&section, &path)) {
                    Some(live) => Arc::clone(live),
                    None => {
                        let node = manager.store.section(&section, &path).ok_or(hresult::FILE_NOT_FOUND)?;
                        let live = Live::new(&node);
                        sections.insert(key(&section, &path), Arc::clone(&live));
                        live
                    }
                };
                Ok(Answer::Object(Some(Kind::Element(live))))
            }
            opnum::MANAGER_GET_METADATA => match read_bstr(d).map_err(bad)?.as_str() {
                "availableSections" => {
                    let sections = lock(&manager.store.sections);
                    let mut names: Vec<_> = sections.keys().map(|(section, _)| section.as_str()).collect();
                    names.dedup();
                    Ok(Answer::Value(Value::from(names.join(","))))
                }
                _ => Err(Failure::Hresult(hresult::NOT_SUPPORTED)),
            },
            opnum::MANAGER_COMMIT_CHANGES if manager.writable => {
                for ((section, path), live) in &*lock(&manager.sections) {
                    lock(&manager.store.sections).insert((section.clone(), path.clone()), live.node());
                }
                *lock(&manager.changed) = false;
                Ok(Answer::Nothing)
            }
            opnum::MANAGER_GET_COMMIT_PATH if manager.writable => Ok(Answer::Text(lock(&manager.commit_path).clone())),
            opnum::MANAGER_SET_COMMIT_PATH if manager.writable => {
                let path = read_bstr(d).map_err(bad)?;
                if *lock(&manager.changed) {
                    return Err(Failure::Hresult(hresult::FILE_CHECKED_OUT));
                }
                *lock(&manager.commit_path) = path;
                Ok(Answer::Nothing)
            }
            _ => Err(Failure::Fault(NCA_S_OP_RNG_ERROR)),
        }
    }

    fn element(
        live: &Arc<Live>,
        writable: impl Fn() -> Result<(), u32>,
        opnum: u16,
        d: &mut NdrDecoder<'_>,
    ) -> Result<Answer, Failure> {
        let object = |kind| Ok(Answer::Object(Some(kind)));
        match opnum {
            opnum::ELEMENT_NAME => Ok(Answer::Text(live.name.clone())),
            opnum::ELEMENT_COLLECTION => {
                let kind = live.items.is_some().then(|| Kind::Items(Arc::clone(live)));
                Ok(Answer::Object(kind))
            }
            opnum::ELEMENT_PROPERTIES => object(Kind::Properties(Arc::clone(live))),
            opnum::ELEMENT_CHILD_ELEMENTS => object(Kind::Children(Arc::clone(live))),
            opnum::ELEMENT_METHODS => object(Kind::Methods(Arc::clone(live))),
            opnum::ELEMENT_GET_ELEMENT_BY_NAME => {
                let name = read_bstr(d).map_err(bad)?;
                let child = live.children.iter().find(|child| child.name == name);
                object(Kind::Element(Arc::clone(child.ok_or(hresult::INVALID_INDEX)?)))
            }
            opnum::ELEMENT_GET_PROPERTY_BY_NAME => {
                let name = read_bstr(d).map_err(bad)?;
                let place = lock(&live.settings).iter().position(|setting| setting.name == name);
                object(Kind::Property(Arc::clone(live), place.ok_or(hresult::INVALID_INDEX)?))
            }
            opnum::ELEMENT_CLEAR => {
                writable()?;
                for setting in &mut *lock(&live.settings) {
                    setting.value = setting.default.clone();
                }
                Ok(Answer::Nothing)
            }
            _ => Err(Failure::Fault(NCA_S_OP_RNG_ERROR)),
        }
    }

    fn items(&self, live: &Arc<Live>, opnum: u16, d: &mut NdrDecoder<'_>) -> Result<Answer, Failure> {
        match opnum {
            opnum::COUNT => Ok(Answer::Count(live.items()?.len())),
            opnum::ITEM => {
                let index = Value::read(d).map_err(bad)?;
                let items = live.items()?;
                let names: Vec<_> = items.iter().map(|_| None).collect();
                Ok(Answer::Object(Some(Kind::Element(Arc::clone(
                    &items[place(&index, &names)?],
                )))))
            }
            opnum::COLLECTION_ADD_ELEMENT => {
                let pointer: Option<MInterfacePointer> = d.read_value().map_err(bad)?;
                let position: i32 = d.read_value().map_err(bad)?;
                self.check_writable()?;
                let objref = pointer.ok_or(hresult::INVALID_PARAMETER)?.objref().map_err(bad)?;
                if objref.resolver_address() != Some(&resolver_address()) {
                    return Err(Failure::Fault(RPC_S_SERVER_UNAVAILABLE));
                }
                let oid = objref.std().ok_or(hresult::INVALID_PARAMETER)?.oid;
                let element = lock(&self.manager.store.elements).get(&oid).and_then(Weak::upgrade);
                let element = element.ok_or(hresult::INVALID_PARAMETER)?;
                let mut items = live.items()?;
                if items
                    .iter()
                    .any(|item| Arc::ptr_eq(item, &element) || item.key() == element.key())
                {
                    return Err(Failure::Hresult(hresult::ALREADY_EXISTS));
                }
                let position = usize::try_from(position).unwrap_or(items.len());
                if position > items.len() {
                    return Err(Failure::Hresult(hresult::INVALID_INDEX));
                }
                items.insert(position, element);
                Ok(Answer::Nothing)
            }
            opnum::COLLECTION_DELETE_ELEMENT => {
                let index = Value::read(d).map_err(bad)?;
                self.check_writable()?;
                let mut items = live.items()?;
                let names: Vec<_> = items.iter().map(|_| None).collect();
                items.remove(place(&index, &names)?);
                Ok(Answer::Nothing)
            }
            opnum::COLLECTION_CLEAR => {
                self.check_writable()?;
                live.items()?.clear();
                Ok(Answer::Nothing)
            }
            opnum::COLLECTION_CREATE_NEW_ELEMENT => {
                let name = read_bstr(d).map_err(bad)?;
                let template = live
                    .templates
                    .iter()
                    .find(|template| name.is_empty() || template.name == name)
                    .ok_or(hresult::INVALID_PARAMETER)?;
                Ok(Answer::Object(Some(Kind::Element(Live::new(template)))))
            }
            _ => Err(Failure::Fault(NCA_S_OP_RNG_ERROR)),
        }
    }

    fn property(&self, live: &Live, at: usize, opnum: u16, d: &mut NdrDecoder<'_>) -> Result<Answer, Failure> {
        let mut settings = lock(&live.settings);
        let setting = settings.get_mut(at).ok_or(hresult::INVALID_INDEX)?;
        match opnum {
            opnum::PROPERTY_NAME => Ok(Answer::Text(setting.name.clone())),
            opnum::PROPERTY_GET_VALUE => Ok(Answer::Value(setting.value.clone())),
            opnum::PROPERTY_STRING_VALUE => Ok(Answer::Text(setting.text())),
            opnum::PROPERTY_SET_VALUE => {
                let value = Value::read(d).map_err(bad)?;
                self.check_writable()?;
                setting.value = setting.accept(value)?;
                Ok(Answer::Nothing)
            }
            opnum::PROPERTY_CLEAR => {
                self.check_writable()?;
                setting.value = setting.default.clone();
                Ok(Answer::Nothing)
            }
            opnum::PROPERTY_GET_METADATA => match read_bstr(d).map_err(bad)?.as_str() {
                "isDefaultValue" => Ok(Answer::Value(Value::Bool(setting.value == setting.default))),
                "isPropertyEncrypted" => Ok(Answer::Value(Value::Bool(setting.name == "password"))),
                _ => Err(Failure::Hresult(hresult::NOT_SUPPORTED)),
            },
            _ => Err(Failure::Fault(NCA_S_OP_RNG_ERROR)),
        }
    }

    /// Runs a method of an application pool or a site, at once in the store as well.
    fn execute(&self, live: &Live, method: &str) -> Result<(), u32> {
        let name = live.key().unwrap_or_default();
        let next = {
            let settings = lock(&live.settings);
            let state = settings.iter().find(|setting| setting.name == "state");
            let state = state.map(|setting| setting.value.clone());
            match (method, state) {
                ("Start", Some(Value::I32(STARTED))) => return Err(hresult::ALREADY_RUNNING),
                ("Stop" | "Recycle", Some(Value::I32(STOPPED))) => return Err(hresult::NOT_ACTIVE),
                ("Start", _) => Some(STARTED),
                ("Stop", _) => Some(STOPPED),
                _ => None,
            }
        };
        if let Some(next) = next {
            let set = |settings: &mut Vec<Setting>| {
                if let Some(state) = settings.iter_mut().find(|setting| setting.name == "state") {
                    state.value = Value::I32(next);
                }
            };
            set(&mut lock(&live.settings));
            for section in lock(&self.manager.store.sections).values_mut() {
                for item in section.items.iter_mut().flatten() {
                    let same = item.settings.first().map(|setting| setting.text().to_lowercase());
                    if item.name == live.name && same.as_ref() == Some(&name) {
                        set(&mut item.settings);
                    }
                }
            }
        }
        let name = lock(&live.settings).first().map(Setting::text).unwrap_or_default();
        lock(&self.manager.store.executed).push((method.to_owned(), name));
        Ok(())
    }

    fn run(&self, opnum: u16, d: &mut NdrDecoder<'_>) -> Result<Answer, Failure> {
        let object = |kind| Ok(Answer::Object(Some(kind)));
        let index = |names: &[Option<String>], d: &mut NdrDecoder<'_>| -> Result<usize, Failure> {
            Ok(place(&Value::read(d).map_err(bad)?, names)?)
        };
        match (&self.kind, opnum) {
            (Kind::Manager, opnum) => self.manager(opnum, d),
            (Kind::Element(live), opnum) => Self::element(live, || self.check_writable(), opnum, d),
            (Kind::Items(live), opnum) => self.items(live, opnum, d),
            (Kind::Property(live, at), opnum) => self.property(live, *at, opnum, d),
            (Kind::Children(live), opnum::COUNT) => Ok(Answer::Count(live.children.len())),
            (Kind::Children(live), opnum::ITEM) => {
                let names: Vec<_> = live.children.iter().map(|child| Some(child.name.clone())).collect();
                object(Kind::Element(Arc::clone(&live.children[index(&names, d)?])))
            }
            (Kind::Properties(live), opnum::COUNT) => Ok(Answer::Count(lock(&live.settings).len())),
            (Kind::Properties(live), opnum::ITEM) => {
                let settings = lock(&live.settings);
                let names: Vec<_> = settings.iter().map(|setting| Some(setting.name.clone())).collect();
                object(Kind::Property(Arc::clone(live), index(&names, d)?))
            }
            (Kind::Methods(live), opnum::COUNT) => Ok(Answer::Count(live.methods.len())),
            (Kind::Methods(live), opnum::ITEM) => {
                let names: Vec<_> = live.methods.iter().cloned().map(Some).collect();
                object(Kind::Method(Arc::clone(live), index(&names, d)?))
            }
            (Kind::Method(live, at), opnum::METHOD_NAME) => Ok(Answer::Text(live.methods[*at].clone())),
            (Kind::Method(live, at), opnum::METHOD_CREATE_INSTANCE) => object(Kind::Instance(Arc::clone(live), *at)),
            // These methods have no parameters.
            (Kind::Instance(..), opnum::INSTANCE_INPUT | opnum::INSTANCE_OUTPUT) => Ok(Answer::Object(None)),
            (Kind::Instance(live, at), opnum::INSTANCE_EXECUTE) => {
                self.execute(live, &live.methods[*at])?;
                Ok(Answer::Nothing)
            }
            _ => Err(Failure::Fault(NCA_S_OP_RNG_ERROR)),
        }
    }

    /// What `opnum` returns when it fails: its results still travel, empty.
    const fn empty(&self, opnum: u16) -> Answer {
        match (&self.kind, opnum) {
            (Kind::Manager, opnum::MANAGER_GET_ADMIN_SECTION)
            | (
                Kind::Element(_),
                opnum::ELEMENT_COLLECTION
                | opnum::ELEMENT_PROPERTIES
                | opnum::ELEMENT_CHILD_ELEMENTS
                | opnum::ELEMENT_METHODS
                | opnum::ELEMENT_GET_ELEMENT_BY_NAME
                | opnum::ELEMENT_GET_PROPERTY_BY_NAME,
            )
            | (Kind::Items(_), opnum::ITEM | opnum::COLLECTION_CREATE_NEW_ELEMENT)
            | (Kind::Children(_) | Kind::Properties(_) | Kind::Methods(_), opnum::ITEM)
            | (Kind::Method(..), opnum::METHOD_CREATE_INSTANCE)
            | (Kind::Instance(..), opnum::INSTANCE_INPUT | opnum::INSTANCE_OUTPUT) => Answer::Object(None),
            (Kind::Manager, opnum::MANAGER_GET_METADATA)
            | (Kind::Property(..), opnum::PROPERTY_GET_VALUE | opnum::PROPERTY_GET_METADATA) => {
                Answer::Value(Value::Empty)
            }
            (Kind::Items(_) | Kind::Children(_) | Kind::Properties(_) | Kind::Methods(_), opnum::COUNT) => {
                Answer::Count(0)
            }
            (Kind::Manager, opnum::MANAGER_GET_COMMIT_PATH)
            | (Kind::Property(..), opnum::PROPERTY_NAME | opnum::PROPERTY_STRING_VALUE)
            | (Kind::Element(_), opnum::ELEMENT_NAME)
            | (Kind::Method(..), opnum::METHOD_NAME) => Answer::Text(String::new()),
            _ => Answer::Nothing,
        }
    }

    /// Exports a new object of this manager.
    fn export(&self, kind: Kind) -> Result<MInterfacePointer, u32> {
        let store = &self.manager.store;
        let server = lock(&store.server).upgrade().ok_or(RPC_X_BAD_STUB_DATA)?;
        let element = match &kind {
            Kind::Element(live) => Some(Arc::downgrade(live)),
            _ => None,
        };
        let iid = kind.iid();
        let object = Arc::new(Self {
            manager: Arc::clone(&self.manager),
            kind,
        });
        let objref = server.export(object, vec![iid], iid)?;
        if let (Some(element), Some(std)) = (element, objref.std()) {
            lock(&store.elements).insert(std.oid, element);
        }
        let kind = match objref.kind {
            ObjRefKind::Standard { std, .. } => ObjRefKind::Standard {
                std,
                resolver_address: resolver_address(),
            },
            kind => kind,
        };
        Ok(MInterfacePointer::from_objref(&ObjRef { iid, kind }))
    }
}

impl ComObject for Object {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        _iid: Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> Result<(), u32> {
        let (answer, status) = match self.run(opnum, params) {
            Ok(answer) => (answer, 0),
            Err(Failure::Hresult(status)) => (self.empty(opnum), status),
            Err(Failure::Fault(status)) => return Err(status),
        };
        let bad = |_| RPC_X_BAD_STUB_DATA;
        match answer {
            Answer::Nothing => {}
            Answer::Count(count) => results
                .write_value(&u32::try_from(count).unwrap_or(u32::MAX))
                .map_err(bad)?,
            Answer::Text(text) => write_bstr(results, &text).map_err(bad)?,
            Answer::Value(value) => value.write(results).map_err(bad)?,
            Answer::Object(kind) => {
                let pointer = kind.map(|kind| self.export(kind)).transpose()?;
                results.write_value(&pointer).map_err(bad)?;
            }
        }
        results.write_value(&status).map_err(bad)
    }
}
