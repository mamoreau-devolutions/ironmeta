//! The in-memory WMI repository: instances by namespace and class, keys, method handlers and events.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use ironwmi_wmio::PathParts;
use ironwmi_wsman::xml::Element;
use ironwmi_wsman::{Fault, Instance, Reference, Value};

/// A method implementation: receives the target instance (`None` for a static call) and the input
/// parameters, returns the output parameters (`ReturnValue` included) or a fault.
pub type MethodHandler =
    Box<dyn Fn(Option<&Instance>, &Instance) -> Result<Vec<(String, Value)>, Fault> + Send + Sync + 'static>;

/// A method implementation that also receives the context of the call: over DCOM the properties of its
/// `IWbemContext`, as text (`__ProviderArchitecture` → `32`, a boolean `true` or `false`, an array its items
/// joined by commas), over WinRM its `wmi:` and `wmiarray:` options ([MS-WSMV] 3.1.4.1.10, values as sent);
/// empty when the call has none.
pub type ContextMethodHandler = Box<
    dyn Fn(Option<&Instance>, &Instance, &[(String, String)]) -> Result<Vec<(String, Value)>, Fault>
        + Send
        + Sync
        + 'static,
>;

/// Instances by namespace and class, the key properties of classes and the method handlers.
#[derive(Default)]
pub struct Repository {
    /// Instances by normalized namespace (`root/cimv2`, lower case).
    instances: HashMap<String, Vec<Instance>>,
    /// Key property names by `namespace:class` (lower case).
    keys: HashMap<String, Vec<String>>,
    /// Handlers by `namespace:class.method` (lower case).
    methods: HashMap<String, ContextMethodHandler>,
    /// CIM-XML class definitions (`<CLASS>` elements) by `namespace:class` (lower case).
    classes: HashMap<String, String>,
    /// The classes that ever had an instance, keys or a definition, by `namespace:class` (lower case).
    names: HashSet<String>,
    /// Pending events by namespace, delivered to the subscriptions whose query selects their class.
    /// Raised events by namespace, with their sequence numbers: each subscription reads them from its own
    /// cursor, so that every matching subscription gets each event, and one created later none raised before.
    pub(crate) events: HashMap<String, Vec<(u64, Instance)>>,
    /// The sequence number of the next event raised.
    pub(crate) next_event: u64,
}

/// The events [`Repository::raise_event`] keeps per namespace until a subscription takes them.
pub const MAX_PENDING_EVENTS: usize = 10_000;

impl core::fmt::Debug for Repository {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Repository")
            .field("instances", &self.instances)
            .field("keys", &self.keys)
            .field("methods", &self.methods.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// The data of a [`Repository`] (instances, keys, classes), as a backup holds it; method handlers and pending
/// events are not part of it.
#[cfg(feature = "dcom")]
#[derive(Debug, Clone)]
pub(crate) struct Snapshot {
    instances: HashMap<String, Vec<Instance>>,
    keys: HashMap<String, Vec<String>>,
    classes: HashMap<String, String>,
    names: HashSet<String>,
}

#[cfg(feature = "dcom")]
impl Repository {
    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            instances: self.instances.clone(),
            keys: self.keys.clone(),
            classes: self.classes.clone(),
            names: self.names.clone(),
        }
    }

    /// Replaces the data with `snapshot`'s, and drops the pending events.
    pub(crate) fn restore(&mut self, snapshot: Snapshot) {
        self.instances = snapshot.instances;
        self.keys = snapshot.keys;
        self.classes = snapshot.classes;
        self.names = snapshot.names;
        self.events.clear();
    }
}

/// The class whose instances are the namespaces right below another one.
pub(crate) const NAMESPACE_CLASS: &str = "__NAMESPACE";

static NAMESPACE_KEYS: LazyLock<Vec<String>> = LazyLock::new(|| vec!["Name".to_owned()]);

/// `root\cimv2`, `root/cimv2` and `ROOT/CIMV2` are the same namespace.
pub(crate) fn normalize(namespace: &str) -> String {
    namespace.replace('\\', "/").trim_matches('/').to_ascii_lowercase()
}

/// A property or method of a CIM-XML class.
fn is_member(element: &Element) -> bool {
    matches!(
        element.name.as_str(),
        "PROPERTY" | "PROPERTY.ARRAY" | "PROPERTY.REFERENCE" | "METHOD"
    )
}

fn set_attribute(element: &mut Element, name: &str, value: &str) {
    match element.attributes.iter_mut().find(|(n, _)| n == name) {
        Some((_, current)) => value.clone_into(current),
        None => element.attributes.push((name.to_owned(), value.to_owned())),
    }
}

/// Writes `element` as XML (CIM-XML has no mixed content: text, then children).
fn write_element(element: &Element, out: &mut String) {
    use ironwmi_wsman::xml::escape;

    let name = match &element.prefix {
        Some(prefix) => format!("{prefix}:{}", element.name),
        None => element.name.clone(),
    };
    out.push('<');
    out.push_str(&name);
    for (attribute, value) in &element.attributes {
        out.push_str(&format!(" {attribute}=\"{}\"", escape(value)));
    }
    if element.text.is_empty() && element.children.is_empty() {
        out.push_str("/>");
        return;
    }
    out.push('>');
    out.push_str(&escape(&element.text));
    for child in &element.children {
        write_element(child, out);
    }
    out.push_str(&format!("</{name}>"));
}

fn class_key(namespace: &str, class: &str) -> String {
    format!("{}:{}", normalize(namespace), class.to_ascii_lowercase())
}

/// Whether `instance` is of class `class` (ASCII case-insensitive).
pub(crate) fn is_of(instance: &Instance, class: &str) -> bool {
    instance
        .class_name
        .as_deref()
        .is_some_and(|name| name.eq_ignore_ascii_case(class))
}

/// The text of a scalar value, for comparisons with selectors and WQL literals.
pub(crate) fn value_text(value: &Value) -> Option<&str> {
    match value {
        Value::Text(s) | Value::DateTime(s) | Value::Interval(s) => Some(s),
        _ => None,
    }
}

/// The text of the value of a key: for a reference, the path.
pub(crate) fn key_text(value: &Value) -> Option<String> {
    match value {
        Value::Reference(reference) => Some(reference.to_path()),
        value => value_text(value).map(str::to_owned),
    }
}

/// Whether `path` is that of the instance `reference` refers to; whatever their namespaces, which the test server does not
/// compare.
fn is_path_of(path: &str, reference: &Reference) -> bool {
    PathParts::parse(path).is_some_and(|parts| {
        parts.class.eq_ignore_ascii_case(reference.class_name())
            && parts.keys.len() == reference.selectors.len()
            && parts.keys.iter().all(|(name, value)| {
                let mut selectors = reference.selectors.iter();
                selectors
                    .any(|(n, v)| (name.is_empty() || n.eq_ignore_ascii_case(name)) && v.eq_ignore_ascii_case(value))
            })
    })
}

impl Repository {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `instance` (whose `class_name` must be set) to `namespace`.
    pub fn add(&mut self, namespace: &str, instance: Instance) {
        if let Some(class) = &instance.class_name {
            self.names.insert(class_key(namespace, class));
        }
        self.instances.entry(normalize(namespace)).or_default().push(instance);
    }

    /// Adds `instance`, in the place of the one that has the same keys if there is one. The class has declared keys.
    pub fn replace(&mut self, namespace: &str, instance: Instance) {
        let class = instance.class_name.clone().unwrap_or_default();
        let keys = self.keys(namespace, &class).iter();
        let selectors: Vec<_> = keys
            .filter_map(|key| Some((key.clone(), key_text(instance.get(key)?)?)))
            .collect();
        if !selectors.is_empty() {
            self.remove(namespace, &class, &selectors);
        }
        self.add(namespace, instance);
    }

    /// Declares the key properties of `class`, which make the selectors of the references `Create` returns.
    pub fn set_keys(&mut self, namespace: &str, class: &str, keys: &[&str]) {
        self.names.insert(class_key(namespace, class));
        self.keys.insert(
            class_key(namespace, class),
            keys.iter().map(|k| (*k).to_owned()).collect(),
        );
    }

    /// The key properties of `class`; empty when not declared.
    pub fn keys(&self, namespace: &str, class: &str) -> &[String] {
        match self.keys.get(&class_key(namespace, class)) {
            Some(keys) => keys,
            None if class.eq_ignore_ascii_case(NAMESPACE_CLASS) => &NAMESPACE_KEYS,
            None => &[],
        }
    }

    /// Adds the class definition `class_xml`, a CIM-XML `<CLASS NAME="...">` element (DSP0201) as WinRM
    /// returns it for `Get` on the `cim-xml` schema resource; its `key` qualifiers declare the keys of the class
    /// (see [`Repository::set_keys`]).
    pub fn add_class(&mut self, namespace: &str, class_xml: &str) -> Result<(), ironwmi_wsman::Error> {
        let schema = ironwmi_wsman::ClassSchema::from_element(&ironwmi_wsman::xml::parse(class_xml)?)?;
        let keys: Vec<&str> = schema.keys().collect();
        if !keys.is_empty() {
            self.set_keys(namespace, &schema.name, &keys);
        }
        self.names.insert(class_key(namespace, &schema.name));
        self.classes
            .insert(class_key(namespace, &schema.name), class_xml.to_owned());
        Ok(())
    }

    /// The CIM-XML definition of `class`.
    pub fn class(&self, namespace: &str, class: &str) -> Option<&str> {
        self.classes.get(&class_key(namespace, class)).map(String::as_str)
    }

    /// The CIM-XML definition of `class` as WinRM gives it: with the properties and methods it inherits from
    /// the superclasses `namespace` defines (`PROPAGATED="true"`), each member naming its `CLASSORIGIN`
    /// (DSP0201).
    pub fn class_definition(&self, namespace: &str, class: &str) -> Option<String> {
        let xml = self.class(namespace, class)?;
        let Ok(mut definition) = ironwmi_wsman::xml::parse(xml) else {
            return Some(xml.to_owned());
        };
        let name = definition.attribute("NAME").unwrap_or(class).to_owned();
        for member in definition.children.iter_mut().filter(|e| is_member(e)) {
            set_attribute(member, "CLASSORIGIN", &name);
        }
        let mut inherited: Vec<Element> = Vec::new();
        let mut seen = vec![name.to_ascii_lowercase()];
        let mut superclass = definition.attribute("SUPERCLASS").map(str::to_owned);
        while let Some(parent_name) = superclass.take() {
            if seen.len() > 64 || seen.contains(&parent_name.to_ascii_lowercase()) {
                break;
            }
            seen.push(parent_name.to_ascii_lowercase());
            let Some(parent) = self
                .class(namespace, &parent_name)
                .and_then(|xml| ironwmi_wsman::xml::parse(xml).ok())
            else {
                break;
            };
            let parent_name = parent.attribute("NAME").unwrap_or(&parent_name).to_owned();
            for member in parent.children.iter().filter(|e| is_member(e)) {
                let declared = |e: &Element| {
                    is_member(e)
                        && (e.name == "METHOD") == (member.name == "METHOD")
                        && e.attribute("NAME")
                            .zip(member.attribute("NAME"))
                            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                };
                if let Some(redeclared) = definition.children.iter_mut().find(|e| declared(e)) {
                    // An override keeps the origin of the declaration.
                    set_attribute(redeclared, "PROPAGATED", "true");
                    let origin = member.attribute("CLASSORIGIN").unwrap_or(&parent_name).to_owned();
                    set_attribute(redeclared, "CLASSORIGIN", &origin);
                } else if !inherited.iter().any(declared) {
                    let mut member = member.clone();
                    set_attribute(&mut member, "PROPAGATED", "true");
                    if member.attribute("CLASSORIGIN").is_none() {
                        set_attribute(&mut member, "CLASSORIGIN", &parent_name);
                    }
                    inherited.push(member);
                }
            }
            superclass = parent.attribute("SUPERCLASS").map(str::to_owned);
        }
        if inherited.is_empty() {
            return Some(xml.to_owned());
        }
        // Qualifiers, then the properties (inherited first), then the methods.
        let own = std::mem::take(&mut definition.children);
        let (methods, rest): (Vec<Element>, Vec<Element>) = own.into_iter().partition(|e| e.name == "METHOD");
        let (properties, qualifiers): (Vec<Element>, Vec<Element>) = rest.into_iter().partition(is_member);
        let (inherited_methods, inherited_properties): (Vec<Element>, Vec<Element>) =
            inherited.into_iter().partition(|e| e.name == "METHOD");
        definition.children = qualifiers
            .into_iter()
            .chain(inherited_properties)
            .chain(properties)
            .chain(inherited_methods)
            .chain(methods)
            .collect();
        let mut out = String::new();
        write_element(&definition, &mut out);
        Some(out)
    }

    /// Implements `method` of `class`.
    pub fn on_method(&mut self, namespace: &str, class: &str, method: &str, handler: MethodHandler) {
        self.on_method_with_context(
            namespace,
            class,
            method,
            Box::new(move |target, input, _| handler(target, input)),
        );
    }

    /// Implements `method` of `class` with a handler that reads the context of the call (how a provider
    /// honors `__ProviderArchitecture`, say).
    pub fn on_method_with_context(
        &mut self,
        namespace: &str,
        class: &str,
        method: &str,
        handler: ContextMethodHandler,
    ) {
        self.methods.insert(
            format!("{}.{}", class_key(namespace, class), method.to_ascii_lowercase()),
            handler,
        );
    }

    pub(crate) fn method(&self, namespace: &str, class: &str, method: &str) -> Option<&ContextMethodHandler> {
        self.methods.get(&format!(
            "{}.{}",
            class_key(namespace, class),
            method.to_ascii_lowercase()
        ))
    }

    /// Queues the event `event` (an instance of an event class, such as `__InstanceCreationEvent`) for the
    /// subscriptions of `namespace`.
    /// Raises `event` in `namespace`. Pending events are bounded by [`MAX_PENDING_EVENTS`] per namespace: the
    /// oldest is dropped beyond it, as WMI drops events its consumers do not take in time.
    pub fn raise_event(&mut self, namespace: &str, event: Instance) {
        let pending = self.events.entry(normalize(namespace)).or_default();
        if pending.len() >= MAX_PENDING_EVENTS {
            pending.remove(0);
        }
        pending.push((self.next_event, event));
        self.next_event += 1;
    }

    /// Where a subscription created now starts reading events.
    pub(crate) fn event_cursor(&self) -> u64 {
        self.next_event
    }

    /// Up to `max` events of `namespace` raised at or after `cursor` that `query` selects, moving `cursor` past
    /// the events looked at. Events stay for the other subscriptions.
    pub(crate) fn take_events(
        &self,
        namespace: &str,
        query: &crate::wql::Query,
        cursor: &mut u64,
        max: usize,
    ) -> Vec<Instance> {
        let mut selected = Vec::new();
        for (sequence, event) in self.events.get(&normalize(namespace)).into_iter().flatten() {
            if selected.len() >= max {
                break;
            }
            if *sequence < *cursor {
                continue;
            }
            *cursor = sequence + 1;
            if is_of(event, &query.class) && query.selects(event) {
                selected.push(event.clone());
            }
        }
        selected
    }

    /// The instances of `class` in `namespace`.
    pub fn instances<'a>(&'a self, namespace: &str, class: &'a str) -> impl Iterator<Item = &'a Instance> + 'a {
        self.instances
            .get(&normalize(namespace))
            .into_iter()
            .flatten()
            .filter(move |i| is_of(i, class))
    }

    /// All the instances of `namespace`.
    pub(crate) fn instances_in<'a>(&'a self, namespace: &str) -> impl Iterator<Item = &'a Instance> + 'a {
        self.instances.get(&normalize(namespace)).into_iter().flatten()
    }

    /// The instance of `class` whose properties match all `selectors` (by text, ASCII case-insensitive).
    pub(crate) fn find(&self, namespace: &str, class: &str, selectors: &[(String, String)]) -> Option<&Instance> {
        self.instances
            .get(&normalize(namespace))?
            .iter()
            .find(|i| is_of(i, class) && matches(i, selectors))
    }

    /// How many instances of `class` match all `selectors`.
    pub(crate) fn matching(&self, namespace: &str, class: &str, selectors: &[(String, String)]) -> usize {
        self.instances.get(&normalize(namespace)).map_or(0, |instances| {
            instances
                .iter()
                .filter(|i| is_of(i, class) && matches(i, selectors))
                .count()
        })
    }

    /// The instance of `class` whose properties match all `selectors` (by text, ASCII case-insensitive).
    pub(crate) fn find_mut(
        &mut self,
        namespace: &str,
        class: &str,
        selectors: &[(String, String)],
    ) -> Option<&mut Instance> {
        self.instances
            .get_mut(&normalize(namespace))?
            .iter_mut()
            .find(|i| is_of(i, class) && matches(i, selectors))
    }

    /// Removes the instance that [`Repository::find_mut`] finds; whether there was one.
    pub(crate) fn remove(&mut self, namespace: &str, class: &str, selectors: &[(String, String)]) -> bool {
        let Some(instances) = self.instances.get_mut(&normalize(namespace)) else {
            return false;
        };
        let before = instances.len();
        instances.retain(|i| !(is_of(i, class) && matches(i, selectors)));
        instances.len() != before
    }
}

/// The namespaces and classes that exist.
impl Repository {
    /// The namespaces holding instances, classes or methods, and those created, normalized (`root/cimv2`).
    fn namespaces(&self) -> impl Iterator<Item = String> + '_ {
        let of_classes = (self.names.iter().chain(self.methods.keys()))
            .filter_map(|key| key.split_once(':').map(|(namespace, _)| namespace.to_owned()));
        let created = self.instances.iter().flat_map(|(namespace, instances)| {
            let children = instances.iter().filter(|instance| is_of(instance, NAMESPACE_CLASS));
            children.filter_map(move |child| Some(format!("{namespace}/{}", normalize(child.text("Name")?))))
        });
        self.instances.keys().cloned().chain(of_classes).chain(created)
    }

    /// Whether `class` exists in `namespace`: it is one of the system, or has or had an instance, keys, a definition or a
    /// method, or it is the superclass of another one.
    pub(crate) fn has_class(&self, namespace: &str, class: &str) -> bool {
        let key = class_key(namespace, class);
        let method = format!("{key}.");
        class.starts_with("__")
            || self.names.contains(&key)
            || self.methods.keys().any(|name| name.starts_with(&method))
            || !self.descendants(namespace, class).is_empty()
    }

    /// The instances of `__NAMESPACE` in `namespace`: those added, and the other namespaces right below it.
    pub(crate) fn child_instances(&self, namespace: &str) -> Vec<Instance> {
        let mut children: Vec<_> = self.instances(namespace, NAMESPACE_CLASS).cloned().collect();
        for name in self.child_namespaces(namespace) {
            let is_same = |child: &Instance| {
                child
                    .text("Name")
                    .is_some_and(|other| other.eq_ignore_ascii_case(&name))
            };
            if !children.iter().any(is_same) {
                children.push(Instance::new(NAMESPACE_CLASS, "").with("Name", Value::Text(name)));
            }
        }
        children
    }

    /// Whether `namespace` exists: it, or one of its descendants, holds instances, classes or methods.
    pub(crate) fn has_namespace(&self, namespace: &str) -> bool {
        let namespace = normalize(namespace);
        self.namespaces()
            .any(|known| known == namespace || known.starts_with(&format!("{namespace}/")))
    }

    /// The names of the child namespaces of `namespace` (`cimv2` for `root`), sorted.
    pub(crate) fn child_namespaces(&self, namespace: &str) -> Vec<String> {
        let prefix = format!("{}/", normalize(namespace));
        let mut children: Vec<String> = self
            .namespaces()
            .filter_map(|known| {
                known
                    .strip_prefix(&prefix)
                    .map(|rest| rest.split('/').next().unwrap_or(rest).to_owned())
            })
            .filter(|child| !child.is_empty())
            .collect();
        children.sort();
        children.dedup();
        children
    }
    /// Removes the class `class` of `namespace`, its subclasses and their instances; whether it was there.
    #[cfg(feature = "dcom")]
    pub(crate) fn remove_class(&mut self, namespace: &str, class: &str) -> bool {
        if self.class(namespace, class).is_none() {
            return false;
        }
        let mut doomed = self.descendants(namespace, class);
        doomed.push(class.to_ascii_lowercase());
        for class in &doomed {
            self.classes.remove(&class_key(namespace, class));
            self.names.remove(&class_key(namespace, class));
            self.keys.remove(&class_key(namespace, class));
            if let Some(instances) = self.instances.get_mut(&normalize(namespace)) {
                instances.retain(|instance| !is_of(instance, class));
            }
        }
        true
    }

    /// The classes of `namespace` that derive from `class`, directly or not (lower case).
    pub(crate) fn descendants(&self, namespace: &str, class: &str) -> Vec<String> {
        let parents: Vec<(String, String)> = self
            .classes_in(namespace)
            .filter_map(|xml| ironwmi_wsman::ClassSchema::from_element(&ironwmi_wsman::xml::parse(xml).ok()?).ok())
            .filter_map(|schema| {
                Some((
                    schema.name.to_ascii_lowercase(),
                    schema.superclass?.to_ascii_lowercase(),
                ))
            })
            .collect();
        let mut found = vec![class.to_ascii_lowercase()];
        let mut i = 0;
        while let Some(parent) = found.get(i).cloned() {
            for (child, p) in &parents {
                if *p == parent && !found.contains(child) {
                    found.push(child.clone());
                }
            }
            i += 1;
        }
        found.remove(0);
        found
    }

    /// The instances of `class` in `namespace`, and with `deep` those of the classes that derive from it.
    #[cfg(feature = "dcom")]
    pub(crate) fn instances_of<'a>(
        &'a self,
        namespace: &str,
        class: &'a str,
        deep: bool,
    ) -> impl Iterator<Item = &'a Instance> + 'a {
        let subclasses = if deep {
            self.descendants(namespace, class)
        } else {
            Vec::new()
        };
        self.instances_in(namespace).filter(move |instance| {
            is_of(instance, class) || subclasses.iter().any(|subclass| is_of(instance, subclass))
        })
    }

    /// The CIM-XML definitions of the classes of `namespace`.
    pub(crate) fn classes_in<'a>(&'a self, namespace: &str) -> impl Iterator<Item = &'a str> + 'a {
        let prefix = format!("{}:", normalize(namespace));
        self.classes
            .iter()
            .filter(move |(key, _)| key.starts_with(&prefix))
            .map(|(_, xml)| xml.as_str())
    }
}

pub(crate) fn matches(instance: &Instance, selectors: &[(String, String)]) -> bool {
    selectors.iter().all(|(name, expected)| {
        instance.get(name).is_some_and(|actual| match actual {
            Value::Reference(reference) => is_path_of(expected, reference),
            actual => value_text(actual).is_some_and(|actual| actual.eq_ignore_ascii_case(expected)),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{MAX_PENDING_EVENTS, Repository};
    use ironwmi_wsman::Instance;

    // With no subscription to take them, events used to pile up forever.
    #[test]
    fn pending_events_are_bounded() {
        let mut repository = Repository::new();
        for i in 0..=MAX_PENDING_EVENTS {
            repository.raise_event(
                "root\\cimv2",
                Instance::new("Event", "").with("N", ironwmi_wsman::Value::Text(i.to_string())),
            );
        }
        let pending = &repository.events["root/cimv2"];
        assert_eq!(pending.len(), MAX_PENDING_EVENTS);
        assert_eq!(pending[0].1.text("N"), Some("1"), "the oldest is dropped");
    }
}
