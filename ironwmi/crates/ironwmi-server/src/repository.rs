//! The in-memory WMI repository: instances by namespace and class, keys, method handlers and events.

use std::collections::HashMap;

use ironwmi_wsman::{Fault, Instance, Value};

/// A method implementation: receives the target instance (`None` for a static call) and the input
/// parameters, returns the output parameters (`ReturnValue` included) or a fault.
pub type MethodHandler =
    Box<dyn Fn(Option<&Instance>, &Instance) -> Result<Vec<(String, Value)>, Fault> + Send + Sync + 'static>;

/// Instances by namespace and class, the key properties of classes and the method handlers.
#[derive(Default)]
pub struct Repository {
    /// Instances by normalized namespace (`root/cimv2`, lower case).
    instances: HashMap<String, Vec<Instance>>,
    /// Key property names by `namespace:class` (lower case).
    keys: HashMap<String, Vec<String>>,
    /// Handlers by `namespace:class.method` (lower case).
    methods: HashMap<String, MethodHandler>,
    /// Pending events by namespace, delivered to the subscriptions whose query selects their class.
    pub(crate) events: HashMap<String, Vec<Instance>>,
}

impl core::fmt::Debug for Repository {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Repository")
            .field("instances", &self.instances)
            .field("keys", &self.keys)
            .field("methods", &self.methods.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// `root\cimv2`, `root/cimv2` and `ROOT/CIMV2` are the same namespace.
pub(crate) fn normalize(namespace: &str) -> String {
    namespace.replace('\\', "/").trim_matches('/').to_ascii_lowercase()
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

impl Repository {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `instance` (whose `class_name` must be set) to `namespace`.
    pub fn add(&mut self, namespace: &str, instance: Instance) {
        self.instances.entry(normalize(namespace)).or_default().push(instance);
    }

    /// Declares the key properties of `class`, which make the selectors of the references `Create` returns.
    pub fn set_keys(&mut self, namespace: &str, class: &str, keys: &[&str]) {
        self.keys.insert(
            class_key(namespace, class),
            keys.iter().map(|k| (*k).to_owned()).collect(),
        );
    }

    /// The key properties of `class`; empty when not declared.
    pub fn keys(&self, namespace: &str, class: &str) -> &[String] {
        self.keys.get(&class_key(namespace, class)).map_or(&[], Vec::as_slice)
    }

    /// Implements `method` of `class`.
    pub fn on_method(&mut self, namespace: &str, class: &str, method: &str, handler: MethodHandler) {
        self.methods.insert(
            format!("{}.{}", class_key(namespace, class), method.to_ascii_lowercase()),
            handler,
        );
    }

    pub(crate) fn method(&self, namespace: &str, class: &str, method: &str) -> Option<&MethodHandler> {
        self.methods.get(&format!(
            "{}.{}",
            class_key(namespace, class),
            method.to_ascii_lowercase()
        ))
    }

    /// Queues the event `event` (an instance of an event class, such as `__InstanceCreationEvent`) for the
    /// subscriptions of `namespace`.
    pub fn raise_event(&mut self, namespace: &str, event: Instance) {
        self.events.entry(normalize(namespace)).or_default().push(event);
    }

    /// The instances of `class` in `namespace`.
    pub fn instances<'a>(&'a self, namespace: &str, class: &'a str) -> impl Iterator<Item = &'a Instance> + 'a {
        self.instances
            .get(&normalize(namespace))
            .into_iter()
            .flatten()
            .filter(move |i| is_of(i, class))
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

pub(crate) fn matches(instance: &Instance, selectors: &[(String, String)]) -> bool {
    selectors.iter().all(|(name, expected)| {
        instance
            .get(name)
            .and_then(value_text)
            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
    })
}
