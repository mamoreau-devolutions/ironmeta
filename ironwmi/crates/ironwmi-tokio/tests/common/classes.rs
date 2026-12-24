//! The classes of a test server, written in short.

use std::sync::{Arc, Mutex};

use ironwmi_server::Repository;
use ironwmi_server::wsman::{Instance, Value};

/// `name` or `*name`, a key, with its type, as `uint32`, `string[]`, `reference`, or `string<Class>` for an embedded object.
fn member(tag: &str, declaration: &str, more: &str) -> String {
    let (name, ty) = declaration.split_once(':').expect("name:type");
    let (name, mut qualifiers) = match name.strip_prefix('*') {
        Some(name) => (
            name,
            r#"<QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#.to_owned(),
        ),
        None => (name, String::new()),
    };
    let (ty, array) = ty.strip_suffix("[]").map_or((ty, ""), |ty| (ty, ".ARRAY"));
    let ty = match ty.split_once('<') {
        Some((ty, class)) => {
            let class = class.trim_end_matches('>');
            qualifiers +=
                &format!(r#"<QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>{class}</VALUE></QUALIFIER>"#);
            ty
        }
        None => ty,
    };
    if ty == "reference" {
        return format!(r#"<{tag}.REFERENCE NAME="{name}">{qualifiers}{more}</{tag}.REFERENCE>"#);
    }
    format!(r#"<{tag}{array} NAME="{name}" TYPE="{ty}">{qualifiers}{more}</{tag}{array}>"#)
}

pub(crate) fn method(name: &str, is_static: bool, inputs: &[&str], outputs: &[&str]) -> String {
    let direction =
        |direction| format!(r#"<QUALIFIER NAME="{direction}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"#);
    let inputs = inputs.iter().map(|p| member("PARAMETER", p, &direction("In")));
    let outputs = outputs.iter().map(|p| member("PARAMETER", p, &direction("Out")));
    let parameters: String = inputs.chain(outputs).collect();
    let is_static = if is_static { &direction("static") } else { "" };
    format!(r#"<METHOD NAME="{name}" TYPE="uint32">{is_static}{parameters}</METHOD>"#)
}

pub(crate) fn add_class(
    repository: &mut Repository,
    namespace: &str,
    name: &str,
    properties: &[&str],
    methods: &[String],
) {
    let properties: String = properties.iter().map(|p| member("PROPERTY", p, "")).collect();
    let xml = format!(r#"<CLASS NAME="{name}">{properties}{}</CLASS>"#, methods.concat());
    repository.add_class(namespace, &xml).expect("class");
    let keys: Vec<_> = properties_keys(&xml);
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    repository.set_keys(namespace, name, &keys);
}

/// The names of the properties with the qualifier `key`.
fn properties_keys(xml: &str) -> Vec<String> {
    let (_, class) = xml.split_once('>').expect("class");
    let keys = class.split("<PROPERTY").filter(|p| p.contains(r#"NAME="key""#));
    let name = |p: &str| Some(p.split_once("NAME=\"")?.1.split_once('"')?.0.to_owned());
    keys.filter_map(name).collect()
}

pub(crate) fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

pub(crate) fn object(class: &str, properties: &[(&str, &str)]) -> Instance {
    let with = |object: Instance, (name, value): &(&str, &str)| object.with(*name, text(value));
    properties.iter().fold(Instance::new(class, ""), with)
}

pub(crate) fn texts(input: &Instance, name: &str) -> String {
    match input.get(name) {
        Some(Value::Array(items)) => {
            let item = |item: &Value| match item {
                Value::Text(text) => text.clone(),
                other => panic!("{other:?}"),
            };
            items.iter().map(item).collect::<Vec<_>>().join("+")
        }
        // An array of one item.
        Some(Value::Text(text)) => text.clone(),
        None | Some(Value::Null) => "-".to_owned(),
        other => panic!("{other:?}"),
    }
}

pub(crate) type Calls = Arc<Mutex<Vec<String>>>;

/// With the namespace that the client is on.
pub(crate) fn repository() -> Repository {
    let mut repository = Repository::new();
    add_class(&mut repository, "root\\cimv2", "Other", &[], &[]);
    repository
}

/// Writes a call down, as `name Method First=1 Second=a+b Third={Inner=2}`, without the arguments that have no value.
pub(crate) fn record(calls: &Calls, name: &str, method: &str, input: &Instance) {
    let call = format!("{name} {method} {}", members(input));
    calls.lock().expect("lock").push(call.trim_end().to_owned());
}

fn members(object: &Instance) -> String {
    let mut members: Vec<_> = object.properties.iter().filter(|(_, v)| *v != Value::Null).collect();
    members.sort_by_key(|(name, _)| name.clone());
    let members = members.iter().map(|(name, value)| format!("{name}={}", written(value)));
    members.collect::<Vec<_>>().join(" ")
}

fn written(value: &Value) -> String {
    match value {
        Value::Text(text) => text.clone(),
        Value::Array(items) => items.iter().map(written).collect::<Vec<_>>().join("+"),
        Value::Instance(object) => format!("{{{}}}", members(object)),
        other => panic!("{other:?}"),
    }
}
