//! Class definitions for JavaScript, the same for DCOM and WinRM.

use ironwmi_winrm::wsman::{ClassSchema, PropertySchema, cim_type_name};
use js_sys::{Array, Object, Reflect};
use wasm_bindgen::JsValue;

fn set(object: &Object, key: &str, value: &JsValue) {
    let _ = Reflect::set(object, &JsValue::from_str(key), value);
}

fn text_or_null(text: Option<&str>) -> JsValue {
    text.map_or(JsValue::NULL, JsValue::from_str)
}

/// `{ name, type, className, key, embedded }`, and `in` / `out` for a parameter: `type` is the CIM-XML type
/// (`uint32`, `string[]`, `reference`), `className` the class of a reference or embedded instance.
fn property_to_js(property: &PropertySchema, parameter: bool) -> JsValue {
    let object = Object::new();
    set(&object, "name", &JsValue::from_str(&property.name));
    set(&object, "type", &JsValue::from_str(&cim_type_name(property.ty)));
    set(&object, "className", &text_or_null(property.class.as_deref()));
    set(&object, "key", &JsValue::from_bool(property.key));
    set(&object, "embedded", &JsValue::from_bool(property.embedded));
    if parameter {
        set(&object, "in", &JsValue::from_bool(property.input));
        set(&object, "out", &JsValue::from_bool(property.output));
    }
    object.into()
}

/// `{ name, superclass, properties, methods }`, each method `{ name, returnType, isStatic, parameters }`
/// (`returnType` null for `void`), the properties sorted by name.
pub(crate) fn schema_to_js(schema: &ClassSchema) -> JsValue {
    let object = Object::new();
    set(&object, "name", &JsValue::from_str(&schema.name));
    set(&object, "superclass", &text_or_null(schema.superclass.as_deref()));
    let mut properties: Vec<&PropertySchema> = schema.properties.iter().collect();
    properties.sort_by_key(|p| p.name.to_ascii_lowercase());
    let properties: Array = properties.into_iter().map(|p| property_to_js(p, false)).collect();
    set(&object, "properties", &properties);
    let methods: Array = schema
        .methods
        .iter()
        .map(|method| {
            let entry = Object::new();
            set(&entry, "name", &JsValue::from_str(&method.name));
            let returns = method.return_type.map(cim_type_name);
            set(&entry, "returnType", &text_or_null(returns.as_deref()));
            set(&entry, "isStatic", &JsValue::from_bool(method.is_static));
            let parameters: Array = method.parameters.iter().map(|p| property_to_js(p, true)).collect();
            set(&entry, "parameters", &parameters);
            JsValue::from(entry)
        })
        .collect();
    set(&object, "methods", &methods);
    object.into()
}
