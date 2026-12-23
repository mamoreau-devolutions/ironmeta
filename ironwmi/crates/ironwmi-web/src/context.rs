//! The WMI context of a session (`IWbemContext` properties) from a JavaScript object: sent as an
//! `IWbemContext` over DCOM, as `wmi:` options over WinRM.

use ironwmi_async::pdu::ContextValue;
use js_sys::{Array, Object};
use wasm_bindgen::JsValue;

fn error(message: impl core::fmt::Display) -> JsValue {
    JsValue::from(js_sys::Error::new(&message.to_string()))
}

/// The properties of a context object (`{ __ProviderArchitecture: 32, __RequiredArchitecture: true }`):
/// booleans are `VT_BOOL`, integers that fit in 32 bits `VT_I4`, other numbers `VT_R8`, strings `VT_BSTR`,
/// and non-empty arrays of one of those `VT_ARRAY`.
pub(crate) fn properties(object: &Object) -> Result<Vec<(String, ContextValue)>, JsValue> {
    let mut context = Vec::new();
    for entry in Object::entries(object).iter() {
        let entry = Array::from(&entry);
        let name = entry
            .get(0)
            .as_string()
            .ok_or_else(|| error("a context property name"))?;
        let value = value(&entry.get(1), true).map_err(|e| {
            error(format!(
                "context property {name}: {}",
                e.as_string().unwrap_or_default()
            ))
        })?;
        context.push((name, value));
    }
    Ok(context)
}

/// A JavaScript value as a context property value (`array`: whether an array is allowed here).
fn value(value: &JsValue, array: bool) -> Result<ContextValue, JsValue> {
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
            .map(|item| self::value(&item, false))
            .collect::<Result<Vec<_>, _>>()?;
        if items.is_empty() {
            return Err(error("an empty array"));
        }
        return Ok(ContextValue::Array(items));
    }
    Err(error("not a boolean, number, string or array of them"))
}
