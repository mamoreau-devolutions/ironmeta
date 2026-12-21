//! SQL values to and from JavaScript.

use ironsql_async::SqlValue;
use js_sys::{BigInt, Uint8Array};
use wasm_bindgen::{JsCast as _, JsValue};

/// A JavaScript parameter as a SQL value: `null`/`undefined` → NULL, boolean → bit, an integer number → int (or
/// bigint beyond 32 bits), other numbers → float, `BigInt` → bigint, string → nvarchar, `Uint8Array` → varbinary.
pub(crate) fn from_js(value: &JsValue) -> Result<SqlValue, String> {
    if value.is_null() || value.is_undefined() {
        Ok(SqlValue::Null)
    } else if let Some(flag) = value.as_bool() {
        Ok(SqlValue::Bit(flag))
    } else if let Some(number) = value.as_f64() {
        if number.fract() == 0.0 && number.abs() <= 9_007_199_254_740_991.0 {
            #[expect(clippy::cast_possible_truncation, reason = "an integer within the safe range")]
            let integer = number as i64;
            Ok(i32::try_from(integer).map_or(SqlValue::BigInt(integer), SqlValue::Int))
        } else {
            Ok(SqlValue::Float(number))
        }
    } else if value.is_bigint() {
        let big: BigInt = value.clone().unchecked_into();
        i64::try_from(big)
            .map(SqlValue::BigInt)
            .map_err(|_| String::from("a BigInt parameter is outside the bigint range"))
    } else if let Some(text) = value.as_string() {
        Ok(SqlValue::String(text))
    } else if value.is_instance_of::<Uint8Array>() {
        Ok(SqlValue::Binary(Uint8Array::from(value.clone()).to_vec()))
    } else {
        Err(String::from(
            "a parameter must be null, a boolean, a number, a BigInt, a string or a Uint8Array",
        ))
    }
}

/// A SQL value for JavaScript: NULL → `null`, bit → boolean, integers up to int and floats → number, bigint →
/// `BigInt`, binary → `Uint8Array`, the rest (decimal, money, dates, GUIDs, XML, ...) → its text.
pub(crate) fn to_js(value: &SqlValue) -> JsValue {
    match value {
        SqlValue::Null => JsValue::NULL,
        SqlValue::Bit(flag) => JsValue::from_bool(*flag),
        SqlValue::TinyInt(v) => JsValue::from(*v),
        SqlValue::SmallInt(v) => JsValue::from(*v),
        SqlValue::Int(v) => JsValue::from(*v),
        SqlValue::BigInt(v) => BigInt::from(*v).into(),
        SqlValue::Real(v) => JsValue::from(*v),
        SqlValue::Float(v) => JsValue::from(*v),
        SqlValue::Binary(bytes) | SqlValue::Udt(bytes) => Uint8Array::from(bytes.as_slice()).into(),
        SqlValue::String(text) | SqlValue::Xml(text) | SqlValue::Json(text) => JsValue::from_str(text),
        SqlValue::Variant(inner) => to_js(inner),
        other => JsValue::from_str(&other.to_string()),
    }
}
