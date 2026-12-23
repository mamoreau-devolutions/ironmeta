//! JavaScript values typed as CIM values, by the type of the property or parameter they are given to.
//!
//! JavaScript has one number type, so the CIM type decides: a number becomes the integer type of the property
//! when it is a whole number in range, a real for real types; a string is accepted for 64-bit integers (which
//! WMI scripting returns as strings, since they do not fit a JavaScript number), date-times and references.

use ironwmi_wmio::{CimBaseType, CimType, CimValue};

/// A JavaScript value, as far as CIM needs it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Loose {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Loose>),
}

/// `value` as a CIM value of type `ty`; `None` for null (the property keeps no value).
pub(crate) fn coerce(value: Loose, ty: CimType) -> Result<Option<CimValue>, String> {
    if value == Loose::Null {
        return Ok(None);
    }
    if ty.array {
        let Loose::List(items) = value else {
            return Err(format!("expected an array of {:?}", ty.base));
        };
        let items = items
            .into_iter()
            .map(|item| match item {
                Loose::Null if CimType::scalar(ty.base).is_heap_ref() => Ok(CimValue::Null),
                item => scalar(item, ty.base),
            })
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Some(CimValue::Array(items)));
    }
    scalar(value, ty.base).map(Some)
}

fn scalar(value: Loose, base: CimBaseType) -> Result<CimValue, String> {
    let mismatch = |value: &Loose| format!("{value:?} is not a {base:?}");
    Ok(match base {
        CimBaseType::Boolean => match value {
            Loose::Bool(b) => CimValue::Boolean(b),
            other => return Err(mismatch(&other)),
        },
        CimBaseType::String => match value {
            Loose::Text(s) => CimValue::String(s),
            other => return Err(mismatch(&other)),
        },
        CimBaseType::DateTime => match value {
            Loose::Text(s) => CimValue::DateTime(s),
            other => return Err(mismatch(&other)),
        },
        CimBaseType::Reference => match value {
            Loose::Text(s) => CimValue::Reference(s),
            other => return Err(mismatch(&other)),
        },
        CimBaseType::Real32 | CimBaseType::Real64 => {
            let n = match &value {
                Loose::Number(n) => *n,
                Loose::Text(s) => s.trim().parse::<f64>().map_err(|_| mismatch(&value))?,
                other => return Err(mismatch(other)),
            };
            if base == CimBaseType::Real64 {
                CimValue::Real64(n)
            } else {
                #[expect(clippy::cast_possible_truncation, reason = "a JavaScript number given to a real32")]
                CimValue::Real32(n as f32)
            }
        }
        CimBaseType::Char16 => match &value {
            Loose::Text(s) => {
                let mut units = s.encode_utf16();
                match (units.next(), units.next()) {
                    (Some(unit), None) => CimValue::Char16(unit),
                    _ => return Err(mismatch(&value)),
                }
            }
            Loose::Number(_) => CimValue::Char16(u16::try_from(integer(&value)?).map_err(|_| mismatch(&value))?),
            other => return Err(mismatch(other)),
        },
        CimBaseType::Object => return Err("embedded objects cannot be given from JavaScript".to_owned()),
        integer_type => {
            let n = integer(&value)?;
            let out_of_range = || format!("{n} does not fit a {integer_type:?}");
            match integer_type {
                CimBaseType::Sint8 => CimValue::Sint8(i8::try_from(n).map_err(|_| out_of_range())?),
                CimBaseType::Uint8 => CimValue::Uint8(u8::try_from(n).map_err(|_| out_of_range())?),
                CimBaseType::Sint16 => CimValue::Sint16(i16::try_from(n).map_err(|_| out_of_range())?),
                CimBaseType::Uint16 => CimValue::Uint16(u16::try_from(n).map_err(|_| out_of_range())?),
                CimBaseType::Sint32 => CimValue::Sint32(i32::try_from(n).map_err(|_| out_of_range())?),
                CimBaseType::Uint32 => CimValue::Uint32(u32::try_from(n).map_err(|_| out_of_range())?),
                CimBaseType::Sint64 => CimValue::Sint64(i64::try_from(n).map_err(|_| out_of_range())?),
                _ => CimValue::Uint64(u64::try_from(n).map_err(|_| out_of_range())?),
            }
        }
    })
}

/// The largest integer a JavaScript number holds exactly (`Number.MAX_SAFE_INTEGER`).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// A whole number: a JavaScript number that is one (and exact), or a decimal string.
fn integer(value: &Loose) -> Result<i128, String> {
    match value {
        Loose::Number(n) if n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER =>
        {
            #[expect(clippy::cast_possible_truncation, reason = "a whole number within 2^53")]
            Ok(*n as i128)
        }
        Loose::Number(n) => Err(format!("{n} is not a whole number a JavaScript number holds exactly")),
        Loose::Text(s) => s.trim().parse::<i128>().map_err(|_| format!("{s:?} is not an integer")),
        other => Err(format!("{other:?} is not an integer")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_type(base: CimBaseType) -> CimType {
        CimType { base, array: false }
    }

    #[test]
    fn integers_follow_the_property_type() {
        let uint32 = scalar_type(CimBaseType::Uint32);
        assert_eq!(coerce(Loose::Number(5.0), uint32), Ok(Some(CimValue::Uint32(5))));
        assert!(coerce(Loose::Number(-1.0), uint32).is_err());
        assert!(coerce(Loose::Number(1.5), uint32).is_err());
        assert_eq!(
            coerce(
                Loose::Text("18446744073709551615".into()),
                scalar_type(CimBaseType::Uint64)
            ),
            Ok(Some(CimValue::Uint64(u64::MAX)))
        );
        assert!(coerce(Loose::Number(2.0_f64.powi(60)), scalar_type(CimBaseType::Sint64)).is_err());
        assert_eq!(
            coerce(Loose::Number(-3.0), scalar_type(CimBaseType::Sint8)),
            Ok(Some(CimValue::Sint8(-3)))
        );
        assert!(coerce(Loose::Text("x".into()), scalar_type(CimBaseType::Sint16)).is_err());
    }

    #[test]
    fn other_types() {
        assert_eq!(coerce(Loose::Null, scalar_type(CimBaseType::String)), Ok(None));
        assert_eq!(
            coerce(Loose::Number(0.5), scalar_type(CimBaseType::Real32)),
            Ok(Some(CimValue::Real32(0.5)))
        );
        assert_eq!(
            coerce(Loose::Bool(true), scalar_type(CimBaseType::Boolean)),
            Ok(Some(CimValue::Boolean(true)))
        );
        assert!(coerce(Loose::Text("true".into()), scalar_type(CimBaseType::Boolean)).is_err());
        assert_eq!(
            coerce(
                Loose::Text("20261220000000.000000+000".into()),
                scalar_type(CimBaseType::DateTime)
            ),
            Ok(Some(CimValue::DateTime("20261220000000.000000+000".into())))
        );
        assert_eq!(
            coerce(Loose::Text("A".into()), scalar_type(CimBaseType::Char16)),
            Ok(Some(CimValue::Char16(65)))
        );
        assert!(coerce(Loose::Text("x".into()), scalar_type(CimBaseType::Object)).is_err());
        let strings = CimType {
            base: CimBaseType::String,
            array: true,
        };
        assert_eq!(
            coerce(Loose::List(vec![Loose::Text("a".into())]), strings),
            Ok(Some(CimValue::Array(vec![CimValue::String("a".into())])))
        );
        assert!(coerce(Loose::Text("a".into()), strings).is_err());
    }
}
