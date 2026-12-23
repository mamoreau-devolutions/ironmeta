//! `IWbemContext`: the property bag of a call, custom-marshaled as an IWbemContextBuffer ([MS-WMI] 2.2.13).

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_dcom::{MInterfacePointer, ObjRef, ObjRefKind};
use ironwmi_wmio::{ReadCursor, WriteBuf};

use crate::{CLSID_WBEM_CONTEXT_UNMARSHALER, IID_IWBEM_CONTEXT};

const VT_NULL: u16 = 1;
const VT_I2: u16 = 2;
const VT_I4: u16 = 3;
const VT_R4: u16 = 4;
const VT_R8: u16 = 5;
const VT_BSTR: u16 = 8;
const VT_BOOL: u16 = 11;
const VT_I1: u16 = 16;
const VT_UI1: u16 = 17;
const VT_UI2: u16 = 18;
const VT_UI4: u16 = 19;
const VT_ARRAY: u16 = 0x2000;

const CTX: &str = "IWbemContextBuffer";

/// The value of a context property: a VARIANT of one of the types [MS-WMI] 2.2.13.2 allows. `VT_UNKNOWN`
/// (an embedded object) is not supported.
#[derive(Debug, Clone, PartialEq)]
pub enum ContextValue {
    Null,
    I1(i8),
    Ui1(u8),
    I2(i16),
    Ui2(u16),
    Bool(bool),
    I4(i32),
    Ui4(u32),
    R4(f32),
    R8(f64),
    Bstr(String),
    /// An array (`VT_ARRAY`) of scalar values of one type, not empty.
    Array(Vec<ContextValue>),
}

impl From<bool> for ContextValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i32> for ContextValue {
    fn from(value: i32) -> Self {
        Self::I4(value)
    }
}

impl From<u32> for ContextValue {
    fn from(value: u32) -> Self {
        Self::Ui4(value)
    }
}

impl From<&str> for ContextValue {
    fn from(value: &str) -> Self {
        Self::Bstr(value.to_owned())
    }
}

impl From<String> for ContextValue {
    fn from(value: String) -> Self {
        Self::Bstr(value)
    }
}

impl<T: Into<Self>> From<Vec<T>> for ContextValue {
    fn from(items: Vec<T>) -> Self {
        Self::Array(items.into_iter().map(Into::into).collect())
    }
}

impl ContextValue {
    fn vt(&self) -> EncodeResult<u16> {
        Ok(match self {
            Self::Null => VT_NULL,
            Self::I1(_) => VT_I1,
            Self::Ui1(_) => VT_UI1,
            Self::I2(_) => VT_I2,
            Self::Ui2(_) => VT_UI2,
            Self::Bool(_) => VT_BOOL,
            Self::I4(_) => VT_I4,
            Self::Ui4(_) => VT_UI4,
            Self::R4(_) => VT_R4,
            Self::R8(_) => VT_R8,
            Self::Bstr(_) => VT_BSTR,
            Self::Array(items) => {
                let first = items
                    .first()
                    .ok_or_else(|| EncodeError::invalid_field(CTX, "PropertyValue", "an empty array"))?;
                let vt = first.vt()?;
                if vt & VT_ARRAY != 0 || items.iter().any(|item| item.vt().ok() != Some(vt)) {
                    return Err(EncodeError::invalid_field(
                        CTX,
                        "PropertyValue",
                        "an array of nested arrays or of mixed types",
                    ));
                }
                vt | VT_ARRAY
            }
        })
    }

    /// The octets of a scalar value: the 8-octet form outside arrays, the packed form inside.
    fn write_scalar(&self, dst: &mut WriteBuf, packed: bool) {
        let start = dst.len();
        match self {
            Self::Null | Self::Array(_) => {}
            Self::I1(v) => dst.write_i8(*v),
            Self::Ui1(v) => dst.write_u8(*v),
            Self::I2(v) => dst.write_i16(*v),
            Self::Ui2(v) => dst.write_u16(*v),
            Self::Bool(v) => dst.write_u16(if *v { 0xFFFF } else { 0 }),
            Self::I4(v) => dst.write_i32(*v),
            Self::Ui4(v) => dst.write_u32(*v),
            Self::R4(v) => {
                dst.write_u32(v.to_bits());
                if packed {
                    dst.write_u32(0);
                }
            }
            Self::R8(v) => dst.write_u64(v.to_bits()),
            Self::Bstr(s) => write_string(dst, s),
        }
        if !packed && !matches!(self, Self::Null | Self::Bstr(_) | Self::Array(_)) {
            dst.write_zeroes(8 - (dst.len() - start));
        }
    }

    fn element_size(vt: u16) -> u32 {
        match vt {
            VT_NULL => 0,
            VT_I1 | VT_UI1 => 1,
            VT_I2 | VT_UI2 | VT_BOOL => 2,
            VT_I4 | VT_UI4 | VT_BSTR => 4,
            _ => 8,
        }
    }

    fn read_scalar(vt: u16, src: &mut ReadCursor<'_>, packed: bool) -> DecodeResult<Self> {
        let size = if packed { Self::element_size(vt) as usize } else { 8 };
        let value = match vt {
            VT_NULL => return Ok(Self::Null),
            VT_BSTR => return Ok(Self::Bstr(read_string(src)?)),
            _ => src.read_slice(size).map_err(wmio)?,
        };
        let mut v = ReadCursor::new(value);
        Ok(match vt {
            VT_I1 => Self::I1(v.read_i8().map_err(wmio)?),
            VT_UI1 => Self::Ui1(v.read_u8().map_err(wmio)?),
            VT_I2 => Self::I2(v.read_i16().map_err(wmio)?),
            VT_UI2 => Self::Ui2(v.read_u16().map_err(wmio)?),
            VT_BOOL => Self::Bool(v.read_u16().map_err(wmio)? != 0),
            VT_I4 => Self::I4(v.read_i32().map_err(wmio)?),
            VT_UI4 => Self::Ui4(v.read_u32().map_err(wmio)?),
            VT_R4 => Self::R4(f32::from_bits(v.read_u32().map_err(wmio)?)),
            VT_R8 => Self::R8(f64::from_bits(v.read_u64().map_err(wmio)?)),
            _ => return Err(DecodeError::unsupported(CTX, format!("property type {vt:#06x}"))),
        })
    }
}

fn wmio(e: ironwmi_wmio::DecodeError) -> DecodeError {
    DecodeError::invalid_field(CTX, "property", e.to_string())
}

fn write_string(dst: &mut WriteBuf, s: &str) {
    let units: Vec<u16> = s.encode_utf16().collect();
    dst.write_u32(u32::try_from(units.len()).unwrap_or(u32::MAX));
    for unit in units {
        dst.write_u16(unit);
    }
}

fn read_string(src: &mut ReadCursor<'_>) -> DecodeResult<String> {
    let len = src.read_u32().map_err(wmio)? as usize;
    let bytes = src
        .read_slice(
            len.checked_mul(2)
                .ok_or_else(|| DecodeError::invalid_field(CTX, "StringLength", "too long"))?,
        )
        .map_err(wmio)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16(&units).map_err(|_| DecodeError::invalid_field(CTX, "IWbemContextString", "invalid UTF-16"))
}

/// An `IWbemContext` object: named properties sent with a call, such as `__ProviderArchitecture` (`I4` 32 or
/// 64), `__RequiredArchitecture` (`Bool`) or `__CorrelationId` (`Bstr`), or provider-specific ones.
#[derive(Debug, Clone, PartialEq)]
pub struct WbemContext {
    /// The GUID of the buffer (`NumGuids` is 1).
    pub guid: Uuid,
    pub properties: Vec<(String, ContextValue)>,
}

impl WbemContext {
    pub fn new(guid: Uuid) -> Self {
        Self {
            guid,
            properties: Vec::new(),
        }
    }

    /// Adds or replaces the property `name`.
    #[must_use]
    pub fn with(mut self, name: impl Into<String>, value: ContextValue) -> Self {
        self.set(name, value);
        self
    }

    /// Adds or replaces the property `name` (compared case-insensitively).
    pub fn set(&mut self, name: impl Into<String>, value: ContextValue) {
        let name = name.into();
        match self.properties.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            Some(slot) => slot.1 = value,
            None => self.properties.push((name, value)),
        }
    }

    pub fn get(&self, name: &str) -> Option<&ContextValue> {
        self.properties
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// The IWbemContextBuffer.
    pub fn encode(&self) -> EncodeResult<Vec<u8>> {
        let mut dst = WriteBuf::new();
        dst.write_u32(1);
        dst.write_slice(&self.guid.to_le_bytes());
        dst.write_u32(
            u32::try_from(self.properties.len())
                .map_err(|_| EncodeError::invalid_field(CTX, "NumProps", "too many properties"))?,
        );
        for (name, value) in &self.properties {
            write_string(&mut dst, name);
            dst.write_u32(0);
            let vt = value.vt()?;
            dst.write_u16(vt);
            match value {
                ContextValue::Array(items) => {
                    dst.write_u32(u32::try_from(items.len()).unwrap_or(u32::MAX));
                    dst.write_u32(ContextValue::element_size(vt & !VT_ARRAY));
                    for item in items {
                        item.write_scalar(&mut dst, true);
                    }
                }
                scalar => scalar.write_scalar(&mut dst, false),
            }
        }
        Ok(dst.into_inner())
    }

    pub fn decode(buffer: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(buffer);
        let guids = src.read_u32().map_err(wmio)?;
        if guids != 1 {
            return Err(DecodeError::invalid_field(
                CTX,
                "NumGuids",
                format!("{guids} instead of 1"),
            ));
        }
        let guid = Uuid::from_le_bytes(src.read_array::<16>().map_err(wmio)?);
        let count = src.read_u32().map_err(wmio)? as usize;
        let mut properties = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let name = read_string(&mut src)?;
            let _flags = src.read_u32().map_err(wmio)?;
            let vt = src.read_u16().map_err(wmio)?;
            let value = if vt & VT_ARRAY != 0 {
                let len = src.read_u32().map_err(wmio)? as usize;
                let _size = src.read_u32().map_err(wmio)?;
                // Every element takes octets (a string at least its length), so the count is bounded by what
                // is left; an array of VT_NULL, which would take none, is refused.
                let element = vt & !VT_ARRAY;
                let size = ContextValue::element_size(element) as usize;
                if size == 0 || len.checked_mul(size).is_none_or(|total| total > src.remaining().len()) {
                    return Err(DecodeError::invalid_field(
                        CTX,
                        "ArrayLength",
                        format!("{len} elements of type {element:#06x} do not fit in the buffer"),
                    ));
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(ContextValue::read_scalar(element, &mut src, true)?);
                }
                ContextValue::Array(items)
            } else {
                ContextValue::read_scalar(vt, &mut src, false)?
            };
            properties.push((name, value));
        }
        Ok(Self { guid, properties })
    }

    /// Decodes a custom-marshaled `IWbemContext` reference, as a call carries its context.
    pub fn from_interface(pointer: &MInterfacePointer) -> DecodeResult<Self> {
        let ObjRefKind::Custom { object_data, .. } = pointer.objref()?.kind else {
            return Err(DecodeError::unsupported(
                CTX,
                "an IWbemContext that is not custom-marshaled",
            ));
        };
        Self::decode(&object_data)
    }

    /// Custom-marshals the context as an `IWbemContext` reference.
    pub fn to_interface(&self) -> EncodeResult<MInterfacePointer> {
        Ok(MInterfacePointer::from_objref(&ObjRef {
            iid: IID_IWBEM_CONTEXT,
            kind: ObjRefKind::Custom {
                clsid: CLSID_WBEM_CONTEXT_UNMARSHALER,
                object_data: self.encode()?,
            },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_layout() {
        let context = WbemContext::new(Uuid::new(1, 2, 3, [4; 8]))
            .with("__ProviderArchitecture", ContextValue::I4(32))
            .with("__RequiredArchitecture", ContextValue::Bool(true))
            .with("__CorrelationId", ContextValue::Bstr("id".into()))
            .with(
                "Numbers",
                ContextValue::Array(vec![ContextValue::Ui4(1), ContextValue::Ui4(2)]),
            )
            .with("Names", ContextValue::Array(vec![ContextValue::Bstr("a".into())]))
            .with("Nothing", ContextValue::Null)
            .with("Real", ContextValue::R4(1.5));
        let bytes = context.encode().unwrap();
        assert_eq!(bytes[..4], [1, 0, 0, 0]);
        assert_eq!(bytes[20..24], [7, 0, 0, 0]);
        // "__ProviderArchitecture": 22 characters, flags, VT_I4, 8-octet value.
        let value = 24 + 4 + 44 + 4;
        assert_eq!(bytes[value..value + 2], [3, 0]);
        assert_eq!(bytes[value + 2..value + 10], [32, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(WbemContext::decode(&bytes).unwrap(), context);
        assert_eq!(context.get("__requiredarchitecture"), Some(&ContextValue::Bool(true)));
        assert!(
            WbemContext::new(Uuid::new(0, 0, 0, [0; 8]))
                .with(
                    "Bad",
                    ContextValue::Array(vec![ContextValue::I4(1), ContextValue::Bool(true)])
                )
                .encode()
                .is_err()
        );
    }

    #[test]
    fn array_counts_are_bounded() {
        let mut bytes = WbemContext::new(Uuid::new(0, 0, 0, [0; 8]))
            .with("Numbers", ContextValue::Array(vec![ContextValue::Ui4(1)]))
            .encode()
            .unwrap();
        // NumGuids, GUID, count, name (7 characters), flags, VT: then the array length.
        let len_at = 4 + 16 + 4 + 4 + 14 + 4 + 2;
        bytes[len_at..len_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(WbemContext::decode(&bytes).is_err());
        // An array of VT_NULL takes no octets per element: refused.
        let vt_at = len_at - 2;
        bytes[vt_at..vt_at + 2].copy_from_slice(&(VT_ARRAY | VT_NULL).to_le_bytes());
        assert!(WbemContext::decode(&bytes).is_err());
    }
}
