//! CIM types and values ([MS-WMIO] 2.2.71 EncodedValue, 2.2.79 Encoded-Array, 2.2.82 CimType).

use ironwmi_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::datetime::CimDateTime;
use crate::heap::{HeapBuilder, HeapReader, NULL_REF};
use crate::object::ObjectBlock;

/// The base type of a CIM value ([MS-WMIO] 2.2.82, `CimBaseType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CimBaseType {
    Sint8 = 16,
    Uint8 = 17,
    Sint16 = 2,
    Uint16 = 18,
    Sint32 = 3,
    Uint32 = 19,
    Sint64 = 20,
    Uint64 = 21,
    Real32 = 4,
    Real64 = 5,
    Boolean = 11,
    String = 8,
    DateTime = 101,
    Reference = 102,
    Char16 = 103,
    Object = 13,
}

impl CimBaseType {
    /// Returns the base type of the given low octet of a `CimType`, if known.
    pub const fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            16 => Self::Sint8,
            17 => Self::Uint8,
            2 => Self::Sint16,
            18 => Self::Uint16,
            3 => Self::Sint32,
            19 => Self::Uint32,
            20 => Self::Sint64,
            21 => Self::Uint64,
            4 => Self::Real32,
            5 => Self::Real64,
            11 => Self::Boolean,
            8 => Self::String,
            101 => Self::DateTime,
            102 => Self::Reference,
            103 => Self::Char16,
            13 => Self::Object,
            _ => return None,
        })
    }

    /// Size, in octets, of a value of this type in a ValueTable, a qualifier or an Encoded-Array.
    ///
    /// Strings, date-times, references and objects are stored as a 32-bit `HeapRef`.
    pub const fn inline_size(self) -> usize {
        match self {
            Self::Sint8 | Self::Uint8 => 1,
            Self::Sint16 | Self::Uint16 | Self::Boolean | Self::Char16 => 2,
            Self::Sint64 | Self::Uint64 | Self::Real64 => 8,
            Self::Sint32
            | Self::Uint32
            | Self::Real32
            | Self::String
            | Self::DateTime
            | Self::Reference
            | Self::Object => 4,
        }
    }
}

/// A CIM type: a base type, optionally an array of it ([MS-WMIO] 2.2.82).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CimType {
    pub base: CimBaseType,
    pub array: bool,
}

impl CimType {
    /// `CimArrayFlag` (0x2000).
    pub const ARRAY_FLAG: u32 = 0x2000;
    /// The `Inherited` bit of a `PropertyType` (0x4000, [MS-WMIO] 2.2.32).
    pub const INHERITED_FLAG: u32 = 0x4000;

    pub const fn scalar(base: CimBaseType) -> Self {
        Self { base, array: false }
    }

    pub const fn array_of(base: CimBaseType) -> Self {
        Self { base, array: true }
    }

    /// Decodes a 32-bit `CimType`; the `Inherited` bit and the upper 16 bits are ignored.
    pub fn from_u32(context: &'static str, value: u32) -> DecodeResult<Self> {
        let low = (value & 0xFF) as u8;
        let base = CimBaseType::from_u8(low)
            .ok_or_else(|| DecodeError::invalid_field(context, "CimType", format!("unknown CIM type {value:#x}")))?;
        Ok(Self {
            base,
            array: value & Self::ARRAY_FLAG != 0,
        })
    }

    /// The 32-bit wire value.
    pub const fn to_u32(self) -> u32 {
        self.base as u32 | if self.array { Self::ARRAY_FLAG } else { 0 }
    }

    /// Size, in octets, of a value of this type in a ValueTable or a qualifier (4 for arrays).
    pub const fn inline_size(self) -> usize {
        if self.array { 4 } else { self.base.inline_size() }
    }

    /// Whether the value of this type is stored in a heap and referenced by a `HeapRef`.
    pub const fn is_heap_ref(self) -> bool {
        self.array
            || matches!(
                self.base,
                CimBaseType::String | CimBaseType::DateTime | CimBaseType::Reference | CimBaseType::Object
            )
    }
}

impl From<CimBaseType> for CimType {
    fn from(base: CimBaseType) -> Self {
        Self::scalar(base)
    }
}

/// A CIM value.
///
/// Date-times and references are strings with their own variants, so that the [`CimType`] of a value is
/// implied; date-time strings use the DMTF format ([MS-WMIO] 2.3.1) and references are object paths
/// ([MS-WMIO] 2.3.2).
#[derive(Debug, Clone, PartialEq)]
pub enum CimValue {
    Sint8(i8),
    Uint8(u8),
    Sint16(i16),
    Uint16(u16),
    Sint32(i32),
    Uint32(u32),
    Sint64(i64),
    Uint64(u64),
    Real32(f32),
    Real64(f64),
    Boolean(bool),
    String(String),
    DateTime(String),
    Reference(String),
    Char16(u16),
    /// An embedded class or instance.
    Object(Box<ObjectBlock>),
    /// An array; every element has the base type of the array type, or is [`CimValue::Null`].
    Array(Vec<CimValue>),
    /// An element without value of an array of strings, date-times, references or objects: the other types have none.
    /// Windows refuses an object with one: its own clients send an empty string instead.
    /// A property without value is an absent [`CimValue`] instead.
    Null,
}

impl CimValue {
    /// The base type of a scalar value; `None` for an array or a NULL element.
    pub fn base_type(&self) -> Option<CimBaseType> {
        Some(match self {
            Self::Sint8(_) => CimBaseType::Sint8,
            Self::Uint8(_) => CimBaseType::Uint8,
            Self::Sint16(_) => CimBaseType::Sint16,
            Self::Uint16(_) => CimBaseType::Uint16,
            Self::Sint32(_) => CimBaseType::Sint32,
            Self::Uint32(_) => CimBaseType::Uint32,
            Self::Sint64(_) => CimBaseType::Sint64,
            Self::Uint64(_) => CimBaseType::Uint64,
            Self::Real32(_) => CimBaseType::Real32,
            Self::Real64(_) => CimBaseType::Real64,
            Self::Boolean(_) => CimBaseType::Boolean,
            Self::String(_) => CimBaseType::String,
            Self::DateTime(_) => CimBaseType::DateTime,
            Self::Reference(_) => CimBaseType::Reference,
            Self::Char16(_) => CimBaseType::Char16,
            Self::Object(_) => CimBaseType::Object,
            Self::Array(_) | Self::Null => return None,
        })
    }

    /// Converts the value to `ty`: a `String` to a date-time or reference, an integer to another integer
    /// type that holds it, element by element for arrays. Returns the value unchanged on mismatch.
    pub fn conform(self, ty: CimType) -> Result<Self, Self> {
        if ty.array {
            return match self {
                Self::Array(items) => {
                    let mut converted = Vec::with_capacity(items.len());
                    let mut rest = items.into_iter();
                    while let Some(item) = rest.next() {
                        if item == Self::Null && CimType::scalar(ty.base).is_heap_ref() {
                            converted.push(item);
                            continue;
                        }
                        match item.conform(CimType::scalar(ty.base)) {
                            Ok(item) => converted.push(item),
                            Err(item) => {
                                converted.push(item);
                                converted.extend(rest);
                                return Err(Self::Array(converted));
                            }
                        }
                    }
                    Ok(Self::Array(converted))
                }
                other => Err(other),
            };
        }
        if self.base_type() == Some(ty.base) {
            return Ok(self);
        }
        match (self, ty.base) {
            (Self::String(s), CimBaseType::DateTime) => Ok(Self::DateTime(s)),
            (Self::String(s), CimBaseType::Reference) => Ok(Self::Reference(s)),
            (value, base) => match value.as_i128() {
                Some(n) => convert_integer(n, base).ok_or(value),
                None => Err(value),
            },
        }
    }

    fn as_i128(&self) -> Option<i128> {
        Some(match *self {
            Self::Sint8(v) => v.into(),
            Self::Uint8(v) => v.into(),
            Self::Sint16(v) => v.into(),
            Self::Uint16(v) => v.into(),
            Self::Sint32(v) => v.into(),
            Self::Uint32(v) => v.into(),
            Self::Sint64(v) => v.into(),
            Self::Uint64(v) => v.into(),
            _ => return None,
        })
    }

    /// Returns the value of an integer of any width, if it fits in an `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        self.as_i128().and_then(|n| i64::try_from(n).ok())
    }

    /// Returns the value of an integer of any width, if it fits in a `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        self.as_i128().and_then(|n| u64::try_from(n).ok())
    }

    /// Returns the string of a `String`, `DateTime` or `Reference` value.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) | Self::DateTime(s) | Self::Reference(s) => Some(s),
            _ => None,
        }
    }

    /// Returns the date or interval of a `DateTime` value; `None` when it is incomplete (with asterisks) or invalid.
    pub fn as_date_time(&self) -> Option<CimDateTime> {
        match self {
            Self::DateTime(s) => CimDateTime::parse(s),
            _ => None,
        }
    }
}

fn convert_integer(n: i128, base: CimBaseType) -> Option<CimValue> {
    Some(match base {
        CimBaseType::Sint8 => CimValue::Sint8(n.try_into().ok()?),
        CimBaseType::Uint8 => CimValue::Uint8(n.try_into().ok()?),
        CimBaseType::Sint16 => CimValue::Sint16(n.try_into().ok()?),
        CimBaseType::Uint16 => CimValue::Uint16(n.try_into().ok()?),
        CimBaseType::Sint32 => CimValue::Sint32(n.try_into().ok()?),
        CimBaseType::Uint32 => CimValue::Uint32(n.try_into().ok()?),
        CimBaseType::Sint64 => CimValue::Sint64(n.try_into().ok()?),
        CimBaseType::Uint64 => CimValue::Uint64(n.try_into().ok()?),
        _ => return None,
    })
}

const CTX: &str = "EncodedValue";

/// Decodes the EncodedValue of type `ty` at `src`, resolving heap references in `heap`.
///
/// Returns `None` for a heap-referenced type whose `HeapRef` is NULL (0xFFFFFFFF).
pub(crate) fn decode_value(
    ty: CimType,
    src: &mut ReadCursor<'_>,
    heap: &HeapReader<'_>,
    depth: usize,
) -> DecodeResult<Option<CimValue>> {
    if ty.array {
        let heap_ref = src.read_u32()?;
        if heap_ref == NULL_REF {
            return Ok(None);
        }
        let mut items = heap.cursor_at(CTX, heap_ref)?;
        let count = usize::try_from(items.read_u32()?).unwrap_or(usize::MAX);
        let element_size = ty.base.inline_size();
        if count.checked_mul(element_size).is_none_or(|size| size > items.len()) {
            return Err(DecodeError::invalid_field(
                CTX,
                "ArrayCount",
                format!("{count} elements do not fit in the heap"),
            ));
        }
        // References can share one array: count each.
        crate::budget::spend(CTX, count.saturating_mul(element_size.max(4)))?;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let value = decode_value(CimType::scalar(ty.base), &mut items, heap, depth)?;
            values.push(value.unwrap_or(CimValue::Null));
        }
        return Ok(Some(CimValue::Array(values)));
    }
    let value = match ty.base {
        CimBaseType::Sint8 => CimValue::Sint8(src.read_i8()?),
        CimBaseType::Uint8 => CimValue::Uint8(src.read_u8()?),
        CimBaseType::Sint16 => CimValue::Sint16(src.read_i16()?),
        CimBaseType::Uint16 => CimValue::Uint16(src.read_u16()?),
        CimBaseType::Sint32 => CimValue::Sint32(src.read_i32()?),
        CimBaseType::Uint32 => CimValue::Uint32(src.read_u32()?),
        CimBaseType::Sint64 => CimValue::Sint64(src.read_i64()?),
        CimBaseType::Uint64 => CimValue::Uint64(src.read_u64()?),
        CimBaseType::Real32 => CimValue::Real32(src.read_f32()?),
        CimBaseType::Real64 => CimValue::Real64(src.read_f64()?),
        CimBaseType::Boolean => CimValue::Boolean(src.read_u16()? != 0),
        CimBaseType::Char16 => CimValue::Char16(src.read_u16()?),
        CimBaseType::String | CimBaseType::DateTime | CimBaseType::Reference => {
            let Some(s) = heap.string(CTX, src.read_u32()?)? else {
                return Ok(None);
            };
            match ty.base {
                CimBaseType::String => CimValue::String(s),
                CimBaseType::DateTime => CimValue::DateTime(s),
                _ => CimValue::Reference(s),
            }
        }
        CimBaseType::Object => {
            let heap_ref = src.read_u32()?;
            if heap_ref == NULL_REF {
                return Ok(None);
            }
            let mut cursor = heap.cursor_at(CTX, heap_ref)?;
            CimValue::Object(Box::new(ObjectBlock::decode_embedded(&mut cursor, depth)?))
        }
    };
    Ok(Some(value))
}

/// Writes the inline part of `value` (of type `ty`) to `dst`, and its heap part to `heap`.
pub(crate) fn encode_value(
    ty: CimType,
    value: &CimValue,
    heap: &mut HeapBuilder,
    dst: &mut WriteBuf,
) -> EncodeResult<()> {
    let mismatch = || {
        EncodeError::invalid_field(
            CTX,
            "value",
            format!("value {value:?} does not match the CIM type {:#x}", ty.to_u32()),
        )
    };
    if ty.array {
        let CimValue::Array(items) = value else {
            return Err(mismatch());
        };
        let element = CimType::scalar(ty.base);
        let size = 4 + items.len() * ty.base.inline_size();
        let offset = heap.reserve(size)?;
        let mut block = WriteBuf::with_capacity(size);
        block.write_u32(ironwmi_core::u32_field(CTX, "ArrayCount", items.len())?);
        for item in items {
            if *item == CimValue::Null && element.is_heap_ref() {
                block.write_u32(NULL_REF);
            } else {
                encode_value(element, item, heap, &mut block)?;
            }
        }
        heap.patch(offset, block.as_slice());
        dst.write_u32(offset);
        return Ok(());
    }
    match (ty.base, value) {
        (CimBaseType::Sint8, CimValue::Sint8(v)) => dst.write_i8(*v),
        (CimBaseType::Uint8, CimValue::Uint8(v)) => dst.write_u8(*v),
        (CimBaseType::Sint16, CimValue::Sint16(v)) => dst.write_i16(*v),
        (CimBaseType::Uint16, CimValue::Uint16(v)) | (CimBaseType::Char16, CimValue::Char16(v)) => dst.write_u16(*v),
        (CimBaseType::Sint32, CimValue::Sint32(v)) => dst.write_i32(*v),
        (CimBaseType::Uint32, CimValue::Uint32(v)) => dst.write_u32(*v),
        (CimBaseType::Sint64, CimValue::Sint64(v)) => dst.write_i64(*v),
        (CimBaseType::Uint64, CimValue::Uint64(v)) => dst.write_u64(*v),
        (CimBaseType::Real32, CimValue::Real32(v)) => dst.write_f32(*v),
        (CimBaseType::Real64, CimValue::Real64(v)) => dst.write_f64(*v),
        (CimBaseType::Boolean, CimValue::Boolean(v)) => dst.write_u16(if *v { 0xFFFF } else { 0 }),
        (CimBaseType::String, CimValue::String(s))
        | (CimBaseType::DateTime, CimValue::DateTime(s))
        | (CimBaseType::Reference, CimValue::Reference(s)) => dst.write_u32(heap.push_plain_string(s)?),
        (CimBaseType::Object, CimValue::Object(object)) => {
            let bytes = ironwmi_core::encode_vec(object.as_ref())?;
            let mut block = WriteBuf::with_capacity(4 + bytes.len());
            block.write_u32(ironwmi_core::u32_field(CTX, "ObjectEncodingLength", bytes.len())?);
            block.write_slice(&bytes);
            dst.write_u32(heap.push(block.as_slice())?);
        }
        _ => return Err(mismatch()),
    }
    Ok(())
}

/// Writes `ty.inline_size()` octets of `fill`: `NoValue` (0xFF, [MS-WMIO] 2.2.74) or zeroes.
pub(crate) fn encode_absent(ty: CimType, fill: u8, dst: &mut WriteBuf) {
    for _ in 0..ty.inline_size() {
        dst.write_u8(fill);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cim_type_wire_values() {
        assert_eq!(CimType::array_of(CimBaseType::String).to_u32(), 0x2008);
        assert_eq!(CimType::array_of(CimBaseType::Uint32).to_u32(), 0x2013);
        let ty = CimType::from_u32("t", 0x6013).unwrap();
        assert_eq!(ty, CimType::array_of(CimBaseType::Uint32));
        assert!(CimType::from_u32("t", 0x77).is_err());
        assert_eq!(CimType::scalar(CimBaseType::Sint8).inline_size(), 1);
        assert_eq!(CimType::array_of(CimBaseType::Real64).inline_size(), 4);
    }

    fn roundtrip(ty: CimType, value: CimValue) {
        let mut heap = HeapBuilder::new();
        let mut inline = WriteBuf::new();
        encode_value(ty, &value, &mut heap, &mut inline).unwrap();
        assert_eq!(inline.len(), ty.inline_size());
        let heap_bytes = heap.into_inner();
        let reader = HeapReader::new(&heap_bytes);
        let mut cursor = ReadCursor::new(inline.as_slice());
        assert_eq!(decode_value(ty, &mut cursor, &reader, 0).unwrap(), Some(value));
    }

    #[test]
    fn value_roundtrips() {
        use CimBaseType as B;
        roundtrip(B::Sint8.into(), CimValue::Sint8(-5));
        roundtrip(B::Uint8.into(), CimValue::Uint8(200));
        roundtrip(B::Sint16.into(), CimValue::Sint16(-300));
        roundtrip(B::Uint16.into(), CimValue::Uint16(60000));
        roundtrip(B::Sint32.into(), CimValue::Sint32(-70000));
        roundtrip(B::Uint32.into(), CimValue::Uint32(0xDEAD_BEEF));
        roundtrip(B::Sint64.into(), CimValue::Sint64(i64::MIN));
        roundtrip(B::Uint64.into(), CimValue::Uint64(u64::MAX));
        roundtrip(B::Real32.into(), CimValue::Real32(1.5));
        roundtrip(B::Real64.into(), CimValue::Real64(-2.25));
        roundtrip(B::Boolean.into(), CimValue::Boolean(true));
        roundtrip(B::Boolean.into(), CimValue::Boolean(false));
        roundtrip(B::Char16.into(), CimValue::Char16(0x20AC));
        roundtrip(B::String.into(), CimValue::String("Win32_Process".into()));
        roundtrip(B::String.into(), CimValue::String("ünï€ode".into()));
        roundtrip(
            B::DateTime.into(),
            CimValue::DateTime("20261220120000.000000+000".into()),
        );
        roundtrip(
            B::Reference.into(),
            CimValue::Reference("Win32_Service.Name=\"x\"".into()),
        );
        roundtrip(
            CimType::array_of(B::Uint32),
            CimValue::Array(vec![CimValue::Uint32(1), CimValue::Uint32(2)]),
        );
        roundtrip(
            CimType::array_of(B::Boolean),
            CimValue::Array(vec![CimValue::Boolean(true)]),
        );
        roundtrip(CimType::array_of(B::Sint64), CimValue::Array(vec![]));
        roundtrip(
            CimType::array_of(B::String),
            CimValue::Array(vec![CimValue::String("fast".into()), CimValue::String("key".into())]),
        );
    }

    #[test]
    fn mismatched_value_is_rejected() {
        let mut heap = HeapBuilder::new();
        let mut inline = WriteBuf::new();
        assert!(encode_value(CimBaseType::Uint32.into(), &CimValue::Sint32(1), &mut heap, &mut inline).is_err());
        assert!(
            encode_value(
                CimType::array_of(CimBaseType::Uint32),
                &CimValue::Array(vec![CimValue::Sint8(1)]),
                &mut heap,
                &mut inline
            )
            .is_err()
        );
    }

    #[test]
    fn null_heap_reference_is_none() {
        let reader = HeapReader::new(&[]);
        let bytes = NULL_REF.to_le_bytes();
        for ty in [
            CimBaseType::String.into(),
            CimType::array_of(CimBaseType::Uint8),
            CimBaseType::Object.into(),
        ] {
            assert_eq!(
                decode_value(ty, &mut ReadCursor::new(&bytes), &reader, 0).unwrap(),
                None
            );
        }
    }

    #[test]
    fn values_have_no_dictionary_references() {
        for text in ["", "key", "read"] {
            let mut inline = WriteBuf::new();
            let value = CimValue::String(text.into());
            encode_value(CimBaseType::String.into(), &value, &mut HeapBuilder::new(), &mut inline).unwrap();
            assert_eq!(inline.as_slice(), [0; 4]);
        }
    }

    #[test]
    fn null_elements() {
        use CimBaseType as B;
        let array = |item| CimValue::Array(vec![CimValue::Null, item, CimValue::Null]);
        roundtrip(CimType::array_of(B::String), array(CimValue::String("a".into())));
        roundtrip(
            CimType::array_of(B::Reference),
            array(CimValue::Reference("A=@".into())),
        );
        roundtrip(CimType::array_of(B::DateTime), CimValue::Array(vec![CimValue::Null]));
        let dates = array(CimValue::String("d".into())).conform(CimType::array_of(B::DateTime));
        assert_eq!(dates, Ok(array(CimValue::DateTime("d".into()))));

        // Numbers have no NULL, and a value that is NULL is an absent one.
        for (ty, value) in [
            (CimType::array_of(B::Uint8), array(CimValue::Uint8(1))),
            (B::String.into(), CimValue::Null),
        ] {
            assert!(encode_value(ty, &value, &mut HeapBuilder::new(), &mut WriteBuf::new()).is_err());
            assert_eq!(value.clone().conform(ty), Err(value));
        }
    }

    #[test]
    fn oversized_array_is_rejected() {
        // ArrayCount of 0x40000000 with no elements.
        let heap = [0x00, 0x00, 0x00, 0x40];
        let reader = HeapReader::new(&heap);
        let inline = 0u32.to_le_bytes();
        let ty = CimType::array_of(CimBaseType::Uint32);
        assert!(decode_value(ty, &mut ReadCursor::new(&inline), &reader, 0).is_err());
    }
}
