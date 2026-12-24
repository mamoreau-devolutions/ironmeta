//! `BSTR` and `VARIANT` ([MS-OAUT] 2.2.23 and 2.2.29).

use core::fmt;

use ironmsrpc_ndr::{
    DecodeError, DecodeResult, EncodeError, EncodeResult, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax,
};

ironmsrpc_ndr::ndr_struct! {
    /// `FLAGGED_WORD_BLOB`.
    #[derive(Clone, Default)]
    struct Blob {
        c_bytes: u32,
        cl_size: u32,
        as_data: Vec<u16>,
    }
}

impl Blob {
    fn new(text: &str) -> EncodeResult<Self> {
        let as_data: Vec<u16> = text.encode_utf16().collect();
        let cl_size = u32::try_from(as_data.len()).ok().filter(|size| *size <= u32::MAX / 2);
        let cl_size = cl_size.ok_or_else(|| EncodeError::invalid_field("BSTR", "clSize", "string too long"))?;
        Ok(Self {
            c_bytes: cl_size * 2,
            cl_size,
            as_data,
        })
    }
}

/// The text of a `BSTR`; a NULL one is empty.
fn text(blob: Option<Blob>) -> String {
    String::from_utf16_lossy(&blob.unwrap_or_default().as_data)
}

/// Writes a `BSTR` parameter.
pub fn write_bstr(e: &mut NdrEncoder, text: &str) -> EncodeResult<()> {
    e.write_value(&Some(Blob::new(text)?))
}

/// Reads a `BSTR` parameter; a NULL one is empty.
pub fn read_bstr(d: &mut NdrDecoder<'_>) -> DecodeResult<String> {
    Ok(text(d.read_value()?))
}

/// The value of a configuration property, or an index into a collection: a `VARIANT`.
///
/// A string may be a password, such as that of an application pool, which the server sends in clear to its
/// administrators: the `Debug` form does not show the text of a string.
#[derive(Clone, PartialEq, Default)]
#[non_exhaustive]
pub enum Value {
    #[default]
    Empty,
    Null,
    Bool(bool),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    F64(f64),
    String(String),
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "Empty"),
            Self::Null => write!(f, "Null"),
            Self::Bool(value) => write!(f, "Bool({value})"),
            Self::I32(value) => write!(f, "I32({value})"),
            Self::U32(value) => write!(f, "U32({value})"),
            Self::I64(value) => write!(f, "I64({value})"),
            Self::U64(value) => write!(f, "U64({value})"),
            Self::F64(value) => write!(f, "F64({value})"),
            Self::String(_) => write!(f, "String(..)"),
        }
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i32> for Value {
    fn from(value: i32) -> Self {
        Self::I32(value)
    }
}

impl From<u32> for Value {
    fn from(value: u32) -> Self {
        Self::U32(value)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::I64(value)
    }
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Any integer.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::I32(value) => Some(i64::from(*value)),
            Self::U32(value) => Some(i64::from(*value)),
            Self::I64(value) => Some(*value),
            Self::U64(value) => i64::try_from(*value).ok(),
            _ => None,
        }
    }

    fn arm(&self) -> EncodeResult<Arm> {
        Ok(match self {
            Self::Empty => Arm::Empty(()),
            Self::Null => Arm::Null(()),
            Self::Bool(value) => Arm::Bool(if *value { 0xFFFF } else { 0 }),
            Self::I32(value) => Arm::I4(*value),
            Self::U32(value) => Arm::Ui4(*value),
            Self::I64(value) => Arm::I8(*value),
            Self::U64(value) => Arm::Ui8(*value),
            Self::F64(value) => Arm::R8(*value),
            Self::String(value) => Arm::Bstr(Some(Blob::new(value)?)),
        })
    }

    /// Writes a `VARIANT` parameter.
    pub fn write(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let arm = self.arm()?;
        let vt = u16::try_from(arm.discriminant())
            .map_err(|_| EncodeError::invalid_field("VARIANT", "vt", "does not fit"))?;
        let mut variant = WireVariant {
            cl_size: 0,
            rpc_reserved: 0,
            vt,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
            data: arm,
        };
        // clSize counts the structure, with what it points to, in units of 8 octets.
        let mut measure = NdrEncoder::new(NdrSyntax::Ndr20);
        variant.encode_inline(&mut measure)?;
        variant.encode_deferred(&mut measure)?;
        variant.cl_size = u32::try_from(measure.len().div_ceil(8))
            .map_err(|_| EncodeError::invalid_field("VARIANT", "clSize", "value too long"))?;
        e.write_value(&Some(variant))
    }

    /// Reads a `VARIANT` parameter. An array, an object or a reference fails to decode: no property has one.
    pub fn read(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let Some(variant) = d.read_value::<Option<WireVariant>>()? else {
            return Ok(Self::Empty);
        };
        if variant.data.discriminant() != u64::from(variant.vt) {
            return Err(DecodeError::invalid_field(
                "VARIANT",
                "vt",
                "is not the type of the value",
            ));
        }
        Ok(match variant.data {
            Arm::Empty(()) => Self::Empty,
            Arm::Null(()) => Self::Null,
            Arm::I2(value) => Self::I32(value.into()),
            Arm::I1(value) => Self::I32(value.into()),
            Arm::I4(value) | Arm::Int(value) => Self::I32(value),
            Arm::Ui1(value) => Self::U32(value.into()),
            Arm::Ui2(value) => Self::U32(value.into()),
            Arm::Ui4(value) | Arm::Uint(value) | Arm::Error(value) => Self::U32(value),
            Arm::I8(value) => Self::I64(value),
            Arm::Ui8(value) => Self::U64(value),
            Arm::R4(value) => Self::F64(value.into()),
            Arm::R8(value) => Self::F64(value),
            Arm::Bool(value) => Self::Bool(value != 0),
            Arm::Bstr(blob) => Self::String(text(blob)),
        })
    }
}

ironmsrpc_ndr::ndr_union! {
    /// The union of `_wireVARIANT`, selected by the type.
    #[derive(Clone)]
    enum Arm: u32 {
        0 => Empty(()),
        1 => Null(()),
        2 => I2(i16),
        3 => I4(i32),
        4 => R4(f32),
        5 => R8(f64),
        8 => Bstr(Option<Blob>),
        10 => Error(u32),
        11 => Bool(u16),
        16 => I1(i8),
        17 => Ui1(u8),
        18 => Ui2(u16),
        19 => Ui4(u32),
        20 => I8(i64),
        21 => Ui8(u64),
        22 => Int(i32),
        23 => Uint(u32),
    }
}

impl Default for Arm {
    fn default() -> Self {
        Self::Empty(())
    }
}

ironmsrpc_ndr::ndr_struct! {
    /// `_wireVARIANT`.
    #[derive(Clone, Default)]
    struct WireVariant {
        cl_size: u32,
        rpc_reserved: u32,
        vt: u16,
        reserved1: u16,
        reserved2: u16,
        reserved3: u16,
        data: Arm,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(value: &Value) -> Vec<u8> {
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        value.write(&mut e).unwrap();
        e.into_inner()
    }

    fn decode(bytes: &[u8]) -> DecodeResult<Value> {
        Value::read(&mut NdrDecoder::new(NdrSyntax::Ndr20, bytes))
    }

    #[test]
    fn every_value_reads_back() {
        for value in [
            Value::Empty,
            Value::Null,
            Value::Bool(true),
            Value::I32(-3),
            Value::U32(u32::MAX),
            Value::I64(i64::MIN),
            Value::U64(u64::MAX),
            Value::F64(1.5),
            Value::from("Default Web Site"),
            Value::from(""),
        ] {
            assert_eq!(decode(&encode(&value)).unwrap(), value);
        }
    }

    #[test]
    fn layout_of_a_string() {
        let bytes = encode(&Value::from("ab"));
        // The referent ID, then the structure at 8.
        assert_eq!(bytes[8..16], [5, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(bytes[16..24], [8, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(bytes[24..28], [8, 0, 0, 0]);
        // The BSTR: maximum count, octets, characters, text.
        assert_eq!(bytes[32..], [2, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, b'a', 0, b'b', 0]);
    }

    #[test]
    fn a_type_that_is_not_that_of_the_value() {
        let mut bytes = encode(&Value::I32(1));
        bytes[16] = 11;
        assert!(decode(&bytes).is_err());
        // An array.
        let mut bytes = encode(&Value::I32(1));
        bytes[25] = 0x20;
        assert!(decode(&bytes).is_err());
    }

    #[test]
    fn a_null_bstr_is_empty() {
        let mut e = NdrEncoder::new(NdrSyntax::Ndr20);
        e.write_value(&Some(Blob {
            c_bytes: u32::MAX,
            cl_size: 0,
            as_data: Vec::new(),
        }))
        .unwrap();
        let bytes = e.into_inner();
        assert_eq!(read_bstr(&mut NdrDecoder::new(NdrSyntax::Ndr20, &bytes)).unwrap(), "");
    }

    #[test]
    fn debug_shows_no_text() {
        assert_eq!(format!("{:?}", Value::from("Passw0rd!")), "String(..)");
    }
}
