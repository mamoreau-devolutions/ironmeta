//! Value encoding and decoding (`TYPE_VARBYTE`, [MS-TDS] 2.2.5.2.3).

use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use super::collation::Collation;
use super::temporal::{Date, DateTime, DateTime2, SmallDateTime, Time};
use super::value::{Decimal, Money, SqlValue, Vector, VectorElementType};
use super::{DataType, TypeInfo, TypeLength};
use crate::string::{decode_utf16, utf16_bytes};

const CTX: &str = "TYPE_VARBYTE";

const PLP_NULL: u64 = u64::MAX;
const PLP_UNKNOWN_LEN: u64 = u64::MAX - 1;

const VECTOR_LAYOUT_FORMAT: u8 = 0xA9;
const VECTOR_LAYOUT_VERSION: u8 = 0x01;
const VECTOR_HEADER_SIZE: usize = 8;

/// Decodes a value as found in ROW and NBCROW tokens (text/ntext/image carry a text pointer).
pub fn decode_value(src: &mut ReadCursor<'_>, info: &TypeInfo) -> DecodeResult<SqlValue> {
    decode_inner(src, info, true)
}

/// Decodes a value as found in RETURNVALUE tokens and RPC parameters (no text pointer).
pub fn decode_value_no_textptr(src: &mut ReadCursor<'_>, info: &TypeInfo) -> DecodeResult<SqlValue> {
    decode_inner(src, info, false)
}

fn decode_inner(src: &mut ReadCursor<'_>, info: &TypeInfo, text_ptr: bool) -> DecodeResult<SqlValue> {
    match info.length {
        TypeLength::Fixed(size) => {
            let data = src.read_slice(size)?;
            decode_bytes(info, data)
        }
        TypeLength::Byte(_) | TypeLength::Scaled => {
            let len = usize::from(src.read_u8()?);
            if len == 0 {
                return Ok(SqlValue::Null);
            }
            let data = src.read_slice(len)?;
            decode_bytes(info, data)
        }
        TypeLength::UShort(_) => {
            let len = src.read_u16()?;
            if len == 0xFFFF {
                return Ok(SqlValue::Null);
            }
            let data = src.read_slice(usize::from(len))?;
            decode_bytes(info, data)
        }
        TypeLength::Long(_) => {
            if info.ty == DataType::SsVariant {
                let len = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
                if len == 0 {
                    return Ok(SqlValue::Null);
                }
                let data = src.read_slice(len)?;
                return decode_variant(data);
            }
            if text_ptr {
                let ptr_len = usize::from(src.read_u8()?);
                if ptr_len == 0 {
                    return Ok(SqlValue::Null);
                }
                // Text pointer, then the 8-byte timestamp.
                src.advance(ptr_len + 8)?;
            }
            let len = src.read_u32()?;
            if len == u32::MAX {
                return Ok(SqlValue::Null);
            }
            let data = src.read_slice(usize::try_from(len).unwrap_or(usize::MAX))?;
            decode_bytes(info, data)
        }
        TypeLength::Plp => match read_plp(src)? {
            None => Ok(SqlValue::Null),
            Some(data) => decode_bytes(info, &data),
        },
    }
}

/// Reads a `PLP_BODY`, returning `None` for `PLP_NULL`.
pub fn read_plp(src: &mut ReadCursor<'_>) -> DecodeResult<Option<Vec<u8>>> {
    let total = src.read_u64()?;
    if total == PLP_NULL {
        return Ok(None);
    }
    let capacity = if total == PLP_UNKNOWN_LEN {
        0
    } else {
        usize::try_from(total).unwrap_or(0).min(1 << 24)
    };
    let mut out = Vec::with_capacity(capacity);
    loop {
        let chunk = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
        if chunk == 0 {
            break;
        }
        out.extend_from_slice(src.read_slice(chunk)?);
    }
    Ok(Some(out))
}

fn invalid_len(ty: DataType, len: usize) -> DecodeError {
    DecodeError::invalid_field(CTX, "length", format!("invalid length {len} for {ty:?}"))
}

fn decode_string(info: &TypeInfo, data: &[u8]) -> String {
    info.collation.unwrap_or_default().decode_text(data)
}

fn decode_decimal(info: &TypeInfo, data: &[u8]) -> DecodeResult<Decimal> {
    let (sign, magnitude) = data.split_first().ok_or_else(|| invalid_len(info.ty, 0))?;
    if magnitude.len() > 16 {
        return Err(invalid_len(info.ty, data.len()));
    }
    let mut buf = [0u8; 16];
    buf[..magnitude.len()].copy_from_slice(magnitude);
    // The magnitude of 38 digits fits in 127 bits: a larger one is not a decimal.
    let abs = i128::try_from(u128::from_le_bytes(buf)).map_err(|_| invalid_len(info.ty, data.len()))?;
    Ok(Decimal {
        value: if *sign == 0 { -abs } else { abs },
        precision: info.precision,
        scale: info.scale,
    })
}

fn decode_time(data: &[u8], scale: u8) -> DecodeResult<Time> {
    let mut buf = [0u8; 8];
    buf[..data.len()].copy_from_slice(data);
    Time::new(u64::from_le_bytes(buf), scale).ok_or_else(|| DecodeError::invalid_field(CTX, "time", "out of range"))
}

fn decode_date(data: &[u8]) -> DecodeResult<Date> {
    let days = u32::from(data[0]) | (u32::from(data[1]) << 8) | (u32::from(data[2]) << 16);
    Date::from_days(days).ok_or_else(|| DecodeError::invalid_field(CTX, "date", "out of range"))
}

fn decode_datetime2(data: &[u8], scale: u8) -> DecodeResult<DateTime2> {
    let time_len = Time::wire_size(scale);
    if data.len() < time_len + 3 {
        return Err(invalid_len(DataType::DateTime2N, data.len()));
    }
    let time = decode_time(&data[..time_len], scale)?;
    let date = decode_date(&data[time_len..time_len + 3])?;
    Ok(DateTime2::new(date, time))
}

fn decode_money(data: &[u8]) -> Money {
    let hi = i32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let lo = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    Money((i64::from(hi) << 32) | i64::from(lo))
}

fn decode_datetime(data: &[u8]) -> DateTime {
    DateTime {
        days: i32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        ticks: u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
    }
}

fn decode_smalldatetime(data: &[u8]) -> SmallDateTime {
    SmallDateTime {
        days: u16::from_le_bytes([data[0], data[1]]),
        minutes: u16::from_le_bytes([data[2], data[3]]),
    }
}

/// The value of the bytes of a non-null value of type `info`, without length prefix or PLP chunks.
pub fn decode_raw_value(info: &TypeInfo, data: &[u8]) -> DecodeResult<SqlValue> {
    decode_bytes(info, data)
}

/// The bytes of a non-null `value` as type `info`, without length prefix or PLP chunks.
pub fn encode_raw_value(info: &TypeInfo, value: &SqlValue) -> EncodeResult<Vec<u8>> {
    value_bytes(info, value)
}

/// Converts the bytes of a non-null value into a [`SqlValue`].
fn decode_bytes(info: &TypeInfo, data: &[u8]) -> DecodeResult<SqlValue> {
    use DataType::*;
    let len = data.len();
    let ty = info.ty;
    let fixed = |n: usize| if len == n { Ok(()) } else { Err(invalid_len(ty, len)) };

    Ok(match ty {
        Null => SqlValue::Null,
        Int1 => {
            fixed(1)?;
            SqlValue::TinyInt(data[0])
        }
        Bit | BitN => {
            fixed(1)?;
            SqlValue::Bit(data[0] != 0)
        }
        Int2 | Int4 | Int8 | IntN => match len {
            1 => SqlValue::TinyInt(data[0]),
            2 => SqlValue::SmallInt(i16::from_le_bytes([data[0], data[1]])),
            4 => SqlValue::Int(i32::from_le_bytes([data[0], data[1], data[2], data[3]])),
            8 => SqlValue::BigInt(i64::from_le_bytes(data.try_into().map_err(|_| invalid_len(ty, len))?)),
            _ => return Err(invalid_len(ty, len)),
        },
        Flt4 | Flt8 | FltN => match len {
            4 => SqlValue::Real(f32::from_le_bytes([data[0], data[1], data[2], data[3]])),
            8 => SqlValue::Float(f64::from_le_bytes(data.try_into().map_err(|_| invalid_len(ty, len))?)),
            _ => return Err(invalid_len(ty, len)),
        },
        Money | Money4 | MoneyN => match len {
            4 => SqlValue::SmallMoney(super::Money(i64::from(i32::from_le_bytes([
                data[0], data[1], data[2], data[3],
            ])))),
            8 => SqlValue::Money(decode_money(data)),
            _ => return Err(invalid_len(ty, len)),
        },
        DateTime | DateTim4 | DateTimN => match len {
            4 => SqlValue::SmallDateTime(decode_smalldatetime(data)),
            8 => SqlValue::DateTime(decode_datetime(data)),
            _ => return Err(invalid_len(ty, len)),
        },
        Guid => {
            fixed(16)?;
            SqlValue::Guid(super::Guid(data.try_into().map_err(|_| invalid_len(ty, len))?))
        }
        Decimal | Numeric | DecimalN | NumericN => SqlValue::Decimal(decode_decimal(info, data)?),
        DateN => {
            fixed(3)?;
            SqlValue::Date(decode_date(data)?)
        }
        TimeN => {
            fixed(Time::wire_size(info.scale))?;
            SqlValue::Time(decode_time(data, info.scale)?)
        }
        DateTime2N => SqlValue::DateTime2(decode_datetime2(data, info.scale)?),
        DateTimeOffsetN => {
            if len < 2 {
                return Err(invalid_len(ty, len));
            }
            let utc = decode_datetime2(&data[..len - 2], info.scale)?;
            let offset_minutes = i16::from_le_bytes([data[len - 2], data[len - 1]]);
            SqlValue::DateTimeOffset(super::DateTimeOffset { utc, offset_minutes })
        }
        Char | VarChar | BigChar | BigVarChar | Text => SqlValue::String(decode_string(info, data)),
        NChar | NVarChar | NText => SqlValue::String(decode_utf16(data)?),
        Binary | VarBinary | BigBinary | BigVarBinary | Image => SqlValue::Binary(data.to_vec()),
        Xml => SqlValue::Xml(decode_utf16(data)?),
        Json => SqlValue::Json(String::from_utf8_lossy(data).into_owned()),
        Udt => SqlValue::Udt(data.to_vec()),
        SsVariant => decode_variant(data)?,
        Vector => SqlValue::Vector(decode_vector(data)?),
        Tvp => return Err(DecodeError::unsupported(CTX, "table-valued parameter values")),
    })
}

/// Decodes a `SSVARIANT_INSTANCE` ([MS-TDS] 2.2.5.5.4).
fn decode_variant(data: &[u8]) -> DecodeResult<SqlValue> {
    let mut src = ReadCursor::new(data);
    let raw = src.read_u8()?;
    let base = DataType::from_u8(raw)
        .ok_or_else(|| DecodeError::unsupported("sql_variant", format!("base type {raw:#04x}")))?;
    let prop_len = usize::from(src.read_u8()?);
    let mut props = src.split(prop_len)?;
    if matches!(
        base,
        DataType::SsVariant | DataType::Tvp | DataType::Null | DataType::Udt | DataType::Xml | DataType::Json
    ) || base.is_text_ptr_type()
    {
        // [MS-TDS] 2.2.5.5.4: neither a variant nor a large type can be the base type of a variant.
        return Err(DecodeError::invalid_field(
            "sql_variant",
            "BaseType",
            format!("{base:?} cannot be held by a sql_variant"),
        ));
    }
    let mut info = TypeInfo::new(base, TypeLength::Fixed(0));
    match base {
        DataType::TimeN | DataType::DateTime2N | DataType::DateTimeOffsetN => info.scale = props.read_u8()?,
        DataType::DecimalN | DataType::NumericN => {
            info.precision = props.read_u8()?;
            info.scale = props.read_u8()?;
            super::check_decimal(info.precision, info.scale)?;
        }
        DataType::BigVarChar | DataType::BigChar | DataType::NVarChar | DataType::NChar => {
            info.collation = Some(Collation::decode(&mut props)?);
        }
        _ => {}
    }
    let value = decode_bytes(&info, src.remaining())?;
    Ok(SqlValue::Variant(Box::new(value)))
}

fn f16_to_f32(h: u16) -> f32 {
    let sign = u32::from(h >> 15) << 31;
    let exp = u32::from((h >> 10) & 0x1F);
    let frac = u32::from(h & 0x3FF);
    let bits = if exp == 0 {
        if frac == 0 {
            sign
        } else {
            // Subnormal: normalize.
            let mut e: u32 = 127 - 15 + 1;
            let mut f = frac;
            while f & 0x400 == 0 {
                f <<= 1;
                e -= 1;
            }
            sign | (e << 23) | ((f & 0x3FF) << 13)
        }
    } else if exp == 0x1F {
        sign | (0xFF << 23) | (frac << 13)
    } else {
        sign | ((exp + 127 - 15) << 23) | (frac << 13)
    };
    f32::from_bits(bits)
}

fn f32_to_f16(value: f32) -> u16 {
    let x = value.to_bits();
    let sign = u16::try_from((x >> 16) & 0x8000).unwrap_or(0);
    let exp = i32::try_from((x >> 23) & 0xFF).unwrap_or(0);
    let mant = x & 0x007F_FFFF;
    if exp == 0xFF {
        return sign | 0x7C00 | if mant != 0 { 0x200 } else { 0 };
    }
    let e = exp - 127 + 15;
    if e >= 0x1F {
        return sign | 0x7C00;
    }
    if e <= 0 {
        if e < -10 {
            return sign;
        }
        let mant = mant | 0x0080_0000;
        let shift = u32::try_from(14 - e).unwrap_or(31);
        return sign | u16::try_from(round_half_even(mant, shift)).unwrap_or(0);
    }
    // A carry out of the fraction goes to the exponent, up to infinity.
    let half = round_half_even((u32::try_from(e).unwrap_or(0) << 23) | mant, 13);
    sign | u16::try_from(half).unwrap_or(0x7C00)
}

/// `bits >> shift`, rounded to nearest and ties to even, as IEEE 754 does. `shift` is 1 to 31.
fn round_half_even(bits: u32, shift: u32) -> u32 {
    let kept = bits >> shift;
    let dropped = bits & ((1 << shift) - 1);
    let tie = 1 << (shift - 1);
    kept + u32::from(dropped > tie || (dropped == tie && kept & 1 == 1))
}

fn decode_vector(data: &[u8]) -> DecodeResult<Vector> {
    let mut src = ReadCursor::new(data);
    let format = src.read_u8()?;
    let version = src.read_u8()?;
    if format != VECTOR_LAYOUT_FORMAT || version != VECTOR_LAYOUT_VERSION {
        return Err(DecodeError::unsupported(
            "vector",
            format!("layout format {format:#04x} version {version}"),
        ));
    }
    let dims = usize::from(src.read_u16()?);
    let raw_type = src.read_u8()?;
    let element_type = VectorElementType::from_u8(raw_type)
        .ok_or_else(|| DecodeError::unsupported("vector", format!("dimension type {raw_type:#04x}")))?;
    src.advance(3)?;
    let mut values = Vec::with_capacity(dims);
    for _ in 0..dims {
        values.push(match element_type {
            VectorElementType::Float32 => src.read_f32()?,
            VectorElementType::Float16 => f16_to_f32(src.read_u16()?),
        });
    }
    Ok(Vector { element_type, values })
}

fn encode_vector(vector: &Vector) -> EncodeResult<Vec<u8>> {
    let mut buf = WriteBuf::with_capacity(VECTOR_HEADER_SIZE + vector.values.len() * 4);
    buf.write_u8(VECTOR_LAYOUT_FORMAT);
    buf.write_u8(VECTOR_LAYOUT_VERSION);
    buf.write_u16(
        u16::try_from(vector.values.len())
            .map_err(|_| EncodeError::invalid_field("vector", "dimensions", "too many dimensions"))?,
    );
    buf.write_u8(vector.element_type.to_u8());
    buf.write_zeroes(3);
    for v in &vector.values {
        match vector.element_type {
            VectorElementType::Float32 => buf.write_f32(*v),
            VectorElementType::Float16 => buf.write_u16(f32_to_f16(*v)),
        }
    }
    Ok(buf.into_inner())
}

// ---------------------------------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------------------------------

fn mismatch(info: &TypeInfo, value: &SqlValue) -> EncodeError {
    EncodeError::invalid_field(
        CTX,
        "value",
        format!("cannot convert {} to {}", value_kind(value), info.sql_type_name()),
    )
}

fn value_kind(value: &SqlValue) -> &'static str {
    match value {
        SqlValue::Null => "NULL",
        SqlValue::Bit(_) => "bit",
        SqlValue::TinyInt(_) => "tinyint",
        SqlValue::SmallInt(_) => "smallint",
        SqlValue::Int(_) => "int",
        SqlValue::BigInt(_) => "bigint",
        SqlValue::Real(_) => "real",
        SqlValue::Float(_) => "float",
        SqlValue::Money(_) => "money",
        SqlValue::SmallMoney(_) => "smallmoney",
        SqlValue::Decimal(_) => "decimal",
        SqlValue::Guid(_) => "uniqueidentifier",
        SqlValue::String(_) => "string",
        SqlValue::Binary(_) => "binary",
        SqlValue::Date(_) => "date",
        SqlValue::Time(_) => "time",
        SqlValue::DateTime2(_) => "datetime2",
        SqlValue::DateTimeOffset(_) => "datetimeoffset",
        SqlValue::DateTime(_) => "datetime",
        SqlValue::SmallDateTime(_) => "smalldatetime",
        SqlValue::Xml(_) => "xml",
        SqlValue::Json(_) => "json",
        SqlValue::Udt(_) => "udt",
        SqlValue::Variant(_) => "sql_variant",
        SqlValue::Vector(_) => "vector",
    }
}

fn as_i64(value: &SqlValue) -> Option<i64> {
    Some(match value {
        SqlValue::Bit(v) => i64::from(*v),
        SqlValue::TinyInt(v) => i64::from(*v),
        SqlValue::SmallInt(v) => i64::from(*v),
        SqlValue::Int(v) => i64::from(*v),
        SqlValue::BigInt(v) => *v,
        SqlValue::Decimal(d) if d.scale == 0 => i64::try_from(d.value).ok()?,
        SqlValue::Variant(v) => return as_i64(v),
        _ => return None,
    })
}

#[expect(
    clippy::cast_precision_loss,
    reason = "integer to float conversions are lossy by nature"
)]
fn as_f64(value: &SqlValue) -> Option<f64> {
    Some(match value {
        SqlValue::Real(v) => f64::from(*v),
        SqlValue::Float(v) => *v,
        SqlValue::Decimal(d) => d.to_f64(),
        SqlValue::Money(m) | SqlValue::SmallMoney(m) => m.to_decimal().to_f64(),
        SqlValue::Variant(v) => return as_f64(v),
        other => as_i64(other)? as f64,
    })
}

fn as_decimal(value: &SqlValue) -> Option<Decimal> {
    Some(match value {
        SqlValue::Decimal(d) => *d,
        SqlValue::Money(m) | SqlValue::SmallMoney(m) => m.to_decimal(),
        SqlValue::String(s) => s.parse().ok()?,
        SqlValue::Variant(v) => return as_decimal(v),
        other => Decimal::new(i128::from(as_i64(other)?), 0),
    })
}

fn as_datetime2(value: &SqlValue) -> Option<DateTime2> {
    Some(match value {
        SqlValue::DateTime2(v) => *v,
        SqlValue::Date(d) => DateTime2::new(*d, Time::new(0, 7)?),
        SqlValue::DateTime(v) => v.to_datetime2(),
        SqlValue::SmallDateTime(v) => v.to_datetime2(),
        // Its local time, as SQL Server converts a datetimeoffset.
        SqlValue::DateTimeOffset(v) => v.local(),
        SqlValue::Variant(v) => return as_datetime2(v),
        _ => return None,
    })
}

fn as_text(value: &SqlValue) -> Option<std::borrow::Cow<'_, str>> {
    Some(match value {
        SqlValue::String(s) | SqlValue::Xml(s) | SqlValue::Json(s) => std::borrow::Cow::Borrowed(s.as_str()),
        SqlValue::Binary(_) | SqlValue::Udt(_) | SqlValue::Null => return None,
        SqlValue::Variant(v) => return as_text(v).map(|c| std::borrow::Cow::Owned(c.into_owned())),
        other => std::borrow::Cow::Owned(other.to_string()),
    })
}

fn encode_date(date: Date, out: &mut Vec<u8>) {
    out.extend_from_slice(&date.days().to_le_bytes()[..3]);
}

fn encode_time(time: Time, scale: u8, out: &mut Vec<u8>) {
    let time = time.rescale(scale);
    out.extend_from_slice(&time.increments().to_le_bytes()[..Time::wire_size(scale)]);
}

fn encode_decimal(
    decimal: Decimal,
    precision: u8,
    scale: u8,
    info: &TypeInfo,
    value: &SqlValue,
) -> EncodeResult<Vec<u8>> {
    let decimal = decimal
        .round(scale)
        .rescale(scale)
        .ok_or_else(|| mismatch(info, value))?;
    let size = Decimal::magnitude_size(precision);
    let abs = decimal.value.unsigned_abs();
    // By digits, not by the size of the magnitude: nobody checks an encrypted value after this.
    if !decimal.fits(precision) {
        return Err(EncodeError::invalid_field(
            CTX,
            "value",
            "decimal value exceeds the column precision",
        ));
    }
    let mut out = Vec::with_capacity(1 + size);
    out.push(u8::from(decimal.value >= 0));
    out.extend_from_slice(&abs.to_le_bytes()[..size]);
    Ok(out)
}

/// Produces the bytes of a non-null value converted to the type described by `info`.
fn value_bytes(info: &TypeInfo, value: &SqlValue) -> EncodeResult<Vec<u8>> {
    use DataType::*;
    let err = || mismatch(info, value);
    let int_len = match info.length {
        TypeLength::Fixed(n) => n,
        TypeLength::Byte(n) => usize::from(n),
        _ => 0,
    };

    Ok(match info.ty {
        Null => Vec::new(),
        Bit | BitN => vec![u8::from(as_i64(value).ok_or_else(err)? != 0)],
        Int1 | Int2 | Int4 | Int8 | IntN => {
            let v = as_i64(value).ok_or_else(err)?;
            let in_range = match int_len {
                1 => u8::try_from(v).is_ok(),
                2 => i16::try_from(v).is_ok(),
                4 => i32::try_from(v).is_ok(),
                8 => true,
                _ => false,
            };
            if !in_range {
                return Err(EncodeError::invalid_field(
                    CTX,
                    "value",
                    "integer out of range for the column",
                ));
            }
            v.to_le_bytes()[..int_len].to_vec()
        }
        Flt4 | Flt8 | FltN => {
            let v = as_f64(value).ok_or_else(err)?;
            if int_len == 4 {
                #[expect(clippy::cast_possible_truncation, reason = "narrowing to real is the column type")]
                let narrowed = v as f32;
                narrowed.to_le_bytes().to_vec()
            } else {
                v.to_le_bytes().to_vec()
            }
        }
        Money | Money4 | MoneyN => {
            let d = as_decimal(value).ok_or_else(err)?.round(4).rescale(4).ok_or_else(err)?;
            let v = i64::try_from(d.value).map_err(|_| err())?;
            if int_len == 4 {
                i32::try_from(v).map_err(|_| err())?.to_le_bytes().to_vec()
            } else {
                let hi = i32::try_from(v >> 32).map_err(|_| err())?;
                #[expect(clippy::cast_possible_truncation, reason = "low half of the 64-bit value")]
                let lo = v as u32;
                let mut out = hi.to_le_bytes().to_vec();
                out.extend_from_slice(&lo.to_le_bytes());
                out
            }
        }
        DateTime | DateTim4 | DateTimN => {
            let dt = as_datetime2(value).ok_or_else(err)?;
            if int_len == 4 {
                let legacy = match value {
                    SqlValue::SmallDateTime(v) => *v,
                    _ => SmallDateTime::from_datetime2(dt).ok_or_else(err)?,
                };
                let mut out = legacy.days.to_le_bytes().to_vec();
                out.extend_from_slice(&legacy.minutes.to_le_bytes());
                out
            } else {
                let legacy = match value {
                    SqlValue::DateTime(v) => *v,
                    _ => super::DateTime::from_datetime2(dt).ok_or_else(err)?,
                };
                let mut out = legacy.days.to_le_bytes().to_vec();
                out.extend_from_slice(&legacy.ticks.to_le_bytes());
                out
            }
        }
        Guid => match value {
            SqlValue::Guid(g) => g.0.to_vec(),
            SqlValue::String(s) => s.parse::<super::Guid>().map_err(|_| err())?.0.to_vec(),
            SqlValue::Binary(b) if b.len() == 16 => b.clone(),
            _ => return Err(err()),
        },
        Decimal | Numeric | DecimalN | NumericN => {
            let d = as_decimal(value).ok_or_else(err)?;
            encode_decimal(d, info.precision, info.scale, info, value)?
        }
        DateN => {
            let mut out = Vec::with_capacity(3);
            let date = match value {
                SqlValue::Date(d) => *d,
                other => as_datetime2(other).ok_or_else(err)?.date,
            };
            encode_date(date, &mut out);
            out
        }
        TimeN => {
            let time = match value {
                SqlValue::Time(t) => *t,
                other => as_datetime2(other).ok_or_else(err)?.time,
            };
            let mut out = Vec::with_capacity(5);
            encode_time(time, info.scale, &mut out);
            out
        }
        DateTime2N => {
            let dt = as_datetime2(value).ok_or_else(err)?;
            let mut out = Vec::with_capacity(8);
            encode_time(dt.time, info.scale, &mut out);
            encode_date(dt.date, &mut out);
            out
        }
        DateTimeOffsetN => {
            let (utc, offset) = match value {
                SqlValue::DateTimeOffset(v) => (v.utc, v.offset_minutes),
                other => (as_datetime2(other).ok_or_else(err)?, 0),
            };
            let mut out = Vec::with_capacity(10);
            encode_time(utc.time, info.scale, &mut out);
            encode_date(utc.date, &mut out);
            out.extend_from_slice(&offset.to_le_bytes());
            out
        }
        Char | VarChar | BigChar | BigVarChar | Text => {
            let text = as_text(value).ok_or_else(err)?;
            let collation = info.collation.unwrap_or_default();
            collation.encode_text(&text).ok_or_else(|| {
                EncodeError::invalid_field(
                    CTX,
                    "value",
                    format!(
                        "string not representable in the column code page ({:?})",
                        collation.code_page()
                    ),
                )
            })?
        }
        NChar | NVarChar | NText | Xml => utf16_bytes(&as_text(value).ok_or_else(err)?),
        Json => as_text(value).ok_or_else(err)?.as_bytes().to_vec(),
        Binary | VarBinary | BigBinary | BigVarBinary | Image | Udt => match value {
            SqlValue::Binary(b) | SqlValue::Udt(b) => b.clone(),
            SqlValue::Guid(g) => g.0.to_vec(),
            _ => return Err(err()),
        },
        SsVariant => encode_variant(value)?,
        Vector => match value {
            SqlValue::Vector(v) => encode_vector(v)?,
            _ => return Err(err()),
        },
        Tvp => return Err(err()),
    })
}

/// Most bytes of the value in a `sql_variant` ([MS-TDS] 2.2.5.5.4); the server ends the connection beyond.
const VARIANT_MAX_DATA: usize = 8000;

/// Encodes a `SSVARIANT_INSTANCE` for a value.
fn encode_variant(value: &SqlValue) -> EncodeResult<Vec<u8>> {
    let value = match value {
        SqlValue::Variant(inner) => inner.as_ref(),
        other => other,
    };
    let info = param_type_info(value);
    let (base, props): (DataType, Vec<u8>) = match value {
        SqlValue::Bit(_) => (DataType::Bit, vec![]),
        SqlValue::TinyInt(_) => (DataType::Int1, vec![]),
        SqlValue::SmallInt(_) => (DataType::Int2, vec![]),
        SqlValue::Int(_) => (DataType::Int4, vec![]),
        SqlValue::BigInt(_) => (DataType::Int8, vec![]),
        SqlValue::Real(_) => (DataType::Flt4, vec![]),
        SqlValue::Float(_) => (DataType::Flt8, vec![]),
        SqlValue::Money(_) => (DataType::Money, vec![]),
        SqlValue::SmallMoney(_) => (DataType::Money4, vec![]),
        SqlValue::Guid(_) => (DataType::Guid, vec![]),
        SqlValue::Date(_) => (DataType::DateN, vec![]),
        SqlValue::DateTime(_) => (DataType::DateTime, vec![]),
        SqlValue::SmallDateTime(_) => (DataType::DateTim4, vec![]),
        SqlValue::Decimal(_) => (DataType::NumericN, vec![info.precision, info.scale]),
        SqlValue::Time(_) => (DataType::TimeN, vec![info.scale]),
        SqlValue::DateTime2(_) => (DataType::DateTime2N, vec![info.scale]),
        SqlValue::DateTimeOffset(_) => (DataType::DateTimeOffsetN, vec![info.scale]),
        SqlValue::String(_) => {
            let mut props = Collation::default().to_bytes().to_vec();
            props.extend_from_slice(&8000u16.to_le_bytes());
            (DataType::NVarChar, props)
        }
        SqlValue::Binary(_) => (DataType::BigVarBinary, 8000u16.to_le_bytes().to_vec()),
        _ => {
            return Err(EncodeError::invalid_field(
                "sql_variant",
                "value",
                format!("{} cannot be stored in a sql_variant", value_kind(value)),
            ));
        }
    };
    let base_info = TypeInfo { ty: base, ..info };
    let data = value_bytes(&base_info, value)?;
    if data.len() > VARIANT_MAX_DATA {
        return Err(EncodeError::invalid_field(
            "sql_variant",
            "value",
            "a sql_variant holds at most 8000 bytes (4000 characters)",
        ));
    }
    let mut out = Vec::with_capacity(2 + props.len() + data.len());
    out.push(base as u8);
    out.push(u8::try_from(props.len()).unwrap_or(0));
    out.extend_from_slice(&props);
    out.extend_from_slice(&data);
    Ok(out)
}

/// Writes a value (`TYPE_VARBYTE`) converted to the type described by `info`.
///
/// `text_ptr` selects the ROW encoding for text/ntext/image values (bulk load), which carries a dummy text pointer.
pub fn encode_value(dst: &mut WriteBuf, info: &TypeInfo, value: &SqlValue, text_ptr: bool) -> EncodeResult<()> {
    if value.is_null() {
        match info.length {
            TypeLength::Fixed(_) => {
                return Err(EncodeError::invalid_field(
                    CTX,
                    "value",
                    "NULL for a non-nullable fixed-length type",
                ));
            }
            TypeLength::Byte(_) | TypeLength::Scaled => dst.write_u8(0),
            TypeLength::UShort(_) => dst.write_u16(0xFFFF),
            TypeLength::Long(_) if info.ty == DataType::SsVariant => dst.write_u32(0),
            TypeLength::Long(_) if text_ptr => dst.write_u8(0),
            TypeLength::Long(_) => dst.write_u32(u32::MAX),
            TypeLength::Plp => dst.write_u64(PLP_NULL),
        }
        return Ok(());
    }

    let bytes = value_bytes(info, value)?;
    let too_long = || EncodeError::invalid_field(CTX, "value", "value too long for the type");
    match info.length {
        TypeLength::Fixed(size) => {
            if bytes.len() != size {
                return Err(too_long());
            }
        }
        TypeLength::Byte(_) | TypeLength::Scaled => dst.write_u8(u8::try_from(bytes.len()).map_err(|_| too_long())?),
        TypeLength::UShort(max) => {
            if bytes.len() > usize::from(max) {
                return Err(too_long());
            }
            dst.write_u16(u16::try_from(bytes.len()).map_err(|_| too_long())?);
        }
        TypeLength::Long(_) => {
            if text_ptr && info.ty != DataType::SsVariant {
                // Dummy 16-byte text pointer and 8-byte timestamp.
                dst.write_u8(16);
                dst.write_zeroes(16 + 8);
            }
            dst.write_u32(u32::try_from(bytes.len()).map_err(|_| too_long())?);
        }
        TypeLength::Plp => {
            if text_ptr {
                // Bulk load: SQL Server expects the total length to be left unknown.
                dst.write_u64(PLP_UNKNOWN_LEN);
            } else {
                dst.write_u64(u64::try_from(bytes.len()).map_err(|_| too_long())?);
            }
            if !bytes.is_empty() {
                dst.write_u32(u32::try_from(bytes.len()).map_err(|_| too_long())?);
            }
            dst.write_slice(&bytes);
            dst.write_u32(0);
            return Ok(());
        }
    }
    dst.write_slice(&bytes);
    Ok(())
}

/// Chooses the TYPE_INFO used to send a value as an RPC parameter.
pub fn param_type_info(value: &SqlValue) -> TypeInfo {
    use DataType as T;
    let byte = |ty: T, n: u8| TypeInfo::new(ty, TypeLength::Byte(n));
    let scaled = |ty: T, scale: u8| TypeInfo {
        scale,
        ..TypeInfo::new(ty, TypeLength::Scaled)
    };
    let nvarchar = |chars: usize| {
        let mut info = if chars <= 4000 {
            TypeInfo::new(T::NVarChar, TypeLength::UShort(8000))
        } else {
            TypeInfo::new(T::NVarChar, TypeLength::Plp)
        };
        info.collation = Some(Collation::default());
        info
    };
    match value {
        SqlValue::Null => nvarchar(1),
        SqlValue::Bit(_) => byte(T::BitN, 1),
        SqlValue::TinyInt(_) => byte(T::IntN, 1),
        SqlValue::SmallInt(_) => byte(T::IntN, 2),
        SqlValue::Int(_) => byte(T::IntN, 4),
        SqlValue::BigInt(_) => byte(T::IntN, 8),
        SqlValue::Real(_) => byte(T::FltN, 4),
        SqlValue::Float(_) => byte(T::FltN, 8),
        SqlValue::Money(_) => byte(T::MoneyN, 8),
        SqlValue::SmallMoney(_) => byte(T::MoneyN, 4),
        SqlValue::Decimal(d) => TypeInfo {
            precision: Decimal::MAX_PRECISION,
            scale: d.scale,
            ..byte(T::DecimalN, 17)
        },
        SqlValue::Guid(_) => byte(T::Guid, 16),
        SqlValue::String(s) => nvarchar(s.encode_utf16().count()),
        SqlValue::Json(s) => nvarchar(s.encode_utf16().count().max(4001)),
        SqlValue::Binary(b) | SqlValue::Udt(b) => {
            if b.len() <= 8000 {
                TypeInfo::new(T::BigVarBinary, TypeLength::UShort(8000))
            } else {
                TypeInfo::new(T::BigVarBinary, TypeLength::Plp)
            }
        }
        SqlValue::Date(_) => TypeInfo::new(T::DateN, TypeLength::Scaled),
        SqlValue::Time(t) => scaled(T::TimeN, t.scale()),
        SqlValue::DateTime2(dt) => scaled(T::DateTime2N, dt.time.scale()),
        SqlValue::DateTimeOffset(dt) => scaled(T::DateTimeOffsetN, dt.utc.time.scale()),
        SqlValue::DateTime(_) => byte(T::DateTimN, 8),
        SqlValue::SmallDateTime(_) => byte(T::DateTimN, 4),
        SqlValue::Xml(_) => TypeInfo::new(T::Xml, TypeLength::Plp),
        SqlValue::Variant(_) => TypeInfo::new(T::SsVariant, TypeLength::Long(8009)),
        SqlValue::Vector(v) => {
            let len = VECTOR_HEADER_SIZE + v.values.len() * v.element_type.size();
            TypeInfo {
                scale: v.element_type.to_u8(),
                ..TypeInfo::new(T::Vector, TypeLength::UShort(u16::try_from(len).unwrap_or(u16::MAX)))
            }
        }
    }
}

/// Writes the TYPE_INFO chosen by [`param_type_info`] followed by the value, and returns the TYPE_INFO.
pub fn encode_type_info_and_value(dst: &mut WriteBuf, value: &SqlValue) -> EncodeResult<TypeInfo> {
    let info = param_type_info(value);
    info.encode(dst)?;
    encode_value(dst, &info, value, false)?;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Guid as G;

    fn roundtrip(value: SqlValue) {
        let mut buf = WriteBuf::new();
        let info = encode_type_info_and_value(&mut buf, &value).unwrap();
        let bytes = buf.into_inner();
        let mut cursor = ReadCursor::new(&bytes);
        let decoded_info = TypeInfo::decode(&mut cursor).unwrap();
        assert_eq!(decoded_info, info);
        let decoded = decode_value_no_textptr(&mut cursor, &decoded_info).unwrap();
        assert!(cursor.is_empty(), "trailing bytes for {value:?}");
        assert_eq!(decoded, value);
    }

    /// A `datetimeoffset` written to a column without an offset keeps its local time, as SQL Server converts it.
    #[test]
    fn datetimeoffset_converts_to_local_time() {
        let value = SqlValue::DateTimeOffset(crate::types::DateTimeOffset {
            utc: DateTime2::new(
                Date::from_ymd(2023, 12, 31).unwrap(),
                Time::from_hms_nano(22, 30, 0, 0).unwrap(),
            ),
            offset_minutes: 120,
        });
        let mut info = TypeInfo::new(DataType::DateTime2N, TypeLength::Byte(8));
        info.scale = 7;
        let raw = encode_raw_value(&info, &value).unwrap();
        assert_eq!(
            decode_datetime2(&raw, 7).unwrap().to_string(),
            "2024-01-01 00:30:00.0000000"
        );
    }

    #[test]
    fn value_roundtrips() {
        roundtrip(SqlValue::Bit(true));
        roundtrip(SqlValue::TinyInt(200));
        roundtrip(SqlValue::SmallInt(-2));
        roundtrip(SqlValue::Int(i32::MIN));
        roundtrip(SqlValue::BigInt(i64::MAX));
        roundtrip(SqlValue::Real(1.5));
        roundtrip(SqlValue::Float(-2.25));
        roundtrip(SqlValue::Money(Money(-123_456_789_012)));
        roundtrip(SqlValue::SmallMoney(Money(12345)));
        roundtrip(SqlValue::Decimal(Decimal {
            value: -12_345_678_901_234_567_890_123,
            precision: 38,
            scale: 5,
        }));
        roundtrip(SqlValue::Guid(G([7; 16])));
        roundtrip(SqlValue::String("héllo wörld".to_owned()));
        roundtrip(SqlValue::String("x".repeat(5000)));
        roundtrip(SqlValue::Binary(vec![1, 2, 3]));
        roundtrip(SqlValue::Binary(vec![9; 9000]));
        roundtrip(SqlValue::Date(Date::from_ymd(2024, 5, 17).unwrap()));
        roundtrip(SqlValue::Time(Time::from_hms_nano(23, 59, 59, 999_999_900).unwrap()));
        roundtrip(SqlValue::DateTime2(DateTime2::new(
            Date::from_ymd(1, 1, 1).unwrap(),
            Time::new(12_345, 3).unwrap(),
        )));
        roundtrip(SqlValue::DateTimeOffset(crate::types::DateTimeOffset {
            utc: DateTime2::new(Date::from_ymd(2020, 1, 1).unwrap(), Time::new(1, 7).unwrap()),
            offset_minutes: -840,
        }));
        roundtrip(SqlValue::DateTime(DateTime {
            days: -53_690,
            ticks: 1,
        }));
        roundtrip(SqlValue::SmallDateTime(SmallDateTime {
            days: 10,
            minutes: 1439,
        }));
        roundtrip(SqlValue::Xml("<a>b</a>".to_owned()));
        roundtrip(SqlValue::Variant(Box::new(SqlValue::Int(42))));
        roundtrip(SqlValue::Variant(Box::new(SqlValue::String("v".to_owned()))));
        roundtrip(SqlValue::Vector(Vector {
            element_type: VectorElementType::Float32,
            values: vec![1.0, -2.5, 3.25],
        }));
        roundtrip(SqlValue::Vector(Vector {
            element_type: VectorElementType::Float16,
            values: vec![1.0, -2.5, 0.000_061_035_156],
        }));
    }

    #[test]
    fn nulls() {
        for info in [
            param_type_info(&SqlValue::Int(0)),
            param_type_info(&SqlValue::String(String::new())),
            param_type_info(&SqlValue::Binary(vec![0; 9000])),
            param_type_info(&SqlValue::Date(Date::from_days(0).unwrap())),
        ] {
            let mut buf = WriteBuf::new();
            encode_value(&mut buf, &info, &SqlValue::Null, false).unwrap();
            let bytes = buf.into_inner();
            let decoded = decode_value_no_textptr(&mut ReadCursor::new(&bytes), &info).unwrap();
            assert_eq!(decoded, SqlValue::Null);
        }
    }

    /// To half precision, ties go to the even neighbour (IEEE 754, as `np.float16` or F16C do).
    #[test]
    fn half_precision_rounding() {
        for (value, bits) in [
            (1.0f32, 0x3C00),
            // Halfway between 0x3C00 and 0x3C01, then between 0x3C01 and 0x3C02.
            (1.0 + 1.0 / 2048.0, 0x3C00),
            (1.0 + 3.0 / 2048.0, 0x3C02),
            (1.0 + 1.0 / 2048.0 + f32::EPSILON, 0x3C01),
            (-(1.0 + 1.0 / 2048.0), 0xBC00),
            // Subnormals: half of the smallest, just over it, one and a half.
            (2f32.powi(-25), 0x0000),
            (2f32.powi(-25) * 1.5, 0x0001),
            (2f32.powi(-24) * 1.5, 0x0002),
            // The largest, and halfway to the next power of two: infinity.
            (65504.0, 0x7BFF),
            (65519.0, 0x7BFF),
            (65520.0, 0x7C00),
        ] {
            assert_eq!(f32_to_f16(value), bits, "{value}");
        }
        for bits in 0..=0x7C00 {
            assert_eq!(f32_to_f16(f16_to_f32(bits)), bits);
        }
    }

    #[test]
    fn varchar_code_page() {
        let mut info = TypeInfo::new(DataType::BigVarChar, TypeLength::UShort(100));
        info.collation = Some(Collation::default());
        let mut buf = WriteBuf::new();
        encode_value(&mut buf, &info, &SqlValue::String("café".to_owned()), false).unwrap();
        let bytes = buf.into_inner();
        assert_eq!(bytes, [4, 0, b'c', b'a', b'f', 0xE9]);
        let decoded = decode_value(&mut ReadCursor::new(&bytes), &info).unwrap();
        assert_eq!(decoded, SqlValue::String("café".to_owned()));
    }

    /// Digits beyond the scale of the column are rounded, as when SQL Server converts them.
    #[test]
    fn decimal_is_rounded_to_the_scale() {
        let info = TypeInfo::from_sql_type("decimal(5,2)").unwrap();
        for (value, sent) in [("1.999", "2.00"), ("-1.995", "-2.00"), ("1.994", "1.99")] {
            let value = SqlValue::Decimal(value.parse().unwrap());
            let sent = SqlValue::Decimal(sent.parse().unwrap());
            assert_eq!(
                encode_raw_value(&info, &value).unwrap(),
                encode_raw_value(&info, &sent).unwrap(),
                "{value}"
            );
        }
        // One digit more than the column has, once rounded.
        let value = SqlValue::Decimal("999.999".parse().unwrap());
        assert!(encode_raw_value(&info, &value).is_err());
    }

    #[test]
    fn decimal_beyond_the_precision_is_rejected() {
        for (declaration, value, fits) in [
            ("decimal(4,2)", "99.99", true),
            ("decimal(4,2)", "-99.99", true),
            // The magnitude fits in the 4 bytes of the type, not in its 4 digits.
            ("decimal(4,2)", "100", false),
            ("decimal(4,2)", "-123.45", false),
            ("decimal(19,0)", "9999999999999999999", true),
            ("decimal(19,0)", "10000000000000000000", false),
        ] {
            let info = TypeInfo::from_sql_type(declaration).unwrap();
            let value = SqlValue::Decimal(value.parse().unwrap());
            let encoded = encode_value(&mut WriteBuf::new(), &info, &value, false);
            assert_eq!(encoded.is_ok(), fits, "{value} as {declaration}");
        }
        // 39 digits, which an i128 holds and no SQL Server type does.
        let value = SqlValue::Decimal(Decimal::new(10i128.pow(38), 0));
        assert!(encode_value(&mut WriteBuf::new(), &param_type_info(&value), &value, false).is_err());
    }

    #[test]
    fn decimal_magnitude_beyond_i128_is_rejected() {
        // decimal(38, 0) with a 16-byte magnitude of 2^127: larger than any 38-digit value.
        let mut info = TypeInfo::new(DataType::DecimalN, TypeLength::Byte(17));
        info.precision = 38;
        let mut bytes = vec![17, 0];
        bytes.extend_from_slice(&[0; 15]);
        bytes.push(0x80);
        assert!(decode_value(&mut ReadCursor::new(&bytes), &info).is_err());
        bytes[1] = 1;
        assert!(decode_value(&mut ReadCursor::new(&bytes), &info).is_err());
    }

    #[test]
    fn nested_variant_is_rejected() {
        // A sql_variant whose base type is sql_variant, nested deeply: no recursion without bound.
        let depth = 200_000;
        let mut data = Vec::with_capacity(depth * 2 + 1);
        for _ in 0..depth {
            data.extend_from_slice(&[DataType::SsVariant as u8, 0]);
        }
        data.push(DataType::Int1 as u8);
        data.push(0);
        data.push(7);
        let mut bytes = u32::try_from(data.len()).unwrap().to_le_bytes().to_vec();
        bytes.extend_from_slice(&data);
        let info = TypeInfo::new(DataType::SsVariant, TypeLength::Long(8009));
        let decoded = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || decode_value(&mut ReadCursor::new(&bytes), &info).is_err())
            .unwrap()
            .join();
        assert_eq!(
            decoded.ok(),
            Some(true),
            "a nested sql_variant must be an error, not a stack overflow"
        );
    }

    /// A `sql_variant` cannot hold a `max` type: longer values are refused before they are sent.
    #[test]
    fn long_variants_are_refused() {
        let encode = |value| {
            let mut buf = WriteBuf::new();
            encode_type_info_and_value(&mut buf, &SqlValue::Variant(Box::new(value))).map(|_| buf.into_inner())
        };
        roundtrip(SqlValue::Variant(Box::new(SqlValue::String("a".repeat(4000)))));
        roundtrip(SqlValue::Variant(Box::new(SqlValue::Binary(vec![1; 8000]))));
        assert!(encode(SqlValue::String("a".repeat(4001))).is_err());
        assert!(encode(SqlValue::Binary(vec![1; 8001])).is_err());
    }

    #[test]
    fn variant_decimal_scale_is_checked() {
        // sql_variant holding a decimal with scale 200: formatting it would overflow.
        let data = [DataType::DecimalN as u8, 2, 38, 200, 1, 1, 0, 0, 0];
        let mut bytes = u32::try_from(data.len()).unwrap().to_le_bytes().to_vec();
        bytes.extend_from_slice(&data);
        let info = TypeInfo::new(DataType::SsVariant, TypeLength::Long(8009));
        assert!(decode_value(&mut ReadCursor::new(&bytes), &info).is_err());
    }
}
