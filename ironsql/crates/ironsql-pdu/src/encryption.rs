//! Always Encrypted on the wire: the column encryption key table and crypto metadata of COLMETADATA and
//! RETURNVALUE ([MS-TDS] 2.2.7.4, 2.2.7.19), the cipher information of encrypted RPC parameters ([MS-TDS] 2.2.6.6),
//! and the normalization of plaintext values before encryption (version 1, as SQL Server's drivers do).
//!
//! The cryptography itself (keys, AEAD_AES_256_CBC_HMAC_SHA256) is in `ironsql-connector`.

use std::sync::Arc;

use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{read_b_varchar, read_us_varchar, write_b_varchar, write_us_varchar};
use crate::types::SqlValue;
use crate::types::{DataType, Time, TypeInfo, TypeLength, decode_raw_value, encode_raw_value};

const NAME: &str = "Always Encrypted metadata";

/// `EncryptionAlgo` of AEAD_AES_256_CBC_HMAC_SHA256, the algorithm SQL Server uses.
pub const AEAD_AES_256_CBC_HMAC_SHA256: u8 = 2;
/// The normalization version this module implements.
pub const NORMALIZATION_VERSION: u8 = 1;

/// Deterministic or randomized encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionType {
    /// The same plaintext always gives the same ciphertext (equality lookups, joins, indexes).
    Deterministic,
    Randomized,
    Other(u8),
}

impl EncryptionType {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Deterministic,
            2 => Self::Randomized,
            other => Self::Other(other),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Deterministic => 1,
            Self::Randomized => 2,
            Self::Other(other) => other,
        }
    }
}

/// A column encryption key, encrypted with one column master key (`EncryptionKeyValue`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct EncryptionKeyValue {
    pub encrypted_key: Vec<u8>,
    /// The key store provider: `MSSQL_CERTIFICATE_STORE`, `AZURE_KEY_VAULT`, ...
    pub key_store_name: String,
    /// The column master key in that store, such as `CurrentUser/My/<thumbprint>`.
    pub key_path: String,
    /// How the column encryption key is encrypted: `RSA_OAEP`.
    pub algorithm: String,
}

/// With the size of the key only.
impl core::fmt::Debug for EncryptionKeyValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncryptionKeyValue")
            .field("encrypted_key_len", &self.encrypted_key.len())
            .field("key_store_name", &self.key_store_name)
            .field("key_path", &self.key_path)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// A column encryption key and its encrypted values (`EK_INFO`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionKeyInfo {
    pub database_id: u32,
    pub cek_id: u32,
    pub cek_version: u32,
    pub cek_md_version: u64,
    pub values: Vec<EncryptionKeyValue>,
}

impl EncryptionKeyInfo {
    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let database_id = src.read_u32()?;
        let cek_id = src.read_u32()?;
        let cek_version = src.read_u32()?;
        let cek_md_version = src.read_u64()?;
        let count = src.read_u8()?;
        let mut values = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let len = usize::from(src.read_u16()?);
            let encrypted_key = src.read_slice(len)?.to_vec();
            values.push(EncryptionKeyValue {
                encrypted_key,
                key_store_name: read_b_varchar(src)?,
                key_path: read_us_varchar(src)?,
                algorithm: read_b_varchar(src)?,
            });
        }
        Ok(Self {
            database_id,
            cek_id,
            cek_version,
            cek_md_version,
            values,
        })
    }

    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u32(self.database_id);
        dst.write_u32(self.cek_id);
        dst.write_u32(self.cek_version);
        dst.write_u64(self.cek_md_version);
        dst.write_u8(
            u8::try_from(self.values.len())
                .map_err(|_| EncodeError::invalid_field(NAME, "Count", "too many key values"))?,
        );
        for value in &self.values {
            dst.write_u16(
                u16::try_from(value.encrypted_key.len())
                    .map_err(|_| EncodeError::invalid_field(NAME, "EncryptedKey", "too long"))?,
            );
            dst.write_slice(&value.encrypted_key);
            write_b_varchar(dst, &value.key_store_name, NAME)?;
            write_us_varchar(dst, &value.key_path, NAME)?;
            write_b_varchar(dst, &value.algorithm, NAME)?;
        }
        Ok(())
    }
}

/// Decodes a `CekTable`.
pub fn decode_cek_table(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<Arc<EncryptionKeyInfo>>> {
    let count = src.read_u16()?;
    (0..count)
        .map(|_| EncryptionKeyInfo::decode(src).map(Arc::new))
        .collect()
}

/// Encodes a `CekTable`.
pub fn encode_cek_table(dst: &mut WriteBuf, keys: &[Arc<EncryptionKeyInfo>]) -> EncodeResult<()> {
    dst.write_u16(
        u16::try_from(keys.len()).map_err(|_| EncodeError::invalid_field(NAME, "EkValueCount", "too many keys"))?,
    );
    keys.iter().try_for_each(|key| key.encode(dst))
}

/// How a column or output parameter is encrypted (`CryptoMetaData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoMetadata {
    /// Index of the key in the CEK table (columns only; 0 for RETURNVALUE).
    pub ordinal: u16,
    pub user_type: u32,
    /// The TYPE_INFO of the plaintext.
    pub base_type: TypeInfo,
    pub algorithm: u8,
    /// The algorithm, when `algorithm` is 0 (custom).
    pub algorithm_name: Option<String>,
    pub encryption_type: EncryptionType,
    pub normalization_version: u8,
    /// The column encryption key, from the CEK table (columns only).
    pub key: Option<Arc<EncryptionKeyInfo>>,
}

impl CryptoMetadata {
    /// Decodes the metadata of a column (`with_ordinal`) or of an output parameter, resolving the key in `keys`.
    pub fn decode(src: &mut ReadCursor<'_>, with_ordinal: bool, keys: &[Arc<EncryptionKeyInfo>]) -> DecodeResult<Self> {
        let ordinal = if with_ordinal { src.read_u16()? } else { 0 };
        let user_type = src.read_u32()?;
        let base_type = TypeInfo::decode(src)?;
        let algorithm = src.read_u8()?;
        let algorithm_name = if algorithm == 0 {
            Some(read_b_varchar(src)?)
        } else {
            None
        };
        let encryption_type = EncryptionType::from_u8(src.read_u8()?);
        let normalization_version = src.read_u8()?;
        let key = if with_ordinal {
            Some(Arc::clone(keys.get(usize::from(ordinal)).ok_or_else(|| {
                DecodeError::invalid_field(NAME, "Ordinal", format!("no key {ordinal} in the CEK table"))
            })?))
        } else {
            None
        };
        Ok(Self {
            ordinal,
            user_type,
            base_type,
            algorithm,
            algorithm_name,
            encryption_type,
            normalization_version,
            key,
        })
    }

    pub fn encode(&self, dst: &mut WriteBuf, with_ordinal: bool) -> EncodeResult<()> {
        if with_ordinal {
            dst.write_u16(self.ordinal);
        }
        dst.write_u32(self.user_type);
        self.base_type.encode(dst)?;
        dst.write_u8(self.algorithm);
        if self.algorithm == 0 {
            write_b_varchar(dst, self.algorithm_name.as_deref().unwrap_or_default(), NAME)?;
        }
        dst.write_u8(self.encryption_type.to_u8());
        dst.write_u8(self.normalization_version);
        Ok(())
    }
}

/// How an RPC parameter is encrypted (`ParamCipherInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamCipherInfo {
    /// The TYPE_INFO of the plaintext.
    pub base_type: TypeInfo,
    pub algorithm: u8,
    pub algorithm_name: Option<String>,
    pub encryption_type: EncryptionType,
    pub database_id: u32,
    pub cek_id: u32,
    pub cek_version: u32,
    pub cek_md_version: u64,
    pub normalization_version: u8,
}

impl ParamCipherInfo {
    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let base_type = TypeInfo::decode_parameter(src)?;
        let algorithm = src.read_u8()?;
        let algorithm_name = if algorithm == 0 {
            Some(read_b_varchar(src)?)
        } else {
            None
        };
        Ok(Self {
            base_type,
            algorithm,
            algorithm_name,
            encryption_type: EncryptionType::from_u8(src.read_u8()?),
            database_id: src.read_u32()?,
            cek_id: src.read_u32()?,
            cek_version: src.read_u32()?,
            cek_md_version: src.read_u64()?,
            normalization_version: src.read_u8()?,
        })
    }

    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.base_type.encode(dst)?;
        dst.write_u8(self.algorithm);
        if self.algorithm == 0 {
            write_b_varchar(dst, self.algorithm_name.as_deref().unwrap_or_default(), NAME)?;
        }
        dst.write_u8(self.encryption_type.to_u8());
        dst.write_u32(self.database_id);
        dst.write_u32(self.cek_id);
        dst.write_u32(self.cek_version);
        dst.write_u64(self.cek_md_version);
        dst.write_u8(self.normalization_version);
        Ok(())
    }
}

/// The TYPE_INFO an encrypted value travels as: `varbinary(max)`.
pub fn ciphertext_type() -> TypeInfo {
    TypeInfo::new(DataType::BigVarBinary, TypeLength::Plp)
}

/// The declared length of a type: bytes for fixed and BYTELEN types, characters times width for strings.
fn declared_len(info: &TypeInfo) -> usize {
    match info.length {
        TypeLength::Fixed(n) => n,
        TypeLength::Byte(n) => usize::from(n),
        TypeLength::UShort(n) => usize::from(n),
        TypeLength::Long(n) => usize::try_from(n).unwrap_or(usize::MAX),
        TypeLength::Plp | TypeLength::Scaled => 0,
    }
}

/// The integer width of an integer type.
fn int_width(info: &TypeInfo) -> usize {
    match info.ty {
        DataType::Int1 => 1,
        DataType::Int2 => 2,
        DataType::Int4 => 4,
        DataType::Int8 => 8,
        _ => declared_len(info),
    }
}

fn unsupported(info: &TypeInfo) -> EncodeError {
    EncodeError::invalid_field(NAME, "type", format!("{:?} values cannot be encrypted", info.ty))
}

fn is_finite(raw: &[u8]) -> bool {
    match *raw {
        [a, b, c, d] => f32::from_le_bytes([a, b, c, d]).is_finite(),
        [a, b, c, d, e, f, g, h] => f64::from_le_bytes([a, b, c, d, e, f, g, h]).is_finite(),
        _ => false,
    }
}

/// Converts time increments at `scale` to 100-nanosecond units, as 5 bytes.
fn time_to_normalized(raw: &[u8], scale: u8) -> [u8; 5] {
    let mut buf = [0u8; 8];
    buf[..raw.len()].copy_from_slice(raw);
    let units = u64::from_le_bytes(buf) * 10u64.pow(u32::from(7 - scale.min(7)));
    let bytes = units.to_le_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]]
}

fn time_from_normalized(normalized: &[u8], scale: u8) -> Vec<u8> {
    let mut buf = [0u8; 8];
    buf[..5].copy_from_slice(&normalized[..5]);
    let increments = u64::from_le_bytes(buf) / 10u64.pow(u32::from(7 - scale.min(7)));
    increments.to_le_bytes()[..Time::wire_size(scale)].to_vec()
}

/// The plaintext of `value`, as the type `base`, normalized (version 1) for encryption: integers and bits as 8
/// bytes, money as 8 bytes, decimals as 17 bytes, times in 100 ns units, strings and binaries as their bytes (not
/// padded to a fixed length: `char(5)` `ab` is encrypted as `ab`, and read back as `ab   `).
pub fn normalize(value: &SqlValue, base: &TypeInfo) -> EncodeResult<Vec<u8>> {
    use DataType::*;
    // Fixed-length strings and binaries are encrypted as given, without padding (as SQL Server's drivers do).
    let varying = match base.ty {
        Char => Some(VarChar),
        BigChar => Some(BigVarChar),
        NChar => Some(NVarChar),
        Binary => Some(VarBinary),
        BigBinary => Some(BigVarBinary),
        _ => None,
    };
    let raw = match varying {
        Some(ty) => encode_raw_value(&TypeInfo { ty, ..base.clone() }, value)?,
        None => encode_raw_value(base, value)?,
    };
    // The server only sees the ciphertext: nobody checks this after us.
    if matches!(base.length, TypeLength::UShort(max) if raw.len() > usize::from(max)) {
        return Err(EncodeError::invalid_field(
            NAME,
            "value",
            format!("too long for {}", base.sql_type_name()),
        ));
    }
    if matches!(base.ty, Flt4 | Flt8 | FltN) && !is_finite(&raw) {
        return Err(EncodeError::invalid_field(
            NAME,
            "value",
            format!("out of the range of {}", base.sql_type_name()),
        ));
    }
    Ok(match base.ty {
        Bit | BitN => i64::from(raw.first().copied().unwrap_or(0) != 0).to_le_bytes().to_vec(),
        Int1 | Int2 | Int4 | Int8 | IntN => {
            let wide: i64 = match raw.len() {
                1 => i64::from(raw[0]),
                2 => i64::from(i16::from_le_bytes([raw[0], raw[1]])),
                4 => i64::from(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
                8 => i64::from_le_bytes(raw.as_slice().try_into().map_err(|_| unsupported(base))?),
                _ => return Err(unsupported(base)),
            };
            wide.to_le_bytes().to_vec()
        }
        Flt4 | Flt8 | FltN | DateTime | DateTim4 | DateTimN | Guid | DateN => raw,
        Money | Money4 | MoneyN => {
            if raw.len() == 4 {
                let value = i64::from(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
                let mut out = Vec::with_capacity(8);
                out.extend_from_slice(&((value >> 32) as i32).to_le_bytes());
                out.extend_from_slice(&(value as u32).to_le_bytes());
                out
            } else {
                raw
            }
        }
        Decimal | Numeric | DecimalN | NumericN => {
            let mut out = vec![0u8; 17];
            out[..raw.len()].copy_from_slice(&raw);
            out
        }
        TimeN => time_to_normalized(&raw, base.scale).to_vec(),
        DateTime2N | DateTimeOffsetN => {
            let time_len = Time::wire_size(base.scale);
            let mut out = time_to_normalized(&raw[..time_len], base.scale).to_vec();
            out.extend_from_slice(&raw[time_len..]);
            out
        }
        Char | VarChar | BigChar | BigVarChar | NChar | NVarChar | Binary | VarBinary | BigBinary | BigVarBinary => raw,
        _ => return Err(unsupported(base)),
    })
}

fn invalid(base: &TypeInfo, len: usize) -> DecodeError {
    DecodeError::invalid_field(NAME, "plaintext", format!("{len} bytes for an encrypted {:?}", base.ty))
}

/// The value of a decrypted plaintext normalized for the type `base`.
pub fn denormalize(plaintext: &[u8], base: &TypeInfo) -> DecodeResult<SqlValue> {
    use DataType::*;
    let len = plaintext.len();
    let long = || -> DecodeResult<i64> {
        Ok(i64::from_le_bytes(
            plaintext.try_into().map_err(|_| invalid(base, len))?,
        ))
    };
    let raw: Vec<u8> = match base.ty {
        Bit | BitN => vec![u8::from(long()? != 0)],
        Int1 | Int2 | Int4 | Int8 | IntN => {
            let width = int_width(base);
            if !matches!(width, 1 | 2 | 4 | 8) {
                return Err(invalid(base, len));
            }
            long()?.to_le_bytes()[..width].to_vec()
        }
        Money | Money4 | MoneyN => {
            if len != 8 {
                return Err(invalid(base, len));
            }
            if declared_len(base) == 4 || base.ty == Money4 {
                let hi = i32::from_le_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]);
                let lo = u32::from_le_bytes([plaintext[4], plaintext[5], plaintext[6], plaintext[7]]);
                let value = (i64::from(hi) << 32) | i64::from(lo);
                i32::try_from(value)
                    .map_err(|_| invalid(base, len))?
                    .to_le_bytes()
                    .to_vec()
            } else {
                plaintext.to_vec()
            }
        }
        Decimal | Numeric | DecimalN | NumericN => {
            let size = crate::types::Decimal::magnitude_size(base.precision);
            if len != 17 {
                return Err(invalid(base, len));
            }
            plaintext[..=size].to_vec()
        }
        TimeN => {
            if len != 5 {
                return Err(invalid(base, len));
            }
            time_from_normalized(plaintext, base.scale)
        }
        DateTime2N | DateTimeOffsetN => {
            let expected = if base.ty == DateTime2N { 8 } else { 10 };
            if len != expected {
                return Err(invalid(base, len));
            }
            let mut out = time_from_normalized(&plaintext[..5], base.scale);
            out.extend_from_slice(&plaintext[5..]);
            out
        }
        Char | BigChar | Binary | BigBinary => {
            let mut out = plaintext.to_vec();
            let pad = if matches!(base.ty, Char | BigChar) { b' ' } else { 0 };
            out.resize(declared_len(base).max(len), pad);
            out
        }
        NChar => {
            let mut out = plaintext.to_vec();
            while out.len() < declared_len(base) {
                out.extend_from_slice(&[b' ', 0]);
            }
            out
        }
        _ => plaintext.to_vec(),
    };
    decode_raw_value(base, &raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Date, DateTime2, DateTimeOffset, Decimal, Money, param_type_info};

    fn round_trip(value: SqlValue, base: &TypeInfo) -> Vec<u8> {
        let normalized = normalize(&value, base).unwrap();
        assert_eq!(denormalize(&normalized, base).unwrap(), value, "{base:?}");
        normalized
    }

    #[test]
    fn integers_and_bits_are_eight_bytes() {
        let int = TypeInfo::new(DataType::IntN, TypeLength::Byte(4));
        assert_eq!(round_trip(SqlValue::Int(-2), &int), (-2i64).to_le_bytes());
        let tiny = TypeInfo::new(DataType::IntN, TypeLength::Byte(1));
        assert_eq!(round_trip(SqlValue::TinyInt(200), &tiny), 200i64.to_le_bytes());
        let bit = TypeInfo::new(DataType::BitN, TypeLength::Byte(1));
        assert_eq!(round_trip(SqlValue::Bit(true), &bit), 1i64.to_le_bytes());
    }

    #[test]
    fn money_decimal_and_strings() {
        let small = TypeInfo::new(DataType::MoneyN, TypeLength::Byte(4));
        let normalized = round_trip(SqlValue::SmallMoney(Money(-12_345)), &small);
        assert_eq!(normalized.len(), 8);
        assert_eq!(
            &normalized[..4],
            &(-1i32).to_le_bytes(),
            "high part of a negative value"
        );

        let decimal = Decimal {
            value: -1_234_567,
            precision: 38,
            scale: 2,
        };
        let info = param_type_info(&SqlValue::Decimal(decimal));
        let normalized = round_trip(SqlValue::Decimal(decimal), &info);
        assert_eq!(normalized.len(), 17);
        assert_eq!(normalized[0], 0, "negative");

        let text = param_type_info(&SqlValue::String(String::from("héllo")));
        assert_eq!(round_trip(SqlValue::String(String::from("héllo")), &text).len(), 10);
    }

    #[test]
    fn times_are_in_100ns_units() {
        let date = Date::from_days(738_000).unwrap();
        let time = Time::new(123_456, 3).unwrap();
        let mut info = TypeInfo::new(DataType::DateTime2N, TypeLength::Scaled);
        info.scale = 3;
        let normalized = round_trip(SqlValue::DateTime2(DateTime2::new(date, time)), &info);
        assert_eq!(normalized.len(), 8);
        let mut units = [0u8; 8];
        units[..5].copy_from_slice(&normalized[..5]);
        assert_eq!(u64::from_le_bytes(units), 123_456 * 10_000);

        let mut info = TypeInfo::new(DataType::DateTimeOffsetN, TypeLength::Scaled);
        info.scale = 7;
        let value = SqlValue::DateTimeOffset(DateTimeOffset {
            utc: DateTime2::new(date, Time::new(9, 7).unwrap()),
            offset_minutes: -300,
        });
        assert_eq!(round_trip(value, &info).len(), 10);
    }

    #[test]
    fn key_table_and_metadata_round_trip() {
        let key = Arc::new(EncryptionKeyInfo {
            database_id: 5,
            cek_id: 1,
            cek_version: 1,
            cek_md_version: 0x0102_0304_0506_0708,
            values: vec![EncryptionKeyValue {
                encrypted_key: vec![1, 2, 3],
                key_store_name: String::from("MSSQL_CERTIFICATE_STORE"),
                key_path: String::from("CurrentUser/My/ABCDEF"),
                algorithm: String::from("RSA_OAEP"),
            }],
        });
        let mut buf = WriteBuf::new();
        encode_cek_table(&mut buf, std::slice::from_ref(&key)).unwrap();
        let metadata = CryptoMetadata {
            ordinal: 0,
            user_type: 0,
            base_type: TypeInfo::new(DataType::IntN, TypeLength::Byte(4)),
            algorithm: AEAD_AES_256_CBC_HMAC_SHA256,
            algorithm_name: None,
            encryption_type: EncryptionType::Deterministic,
            normalization_version: 1,
            key: Some(Arc::clone(&key)),
        };
        metadata.encode(&mut buf, true).unwrap();
        let bytes = buf.into_inner();
        let mut src = ReadCursor::new(&bytes);
        let keys = decode_cek_table(&mut src).unwrap();
        assert_eq!(keys, vec![Arc::clone(&key)]);
        assert_eq!(CryptoMetadata::decode(&mut src, true, &keys).unwrap(), metadata);
        assert!(src.is_empty());
    }

    #[test]
    fn debug_hides_the_encrypted_key() {
        let value = EncryptionKeyValue {
            encrypted_key: vec![211, 212, 213],
            key_store_name: String::from("MSSQL_CERTIFICATE_STORE"),
            key_path: String::from("CurrentUser/My/aa"),
            algorithm: String::from("RSA_OAEP"),
        };
        let text = format!("{value:?}");
        assert!(
            text.contains("encrypted_key_len: 3") && text.contains("CurrentUser/My/aa"),
            "{text}"
        );
        assert!(!text.contains("211"), "{text}");
    }
}
