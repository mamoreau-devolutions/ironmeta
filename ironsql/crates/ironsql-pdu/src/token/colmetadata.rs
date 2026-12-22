//! COLMETADATA ([MS-TDS] 2.2.7.4) and RETURNVALUE ([MS-TDS] 2.2.7.19).

use std::sync::Arc;

use bitflags::bitflags;
use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::encryption::{CryptoMetadata, EncryptionKeyInfo, decode_cek_table, encode_cek_table};
use crate::string::{read_b_varchar, read_us_varchar, write_b_varchar, write_us_varchar};
use crate::token::token_type;
use crate::types::{SqlValue, TypeInfo, decode_value_no_textptr, encode_value};

bitflags! {
    /// Column `Flags` (least significant bit first).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ColumnFlags: u16 {
        const NULLABLE = 0x0001;
        const CASE_SENSITIVE = 0x0002;
        const UPDATEABLE_READ_WRITE = 0x0004;
        const UPDATEABLE_UNKNOWN = 0x0008;
        const IDENTITY = 0x0010;
        const COMPUTED = 0x0020;
        const FIXED_LEN_CLR_TYPE = 0x0100;
        const SPARSE_COLUMN_SET = 0x0400;
        const ENCRYPTED = 0x0800;
        const HIDDEN = 0x2000;
        const KEY = 0x4000;
        const NULLABLE_UNKNOWN = 0x8000;
    }
}

/// Metadata of a result set column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnMetadata {
    pub name: String,
    pub user_type: u32,
    pub flags: ColumnFlags,
    pub type_info: TypeInfo,
    /// Multi-part base table name, for text, ntext and image columns.
    pub table_name: Option<Vec<String>>,
    /// How the column is encrypted (Always Encrypted): `type_info` is then `varbinary`, the ciphertext.
    pub crypto: Option<CryptoMetadata>,
}

impl ColumnMetadata {
    pub fn is_nullable(&self) -> bool {
        self.flags.contains(ColumnFlags::NULLABLE)
    }
}

impl ColumnMetadata {
    /// A nullable column.
    pub fn new(name: impl Into<String>, type_info: TypeInfo) -> Self {
        Self {
            name: name.into(),
            user_type: 0,
            flags: ColumnFlags::NULLABLE,
            table_name: type_info.ty.is_text_ptr_type().then(Vec::new),
            type_info,
            crypto: None,
        }
    }
}

/// Writes a COLMETADATA token (TDS 7.2 and later layout).
pub fn encode_colmetadata(dst: &mut WriteBuf, columns: &[ColumnMetadata]) -> EncodeResult<()> {
    encode_colmetadata_inner(dst, columns, None)
}

/// Writes a COLMETADATA token when column encryption is negotiated: the CEK table, then the columns with the
/// crypto metadata of the encrypted ones.
pub fn encode_colmetadata_encrypted(
    dst: &mut WriteBuf,
    keys: &[Arc<EncryptionKeyInfo>],
    columns: &[ColumnMetadata],
) -> EncodeResult<()> {
    encode_colmetadata_inner(dst, columns, Some(keys))
}

fn encode_colmetadata_inner(
    dst: &mut WriteBuf,
    columns: &[ColumnMetadata],
    keys: Option<&[Arc<EncryptionKeyInfo>]>,
) -> EncodeResult<()> {
    dst.write_u8(token_type::COLMETADATA);
    if columns.is_empty() {
        dst.write_u16(0xFFFF);
        return Ok(());
    }
    dst.write_u16(
        u16::try_from(columns.len())
            .ok()
            .filter(|&n| n < 0xFFFF)
            .ok_or_else(|| EncodeError::invalid_field("COLMETADATA", "Count", "too many columns"))?,
    );
    if let Some(keys) = keys {
        encode_cek_table(dst, keys)?;
    }
    for column in columns {
        dst.write_u32(column.user_type);
        dst.write_u16(column.flags.bits());
        column.type_info.encode(dst)?;
        if column.type_info.ty.is_text_ptr_type() {
            let parts = column.table_name.as_deref().unwrap_or_default();
            dst.write_u8(
                u8::try_from(parts.len())
                    .map_err(|_| EncodeError::invalid_field("COLMETADATA", "TableName", "too many parts"))?,
            );
            for part in parts {
                write_us_varchar(dst, part, "COLMETADATA")?;
            }
        }
        if keys.is_some()
            && let Some(crypto) = &column.crypto
        {
            crypto.encode(dst, true)?;
        }
        write_b_varchar(dst, &column.name, "COLMETADATA")?;
    }
    Ok(())
}

/// Writes a ROW token, or an NBCROW token (null bitmap, then the non-null values) when `nbc` is set.
pub fn encode_row(dst: &mut WriteBuf, columns: &[ColumnMetadata], values: &[SqlValue], nbc: bool) -> EncodeResult<()> {
    if values.len() != columns.len() {
        return Err(EncodeError::invalid_field(
            "ROW",
            "ColumnData",
            format!("{} values for {} columns", values.len(), columns.len()),
        ));
    }
    if nbc {
        dst.write_u8(token_type::NBCROW);
        let mut bitmap = vec![0u8; columns.len().div_ceil(8)];
        for (i, value) in values.iter().enumerate() {
            if value.is_null() {
                bitmap[i / 8] |= 1 << (i % 8);
            }
        }
        dst.write_slice(&bitmap);
    } else {
        dst.write_u8(token_type::ROW);
    }
    for (column, value) in columns.iter().zip(values) {
        if !(nbc && value.is_null()) {
            encode_value(dst, &column.type_info, value, true)?;
        }
    }
    Ok(())
}

/// Decodes the body of a COLMETADATA token. Returns `None` for `NoMetaData`.
pub(crate) fn decode_colmetadata(
    src: &mut ReadCursor<'_>,
    wide: bool,
    column_encryption: bool,
) -> DecodeResult<Option<Vec<ColumnMetadata>>> {
    let count = src.read_u16()?;
    if count == 0xFFFF {
        return Ok(None);
    }
    let keys = if column_encryption {
        decode_cek_table(src)?
    } else {
        Vec::new()
    };
    let mut columns = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let user_type = if wide {
            src.read_u32()?
        } else {
            u32::from(src.read_u16()?)
        };
        let flags = ColumnFlags::from_bits_retain(src.read_u16()?);
        if flags.contains(ColumnFlags::ENCRYPTED) && !column_encryption {
            return Err(DecodeError::unsupported(
                "COLMETADATA",
                "Always Encrypted columns (COLUMNENCRYPTION was not negotiated)",
            ));
        }
        let type_info = TypeInfo::decode(src)?;
        let table_name = if type_info.ty.is_text_ptr_type() {
            let parts = src.read_u8()?;
            let mut names = Vec::with_capacity(usize::from(parts));
            for _ in 0..parts {
                names.push(read_us_varchar(src)?);
            }
            Some(names)
        } else {
            None
        };
        let crypto = if flags.contains(ColumnFlags::ENCRYPTED) {
            Some(CryptoMetadata::decode(src, true, &keys)?)
        } else {
            None
        };
        let name = read_b_varchar(src)?;
        columns.push(ColumnMetadata {
            name,
            user_type,
            flags,
            type_info,
            table_name,
            crypto,
        });
    }
    Ok(Some(columns))
}

/// RETURNVALUE `Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnValueStatus {
    /// Output parameter of a stored procedure.
    OutputParameter,
    /// Return value of a user-defined function.
    UdfReturnValue,
    Other(u8),
}

/// An output parameter or UDF return value.
#[derive(Debug, Clone, PartialEq)]
pub struct ReturnValue {
    pub ordinal: u16,
    pub name: String,
    pub status: ReturnValueStatus,
    pub user_type: u32,
    pub flags: ColumnFlags,
    pub type_info: TypeInfo,
    /// How the parameter is encrypted (Always Encrypted): `value` is then the ciphertext.
    pub crypto: Option<CryptoMetadata>,
    pub value: SqlValue,
}

impl ReturnValue {
    /// Writes the RETURNVALUE token.
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(token_type::RETURNVALUE);
        dst.write_u16(self.ordinal);
        write_b_varchar(dst, &self.name, "RETURNVALUE")?;
        dst.write_u8(match self.status {
            ReturnValueStatus::OutputParameter => 0x01,
            ReturnValueStatus::UdfReturnValue => 0x02,
            ReturnValueStatus::Other(other) => other,
        });
        dst.write_u32(self.user_type);
        dst.write_u16(self.flags.bits());
        self.type_info.encode(dst)?;
        if let Some(crypto) = &self.crypto {
            crypto.encode(dst, false)?;
        }
        encode_value(dst, &self.type_info, &self.value, false)
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>, wide: bool) -> DecodeResult<Self> {
        let ordinal = src.read_u16()?;
        let name = read_b_varchar(src)?;
        let status = match src.read_u8()? {
            0x01 => ReturnValueStatus::OutputParameter,
            0x02 => ReturnValueStatus::UdfReturnValue,
            other => ReturnValueStatus::Other(other),
        };
        let user_type = if wide {
            src.read_u32()?
        } else {
            u32::from(src.read_u16()?)
        };
        let flags = ColumnFlags::from_bits_retain(src.read_u16()?);
        let type_info = TypeInfo::decode(src)?;
        let crypto = if flags.contains(ColumnFlags::ENCRYPTED) {
            Some(CryptoMetadata::decode(src, false, &[])?)
        } else {
            None
        };
        let value = decode_value_no_textptr(src, &type_info)?;
        Ok(Self {
            ordinal,
            name,
            status,
            user_type,
            flags,
            type_info,
            crypto,
            value,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DataType, TypeLength};

    /// The parts of a table name are counted in one byte.
    #[test]
    fn too_many_table_name_parts_are_refused() {
        let encode = |parts: usize| {
            let mut column = ColumnMetadata::new("c", TypeInfo::new(DataType::Image, TypeLength::Long(100)));
            column.table_name = Some(vec![String::from("t"); parts]);
            encode_colmetadata(&mut WriteBuf::new(), &[column])
        };
        assert!(encode(4).is_ok());
        assert!(encode(256).is_err());
    }
}
