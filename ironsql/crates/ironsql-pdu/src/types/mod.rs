//! TDS data types ([MS-TDS] 2.2.5.4 to 2.2.5.6).

mod clr;
mod codec;
mod collation;
mod temporal;
mod value;

pub use clr::clr_text;
pub use codec::{
    decode_raw_value, decode_value, decode_value_no_textptr, encode_raw_value, encode_type_info_and_value,
    encode_value, param_type_info, read_plp,
};
pub use collation::{CodePage, Collation};
pub use temporal::{Date, DateTime, DateTime2, DateTimeOffset, SmallDateTime, Time};
pub use value::{Decimal, Guid, Money, SqlValue, Vector, VectorElementType};

use ironsql_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, WriteBuf};

use crate::string::{read_b_varchar, read_us_varchar, write_b_varchar};

/// TDS data type tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DataType {
    // Zero-length.
    Null = 0x1F,
    // Fixed-length.
    Int1 = 0x30,
    Bit = 0x32,
    Int2 = 0x34,
    Int4 = 0x38,
    DateTim4 = 0x3A,
    Flt4 = 0x3B,
    Money = 0x3C,
    DateTime = 0x3D,
    Flt8 = 0x3E,
    Money4 = 0x7A,
    Int8 = 0x7F,
    // Variable-length, BYTELEN.
    Guid = 0x24,
    IntN = 0x26,
    Decimal = 0x37,
    Numeric = 0x3F,
    BitN = 0x68,
    DecimalN = 0x6A,
    NumericN = 0x6C,
    FltN = 0x6D,
    MoneyN = 0x6E,
    DateTimN = 0x6F,
    DateN = 0x28,
    TimeN = 0x29,
    DateTime2N = 0x2A,
    DateTimeOffsetN = 0x2B,
    Char = 0x2F,
    VarChar = 0x27,
    Binary = 0x2D,
    VarBinary = 0x25,
    // Variable-length, USHORTLEN.
    BigVarBinary = 0xA5,
    BigVarChar = 0xA7,
    BigBinary = 0xAD,
    BigChar = 0xAF,
    NVarChar = 0xE7,
    NChar = 0xEF,
    Vector = 0xF5,
    // Variable-length, LONGLEN.
    Xml = 0xF1,
    Udt = 0xF0,
    Text = 0x23,
    Image = 0x22,
    NText = 0x63,
    SsVariant = 0x62,
    Json = 0xF4,
    // Table-valued parameter (RPC only).
    Tvp = 0xF3,
}

impl DataType {
    pub fn from_u8(value: u8) -> Option<Self> {
        use DataType::*;
        Some(match value {
            0x1F => Null,
            0x30 => Int1,
            0x32 => Bit,
            0x34 => Int2,
            0x38 => Int4,
            0x3A => DateTim4,
            0x3B => Flt4,
            0x3C => Money,
            0x3D => DateTime,
            0x3E => Flt8,
            0x7A => Money4,
            0x7F => Int8,
            0x24 => Guid,
            0x26 => IntN,
            0x37 => Decimal,
            0x3F => Numeric,
            0x68 => BitN,
            0x6A => DecimalN,
            0x6C => NumericN,
            0x6D => FltN,
            0x6E => MoneyN,
            0x6F => DateTimN,
            0x28 => DateN,
            0x29 => TimeN,
            0x2A => DateTime2N,
            0x2B => DateTimeOffsetN,
            0x2F => Char,
            0x27 => VarChar,
            0x2D => Binary,
            0x25 => VarBinary,
            0xA5 => BigVarBinary,
            0xA7 => BigVarChar,
            0xAD => BigBinary,
            0xAF => BigChar,
            0xE7 => NVarChar,
            0xEF => NChar,
            0xF5 => Vector,
            0xF1 => Xml,
            0xF0 => Udt,
            0x23 => Text,
            0x22 => Image,
            0x63 => NText,
            0x62 => SsVariant,
            0xF4 => Json,
            0xF3 => Tvp,
            _ => return None,
        })
    }

    /// Size of fixed-length types, in bytes.
    pub fn fixed_size(self) -> Option<usize> {
        use DataType::*;
        Some(match self {
            Null => 0,
            Int1 | Bit => 1,
            Int2 => 2,
            Int4 | DateTim4 | Flt4 | Money4 => 4,
            Money | DateTime | Flt8 | Int8 => 8,
            _ => return None,
        })
    }

    /// `true` for types carrying a COLLATION in TYPE_INFO.
    pub fn has_collation(self) -> bool {
        matches!(
            self,
            Self::BigChar | Self::BigVarChar | Self::Text | Self::NText | Self::NChar | Self::NVarChar
        )
    }

    /// `true` for the text, ntext and image types (which use text pointers in ROW tokens).
    pub fn is_text_ptr_type(self) -> bool {
        matches!(self, Self::Text | Self::NText | Self::Image)
    }

    fn is_byte_len(self) -> bool {
        use DataType::*;
        matches!(
            self,
            Guid | IntN
                | Decimal
                | Numeric
                | BitN
                | DecimalN
                | NumericN
                | FltN
                | MoneyN
                | DateTimN
                | Char
                | VarChar
                | Binary
                | VarBinary
        )
    }

    fn is_ushort_len(self) -> bool {
        use DataType::*;
        matches!(
            self,
            BigVarBinary | BigVarChar | BigBinary | BigChar | NVarChar | NChar | Vector
        )
    }
}

/// Where a TYPE_INFO is: that of a UDT depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    Request,
    Response,
}

/// `UDT_INFO` ([MS-TDS] 2.2.5.5.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UdtInfo {
    /// Only sent by the server, in COLMETADATA.
    pub max_byte_size: u16,
    pub db_name: String,
    pub schema_name: String,
    pub type_name: String,
    /// Only sent by the server, in COLMETADATA.
    pub assembly_qualified_name: String,
}

/// `XML_INFO` ([MS-TDS] 2.2.5.5.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmlSchema {
    pub db_name: String,
    pub owning_schema: String,
    pub collection: String,
}

/// Length class of a TYPE_INFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeLength {
    /// Fixed-length type of the given size.
    Fixed(usize),
    /// BYTELEN: the maximum length announced in TYPE_INFO.
    Byte(u8),
    /// USHORTLEN: the maximum length announced in TYPE_INFO.
    UShort(u16),
    /// LONGLEN: the maximum length announced in TYPE_INFO.
    Long(u32),
    /// Partially length-prefixed (`max` types, XML, UDT, JSON).
    Plp,
    /// Length determined by the scale (date and time types).
    Scaled,
}

/// Checks the precision (1 to 38) and scale (at most the precision) of a decimal ([MS-TDS] 2.2.5.5.1.5).
pub(crate) fn check_decimal(precision: u8, scale: u8) -> DecodeResult<()> {
    if (1..=Decimal::MAX_PRECISION).contains(&precision) && scale <= precision {
        Ok(())
    } else {
        Err(DecodeError::invalid_field(
            "TYPE_INFO",
            "PRECISION/SCALE",
            format!("decimal({precision}, {scale})"),
        ))
    }
}

/// The `TYPE_INFO` rule: a data type and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeInfo {
    pub ty: DataType,
    pub length: TypeLength,
    pub precision: u8,
    pub scale: u8,
    pub collation: Option<Collation>,
    pub xml_schema: Option<XmlSchema>,
    pub udt: Option<UdtInfo>,
}

impl TypeInfo {
    const NAME: &'static str = "TYPE_INFO";

    pub fn new(ty: DataType, length: TypeLength) -> Self {
        Self {
            ty,
            length,
            precision: 0,
            scale: 0,
            collation: None,
            xml_schema: None,
            udt: None,
        }
    }

    /// `true` when values use the partially length-prefixed encoding.
    pub fn is_plp(&self) -> bool {
        matches!(self.length, TypeLength::Plp)
    }

    /// Decodes a TYPE_INFO, as found in COLMETADATA or RETURNVALUE.
    pub fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Self::decode_within(src, Within::Response)
    }

    /// Decodes the TYPE_INFO of an RPC parameter, or of a column of a table in one: that of a UDT has names only
    /// ([MS-TDS] 2.2.5.5.2).
    pub fn decode_parameter(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Self::decode_within(src, Within::Request)
    }

    fn decode_within(src: &mut ReadCursor<'_>, within: Within) -> DecodeResult<Self> {
        let raw = src.read_u8()?;
        let ty = DataType::from_u8(raw)
            .ok_or_else(|| DecodeError::unsupported(Self::NAME, format!("unknown data type {raw:#04x}")))?;
        let mut info = TypeInfo::new(ty, TypeLength::Fixed(0));

        if let Some(size) = ty.fixed_size() {
            info.length = TypeLength::Fixed(size);
            return Ok(info);
        }

        match ty {
            DataType::DateN => info.length = TypeLength::Scaled,
            DataType::TimeN | DataType::DateTime2N | DataType::DateTimeOffsetN => {
                info.length = TypeLength::Scaled;
                info.scale = src.read_u8()?;
                if info.scale > 7 {
                    return Err(DecodeError::invalid_field(Self::NAME, "SCALE", "greater than 7"));
                }
            }
            t if t.is_byte_len() => {
                info.length = TypeLength::Byte(src.read_u8()?);
                if matches!(
                    t,
                    DataType::Decimal | DataType::Numeric | DataType::DecimalN | DataType::NumericN
                ) {
                    info.precision = src.read_u8()?;
                    info.scale = src.read_u8()?;
                    check_decimal(info.precision, info.scale)?;
                }
            }
            t if t.is_ushort_len() => {
                let len = src.read_u16()?;
                info.length = if len == 0xFFFF
                    && matches!(t, DataType::BigVarBinary | DataType::BigVarChar | DataType::NVarChar)
                {
                    TypeLength::Plp
                } else {
                    TypeLength::UShort(len)
                };
                if t.has_collation() {
                    info.collation = Some(Collation::decode(src)?);
                }
                if t == DataType::Vector {
                    info.scale = src.read_u8()?;
                }
            }
            DataType::Text | DataType::NText | DataType::Image | DataType::SsVariant => {
                info.length = TypeLength::Long(src.read_u32()?);
                if ty.has_collation() {
                    info.collation = Some(Collation::decode(src)?);
                }
            }
            DataType::Xml => {
                info.length = TypeLength::Plp;
                if src.read_u8()? != 0 {
                    info.xml_schema = Some(XmlSchema {
                        db_name: read_b_varchar(src)?,
                        owning_schema: read_b_varchar(src)?,
                        collection: read_us_varchar(src)?,
                    });
                }
            }
            DataType::Json => info.length = TypeLength::Plp,
            DataType::Udt => {
                info.length = TypeLength::Plp;
                let in_request = within == Within::Request;
                info.udt = Some(UdtInfo {
                    max_byte_size: if in_request { 0 } else { src.read_u16()? },
                    db_name: read_b_varchar(src)?,
                    schema_name: read_b_varchar(src)?,
                    type_name: read_b_varchar(src)?,
                    assembly_qualified_name: if in_request {
                        String::new()
                    } else {
                        read_us_varchar(src)?
                    },
                });
            }
            _ => {
                return Err(DecodeError::unsupported(
                    Self::NAME,
                    format!("data type {ty:?} in TYPE_INFO"),
                ));
            }
        }

        Ok(info)
    }

    /// Encodes the TYPE_INFO of a column or of a returned value.
    pub fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.encode_within(dst, Within::Response)
    }

    /// Encodes the TYPE_INFO of an RPC parameter, or of a column of a table in one.
    pub fn encode_parameter(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.encode_within(dst, Within::Request)
    }

    fn encode_within(&self, dst: &mut WriteBuf, within: Within) -> EncodeResult<()> {
        dst.write_u8(self.ty as u8);
        match self.length {
            TypeLength::Fixed(_) => {}
            TypeLength::Scaled => {
                if self.ty != DataType::DateN {
                    dst.write_u8(self.scale);
                }
            }
            TypeLength::Byte(len) => {
                dst.write_u8(len);
                if matches!(
                    self.ty,
                    DataType::Decimal | DataType::Numeric | DataType::DecimalN | DataType::NumericN
                ) {
                    dst.write_u8(self.precision);
                    dst.write_u8(self.scale);
                }
            }
            TypeLength::UShort(len) => {
                dst.write_u16(len);
                self.encode_collation(dst);
                if self.ty == DataType::Vector {
                    dst.write_u8(self.scale);
                }
            }
            TypeLength::Long(len) => {
                dst.write_u32(len);
                self.encode_collation(dst);
            }
            TypeLength::Plp => match self.ty {
                DataType::Xml => match &self.xml_schema {
                    Some(schema) => {
                        dst.write_u8(1);
                        write_b_varchar(dst, &schema.db_name, Self::NAME)?;
                        write_b_varchar(dst, &schema.owning_schema, Self::NAME)?;
                        crate::string::write_us_varchar(dst, &schema.collection, Self::NAME)?;
                    }
                    None => dst.write_u8(0),
                },
                DataType::Udt => {
                    let udt = self
                        .udt
                        .as_ref()
                        .ok_or_else(|| EncodeError::invalid_field(Self::NAME, "UDT_INFO", "missing"))?;
                    if within == Within::Response {
                        dst.write_u16(udt.max_byte_size);
                    }
                    write_b_varchar(dst, &udt.db_name, Self::NAME)?;
                    write_b_varchar(dst, &udt.schema_name, Self::NAME)?;
                    write_b_varchar(dst, &udt.type_name, Self::NAME)?;
                    if within == Within::Response {
                        crate::string::write_us_varchar(dst, &udt.assembly_qualified_name, Self::NAME)?;
                    }
                }
                DataType::Json => {}
                _ => {
                    dst.write_u16(0xFFFF);
                    self.encode_collation(dst);
                }
            },
        }
        Ok(())
    }

    fn encode_collation(&self, dst: &mut WriteBuf) {
        if self.ty.has_collation() {
            self.collation.unwrap_or_default().encode(dst);
        }
    }

    /// The TYPE_INFO of a T-SQL type declaration such as `int`, `nvarchar(50)`, `varchar(max)`, `decimal(10, 2)` or
    /// `datetime2(3)` (the inverse of [`TypeInfo::sql_type_name`]); character types get the default collation.
    /// `None` for anything else.
    pub fn from_sql_type(declaration: &str) -> Option<Self> {
        use DataType::*;
        let declaration = declaration.trim().to_ascii_lowercase();
        let (name, args) = match declaration.split_once('(') {
            Some((name, rest)) => (name.trim(), Some(rest.strip_suffix(')')?)),
            None => (declaration.as_str(), None),
        };
        let numbers = |args: Option<&str>| -> Option<Vec<u32>> {
            args.map_or(Some(Vec::new()), |args| {
                args.split(',').map(|n| n.trim().parse().ok()).collect()
            })
        };
        let byte = |ty: DataType, n: u8| Self::new(ty, TypeLength::Byte(n));
        let scaled = |ty: DataType, default: u8| -> Option<Self> {
            let scale = match numbers(args)?.as_slice() {
                [] => default,
                [scale] if *scale <= 7 => u8::try_from(*scale).ok()?,
                _ => return None,
            };
            Some(Self {
                scale,
                ..Self::new(ty, TypeLength::Scaled)
            })
        };
        // A sized type: (type, maximum length in units, bytes per unit, has a collation).
        let sized = |ty: DataType, max: u32, unit: u32, collated: bool| -> Option<Self> {
            let length = match args.map(str::trim) {
                Some("max") => TypeLength::Plp,
                _ => {
                    let n = match numbers(args)?.as_slice() {
                        [] => 1,
                        [n] if (1..=max).contains(n) => *n,
                        _ => return None,
                    };
                    TypeLength::UShort(u16::try_from(n * unit).ok()?)
                }
            };
            if matches!(length, TypeLength::Plp) && matches!(ty, BigChar | NChar | BigBinary) {
                return None;
            }
            let mut info = Self::new(ty, length);
            if collated {
                info.collation = Some(Collation::default());
            }
            Some(info)
        };
        let fixed_args = |info: Self| args.is_none().then_some(info);
        match name {
            "bit" => fixed_args(byte(BitN, 1)),
            "tinyint" => fixed_args(byte(IntN, 1)),
            "smallint" => fixed_args(byte(IntN, 2)),
            "int" => fixed_args(byte(IntN, 4)),
            "bigint" => fixed_args(byte(IntN, 8)),
            "real" => fixed_args(byte(FltN, 4)),
            "float" => fixed_args(byte(FltN, 8)),
            "smallmoney" => fixed_args(byte(MoneyN, 4)),
            "money" => fixed_args(byte(MoneyN, 8)),
            "uniqueidentifier" => fixed_args(byte(Guid, 16)),
            "smalldatetime" => fixed_args(byte(DateTimN, 4)),
            "datetime" => fixed_args(byte(DateTimN, 8)),
            "date" => fixed_args(Self::new(DateN, TypeLength::Scaled)),
            "time" => scaled(TimeN, 7),
            "datetime2" => scaled(DateTime2N, 7),
            "datetimeoffset" => scaled(DateTimeOffsetN, 7),
            "decimal" | "numeric" => {
                let (precision, scale) = match numbers(args)?.as_slice() {
                    [] => (18, 0),
                    [precision] => (*precision, 0),
                    [precision, scale] => (*precision, *scale),
                    _ => return None,
                };
                if !(1..=u32::from(value::Decimal::MAX_PRECISION)).contains(&precision) || scale > precision {
                    return None;
                }
                let ty = if name == "decimal" { DecimalN } else { NumericN };
                let precision = u8::try_from(precision).ok()?;
                Some(Self {
                    precision,
                    scale: u8::try_from(scale).ok()?,
                    ..byte(ty, u8::try_from(1 + value::Decimal::magnitude_size(precision)).ok()?)
                })
            }
            "char" => sized(BigChar, 8000, 1, true),
            "varchar" => sized(BigVarChar, 8000, 1, true),
            "nchar" => sized(NChar, 4000, 2, true),
            "nvarchar" => sized(NVarChar, 4000, 2, true),
            "binary" => sized(BigBinary, 8000, 1, false),
            "varbinary" => sized(BigVarBinary, 8000, 1, false),
            "xml" => fixed_args(Self::new(Xml, TypeLength::Plp)),
            _ => None,
        }
    }

    /// Returns the T-SQL type declaration, e.g. `nvarchar(50)` or `decimal(18,2)`.
    pub fn sql_type_name(&self) -> String {
        use DataType::*;
        let len = match self.length {
            TypeLength::Byte(l) => Some(u32::from(l)),
            TypeLength::UShort(l) => Some(u32::from(l)),
            TypeLength::Long(l) => Some(l),
            _ => None,
        };
        let sized = |name: &str, divisor: u32| match (self.length, len) {
            (TypeLength::Plp, _) => format!("{name}(max)"),
            (_, Some(l)) => format!("{name}({})", (l / divisor).max(1)),
            _ => name.to_owned(),
        };
        match self.ty {
            Null => "sql_variant".to_owned(),
            Int1 => "tinyint".to_owned(),
            Bit | BitN => "bit".to_owned(),
            Int2 => "smallint".to_owned(),
            Int4 => "int".to_owned(),
            Int8 => "bigint".to_owned(),
            IntN => match len {
                Some(1) => "tinyint",
                Some(2) => "smallint",
                Some(8) => "bigint",
                _ => "int",
            }
            .to_owned(),
            DateTim4 => "smalldatetime".to_owned(),
            DateTime => "datetime".to_owned(),
            DateTimN => if len == Some(4) { "smalldatetime" } else { "datetime" }.to_owned(),
            Flt4 => "real".to_owned(),
            Flt8 => "float".to_owned(),
            FltN => if len == Some(4) { "real" } else { "float" }.to_owned(),
            Money => "money".to_owned(),
            Money4 => "smallmoney".to_owned(),
            MoneyN => if len == Some(4) { "smallmoney" } else { "money" }.to_owned(),
            Guid => "uniqueidentifier".to_owned(),
            Decimal | DecimalN => format!("decimal({},{})", self.precision, self.scale),
            Numeric | NumericN => format!("numeric({},{})", self.precision, self.scale),
            DateN => "date".to_owned(),
            TimeN => format!("time({})", self.scale),
            DateTime2N => format!("datetime2({})", self.scale),
            DateTimeOffsetN => format!("datetimeoffset({})", self.scale),
            Char | BigChar => sized("char", 1),
            VarChar | BigVarChar => sized("varchar", 1),
            Binary | BigBinary => sized("binary", 1),
            VarBinary | BigVarBinary => sized("varbinary", 1),
            NChar => sized("nchar", 2),
            NVarChar => sized("nvarchar", 2),
            Text => "text".to_owned(),
            NText => "ntext".to_owned(),
            Image => "image".to_owned(),
            Xml => "xml".to_owned(),
            Json => "json".to_owned(),
            Udt => self
                .udt
                .as_ref()
                .map(|u| u.type_name.clone())
                .unwrap_or_else(|| "varbinary(max)".to_owned()),
            SsVariant => "sql_variant".to_owned(),
            Vector => match len {
                Some(l) if l >= 8 => {
                    let element = if self.scale == 1 { 2 } else { 4 };
                    if element == 2 {
                        format!("vector({}, float16)", (l - 8) / element)
                    } else {
                        format!("vector({})", (l - 8) / element)
                    }
                }
                _ => "vector".to_owned(),
            },
            Tvp => "table".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(info: &TypeInfo) {
        let mut buf = WriteBuf::new();
        info.encode(&mut buf).unwrap();
        let bytes = buf.into_inner();
        let mut cursor = ReadCursor::new(&bytes);
        let decoded = TypeInfo::decode(&mut cursor).unwrap();
        assert!(cursor.is_empty());
        assert_eq!(&decoded, info);
    }

    #[test]
    fn type_info_roundtrips() {
        roundtrip(&TypeInfo::new(DataType::Int4, TypeLength::Fixed(4)));
        roundtrip(&TypeInfo::new(DataType::IntN, TypeLength::Byte(8)));
        let mut udt = TypeInfo::new(DataType::Udt, TypeLength::Plp);
        udt.udt = Some(UdtInfo {
            max_byte_size: 892,
            db_name: String::from("db"),
            schema_name: String::from("sys"),
            type_name: String::from("hierarchyid"),
            assembly_qualified_name: String::from("Types, Version=1"),
        });
        roundtrip(&udt);
        let mut decimal = TypeInfo::new(DataType::DecimalN, TypeLength::Byte(17));
        decimal.precision = 38;
        decimal.scale = 4;
        roundtrip(&decimal);
        let mut nvarchar = TypeInfo::new(DataType::NVarChar, TypeLength::UShort(100));
        nvarchar.collation = Some(Collation::default());
        roundtrip(&nvarchar);
        let mut max = TypeInfo::new(DataType::NVarChar, TypeLength::Plp);
        max.collation = Some(Collation::default());
        roundtrip(&max);
        let mut time = TypeInfo::new(DataType::DateTime2N, TypeLength::Scaled);
        time.scale = 7;
        roundtrip(&time);
        roundtrip(&TypeInfo::new(DataType::DateN, TypeLength::Scaled));
        assert_eq!(nvarchar.sql_type_name(), "nvarchar(50)");
        assert_eq!(decimal.sql_type_name(), "decimal(38,4)");
    }

    #[test]
    fn decimal_precision_and_scale_are_checked() {
        // decimal(38, 200), decimal(0, 0) and decimal(10, 12) are not valid ([MS-TDS] 2.2.5.5.1.5).
        for (precision, scale) in [(38u8, 200u8), (0, 0), (10, 12), (39, 0)] {
            let bytes = [DataType::DecimalN as u8, 17, precision, scale];
            assert!(
                TypeInfo::decode(&mut ReadCursor::new(&bytes)).is_err(),
                "decimal({precision}, {scale})"
            );
        }
        let bytes = [DataType::NumericN as u8, 17, 38, 38];
        assert!(TypeInfo::decode(&mut ReadCursor::new(&bytes)).is_ok());
    }
}
