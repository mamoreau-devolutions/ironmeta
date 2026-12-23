//! The stubs of the winreg methods this crate implements ([MS-RRP] 3.1.5).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ConformantVaryingArray, ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, ndr_struct};
use ironmsrpc_pdu::SyntaxId;

/// `winreg` v1.0.
pub const WINREG: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x338C_D001,
        0x2244,
        0x31F1,
        [0xAA, 0xAA, 0x90, 0x00, 0x38, 0x00, 0x10, 0x03],
    ),
    1,
    0,
);
/// The well-known named pipe (served by the RemoteRegistry service).
pub const PIPE: &str = "winreg";

pub const OPNUM_OPEN_CLASSES_ROOT: u16 = 0;
pub const OPNUM_OPEN_CURRENT_USER: u16 = 1;
pub const OPNUM_OPEN_LOCAL_MACHINE: u16 = 2;
pub const OPNUM_OPEN_USERS: u16 = 4;
pub const OPNUM_BASE_REG_CLOSE_KEY: u16 = 5;
pub const OPNUM_BASE_REG_ENUM_KEY: u16 = 9;
pub const OPNUM_BASE_REG_ENUM_VALUE: u16 = 10;
pub const OPNUM_BASE_REG_OPEN_KEY: u16 = 15;
pub const OPNUM_BASE_REG_QUERY_INFO_KEY: u16 = 16;
pub const OPNUM_BASE_REG_QUERY_VALUE: u16 = 17;
pub const OPNUM_BASE_REG_CREATE_KEY: u16 = 6;
pub const OPNUM_BASE_REG_DELETE_KEY: u16 = 7;
pub const OPNUM_BASE_REG_DELETE_VALUE: u16 = 8;
pub const OPNUM_BASE_REG_SET_VALUE: u16 = 22;
pub const OPNUM_BASE_REG_FLUSH_KEY: u16 = 11;
pub const OPNUM_BASE_REG_GET_KEY_SECURITY: u16 = 12;
pub const OPNUM_BASE_REG_GET_VERSION: u16 = 26;
pub const OPNUM_OPEN_CURRENT_CONFIG: u16 = 27;

/// `SECURITY_INFORMATION` bits: the parts of a security descriptor to read.
pub mod security_information {
    pub const OWNER: u32 = 0x0000_0001;
    pub const GROUP: u32 = 0x0000_0002;
    pub const DACL: u32 = 0x0000_0004;
    /// Needs `ACCESS_SYSTEM_SECURITY` on the key.
    pub const SACL: u32 = 0x0000_0008;
}

/// `dwOptions` of `BaseRegCreateKey` and `BaseRegOpenKey`, whose type is only for a new key.
pub mod key_options {
    /// The key and its values are kept on disk.
    pub const NON_VOLATILE: u32 = 0x0000_0000;
    /// The key lives in memory until the server restarts; its subkeys must be volatile too.
    pub const VOLATILE: u32 = 0x0000_0001;
    /// The new key is a symbolic link, to the key that its [`SYMBOLIC_LINK_VALUE`](super::SYMBOLIC_LINK_VALUE) names.
    pub const CREATE_LINK: u32 = 0x0000_0002;
    /// The privileges of the caller to back up and restore give the access, not the access asked for.
    pub const BACKUP_RESTORE: u32 = 0x0000_0004;
    /// Opens a symbolic link itself, not the key that it points to.
    pub const OPEN_LINK: u32 = 0x0000_0008;
}

/// The value of a symbolic link, of type [`value_type::LINK`]: the object name of its target, such as
/// `\Registry\Machine\SOFTWARE\Target`, in UTF-16 without a terminator.
pub const SYMBOLIC_LINK_VALUE: &str = "SymbolicLinkValue";

/// `lpdwDisposition` values of `BaseRegCreateKey`.
pub mod disposition {
    pub const CREATED_NEW_KEY: u32 = 1;
    pub const OPENED_EXISTING_KEY: u32 = 2;
}

/// `REGSAM` access rights.
pub mod access {
    pub const KEY_QUERY_VALUE: u32 = 0x0000_0001;
    pub const KEY_SET_VALUE: u32 = 0x0000_0002;
    pub const KEY_CREATE_SUB_KEY: u32 = 0x0000_0004;
    pub const DELETE: u32 = 0x0001_0000;
    pub const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0000_0008;
    /// For a key of type [`CREATE_LINK`](super::key_options::CREATE_LINK).
    pub const KEY_CREATE_LINK: u32 = 0x0000_0020;
    /// Query values, enumerate subkeys, notify and read the security descriptor.
    pub const KEY_READ: u32 = 0x0002_0019;
    pub const KEY_WOW64_64KEY: u32 = 0x0000_0100;
    pub const KEY_WOW64_32KEY: u32 = 0x0000_0200;
    pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
}

/// Win32 errors the methods return.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const FILE_NOT_FOUND: u32 = 2;
    pub const ACCESS_DENIED: u32 = 5;
    pub const INSUFFICIENT_BUFFER: u32 = 122;
    pub const ALREADY_EXISTS: u32 = 183;
    pub const MORE_DATA: u32 = 234;
    pub const NO_MORE_ITEMS: u32 = 259;
    /// The key of an open handle was deleted.
    pub const KEY_DELETED: u32 = 1018;
}

/// Value types.
pub mod value_type {
    pub const NONE: u32 = 0;
    pub const SZ: u32 = 1;
    pub const EXPAND_SZ: u32 = 2;
    pub const BINARY: u32 = 3;
    pub const DWORD: u32 = 4;
    pub const DWORD_BIG_ENDIAN: u32 = 5;
    pub const LINK: u32 = 6;
    pub const MULTI_SZ: u32 = 7;
    pub const QWORD: u32 = 11;
}

ndr_struct! {
    /// `RRP_UNICODE_STRING`: an `RPC_UNICODE_STRING` whose length counts the terminator, and whose maximum
    /// length is the room the server may fill in an output string.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RrpString {
        pub length: u16,
        pub maximum_length: u16,
        pub buffer: Option<ConformantVaryingArray<u16>>,
    }
}

impl RrpString {
    /// `s` with its terminator.
    pub fn new(s: &str) -> Self {
        let units: Vec<u16> = s.encode_utf16().chain([0]).collect();
        let bytes = u16::try_from(units.len() * 2).unwrap_or(u16::MAX);
        Self {
            length: bytes,
            maximum_length: bytes,
            buffer: Some(ConformantVaryingArray::new(units)),
        }
    }

    /// An empty string with room for `chars` characters, for the server to fill.
    pub fn with_capacity(chars: u16) -> Self {
        Self {
            length: 0,
            maximum_length: chars.saturating_mul(2),
            buffer: Some(ConformantVaryingArray {
                max_count: usize::from(chars),
                offset: 0,
                items: Vec::new(),
            }),
        }
    }

    /// The text, cut at `length` and at the terminator.
    pub fn to_string_lossy(&self) -> String {
        let units = self.buffer.as_ref().map_or(&[][..], |b| &b.items[..]);
        let units = &units[..units.len().min(usize::from(self.length / 2))];
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        String::from_utf16_lossy(&units[..end])
    }
}

ndr_struct! {
    /// `FILETIME`: 100-nanosecond intervals since 1601-01-01 UTC.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct FileTime {
        pub low_date_time: u32,
        pub high_date_time: u32,
    }
}

impl FileTime {
    pub fn as_u64(self) -> u64 {
        u64::from(self.high_date_time) << 32 | u64::from(self.low_date_time)
    }

    /// Seconds since 1970-01-01 UTC, if after it.
    pub fn unix_seconds(self) -> Option<u64> {
        (self.as_u64() / 10_000_000).checked_sub(11_644_473_600)
    }
}

/// A registry value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    String(String),
    ExpandString(String),
    MultiString(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    /// Any other type, with its data.
    Other {
        value_type: u32,
        data: Vec<u8>,
    },
}

fn utf16(data: &[u8]) -> String {
    let units: Vec<u16> = data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

impl RegValue {
    /// The type and data of the value, as `BaseRegSetValue` takes them.
    pub fn encode(&self) -> (u32, Vec<u8>) {
        fn utf16z<'a>(strings: impl IntoIterator<Item = &'a str>) -> Vec<u8> {
            strings
                .into_iter()
                .flat_map(|s| s.encode_utf16().chain([0]))
                .flat_map(u16::to_le_bytes)
                .collect()
        }
        match self {
            Self::String(s) => (value_type::SZ, utf16z([s.as_str()])),
            Self::ExpandString(s) => (value_type::EXPAND_SZ, utf16z([s.as_str()])),
            Self::MultiString(strings) => {
                let mut data = utf16z(strings.iter().map(String::as_str));
                data.extend([0, 0]);
                (value_type::MULTI_SZ, data)
            }
            Self::Dword(v) => (value_type::DWORD, v.to_le_bytes().to_vec()),
            Self::Qword(v) => (value_type::QWORD, v.to_le_bytes().to_vec()),
            Self::Binary(data) => (value_type::BINARY, data.clone()),
            Self::Other { value_type, data } => (*value_type, data.clone()),
        }
    }

    /// Decodes `data` of type `value_type`; malformed numbers fall back to [`RegValue::Other`].
    pub fn decode(value_type: u32, data: Vec<u8>) -> Self {
        match value_type {
            value_type::SZ => Self::String(utf16(&data)),
            value_type::EXPAND_SZ => Self::ExpandString(utf16(&data)),
            value_type::MULTI_SZ => {
                let units: Vec<u16> = data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
                Self::MultiString(
                    units
                        .split(|&u| u == 0)
                        .filter(|s| !s.is_empty())
                        .map(String::from_utf16_lossy)
                        .collect(),
                )
            }
            value_type::BINARY => Self::Binary(data),
            value_type::DWORD if data.len() == 4 => {
                Self::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
            }
            value_type::QWORD if data.len() == 8 => {
                let mut b = [0; 8];
                b.copy_from_slice(&data);
                Self::Qword(u64::from_le_bytes(b))
            }
            _ => Self::Other { value_type, data },
        }
    }
}

/// A request that opens a predefined key (`OpenLocalMachine`, `OpenUsers`, ...).
pub fn open_root_stub(syntax: NdrSyntax, desired_access: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<u16>)?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// A request whose only parameter is a key (`BaseRegCloseKey`).
pub fn key_stub(syntax: NdrSyntax, key: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    Ok(e.into_inner())
}

/// The response of a method that returns a key and a Win32 error (the opens, `BaseRegCloseKey`).
pub fn key_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `BaseRegOpenKey` request: `sub_key` is a path under `key`, with `\` separators.
pub fn open_key_stub(
    syntax: NdrSyntax,
    key: &ContextHandle,
    sub_key: &str,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    open_key_with_options_stub(syntax, key, sub_key, 0, desired_access)
}

/// `BaseRegOpenKey` request with [`key_options`], such as [`key_options::OPEN_LINK`].
pub fn open_key_with_options_stub(
    syntax: NdrSyntax,
    key: &ContextHandle,
    sub_key: &str,
    options: u32,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&RrpString::new(sub_key))?;
    e.write_value(&options)?;
    e.write_value(&desired_access)?;
    Ok(e.into_inner())
}

/// Room for a class name.
const CLASS_CHARS: u16 = 256;
/// Room for a key name (255 characters at most) or a value name (16383 at most).
pub const NAME_CHARS: u16 = 16_384;

/// `BaseRegQueryInfoKey` request.
pub fn query_info_key_stub(syntax: NdrSyntax, key: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&RrpString::with_capacity(CLASS_CHARS))?;
    Ok(e.into_inner())
}

/// What `BaseRegQueryInfoKey` returns about a key. Lengths are in characters, sizes in bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyInfo {
    pub class: String,
    pub sub_keys: u32,
    pub max_sub_key_len: u32,
    pub max_class_len: u32,
    pub values: u32,
    pub max_value_name_len: u32,
    pub max_value_len: u32,
    pub security_descriptor_size: u32,
    pub last_write_time: FileTime,
}

/// `BaseRegQueryInfoKey` response.
pub fn query_info_key_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(KeyInfo, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let class: RrpString = d.read_value()?;
    let info = KeyInfo {
        class: class.to_string_lossy(),
        sub_keys: d.read_value()?,
        max_sub_key_len: d.read_value()?,
        max_class_len: d.read_value()?,
        values: d.read_value()?,
        max_value_name_len: d.read_value()?,
        max_value_len: d.read_value()?,
        security_descriptor_size: d.read_value()?,
        last_write_time: d.read_value()?,
    };
    Ok((info, d.read_value()?))
}

/// `BaseRegEnumKey` request for the subkey at `index`.
pub fn enum_key_stub(syntax: NdrSyntax, key: &ContextHandle, index: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&index)?;
    e.write_value(&RrpString::with_capacity(256))?;
    e.write_value(&Some(RrpString::with_capacity(CLASS_CHARS)))?;
    e.write_value(&Some(FileTime::default()))?;
    Ok(e.into_inner())
}

/// A subkey from `BaseRegEnumKey`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubKey {
    pub name: String,
    pub class: String,
    pub last_write_time: FileTime,
}

/// `BaseRegEnumKey` response: the subkey and the Win32 error (`ERROR_NO_MORE_ITEMS` past the last one).
pub fn enum_key_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(SubKey, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let name: RrpString = d.read_value()?;
    let class: Option<RrpString> = d.read_value()?;
    let time: Option<FileTime> = d.read_value()?;
    let key = SubKey {
        name: name.to_string_lossy(),
        class: class.map(|c| c.to_string_lossy()).unwrap_or_default(),
        last_write_time: time.unwrap_or_default(),
    };
    Ok((key, d.read_value()?))
}

fn data_buffer(size: u32) -> ConformantVaryingArray<u8> {
    ConformantVaryingArray {
        max_count: size as usize,
        offset: 0,
        items: Vec::new(),
    }
}

/// `BaseRegEnumValue` request for the value at `index`, with room for `data_size` bytes of data.
pub fn enum_value_stub(syntax: NdrSyntax, key: &ContextHandle, index: u32, data_size: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&index)?;
    e.write_value(&RrpString::with_capacity(NAME_CHARS))?;
    e.write_value(&Some(0u32))?;
    e.write_value(&Some(data_buffer(data_size)))?;
    e.write_value(&Some(data_size))?;
    e.write_value(&Some(0u32))?;
    Ok(e.into_inner())
}

/// The data part of a value response: its type, its data (cut at `lpcbLen`) and the size it needs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ValueData {
    pub value_type: u32,
    pub data: Vec<u8>,
    /// `lpcbData`: with `ERROR_MORE_DATA`, the size the data needs.
    pub size: u32,
}

impl ValueData {
    pub fn value(self) -> RegValue {
        RegValue::decode(self.value_type, self.data)
    }
}

fn read_value_data(d: &mut NdrDecoder<'_>) -> DecodeResult<ValueData> {
    let value_type: Option<u32> = d.read_value()?;
    let data: Option<ConformantVaryingArray<u8>> = d.read_value()?;
    let size: Option<u32> = d.read_value()?;
    let len: Option<u32> = d.read_value()?;
    let mut data = data.map(|d| d.items).unwrap_or_default();
    data.truncate(len.unwrap_or(0) as usize);
    Ok(ValueData {
        value_type: value_type.unwrap_or_default(),
        data,
        size: size.unwrap_or_default(),
    })
}

/// `BaseRegEnumValue` response: the value's name, its data and the Win32 error.
pub fn enum_value_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(String, ValueData, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let name: RrpString = d.read_value()?;
    let data = read_value_data(&mut d)?;
    Ok((name.to_string_lossy(), data, d.read_value()?))
}

/// `BaseRegQueryValue` request for the value `name` (`""` for the default value), with room for
/// `data_size` bytes.
pub fn query_value_stub(syntax: NdrSyntax, key: &ContextHandle, name: &str, data_size: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&RrpString::new(name))?;
    e.write_value(&Some(0u32))?;
    e.write_value(&Some(data_buffer(data_size)))?;
    e.write_value(&Some(data_size))?;
    e.write_value(&Some(0u32))?;
    Ok(e.into_inner())
}

/// `BaseRegQueryValue` response.
pub fn query_value_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ValueData, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let data = read_value_data(&mut d)?;
    Ok((data, d.read_value()?))
}

/// `BaseRegCreateKey` request, without a class or security attributes.
pub fn create_key_stub(
    syntax: NdrSyntax,
    key: &ContextHandle,
    sub_key: &str,
    options: u32,
    desired_access: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&RrpString::new(sub_key))?;
    e.write_value(&RrpString::default())?;
    e.write_value(&options)?;
    e.write_value(&desired_access)?;
    // No security attributes; ask for the disposition.
    e.write_value(&None::<u32>)?;
    e.write_value(&Some(0u32))?;
    Ok(e.into_inner())
}

/// `BaseRegCreateKey` response: the key, the [`disposition`] and the Win32 error.
pub fn create_key_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, Option<u32>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?, d.read_value()?))
}

/// A request naming a subkey or a value under a key (`BaseRegDeleteKey`, `BaseRegDeleteValue`).
pub fn key_and_name_stub(syntax: NdrSyntax, key: &ContextHandle, name: &str) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&RrpString::new(name))?;
    Ok(e.into_inner())
}

/// `BaseRegSetValue` request.
pub fn set_value_stub(syntax: NdrSyntax, key: &ContextHandle, name: &str, value: &RegValue) -> EncodeResult<Vec<u8>> {
    let (value_type, data) = value.encode();
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&RrpString::new(name))?;
    e.write_value(&value_type)?;
    let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
    // lpData is a [size_is(cbData)] reference pointer: the conformant array alone.
    e.write_value(&data)?;
    e.write_value(&size)?;
    Ok(e.into_inner())
}

/// The response of a method that returns only a Win32 error (`BaseRegDeleteKey`, `BaseRegSetValue`, ...).
pub fn error_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    let mut d = NdrDecoder::new(syntax, stub);
    d.read_value()
}

ndr_struct! {
    /// `RPC_SECURITY_DESCRIPTOR`: a self-relative security descriptor in a buffer of `cb_in` bytes, of which
    /// `cb_out` are used.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RpcSecurityDescriptor {
        pub security_descriptor: Option<ConformantVaryingArray<u8>>,
        pub cb_in: u32,
        pub cb_out: u32,
    }
}

/// `BaseRegGetKeySecurity` request: room for a descriptor of `size` bytes.
pub fn get_key_security_stub(
    syntax: NdrSyntax,
    key: &ContextHandle,
    security_information: u32,
    size: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(key)?;
    e.write_value(&security_information)?;
    e.write_value(&RpcSecurityDescriptor {
        security_descriptor: Some(ConformantVaryingArray {
            max_count: size as usize,
            offset: 0,
            items: Vec::new(),
        }),
        cb_in: size,
        cb_out: 0,
    })?;
    Ok(e.into_inner())
}

/// `BaseRegGetKeySecurity` response: the descriptor (its `cb_in` is the size needed on
/// `ERROR_INSUFFICIENT_BUFFER`) and the Win32 error.
pub fn get_key_security_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(RpcSecurityDescriptor, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `BaseRegGetVersion` response: the version and the Win32 error.
pub fn get_version_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}
