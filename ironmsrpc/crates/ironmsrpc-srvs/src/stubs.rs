//! The stubs of read-only srvsvc methods ([MS-SRVS] 3.1.4).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

/// `srvsvc` v3.0.
pub const SRVSVC: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x4B32_4FC8,
        0x1670,
        0x01D3,
        [0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88],
    ),
    3,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "srvsvc";

pub const OPNUM_SHARE_ENUM: u16 = 15;
pub const OPNUM_SHARE_GET_INFO: u16 = 16;
pub const OPNUM_SERVER_GET_INFO: u16 = 21;
pub const OPNUM_REMOTE_TOD: u16 = 28;

/// `shi*_type` values ([MS-SRVS] 2.2.2.4).
pub mod share_type {
    pub const DISKTREE: u32 = 0x0000_0000;
    pub const PRINTQ: u32 = 0x0000_0001;
    pub const DEVICE: u32 = 0x0000_0002;
    pub const IPC: u32 = 0x0000_0003;
    pub const CLUSTER_FS: u32 = 0x0200_0000;
    pub const CLUSTER_SOFS: u32 = 0x0400_0000;
    pub const CLUSTER_DFS: u32 = 0x0800_0000;
    /// An administrative share: `IPC$`, `ADMIN$`, `C$`, ...
    pub const SPECIAL: u32 = 0x8000_0000;
    pub const TEMPORARY: u32 = 0x4000_0000;
    /// The bits of the type itself, without the flags.
    pub const MASK: u32 = 0x0000_00FF;
}

/// Win32 errors the methods return.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const ACCESS_DENIED: u32 = 5;
    pub const MORE_DATA: u32 = 234;
    pub const INVALID_LEVEL: u32 = 124;
    /// `NERR_NetNameNotFound`.
    pub const NET_NAME_NOT_FOUND: u32 = 2310;
}

ndr_struct! {
    /// `SHARE_INFO_1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo1 {
        pub netname: Option<WideString>,
        pub share_type: u32,
        pub remark: Option<WideString>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_2`, which needs administrative rights.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo2 {
        pub netname: Option<WideString>,
        pub share_type: u32,
        pub remark: Option<WideString>,
        pub permissions: u32,
        pub max_uses: u32,
        pub current_uses: u32,
        pub path: Option<WideString>,
        pub passwd: Option<WideString>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_1_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo1Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<ShareInfo1>>,
    }
}

ndr_struct! {
    /// `SHARE_INFO_2_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareInfo2Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<ShareInfo2>>,
    }
}

ndr_union! {
    /// The arms of `SHARE_ENUM_UNION` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ShareEnumUnion: u32 {
        1 => Level1(Option<ShareInfo1Container>),
        2 => Level2(Option<ShareInfo2Container>),
    }
}

impl Default for ShareEnumUnion {
    fn default() -> Self {
        Self::Level1(None)
    }
}

ndr_struct! {
    /// `SHARE_ENUM_STRUCT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ShareEnumStruct {
        pub level: u32,
        pub share_info: ShareEnumUnion,
    }
}

ndr_union! {
    /// The arms of `SHARE_INFO` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ShareInfoUnion: u32 {
        1 => Level1(Option<ShareInfo1>),
        2 => Level2(Option<ShareInfo2>),
    }
}

impl Default for ShareInfoUnion {
    fn default() -> Self {
        Self::Level1(None)
    }
}

ndr_struct! {
    /// `SERVER_INFO_101`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ServerInfo101 {
        pub platform_id: u32,
        pub name: Option<WideString>,
        pub version_major: u32,
        pub version_minor: u32,
        pub server_type: u32,
        pub comment: Option<WideString>,
    }
}

ndr_union! {
    /// The arm of `SERVER_INFO` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ServerInfoUnion: u32 {
        101 => Level101(Option<ServerInfo101>),
    }
}

impl Default for ServerInfoUnion {
    fn default() -> Self {
        Self::Level101(None)
    }
}

ndr_struct! {
    /// `TIME_OF_DAY_INFO`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TimeOfDay {
        /// Seconds since 1970-01-01 UTC.
        pub elapsed: u32,
        pub msecs: u32,
        pub hours: u32,
        pub mins: u32,
        pub secs: u32,
        pub hunds: u32,
        /// Minutes west of UTC, or -1 when unknown.
        pub timezone: i32,
        pub tinterval: u32,
        pub day: u32,
        pub month: u32,
        pub year: u32,
        pub weekday: u32,
    }
}

/// A share, from level 1 or level 2.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Share {
    pub name: String,
    /// A [`share_type`] with its flags.
    pub share_type: u32,
    pub remark: String,
    /// The local path, current and maximum uses: level 2 only.
    pub path: Option<String>,
    pub current_uses: Option<u32>,
    pub max_uses: Option<u32>,
}

impl Share {
    /// Whether this is an administrative share (`C$`, `ADMIN$`, `IPC$`).
    pub fn is_special(&self) -> bool {
        self.share_type & share_type::SPECIAL != 0
    }
}

fn string(s: Option<WideString>) -> String {
    s.map(|s| s.0).unwrap_or_default()
}

impl From<ShareInfo1> for Share {
    fn from(s: ShareInfo1) -> Self {
        Self {
            name: string(s.netname),
            share_type: s.share_type,
            remark: string(s.remark),
            ..Self::default()
        }
    }
}

impl From<ShareInfo2> for Share {
    fn from(s: ShareInfo2) -> Self {
        Self {
            name: string(s.netname),
            share_type: s.share_type,
            remark: string(s.remark),
            path: s.path.map(|p| p.0),
            current_uses: Some(s.current_uses),
            max_uses: Some(s.max_uses),
        }
    }
}

/// `NetrShareEnum` request at level 1 or 2.
pub fn share_enum_stub(
    syntax: NdrSyntax,
    level: u32,
    max_length: u32,
    resume_handle: Option<u32>,
) -> EncodeResult<Vec<u8>> {
    let share_info = match level {
        2 => ShareEnumUnion::Level2(Some(ShareInfo2Container::default())),
        _ => ShareEnumUnion::Level1(Some(ShareInfo1Container::default())),
    };
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&ShareEnumStruct { level, share_info })?;
    e.write_value(&max_length)?;
    e.write_value(&resume_handle)?;
    Ok(e.into_inner())
}

/// `NetrShareEnum` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareEnumResponse {
    pub shares: Vec<Share>,
    pub total_entries: u32,
    pub resume_handle: Option<u32>,
    /// `ERROR_MORE_DATA` when more shares follow from `resume_handle`.
    pub error: u32,
}

impl ShareEnumResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let info: ShareEnumStruct = d.read_value()?;
        let total_entries = d.read_value()?;
        let resume_handle = d.read_value()?;
        let error = d.read_value()?;
        let shares = match info.share_info {
            ShareEnumUnion::Level1(c) => c
                .and_then(|c| c.buffer)
                .unwrap_or_default()
                .into_iter()
                .map(Share::from)
                .collect(),
            ShareEnumUnion::Level2(c) => c
                .and_then(|c| c.buffer)
                .unwrap_or_default()
                .into_iter()
                .map(Share::from)
                .collect(),
        };
        Ok(Self {
            shares,
            total_entries,
            resume_handle,
            error,
        })
    }
}

/// `NetrShareGetInfo` request at level 1 or 2.
pub fn share_get_info_stub(syntax: NdrSyntax, name: &str, level: u32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&WideString::from(name))?;
    e.write_value(&level)?;
    Ok(e.into_inner())
}

/// `NetrShareGetInfo` response: the share, if the server returned one, and the Win32 error.
pub fn share_get_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<Share>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let info: ShareInfoUnion = d.read_value()?;
    let share = match info {
        ShareInfoUnion::Level1(s) => s.map(Share::from),
        ShareInfoUnion::Level2(s) => s.map(Share::from),
    };
    Ok((share, d.read_value()?))
}

/// `NetrServerGetInfo` request at level 101.
pub fn server_get_info_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&101u32)?;
    Ok(e.into_inner())
}

/// `NetrServerGetInfo` response.
pub fn server_get_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<ServerInfo101>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let ServerInfoUnion::Level101(info) = d.read_value()?;
    Ok((info, d.read_value()?))
}

/// `NetrRemoteTOD` request.
pub fn remote_tod_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    Ok(e.into_inner())
}

/// `NetrRemoteTOD` response.
pub fn remote_tod_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<TimeOfDay>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}
