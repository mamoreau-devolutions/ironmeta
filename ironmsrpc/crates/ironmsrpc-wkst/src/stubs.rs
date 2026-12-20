//! The stubs of read-only wkssvc methods ([MS-WKST] 3.2.4).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

/// `wkssvc` v1.0.
pub const WKSSVC: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x6BFF_D098,
        0xA112,
        0x3610,
        [0x98, 0x33, 0x46, 0xC3, 0xF8, 0x7E, 0x34, 0x5A],
    ),
    1,
    0,
);
/// The well-known named pipe.
pub const PIPE: &str = "wkssvc";

pub const OPNUM_WKSTA_GET_INFO: u16 = 0;
pub const OPNUM_WKSTA_USER_ENUM: u16 = 2;

/// Win32 errors the methods return.
pub mod error {
    pub const SUCCESS: u32 = 0;
    pub const ACCESS_DENIED: u32 = 5;
    pub const MORE_DATA: u32 = 234;
}

ndr_struct! {
    /// `WKSTA_INFO_100`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct WkstaInfo100 {
        pub platform_id: u32,
        pub computer_name: Option<WideString>,
        pub lan_group: Option<WideString>,
        pub ver_major: u32,
        pub ver_minor: u32,
    }
}

ndr_union! {
    /// The arm of `WKSTA_INFO` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum WkstaInfoUnion: u32 {
        100 => Level100(Option<WkstaInfo100>),
    }
}

impl Default for WkstaInfoUnion {
    fn default() -> Self {
        Self::Level100(None)
    }
}

ndr_struct! {
    /// `WKSTA_USER_INFO_1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct WkstaUserInfo1 {
        pub user_name: Option<WideString>,
        pub logon_domain: Option<WideString>,
        pub other_domains: Option<WideString>,
        pub logon_server: Option<WideString>,
    }
}

ndr_struct! {
    /// `WKSTA_USER_INFO_1_CONTAINER`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct WkstaUserInfo1Container {
        pub entries_read: u32,
        pub buffer: Option<Vec<WkstaUserInfo1>>,
    }
}

ndr_union! {
    /// The arm of `WKSTA_USER_ENUM_UNION` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum WkstaUserEnumUnion: u32 {
        1 => Level1(Option<WkstaUserInfo1Container>),
    }
}

impl Default for WkstaUserEnumUnion {
    fn default() -> Self {
        Self::Level1(None)
    }
}

ndr_struct! {
    /// `WKSTA_USER_ENUM_STRUCT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct WkstaUserEnumStruct {
        pub level: u32,
        pub user_info: WkstaUserEnumUnion,
    }
}

/// A user logged on to the workstation (interactive, service and batch logons).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoggedOnUser {
    pub user_name: String,
    pub logon_domain: String,
    pub other_domains: String,
    pub logon_server: String,
}

fn string(s: Option<WideString>) -> String {
    s.map(|s| s.0).unwrap_or_default()
}

impl From<WkstaUserInfo1> for LoggedOnUser {
    fn from(u: WkstaUserInfo1) -> Self {
        Self {
            user_name: string(u.user_name),
            logon_domain: string(u.logon_domain),
            other_domains: string(u.other_domains),
            logon_server: string(u.logon_server),
        }
    }
}

/// `NetrWkstaGetInfo` request at level 100.
pub fn wksta_get_info_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&100u32)?;
    Ok(e.into_inner())
}

/// `NetrWkstaGetInfo` response.
pub fn wksta_get_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Option<WkstaInfo100>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let WkstaInfoUnion::Level100(info) = d.read_value()?;
    Ok((info, d.read_value()?))
}

/// `NetrWkstaUserEnum` request at level 1.
pub fn wksta_user_enum_stub(syntax: NdrSyntax, max_length: u32, resume_handle: Option<u32>) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&None::<WideString>)?;
    e.write_value(&WkstaUserEnumStruct {
        level: 1,
        user_info: WkstaUserEnumUnion::Level1(Some(WkstaUserInfo1Container::default())),
    })?;
    e.write_value(&max_length)?;
    e.write_value(&resume_handle)?;
    Ok(e.into_inner())
}

/// `NetrWkstaUserEnum` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WkstaUserEnumResponse {
    pub users: Vec<LoggedOnUser>,
    pub total_entries: u32,
    pub resume_handle: Option<u32>,
    /// `ERROR_MORE_DATA` when more users follow from `resume_handle`.
    pub error: u32,
}

impl WkstaUserEnumResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let info: WkstaUserEnumStruct = d.read_value()?;
        let total_entries = d.read_value()?;
        let resume_handle = d.read_value()?;
        let error = d.read_value()?;
        let WkstaUserEnumUnion::Level1(container) = info.user_info;
        Ok(Self {
            users: container
                .and_then(|c| c.buffer)
                .unwrap_or_default()
                .into_iter()
                .map(LoggedOnUser::from)
                .collect(),
            total_entries,
            resume_handle,
            error,
        })
    }
}
