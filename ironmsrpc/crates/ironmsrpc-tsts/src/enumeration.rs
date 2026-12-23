//! The `TermSrvEnumeration` methods ([MS-TSTS] 3.3.4.3): the sessions of a server, with filters.

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

use crate::message::{Message as _, hresult_response, request};
use crate::session::{HandleResponse, StatusResponse};
use crate::text::{FixedText, RoomyText, utf16z};

/// `TermSrvEnumeration` (LSM Enumeration) v1.0.
pub const TERMSRV_ENUMERATION: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x8814_3FD0,
        0xC28D,
        0x4B2B,
        [0x8F, 0xEF, 0x8D, 0x88, 0x2F, 0x6A, 0x93, 0x90],
    ),
    1,
    0,
);
/// `TermSrvEnumeration` opnums.
pub const OPNUM_OPEN_ENUM: u16 = 0;
pub const OPNUM_CLOSE_ENUM: u16 = 1;
pub const OPNUM_GET_ENUM_RESULT: u16 = 5;
/// `SESSIONENUM_LEVEL1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnumLevel1 {
    pub session_id: i32,
    /// A [`state`](crate::state).
    pub state: i32,
    /// The WinStation name, NUL-padded: `Console`, `RDP-Tcp#3`, `Services`, ...
    pub name: [u16; 33],
}

impl Default for SessionEnumLevel1 {
    fn default() -> Self {
        Self {
            session_id: 0,
            state: 0,
            name: [0; 33],
        }
    }
}

/// A session of the server, from `RpcGetEnumResult` level 1.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Session {
    pub session_id: i32,
    /// A [`state`](crate::state).
    pub state: i32,
    /// The WinStation name: `Console`, `RDP-Tcp#3`, `Services`, `RDP-Tcp` (the listener), ...
    pub name: String,
}

/// `RpcOpenEnum` request: no parameter.
pub fn open_enum_stub(syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
    Ok(NdrEncoder::new(syntax).into_inner())
}

/// A request whose only parameter is the enumeration handle (`RpcCloseEnum`).
pub fn handle_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    Ok(e.into_inner())
}

/// The response of `RpcOpenEnum` and `RpcCloseEnum`: a handle and the HRESULT.
pub fn handle_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `RpcGetEnumResult` request at level 1.
pub fn get_enum_result_stub(syntax: NdrSyntax, handle: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&1u32)?;
    Ok(e.into_inner())
}

/// `RpcGetEnumResult` response at any level: the sessions and the HRESULT.
pub fn get_enum_result_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<Session>, u32)> {
    let response = GetEnumResultResponse::decode(syntax, stub)?;
    let sessions = response.sessions.unwrap_or_default();
    Ok((sessions.iter().map(|s| s.data.session()).collect(), response.status))
}

/// Encodes a level 1 enumeration result, for tests and servers.
pub fn encode_enum_result(syntax: NdrSyntax, sessions: &[SessionEnumLevel1], status: u32) -> EncodeResult<Vec<u8>> {
    let sessions = sessions
        .iter()
        .map(|s| {
            SessionEnum::from(SessionInfo::Level1(SessionLevel1 {
                session_id: s.session_id,
                state: s.state,
                name: FixedText(utf16z(&s.name)),
            }))
        })
        .collect();
    GetEnumResultResponse {
        sessions: Some(sessions),
        status,
    }
    .encode(syntax)
}

/// The session types of [`SessionLevel2::session_type`] and [`FilterBySessionTypeRequest`].
pub mod terminal_type {
    use ironmsrpc_core::Uuid;

    /// `TERMINAL_TYPE_SERVICE`: session 0.
    pub const SERVICE: Uuid = Uuid::new(
        0x88F5_767D,
        0xD13F,
        0x404D,
        [0xA3, 0x48, 0x8B, 0x8E, 0x03, 0x02, 0x94, 0xA9],
    );
    /// `TERMINAL_TYPE_REGULAR_DESKTOP`.
    pub const REGULAR_DESKTOP: Uuid = Uuid::new(
        0x0F0A_4BF8,
        0x8362,
        0x435D,
        [0x93, 0x8C, 0x22, 0x2A, 0x51, 0x8A, 0x8B, 0x78],
    );
    /// `TERMINAL_TYPE_RDP_REMOTEAP`.
    pub const REMOTE_APP: Uuid = Uuid::new(
        0xEDDC_C3CE,
        0x6E7E,
        0x4F4B,
        [0x84, 0x39, 0x3D, 0x9A, 0xD4, 0xC9, 0x44, 0x0F],
    );
    /// `TERMINAL_TYPE_MCE`: a media center extender.
    pub const MEDIA_CENTER_EXT: Uuid = Uuid::new(
        0x8DC8_6F1D,
        0x9969,
        0x4379,
        [0x91, 0xC1, 0x06, 0xFE, 0x1D, 0xC6, 0x05, 0x75],
    );
}

ndr_struct! {
    /// `SESSIONENUM_LEVEL1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionLevel1 {
        pub session_id: i32,
        /// A [`state`](crate::state).
        pub state: i32,
        /// The WinStation name: `Console`, `RDP-Tcp#3`, `Services`, ...
        pub name: FixedText<33>,
    }
}

ndr_struct! {
    /// `SESSIONENUM_LEVEL2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionLevel2 {
        pub session_id: i32,
        /// A [`state`](crate::state).
        pub state: i32,
        pub name: FixedText<33>,
        pub source: u32,
        pub full_desktop: u32,
        /// One of [`terminal_type`].
        pub session_type: Uuid,
    }
}

ndr_struct! {
    /// `SESSIONENUM_LEVEL3`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionLevel3 {
        pub session_id: i32,
        /// A [`state`](crate::state).
        pub state: i32,
        pub name: FixedText<33>,
        pub source: u32,
        pub full_desktop: u32,
        /// One of [`terminal_type`].
        pub session_type: Uuid,
        /// The size of `protocol_data`: use the length of that instead.
        pub protocol_data_size: u32,
        /// A `PROTOCOLSTATUSEX`: [`ProtocolStatusEx`](crate::ProtocolStatusEx).
        pub protocol_data: Option<Vec<u8>>,
    }
}

ndr_union! {
    /// `SessionInfo`, by level.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SessionInfo: u32 {
        1 => Level1(SessionLevel1),
        2 => Level2(SessionLevel2),
    }
}

ndr_union! {
    /// `SessionInfo_Ex`, by level.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SessionInfoEx: u32 {
        1 => Level1(SessionLevel1),
        2 => Level2(SessionLevel2),
        3 => Level3(SessionLevel3),
    }
}

impl SessionInfo {
    /// What every level has.
    pub fn session(&self) -> Session {
        match self {
            Self::Level1(s) => session(s.session_id, s.state, &s.name),
            Self::Level2(s) => session(s.session_id, s.state, &s.name),
        }
    }
}

impl SessionInfoEx {
    /// What every level has.
    pub fn session(&self) -> Session {
        match self {
            Self::Level1(s) => session(s.session_id, s.state, &s.name),
            Self::Level2(s) => session(s.session_id, s.state, &s.name),
            Self::Level3(s) => session(s.session_id, s.state, &s.name),
        }
    }
}

fn session(session_id: i32, state: i32, name: &str) -> Session {
    Session {
        session_id,
        state,
        name: name.to_owned(),
    }
}

/// An element with a level and the union that the level selects.
macro_rules! leveled {
    ($(#[$meta:meta])* $name:ident($union:ident) { $($level:literal => $arm:ident),* }) => {
        ndr_struct! {
            $(#[$meta])*
            #[derive(Debug, Clone, PartialEq, Eq)]
            pub struct $name {
                /// The level again.
                pub level: u32,
                pub data: $union,
            }
        }

        impl From<$union> for $name {
            fn from(data: $union) -> Self {
                let level = match data {
                    $( $union::$arm(_) => $level, )*
                };
                Self { level, data }
            }
        }
    };
}

leveled! {
    /// `SESSIONENUM`.
    SessionEnum(SessionInfo) { 1 => Level1, 2 => Level2 }
}

leveled! {
    /// `SESSIONENUM_EX`.
    SessionEnumEx(SessionInfoEx) { 1 => Level1, 2 => Level2, 3 => Level3 }
}

request! {
    TERMSRV_ENUMERATION, OPNUM_OPEN_ENUM, "RpcOpenEnum" => HandleResponse;
    OpenEnumRequest {}
}

request! {
    TERMSRV_ENUMERATION, OPNUM_CLOSE_ENUM, "RpcCloseEnum" => HandleResponse;
    CloseEnumRequest {
        pub enumeration: ContextHandle,
    }
}

request! {
    TERMSRV_ENUMERATION, 2, "RpcFilterByState" => StatusResponse;
    FilterByStateRequest {
        pub enumeration: ContextHandle,
        /// A [`state`](crate::state).
        pub state: i32,
        /// Not 0 to keep the sessions in any other state.
        pub invert: u32,
    }
}

request! {
    TERMSRV_ENUMERATION, 3, "RpcFilterByCallersName" => StatusResponse;
    /// It keeps the sessions of the user who calls.
    FilterByCallersNameRequest {
        pub enumeration: ContextHandle,
    }
}

request! {
    TERMSRV_ENUMERATION, 4, "RpcEnumAddFilter" => StatusResponse;
    /// It adds the filters of another enumeration.
    EnumAddFilterRequest {
        pub enumeration: ContextHandle,
        pub filter: ContextHandle,
    }
}

request! {
    TERMSRV_ENUMERATION, OPNUM_GET_ENUM_RESULT, "RpcGetEnumResult" => GetEnumResultResponse;
    GetEnumResultRequest {
        pub enumeration: ContextHandle,
        /// 1 or 2: the IDL of this method has no level 3, although the text of the document allows it.
        pub level: u32,
    }
}

hresult_response! {
    /// `RpcGetEnumResult` response. The server may lower the level.
    GetEnumResultResponse {
        pub sessions: Option<Vec<SessionEnum>>,
        count entries => sessions,
    }
}

request! {
    TERMSRV_ENUMERATION, 6, "RpcFilterBySessionType" => StatusResponse;
    FilterBySessionTypeRequest {
        pub enumeration: ContextHandle,
        /// One of [`terminal_type`].
        pub session_type: Uuid,
    }
}

/// `SF_SERVICES_SESSION_POPUP`, the only `SESSION_FILTER`.
pub const SERVICES_SESSION_POPUP: u16 = 0;

request! {
    TERMSRV_ENUMERATION, 8, "RpcGetSessionIds" => GetSessionIdsResponse;
    GetSessionIdsRequest {
        /// [`SERVICES_SESSION_POPUP`].
        pub filter: NdrEnum,
        pub max_entries: u32 = 0..=0xFFFF,
    }
}

hresult_response! {
    /// `RpcGetSessionIds` response.
    GetSessionIdsResponse {
        pub session_ids: Option<Vec<i32>>,
        count entries => session_ids,
    }
}

request! {
    TERMSRV_ENUMERATION, 9, "RpcGetEnumResultEx" => GetEnumResultExResponse;
    GetEnumResultExRequest {
        pub enumeration: ContextHandle,
        /// 1 to 3.
        pub level: u32,
    }
}

hresult_response! {
    /// `RpcGetEnumResultEx` response. The server may lower the level.
    GetEnumResultExResponse {
        pub sessions: Option<Vec<SessionEnumEx>>,
        count entries => sessions,
    }
}

ndr_struct! {
    /// `EXECENVDATA_LEVEL1`: a session of the server or of a virtual machine on it.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ExecEnvLevel1 {
        /// The session ID, in a form that is unique with those of the virtual machines.
        pub exec_env_id: i32,
        /// A [`state`](crate::state).
        pub state: i32,
        pub session_name: FixedText<33>,
    }
}

ndr_struct! {
    /// `EXECENVDATA_LEVEL2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ExecEnvLevel2 {
        pub exec_env_id: i32,
        /// A [`state`](crate::state).
        pub state: i32,
        pub session_name: FixedText<33>,
        /// The session ID on its own machine.
        pub abs_session_id: i32,
        pub host_name: FixedText<33>,
        pub user_name: FixedText<33>,
        pub domain_name: FixedText<33>,
        pub farm_name: FixedText<33>,
    }
}

ndr_union! {
    /// `ExecEnvData`, by level.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ExecEnvInfo: u32 {
        1 => Level1(ExecEnvLevel1),
        2 => Level2(ExecEnvLevel2),
    }
}

leveled! {
    /// `EXECENVDATA`.
    ExecEnvData(ExecEnvInfo) { 1 => Level1, 2 => Level2 }
}

/// The room of the strings of [`ExecEnvExLevel1`]: `max_is(256)` and element 0.
pub const EXEC_ENV_TEXT_ROOM: usize = 257;

ndr_struct! {
    /// `EXECENVDATAEX_LEVEL1`: a session of the server or of a virtual machine on it.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ExecEnvExLevel1 {
        pub exec_env_id: i32,
        /// A [`state`](crate::state).
        pub state: i32,
        /// The session ID on its own machine.
        pub abs_session_id: i32,
        pub session_name: Option<RoomyText>,
        pub host_name: Option<RoomyText>,
        pub user_name: Option<RoomyText>,
        pub domain_name: Option<RoomyText>,
        pub farm_name: Option<RoomyText>,
    }
}

ndr_union! {
    /// `ExecEnvDataEx`, by level.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ExecEnvInfoEx: u32 {
        1 => Level1(ExecEnvExLevel1),
    }
}

leveled! {
    /// `EXECENVDATAEX`.
    ExecEnvDataEx(ExecEnvInfoEx) { 1 => Level1 }
}

request! {
    TERMSRV_ENUMERATION, 10, "RpcGetAllSessions" => GetAllSessionsResponse;
    GetAllSessionsRequest {
        /// 1 or 2.
        pub level: u32,
    }
}

hresult_response! {
    /// `RpcGetAllSessions` response.
    GetAllSessionsResponse {
        /// The highest level of the server, when it does not know the one asked for.
        pub level: u32,
        pub sessions: Option<Vec<ExecEnvData>>,
        count entries => sessions,
    }
}

request! {
    TERMSRV_ENUMERATION, 11, "RpcGetAllSessionsEx" => GetAllSessionsExResponse;
    GetAllSessionsExRequest {
        /// 1 is the only one.
        pub level: u32,
    }
}

hresult_response! {
    /// `RpcGetAllSessionsEx` response.
    GetAllSessionsExResponse {
        pub sessions: Option<Vec<ExecEnvDataEx>>,
        count entries => sessions,
    }
}
