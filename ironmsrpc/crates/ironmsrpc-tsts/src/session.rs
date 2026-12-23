//! The `TermSrvSession` methods ([MS-TSTS] 3.3.4.1): a session, its user, state and times.

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

use crate::message::{hresult_response, request};
use crate::text::{FileTime, FixedText, SecretText};

/// `TermSrvSession` (LSM Session) v1.0.
pub const TERMSRV_SESSION: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x4848_09D6,
        0x4239,
        0x471B,
        [0xB5, 0xBC, 0x61, 0xDF, 0x8C, 0x23, 0xAC, 0x48],
    ),
    1,
    0,
);
/// The named pipe of `TermSrvSession`, `TermSrvEnumeration` and `TermSrvNotification`.
pub const PIPE: &str = "LSM_API_service";

/// `TermSrvSession` opnums.
pub const OPNUM_OPEN_SESSION: u16 = 0;
pub const OPNUM_CLOSE_SESSION: u16 = 1;
pub const OPNUM_DISCONNECT: u16 = 3;
pub const OPNUM_LOGOFF: u16 = 4;
pub const OPNUM_GET_STATE: u16 = 7;
pub const OPNUM_IS_SESSION_DESKTOP_LOCKED: u16 = 8;
pub const OPNUM_SHOW_MESSAGE_BOX: u16 = 9;
pub const OPNUM_GET_SESSION_INFORMATION: u16 = 12;
pub const OPNUM_GET_SESSION_TYPE: u16 = 16;

/// `SESSIONTYPE` values.
pub mod session_type {
    pub const UNKNOWN: u32 = 0;
    pub const SERVICES: u32 = 1;
    pub const LISTENER: u32 = 2;
    pub const REGULAR_DESKTOP: u32 = 3;
    pub const ALTERNATE_SHELL: u32 = 4;
    pub const REMOTE_APP: u32 = 5;
    pub const MEDIA_CENTER_EXT: u32 = 6;
}

/// `WINSTATIONSTATECLASS`.
pub mod state {
    /// A user is logged on and connected.
    pub const ACTIVE: i32 = 0;
    pub const CONNECTED: i32 = 1;
    pub const CONNECT_QUERY: i32 = 2;
    pub const SHADOW: i32 = 3;
    /// A user is logged on, but the client is gone.
    pub const DISCONNECTED: i32 = 4;
    pub const IDLE: i32 = 5;
    /// A listener, such as `RDP-Tcp`.
    pub const LISTEN: i32 = 6;
    pub const RESET: i32 = 7;
    pub const DOWN: i32 = 8;
    pub const INIT: i32 = 9;
}

ndr_struct! {
    /// `LSMSESSIONINFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct LsmSessionInformation {
        pub user_name: Option<WideString>,
        pub domain: Option<WideString>,
        pub terminal_name: Option<WideString>,
        /// A [`state`].
        pub session_state: i32,
        pub desktop_locked: u32,
        /// FILETIMEs (100 ns since 1601-01-01 UTC), 0 when not applicable.
        pub connect_time: i64,
        pub disconnect_time: i64,
        pub logon_time: i64,
    }
}

/// `RpcGetSessionInformation` request.
pub fn get_session_information_stub(syntax: NdrSyntax, session_id: i32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&session_id)?;
    Ok(e.into_inner())
}

/// `RpcGetSessionInformation` response: the information and the HRESULT.
pub fn get_session_information_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(LsmSessionInformation, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// `RpcOpenSession` and `RpcGetSessionType` request: the session ID alone.
pub fn session_id_stub(syntax: NdrSyntax, session_id: i32) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&session_id)?;
    Ok(e.into_inner())
}

/// A request whose only parameter is a session handle (`RpcCloseSession`, `RpcDisconnect`, `RpcLogoff`,
/// `RpcGetState`, `RpcIsSessionDesktopLocked`).
pub fn session_handle_stub(syntax: NdrSyntax, session: &ContextHandle) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(session)?;
    Ok(e.into_inner())
}

/// The response of `RpcOpenSession` and `RpcCloseSession`: the handle and the HRESULT.
pub fn session_handle_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ContextHandle, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// A response with a 32-bit value, then the HRESULT (`RpcGetState`, `RpcGetSessionType`, `RpcShowMessageBox`).
pub fn number_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(u32, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}

/// The response of a method that returns only an HRESULT (`RpcDisconnect`, `RpcLogoff`,
/// `RpcIsSessionDesktopLocked`).
pub fn hresult_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    let mut d = NdrDecoder::new(syntax, stub);
    d.read_value()
}

/// A message box to show in a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MessageBox<'a> {
    pub title: &'a str,
    pub message: &'a str,
    /// The `MB_*` buttons and icon of `MessageBox`.
    pub style: u32,
    /// The seconds that the box stays; 0 for ever.
    pub timeout: u32,
    /// Waits for the user's answer, or for the timeout.
    pub wait: bool,
}

/// `RpcShowMessageBox` request.
pub fn show_message_box_stub(
    syntax: NdrSyntax,
    session: &ContextHandle,
    message_box: &MessageBox<'_>,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(session)?;
    e.write_value(&WideString::from(message_box.title))?;
    e.write_value(&WideString::from(message_box.message))?;
    e.write_value(&message_box.style)?;
    e.write_value(&message_box.timeout)?;
    // bDoNotWait
    e.write_value(&u32::from(!message_box.wait))?;
    Ok(e.into_inner())
}

hresult_response! {
    /// The response of a method that returns nothing else.
    StatusResponse {}
}

hresult_response! {
    /// The response of a method that opens or closes a handle: after a close it is null.
    HandleResponse {
        pub handle: ContextHandle,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_OPEN_SESSION, "RpcOpenSession" => HandleResponse;
    OpenSessionRequest {
        pub session_id: i32,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_CLOSE_SESSION, "RpcCloseSession" => HandleResponse;
    CloseSessionRequest {
        pub session: ContextHandle,
    }
}

request! {
    TERMSRV_SESSION, 2, "RpcConnect" => StatusResponse;
    /// The client of the target session goes over to the session of the handle, which becomes active.
    ConnectSessionRequest {
        pub session: ContextHandle,
        pub target_session_id: i32,
        /// The password of the user of the target session. It is optional, but the IDL has no null pointer for it:
        /// empty means none.
        pub password: SecretText,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_DISCONNECT, "RpcDisconnect" => StatusResponse;
    DisconnectSessionRequest {
        pub session: ContextHandle,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_LOGOFF, "RpcLogoff" => StatusResponse;
    LogoffSessionRequest {
        pub session: ContextHandle,
    }
}

request! {
    TERMSRV_SESSION, 5, "RpcGetUserName" => GetUserNameResponse;
    GetUserNameRequest {
        pub session: ContextHandle,
    }
}

hresult_response! {
    /// `RpcGetUserName` response.
    GetUserNameResponse {
        pub user_name: Option<WideString>,
        /// The name of the server when it is in no domain.
        pub domain: Option<WideString>,
    }
}

request! {
    TERMSRV_SESSION, 6, "RpcGetTerminalName" => GetTerminalNameResponse;
    GetTerminalNameRequest {
        pub session: ContextHandle,
    }
}

hresult_response! {
    /// `RpcGetTerminalName` response.
    GetTerminalNameResponse {
        pub terminal_name: Option<WideString>,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_GET_STATE, "RpcGetState" => GetStateResponse;
    GetStateRequest {
        pub session: ContextHandle,
    }
}

hresult_response! {
    /// `RpcGetState` response.
    GetStateResponse {
        /// A [`state`].
        pub state: i32,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_IS_SESSION_DESKTOP_LOCKED, "RpcIsSessionDesktopLocked" => StatusResponse;
    /// The status is 0 when the desktop is locked.
    IsSessionDesktopLockedRequest {
        pub session: ContextHandle,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_SHOW_MESSAGE_BOX, "RpcShowMessageBox" => NumberResponse;
    /// The value of the response is the button. `Debug` does not show the texts.
    ShowMessageBoxRequest {
        pub session: ContextHandle,
        pub title: SecretText,
        pub message: SecretText,
        /// The `MB_*` buttons and icon of `MessageBox`.
        pub style: u32,
        /// In seconds.
        pub timeout: u32,
        pub do_not_wait: u32,
    }
}

hresult_response! {
    /// The response of a method that returns a number.
    NumberResponse {
        pub value: u32,
    }
}

request! {
    TERMSRV_SESSION, 10, "RpcGetTimes" => GetTimesResponse;
    GetTimesRequest {
        pub session: ContextHandle,
    }
}

ndr_struct! {
    /// The last time that each one happened to a session. On the wire these are three parameters, which have the same
    /// form as a structure of them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SessionTimes {
        pub connect_time: FileTime,
        pub disconnect_time: FileTime,
        pub logon_time: FileTime,
    }
}

hresult_response! {
    /// `RpcGetTimes` response.
    GetTimesResponse {
        pub times: SessionTimes,
    }
}

/// `TS_COUNTER` identifiers.
pub mod counter {
    pub const TOTAL_SESSIONS: u32 = 1;
    pub const DISCONNECTED_SESSIONS: u32 = 2;
    pub const RECONNECTED_SESSIONS: u32 = 3;
    pub const CURRENT_ACTIVE_SESSIONS: u32 = 4;
    pub const CURRENT_DISCONNECTED_SESSIONS: u32 = 5;
    pub const PENDING_SESSIONS: u32 = 6;
    pub const SUCCEEDED_LOGONS: u32 = 7;
    pub const SUCCEEDED_LOCAL_LOGONS: u32 = 8;
    pub const SUCCEEDED_REMOTE_LOGONS: u32 = 9;
    pub const SUCCEEDED_SESSION0_LOGONS: u32 = 10;
    pub const CURRENT_TERMINATING_SESSIONS: u32 = 11;
    pub const CURRENT_LOGGED_ON_SESSIONS: u32 = 12;
}

ndr_struct! {
    /// `TS_COUNTER_HEADER`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct CounterHeader {
        /// A [`counter`].
        pub id: u32,
        /// Whether the server knows this counter.
        pub succeeded: bool,
    }
}

ndr_struct! {
    /// `TS_COUNTER`: a performance counter. A request has only its identifier.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SessionCounter {
        pub header: CounterHeader,
        pub value: u32,
        /// Since when the server counts.
        pub start_time: FileTime,
    }
}

impl SessionCounter {
    /// The counter to ask for, one of [`counter`].
    pub fn query(id: u32) -> Self {
        Self {
            header: CounterHeader { id, succeeded: false },
            ..Self::default()
        }
    }
}

request! {
    TERMSRV_SESSION, 11, "RpcGetSessionCounters" => GetSessionCountersResponse;
    GetSessionCountersRequest {
        pub counters: Vec<SessionCounter>,
        count entries => counters,
    }
}

hresult_response! {
    /// `RpcGetSessionCounters` response.
    GetSessionCountersResponse {
        pub counters: Vec<SessionCounter>,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_GET_SESSION_INFORMATION, "RpcGetSessionInformation" => GetSessionInformationResponse;
    GetSessionInformationRequest {
        pub session_id: i32,
    }
}

hresult_response! {
    /// `RpcGetSessionInformation` response.
    GetSessionInformationResponse {
        pub information: LsmSessionInformation,
    }
}

request! {
    TERMSRV_SESSION, 15, "RpcGetLoggedOnCount" => GetLoggedOnCountResponse;
    GetLoggedOnCountRequest {}
}

hresult_response! {
    /// `RpcGetLoggedOnCount` response.
    GetLoggedOnCountResponse {
        /// The sessions with a desktop, another shell or a RemoteApp.
        pub user_sessions: u32,
        /// The sessions of media center extenders.
        pub device_sessions: u32,
    }
}

request! {
    TERMSRV_SESSION, OPNUM_GET_SESSION_TYPE, "RpcGetSessionType" => NumberResponse;
    /// The value of the response is a [`session_type`].
    GetSessionTypeRequest {
        pub session_id: i32,
    }
}

/// `SessionFlags` of [`SessionInformationEx`].
pub mod session_flags {
    pub const UNKNOWN: i32 = -1;
    /// The desktop is locked.
    pub const LOCK: i32 = 0;
    pub const UNLOCK: i32 = 1;
}

ndr_struct! {
    /// `LSM_SESSIONINFO_EX_LEVEL1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SessionInformationEx {
        /// A [`state`].
        pub session_state: i32,
        /// One of [`session_flags`], see [`is_locked`](Self::is_locked).
        pub session_flags: i32,
        pub session_name: FixedText<33>,
        pub domain: FixedText<18>,
        pub user_name: FixedText<21>,
        pub connect_time: FileTime,
        pub disconnect_time: FileTime,
        pub logon_time: FileTime,
        pub last_input_time: FileTime,
        /// The size of `protocol_data`: use the length of that instead.
        pub protocol_data_size: u32,
        /// A `PROTOCOLSTATUSEX`: [`ProtocolStatusEx`](crate::ProtocolStatusEx).
        pub protocol_data: Option<Vec<u8>>,
    }
}

impl SessionInformationEx {
    /// Whether the desktop is locked, when the server knows it.
    pub fn is_locked(&self) -> Option<bool> {
        match self.session_flags {
            session_flags::LOCK => Some(true),
            session_flags::UNLOCK => Some(false),
            _ => None,
        }
    }
}

ndr_union! {
    /// `LSM_SESSIONINFO_EX`, by level.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SessionInformationLevels: u32 {
        1 => Level1(SessionInformationEx),
    }
}

impl Default for SessionInformationLevels {
    fn default() -> Self {
        Self::Level1(SessionInformationEx::default())
    }
}

ndr_struct! {
    /// `LSMSESSIONINFORMATION_EX`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LsmSessionInformationEx {
        /// The level again, 1.
        pub level: u32,
        pub data: SessionInformationLevels,
    }
}

impl Default for LsmSessionInformationEx {
    fn default() -> Self {
        SessionInformationEx::default().into()
    }
}

impl From<SessionInformationEx> for LsmSessionInformationEx {
    fn from(information: SessionInformationEx) -> Self {
        Self {
            level: 1,
            data: SessionInformationLevels::Level1(information),
        }
    }
}

request! {
    TERMSRV_SESSION, 17, "RpcGetSessionInformationEx" => GetSessionInformationExResponse;
    GetSessionInformationExRequest {
        pub session_id: i32,
        /// 1 is the only one.
        pub level: u32,
    }
}

hresult_response! {
    /// `RpcGetSessionInformationEx` response.
    GetSessionInformationExResponse {
        pub information: LsmSessionInformationEx,
    }
}

request! {
    TERMSRV_SESSION, 21, "RpcGetActivityId" => GetActivityIdResponse;
    GetActivityIdRequest {
        pub session: ContextHandle,
    }
}

hresult_response! {
    /// `RpcGetActivityId` response.
    GetActivityIdResponse {
        // As in 3.3.4.1.17 and in Windows Server 2025: the `GUID**` of the full IDL is wrong.
        pub activity_id: Uuid,
    }
}
