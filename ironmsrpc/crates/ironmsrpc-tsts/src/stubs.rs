//! The stubs of the `TermSrvEnumeration` and `TermSrvSession` methods ([MS-TSTS] 3.3.4).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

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
/// The named pipe of both interfaces.
pub const PIPE: &str = "LSM_API_service";

/// `TermSrvEnumeration` opnums.
pub const OPNUM_OPEN_ENUM: u16 = 0;
pub const OPNUM_CLOSE_ENUM: u16 = 1;
pub const OPNUM_GET_ENUM_RESULT: u16 = 5;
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

/// `SESSIONENUM_LEVEL1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnumLevel1 {
    pub session_id: i32,
    /// A [`state`].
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

ndr_struct! {
    /// `SESSIONENUM_LEVEL1` on the wire.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct SessionEnumLevel1Wire {
        session_id: i32,
        state: i32,
        name: [u16; 33],
    }
}

impl Default for SessionEnumLevel1Wire {
    fn default() -> Self {
        let SessionEnumLevel1 {
            session_id,
            state,
            name,
        } = SessionEnumLevel1::default();
        Self {
            session_id,
            state,
            name,
        }
    }
}

ndr_union! {
    /// The arm of `SessionInfo` this crate handles.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum SessionInfo: u32 {
        1 => Level1(SessionEnumLevel1Wire),
    }
}

impl Default for SessionInfo {
    fn default() -> Self {
        Self::Level1(SessionEnumLevel1Wire::default())
    }
}

ndr_struct! {
    /// `SESSIONENUM`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct SessionEnumWire {
        level: u32,
        data: SessionInfo,
    }
}

/// A session of the server, from `RpcGetEnumResult` level 1.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Session {
    pub session_id: i32,
    /// A [`state`].
    pub state: i32,
    /// The WinStation name: `Console`, `RDP-Tcp#3`, `Services`, `RDP-Tcp` (the listener), ...
    pub name: String,
}

pub(crate) fn utf16z(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(units.get(..end).unwrap_or_default())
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

/// `RpcGetEnumResult` response: the sessions and the HRESULT.
pub fn get_enum_result_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(Vec<Session>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let sessions: Option<Vec<SessionEnumWire>> = d.read_value()?;
    let _entries: u32 = d.read_value()?;
    let status = d.read_value()?;
    let sessions = sessions
        .unwrap_or_default()
        .into_iter()
        .map(|s| {
            let SessionInfo::Level1(l) = s.data;
            Session {
                session_id: l.session_id,
                state: l.state,
                name: utf16z(&l.name),
            }
        })
        .collect();
    Ok((sessions, status))
}

/// Encodes a level 1 enumeration result, for tests and servers.
pub fn encode_enum_result(syntax: NdrSyntax, sessions: &[SessionEnumLevel1], status: u32) -> EncodeResult<Vec<u8>> {
    let wire: Vec<SessionEnumWire> = sessions
        .iter()
        .map(|s| SessionEnumWire {
            level: 1,
            data: SessionInfo::Level1(SessionEnumLevel1Wire {
                session_id: s.session_id,
                state: s.state,
                name: s.name,
            }),
        })
        .collect();
    let count = u32::try_from(wire.len()).unwrap_or(u32::MAX);
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&Some(wire))?;
    e.write_value(&count)?;
    e.write_value(&status)?;
    Ok(e.into_inner())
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
