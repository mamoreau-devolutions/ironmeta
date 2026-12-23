//! The `TermSrvNotification` methods ([MS-TSTS] 3.3.4.2): what happens to the sessions. The server answers the waits
//! when it does.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, ndr_struct};
use ironmsrpc_pdu::SyntaxId;

use crate::message::{hresult_response, request};
use crate::session::{HandleResponse, StatusResponse};

/// `TermSrvNotification` v1.0, on the pipe of [`PIPE`](crate::PIPE).
pub const TERMSRV_NOTIFICATION: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x1189_9A43,
        0x2B68,
        0x4A76,
        [0x92, 0xE3, 0xA3, 0xD6, 0xAD, 0x8C, 0x26, 0xCE],
    ),
    1,
    0,
);

/// `TNotificationId`: the events, as a mask to register for them, and in a [`SessionChange`].
pub mod notify {
    pub const CREATE: u32 = 0x1;
    pub const CONNECT: u32 = 0x2;
    pub const DISCONNECT: u32 = 0x4;
    pub const LOGON: u32 = 0x8;
    pub const LOGOFF: u32 = 0x10;
    pub const SHADOW_START: u32 = 0x20;
    pub const SHADOW_STOP: u32 = 0x40;
    pub const TERMINATE: u32 = 0x80;
    pub const CONSOLE_CONNECT: u32 = 0x100;
    pub const CONSOLE_DISCONNECT: u32 = 0x200;
    pub const LOCK: u32 = 0x400;
    pub const UNLOCK: u32 = 0x800;
    /// Windows 11 24H2 and Windows Server 2025, with an update.
    pub const DESKTOP_READY: u32 = 0x1000;
    pub const ALL: u32 = 0xFFFF_FFFF;
}

/// The session ID that registers for all the sessions.
pub const ALL_SESSIONS: i32 = -1;

request! {
    TERMSRV_NOTIFICATION, 0, "RpcWaitForSessionState" => StatusResponse;
    WaitForSessionStateRequest {
        pub session_id: i32,
        /// A [`state`](crate::state), but not `IDLE` or `LISTEN`.
        pub state: i32,
        /// In milliseconds.
        pub timeout: u32,
    }
}

request! {
    TERMSRV_NOTIFICATION, 1, "RpcRegisterAsyncNotification" => HandleResponse;
    RegisterAsyncNotificationRequest {
        /// A session, or [`ALL_SESSIONS`].
        pub session_id: i32,
        /// Of [`notify`].
        pub mask: u32,
    }
}

ndr_struct! {
    /// `SESSION_CHANGE`: what happened to a session.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SessionChange {
        pub session_id: i32,
        /// One of [`notify`].
        pub notification: u32,
    }
}

request! {
    TERMSRV_NOTIFICATION, 2, "RpcWaitAsyncNotification" => WaitAsyncNotificationResponse;
    WaitAsyncNotificationRequest {
        pub notification: ContextHandle,
    }
}

hresult_response! {
    /// `RpcWaitAsyncNotification` response.
    WaitAsyncNotificationResponse {
        pub changes: Option<Vec<SessionChange>>,
        count entries => changes,
    }
}

request! {
    TERMSRV_NOTIFICATION, 3, "RpcUnRegisterAsyncNotification" => HandleResponse;
    UnregisterAsyncNotificationRequest {
        pub notification: ContextHandle,
    }
}
