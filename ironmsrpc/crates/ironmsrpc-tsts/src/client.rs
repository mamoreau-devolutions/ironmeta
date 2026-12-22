//! The sessions of a server, their clients and processes on an `ironmsrpc-tokio` connection.

use std::net::SocketAddr;

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::rcm::{
    OPNUM_GET_CLIENT_DATA, OPNUM_GET_LAST_INPUT_TIME, OPNUM_GET_REMOTE_ADDRESS, RCM_PUBLIC, SessionClient,
    get_client_data_response, get_last_input_time_response, get_remote_address_response,
};
use crate::stubs::{
    LsmSessionInformation, MessageBox, OPNUM_CLOSE_ENUM, OPNUM_CLOSE_SESSION, OPNUM_DISCONNECT, OPNUM_GET_ENUM_RESULT,
    OPNUM_GET_SESSION_INFORMATION, OPNUM_GET_SESSION_TYPE, OPNUM_GET_STATE, OPNUM_IS_SESSION_DESKTOP_LOCKED,
    OPNUM_LOGOFF, OPNUM_OPEN_ENUM, OPNUM_OPEN_SESSION, OPNUM_SHOW_MESSAGE_BOX, Session, TERMSRV_ENUMERATION,
    TERMSRV_SESSION, get_enum_result_response, get_enum_result_stub, get_session_information_response,
    get_session_information_stub, handle_response, handle_stub, hresult_response, number_response, open_enum_stub,
    session_handle_response, session_handle_stub, session_id_stub, show_message_box_stub,
};
use crate::winstation::{
    MAX_PROCESSES, OPNUM_CLOSE_SERVER, OPNUM_GET_ALL_PROCESSES, OPNUM_OPEN_SERVER, OPNUM_SHUTDOWN_SYSTEM,
    OPNUM_TERMINATE_PROCESS, ServerProcess, WINSTATION, boolean_response, get_all_processes_response,
    open_server_response, open_server_stub, server_stub,
};

/// A session with its user, from `RpcGetSessionInformation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDetails {
    pub session: Session,
    pub information: LsmSessionInformation,
}

/// A client of the LSM interfaces on a connection bound to [`TERMSRV_ENUMERATION`] and [`TERMSRV_SESSION`].
#[derive(Debug)]
pub struct TerminalServicesClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> TerminalServicesClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(
        &self,
        interface: &SyntaxId,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(interface)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(interface, opnum, None, &stub).await?))
    }

    /// `RpcOpenEnum`, `RpcGetEnumResult` at level 1 and `RpcCloseEnum`: the sessions the caller may query,
    /// listeners included.
    pub async fn sessions(&self) -> Result<Vec<Session>> {
        let (syntax, stub) = self.call(&TERMSRV_ENUMERATION, OPNUM_OPEN_ENUM, open_enum_stub).await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("RpcOpenEnum", status)?;
        let result = self
            .call(&TERMSRV_ENUMERATION, OPNUM_GET_ENUM_RESULT, |s| {
                get_enum_result_stub(s, &handle)
            })
            .await;
        let (syntax, stub) = self
            .call(&TERMSRV_ENUMERATION, OPNUM_CLOSE_ENUM, |s| handle_stub(s, &handle))
            .await?;
        let (_, close_status) = handle_response(syntax, &stub)?;
        let (syntax, stub) = result?;
        let (sessions, status) = get_enum_result_response(syntax, &stub)?;
        check("RpcGetEnumResult", status)?;
        check("RpcCloseEnum", close_status)?;
        Ok(sessions)
    }

    /// `RpcGetSessionInformation`: the user, client and times of a session.
    pub async fn session_information(&self, session_id: i32) -> Result<LsmSessionInformation> {
        let (syntax, stub) = self
            .call(&TERMSRV_SESSION, OPNUM_GET_SESSION_INFORMATION, |s| {
                get_session_information_stub(s, session_id)
            })
            .await?;
        let (information, status) = get_session_information_response(syntax, &stub)?;
        check("RpcGetSessionInformation", status)?;
        Ok(information)
    }

    /// `RpcOpenSession`: a handle to the session, for [`state`](Self::state) and
    /// [`is_desktop_locked`](Self::is_desktop_locked); close it with [`close_session`](Self::close_session).
    pub async fn open_session(&self, session_id: i32) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(&TERMSRV_SESSION, OPNUM_OPEN_SESSION, |s| session_id_stub(s, session_id))
            .await?;
        let (handle, status) = session_handle_response(syntax, &stub)?;
        check("RpcOpenSession", status)?;
        Ok(handle)
    }

    /// `RpcCloseSession`.
    pub async fn close_session(&self, session: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self
            .call(&TERMSRV_SESSION, OPNUM_CLOSE_SESSION, |s| {
                session_handle_stub(s, session)
            })
            .await?;
        let (_, status) = session_handle_response(syntax, &stub)?;
        check("RpcCloseSession", status)
    }

    /// `RpcGetState`: the session's [`state`](crate::state).
    pub async fn state(&self, session: &ContextHandle) -> Result<i32> {
        let (syntax, stub) = self
            .call(&TERMSRV_SESSION, OPNUM_GET_STATE, |s| session_handle_stub(s, session))
            .await?;
        let (state, status) = number_response(syntax, &stub)?;
        check("RpcGetState", status)?;
        Ok(state.cast_signed())
    }

    /// `RpcIsSessionDesktopLocked`: S_OK when locked, a negative HRESULT otherwise (including errors).
    pub async fn is_desktop_locked(&self, session: &ContextHandle) -> Result<bool> {
        let (syntax, stub) = self
            .call(&TERMSRV_SESSION, OPNUM_IS_SESSION_DESKTOP_LOCKED, |s| {
                session_handle_stub(s, session)
            })
            .await?;
        Ok(hresult_response(syntax, &stub)? == 0)
    }

    /// `RpcLogoff`: logs off the session. The server does it after it answered, and what the user did not save is
    /// lost: [`RemoteConnectionClient::session_client`] tells whose session it is.
    pub async fn logoff(&self, session: &ContextHandle) -> Result<()> {
        self.act("RpcLogoff", OPNUM_LOGOFF, session).await
    }

    /// `RpcDisconnect`: disconnects the client of the session, which goes on.
    pub async fn disconnect(&self, session: &ContextHandle) -> Result<()> {
        self.act("RpcDisconnect", OPNUM_DISCONNECT, session).await
    }

    async fn act(&self, operation: &'static str, opnum: u16, session: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self
            .call(&TERMSRV_SESSION, opnum, |s| session_handle_stub(s, session))
            .await?;
        check(operation, hresult_response(syntax, &stub)?)
    }

    /// `RpcShowMessageBox`: shows a message box in the session. The button (`IDOK`, ...), `IDTIMEOUT` (32000), or
    /// `IDASYNC` (32001) when the call does not wait.
    pub async fn show_message_box(&self, session: &ContextHandle, message_box: &MessageBox<'_>) -> Result<u32> {
        let (syntax, stub) = self
            .call(&TERMSRV_SESSION, OPNUM_SHOW_MESSAGE_BOX, |s| {
                show_message_box_stub(s, session, message_box)
            })
            .await?;
        let (response, status) = number_response(syntax, &stub)?;
        check("RpcShowMessageBox", status)?;
        Ok(response)
    }

    /// `RpcGetSessionType`: the [`session_type`](crate::session_type) of a session.
    pub async fn session_type(&self, session_id: i32) -> Result<u32> {
        let (syntax, stub) = self
            .call(&TERMSRV_SESSION, OPNUM_GET_SESSION_TYPE, |s| {
                session_id_stub(s, session_id)
            })
            .await?;
        let (session_type, status) = number_response(syntax, &stub)?;
        check("RpcGetSessionType", status)?;
        Ok(session_type)
    }

    /// The sessions with a user (not the listeners and services session), with their information. Sessions that end
    /// in the meantime are left out.
    pub async fn user_sessions(&self) -> Result<Vec<SessionDetails>> {
        let mut details = Vec::new();
        for session in self.sessions().await? {
            if session.state == crate::state::LISTEN {
                continue;
            }
            let information = match self.session_information(session.session_id).await {
                Ok(information) => information,
                Err(error @ Error::Status { .. }) => {
                    // It may have ended since it was listed.
                    let still_there = self
                        .sessions()
                        .await?
                        .iter()
                        .any(|s| s.session_id == session.session_id);
                    if still_there {
                        return Err(error);
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            if information.user_name.as_ref().is_some_and(|u| !u.0.is_empty()) {
                details.push(SessionDetails { session, information });
            }
        }
        Ok(details)
    }
}

/// The clients of the sessions of a server, on a connection bound to [`RCM_PUBLIC`].
#[derive(Debug)]
pub struct RemoteConnectionClient<T: Transport> {
    rpc: RpcClient<T>,
}

impl<T: Transport> RemoteConnectionClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(&self, opnum: u16, session_id: i32) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&RCM_PUBLIC)?.syntax;
        let stub = session_id_stub(syntax, session_id)?;
        Ok((syntax, self.rpc.call(&RCM_PUBLIC, opnum, None, &stub).await?))
    }

    /// `RpcGetClientData`: the client connected to a session, with the name of its computer. A disconnected
    /// session keeps those of its last client.
    pub async fn session_client(&self, session_id: i32) -> Result<SessionClient> {
        let (syntax, stub) = self.call(OPNUM_GET_CLIENT_DATA, session_id).await?;
        let (buffer, status) = get_client_data_response(syntax, &stub)?;
        check("RpcGetClientData", status)?;
        Ok(SessionClient::from_bytes(&buffer)?)
    }

    /// `RpcGetLastInputTime`: when the user of a session last typed or moved the mouse, as a FILETIME.
    pub async fn last_input_time(&self, session_id: i32) -> Result<i64> {
        let (syntax, stub) = self.call(OPNUM_GET_LAST_INPUT_TIME, session_id).await?;
        let (time, status) = get_last_input_time_response(syntax, &stub)?;
        check("RpcGetLastInputTime", status)?;
        Ok(time)
    }

    /// `RpcGetRemoteAddress`: the address from which the client of a session is connected, as the server sees it.
    ///
    /// For a session without a remote client, Windows fails to marshal an address of no family: that is
    /// [`Error::Fault`] with `nca_s_fault_invalid_tag` (0x1C000006).
    pub async fn remote_address(&self, session_id: i32) -> Result<SocketAddr> {
        let (syntax, stub) = self.call(OPNUM_GET_REMOTE_ADDRESS, session_id).await?;
        let (address, status) = get_remote_address_response(syntax, &stub)?;
        check("RpcGetRemoteAddress", status)?;
        Ok(address)
    }
}

/// The processes of a server, and its shutdown, on a connection bound to [`WINSTATION`]. Each call opens a handle
/// to the server and closes it.
#[derive(Debug)]
pub struct WinStationClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check_boolean(operation: &'static str, status: u32, succeeded: bool) -> Result<()> {
    if succeeded {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> WinStationClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// Calls an operation with a handle to the server and two numbers.
    async fn call(&self, opnum: u16, first: u32, second: u32) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&WINSTATION)?.syntax;
        let stub = self
            .rpc
            .call(&WINSTATION, OPNUM_OPEN_SERVER, None, &open_server_stub(syntax)?)
            .await?;
        let (status, server, succeeded) = open_server_response(syntax, &stub)?;
        check_boolean("RpcWinStationOpenServer", status, succeeded)?;
        let stub = server_stub(syntax, &server, first, second)?;
        let result = self.rpc.call(&WINSTATION, opnum, None, &stub).await;
        let close = handle_stub(syntax, &server)?;
        // The answer of the operation matters more; a server that shuts down may not answer this one.
        let _closed = self.rpc.call(&WINSTATION, OPNUM_CLOSE_SERVER, None, &close).await;
        Ok((syntax, result?))
    }

    /// `RpcWinStationGetAllProcesses_NT6`: the processes of all the sessions, as far as the caller may see them.
    pub async fn processes(&self) -> Result<Vec<ServerProcess>> {
        let (syntax, stub) = self.call(OPNUM_GET_ALL_PROCESSES, 0, MAX_PROCESSES).await?;
        let (status, processes, succeeded) = get_all_processes_response(syntax, &stub)?;
        check_boolean("RpcWinStationGetAllProcesses_NT6", status, succeeded)?;
        Ok(processes)
    }

    /// `RpcWinStationTerminateProcess`.
    pub async fn terminate_process(&self, process_id: u32, exit_code: u32) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_TERMINATE_PROCESS, process_id, exit_code).await?;
        let (status, succeeded) = boolean_response(syntax, &stub)?;
        check_boolean("RpcWinStationTerminateProcess", status, succeeded)
    }

    /// `RpcWinStationShutdownSystem`: shuts down or restarts the server at once, by its
    /// [`shutdown`](crate::shutdown) flags.
    pub async fn shutdown(&self, flags: u32) -> Result<()> {
        // LOGONID_CURRENT: no session of the server is the caller's.
        let (syntax, stub) = self.call(OPNUM_SHUTDOWN_SYSTEM, u32::MAX, flags).await?;
        let (status, succeeded) = boolean_response(syntax, &stub)?;
        check_boolean("RpcWinStationShutdownSystem", status, succeeded)
    }
}
