//! Session enumeration on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    LsmSessionInformation, OPNUM_CLOSE_ENUM, OPNUM_CLOSE_SESSION, OPNUM_GET_ENUM_RESULT, OPNUM_GET_SESSION_INFORMATION,
    OPNUM_GET_SESSION_TYPE, OPNUM_GET_STATE, OPNUM_IS_SESSION_DESKTOP_LOCKED, OPNUM_OPEN_ENUM, OPNUM_OPEN_SESSION,
    Session, TERMSRV_ENUMERATION, TERMSRV_SESSION, get_enum_result_response, get_enum_result_stub,
    get_session_information_response, get_session_information_stub, handle_response, handle_stub, hresult_response,
    number_response, open_enum_stub, session_handle_response, session_handle_stub, session_id_stub,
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
