//! Session enumeration on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    LsmSessionInformation, OPNUM_CLOSE_ENUM, OPNUM_GET_ENUM_RESULT, OPNUM_GET_SESSION_INFORMATION, OPNUM_OPEN_ENUM,
    Session, TERMSRV_ENUMERATION, TERMSRV_SESSION, get_enum_result_response, get_enum_result_stub,
    get_session_information_response, get_session_information_stub, handle_response, handle_stub, open_enum_stub,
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

    /// The sessions with a user (not the listeners and services session), with their information.
    pub async fn user_sessions(&self) -> Result<Vec<SessionDetails>> {
        let mut details = Vec::new();
        for session in self.sessions().await? {
            if session.state == crate::state::LISTEN {
                continue;
            }
            let information = self.session_information(session.session_id).await?;
            if information.user_name.as_ref().is_some_and(|u| !u.0.is_empty()) {
                details.push(SessionDetails { session, information });
            }
        }
        Ok(details)
    }
}
