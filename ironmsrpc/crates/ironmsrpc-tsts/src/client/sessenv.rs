//! The invitations into a session.

use ironmsrpc_tokio::{Result, RpcClient, Transport};

use super::call;
use crate::sessenv::{MAX_INVITATION, Shadow2Request, ShadowAnswer, ShadowControl, ShadowPermission};

/// Remote control of the sessions, on a connection bound to [`SESSENV_PUBLIC`](crate::SESSENV_PUBLIC).
#[derive(Debug)]
pub struct SessionEnvironmentClient<T: Transport> {
    rpc: RpcClient<T>,
}

impl<T: Transport> SessionEnvironmentClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// `RpcShadow2`: asks for an invitation to see or control a session. The answer is
    /// [`Allow`](ShadowAnswer::Allow), with the invitation ([MS-RAI] 2.2.2), or why there is none.
    ///
    /// With [`RequestPermission`](ShadowPermission::RequestPermission) the server answers after the user does,
    /// so put a timeout around it. The future may be dropped.
    pub async fn shadow(
        &self,
        session_id: i32,
        control: ShadowControl,
        permission: ShadowPermission,
    ) -> Result<(ShadowAnswer, String)> {
        let request = Shadow2Request {
            target_session_id: session_id.cast_unsigned(),
            control: control.into(),
            permission: permission.into(),
            invitation_size: MAX_INVITATION,
        };
        let response = call(&self.rpc, &request).await?;
        Ok((response.answer.into(), response.invitation.text))
    }
}
