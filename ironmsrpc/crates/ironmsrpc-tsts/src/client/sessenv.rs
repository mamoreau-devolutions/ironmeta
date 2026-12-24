//! The invitations into a session.

use core::fmt;

use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use super::call;
use crate::invitation::{Invitation, InvitationError};
use crate::sessenv::{MAX_INVITATION, Shadow2Request, ShadowAnswer, ShadowControl, ShadowPermission};

/// Why there is no invitation into a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShadowRefusal {
    /// The user said no.
    Declined,
    /// The policy of the server wants the user to be asked:
    /// [`RequestPermission`](ShadowPermission::RequestPermission).
    PermissionRequired,
    /// The policy allows no shadowing at all.
    Disabled,
    /// The policy lets nobody take control: [`View`](ShadowControl::View).
    ViewOnly,
    /// Both: the user is to be asked, and nobody may take control.
    ViewOnlyPermissionRequired,
    /// Somebody else controls the session.
    AlreadyControlled,
    /// An answer that the specification does not have.
    Unknown(u16),
}

impl fmt::Display for ShadowRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Declined => "the user of the session declined",
            Self::PermissionRequired => "the policy of the server requires the permission of the user",
            Self::Disabled => "the policy of the server allows no shadowing",
            Self::ViewOnly => "the policy of the server allows viewing only",
            Self::ViewOnlyPermissionRequired => {
                "the policy of the server allows viewing only, with the permission of the user"
            }
            Self::AlreadyControlled => "somebody else controls the session",
            Self::Unknown(answer) => return write!(f, "the server refused with the unknown answer {answer}"),
        })
    }
}

/// Why [`SessionEnvironmentClient::request_shadow`] has no invitation.
#[derive(Debug)]
#[non_exhaustive]
pub enum ShadowError {
    /// The server or the user said no.
    Refused(ShadowRefusal),
    /// The server said yes, with an invitation that cannot be used.
    Invitation(InvitationError),
    /// The call failed: there is no such session, or the caller may not shadow it.
    Rpc(Error),
}

impl fmt::Display for ShadowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Invitation(error) => error.fmt(f),
            Self::Rpc(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for ShadowError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Refused(_) => None,
            Self::Invitation(error) => Some(error),
            Self::Rpc(error) => Some(error),
        }
    }
}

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

    /// Asks to shadow a session, to view it or to take control of it too, and reads the invitation for the RDP client.
    ///
    /// It waits for the user as [`shadow`](Self::shadow) does, and never asks again with less than it was told to: a
    /// refusal such as [`ViewOnly`](ShadowRefusal::ViewOnly) says what the server would allow.
    pub async fn request_shadow(
        &self,
        session_id: i32,
        control: ShadowControl,
        permission: ShadowPermission,
    ) -> core::result::Result<Invitation, ShadowError> {
        let (answer, invitation) = self
            .shadow(session_id, control, permission)
            .await
            .map_err(ShadowError::Rpc)?;
        let refusal = match answer {
            ShadowAnswer::Allow => return Invitation::parse(&invitation).map_err(ShadowError::Invitation),
            ShadowAnswer::Decline => ShadowRefusal::Declined,
            ShadowAnswer::PolicyPermissionRequired => ShadowRefusal::PermissionRequired,
            ShadowAnswer::PolicyDisabled => ShadowRefusal::Disabled,
            ShadowAnswer::PolicyViewOnly => ShadowRefusal::ViewOnly,
            ShadowAnswer::PolicyViewOnlyPermissionRequired => ShadowRefusal::ViewOnlyPermissionRequired,
            ShadowAnswer::SessionAlreadyControlled => ShadowRefusal::AlreadyControlled,
            ShadowAnswer::Other(value) => ShadowRefusal::Unknown(value),
        };
        Err(ShadowError::Refused(refusal))
    }
}
