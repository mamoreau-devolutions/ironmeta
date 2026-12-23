//! The `SessEnvPublicRpc` method ([MS-TSTS] 3.10.4.1): an invitation to see or control a session.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::NdrEnum;
use ironmsrpc_pdu::SyntaxId;

use crate::message::{hresult_response, request};
use crate::text::RoomyText;

/// `SessEnvPublicRpc` v1.0.
pub const SESSENV_PUBLIC: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x1257_B580,
        0xCE2F,
        0x4109,
        [0x82, 0xD6, 0xA9, 0x45, 0x9D, 0x0B, 0xF6, 0xBC],
    ),
    1,
    0,
);
/// The named pipe of [`SESSENV_PUBLIC`].
pub const SESSENV_PIPE: &str = "SessEnvPublicRpc";

/// The most characters that [`Shadow2Request::invitation_size`] allows.
pub const MAX_INVITATION: u32 = 8192;

/// `SHADOW_CONTROL_REQUEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowControl {
    View,
    TakeControl,
}

impl From<ShadowControl> for NdrEnum {
    fn from(control: ShadowControl) -> Self {
        Self(match control {
            ShadowControl::View => 0,
            ShadowControl::TakeControl => 1,
        })
    }
}

/// `SHADOW_PERMISSION_REQUEST`: whether the user of the session is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowPermission {
    Silent,
    RequestPermission,
}

impl From<ShadowPermission> for NdrEnum {
    fn from(permission: ShadowPermission) -> Self {
        Self(match permission {
            ShadowPermission::Silent => 0,
            ShadowPermission::RequestPermission => 1,
        })
    }
}

/// `SHADOW_REQUEST_RESPONSE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowAnswer {
    Allow,
    /// The user said no.
    Decline,
    PolicyPermissionRequired,
    PolicyDisabled,
    PolicyViewOnly,
    PolicyViewOnlyPermissionRequired,
    SessionAlreadyControlled,
    /// A value that the specification does not have.
    Other(u16),
}

impl From<NdrEnum> for ShadowAnswer {
    fn from(NdrEnum(value): NdrEnum) -> Self {
        match value {
            0 => Self::Allow,
            1 => Self::Decline,
            2 => Self::PolicyPermissionRequired,
            3 => Self::PolicyDisabled,
            4 => Self::PolicyViewOnly,
            5 => Self::PolicyViewOnlyPermissionRequired,
            6 => Self::SessionAlreadyControlled,
            other => Self::Other(other),
        }
    }
}

impl From<ShadowAnswer> for NdrEnum {
    fn from(answer: ShadowAnswer) -> Self {
        Self(match answer {
            ShadowAnswer::Allow => 0,
            ShadowAnswer::Decline => 1,
            ShadowAnswer::PolicyPermissionRequired => 2,
            ShadowAnswer::PolicyDisabled => 3,
            ShadowAnswer::PolicyViewOnly => 4,
            ShadowAnswer::PolicyViewOnlyPermissionRequired => 5,
            ShadowAnswer::SessionAlreadyControlled => 6,
            ShadowAnswer::Other(value) => value,
        })
    }
}

request! {
    SESSENV_PUBLIC, 0, "RpcShadow2" => Shadow2Response;
    Shadow2Request {
        pub target_session_id: u32,
        /// A [`ShadowControl`].
        pub control: NdrEnum,
        /// A [`ShadowPermission`].
        pub permission: NdrEnum,
        /// The most characters of the invitation, with its NUL.
        pub invitation_size: u32 = 1..=MAX_INVITATION,
    }
}

hresult_response! {
    /// `RpcShadow2` response.
    Shadow2Response {
        /// A [`ShadowAnswer`].
        pub answer: NdrEnum,
        /// The invitation ([MS-RAI] 2.2.2), which lets its holder into the session. Its room is the size of the
        /// request.
        pub invitation: RoomyText,
    }
}
