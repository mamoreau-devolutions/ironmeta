//! Who a login "as the current user" is for: an application may impersonate one user after another.

#[cfg(windows)]
use crate::ConnectorResult;

/// The Windows user a connection logged in as, when it was the current one. A connection must not go to another.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WindowsUser {
    /// The security identifier, in its binary form.
    sid: Vec<u8>,
    /// The logon session, when it has other credentials for the network than the user's (`runas /netonly`).
    logon: Option<u64>,
}

impl WindowsUser {
    /// The user of the calling thread, impersonated or not.
    #[cfg(windows)]
    pub(crate) fn current() -> ConnectorResult<Self> {
        let token = crate::system_sspi::current_token()?;
        Ok(Self {
            logon: token.is_for_network_only().then_some(token.logon),
            sid: token.sid,
        })
    }

    /// `true` when the calling thread runs as this user.
    pub fn is_current(&self) -> bool {
        #[cfg(windows)]
        {
            Self::current().is_ok_and(|current| current == *self)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}
