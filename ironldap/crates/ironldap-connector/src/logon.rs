//! Who "the current user" is: an application may impersonate one user after another.

use core::fmt;

use crate::ConnectorResult;

/// The Windows user of a thread, impersonated or not, kept to log in as them later on any thread: impersonation belongs
/// to a thread, and a task goes from one to another. Two are equal when they are of the same logon session, as two
/// sessions of one user can have different credentials for the network.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CurrentLogon(
    #[cfg(windows)] pub(crate) system_sspi::CurrentUser,
    #[cfg(not(windows))] core::convert::Infallible,
);

impl CurrentLogon {
    /// That of the calling thread; `None` on other systems than Windows.
    pub fn current() -> ConnectorResult<Option<Self>> {
        #[cfg(windows)]
        let logon = Some(Self(system_sspi::CurrentUser::new()?));
        #[cfg(not(windows))]
        let logon = None;
        Ok(logon)
    }
}

impl fmt::Debug for CurrentLogon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CurrentLogon").finish_non_exhaustive()
    }
}
