//! Who "the current user" is: an application may impersonate one user after another.

use core::fmt;
use core::hash::{Hash, Hasher};

use crate::ConnectorResult;

/// The Windows user of a thread, impersonated or not, kept to log in as them later on any thread: impersonation belongs
/// to a thread, and a task goes from one to another. Two are equal when they are of the same logon session, as two
/// sessions of one user can have different credentials for the network.
#[derive(Clone)]
pub struct CurrentLogon {
    /// Windows does not use the number of a session again before it restarts, and a token keeps its session: what is kept
    /// under the number of a session that ended is out of reach of every other.
    pub(crate) id: u64,
    #[cfg(windows)]
    pub(crate) token: crate::system_sspi::ThreadToken,
}

impl CurrentLogon {
    /// That of the calling thread; `None` on other systems than Windows.
    pub fn current() -> ConnectorResult<Option<Self>> {
        #[cfg(windows)]
        let logon = Some(crate::system_sspi::current_logon()?);
        #[cfg(not(windows))]
        let logon = None;
        Ok(logon)
    }
}

impl PartialEq for CurrentLogon {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for CurrentLogon {}

impl Hash for CurrentLogon {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

impl fmt::Debug for CurrentLogon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CurrentLogon").finish_non_exhaustive()
    }
}
