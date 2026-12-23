//! Who a login "as the current user" is for: an application may impersonate one user after another.

use core::future::Future;
use core::hash::{Hash, Hasher};
use core::pin::pin;
use core::{fmt, future};

use crate::ConnectorResult;

/// A Windows user that a thread ran as, impersonated or not, and what it takes to log in as them later, from any thread.
///
/// Impersonation belongs to a thread, and a task goes from one to another: who the current user is must be asked once, when
/// a connection starts. Two are equal when their logins are for the same user.
#[derive(Clone)]
pub struct WindowsUser {
    /// The security identifier, in its binary form.
    sid: Vec<u8>,
    /// The logon session, when it has other credentials for the network than the user's (`runas /netonly`).
    logon: Option<u64>,
    #[cfg(windows)]
    user: system_sspi::CurrentUser,
}

impl PartialEq for WindowsUser {
    fn eq(&self, other: &Self) -> bool {
        (&self.sid, self.logon) == (&other.sid, other.logon)
    }
}

impl Eq for WindowsUser {}

impl Hash for WindowsUser {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (&self.sid, self.logon).hash(state);
    }
}

impl fmt::Debug for WindowsUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsUser")
            .field("sid", &self.sid)
            .field("logon", &self.logon)
            .finish_non_exhaustive()
    }
}

impl WindowsUser {
    /// The user of the calling thread, impersonated or not. `None` on other systems than Windows.
    pub fn current() -> ConnectorResult<Option<Self>> {
        #[cfg(windows)]
        {
            let user = system_sspi::CurrentUser::new()?;
            Ok(Some(Self {
                logon: user.is_for_network_only().then(|| user.logon_id()),
                sid: user.sid().to_vec(),
                user,
            }))
        }
        #[cfg(not(windows))]
        {
            Ok(None)
        }
    }

    /// `true` when the calling thread runs as this user.
    pub fn is_current(&self) -> bool {
        Self::current().is_ok_and(|current| current.as_ref() == Some(self))
    }

    #[cfg(windows)]
    pub(crate) fn as_system(&self) -> &system_sspi::CurrentUser {
        &self.user
    }

    /// Runs `f` as this user, on the calling thread.
    pub fn run<T>(&self, f: impl FnOnce() -> T) -> ConnectorResult<T> {
        #[cfg(windows)]
        {
            let _impersonation = self.user.impersonate()?;
            Ok(f())
        }
        #[cfg(not(windows))]
        {
            Ok(f())
        }
    }

    /// Runs `future` as this user, whatever thread polls it. What it spawns is not.
    pub async fn scope<T>(&self, future: impl Future<Output = T>) -> ConnectorResult<T> {
        let mut future = pin!(future);
        future::poll_fn(|cx| match self.run(|| future.as_mut().poll(cx)) {
            Ok(poll) => poll.map(Ok),
            Err(error) => core::task::Poll::Ready(Err(error)),
        })
        .await
    }
}
