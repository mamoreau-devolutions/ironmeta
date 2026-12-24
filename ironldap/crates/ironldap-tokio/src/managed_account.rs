//! Logging in as a group managed service account.

use core::fmt;
use std::sync::Arc;
use std::time::Instant;

use ironldap_pdu::ad::{AccountPassword, ManagedPassword};
use tokio::sync::Mutex;

use crate::{Client, Error, Result};

/// A group managed service account, whose password this reads from Active Directory when a login needs it.
///
/// The password is kept until Active Directory says to read it again, and wiped when nothing uses it any more.
///
/// ```ignore
/// let account = ManagedAccount::new("CN=app,CN=Managed Service Accounts,DC=example,DC=com", async || {
///     Client::connect(&ldap_config).await
/// });
/// let client = account.log_on(async |password| connect_to_sql(&password.to_text()).await, is_refused).await?;
/// ```
pub struct ManagedAccount<C> {
    name: String,
    connect: C,
    /// The lock also keeps logins that start together from each reading the password.
    kept: Mutex<Option<Kept>>,
}

#[derive(Clone)]
struct Kept {
    password: Arc<ManagedPassword>,
    read_at: Instant,
}

impl Kept {
    fn is_current(&self) -> bool {
        self.read_at.elapsed() < self.password.query_interval
    }
}

impl<C: AsyncFn() -> Result<Client>> ManagedAccount<C> {
    /// The account whose entry has the distinguished name `name`: [`Client::find_principals_by_name`] finds it from
    /// `DOMAIN\account$`.
    ///
    /// `connect` opens a connection with TLS or a bind that encrypts, as an account that the managed one lets read its
    /// password (`PrincipalsAllowedToRetrieveManagedPassword`), such as the computer that the application runs on.
    pub fn new(name: impl Into<String>, connect: C) -> Self {
        Self {
            name: name.into(),
            connect,
            kept: Mutex::new(None),
        }
    }

    /// The password, from Active Directory or from the last time it was read.
    pub async fn password(&self) -> Result<Arc<ManagedPassword>> {
        Ok(self.get(None).await?.0.password)
    }

    /// Logs in with `log_on`, which gets the password to use. When `is_refused` says that its error is about the
    /// password, tries the others that may be right: the one before, then those that a new read gives.
    ///
    /// No password is tried twice. For an account that is refused for another reason, such as a disabled one, make
    /// `is_refused` return `false`: each wrong password counts for the lockout policy of the domain.
    pub async fn log_on<T, E>(
        &self,
        log_on: impl AsyncFn(&AccountPassword) -> core::result::Result<T, E>,
        is_refused: impl Fn(&E) -> bool,
    ) -> core::result::Result<T, LogOnError<E>> {
        let (mut kept, mut is_new) = self.get(None).await.map_err(LogOnError::Read)?;
        let mut tried: Vec<AccountPassword> = Vec::new();
        let mut refusal = None;
        loop {
            for password in kept.password.in_order() {
                if tried.contains(password) {
                    continue;
                }
                match log_on(password).await {
                    Ok(value) => return Ok(value),
                    Err(error) if is_refused(&error) => {
                        tried.push(password.clone());
                        refusal = Some(error);
                    }
                    Err(error) => return Err(LogOnError::LogOn(error)),
                }
            }
            if !is_new && let Ok(next) = self.get(Some(&kept)).await {
                kept = next.0;
                is_new = true;
                continue;
            }
            // The refusal says more than why there is no new password.
            return Err(refusal.map_or_else(|| LogOnError::Read(no_password()), LogOnError::LogOn));
        }
    }

    /// The password, and whether this read it; `refused` is one to replace, unless another login did.
    async fn get(&self, refused: Option<&Kept>) -> Result<(Kept, bool)> {
        let mut kept = self.kept.lock().await;
        if let Some(kept) = kept.as_ref()
            && kept.is_current()
            && refused.is_none_or(|refused| !Arc::ptr_eq(&refused.password, &kept.password))
        {
            return Ok((kept.clone(), false));
        }

        // The intervals count from when the server answers, at the earliest.
        let client = (self.connect)().await?;
        let read_at = Instant::now();
        let password = client
            .read_managed_password(&self.name)
            .await?
            .ok_or_else(no_password)?;
        // The server closes the connection anyway.
        let _ = client.unbind();
        let new = Kept {
            password: Arc::new(password),
            read_at,
        };
        *kept = Some(new.clone());
        Ok((new, true))
    }
}

impl<C> fmt::Debug for ManagedAccount<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedAccount")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

fn no_password() -> Error {
    Error::Protocol(String::from("the entry shows no managed password to this account"))
}

/// Why [`ManagedAccount::log_on`] failed.
#[derive(Debug)]
pub enum LogOnError<E> {
    /// The password could not be read.
    Read(Error),
    /// The login failed, with the last password tried.
    LogOn(E),
}

impl<E: fmt::Display> fmt::Display for LogOnError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(e) => write!(f, "cannot read the managed password: {e}"),
            Self::LogOn(e) => e.fmt(f),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for LogOnError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Read(e) => Some(e),
            Self::LogOn(e) => Some(e),
        }
    }
}
