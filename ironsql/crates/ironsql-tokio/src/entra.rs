//! Microsoft Entra ID tokens for `Authentication=ActiveDirectory...`: a provider acquires them (SqlClient's
//! `SqlAuthenticationProvider`), and an [`EntraAuthenticator`] caches them across connections and refreshes them
//! before they expire.

use core::future::Future;
use core::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use ironsql_connector::entra::{AccessToken, AuthenticationParameters, TokenCache};

use crate::Result;

/// Acquires access tokens: SqlClient's `SqlAuthenticationProvider.AcquireTokenAsync`. It gets the method, the
/// authority and resource the server named in FEDAUTHINFO (`scope()` gives `<resource>/.default`), and the
/// connection string's `User ID` and `Password`.
pub trait EntraTokenProvider: Send + Sync {
    fn acquire<'a>(
        &'a self,
        parameters: &'a AuthenticationParameters,
    ) -> Pin<Box<dyn Future<Output = Result<AccessToken>> + Send + 'a>>;
}

/// A provider with a token cache, shared by the connections and pools that clone it: a token is reused until it
/// comes within the refresh margin of its expiry, for new logins and session recovery alike.
#[derive(Clone)]
pub struct EntraAuthenticator {
    provider: Arc<dyn EntraTokenProvider>,
    cache: Arc<Mutex<TokenCache>>,
}

impl core::fmt::Debug for EntraAuthenticator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EntraAuthenticator").finish_non_exhaustive()
    }
}

impl EntraAuthenticator {
    pub fn new(provider: impl EntraTokenProvider + 'static) -> Self {
        Self {
            provider: Arc::new(provider),
            cache: Arc::default(),
        }
    }

    /// Replaces tokens that come within `margin` of their expiry (10 minutes by default).
    #[must_use]
    pub fn with_refresh_margin(self, margin: core::time::Duration) -> Self {
        {
            let mut cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *cache = cache.clone().with_refresh_margin(margin);
        }
        self
    }

    /// A token for `parameters`: the cached one while it is good, else a new one from the provider.
    pub async fn token(&self, parameters: &AuthenticationParameters) -> Result<String> {
        let now = SystemTime::now();
        if let Some(token) = self.cache().get(parameters, now) {
            return Ok(token.token.clone());
        }
        let token = self.provider.acquire(parameters).await?;
        let value = token.token.clone();
        self.cache().insert(parameters, token);
        Ok(value)
    }

    /// Forgets the cached tokens.
    pub fn clear(&self) {
        self.cache().clear();
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, TokenCache> {
        self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
