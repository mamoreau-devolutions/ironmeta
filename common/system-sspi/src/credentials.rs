//! Credentials handles, shared by all the contexts of one identity in the process.

use core::fmt;
use core::ptr;
use std::collections::HashMap;
use std::hash::{BuildHasher as _, RandomState};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard, Weak};

use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, FreeCredentialsHandle, SEC_WINNT_AUTH_IDENTITY_EXW, SEC_WINNT_AUTH_IDENTITY_VERSION,
    SECPKG_CRED_OUTBOUND,
};
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::System::Rpc::SEC_WINNT_AUTH_IDENTITY_UNICODE;

use crate::buffer::to_u32;
use crate::context::check;
use crate::{CurrentUser, Error, Impersonation, KdcProxy};

/// Who logs in.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum Identity<'a> {
    /// The user of the calling thread, without a password.
    CurrentUser,
    /// The user of the thread that made it, from any thread.
    User(&'a CurrentUser),
    /// An account with its password. Windows also takes `user@realm`, whole in `user`, with an empty domain.
    Explicit {
        user: &'a str,
        domain: &'a str,
        password: &'a str,
    },
}

impl<'a> Identity<'a> {
    /// An account named `DOMAIN\user`, `user@realm`, or `user` in `domain`.
    pub fn account(name: &'a str, domain: Option<&'a str>, password: &'a str) -> Self {
        let (domain, user) = name.split_once('\\').unwrap_or_else(|| (domain.unwrap_or(""), name));
        Self::Explicit { user, domain, password }
    }
}

impl fmt::Debug for Identity<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CurrentUser => f.write_str("CurrentUser"),
            Self::User(user) => f.debug_tuple("User").field(user).finish(),
            Self::Explicit { user, domain, .. } => f
                .debug_struct("Explicit")
                .field("user", user)
                .field("domain", domain)
                .finish_non_exhaustive(),
        }
    }
}

/// A security package of Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Package {
    /// SPNEGO: Kerberos, or NTLM when there is no ticket for the server.
    Negotiate,
    Kerberos,
    Ntlm,
}

impl Package {
    fn name(self) -> &'static str {
        match self {
            Self::Negotiate => "Negotiate",
            Self::Kerberos => "Kerberos",
            Self::Ntlm => "NTLM",
        }
    }

    /// The packages that this one may choose. Windows would also offer NEGOEX.
    fn list(self) -> Option<&'static str> {
        (self == Self::Negotiate).then_some("kerberos,ntlm")
    }
}

/// What a handle was acquired for. A keyed hash of the password is part of it, so that a changed password gets new
/// credentials without keeping the password.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    package: Package,
    user: Vec<u16>,
    domain: Vec<u16>,
    password_hash: u64,
    /// The logon session of a current user: another thread may run as another one.
    logon: Option<u64>,
    kdc_proxy: Option<KdcProxy>,
}

/// A handle, freed with its last user.
pub(crate) struct Handle(SecHandle);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from AcquireCredentialsHandleW and no context uses it anymore.
        let _ = unsafe { FreeCredentialsHandle(&self.0) };
    }
}

/// The handles that a new context may use.
static HANDLES: Mutex<Option<HashMap<Key, Weak<Handle>>>> = Mutex::new(None);

/// Keeps the acquisition of an account's credentials away from the first steps of its contexts.
///
/// Windows makes a context fail in its second step (`SEC_E_INVALID_TOKEN`) when credentials of the same user and domain
/// were acquired during its first one, also for another password or another package. A shared handle does not help there.
type Gate = Arc<RwLock<()>>;

/// By domain and user.
type Gates = HashMap<(String, String), Weak<RwLock<()>>>;

/// The gates of the accounts in use.
static GATES: Mutex<Option<Gates>> = Mutex::new(None);

fn gate(user: &str, domain: &str) -> Gate {
    let mut gates = GATES.lock().unwrap_or_else(PoisonError::into_inner);
    let gates = gates.get_or_insert_with(HashMap::new);
    gates.retain(|_, gate| gate.strong_count() > 0);
    let slot = gates.entry((domain.to_lowercase(), user.to_lowercase())).or_default();
    slot.upgrade().unwrap_or_else(|| {
        let gate = Gate::default();
        *slot = Arc::downgrade(&gate);
        gate
    })
}

/// A reference to the handle of one identity, which is freed with the last one.
pub(crate) struct SharedCredentials {
    key: Key,
    pub(crate) handle: Arc<Handle>,
    /// None for a current user, whom this does not concern.
    gate: Option<Gate>,
}

impl SharedCredentials {
    pub(crate) fn acquire(
        identity: Identity<'_>,
        package: Package,
        kdc_proxy: Option<&KdcProxy>,
    ) -> Result<Self, Error> {
        let kdc_proxy = kdc_proxy.filter(|_| package != Package::Ntlm).cloned();
        let current;
        let user = match identity {
            Identity::CurrentUser => {
                current = CurrentUser::new()?;
                &current
            }
            Identity::User(user) => user,
            Identity::Explicit { user, domain, password } => {
                let key = Key {
                    package,
                    user: user.encode_utf16().collect(),
                    domain: domain.encode_utf16().collect(),
                    password_hash: password_hash(password),
                    logon: None,
                    kdc_proxy,
                };
                let gate = gate(user, domain);
                return Self::share(key, Some(gate), |key| {
                    // An account does not depend on whom the thread impersonates.
                    let _process = Impersonation::of_process()?;
                    acquire_handle(key, Some(password))
                });
            }
        };
        // Not left to Windows, which has nothing to say when the credentials are shared.
        if user.is_identification {
            return Err(Error::IdentificationOnly);
        }
        let key = Key {
            package,
            user: Vec::new(),
            domain: Vec::new(),
            password_hash: 0,
            logon: Some(user.logon_id()),
            kdc_proxy,
        };
        Self::share(key, None, |key| {
            let _impersonation = user.impersonate()?;
            acquire_handle(key, None)
        })
    }

    /// Held during the first step of a context: see [`Gate`].
    pub(crate) fn first_step(&self) -> Option<RwLockReadGuard<'_, ()>> {
        self.gate
            .as_ref()
            .map(|gate| gate.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn handle(&self) -> &SecHandle {
        &self.handle.0
    }

    /// Leaves the handle to the contexts that have it: the next one acquires another.
    ///
    /// Those who acquire credentials of the account without its [`Gate`], elsewhere in the process, can break a handle for as
    /// long as it is open, and every login with it then fails.
    pub(crate) fn stop_sharing(&self) {
        let mut handles = HANDLES.lock().unwrap_or_else(PoisonError::into_inner);
        self.forget(handles.as_mut());
    }

    /// The handle of the key may be another one by now, which stays.
    fn forget(&self, handles: Option<&mut HashMap<Key, Weak<Handle>>>) {
        let Some(handles) = handles else { return };
        let is_own = |shared: &Weak<Handle>| ptr::eq(shared.as_ptr(), Arc::as_ptr(&self.handle));
        if handles.get(&self.key).is_some_and(is_own) {
            handles.remove(&self.key);
        }
    }

    fn share(key: Key, gate: Option<Gate>, acquire: impl FnOnce(&Key) -> Result<Handle, Error>) -> Result<Self, Error> {
        let shared = {
            let handles = HANDLES.lock().unwrap_or_else(PoisonError::into_inner);
            handles.as_ref().and_then(|handles| handles.get(&key)?.upgrade())
        };
        if let Some(handle) = shared {
            return Ok(Self { key, handle, gate });
        }
        // Before the table, which everyone needs: a first step may wait for a domain controller.
        let alone = gate
            .as_ref()
            .map(|gate| gate.write().unwrap_or_else(PoisonError::into_inner));
        let mut handles = HANDLES.lock().unwrap_or_else(PoisonError::into_inner);
        let handles = handles.get_or_insert_with(HashMap::new);
        // Perhaps acquired by another thread in the meantime.
        let handle = match handles.get(&key).and_then(Weak::upgrade) {
            Some(handle) => handle,
            None => {
                let handle = Arc::new(acquire(&key)?);
                handles.insert(key.clone(), Arc::downgrade(&handle));
                handle
            }
        };
        drop(alone);
        Ok(Self { key, handle, gate })
    }
}

impl Drop for SharedCredentials {
    fn drop(&mut self) {
        let mut handles = HANDLES.lock().unwrap_or_else(PoisonError::into_inner);
        // The last one: only the table, which is locked, makes others.
        if Arc::strong_count(&self.handle) == 1 {
            self.forget(handles.as_mut());
        }
    }
}

fn password_hash(password: &str) -> u64 {
    static KEYS: OnceLock<RandomState> = OnceLock::new();
    KEYS.get_or_init(RandomState::new).hash_one(password)
}

/// A password in UTF-16, wiped when dropped.
struct Secret(Vec<u16>);

impl Secret {
    fn new(password: &str) -> Self {
        // Never moved, which would leave a part of it behind: UTF-16 has no more units than UTF-8 has bytes.
        let mut units = Vec::with_capacity(password.len());
        units.extend(password.encode_utf16());
        Self(units)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        // Read, so that the compiler does not leave the zeros out.
        core::hint::black_box(&self.0);
    }
}

/// Acquires credentials for the account of `key`, or for the user of the calling thread without a password.
fn acquire_handle(key: &Key, password: Option<&str>) -> Result<Handle, Error> {
    // SSPI takes mutable pointers to the identity strings but copies them; these copies keep that sound.
    let mut user = key.user.clone();
    let mut domain = key.domain.clone();
    let mut secret = password.map(Secret::new);
    let mut packages: Vec<u16> = key.package.list().unwrap_or_default().encode_utf16().collect();
    let mut identity = SEC_WINNT_AUTH_IDENTITY_EXW {
        Version: SEC_WINNT_AUTH_IDENTITY_VERSION,
        Length: to_u32(size_of::<SEC_WINNT_AUTH_IDENTITY_EXW>())?,
        Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
        ..SEC_WINNT_AUTH_IDENTITY_EXW::default()
    };
    // Without them, it is the user of the thread.
    if let Some(Secret(password)) = &mut secret {
        identity.User = user.as_mut_ptr();
        identity.UserLength = to_u32(user.len())?;
        identity.Domain = domain.as_mut_ptr();
        identity.DomainLength = to_u32(domain.len())?;
        identity.Password = password.as_mut_ptr();
        identity.PasswordLength = to_u32(password.len())?;
    }
    if !packages.is_empty() {
        identity.PackageList = packages.as_mut_ptr();
        identity.PackageListLength = to_u32(packages.len())?;
    }
    let auth_data = if password.is_some() || !packages.is_empty() {
        ptr::from_ref(&identity).cast()
    } else {
        ptr::null()
    };

    let package = wide(key.package.name());
    let mut handle = SecHandle::default();
    let mut expiry = 0i64;
    // SAFETY: `package` is NUL-terminated, `auth_data` is null or points to `identity`, whose strings outlive the
    // call, and the out pointers are valid.
    let status = unsafe {
        AcquireCredentialsHandleW(
            ptr::null(),
            package.as_ptr(),
            SECPKG_CRED_OUTBOUND,
            ptr::null(),
            auth_data,
            None,
            ptr::null(),
            &mut handle,
            &mut expiry,
        )
    };
    check("AcquireCredentialsHandleW", status)?;
    let handle = Handle(handle);
    if let Some(kdc_proxy) = &key.kdc_proxy {
        kdc_proxy.set(&handle.0)?;
    }
    Ok(handle)
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::{ImpersonateAnonymousToken, RevertToSelf};
    use windows_sys::Win32::System::Threading::GetCurrentThread;

    use super::*;

    /// Runs `f` as the anonymous user, whom any process may impersonate.
    fn as_anonymous<T>(f: impl FnOnce() -> T) -> T {
        // SAFETY: no arguments.
        let thread = unsafe { GetCurrentThread() };
        // SAFETY: the pseudo handle of this thread.
        assert_ne!(unsafe { ImpersonateAnonymousToken(thread) }, 0);
        let result = f();
        // SAFETY: no arguments.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        result
    }

    fn acquire(identity: Identity<'_>) -> Result<SharedCredentials, Error> {
        SharedCredentials::acquire(identity, Package::Ntlm, None)
    }

    fn is_shared(a: &SharedCredentials, b: &SharedCredentials) -> bool {
        Arc::ptr_eq(&a.handle, &b.handle)
    }

    #[test]
    fn credentials_of_the_current_user_belong_to_one_logon() {
        let own = acquire(Identity::CurrentUser).unwrap();
        assert!(is_shared(&own, &acquire(Identity::CurrentUser).unwrap()));
        as_anonymous(|| {
            // Windows may have no credentials for them: what matters is that they do not get those of the others.
            if let Ok(other) = acquire(Identity::CurrentUser) {
                assert!(!is_shared(&own, &other));
            }
        });
        assert!(is_shared(&own, &acquire(Identity::CurrentUser).unwrap()));
    }

    #[test]
    fn a_user_captured_earlier_stays_the_same() {
        let user = CurrentUser::new().unwrap();
        let own = acquire(Identity::CurrentUser).unwrap();
        as_anonymous(|| {
            let anonymous = CurrentUser::new().unwrap();
            assert_ne!(anonymous, user);
            assert!(is_shared(&own, &acquire(Identity::User(&user)).unwrap()));

            // Not from the table: the thread has to become the user for that.
            {
                let _impersonation = user.impersonate().unwrap();
                assert_eq!(CurrentUser::new().unwrap(), user);
            }
            assert_eq!(CurrentUser::new().unwrap(), anonymous);
        });
        let anonymous = as_anonymous(|| CurrentUser::new().unwrap());
        {
            let _impersonation = anonymous.impersonate().unwrap();
            assert_eq!(CurrentUser::new().unwrap(), anonymous);
        }
        assert_eq!(CurrentUser::new().unwrap(), user);
        assert!(!user.sid().is_empty());
        assert_ne!(user.sid(), anonymous.sid());
    }

    #[test]
    fn accounts_share_their_credentials_with_the_same_password_only() {
        let account = |password| Identity::account("EXAMPLE\\credentials", None, password);
        let first = acquire(account("one")).unwrap();
        assert!(is_shared(&first, &acquire(account("one")).unwrap()));
        assert!(!is_shared(&first, &acquire(account("two")).unwrap()));
        assert!(!is_shared(
            &first,
            &SharedCredentials::acquire(account("one"), Package::Negotiate, None).unwrap()
        ));
        assert!(!is_shared(&first, &acquire(Identity::CurrentUser).unwrap()));

        // Nor with another KDC proxy, except for NTLM, which asks none.
        let proxy = KdcProxy::from_url("https://gateway.example.com/KdcProxy").unwrap();
        let through = |package| SharedCredentials::acquire(account("one"), package, Some(&proxy)).unwrap();
        assert!(is_shared(&first, &through(Package::Ntlm)));
        let kerberos = SharedCredentials::acquire(account("one"), Package::Kerberos, None).unwrap();
        let proxied = through(Package::Kerberos);
        assert!(!is_shared(&kerberos, &proxied));
        assert!(is_shared(&proxied, &through(Package::Kerberos)));

        // Freed with the last one.
        let key = first.key.clone();
        let is_known = || {
            let handles = HANDLES.lock().unwrap_or_else(PoisonError::into_inner);
            handles.as_ref().is_some_and(|handles| handles.contains_key(&key))
        };
        assert!(is_known());
        drop(first);
        assert!(!is_known());
    }

    #[test]
    fn names_of_accounts() {
        let parts = |name, domain| match Identity::account(name, domain, "secret") {
            Identity::Explicit { user, domain, .. } => (domain, user),
            _ => unreachable!(),
        };
        assert_eq!(parts("EXAMPLE\\alice", Some("OTHER")), ("EXAMPLE", "alice"));
        assert_eq!(parts("alice", Some("EXAMPLE")), ("EXAMPLE", "alice"));
        assert_eq!(parts("alice@example.com", None), ("", "alice@example.com"));
        assert!(!format!("{:?}", Identity::account("alice", None, "secret")).contains("secret"));
    }
}
