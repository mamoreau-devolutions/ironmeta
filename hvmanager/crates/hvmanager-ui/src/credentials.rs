//! The passwords that the user lets this computer remember: Windows keeps them, in its Credential Manager.
//!
//! They are never in the preferences. Other systems have no place for them that all of them share, so there the user
//! types the password each time.

use hvmanager_core::ServerConnectionConfig;

/// Whether this computer can remember passwords.
pub const CAN_SAVE: bool = cfg!(windows);

#[cfg(windows)]
pub use windows_store::{find, save};

#[cfg(not(windows))]
pub use no_store::{find, save};

/// The name that the password of a host is kept under.
pub fn name_of(host: &str) -> String {
    format!("hvmanager:{}", host.trim().to_lowercase())
}

/// Add the password that is remembered for the host, when the user is the same.
pub fn complete(config: &mut ServerConnectionConfig) {
    if config.use_current_user || !config.password.is_empty() {
        return;
    }
    if let Some((user, password)) = find(&name_of(&config.host))
        && (config.username.is_empty() || config.username.eq_ignore_ascii_case(&user))
    {
        config.username = user;
        config.password = password;
    }
}

#[cfg(windows)]
mod windows_store {
    use windows::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW, CredWriteW,
    };
    use windows::core::{PCWSTR, PWSTR};

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// The user name and the password that are kept under a name.
    pub fn find(name: &str) -> Option<(String, String)> {
        let name = wide(name);
        let mut credential: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: the name ends with a zero, and Windows allocates what it returns.
        unsafe { CredReadW(PCWSTR(name.as_ptr()), CRED_TYPE_GENERIC, None, &raw mut credential) }.ok()?;
        // SAFETY: the call succeeded.
        let found = unsafe { &*credential };
        let user = if found.UserName.is_null() {
            String::new()
        } else {
            // SAFETY: a text of a credential ends with a zero.
            unsafe { found.UserName.to_string() }.unwrap_or_default()
        };
        let length = usize::try_from(found.CredentialBlobSize).unwrap_or(0);
        let password = if found.CredentialBlob.is_null() {
            String::new()
        } else {
            // SAFETY: the blob has the size that the credential says.
            let bytes = unsafe { std::slice::from_raw_parts(found.CredentialBlob, length) };
            let units = bytes.as_chunks::<2>().0.iter().map(|unit| u16::from_le_bytes(*unit));
            String::from_utf16_lossy(&units.collect::<Vec<_>>())
        };
        // SAFETY: nothing of it is used anymore.
        unsafe { CredFree(credential.cast()) };
        Some((user, password))
    }

    pub fn save(name: &str, user: &str, password: &str) -> Result<(), String> {
        let (mut name, mut user) = (wide(name), wide(user));
        let mut password: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let credential = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: PWSTR(name.as_mut_ptr()),
            UserName: PWSTR(user.as_mut_ptr()),
            CredentialBlobSize: u32::try_from(password.len()).map_err(|_| "The password is too long.".to_owned())?,
            CredentialBlob: password.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..CREDENTIALW::default()
        };
        // SAFETY: what the credential points to lives until the end of the function.
        unsafe { CredWriteW(&raw const credential, 0) }.map_err(|err| err.message())
    }
}

#[cfg(not(windows))]
mod no_store {
    pub fn find(_: &str) -> Option<(String, String)> {
        None
    }

    pub fn save(_: &str, _: &str, _: &str) -> Result<(), String> {
        Err("This system has no place for passwords.".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_has_one_name() {
        assert_eq!(name_of(" HV01.Example.com "), name_of("hv01.example.com"));
    }

    #[test]
    fn what_the_user_typed_stays() {
        let mut config = ServerConnectionConfig::remote("no-such-host.invalid", "user", "typed");
        complete(&mut config);
        assert_eq!(config.password, "typed");
        let mut config = ServerConnectionConfig::remote("no-such-host.invalid", "user", "");
        complete(&mut config);
        assert_eq!(config.password, "");
    }
}
