//! Finding the DNS name of a domain from its short one (NetBIOS).

use core::future::Future;
use core::pin::Pin;
use std::io;

/// The future of [`ShortNameResolver::resolve`].
pub type ResolvingName<'a> = Pin<Box<dyn Future<Output = io::Result<Option<String>>> + Send + 'a>>;

/// Finds the DNS name of a domain from its short one (NetBIOS). An application can supply its own, such as a list that
/// it keeps.
pub trait ShortNameResolver: Send + Sync {
    /// The DNS name of the domain with this short name, such as `corp.example.com` for `CORP`; `None` when it is not
    /// known, an error when nothing could tell.
    fn resolve<'a>(&'a self, short_name: &'a str) -> ResolvingName<'a>;
}

/// Asks the system. Windows (`DsGetDcName`) knows the domain of the computer, those of its forest and those they trust: a
/// computer outside of any domain knows none, unless its network still has NetBIOS. Other systems know none.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemShortNames;

impl ShortNameResolver for SystemShortNames {
    #[cfg(windows)]
    fn resolve<'a>(&'a self, short_name: &'a str) -> ResolvingName<'a> {
        // It blocks, for as long as the network.
        let name = short_name.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || system::find(&name))
                .await
                .map_err(io::Error::other)?
        })
    }

    #[cfg(not(windows))]
    fn resolve<'a>(&'a self, _: &'a str) -> ResolvingName<'a> {
        Box::pin(core::future::ready(Ok(None)))
    }
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "calls into netapi32.dll")]
mod system {
    use std::io;

    use windows_sys::Win32::Foundation::{ERROR_INVALID_DOMAINNAME, ERROR_NO_SUCH_DOMAIN, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
    use windows_sys::Win32::Networking::ActiveDirectory::{
        DOMAIN_CONTROLLER_INFOW, DS_FORCE_REDISCOVERY, DS_IS_FLAT_NAME, DS_RETURN_DNS_NAME, DsGetDcNameW,
    };

    pub(super) fn find(short_name: &str) -> io::Result<Option<String>> {
        // Windows also remembers for a while that it found nothing.
        match ask(short_name, 0)? {
            Some(domain) => Ok(Some(domain)),
            None => ask(short_name, DS_FORCE_REDISCOVERY),
        }
    }

    fn ask(short_name: &str, flags: u32) -> io::Result<Option<String>> {
        if short_name.contains('\0') {
            return Ok(None);
        }
        let name: Vec<u16> = short_name.encode_utf16().chain([0]).collect();
        let mut info: *mut DOMAIN_CONTROLLER_INFOW = core::ptr::null_mut();
        // SAFETY: the name ends with a null, the other names may be null, and `info` receives a pointer.
        let status = unsafe {
            DsGetDcNameW(
                core::ptr::null(),
                name.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                DS_IS_FLAT_NAME | DS_RETURN_DNS_NAME | flags,
                &mut info,
            )
        };
        match status {
            ERROR_SUCCESS => {}
            ERROR_NO_SUCH_DOMAIN | ERROR_INVALID_DOMAINNAME => return Ok(None),
            error => return Err(io::Error::from_raw_os_error(error.cast_signed())),
        }
        // SAFETY: the call succeeded, so this points to its answer, or is null.
        let domain = unsafe { info.as_ref() }.map(|info| info.DomainName.cast_const());
        // SAFETY: the name is null, or ends with a null, until the buffer is freed.
        let domain = domain.and_then(|domain| unsafe { text(domain) });
        // SAFETY: the call allocated this buffer, and nothing refers to it any more.
        unsafe { NetApiBufferFree(info.cast()) };
        Ok(domain)
    }

    /// # Safety
    ///
    /// `text` is null, or points to a string that ends with a null.
    unsafe fn text(text: *const u16) -> Option<String> {
        if text.is_null() {
            return None;
        }
        let mut len = 0;
        let mut end = text;
        // SAFETY: nothing after the final null is read.
        while unsafe { end.read() } != 0 {
            // SAFETY: the null is further.
            end = unsafe { end.add(1) };
            len += 1;
        }
        // SAFETY: these units were just read.
        Some(String::from_utf16_lossy(unsafe {
            core::slice::from_raw_parts(text, len)
        }))
    }

    #[cfg(test)]
    mod tests {
        /// A domain that does not exist: nothing, not an error.
        #[test]
        fn unknown_domains() {
            for name in ["IRONLDAPNONE", "a-name-longer-than-NetBIOS-has"] {
                assert_eq!(super::find(name).unwrap(), None);
            }
        }
    }
}
