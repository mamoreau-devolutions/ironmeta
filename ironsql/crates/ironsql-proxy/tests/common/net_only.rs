//! A process with other credentials for the network, as `runas /netonly` starts. Also used by the tests of ironsql-testsuite.

#![expect(unsafe_code, reason = "starts a process with other credentials for the network")]

use core::ptr;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};

use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess,
    LOGON_NETCREDENTIALS_ONLY, PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

/// NUL-terminated UTF-16.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Runs the tests of this program named `filter` again, in a process whose user is that of this computer, but another one
/// for the network; Windows does not check the password. The process has the environment of this one, without what holds
/// the password and with `variable`, by which it knows itself.
pub(crate) fn run_again(filter: &str, user: &str, domain: &str, password: &str, variable: &str) {
    const LIMIT_MS: u32 = 120_000;
    let program = std::env::current_exe().unwrap();
    let mut command = wide(&format!("\"{}\" {filter}", program.display()));
    let mut environment = Vec::new();
    for (name, value) in std::env::vars_os()
        .filter(|(_, value)| !value.to_string_lossy().contains(password))
        .chain([(variable.into(), "1".into())])
    {
        environment.extend(wide(&format!("{}={}", name.to_string_lossy(), value.to_string_lossy())));
    }
    environment.push(0);
    let [user, domain, password] = [user, domain, password].map(wide);
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap(),
        ..STARTUPINFOW::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: NUL-terminated strings, an environment that two NULs end, and structures alive for the call.
    let started = unsafe {
        CreateProcessWithLogonW(
            user.as_ptr(),
            domain.as_ptr(),
            password.as_ptr(),
            LOGON_NETCREDENTIALS_ONLY,
            ptr::null(),
            command.as_mut_ptr(),
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            environment.as_ptr().cast(),
            ptr::null(),
            &startup,
            &mut process,
        )
    };
    assert_ne!(started, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: the call succeeded, so the handle is open, and nobody else has it.
    let _thread = unsafe { OwnedHandle::from_raw_handle(process.hThread) };
    // SAFETY: as above.
    let process = unsafe { OwnedHandle::from_raw_handle(process.hProcess) };
    // SAFETY: an open process.
    let waited = unsafe { WaitForSingleObject(process.as_raw_handle(), LIMIT_MS) };
    if waited != WAIT_OBJECT_0 {
        // SAFETY: an open process, which this function started.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
    }
    let mut code = 0;
    // SAFETY: an open process, and a place for the code.
    unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) };
    assert_eq!(
        (waited, code),
        (WAIT_OBJECT_0, 0),
        "the tests in the process of {filter}"
    );
}
