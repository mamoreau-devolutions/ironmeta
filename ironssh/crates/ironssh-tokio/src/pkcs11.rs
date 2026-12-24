//! Keys of a smart card or another token, through the PKCS#11 library of its maker.
#![expect(unsafe_code, reason = "PKCS#11 is an interface of C")]

use std::ffi::{c_ulong, c_void};
use std::io;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::{Mutex, PoisonError};

use ironssh_connector::Zeroizing;

use crate::signer::{ecdsa_blob, hash, rsa_blob, signature_blob};
use crate::{AgentIdentity, Signer};

const CKR_OK: c_ulong = 0;
const CKR_USER_ALREADY_LOGGED_IN: c_ulong = 0x100;
const CKR_CRYPTOKI_ALREADY_INITIALIZED: c_ulong = 0x191;
const CKF_OS_LOCKING_OK: c_ulong = 2;
const CKF_SERIAL_SESSION: c_ulong = 4;
const CKF_LOGIN_REQUIRED: c_ulong = 4;
const CKF_PROTECTED_AUTHENTICATION_PATH: c_ulong = 0x100;
const CKF_TOKEN_INITIALIZED: c_ulong = 0x400;
const CKU_USER: c_ulong = 1;
const CKU_CONTEXT_SPECIFIC: c_ulong = 2;
const CKO_PUBLIC_KEY: c_ulong = 2;
const CKO_PRIVATE_KEY: c_ulong = 3;
const CKK_RSA: c_ulong = 0;
const CKK_EC: c_ulong = 3;
const CKA_CLASS: c_ulong = 0;
const CKA_LABEL: c_ulong = 3;
const CKA_KEY_TYPE: c_ulong = 0x100;
const CKA_ID: c_ulong = 0x102;
const CKA_SIGN: c_ulong = 0x108;
const CKA_MODULUS: c_ulong = 0x120;
const CKA_PUBLIC_EXPONENT: c_ulong = 0x122;
const CKA_EC_PARAMS: c_ulong = 0x180;
const CKA_EC_POINT: c_ulong = 0x181;
const CKA_ALWAYS_AUTHENTICATE: c_ulong = 0x202;
const CKM_RSA_PKCS: c_ulong = 1;
const CKM_ECDSA: c_ulong = 0x1041;

/// More than any attribute that is read here.
const MAX_ATTRIBUTE_LEN: usize = 64 * 1024;
const MAX_KEYS: usize = 1000;

/// `CK_ATTRIBUTE`, and `CK_MECHANISM`, which has the same fields.
#[cfg_attr(windows, repr(C, packed))]
#[cfg_attr(not(windows), repr(C))]
struct Attribute {
    kind: c_ulong,
    value: *mut c_void,
    len: c_ulong,
}

#[cfg_attr(windows, repr(C, packed))]
#[cfg_attr(not(windows), repr(C))]
struct InitializeArgs {
    mutex_functions: [*mut c_void; 4],
    flags: c_ulong,
    reserved: *mut c_void,
}

type Handles = unsafe extern "C" fn(c_ulong, *mut c_ulong, c_ulong, *mut c_ulong) -> c_ulong;

/// The functions of `CK_FUNCTION_LIST` that are used here.
struct Functions {
    initialize: unsafe extern "C" fn(*mut InitializeArgs) -> c_ulong,
    get_slot_list: unsafe extern "C" fn(u8, *mut c_ulong, *mut c_ulong) -> c_ulong,
    get_token_info: unsafe extern "C" fn(c_ulong, *mut c_void) -> c_ulong,
    open_session: unsafe extern "C" fn(c_ulong, c_ulong, *mut c_void, *mut c_void, *mut c_ulong) -> c_ulong,
    close_session: unsafe extern "C" fn(c_ulong) -> c_ulong,
    login: unsafe extern "C" fn(c_ulong, c_ulong, *const u8, c_ulong) -> c_ulong,
    get_attribute_value: unsafe extern "C" fn(c_ulong, c_ulong, *mut Attribute, c_ulong) -> c_ulong,
    find_objects_init: unsafe extern "C" fn(c_ulong, *mut Attribute, c_ulong) -> c_ulong,
    find_objects: Handles,
    find_objects_final: unsafe extern "C" fn(c_ulong) -> c_ulong,
    sign_init: unsafe extern "C" fn(c_ulong, *mut Attribute, c_ulong) -> c_ulong,
    sign: unsafe extern "C" fn(c_ulong, *const u8, c_ulong, *mut u8, *mut c_ulong) -> c_ulong,
}

impl Functions {
    /// # Safety
    ///
    /// `list` must point to a `CK_FUNCTION_LIST` of version 2, whose library stays loaded.
    unsafe fn read(list: *const u8) -> io::Result<Self> {
        /// # Safety
        ///
        /// `F` must be the type of the function at `index`.
        unsafe fn get<F: Copy>(list: *const u8, index: usize) -> io::Result<F> {
            // The version comes first, and only on Windows is there no space after it.
            let start = if cfg!(windows) { 2 } else { size_of::<usize>() };
            // SAFETY: the list has all functions of version 2.
            let function = unsafe { list.add(start + index * size_of::<usize>()) };
            // SAFETY: a function that is missing is null, which is `None`.
            unsafe { function.cast::<Option<F>>().read_unaligned() }
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, format!("PKCS#11 function {index}")))
        }
        #[expect(clippy::multiple_unsafe_ops_per_block, reason = "the same for each")]
        // SAFETY: the types and positions are those of the specification.
        unsafe {
            Ok(Self {
                initialize: get(list, 0)?,
                get_slot_list: get(list, 4)?,
                get_token_info: get(list, 6)?,
                open_session: get(list, 12)?,
                close_session: get(list, 13)?,
                login: get(list, 18)?,
                get_attribute_value: get(list, 24)?,
                find_objects_init: get(list, 26)?,
                find_objects: get(list, 27)?,
                find_objects_final: get(list, 28)?,
                sign_init: get(list, 42)?,
                sign: get(list, 43)?,
            })
        }
    }
}

struct Key {
    identity: AgentIdentity,
    handle: c_ulong,
    is_rsa: bool,
    /// The PIN is needed for each signature.
    always_authenticate: bool,
}

/// The RSA and ECDSA keys of one token, for [`Agent::from_signer`](crate::Agent::from_signer).
pub struct Pkcs11Keys {
    functions: Functions,
    /// One operation at a time in a session.
    session: Mutex<c_ulong>,
    keys: Vec<Key>,
    pin: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for Pkcs11Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pkcs11Keys")
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl Pkcs11Keys {
    /// Logs in to a token of `library`, which stays loaded until the process ends. `token` is its label, required when there are
    /// several: the PIN never goes to another one. Without a `pin`, only a token that has its own way to ask for it works.
    ///
    /// The library runs in this process with all its rights: `library` should be an absolute path that others cannot write to.
    pub fn open(library: &Path, token: Option<&str>, pin: Option<Zeroizing<String>>) -> io::Result<Self> {
        let get_function_list = load(library)?;
        let mut list = null_mut();
        // SAFETY: the function has this type by the specification, and `list` is written.
        check("C_GetFunctionList", unsafe { get_function_list(&mut list) })?;
        if list.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "no PKCS#11 functions"));
        }
        // SAFETY: the library gave the list, and is never unloaded.
        let functions = unsafe { Functions::read(list) }?;
        Self::with_functions(functions, token, pin)
    }

    fn with_functions(functions: Functions, token: Option<&str>, pin: Option<Zeroizing<String>>) -> io::Result<Self> {
        let mut args = InitializeArgs {
            mutex_functions: [null_mut(); 4],
            flags: CKF_OS_LOCKING_OK,
            reserved: null_mut(),
        };
        // SAFETY: the arguments are valid during the call.
        match unsafe { (functions.initialize)(&mut args) } {
            // By another part of the process. For its sake, nothing here ends the use of the library either.
            CKR_CRYPTOKI_ALREADY_INITIALIZED => {}
            code => check("C_Initialize", code)?,
        }
        let (slot, flags) = find_token(&functions, token)?;
        let mut session = 0;
        // SAFETY: `session` is written, and there is no callback.
        check("C_OpenSession", unsafe {
            (functions.open_session)(slot, CKF_SERIAL_SESSION, null_mut(), null_mut(), &mut session)
        })?;
        let mut keys = Self {
            functions,
            session: Mutex::new(session),
            keys: Vec::new(),
            pin,
        };
        if flags & CKF_LOGIN_REQUIRED != 0 {
            if keys.pin.is_none() && flags & CKF_PROTECTED_AUTHENTICATION_PATH == 0 {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the token needs a PIN"));
            }
            match keys.login(session, CKU_USER) {
                CKR_USER_ALREADY_LOGGED_IN => {}
                code => check("C_Login", code)?,
            }
        }
        for handle in keys.find(session, &mut [(CKA_CLASS, CKO_PRIVATE_KEY)], None)? {
            if let Some(key) = keys.describe(session, handle)? {
                keys.keys.push(key);
            }
        }
        Ok(keys)
    }

    fn login(&self, session: c_ulong, user: c_ulong) -> c_ulong {
        let (pin, len) = self
            .pin
            .as_ref()
            .map_or((std::ptr::null(), 0), |pin| (pin.as_ptr(), pin.len()));
        // SAFETY: the PIN has this length; null lets the token ask for it.
        unsafe { (self.functions.login)(session, user, pin, ulong(len)) }
    }

    /// `None` for a key that is of no use here.
    fn describe(&self, session: c_ulong, handle: c_ulong) -> io::Result<Option<Key>> {
        let private = |kind| self.attribute(session, handle, kind);
        if private(CKA_SIGN).is_some_and(|value| value == [0]) {
            return Ok(None);
        }
        let Some(key_type) =
            private(CKA_KEY_TYPE).and_then(|value| Some(c_ulong::from_ne_bytes(value.try_into().ok()?)))
        else {
            return Ok(None);
        };
        // What the private key does not tell, the public key with the same identifier does.
        let id = private(CKA_ID).filter(|id| !id.is_empty());
        let public_key = match &id {
            Some(id) => self
                .find(session, &mut [(CKA_CLASS, CKO_PUBLIC_KEY)], Some(id))?
                .first()
                .copied(),
            None => None,
        };
        let get = |kind| {
            private(kind)
                .filter(|value| !value.is_empty())
                .or_else(|| self.attribute(session, public_key?, kind))
        };
        let blob = match key_type {
            CKK_RSA => match (get(CKA_PUBLIC_EXPONENT), get(CKA_MODULUS)) {
                (Some(exponent), Some(modulus)) => rsa_blob(&exponent, &modulus),
                _ => return Ok(None),
            },
            CKK_EC => match (get(CKA_EC_PARAMS), get(CKA_EC_POINT)) {
                (Some(curve), Some(point)) => ecdsa_blob(&curve, octets(&point)),
                _ => return Ok(None),
            },
            _ => return Ok(None),
        };
        let Ok(public_key) = blob else { return Ok(None) };
        let comment = private(CKA_LABEL).map(|label| String::from_utf8_lossy(&label).into_owned());
        Ok(Some(Key {
            identity: AgentIdentity {
                public_key,
                comment: comment.unwrap_or_default(),
            },
            handle,
            is_rsa: key_type == CKK_RSA,
            always_authenticate: private(CKA_ALWAYS_AUTHENTICATE).is_some_and(|value| value == [1]),
        }))
    }

    /// `None` when the object does not have it, or does not give it.
    fn attribute(&self, session: c_ulong, object: c_ulong, kind: c_ulong) -> Option<Vec<u8>> {
        let mut attribute = Attribute {
            kind,
            value: null_mut(),
            len: 0,
        };
        // SAFETY: without a buffer, it writes the length.
        let code = unsafe { (self.functions.get_attribute_value)(session, object, &mut attribute, 1) };
        // It is the highest number for an attribute that there is not.
        let len = usize::try_from(attribute.len)
            .ok()
            .filter(|&len| len <= MAX_ATTRIBUTE_LEN)?;
        if code != CKR_OK {
            return None;
        }
        let mut value = vec![0u8; len];
        attribute.value = value.as_mut_ptr().cast();
        // SAFETY: the buffer has the length that is given.
        let code = unsafe { (self.functions.get_attribute_value)(session, object, &mut attribute, 1) };
        value.truncate(usize::try_from(attribute.len).ok()?);
        (code == CKR_OK).then_some(value)
    }

    fn find(
        &self,
        session: c_ulong,
        numbers: &mut [(c_ulong, c_ulong)],
        id: Option<&[u8]>,
    ) -> io::Result<Vec<c_ulong>> {
        let mut template: Vec<Attribute> = numbers
            .iter_mut()
            .map(|(kind, value)| Attribute {
                kind: *kind,
                value: (&raw mut *value).cast(),
                len: ulong(size_of::<c_ulong>()),
            })
            .collect();
        template.extend(id.map(|id| Attribute {
            kind: CKA_ID,
            value: id.as_ptr().cast_mut().cast(),
            len: ulong(id.len()),
        }));
        // SAFETY: the template and what it points to are valid during the call, which does not write to them.
        check("C_FindObjectsInit", unsafe {
            (self.functions.find_objects_init)(session, template.as_mut_ptr(), ulong(template.len()))
        })?;
        let mut objects = Vec::new();
        let result = loop {
            let mut found = [0; 16];
            let mut count = 0;
            // SAFETY: the buffer has room for as many as are asked for.
            let code = unsafe { (self.functions.find_objects)(session, found.as_mut_ptr(), 16, &mut count) };
            let count = usize::try_from(count).unwrap_or(usize::MAX).min(found.len());
            if code != CKR_OK || count == 0 || objects.len() >= MAX_KEYS {
                break check("C_FindObjects", code);
            }
            objects.extend_from_slice(&found[..count]);
        };
        // SAFETY: it ends the search from above.
        unsafe { (self.functions.find_objects_final)(session) };
        result.map(|()| objects)
    }
}

impl Signer for Pkcs11Keys {
    fn identities(&self) -> io::Result<Vec<AgentIdentity>> {
        Ok(self.keys.iter().map(|key| key.identity.clone()).collect())
    }

    fn sign(&self, public_key: &[u8], data: &[u8], algorithm: &str) -> io::Result<Vec<u8>> {
        let key = self
            .keys
            .iter()
            .find(|key| key.identity.public_key == public_key)
            .ok_or(io::ErrorKind::NotFound)?;
        let mut hash = hash(algorithm, data)?;
        if key.is_rsa {
            // The mechanism pads, but does not say which hash it is.
            let (last, len) = if algorithm == "rsa-sha2-512" { (3, 64) } else { (1, 32) };
            let mut info = vec![
                0x30,
                17 + len,
                0x30,
                13,
                6,
                9,
                0x60,
                0x86,
                0x48,
                1,
                0x65,
                3,
                4,
                2,
                last,
                5,
                0,
                4,
                len,
            ];
            info.append(&mut hash);
            hash = info;
        }
        let session = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        let mut mechanism = Attribute {
            kind: if key.is_rsa { CKM_RSA_PKCS } else { CKM_ECDSA },
            value: null_mut(),
            len: 0,
        };
        // SAFETY: the mechanism is valid during the call.
        check("C_SignInit", unsafe {
            (self.functions.sign_init)(*session, &mut mechanism, key.handle)
        })?;
        let mut login = Ok(());
        if key.always_authenticate {
            login = check("C_Login", self.login(*session, CKU_CONTEXT_SPECIFIC));
        }
        // Enough for RSA with 16384 bits.
        let mut signature = vec![0; 2048];
        let mut len = ulong(signature.len());
        // Also after a failed login: it ends the operation, for the next one.
        // SAFETY: both buffers have the lengths that are given.
        let code = unsafe {
            (self.functions.sign)(
                *session,
                hash.as_ptr(),
                ulong(hash.len()),
                signature.as_mut_ptr(),
                &mut len,
            )
        };
        login?;
        check("C_Sign", code)?;
        signature.truncate(usize::try_from(len).map_err(io::Error::other)?);
        signature_blob(algorithm, &signature)
    }
}

impl Drop for Pkcs11Keys {
    fn drop(&mut self) {
        let session = *self.session.get_mut().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: the session is not used again. With the last one, the token forgets the login.
        unsafe { (self.functions.close_session)(session) };
    }
}

/// The slot and the flags of the token.
fn find_token(functions: &Functions, wanted: Option<&str>) -> io::Result<(c_ulong, c_ulong)> {
    let mut slots = [0; 64];
    let mut count = 64;
    // SAFETY: the buffer has room for as many as are asked for.
    check("C_GetSlotList", unsafe {
        (functions.get_slot_list)(1, slots.as_mut_ptr(), &mut count)
    })?;
    let mut tokens = Vec::new();
    for &slot in &slots[..usize::try_from(count).unwrap_or(usize::MAX).min(64)] {
        // More than the structure, and aligned for it. The label comes first, the flags after 96 bytes.
        let mut words = [0u64; 64];
        // SAFETY: the buffer is large enough.
        if unsafe { (functions.get_token_info)(slot, words.as_mut_ptr().cast()) } != CKR_OK {
            continue;
        }
        let info: Vec<u8> = words.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let mut flags = [0; size_of::<c_ulong>()];
        flags.copy_from_slice(&info[96..96 + size_of::<c_ulong>()]);
        let flags = c_ulong::from_ne_bytes(flags);
        let label = String::from_utf8_lossy(&info[..32])
            .trim_end_matches([' ', '\0'])
            .to_owned();
        if flags & CKF_TOKEN_INITIALIZED != 0 && wanted.is_none_or(|wanted| wanted == label) {
            tokens.push((slot, flags, label));
        }
    }
    match &tokens[..] {
        [(slot, flags, _)] => Ok((*slot, *flags)),
        [] => Err(io::Error::new(io::ErrorKind::NotFound, "no such PKCS#11 token")),
        several => {
            let labels: Vec<_> = several.iter().map(|(_, _, label)| label.as_str()).collect();
            let message = format!("several PKCS#11 tokens, choose one: {}", labels.join(", "));
            Err(io::Error::new(io::ErrorKind::InvalidInput, message))
        }
    }
}

/// The contents of an `OCTET STRING`, which some libraries leave out around the point.
fn octets(value: &[u8]) -> &[u8] {
    match value {
        [4, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
        [4, 0x81, len, rest @ ..] if usize::from(*len) == rest.len() => rest,
        _ => value,
    }
}

/// Lengths here are far below the limit.
fn ulong(len: usize) -> c_ulong {
    c_ulong::try_from(len).unwrap_or(c_ulong::MAX)
}

fn check(function: &str, code: c_ulong) -> io::Result<()> {
    let reason = match code {
        CKR_OK => return Ok(()),
        0xa0 => "wrong PIN",
        0xa4 => "the PIN is locked",
        0x32 | 0xe0 => "the token was removed",
        _ => "",
    };
    let space = if reason.is_empty() { "" } else { ", " };
    Err(io::Error::other(format!(
        "PKCS#11: {function} failed with {code:#x}{space}{reason}"
    )))
}

type GetFunctionList = unsafe extern "C" fn(*mut *mut u8) -> c_ulong;

#[cfg(windows)]
fn load(library: &Path) -> io::Result<GetFunctionList> {
    use std::os::windows::ffi::OsStrExt as _;

    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW};

    if !library.is_absolute() {
        // The search for it could find another one.
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path of a PKCS#11 library must be absolute",
        ));
    }
    let wide: Vec<u16> = library.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the path ends with a zero. What the library does as it loads is up to the caller, who chose it.
    let module = unsafe { LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the name ends with a zero.
    let function = unsafe { GetProcAddress(module, c"C_GetFunctionList".as_ptr().cast()) };
    let function = function.ok_or_else(io::Error::last_os_error)?;
    // SAFETY: the specification gives the function this type.
    Ok(unsafe { core::mem::transmute::<unsafe extern "system" fn() -> isize, GetFunctionList>(function) })
}

#[cfg(unix)]
fn load(library: &Path) -> io::Result<GetFunctionList> {
    use std::ffi::{CString, c_char, c_int};
    use std::os::unix::ffi::OsStrExt as _;

    unsafe extern "C" {
        fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
    }
    const RTLD_NOW: c_int = 2;

    if !library.is_absolute() {
        // The search for it could find another one.
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path of a PKCS#11 library must be absolute",
        ));
    }
    let name = CString::new(library.as_os_str().as_bytes())?;
    // SAFETY: the path ends with a zero. What the library does as it loads is up to the caller, who chose it.
    let module = unsafe { dlopen(name.as_ptr(), RTLD_NOW) };
    if module.is_null() {
        return Err(io::Error::other(format!("cannot load {}", library.display())));
    }
    // SAFETY: the name ends with a zero, and the library is loaded.
    let function = unsafe { dlsym(module, c"C_GetFunctionList".as_ptr()) };
    if function.is_null() {
        return Err(io::Error::other(format!(
            "{} is not a PKCS#11 library",
            library.display()
        )));
    }
    // SAFETY: the specification gives the function this type.
    Ok(unsafe { core::mem::transmute::<*mut c_void, GetFunctionList>(function) })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "1234";
    const P256: [u8; 10] = [6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];

    /// A library with two tokens, the second with one key whose PIN is needed for each signature. The layout of what it reads
    /// and writes is that of this system.
    #[expect(clippy::multiple_unsafe_ops_per_block, reason = "each reads or writes one thing")]
    mod fake {
        use std::sync::atomic::{AtomicBool, Ordering};

        use super::*;

        static LOGGED_IN: AtomicBool = AtomicBool::new(false);

        extern "C" fn initialize(args: *mut InitializeArgs) -> c_ulong {
            // SAFETY: the caller gives the structure.
            assert_eq!(unsafe { (&raw const (*args).flags).read_unaligned() }, 2);
            0
        }
        extern "C" fn slots(_: u8, slots: *mut c_ulong, count: *mut c_ulong) -> c_ulong {
            // SAFETY: the caller has room for 64.
            unsafe { slots.cast::<[c_ulong; 3]>().write([5, 7, 9]) };
            // SAFETY: as above.
            unsafe { count.write(3) };
            0
        }
        extern "C" fn token(slot: c_ulong, info: *mut c_void) -> c_ulong {
            let mut text = [b' '; 96];
            text[..5].copy_from_slice(if slot == 5 { b"first" } else { b"other" });
            // SAFETY: the caller has room for the structure.
            unsafe { info.cast::<[u8; 96]>().write(text) };
            // The one of the last slot has not been set up.
            let flags = if slot == 9 { 4 } else { 0x40c };
            // SAFETY: as above.
            unsafe { info.byte_add(96).cast::<c_ulong>().write(flags) };
            0
        }
        extern "C" fn open(
            slot: c_ulong,
            flags: c_ulong,
            _: *mut c_void,
            _: *mut c_void,
            session: *mut c_ulong,
        ) -> c_ulong {
            assert_eq!((slot, flags), (7, 4));
            // SAFETY: the caller gives it.
            unsafe { session.write(70) };
            0
        }
        extern "C" fn close(session: c_ulong) -> c_ulong {
            assert_eq!(session, 70);
            0
        }
        extern "C" fn login(_: c_ulong, user: c_ulong, pin: *const u8, len: c_ulong) -> c_ulong {
            // SAFETY: the caller gives the length.
            let pin = unsafe { std::slice::from_raw_parts(pin, usize::try_from(len).unwrap()) };
            if pin != PIN.as_bytes() {
                return 0xa0;
            }
            LOGGED_IN.store(user == CKU_CONTEXT_SPECIFIC, Ordering::SeqCst);
            0
        }
        extern "C" fn attribute(_: c_ulong, object: c_ulong, attribute: *mut Attribute, count: c_ulong) -> c_ulong {
            assert_eq!(count, 1);
            // SAFETY: the caller gives it.
            let asked = unsafe { attribute.read_unaligned() };
            let point = [&[4, 65, 4][..], &[8; 64]].concat();
            let key_type = CKK_EC.to_ne_bytes();
            let value: &[u8] = match (object, asked.kind) {
                (1 | 2, CKA_ID) => &[9],
                (1, CKA_LABEL) => b"key",
                (1, CKA_KEY_TYPE) => &key_type,
                (1, CKA_ALWAYS_AUTHENTICATE | CKA_SIGN) => &[1],
                (1 | 2, CKA_EC_PARAMS) => &P256,
                (2, CKA_EC_POINT) => &point,
                _ => {
                    // SAFETY: as above.
                    unsafe { (&raw mut (*attribute).len).write_unaligned(c_ulong::MAX) };
                    return 0x12;
                }
            };
            if !asked.value.is_null() {
                assert_eq!({ asked.len }, ulong(value.len()));
                // SAFETY: the caller has room for that many.
                unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), asked.value.cast(), value.len()) };
            }
            // SAFETY: as above.
            unsafe { (&raw mut (*attribute).len).write_unaligned(ulong(value.len())) };
            0
        }
        static FOUND: Mutex<Vec<c_ulong>> = Mutex::new(Vec::new());
        extern "C" fn find(_: c_ulong, template: *mut Attribute, count: c_ulong) -> c_ulong {
            // SAFETY: the caller gives at least one.
            let class = unsafe { template.read_unaligned() };
            assert_eq!({ class.kind }, CKA_CLASS);
            // SAFETY: the value of a class is a number.
            let class = unsafe { class.value.cast::<c_ulong>().read_unaligned() };
            if count == 2 {
                // SAFETY: the caller says so.
                let id = unsafe { template.add(1).read_unaligned() };
                assert_eq!({ id.kind }, CKA_ID);
                // SAFETY: the identifier has one byte.
                assert_eq!(unsafe { id.value.cast::<u8>().read() }, 9);
            }
            *FOUND.lock().unwrap() = vec![if class == CKO_PRIVATE_KEY { 1 } else { 2 }];
            0
        }
        extern "C" fn found(_: c_ulong, objects: *mut c_ulong, _: c_ulong, count: *mut c_ulong) -> c_ulong {
            let object = FOUND.lock().unwrap().pop();
            // SAFETY: the caller has room for 16.
            unsafe { objects.write(object.unwrap_or(0)) };
            // SAFETY: the caller gives it.
            unsafe { count.write(object.is_some().into()) };
            0
        }
        extern "C" fn sign_init(_: c_ulong, mechanism: *mut Attribute, key: c_ulong) -> c_ulong {
            // SAFETY: the caller gives it.
            let mechanism = unsafe { (&raw const (*mechanism).kind).read_unaligned() };
            assert_eq!((mechanism, key), (CKM_ECDSA, 1));
            LOGGED_IN.store(false, Ordering::SeqCst);
            0
        }
        extern "C" fn sign(
            _: c_ulong,
            data: *const u8,
            len: c_ulong,
            signature: *mut u8,
            size: *mut c_ulong,
        ) -> c_ulong {
            assert_eq!(len, 32);
            if !LOGGED_IN.load(Ordering::SeqCst) {
                return 0x101;
            }
            // SAFETY: the caller gives the length, and has room for more.
            unsafe { std::ptr::copy_nonoverlapping(data, signature, 32) };
            // SAFETY: as above.
            unsafe { signature.add(32).cast::<[u8; 32]>().write([1; 32]) };
            // SAFETY: as above.
            unsafe { size.write(64) };
            0
        }

        pub(super) fn functions() -> Functions {
            let mut list = vec![0u8; if cfg!(windows) { 2 } else { size_of::<usize>() }];
            let mut table = [0usize; 68];
            for (index, function) in [
                (0, initialize as *const c_void),
                (4, slots as *const c_void),
                (6, token as *const c_void),
                (12, open as *const c_void),
                (13, close as *const c_void),
                (18, login as *const c_void),
                (24, attribute as *const c_void),
                (26, find as *const c_void),
                (27, found as *const c_void),
                (28, close as *const c_void),
                (42, sign_init as *const c_void),
                (43, sign as *const c_void),
            ] {
                table[index] = function.expose_provenance();
            }
            list.extend(table.iter().flat_map(|function| function.to_ne_bytes()));
            // SAFETY: it is laid out as the specification says, and only these functions are used.
            unsafe { Functions::read(list.as_ptr()) }.unwrap()
        }
    }

    #[test]
    fn a_token() {
        let open = |token, pin: Option<&str>| {
            Pkcs11Keys::with_functions(fake::functions(), token, pin.map(|pin| Zeroizing::new(pin.to_owned())))
        };
        let error = |token, pin| open(token, pin).unwrap_err().to_string();
        assert!(error(None, Some(PIN)).ends_with("choose one: first, other"));
        assert!(error(Some("third"), Some(PIN)).contains("no such"));
        assert!(error(Some("other"), None).contains("needs a PIN"));
        assert!(error(Some("other"), Some("1235")).contains("wrong PIN"));

        let keys = open(Some("other"), Some(PIN)).unwrap();
        let identity = keys.identities().unwrap().remove(0);
        assert_eq!(identity.comment, "key");
        assert_eq!(
            identity.public_key,
            ecdsa_blob(&P256, &[&[4][..], &[8; 64]].concat()).unwrap()
        );
        let algorithm = "ecdsa-sha2-nistp256";
        let expected = [hash(algorithm, b"data").unwrap(), vec![1; 32]].concat();
        for _ in 0..2 {
            assert_eq!(
                keys.sign(&identity.public_key, b"data", algorithm).unwrap(),
                signature_blob(algorithm, &expected).unwrap()
            );
        }
    }

    /// With the software token of NSS, whose path is in `IRONSSH_TEST_SOFTOKN`.
    #[cfg(unix)]
    #[test]
    fn a_real_library() {
        use std::ffi::CString;

        type GenerateKeyPair = unsafe extern "C" fn(
            c_ulong,
            *mut Attribute,
            *mut Attribute,
            c_ulong,
            *mut Attribute,
            c_ulong,
            *mut c_ulong,
            *mut c_ulong,
        ) -> c_ulong;
        type SetPin = unsafe extern "C" fn(c_ulong, *const u8, c_ulong) -> c_ulong;
        /// `CK_C_INITIALIZE_ARGS` as NSS has it, with where its files are.
        #[repr(C)]
        struct NssArgs {
            mutex_functions: [*mut c_void; 4],
            flags: c_ulong,
            parameters: *const std::ffi::c_char,
            reserved: *mut c_void,
        }

        let Some(library) = std::env::var_os("IRONSSH_TEST_SOFTOKN") else {
            return;
        };
        let library = Path::new(&library);
        let folder = std::env::temp_dir().join(format!("ironssh-pkcs11-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let parameters = format!(
            "configdir='sql:{}' certPrefix='' keyPrefix='' secmod='' flags= dbTokenDescription='test token'",
            folder.display()
        );
        let parameters = CString::new(parameters).unwrap();
        let mut list = null_mut();
        // SAFETY: as in `open`.
        check("C_GetFunctionList", unsafe { load(library).unwrap()(&mut list) }).unwrap();
        // SAFETY: as above.
        let functions = unsafe { Functions::read(list) }.unwrap();
        let function = |index: usize| {
            // SAFETY: the list has these functions there.
            let function = unsafe { list.add((index + 1) * size_of::<usize>()) };
            // SAFETY: as above.
            unsafe { function.cast::<*const c_void>().read() }
        };
        // SAFETY: the type of `C_InitPIN`.
        let init_pin: SetPin = unsafe { core::mem::transmute(function(10)) };
        // SAFETY: the type of `C_GenerateKeyPair`.
        let generate: GenerateKeyPair = unsafe { core::mem::transmute(function(59)) };
        let mut args = NssArgs {
            mutex_functions: [null_mut(); 4],
            flags: CKF_OS_LOCKING_OK,
            parameters: parameters.as_ptr(),
            reserved: null_mut(),
        };
        // SAFETY: NSS reads this structure.
        check("C_Initialize", unsafe {
            (functions.initialize)((&raw mut args).cast())
        })
        .unwrap();
        let mut slots = [0; 64];
        let mut count = 64;
        // SAFETY: the buffer has this size.
        check("C_GetSlotList", unsafe {
            (functions.get_slot_list)(1, slots.as_mut_ptr(), &mut count)
        })
        .unwrap();
        // The second is that of the files.
        let mut session = 0;
        // SAFETY: a session that can write, 2.
        check("C_OpenSession", unsafe {
            (functions.open_session)(slots[1], 6, null_mut(), null_mut(), &mut session)
        })
        .unwrap();
        // SAFETY: as the officer, 0, whose PIN is empty at first.
        check("C_Login", unsafe { (functions.login)(session, 0, PIN.as_ptr(), 0) }).unwrap();
        // SAFETY: the PIN has this length.
        check("C_InitPIN", unsafe { init_pin(session, PIN.as_ptr(), 4) }).unwrap();
        // SAFETY: it ends the login.
        check("C_CloseSession", unsafe { (functions.close_session)(session) }).unwrap();
        // SAFETY: as above.
        check("C_OpenSession", unsafe {
            (functions.open_session)(slots[1], 6, null_mut(), null_mut(), &mut session)
        })
        .unwrap();
        // SAFETY: as above.
        check("C_Login", unsafe {
            (functions.login)(session, CKU_USER, PIN.as_ptr(), 4)
        })
        .unwrap();
        let p384 = [6u8, 5, 0x2b, 0x81, 4, 0, 0x22];
        let bits: c_ulong = 2048;
        let attribute = |kind, value: &[u8]| Attribute {
            kind,
            value: value.as_ptr().cast_mut().cast(),
            len: ulong(value.len()),
        };
        let bits = bits.to_ne_bytes();
        for (mechanism, id, parameters) in [
            (
                0,
                [1u8],
                vec![attribute(0x121, &bits), attribute(CKA_PUBLIC_EXPONENT, &[1, 0, 1])],
            ),
            (0x1040, [2], vec![attribute(CKA_EC_PARAMS, &P256)]),
            (0x1040, [3], vec![attribute(CKA_EC_PARAMS, &p384)]),
        ] {
            // Kept, private, sensitive, for signatures.
            let mut private: Vec<_> = [1, 2, 0x103, CKA_SIGN].map(|kind| attribute(kind, &[1])).into();
            private.extend([attribute(CKA_ID, &id), attribute(CKA_LABEL, b"a key")]);
            let mut public = parameters;
            public.extend([attribute(1, &[1]), attribute(CKA_ID, &id)]);
            let mut mechanism = attribute(mechanism, &[]);
            mechanism.value = null_mut();
            let mut handles = [0; 2];
            let [public_handle, private_handle] = &mut handles;
            // SAFETY: the templates have these lengths, and what they point to is valid.
            check("C_GenerateKeyPair", unsafe {
                generate(
                    session,
                    &mut mechanism,
                    public.as_mut_ptr(),
                    ulong(public.len()),
                    private.as_mut_ptr(),
                    ulong(private.len()),
                    public_handle,
                    private_handle,
                )
            })
            .unwrap();
        }
        // SAFETY: it ends the login.
        check("C_CloseSession", unsafe { (functions.close_session)(session) }).unwrap();

        let pin = |pin: &str| Some(Zeroizing::new(pin.to_owned()));
        let wrong = Pkcs11Keys::open(library, Some("test token"), pin("0000")).unwrap_err();
        assert!(wrong.to_string().contains("wrong PIN"), "{wrong}");
        let keys = Pkcs11Keys::open(library, Some("test token"), pin(PIN)).unwrap();
        let mut signed = Vec::new();
        for identity in keys.identities().unwrap() {
            assert_eq!(identity.comment, "a key");
            let algorithms: &[&str] = match identity.public_key.len() {
                104 => &["ecdsa-sha2-nistp256"],
                136 => &["ecdsa-sha2-nistp384"],
                _ => &["rsa-sha2-256", "rsa-sha2-512"],
            };
            for algorithm in algorithms {
                let signature = keys.sign(&identity.public_key, b"data", algorithm).unwrap();
                crate::signer::tests::verify(&identity.public_key, algorithm, b"data", &signature);
                signed.push(*algorithm);
            }
        }
        signed.sort_unstable();
        assert_eq!(
            signed,
            [
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "rsa-sha2-256",
                "rsa-sha2-512"
            ]
        );
        std::fs::remove_dir_all(folder).unwrap();
    }
}
