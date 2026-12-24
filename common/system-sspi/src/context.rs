use core::fmt;
use core::ptr;

use windows_sys::Win32::Foundation::{
    SEC_E_OK, SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    CompleteAuthToken, DecryptMessage, DeleteSecurityContext, EncryptMessage, FreeContextBuffer,
    ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_CONFIDENTIALITY, ISC_REQ_DELEGATE, ISC_REQ_INTEGRITY, ISC_REQ_MUTUAL_AUTH,
    ISC_REQ_NO_INTEGRITY, ISC_REQ_REPLAY_DETECT, ISC_REQ_SEQUENCE_DETECT, ISC_REQ_USE_DCE_STYLE,
    ISC_RET_CONFIDENTIALITY, ISC_RET_DELEGATE, ISC_RET_INTEGRITY, ISC_RET_MUTUAL_AUTH, InitializeSecurityContextW,
    MakeSignature, QueryContextAttributesW, SECBUFFER_DATA, SECBUFFER_STREAM, SECBUFFER_TOKEN, SECPKG_ATTR,
    SECPKG_ATTR_NEGOTIATION_INFO, SECPKG_ATTR_SESSION_KEY, SECPKG_ATTR_SIZES, SECQOP_WRAP_NO_ENCRYPT,
    SECURITY_NATIVE_DREP, SecPkgContext_NegotiationInfoW, SecPkgContext_SessionKey, SecPkgContext_Sizes,
    VerifySignature,
};
use windows_sys::Win32::Security::Credentials::SecHandle;

use crate::buffer::{Allocated, Input, describe, empty, raw, raw_buffers, to_usize};
use crate::credentials::{SharedCredentials, wide};
use crate::{Buffer, Error, Identity, KdcProxy, Lengths, Package};

/// What the messages after the login need.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Protection {
    /// Nothing, as over TLS. NTLM signs unless it is told not to, which Active Directory refuses on a TLS connection.
    None,
    /// Signatures.
    Integrity,
    /// Signatures and encryption, in order and without replays.
    #[default]
    IntegrityAndPrivacy,
}

/// What the protocol asks of a context.
#[derive(Debug, Clone, Default)]
pub struct Options {
    protection: Protection,
    dce_style: bool,
    delegate: bool,
    channel_bindings: Option<Vec<u8>>,
    kdc_proxy: Option<KdcProxy>,
}

impl Options {
    pub fn new(protection: Protection) -> Self {
        Self {
            protection,
            ..Self::default()
        }
    }

    /// The three legs of RPC: the client answers the server's last token too.
    #[must_use]
    pub fn with_dce_style(mut self, dce_style: bool) -> Self {
        self.dce_style = dce_style;
        self
    }

    /// Lets the server act as the user on other machines, if the domain allows it: see [`Attributes::delegation`].
    #[must_use]
    pub fn with_delegation(mut self, delegate: bool) -> Self {
        self.delegate = delegate;
        self
    }

    /// Binds the login to its connection: a whole `SEC_CHANNEL_BINDINGS`, given to every step.
    #[must_use]
    pub fn with_channel_bindings(mut self, channel_bindings: Option<Vec<u8>>) -> Self {
        self.channel_bindings = channel_bindings;
        self
    }

    /// Gets the Kerberos tickets through a KDC proxy, instead of from the KDC that Windows finds. NTLM needs neither.
    ///
    /// Not for a user of a logon that only counts on the network, such as that of `runas /netonly`: Kerberos fails then, and
    /// Negotiate takes NTLM, as it does when the proxy does not answer.
    #[must_use]
    pub fn with_kdc_proxy(mut self, kdc_proxy: Option<KdcProxy>) -> Self {
        self.kdc_proxy = kdc_proxy;
        self
    }

    fn requirements(&self) -> u32 {
        let mut flags = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MUTUAL_AUTH;
        flags |= match self.protection {
            Protection::None => ISC_REQ_NO_INTEGRITY,
            Protection::Integrity => ISC_REQ_INTEGRITY,
            Protection::IntegrityAndPrivacy => {
                ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT
            }
        };
        if self.dce_style {
            flags |= ISC_REQ_USE_DCE_STYLE;
        }
        if self.delegate {
            flags |= ISC_REQ_DELEGATE;
        }
        flags
    }

    /// Fails a login that completed without what was asked for.
    fn check_granted(&self, granted: u32, is_ntlm: bool) -> Result<(), Error> {
        let missing = self.requirements() & !granted;
        for (flag, name) in [
            (ISC_REQ_INTEGRITY, "signing"),
            (ISC_REQ_CONFIDENTIALITY, "encryption"),
            (ISC_REQ_REPLAY_DETECT, "replay detection"),
            (ISC_REQ_SEQUENCE_DETECT, "message order"),
        ] {
            if missing & flag != 0 {
                return Err(Error::NotGranted(name));
            }
        }
        if missing & ISC_REQ_MUTUAL_AUTH != 0 && !is_ntlm {
            return Err(Error::NotGranted("the server's proof of its identity"));
        }
        Ok(())
    }
}

/// What a step gives.
#[derive(Clone, PartialEq, Eq)]
pub struct Step {
    /// For the server; may be empty.
    pub token: Vec<u8>,
    /// The client is done. The server may still have to accept the token.
    pub complete: bool,
}

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Step")
            .field("token_len", &self.token.len())
            .field("complete", &self.complete)
            .finish()
    }
}

/// What Windows granted. A login that asked for more fails with [`Error::NotGranted`], except for the delegation, which is the
/// domain's to give, and the server's proof with NTLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Attributes {
    /// The server proved who it is. NTLM never does.
    pub mutual_authentication: bool,
    pub integrity: bool,
    pub privacy: bool,
    pub delegation: bool,
}

/// The sizes of what protection adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sizes {
    /// The longest token of [`Context::sign`].
    pub signature: usize,
    /// The longest token of [`Context::encrypt`].
    pub security_trailer: usize,
    /// The longest padding of [`Context::encrypt`].
    pub block: usize,
}

/// A client security context: a login, then the protection of messages.
pub struct Context {
    /// Dropped after the context.
    credentials: SharedCredentials,
    package: Package,
    handle: Option<SecHandle>,
    target: Vec<u16>,
    options: Options,
    attributes: Attributes,
    is_complete: bool,
    /// What Windows is made not to grant.
    #[cfg(test)]
    withheld: u32,
    /// Every message that is decrypted counts as signed only: only Kerberos makes such ones, and it needs a domain.
    #[cfg(test)]
    is_signed_only: bool,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context")
            .field("package", &self.package)
            .field("is_complete", &self.is_complete)
            .field("attributes", &self.attributes)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// A login to `target_name`, the service principal name of the server (`ldap/server.example.com`).
    ///
    /// May block: with an account, it may wait for a running [`step`](Self::step) of another login of that account.
    pub fn new(identity: Identity<'_>, package: Package, target_name: &str, options: Options) -> Result<Self, Error> {
        Ok(Self {
            credentials: SharedCredentials::acquire(identity, package, options.kdc_proxy.as_ref())?,
            package,
            handle: None,
            target: wide(target_name),
            options,
            attributes: Attributes::default(),
            is_complete: false,
            #[cfg(test)]
            withheld: 0,
            #[cfg(test)]
            is_signed_only: false,
        })
    }

    /// Gives [`Options::with_channel_bindings`] later, before the first step.
    pub fn set_channel_bindings(&mut self, channel_bindings: Option<Vec<u8>>) {
        self.options.channel_bindings = channel_bindings;
    }

    /// Runs one step with the token of the server, none for the first. Blocks, with NTLM too: Windows may ask a domain
    /// controller, and the logins of one account wait for one another.
    ///
    /// The last step fails, without a token for the server, if Windows did not grant what the [`Options`] ask for.
    pub fn step(&mut self, server_token: Option<&[u8]>) -> Result<Step, Error> {
        self.is_complete = false;
        let step = self.run_step(server_token);
        if step.is_err() {
            // The credentials may be what failed, and then every login with them would: no status tells for certain.
            self.credentials.stop_sharing();
        }
        step
    }

    fn run_step(&mut self, server_token: Option<&[u8]>) -> Result<Step, Error> {
        let mut input = Input::new(server_token, self.options.channel_bindings.as_deref());
        let mut input_buffers = input.raw()?;
        let input = describe(&mut input_buffers)?;
        let mut output = Allocated(empty(SECBUFFER_TOKEN));
        let output_desc = &mut describe(core::slice::from_mut(&mut output.0))?;

        let mut new_handle = self.handle.unwrap_or_default();
        let mut attributes = 0u32;
        let mut expiry = 0i64;
        let first_step = self.handle.is_none().then(|| self.credentials.first_step());
        // SAFETY: the handles come from earlier SSPI calls, `target` is NUL-terminated, the input buffers point
        // to vectors alive for the call, and SSPI allocates the output token (ISC_REQ_ALLOCATE_MEMORY).
        let status = unsafe {
            InitializeSecurityContextW(
                self.credentials.handle(),
                self.handle.as_ref().map_or(ptr::null(), ptr::from_ref),
                self.target.as_ptr(),
                self.options.requirements(),
                0,
                SECURITY_NATIVE_DREP,
                if input_buffers.is_empty() { ptr::null() } else { &input },
                0,
                &mut new_handle,
                output_desc,
                &mut attributes,
                &mut expiry,
            )
        };
        drop(first_step);
        if status < 0 {
            tracing::debug!(
                status = format_args!("0x{status:08X}"),
                package = ?self.package,
                first_step = self.handle.is_none(),
                server_token_len = server_token.map(<[u8]>::len),
                "InitializeSecurityContextW failed"
            );
            return Err(Error::Windows {
                function: "InitializeSecurityContextW",
                status,
            });
        }
        self.handle = Some(new_handle);

        if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            // SAFETY: the context was just initialized and the description still covers the token that SSPI allocated.
            let completed = unsafe { CompleteAuthToken(&new_handle, output_desc) };
            check("CompleteAuthToken", completed)?;
        }
        let complete = match status {
            SEC_E_OK | SEC_I_COMPLETE_NEEDED => true,
            SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => false,
            other => return Err(Error::UnexpectedStatus(other)),
        };
        #[cfg(test)]
        let attributes = attributes & !self.withheld;
        // NTLM cannot prove who the server is, whatever Windows reports. Another package that Negotiate chose has to, also an
        // unknown one.
        let is_ntlm = complete && matches!(self.chosen(new_handle), Ok(Package::Ntlm));
        if complete {
            self.options.check_granted(attributes, is_ntlm)?;
        }
        self.attributes = Attributes {
            mutual_authentication: attributes & ISC_RET_MUTUAL_AUTH != 0 && !is_ntlm,
            integrity: attributes & ISC_RET_INTEGRITY != 0,
            privacy: attributes & ISC_RET_CONFIDENTIALITY != 0,
            delegation: attributes & ISC_RET_DELEGATE != 0,
        };
        self.is_complete = complete;
        Ok(Step {
            token: output.to_vec(),
            complete,
        })
    }

    /// What the last step granted: final once the login is complete.
    pub fn attributes(&self) -> Attributes {
        self.attributes
    }

    /// The package that protects the messages: what Negotiate chose, or the one that was asked for.
    pub fn package(&self) -> Result<Package, Error> {
        let handle = self.established()?;
        self.chosen(handle)
    }

    fn chosen(&self, handle: SecHandle) -> Result<Package, Error> {
        if self.package != Package::Negotiate {
            return Ok(self.package);
        }
        let mut info = SecPkgContext_NegotiationInfoW {
            PackageInfo: ptr::null_mut(),
            NegotiationState: 0,
        };
        // SAFETY: `info` is the structure of this attribute.
        unsafe { query(handle, SECPKG_ATTR_NEGOTIATION_INFO, &mut info) }?;
        if info.PackageInfo.is_null() {
            return Err(Error::UnknownPackage(String::new()));
        }
        // SAFETY: SSPI returned a valid structure, freed below.
        let name = unsafe { (*info.PackageInfo).Name };
        // SAFETY: the name is a string of that structure, or null.
        let name = unsafe { read_name(name) };
        // SAFETY: SSPI allocated the structure, which is freed once.
        let _ = unsafe { FreeContextBuffer(info.PackageInfo.cast()) };
        if name.eq_ignore_ascii_case("NTLM") {
            Ok(Package::Ntlm)
        } else if name.eq_ignore_ascii_case("Kerberos") {
            Ok(Package::Kerberos)
        } else {
            Err(Error::UnknownPackage(name))
        }
    }

    /// The key that both sides share. For the caller to wipe.
    pub fn session_key(&self) -> Result<Vec<u8>, Error> {
        let handle = self.established()?;
        let mut key = SecPkgContext_SessionKey {
            SessionKeyLength: 0,
            SessionKey: ptr::null_mut(),
        };
        // SAFETY: `key` is the structure of this attribute.
        unsafe { query(handle, SECPKG_ATTR_SESSION_KEY, &mut key) }?;
        if key.SessionKey.is_null() {
            return Ok(Vec::new());
        }
        let len = to_usize(key.SessionKeyLength);
        // SAFETY: SSPI allocated that many bytes, which nobody else has.
        let shared = unsafe { core::slice::from_raw_parts_mut(key.SessionKey, len) };
        let bytes = shared.to_vec();
        shared.fill(0);
        core::hint::black_box(&*shared);
        // SAFETY: SSPI allocated the key, which is freed once and not used after that.
        let _ = unsafe { FreeContextBuffer(key.SessionKey.cast()) };
        Ok(bytes)
    }

    /// The sizes to leave room for.
    pub fn sizes(&self) -> Result<Sizes, Error> {
        let handle = self.established()?;
        let mut sizes = SecPkgContext_Sizes {
            cbMaxToken: 0,
            cbMaxSignature: 0,
            cbBlockSize: 0,
            cbSecurityTrailer: 0,
        };
        // SAFETY: `sizes` is the structure of this attribute.
        unsafe { query(handle, SECPKG_ATTR_SIZES, &mut sizes) }?;
        Ok(Sizes {
            signature: to_usize(sizes.cbMaxSignature),
            security_trailer: to_usize(sizes.cbSecurityTrailer),
            block: to_usize(sizes.cbBlockSize),
        })
    }

    /// Signs the buffers into their [`Buffer::Token`] (`MakeSignature`).
    pub fn sign(&mut self, buffers: &mut [Buffer<'_>]) -> Result<Lengths, Error> {
        let handle = self.established()?;
        let mut buffers = raw_buffers(buffers)?;
        let message = describe(&mut buffers)?;
        // SAFETY: the context is valid, and the buffers are those borrowed, of the lengths given.
        let status = unsafe { MakeSignature(&handle, 0, &message, 0) };
        check("MakeSignature", status)?;
        Ok(Lengths::of(&buffers))
    }

    /// Verifies what [`sign`](Self::sign) of the server did (`VerifySignature`).
    pub fn verify(&mut self, buffers: &mut [Buffer<'_>]) -> Result<(), Error> {
        let handle = self.established()?;
        let mut buffers = raw_buffers(buffers)?;
        let message = describe(&mut buffers)?;
        let mut qop = 0u32;
        // SAFETY: the context is valid, and the buffers are those borrowed, of the lengths given.
        let status = unsafe { VerifySignature(&handle, &message, 0, &mut qop) };
        check("VerifySignature", status)
    }

    /// Signs the buffers into their [`Buffer::Token`], and encrypts [`Buffer::Data`] in place (`EncryptMessage`).
    pub fn encrypt(&mut self, buffers: &mut [Buffer<'_>]) -> Result<Lengths, Error> {
        let handle = self.established()?;
        let mut buffers = raw_buffers(buffers)?;
        let message = describe(&mut buffers)?;
        // SAFETY: the context is valid, and the buffers are those borrowed, of the lengths given: SSPI encrypts in
        // place, and only shortens the lengths.
        let status = unsafe { EncryptMessage(&handle, 0, &message, 0) };
        check("EncryptMessage", status)?;
        Ok(Lengths::of(&buffers))
    }

    /// Verifies and decrypts what [`encrypt`](Self::encrypt) of the server did, in place (`DecryptMessage`). A message that is
    /// only signed fails with [`Error::NotEncrypted`] after [`Protection::IntegrityAndPrivacy`].
    pub fn decrypt(&mut self, buffers: &mut [Buffer<'_>]) -> Result<(), Error> {
        let handle = self.established()?;
        let mut buffers = raw_buffers(buffers)?;
        let message = describe(&mut buffers)?;
        let mut qop = 0u32;
        // SAFETY: the context is valid, and the buffers are those borrowed, of the lengths given.
        let status = unsafe { DecryptMessage(&handle, &message, 0, &mut qop) };
        check("DecryptMessage", status)?;
        self.check_encrypted(qop)
    }

    /// Signs and encrypts `plaintext` into one token: the signature, the data and the padding.
    pub fn wrap(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let sizes = self.sizes()?;
        let mut token = vec![0u8; sizes.security_trailer];
        let mut data = plaintext.to_vec();
        let mut padding = vec![0u8; sizes.block];
        let lengths = self.encrypt(&mut [
            Buffer::Token(&mut token),
            Buffer::Data(&mut data),
            Buffer::Padding(&mut padding),
        ])?;
        token.truncate(lengths.token);
        token.append(&mut data);
        token.extend_from_slice(padding.get(..lengths.padding).unwrap_or(&padding));
        Ok(token)
    }

    /// Verifies and decrypts what [`wrap`](Self::wrap) of the server did. A message that is only signed fails with
    /// [`Error::NotEncrypted`] after [`Protection::IntegrityAndPrivacy`].
    pub fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>, Error> {
        let (data, qop) = self.unwrap_any(token)?;
        self.check_encrypted(qop)?;
        Ok(data)
    }

    /// The same as [`unwrap`](Self::unwrap) for a message that the protocol does not encrypt, as the offer of the security
    /// layers of SASL's `GSSAPI` (RFC 4752): it may be only signed.
    pub fn unwrap_signed(&mut self, token: &[u8]) -> Result<Vec<u8>, Error> {
        self.unwrap_any(token).map(|(data, _)| data)
    }

    fn unwrap_any(&mut self, token: &[u8]) -> Result<(Vec<u8>, u32), Error> {
        let handle = self.established()?;
        let mut stream = token.to_vec();
        let mut buffers = [raw(SECBUFFER_STREAM, &mut stream)?, empty(SECBUFFER_DATA)];
        let message = describe(&mut buffers)?;
        let mut qop = 0u32;
        // SAFETY: the stream buffer points to a vector alive for the call; SSPI decrypts in place and points the
        // data buffer into it.
        let status = unsafe { DecryptMessage(&handle, &message, 0, &mut qop) };
        check("DecryptMessage", status)?;
        let [_, data] = buffers;
        if data.pvBuffer.is_null() {
            return Ok((Vec::new(), qop));
        }
        let start = data.pvBuffer.addr().wrapping_sub(stream.as_ptr().addr());
        stream
            .get(start..start.saturating_add(to_usize(data.cbBuffer)))
            .map(|data| (data.to_vec(), qop))
            .ok_or(Error::TooLarge)
    }

    fn check_encrypted(&self, qop: u32) -> Result<(), Error> {
        #[cfg(test)]
        let qop = if self.is_signed_only {
            SECQOP_WRAP_NO_ENCRYPT
        } else {
            qop
        };
        if qop == SECQOP_WRAP_NO_ENCRYPT && self.options.protection == Protection::IntegrityAndPrivacy {
            return Err(Error::NotEncrypted);
        }
        Ok(())
    }

    fn established(&self) -> Result<SecHandle, Error> {
        self.handle.filter(|_| self.is_complete).ok_or(Error::NotEstablished)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            // SAFETY: the context handle came from InitializeSecurityContextW and is deleted once.
            let _ = unsafe { DeleteSecurityContext(&handle) };
        }
    }
}

/// Reads an attribute of a context.
///
/// # Safety
///
/// `T` is the structure of `attribute`.
unsafe fn query<T>(handle: SecHandle, attribute: SECPKG_ATTR, value: &mut T) -> Result<(), Error> {
    // SAFETY: the context is valid, and the caller gives the structure that this attribute fills.
    let status = unsafe { QueryContextAttributesW(&handle, attribute, ptr::from_mut(value).cast()) };
    check("QueryContextAttributesW", status)
}

/// # Safety
///
/// `next` is null, or a NUL-terminated string.
unsafe fn read_name(mut next: *const u16) -> String {
    let mut name = Vec::new();
    while !next.is_null() {
        // SAFETY: inside the string, up to its NUL.
        let unit = unsafe { *next };
        if unit == 0 {
            break;
        }
        name.push(unit);
        // SAFETY: the string goes on at least to its NUL.
        next = unsafe { next.add(1) };
    }
    String::from_utf16_lossy(&name)
}

pub(crate) fn check(function: &'static str, status: i32) -> Result<(), Error> {
    if status == SEC_E_OK {
        Ok(())
    } else {
        Err(Error::Windows { function, status })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use windows_sys::Win32::Security::Authentication::Identity::{ISC_RET_REPLAY_DETECT, ISC_RET_SEQUENCE_DETECT};

    use super::*;
    use crate::server::Server;

    /// A CHALLENGE_MESSAGE ([MS-NLMP] 2.2.1.2) of the server `S`, which does everything.
    fn challenge() -> Vec<u8> {
        // The names of its domain and of itself, and the end of the list.
        const INFO: &[u8] = b"\x02\0\x02\0S\0\x01\0\x02\0S\0\0\0\0\0";
        let mut message = b"NTLMSSP\0\x02\0\0\0".to_vec();
        message.extend_from_slice(&[2, 0, 2, 0, 56, 0, 0, 0]);
        message.extend_from_slice(&0xE28A_8235u32.to_le_bytes());
        message.extend_from_slice(b"\x01\x02\x03\x04\x05\x06\x07\x08");
        message.extend_from_slice(&[0; 8]);
        message.extend_from_slice(&[16, 0, 16, 0, 58, 0, 0, 0]);
        message.extend_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]);
        message.extend_from_slice(b"S\0");
        message.extend_from_slice(INFO);
        message
    }

    /// The end of an NTLM login to which Windows does not grant the flags of `withheld`.
    fn log_in(protection: Protection, withheld: u32, package: Package) -> (Context, Result<Step, Error>) {
        let identity = Identity::account("nobody-of-this-machine", Some("."), "not a password");
        let mut client = Context::new(identity, Package::Ntlm, "host/localhost", Options::new(protection)).unwrap();
        client.withheld = withheld;
        assert!(!client.step(None).unwrap().complete);
        client.package = package;
        let step = client.step(Some(&challenge()));
        (client, step)
    }

    #[test]
    fn a_login_without_what_was_asked_for_fails() {
        const PROOF: &str = "the server's proof of its identity";
        let (all, integrity, none) = (Protection::IntegrityAndPrivacy, Protection::Integrity, Protection::None);
        for (protection, withheld, package, expected) in [
            (all, 0, Package::Ntlm, None),
            (all, ISC_RET_INTEGRITY, Package::Ntlm, Some("signing")),
            (all, ISC_RET_CONFIDENTIALITY, Package::Ntlm, Some("encryption")),
            (all, ISC_RET_REPLAY_DETECT, Package::Ntlm, Some("replay detection")),
            (all, ISC_RET_SEQUENCE_DETECT, Package::Ntlm, Some("message order")),
            (all, ISC_RET_MUTUAL_AUTH, Package::Ntlm, None),
            (all, ISC_RET_MUTUAL_AUTH, Package::Kerberos, Some(PROOF)),
            (integrity, ISC_RET_INTEGRITY, Package::Ntlm, Some("signing")),
            (integrity, ISC_RET_CONFIDENTIALITY, Package::Ntlm, None),
            (integrity, ISC_RET_MUTUAL_AUTH, Package::Kerberos, Some(PROOF)),
            (none, !0, Package::Ntlm, None),
            (none, !0, Package::Kerberos, Some(PROOF)),
        ] {
            let case = format!("{protection:?}, {withheld:#x}, {package:?}");
            let (client, step) = log_in(protection, withheld, package);
            match expected {
                None => assert!(step.unwrap().complete, "{case}"),
                Some(missing) => {
                    assert_eq!(step.unwrap_err(), Error::NotGranted(missing), "{case}");
                    assert_eq!(client.session_key().unwrap_err(), Error::NotEstablished, "{case}");
                }
            }
        }
    }

    /// Others in the process can break a handle for as long as it is open, which a context of a long connection may keep it.
    #[test]
    fn a_failed_step_ends_the_sharing_of_the_credentials() {
        let start = || {
            let identity = Identity::account("nobody-with-a-handle", Some("."), "not a password");
            let mut client = Context::new(identity, Package::Ntlm, "host/localhost", Options::default()).unwrap();
            client.step(None).unwrap();
            client
        };
        // Windows gives the same handle for the same credentials, unless it is broken: compare ours.
        let share = |a: &Context, b: &Context| Arc::ptr_eq(&a.credentials.handle, &b.credentials.handle);
        // Cut, and of another type than a challenge: no policy lets Windows accept these.
        let mut other = challenge();
        other[8] = 3;
        for bad in [&challenge()[..8], &other] {
            let open = start();
            let mut failed = start();
            assert!(share(&failed, &open));
            failed.step(Some(bad)).unwrap_err();

            let mut next = start();
            assert!(!share(&next, &open));
            // Neither the end of those with the old handle nor a second failure takes anything from the next ones.
            failed.step(Some(bad)).unwrap_err();
            drop(failed);
            drop(open);
            assert!(share(&start(), &next));
            assert!(next.step(Some(&challenge())).unwrap().complete);
        }
    }

    /// The server encrypts here, and Windows is made to say that it did not.
    #[test]
    fn signed_only_is_not_taken_for_encrypted() {
        let options = Options::new(Protection::IntegrityAndPrivacy);
        let mut client = Context::new(Identity::CurrentUser, Package::Ntlm, "host/localhost", options).unwrap();
        let mut server = Server::new("NTLM", false);
        let (challenge, _) = server.accept(&client.step(None).unwrap().token).unwrap();
        assert!(server.accept(&client.step(Some(&challenge)).unwrap().token).unwrap().1);
        let trailer = client.sizes().unwrap().security_trailer;
        let send = || {
            let (mut data, mut token) = (b"a message".to_vec(), vec![0; trailer]);
            server.send(&mut [], &mut data, &mut token, true);
            (token, data)
        };

        let whole = |(token, data): (Vec<u8>, Vec<u8>)| [token, data].concat();
        for protection in [Protection::IntegrityAndPrivacy, Protection::Integrity] {
            client.options.protection = protection;
            for is_signed_only in [false, true] {
                client.is_signed_only = is_signed_only;
                let is_refused = is_signed_only && protection == Protection::IntegrityAndPrivacy;
                let expected = |data: &[u8]| {
                    if is_refused {
                        Err(Error::NotEncrypted)
                    } else {
                        Ok(data.to_vec())
                    }
                };

                let (mut token, mut data) = send();
                let decrypted = client.decrypt(&mut [Buffer::Data(&mut data), Buffer::Token(&mut token)]);
                assert_eq!(decrypted.map(|()| data), expected(b"a message"));
                assert_eq!(client.unwrap(&whole(send())), expected(b"a message"));
                assert_eq!(client.unwrap_signed(&whole(send())).unwrap(), b"a message");
            }
        }
    }
}
