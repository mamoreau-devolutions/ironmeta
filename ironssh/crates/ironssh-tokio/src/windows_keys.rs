//! Keys of the certificates in the store of the user, which is also where Windows puts those of a smart card.
#![expect(unsafe_code, reason = "certificates and keys of Windows")]

use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};

use ironssh_connector::Zeroizing;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, CERT_CONTEXT, CERT_KEY_PROV_INFO_PROP_ID,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_SHA1_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
    CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER, CRYPT_ACQUIRE_CACHE_FLAG,
    CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CertCloseStore, CertDuplicateCertificateContext, CertEnumCertificatesInStore,
    CertFreeCertificateContext, CertGetCertificateContextProperty, CertGetNameStringW, CertOpenStore,
    CryptAcquireCertificatePrivateKey, NCRYPT_KEY_HANDLE, NCRYPT_PIN_PROPERTY, NCryptSetProperty, NCryptSignHash,
};

use crate::signer::{ecdsa_blob, hash, rsa_blob, signature_blob};
use crate::{AgentIdentity, Signer};

const RSA: &[u8] = b"1.2.840.113549.1.1.1";
const EC: &[u8] = b"1.2.840.10045.2.1";

struct Certificate(*const CERT_CONTEXT);

// SAFETY: a context does not change, its count of references is safe on all threads, and the pointer is only read.
unsafe impl Send for Certificate {}
// SAFETY: as above.
unsafe impl Sync for Certificate {}

impl Drop for Certificate {
    fn drop(&mut self) {
        // SAFETY: this value owns one reference.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

/// The RSA and ECDSA keys of the user's certificates, for [`Agent::from_signer`](crate::Agent::from_signer). The server gets the
/// plain public key, not the certificate.
pub struct WindowsKeys {
    keys: Vec<(AgentIdentity, Certificate)>,
    pin: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for WindowsKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WindowsKeys")
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl WindowsKeys {
    /// Those of the personal store of the current user, or only the one with this SHA-1 `thumbprint`: a server allows few
    /// attempts. Windows asks for a PIN when a key needs one.
    pub fn open(thumbprint: Option<[u8; 20]>) -> io::Result<Self> {
        let name: Vec<u16> = "MY\0".encode_utf16().collect();
        let flags = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG;
        // SAFETY: this kind of store takes a name, which ends with a zero.
        let store = unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, name.as_ptr().cast()) };
        if store.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut certificates = Vec::new();
        let mut current = null_mut();
        loop {
            // SAFETY: it releases the context that it gave before.
            current = unsafe { CertEnumCertificatesInStore(store, current) };
            if current.is_null() {
                break;
            }
            // SAFETY: the context is valid, and the copy is one more reference to it.
            let certificate = Certificate(unsafe { CertDuplicateCertificateContext(current) });
            let is_wanted = thumbprint.is_none_or(|wanted| {
                certificate
                    .property(CERT_SHA1_HASH_PROP_ID)
                    .is_some_and(|found| found == wanted)
            });
            if is_wanted && certificate.property(CERT_KEY_PROV_INFO_PROP_ID).is_some() {
                certificates.push(certificate);
            }
        }
        // SAFETY: the certificates that are left keep what they need.
        unsafe { CertCloseStore(store, 0) };
        Ok(Self::new(certificates))
    }

    /// The PIN of the smart card, so that Windows does not ask. Use it with the thumbprint of a certificate only: another card
    /// would get it too.
    #[must_use]
    pub fn with_pin(mut self, pin: Zeroizing<String>) -> Self {
        self.pin = Some(pin);
        self
    }

    fn new(certificates: Vec<Certificate>) -> Self {
        let keys = certificates.into_iter().filter_map(|certificate| {
            let identity = AgentIdentity {
                public_key: certificate.public_key().ok()?,
                comment: certificate.name(),
            };
            Some((identity, certificate))
        });
        Self {
            keys: keys.collect(),
            pin: None,
        }
    }
}

impl Signer for WindowsKeys {
    fn identities(&self) -> io::Result<Vec<AgentIdentity>> {
        Ok(self.keys.iter().map(|(identity, _)| identity.clone()).collect())
    }

    fn sign(&self, public_key: &[u8], data: &[u8], algorithm: &str) -> io::Result<Vec<u8>> {
        let (_, certificate) = self
            .keys
            .iter()
            .find(|(identity, _)| identity.public_key == public_key)
            .ok_or(io::ErrorKind::NotFound)?;
        let hash = hash(algorithm, data)?;
        let key = certificate.private_key()?;
        if let Some(pin) = &self.pin {
            let pin = Zeroizing::new(
                pin.encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<u8>>(),
            );
            // SAFETY: the name ends with a zero, and the value has the length that is given.
            let status = unsafe { NCryptSetProperty(key, NCRYPT_PIN_PROPERTY, pin.as_ptr(), length(&pin)?, 0) };
            check(status)?;
        }
        let name: Vec<u16> = if hash.len() == 64 { "SHA512\0" } else { "SHA256\0" }
            .encode_utf16()
            .collect();
        let padding = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: name.as_ptr(),
        };
        let (padding, flags): (*const c_void, _) = if algorithm.starts_with("rsa-") {
            ((&raw const padding).cast(), BCRYPT_PAD_PKCS1)
        } else {
            (null(), 0)
        };
        // Enough for RSA with 16384 bits.
        let mut signature = vec![0; 2048];
        let mut len = 0;
        // SAFETY: the buffers have the lengths that are given, and the padding is the one of the flag.
        check(unsafe {
            NCryptSignHash(
                key,
                padding,
                hash.as_ptr(),
                length(&hash)?,
                signature.as_mut_ptr(),
                length(&signature)?,
                &mut len,
                flags,
            )
        })?;
        signature.truncate(usize::try_from(len).map_err(io::Error::other)?);
        signature_blob(algorithm, &signature)
    }
}

impl Certificate {
    fn property(&self, id: u32) -> Option<Vec<u8>> {
        let mut len = 0;
        // SAFETY: without a buffer, it writes the length.
        if unsafe { CertGetCertificateContextProperty(self.0, id, null_mut(), &mut len) } == 0 {
            return None;
        }
        // As words, because some properties are structures.
        let mut value = vec![0u64; usize::try_from(len).ok()?.div_ceil(8)];
        // SAFETY: the buffer has at least the length that is given.
        if unsafe { CertGetCertificateContextProperty(self.0, id, value.as_mut_ptr().cast(), &mut len) } == 0 {
            return None;
        }
        let mut value: Vec<u8> = value.into_iter().flat_map(u64::to_ne_bytes).collect();
        value.truncate(usize::try_from(len).ok()?);
        Some(value)
    }

    fn name(&self) -> String {
        let mut name = [0; 256];
        // SAFETY: the buffer has room for as many characters as are given.
        let len =
            unsafe { CertGetNameStringW(self.0, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), name.as_mut_ptr(), 256) };
        // With the zero at its end.
        let len = usize::try_from(len).unwrap_or(0).saturating_sub(1).min(name.len());
        String::from_utf16_lossy(&name[..len])
    }

    fn public_key(&self) -> io::Result<Vec<u8>> {
        // SAFETY: the context is valid as long as this value.
        let certificate = unsafe { (*self.0).pCertInfo };
        // SAFETY: what the context points to is too.
        let info = unsafe { &(*certificate).SubjectPublicKeyInfo };
        // SAFETY: as above; the identifier is a string that ends with a zero.
        let algorithm = unsafe { std::ffi::CStr::from_ptr(info.Algorithm.pszObjId.cast()) };
        // SAFETY: as above, for both.
        let key = unsafe { slice(info.PublicKey.pbData, info.PublicKey.cbData) };
        // SAFETY: as above.
        let parameters = unsafe { slice(info.Algorithm.Parameters.pbData, info.Algorithm.Parameters.cbData) };
        match algorithm.to_bytes() {
            RSA => {
                let (sequence, _) = der(0x30, key)?;
                let (modulus, rest) = der(2, sequence)?;
                let (exponent, _) = der(2, rest)?;
                rsa_blob(exponent, modulus)
            }
            EC => ecdsa_blob(parameters, key),
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    /// The certificate keeps the handle, and with it the PIN: use it no longer than this value.
    fn private_key(&self) -> io::Result<NCRYPT_KEY_HANDLE> {
        let (mut key, mut spec, mut must_free) = (0, 0, 0);
        let flags = CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_CACHE_FLAG;
        // SAFETY: the results are written, and there is no window.
        let is_ok =
            unsafe { CryptAcquireCertificatePrivateKey(self.0, flags, null(), &mut key, &mut spec, &mut must_free) };
        if is_ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(key)
    }
}

/// # Safety
///
/// `data` must point to `len` bytes that live as long as the result, or `len` be zero.
unsafe fn slice<'a>(data: *const u8, len: u32) -> &'a [u8] {
    match usize::try_from(len) {
        // SAFETY: as the caller says.
        Ok(len) if len > 0 && !data.is_null() => unsafe { std::slice::from_raw_parts(data, len) },
        _ => &[],
    }
}

/// The contents of the element with this tag at the start, and what follows it.
fn der(tag: u8, src: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "the public key of the certificate");
    let (&[found, first], mut rest) = src.split_first_chunk::<2>().ok_or_else(invalid)?;
    let mut len = usize::from(first);
    if len >= 0x80 {
        let count = len - 0x80;
        if !(1..=3).contains(&count) || rest.len() < count {
            return Err(invalid());
        }
        len = rest[..count].iter().fold(0, |len, &byte| len << 8 | usize::from(byte));
        rest = &rest[count..];
    }
    if found != tag || rest.len() < len {
        return Err(invalid());
    }
    Ok(rest.split_at(len))
}

fn length(data: &[u8]) -> io::Result<u32> {
    u32::try_from(data.len()).map_err(io::Error::other)
}

fn check(status: i32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CREATE_SELFSIGN_NO_KEY_INFO, CERT_NCRYPT_KEY_HANDLE_PROP_ID, CRYPT_INTEGER_BLOB,
        CertCreateSelfSignCertificate, CertSetCertificateContextProperty, NCryptCreatePersistedKey, NCryptFinalizeKey,
        NCryptFreeObject, NCryptOpenStorageProvider,
    };

    use super::*;

    /// A certificate with a new key, both only in memory.
    fn certificate(algorithm: &str) -> Certificate {
        let algorithm: Vec<u16> = algorithm.encode_utf16().chain([0]).collect();
        // CN=test
        let name = [
            0x30, 15, 0x31, 13, 0x30, 11, 6, 3, 0x55, 4, 3, 0x0c, 4, b't', b'e', b's', b't',
        ];
        let name = CRYPT_INTEGER_BLOB {
            cbData: 17,
            pbData: name.as_ptr().cast_mut(),
        };
        let (mut provider, mut key) = (0, 0);
        #[expect(clippy::multiple_unsafe_ops_per_block, reason = "one after the other")]
        // SAFETY: a key without a name is not stored; the strings end with a zero, and the results are written.
        unsafe {
            check(NCryptOpenStorageProvider(&mut provider, null(), 0)).unwrap();
            check(NCryptCreatePersistedKey(
                provider,
                &mut key,
                algorithm.as_ptr(),
                null(),
                0,
                0,
            ))
            .unwrap();
            check(NCryptFinalizeKey(key, 0)).unwrap();
            NCryptFreeObject(provider);
            let context = CertCreateSelfSignCertificate(
                key,
                &name,
                CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                null(),
                null(),
                null(),
                null(),
                null(),
            );
            assert!(!context.is_null(), "{}", io::Error::last_os_error());
            assert_ne!(
                CertSetCertificateContextProperty(
                    context,
                    CERT_NCRYPT_KEY_HANDLE_PROP_ID,
                    0,
                    std::ptr::with_exposed_provenance(key)
                ),
                0
            );
            Certificate(context)
        }
    }

    #[test]
    fn signs_with_keys_of_certificates() {
        for (algorithm, names) in [
            ("RSA", &["rsa-sha2-256", "rsa-sha2-512"][..]),
            ("ECDSA_P256", &["ecdsa-sha2-nistp256"]),
            ("ECDSA_P384", &["ecdsa-sha2-nistp384"]),
            ("ECDSA_P521", &["ecdsa-sha2-nistp521"]),
        ] {
            let keys = WindowsKeys::new(vec![certificate(algorithm)]);
            let identity = keys.identities().unwrap().remove(0);
            assert_eq!(identity.comment, "test");
            for name in names {
                let signature = keys.sign(&identity.public_key, b"data", name).unwrap();
                crate::signer::tests::verify(&identity.public_key, name, b"data", &signature);
            }
        }
    }

    #[test]
    fn the_store_can_be_read() {
        // Whatever this user has there; nothing signs.
        WindowsKeys::open(None).unwrap();
        assert!(
            WindowsKeys::open(Some([0; 20]))
                .unwrap()
                .identities()
                .unwrap()
                .is_empty()
        );
    }
}
