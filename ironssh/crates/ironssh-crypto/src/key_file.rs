//! The forms of private key files besides OpenSSH's own: PKCS#8 and its encrypted form (PBES2), PKCS#1 and SEC1 with the old
//! encryption of PEM, and PuTTY's PPK. picky reads the keys inside. What comes from the file is checked first.

use aes::cipher::consts::U16;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt as _, BlockSizeUser};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use ironssh_core::{Mpint, ReadCursor, WriteBuf};
use picky::hash::HashAlgorithm;
use picky::key::{EcCurve, PrivateKey};
use picky::ssh::SshPrivateKey;
use picky::ssh::private_key::{Kdf, KdfOption};
use zeroize::{Zeroize as _, Zeroizing};

use crate::host_key::{MIN_RSA_BITS, SSH_ED25519, SSH_RSA};
use crate::user_key::{ECDSA_SHA2_NISTP256, ECDSA_SHA2_NISTP384, ECDSA_SHA2_NISTP521, UserKey};
use crate::{CryptoError, CryptoResult};

type Secret = Zeroizing<Vec<u8>>;

const AES_BLOCK: usize = 16;
/// What a damaged file may cost: a few seconds.
const MAX_ITERATIONS: u32 = 10_000_000;
const MAX_RSA_BITS: usize = 16384;
/// The same for Argon2: 256 MiB, and 8 GiB over all passes. PuTTY takes 8 MiB, and 34 passes or so.
const MAX_ARGON2_MEMORY: u32 = 256 * 1024;
const MAX_ARGON2_WORK: u64 = 8 * 1024 * 1024;
const MAX_ARGON2_LANES: u32 = 64;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const BIT_STRING: u8 = 0x03;
const NULL: u8 = 0x05;

const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
/// `hmacWithSHA1`; the others differ in the last byte.
const HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const PUTTY_MAC_KEY: &[u8] = b"putty-private-key-file-mac-key";
/// The object identifiers of AES without the last byte.
const AES: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01];

/// The curves: the object identifier, the key type and the length of the private number.
const CURVES: [(&[u8], &str, usize); 3] = [
    (
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        ECDSA_SHA2_NISTP256,
        32,
    ),
    (&[0x2b, 0x81, 0x04, 0x00, 0x22], ECDSA_SHA2_NISTP384, 48),
    (&[0x2b, 0x81, 0x04, 0x00, 0x23], ECDSA_SHA2_NISTP521, 66),
];

fn invalid(reason: impl Into<String>) -> CryptoError {
    CryptoError::InvalidUserKey { reason: reason.into() }
}

/// Which of the two cannot be told.
fn unreadable() -> CryptoError {
    invalid("the file is damaged, or the passphrase is wrong")
}

fn damaged() -> CryptoError {
    invalid("the private key file is damaged")
}

fn needed(passphrase: Option<&str>) -> CryptoResult<&str> {
    passphrase.ok_or_else(|| invalid("the key needs a passphrase"))
}

impl UserKey {
    /// Reads a private key file: OpenSSH's format, PKCS#8, PKCS#1 and SEC1 in PEM, or PuTTY's PPK, encrypted or not. A
    /// `passphrase` that the file does not need is ignored.
    ///
    /// Not read: files encrypted with 3DES, and those of PuTTY's version 3 whose Argon2 takes more than 256 MiB of memory,
    /// 8 GiB over all passes, or 64 lanes.
    pub fn parse(text: &str, passphrase: Option<&str>) -> CryptoResult<Self> {
        if let Some(start) = text.find("PuTTY-User-Key-File-")
            && !text.contains("-----BEGIN ")
        {
            return parse_putty(text.get(start..).unwrap_or_default(), passphrase);
        }
        // OpenSSL names the curve in a block of its own, which the key repeats.
        let pem = PemBlocks(text)
            .find(|pem| pem.label != "EC PARAMETERS")
            .ok_or_else(|| invalid("not a private key file"))?;
        if pem.label == "OPENSSH PRIVATE KEY" {
            return Self::from_openssh(text, passphrase);
        }
        let read: fn(&[u8]) -> CryptoResult<Self> = match pem.label {
            "PRIVATE KEY" => from_pkcs8,
            "ENCRYPTED PRIVATE KEY" => {
                let key = decrypt_pkcs8(&pem.data()?, needed(passphrase)?)?;
                return from_pkcs8(&key).map_err(hide_damage);
            }
            "RSA PRIVATE KEY" => from_pkcs1,
            "EC PRIVATE KEY" => |key| from_sec1(key, None),
            label => return Err(CryptoError::unsupported(format!("a file with a `{label}`"))),
        };
        match pem.header("DEK-Info") {
            Some(encryption) => {
                let key = decrypt_pem(encryption, &pem.data()?, needed(passphrase)?)?;
                read(&key).map_err(hide_damage)
            }
            None => read(&pem.data()?),
        }
    }
}

/// After a decryption: one wrong passphrase of 256 or so gives data that looks right at first.
fn hide_damage(e: CryptoError) -> CryptoError {
    match e {
        CryptoError::InvalidUserKey { .. } => unreadable(),
        e => e,
    }
}

// ---- PEM ----

struct Pem<'a> {
    label: &'a str,
    body: &'a str,
}

/// The blocks of a text, those that are cut left out.
struct PemBlocks<'a>(&'a str);

impl<'a> Iterator for PemBlocks<'a> {
    type Item = Pem<'a>;

    fn next(&mut self) -> Option<Pem<'a>> {
        let (_, rest) = self.0.split_once("-----BEGIN ")?;
        let (label, rest) = rest.split_once("-----")?;
        let (body, rest) = rest.split_once("-----END ")?;
        self.0 = rest;
        Some(Pem { label, body })
    }
}

impl<'a> Pem<'a> {
    /// The value of a header (RFC 1421), as `DEK-Info: AES-128-CBC,...`.
    fn header(&self, name: &str) -> Option<&'a str> {
        self.body
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(found, _)| found.trim() == name)
            .map(|(_, value)| value.trim())
    }

    fn data(&self) -> CryptoResult<Secret> {
        decode_base64(self.body.lines().filter(|line| !line.contains(':')))
    }
}

fn decode_base64<'a>(lines: impl Iterator<Item = &'a str>) -> CryptoResult<Secret> {
    let mut text = Zeroizing::new(String::new());
    for line in lines {
        text.extend(line.split_ascii_whitespace());
    }
    BASE64
        .decode(text.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| damaged())
}

// ---- DER ----

/// Reads one DER element, returning its tag and its contents.
fn der_any<'a>(src: &mut &'a [u8]) -> CryptoResult<(u8, &'a [u8])> {
    let (&tag, rest) = src.split_first().ok_or_else(damaged)?;
    let (&first, mut rest) = rest.split_first().ok_or_else(damaged)?;
    let mut len = usize::from(first);
    if first >= 0x80 {
        let count = usize::from(first & 0x7f);
        if !(1..=3).contains(&count) {
            return Err(damaged());
        }
        let (digits, after) = rest.split_at_checked(count).ok_or_else(damaged)?;
        len = digits.iter().fold(0, |len, &digit| len << 8 | usize::from(digit));
        rest = after;
    }
    let (contents, rest) = rest.split_at_checked(len).ok_or_else(damaged)?;
    *src = rest;
    Ok((tag, contents))
}

fn der<'a>(src: &mut &'a [u8], tag: u8) -> CryptoResult<&'a [u8]> {
    match der_any(src)? {
        (found, contents) if found == tag => Ok(contents),
        _ => Err(damaged()),
    }
}

fn der_u32(src: &mut &[u8]) -> CryptoResult<u32> {
    let digits = der(src, INTEGER)?;
    let digits = digits.strip_prefix(&[0]).unwrap_or(digits);
    if digits.len() > 4 {
        return Err(damaged());
    }
    Ok(digits.iter().fold(0, |value, &digit| value << 8 | u32::from(digit)))
}

fn write_der(dst: &mut Secret, tag: u8, contents: &[u8]) {
    dst.push(tag);
    let len = contents.len().to_be_bytes();
    let digits = &len[len.iter().take_while(|&&digit| digit == 0).count()..];
    match digits {
        [] => dst.push(0),
        &[len] if len < 0x80 => dst.push(len),
        digits => {
            // At most 8.
            dst.push(0x80 | digits.len().to_le_bytes()[0]);
            dst.extend_from_slice(digits);
        }
    }
    dst.extend_from_slice(contents);
}

// ---- The keys ----

fn from_picky(key: PrivateKey) -> CryptoResult<UserKey> {
    UserKey::from_picky(SshPrivateKey::try_from(key).map_err(|e| invalid(e.to_string()))?)
}

/// `PrivateKeyInfo` ([RFC 5958]).
///
/// [RFC 5958]: https://www.rfc-editor.org/rfc/rfc5958#section-2
fn from_pkcs8(mut file: &[u8]) -> CryptoResult<UserKey> {
    let mut info = der(&mut file, SEQUENCE)?;
    let _version = der_u32(&mut info)?;
    let mut algorithm = der(&mut info, SEQUENCE)?;
    let identifier = der(&mut algorithm, OBJECT_IDENTIFIER)?;
    let mut key = der(&mut info, OCTET_STRING)?;
    match identifier {
        RSA_ENCRYPTION => from_pkcs1(key),
        EC_PUBLIC_KEY => from_sec1(key, Some(der(&mut algorithm, OBJECT_IDENTIFIER)?)),
        ED25519 => from_ed25519_seed(der(&mut key, OCTET_STRING)?),
        _ => Err(CryptoError::unsupported(
            "a private key that is neither RSA, ECDSA nor Ed25519",
        )),
    }
}

/// `RSAPrivateKey` ([RFC 8017]).
///
/// [RFC 8017]: https://www.rfc-editor.org/rfc/rfc8017#appendix-A.1.2
fn from_pkcs1(file: &[u8]) -> CryptoResult<UserKey> {
    let mut fields = der(&mut &*file, SEQUENCE)?;
    let _version = der_u32(&mut fields)?;
    let modulus = check_rsa_modulus(der(&mut fields, INTEGER)?)?;
    for _ in 0..7 {
        // Two exponents, two primes, and what follows from these.
        let number = der(&mut fields, INTEGER)?;
        if !is_positive(number) || number.len() > modulus.len() {
            return Err(damaged());
        }
    }
    from_picky(PrivateKey::from_pkcs1(file).map_err(|e| invalid(e.to_string()))?)
}

fn is_positive(number: &[u8]) -> bool {
    number.first().is_some_and(|&first| first < 0x80) && number.iter().any(|&digit| digit != 0)
}

fn check_rsa_modulus(modulus: &[u8]) -> CryptoResult<&[u8]> {
    if !is_positive(modulus) || modulus.last().is_none_or(|last| last & 1 == 0) {
        return Err(damaged());
    }
    let bits = modulus.strip_prefix(&[0]).unwrap_or(modulus).len() * 8;
    if (MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        Ok(modulus)
    } else {
        Err(CryptoError::unsupported(format!("a {bits}-bit RSA key")))
    }
}

/// `ECPrivateKey` ([RFC 5915]).
///
/// [RFC 5915]: https://www.rfc-editor.org/rfc/rfc5915#section-3
fn from_sec1(mut file: &[u8], curve: Option<&[u8]>) -> CryptoResult<UserKey> {
    const PARAMETERS: u8 = 0xa0;

    let mut fields = der(&mut file, SEQUENCE)?;
    let _version = der_u32(&mut fields)?;
    let number = der(&mut fields, OCTET_STRING)?;
    let curve = match (curve, fields.first()) {
        (Some(curve), _) => curve,
        (None, Some(&PARAMETERS)) => {
            let (tag, curve) = der_any(&mut der(&mut fields, PARAMETERS)?)?;
            if tag != OBJECT_IDENTIFIER {
                return Err(CryptoError::unsupported(
                    "an elliptic curve key that does not name its curve",
                ));
            }
            curve
        }
        (None, _) => return Err(damaged()),
    };
    let &(_, key_type, _) = CURVES
        .iter()
        .find(|(identifier, ..)| *identifier == curve)
        .ok_or_else(|| CryptoError::unsupported("an elliptic curve key that is not on P-256, P-384 or P-521"))?;
    from_ec_number(key_type, number)
}

/// Some builds of `ssh-keygen`, and PuTTY, leave the leading zeros of the number out. The public key comes from the number.
fn from_ec_number(key_type: &str, number: &[u8]) -> CryptoResult<UserKey> {
    let &(curve, _, len) = CURVES
        .iter()
        .find(|(_, name, _)| *name == key_type)
        .ok_or_else(|| CryptoError::unsupported(format!("user key type {key_type}")))?;
    let zeros = number.iter().take_while(|&&digit| digit == 0).count();
    let number = &number[zeros..];
    if number.is_empty() || number.len() > len {
        return Err(damaged());
    }
    let mut padded = Zeroizing::new(vec![0; len - number.len()]);
    padded.extend_from_slice(number);

    let mut identifier = Zeroizing::new(Vec::new());
    write_der(&mut identifier, OBJECT_IDENTIFIER, curve);
    let mut fields = Zeroizing::new(vec![INTEGER, 1, 1]);
    write_der(&mut fields, OCTET_STRING, &padded);
    write_der(&mut fields, 0xa0, &identifier);
    let mut file = Zeroizing::new(Vec::new());
    write_der(&mut file, SEQUENCE, &fields);
    from_picky(PrivateKey::from_ec_der(file.as_slice()).map_err(|e| invalid(e.to_string()))?)
}

fn from_ed25519_seed(seed: &[u8]) -> CryptoResult<UserKey> {
    if seed.len() != 32 {
        return Err(damaged());
    }
    // `PrivateKeyInfo` around the seed.
    let mut file = Zeroizing::new(vec![
        0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20,
    ]);
    file.extend_from_slice(seed);
    from_picky(PrivateKey::from_pkcs8(file.as_slice()).map_err(|e| invalid(e.to_string()))?)
}

// ---- Encryption ----

/// AES in CBC mode without padding, by the length of the key.
fn decrypt_aes_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> CryptoResult<Secret> {
    fn run<C: BlockCipherDecrypt + BlockSizeUser<BlockSize = U16> + KeyInit>(
        key: &[u8],
        iv: [u8; AES_BLOCK],
        data: &[u8],
    ) -> CryptoResult<Secret> {
        let cipher = C::new_from_slice(key).map_err(|_| damaged())?;
        let mut previous = iv;
        let mut plain = Zeroizing::new(data.to_vec());
        for block in plain.as_chunks_mut::<AES_BLOCK>().0 {
            let encrypted = *block;
            cipher.decrypt_block(block.into());
            block.iter_mut().zip(previous).for_each(|(byte, mask)| *byte ^= mask);
            previous = encrypted;
        }
        Ok(plain)
    }

    let iv = iv.try_into().map_err(|_| damaged())?;
    if data.is_empty() || !data.len().is_multiple_of(AES_BLOCK) {
        return Err(damaged());
    }
    match key.len() {
        16 => run::<aes::Aes128>(key, iv, data),
        24 => run::<aes::Aes192>(key, iv, data),
        _ => run::<aes::Aes256>(key, iv, data),
    }
}

/// Takes the padding of PKCS#7 away.
fn unpad(mut data: Secret) -> CryptoResult<Secret> {
    let padding = usize::from(data.last().copied().unwrap_or_default());
    let len = data.len().checked_sub(padding).ok_or_else(unreadable)?;
    if !(1..=AES_BLOCK).contains(&padding) || data[len..].iter().any(|&byte| usize::from(byte) != padding) {
        return Err(unreadable());
    }
    data.truncate(len);
    Ok(data)
}

/// The old encryption of PEM: `DEK-Info: AES-128-CBC,<iv>`, and a key from MD5 of the passphrase (OpenSSL's `EVP_BytesToKey`).
fn decrypt_pem(encryption: &str, data: &[u8], passphrase: &str) -> CryptoResult<Secret> {
    let (cipher, iv) = encryption.split_once(',').ok_or_else(damaged)?;
    let key_len = match cipher.trim().to_ascii_uppercase().as_str() {
        "AES-128-CBC" => 16,
        "AES-192-CBC" => 24,
        "AES-256-CBC" => 32,
        cipher => {
            return Err(CryptoError::unsupported(format!(
                "a private key encrypted with `{cipher}`"
            )));
        }
    };
    let iv = decode_hex(iv.trim())?;
    let salt = iv.get(..8).ok_or_else(damaged)?;
    let key = derive_pem_key(passphrase, salt, key_len);
    unpad(decrypt_aes_cbc(&key, &iv, data)?)
}

/// OpenSSL's `EVP_BytesToKey` with one round of MD5.
fn derive_pem_key(passphrase: &str, salt: &[u8], key_len: usize) -> Secret {
    let mut key = Zeroizing::new(Vec::new());
    let mut digest = Zeroizing::new(Vec::new());
    while key.len() < key_len {
        digest.extend_from_slice(passphrase.as_bytes());
        digest.extend_from_slice(salt);
        digest = Zeroizing::new(HashAlgorithm::MD5.digest(&digest));
        key.extend_from_slice(&digest);
    }
    key.truncate(key_len);
    key
}

fn decode_hex(text: &str) -> CryptoResult<Vec<u8>> {
    let digit = |digit: u8| {
        char::from(digit)
            .to_digit(16)
            .and_then(|digit| u8::try_from(digit).ok())
    };
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return Err(damaged());
    };
    pairs
        .iter()
        .map(|&[high, low]| Some(digit(high)? << 4 | digit(low)?))
        .collect::<Option<_>>()
        .ok_or_else(damaged)
}

/// `EncryptedPrivateKeyInfo` with PBES2 and PBKDF2 ([RFC 8018]), as every current tool writes it.
///
/// [RFC 8018]: https://www.rfc-editor.org/rfc/rfc8018#appendix-A.4
fn decrypt_pkcs8(mut file: &[u8], passphrase: &str) -> CryptoResult<Secret> {
    let mut info = der(&mut file, SEQUENCE)?;
    let mut scheme = der(&mut info, SEQUENCE)?;
    let data = der(&mut info, OCTET_STRING)?;
    if der(&mut scheme, OBJECT_IDENTIFIER)? != PBES2 {
        return Err(CryptoError::unsupported("a private key encrypted with an old scheme"));
    }
    let mut parameters = der(&mut scheme, SEQUENCE)?;
    let mut derivation = der(&mut parameters, SEQUENCE)?;
    let mut encryption = der(&mut parameters, SEQUENCE)?;
    if der(&mut derivation, OBJECT_IDENTIFIER)? != PBKDF2 {
        return Err(CryptoError::unsupported("a passphrase that does not go through PBKDF2"));
    }
    let mut derivation = der(&mut derivation, SEQUENCE)?;
    let salt = der(&mut derivation, OCTET_STRING)?;
    let iterations = der_u32(&mut derivation)?;
    if !(1..=MAX_ITERATIONS).contains(&iterations) {
        return Err(damaged());
    }
    if derivation.first() == Some(&INTEGER) {
        // The length of the key, which the cipher tells.
        der_u32(&mut derivation)?;
    }
    let hash = match derivation {
        [] => HMAC_SHA1,
        mut derivation => der(&mut der(&mut derivation, SEQUENCE)?, OBJECT_IDENTIFIER)?,
    };
    let key_len = match der(&mut encryption, OBJECT_IDENTIFIER)?.split_last() {
        Some((2, AES)) => 16,
        Some((22, AES)) => 24,
        Some((42, AES)) => 32,
        _ => {
            return Err(CryptoError::unsupported(
                "a private key encrypted with another cipher than AES in CBC mode",
            ));
        }
    };
    let iv = der(&mut encryption, OCTET_STRING)?;
    let mut key = Zeroizing::new(vec![0; key_len]);
    let derive = match hash.split_last() {
        Some((7, prefix)) if HMAC_SHA1.starts_with(prefix) => pbkdf2::<Hmac<sha1::Sha1>>,
        Some((9, prefix)) if HMAC_SHA1.starts_with(prefix) => pbkdf2::<Hmac<sha2::Sha256>>,
        Some((10, prefix)) if HMAC_SHA1.starts_with(prefix) => pbkdf2::<Hmac<sha2::Sha384>>,
        Some((11, prefix)) if HMAC_SHA1.starts_with(prefix) => pbkdf2::<Hmac<sha2::Sha512>>,
        _ => return Err(CryptoError::unsupported("the hash of a passphrase")),
    };
    derive(passphrase.as_bytes(), salt, iterations, &mut key)?;
    unpad(decrypt_aes_cbc(&key, iv, data)?)
}

/// PBKDF2 ([RFC 8018] section 5.2) over the keyed hash `M`.
///
/// [RFC 8018]: https://www.rfc-editor.org/rfc/rfc8018#section-5.2
fn pbkdf2<M: Mac + KeyInit + Clone>(
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
    key: &mut [u8],
) -> CryptoResult<()> {
    let keyed = <M as KeyInit>::new_from_slice(passphrase).map_err(|_| damaged())?;
    for (index, chunk) in (1u32..).zip(key.chunks_mut(M::output_size())) {
        let mut block = keyed
            .clone()
            .chain_update(salt)
            .chain_update(index.to_be_bytes())
            .finalize()
            .into_bytes();
        let mut sum = block.clone();
        for _ in 1..iterations {
            block = keyed.clone().chain_update(&block).finalize().into_bytes();
            sum.iter_mut().zip(&block).for_each(|(sum, byte)| *sum ^= byte);
        }
        chunk.copy_from_slice(&sum[..chunk.len()]);
    }
    Ok(())
}

// ---- PuTTY ----

/// A file of PuTTY's, version 2 or 3 (the PuTTY manual, appendix C).
fn parse_putty(text: &str, passphrase: Option<&str>) -> CryptoResult<UserKey> {
    let mut lines = text.lines();
    let mut field = |name: &str| {
        lines
            .next()
            .and_then(|line| line.split_once(": "))
            .filter(|(found, _)| *found == name)
            .map(|(_, value)| value.trim_end_matches('\r'))
            .ok_or_else(damaged)
    };
    let (version, key_type) = if text.starts_with("PuTTY-User-Key-File-2:") {
        (2, field("PuTTY-User-Key-File-2")?)
    } else if text.starts_with("PuTTY-User-Key-File-3:") {
        (3, field("PuTTY-User-Key-File-3")?)
    } else {
        return Err(CryptoError::unsupported("this version of a PuTTY private key"));
    };
    let encryption = field("Encryption")?;
    let comment = field("Comment")?;
    let is_encrypted = match (encryption, version) {
        ("none", _) => false,
        ("aes256-cbc", _) => true,
        _ => {
            return Err(CryptoError::unsupported(format!(
                "a PuTTY private key encrypted with `{encryption}`"
            )));
        }
    };
    let count = |value: &str| value.parse::<usize>().map_err(|_| damaged());
    let public_lines = count(field("Public-Lines")?)?;
    let public_key = decode_base64(lines.by_ref().take(public_lines))?;
    let mut field = |name: &str| {
        lines
            .next()
            .and_then(|line| line.split_once(": "))
            .filter(|(found, _)| *found == name)
            .map(|(_, value)| value.trim())
            .ok_or_else(damaged)
    };
    let derivation = if is_encrypted && version == 3 {
        let kind = field("Key-Derivation")?;
        let mut number = |name: &str| field(name)?.parse::<u32>().map_err(|_| damaged());
        Some(Argon2 {
            algorithm: Argon2::KINDS
                .iter()
                .find(|(name, _)| *name == kind)
                .map(|(_, algorithm)| *algorithm)
                .ok_or_else(|| CryptoError::unsupported("the hash of a passphrase"))?,
            memory: number("Argon2-Memory")?,
            passes: number("Argon2-Passes")?,
            lanes: number("Argon2-Parallelism")?,
            salt: decode_hex(field("Argon2-Salt")?)?,
        })
    } else {
        None
    };
    let private_lines = count(field("Private-Lines")?)?;
    let mut private_key = decode_base64(lines.by_ref().take(private_lines))?;
    let mac = lines
        .next()
        .and_then(|line| line.strip_prefix("Private-MAC: "))
        .ok_or_else(damaged)?;
    let mac = decode_hex(mac.trim())?;

    let passphrase = if is_encrypted { needed(passphrase)? } else { "" };
    let keys = derivation.map(|argon2| argon2.derive(passphrase)).transpose()?;
    if let Some(keys) = &keys {
        private_key = decrypt_aes_cbc(keys.cipher.as_slice(), &keys.iv, &private_key)?;
    } else if is_encrypted {
        private_key = decrypt_aes_cbc(&putty_key(passphrase), &[0; AES_BLOCK], &private_key)?;
    }

    // It covers everything, so a wrong passphrase ends here.
    let covered = putty_mac_data(key_type, encryption, comment, &public_key, &private_key)?;
    let is_genuine = if version == 2 {
        verify_mac::<Hmac<sha1::Sha1>>(&putty_hash(PUTTY_MAC_KEY, passphrase), &covered, &mac)
    } else {
        verify_mac::<Hmac<sha2::Sha256>>(keys.as_ref().map_or(&[], |keys| keys.mac.as_slice()), &covered, &mac)
    };
    if !is_genuine {
        return Err(if is_encrypted { unreadable() } else { damaged() });
    }

    let key = from_putty_fields(key_type, &public_key, &private_key)?;
    if key.public_key_blob() != public_key.as_slice() {
        return Err(damaged());
    }
    Ok(key.with_comment(comment))
}

/// How version 3 makes keys of a passphrase.
struct Argon2 {
    algorithm: argon2::Algorithm,
    /// In KiB.
    memory: u32,
    passes: u32,
    lanes: u32,
    salt: Vec<u8>,
}

struct PuttyKeys {
    cipher: Zeroizing<[u8; 32]>,
    iv: [u8; AES_BLOCK],
    mac: Zeroizing<[u8; 32]>,
}

impl Argon2 {
    const KINDS: [(&str, argon2::Algorithm); 3] = [
        ("Argon2id", argon2::Algorithm::Argon2id),
        ("Argon2i", argon2::Algorithm::Argon2i),
        ("Argon2d", argon2::Algorithm::Argon2d),
    ];

    /// What PuTTY takes by default, more or less: it measures the passes.
    fn of_putty() -> CryptoResult<Self> {
        Ok(Self {
            algorithm: argon2::Algorithm::Argon2id,
            memory: 8192,
            passes: 34,
            lanes: 1,
            salt: random::<16>()?.to_vec(),
        })
    }

    fn to_lines(&self) -> String {
        let kind = Self::KINDS.iter().find(|(_, algorithm)| *algorithm == self.algorithm);
        format!(
            "Key-Derivation: {}\nArgon2-Memory: {}\nArgon2-Passes: {}\nArgon2-Parallelism: {}\nArgon2-Salt: {}\n",
            kind.map_or("", |(name, _)| *name),
            self.memory,
            self.passes,
            self.lanes,
            encode_hex(&self.salt, false)
        )
    }

    fn derive(&self, passphrase: &str) -> CryptoResult<PuttyKeys> {
        let unsupported = || {
            CryptoError::unsupported(format!(
                "Argon2 with {} KiB, {} passes, {} lanes and {} bytes of salt",
                self.memory,
                self.passes,
                self.lanes,
                self.salt.len()
            ))
        };
        if self.memory > MAX_ARGON2_MEMORY
            || u64::from(self.memory) * u64::from(self.passes) > MAX_ARGON2_WORK
            || self.lanes > MAX_ARGON2_LANES
        {
            return Err(unsupported());
        }
        let params = argon2::Params::new(self.memory, self.passes, self.lanes, None).map_err(|_| unsupported())?;
        let mut memory = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(params.block_count())
            .map_err(|_| unsupported())?;
        memory.resize(params.block_count(), argon2::Block::default());
        let mut keys = Zeroizing::new([0; 80]);
        argon2::Argon2::new(self.algorithm, argon2::Version::V0x13, params)
            .hash_password_into_with_memory(
                passphrase.as_bytes(),
                &self.salt,
                keys.as_mut_slice(),
                memory.as_mut_slice(),
            )
            .map_err(|_| unsupported())?;
        let mut result = PuttyKeys {
            cipher: Zeroizing::new([0; 32]),
            iv: [0; AES_BLOCK],
            mac: Zeroizing::new([0; 32]),
        };
        result.cipher.copy_from_slice(&keys[..32]);
        result.iv.copy_from_slice(&keys[32..48]);
        result.mac.copy_from_slice(&keys[48..]);
        Ok(result)
    }
}

fn verify_mac<M: Mac + KeyInit>(key: &[u8], data: &[u8], mac: &[u8]) -> bool {
    <M as KeyInit>::new_from_slice(key).is_ok_and(|keyed| keyed.chain_update(data).verify_slice(mac).is_ok())
}

fn make_mac<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    let keyed = <M as KeyInit>::new_from_slice(key).map_err(|_| damaged())?;
    Ok(keyed.chain_update(data).finalize().into_bytes().to_vec())
}

fn from_putty_fields(key_type: &str, public_key: &[u8], private_key: &[u8]) -> CryptoResult<UserKey> {
    let mut public = ReadCursor::new(public_key);
    let mut private = ReadCursor::new(private_key);
    if public.read_utf8()? != key_type {
        return Err(damaged());
    }
    match key_type {
        SSH_ED25519 => {
            // A number with its low digits first, and the zeros at its end left out.
            let mut seed = Zeroizing::new(private.read_string()?.to_vec());
            if seed.len() < 32 {
                seed.resize(32, 0);
            }
            from_ed25519_seed(&seed)
        }
        SSH_RSA => {
            let (e, n) = (public.read_string()?, public.read_string()?);
            let (d, p, q, inverse) = (
                private.read_string()?,
                private.read_string()?,
                private.read_string()?,
                private.read_string()?,
            );
            check_rsa_modulus(n)?;
            if ![e, d, p, q, inverse]
                .iter()
                .all(|number| is_positive(number) && number.len() <= n.len())
            {
                return Err(damaged());
            }
            from_openssh_fields(public_key, SSH_RSA, &[n, e, d, inverse, p, q])
        }
        _ => from_ec_number(key_type, private.read_string()?),
    }
}

/// Puts the numbers of a key in OpenSSH's order, for picky.
fn from_openssh_fields(public_key: &[u8], key_type: &str, numbers: &[&[u8]]) -> CryptoResult<UserKey> {
    let mut private = WriteBuf::new();
    private.write_slice(&[0; 8]);
    private.write_utf8(key_type)?;
    for number in numbers {
        private.write_mpint(&Mpint::from_twos_complement_be(number))?;
    }
    private.write_utf8("")?;
    let mut private = Zeroizing::new(private.into_inner());
    let padding = (8 - private.len() % 8) % 8;
    private.extend((1..).take(padding));

    let mut file = WriteBuf::new();
    file.write_slice(b"openssh-key-v1\0");
    file.write_utf8("none")?;
    file.write_utf8("none")?;
    file.write_string(b"")?;
    file.write_u32(1);
    file.write_string(public_key)?;
    file.write_string(&private)?;
    let file = Zeroizing::new(file.into_inner());
    let text = Zeroizing::new(format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        BASE64.encode(file.as_slice())
    ));
    UserKey::from_openssh(&text, None)
}

// ---- Writing ----

/// A kind of private key to generate ([`UserKey::generate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserKeyKind {
    Ed25519,
    EcdsaNistP256,
    EcdsaNistP384,
    EcdsaNistP521,
    Rsa {
        /// 2048 to 16384. More than 4096 take long.
        bits: usize,
    },
}

/// A form of private key file ([`UserKey::to_file`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFileFormat {
    /// OpenSSH's own, the only one with a comment besides PuTTY's. A passphrase goes through bcrypt, 24 rounds by
    /// default, and AES-256-CTR.
    OpenSsh,
    /// PKCS#8. A passphrase goes through PBKDF2 with HMAC-SHA-256, 600,000 rounds by default, and AES-256-CBC (PBES2).
    Pkcs8,
    /// PKCS#1 for RSA and SEC1 for ECDSA, not for Ed25519. The encryption is the old one of PEM (AES-256-CBC, one round of
    /// MD5): a passphrase that can be guessed does not protect the file.
    Pem,
    /// PuTTY's PPK, version 2, which every PuTTY reads. The passphrase goes through one round of SHA-1, with the same
    /// weakness.
    Putty,
    /// PuTTY's PPK, version 3, for PuTTY 0.75 and later. The passphrase goes through Argon2id with PuTTY's defaults, 8 MiB of
    /// memory and 34 passes, and AES-256-CBC.
    Putty3,
}

fn random<const N: usize>() -> CryptoResult<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| CryptoError::Random { reason: e.to_string() })?;
    Ok(bytes)
}

impl UserKey {
    /// A new random key.
    pub fn generate(kind: UserKeyKind) -> CryptoResult<Self> {
        let key = match kind {
            UserKeyKind::Ed25519 => return Self::generate_ed25519(),
            UserKeyKind::EcdsaNistP256 => PrivateKey::generate_ec(EcCurve::NistP256),
            UserKeyKind::EcdsaNistP384 => PrivateKey::generate_ec(EcCurve::NistP384),
            UserKeyKind::EcdsaNistP521 => PrivateKey::generate_ec(EcCurve::NistP521),
            UserKeyKind::Rsa { bits } if (2048..=MAX_RSA_BITS).contains(&bits) && bits.is_multiple_of(8) => {
                PrivateKey::generate_rsa(bits)
            }
            UserKeyKind::Rsa { bits } => return Err(CryptoError::unsupported(format!("a new {bits}-bit RSA key"))),
        };
        from_picky(key.map_err(|e| invalid(e.to_string()))?)
    }

    /// The private key as a file, encrypted when there is a `passphrase`, which an empty one is not. `rounds` is how often the
    /// passphrase goes through the derivation, for [`KeyFileFormat::OpenSsh`] and [`KeyFileFormat::Pkcs8`]; `None` for the
    /// default. A certificate is not part of it.
    pub fn to_file(
        &self,
        format: KeyFileFormat,
        passphrase: Option<&str>,
        rounds: Option<u32>,
    ) -> CryptoResult<Zeroizing<String>> {
        let passphrase = passphrase.filter(|passphrase| !passphrase.is_empty());
        match format {
            KeyFileFormat::OpenSsh => self.to_openssh(passphrase, rounds.unwrap_or(24)),
            KeyFileFormat::Pkcs8 => {
                let key = self.to_pkcs8()?;
                match passphrase {
                    Some(passphrase) => {
                        let file = encrypt_pkcs8(&key, passphrase, rounds.unwrap_or(600_000))?;
                        Ok(to_pem("ENCRYPTED PRIVATE KEY", "", &file))
                    }
                    None => Ok(to_pem("PRIVATE KEY", "", &key)),
                }
            }
            KeyFileFormat::Pem => {
                let (label, key) = match self.key_type() {
                    SSH_RSA => ("RSA PRIVATE KEY", self.to_pkcs1()?),
                    SSH_ED25519 => return Err(CryptoError::unsupported("an Ed25519 key in this format")),
                    _ => ("EC PRIVATE KEY", self.to_sec1(true)?),
                };
                let Some(passphrase) = passphrase else {
                    return Ok(to_pem(label, "", &key));
                };
                let iv = random::<AES_BLOCK>()?;
                let derived = derive_pem_key(passphrase, &iv[..8], 32);
                let file = encrypt_aes256_cbc(&derived, iv, pad(key))?;
                let headers = format!(
                    "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,{}\n\n",
                    encode_hex(&iv, true)
                );
                Ok(to_pem(label, &headers, &file))
            }
            KeyFileFormat::Putty => self.to_putty(passphrase, None),
            KeyFileFormat::Putty3 => self.to_putty(passphrase, Some(Argon2::of_putty()?)),
        }
    }

    fn private_key(&self) -> CryptoResult<&PrivateKey> {
        self.picky_key()
            .inner_key()
            .ok_or_else(|| CryptoError::unsupported("a key without its private half"))
    }

    fn to_openssh(&self, passphrase: Option<&str>, rounds: u32) -> CryptoResult<Zeroizing<String>> {
        let mut key = self.picky_key().clone();
        key.check = u32::from_be_bytes(random()?);
        key.passphrase = passphrase.map(str::to_owned);
        (key.cipher_name, key.kdf) = if passphrase.is_some() {
            if !(1..=10_000).contains(&rounds) {
                return Err(CryptoError::unsupported(format!("{rounds} rounds of bcrypt")));
            }
            let option = KdfOption {
                salt: random::<16>()?.to_vec(),
                rounds,
            };
            (
                "aes256-ctr".to_owned(),
                Kdf {
                    name: "bcrypt".to_owned(),
                    option,
                },
            )
        } else {
            ("none".to_owned(), Kdf::default())
        };
        let text = key.to_string().map(Zeroizing::new);
        key.passphrase.zeroize();
        text.map_err(|e| invalid(e.to_string()))
    }

    fn to_pkcs1(&self) -> CryptoResult<Secret> {
        self.private_key()?
            .to_pkcs1()
            .map(Zeroizing::new)
            .map_err(|e| invalid(e.to_string()))
    }

    /// The private number of a key on a curve, or the seed of an Ed25519 key.
    fn private_number(&self) -> CryptoResult<Secret> {
        let file = self
            .private_key()?
            .to_pkcs8()
            .map(Zeroizing::new)
            .map_err(|e| invalid(e.to_string()))?;
        let mut info = der(&mut file.as_slice(), SEQUENCE)?;
        der_u32(&mut info)?;
        der(&mut info, SEQUENCE)?;
        let mut key = der(&mut info, OCTET_STRING)?;
        if self.key_type() != SSH_ED25519 {
            key = der(&mut key, SEQUENCE)?;
            der_u32(&mut key)?;
        }
        Ok(Zeroizing::new(der(&mut key, OCTET_STRING)?.to_vec()))
    }

    fn to_sec1(&self, with_curve: bool) -> CryptoResult<Secret> {
        let &(curve, _, len) = self.curve()?;
        let number = self.private_number()?;
        let mut fields = Zeroizing::new(vec![INTEGER, 1, 1]);
        let mut padded = Zeroizing::new(vec![0; len.saturating_sub(number.len())]);
        padded.extend_from_slice(&number);
        write_der(&mut fields, OCTET_STRING, &padded);
        if with_curve {
            let mut identifier = Zeroizing::new(Vec::new());
            write_der(&mut identifier, OBJECT_IDENTIFIER, curve);
            write_der(&mut fields, 0xa0, &identifier);
        }
        // The point, after the type and the name of the curve.
        let mut public = ReadCursor::new(self.public_key_blob());
        public.read_string()?;
        public.read_string()?;
        let mut bits = Zeroizing::new(vec![0]);
        bits.extend_from_slice(public.read_string()?);
        let mut point = Zeroizing::new(Vec::new());
        write_der(&mut point, BIT_STRING, &bits);
        write_der(&mut fields, 0xa1, &point);
        Ok(sequence(&fields))
    }

    fn curve(&self) -> CryptoResult<&'static (&'static [u8], &'static str, usize)> {
        CURVES
            .iter()
            .find(|(_, name, _)| *name == self.key_type())
            .ok_or_else(damaged)
    }

    fn to_pkcs8(&self) -> CryptoResult<Secret> {
        let mut algorithm = Zeroizing::new(Vec::new());
        let key = match self.key_type() {
            SSH_RSA => {
                write_der(&mut algorithm, OBJECT_IDENTIFIER, RSA_ENCRYPTION);
                write_der(&mut algorithm, NULL, &[]);
                self.to_pkcs1()?
            }
            SSH_ED25519 => {
                write_der(&mut algorithm, OBJECT_IDENTIFIER, ED25519);
                let mut seed = Zeroizing::new(Vec::new());
                write_der(&mut seed, OCTET_STRING, &self.private_number()?);
                seed
            }
            _ => {
                write_der(&mut algorithm, OBJECT_IDENTIFIER, EC_PUBLIC_KEY);
                write_der(&mut algorithm, OBJECT_IDENTIFIER, self.curve()?.0);
                self.to_sec1(false)?
            }
        };
        let mut fields = Zeroizing::new(vec![INTEGER, 1, 0]);
        write_der(&mut fields, SEQUENCE, &algorithm);
        write_der(&mut fields, OCTET_STRING, &key);
        Ok(sequence(&fields))
    }

    /// Version 3 with `argon2`, which takes effect with a passphrase, and else version 2.
    fn to_putty(&self, passphrase: Option<&str>, argon2: Option<Argon2>) -> CryptoResult<Zeroizing<String>> {
        let mut private = WriteBuf::new();
        match self.key_type() {
            SSH_RSA => {
                let file = self.to_pkcs1()?;
                let mut fields = der(&mut file.as_slice(), SEQUENCE)?;
                let mut numbers = Vec::new();
                while !fields.is_empty() {
                    numbers.push(der(&mut fields, INTEGER)?);
                }
                // The version, n, e, d, p, q, two more exponents, and the inverse of q.
                let [_, _, _, d, p, q, _, _, inverse] = numbers.as_slice() else {
                    return Err(damaged());
                };
                for number in [d, p, q, inverse] {
                    private.write_mpint(&Mpint::from_twos_complement_be(number))?;
                }
            }
            SSH_ED25519 => private.write_string(&self.private_number()?)?,
            _ => {
                let mut number = Zeroizing::new(vec![0]);
                number.extend_from_slice(&self.private_number()?);
                private.write_mpint(&Mpint::from_twos_complement_be(&number))?;
            }
        }
        let mut private = Zeroizing::new(private.into_inner());
        let encryption = if passphrase.is_some() {
            // Filled up with its own hash.
            let filler = HashAlgorithm::SHA1.digest(&private);
            let len = private.len().next_multiple_of(AES_BLOCK) - private.len();
            private.extend_from_slice(&filler[..len]);
            "aes256-cbc"
        } else {
            "none"
        };
        // It is one line of the file.
        let comment = self.comment().replace(char::is_control, " ");
        let covered = putty_mac_data(self.key_type(), encryption, &comment, self.public_key_blob(), &private)?;
        let mut derivation = String::new();
        let version = if argon2.is_some() { 3 } else { 2 };
        let mac = if let Some(argon2) = argon2 {
            if let Some(passphrase) = passphrase {
                derivation = argon2.to_lines();
                let keys = argon2.derive(passphrase)?;
                private = encrypt_aes256_cbc(keys.cipher.as_slice(), keys.iv, private)?;
                make_mac::<Hmac<sha2::Sha256>>(keys.mac.as_slice(), &covered)?
            } else {
                make_mac::<Hmac<sha2::Sha256>>(&[], &covered)?
            }
        } else {
            let mac_key = putty_hash(PUTTY_MAC_KEY, passphrase.unwrap_or_default());
            if let Some(passphrase) = passphrase {
                private = encrypt_aes256_cbc(&putty_key(passphrase), [0; AES_BLOCK], private)?;
            }
            make_mac::<Hmac<sha1::Sha1>>(&mac_key, &covered)?
        };
        let public = in_lines(self.public_key_blob());
        let private = in_lines(&private);
        Ok(Zeroizing::new(format!(
            "PuTTY-User-Key-File-{version}: {}\nEncryption: {encryption}\nComment: {comment}\nPublic-Lines: {}\n{}{derivation}\
             Private-Lines: {}\n{}Private-MAC: {}\n",
            self.key_type(),
            public.lines().count(),
            public.as_str(),
            private.lines().count(),
            private.as_str(),
            encode_hex(&mac, false),
        )))
    }
}

/// The format of a public key file, for [`HostKey::to_public_file`](crate::HostKey::to_public_file).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PublicKeyFormat {
    /// The line of `authorized_keys`.
    OpenSsh,
    /// `SSH2 PUBLIC KEY` ([RFC 4716]), as commercial servers and PuTTY use it.
    ///
    /// [RFC 4716]: https://www.rfc-editor.org/rfc/rfc4716
    Rfc4716,
    /// `PUBLIC KEY`, as OpenSSL uses it. It has no comment.
    Pem,
}

/// `blob` is a valid plain key of this type.
pub(crate) fn public_file(blob: &[u8], key_type: &str, format: PublicKeyFormat, comment: &str) -> CryptoResult<String> {
    // It is one line of the file.
    let comment = comment.replace(char::is_control, " ");
    let comment = comment.trim();
    match format {
        PublicKeyFormat::OpenSsh => {
            let space = if comment.is_empty() { "" } else { " " };
            Ok(format!("{key_type} {}{space}{comment}\n", BASE64.encode(blob)))
        }
        PublicKeyFormat::Rfc4716 => {
            let mut file = "---- BEGIN SSH2 PUBLIC KEY ----\n".to_owned();
            if !comment.is_empty() {
                // Lines have at most 72 bytes; a backslash continues one.
                let mut len = 0;
                for character in format!("Comment: \"{comment}\"").chars() {
                    if len + character.len_utf8() > 71 {
                        file.push_str("\\\n");
                        len = 0;
                    }
                    file.push(character);
                    len += character.len_utf8();
                }
                file.push('\n');
            }
            file.push_str(&in_lines(blob));
            file.push_str("---- END SSH2 PUBLIC KEY ----\n");
            Ok(file)
        }
        PublicKeyFormat::Pem => {
            let mut src = ReadCursor::new(blob);
            src.read_string()?;
            let mut algorithm = Zeroizing::new(Vec::new());
            // The number of unused bits, none, comes first.
            let mut key = vec![0];
            if key_type == SSH_RSA {
                write_der(&mut algorithm, OBJECT_IDENTIFIER, RSA_ENCRYPTION);
                write_der(&mut algorithm, NULL, &[]);
                let exponent = src.read_string()?;
                let mut numbers = Zeroizing::new(Vec::new());
                write_der(&mut numbers, INTEGER, src.read_string()?);
                write_der(&mut numbers, INTEGER, exponent);
                key.extend_from_slice(&sequence(&numbers));
            } else if key_type == SSH_ED25519 {
                write_der(&mut algorithm, OBJECT_IDENTIFIER, ED25519);
                key.extend_from_slice(src.read_string()?);
            } else {
                let (oid, ..) = CURVES
                    .iter()
                    .find(|(_, name, _)| *name == key_type)
                    .ok_or_else(|| CryptoError::unsupported(key_type))?;
                write_der(&mut algorithm, OBJECT_IDENTIFIER, EC_PUBLIC_KEY);
                write_der(&mut algorithm, OBJECT_IDENTIFIER, oid);
                src.read_string()?;
                key.extend_from_slice(src.read_string()?);
            }
            let mut fields = sequence(&algorithm);
            write_der(&mut fields, BIT_STRING, &key);
            Ok(to_pem("PUBLIC KEY", "", &sequence(&fields)).to_string())
        }
    }
}

fn sequence(fields: &[u8]) -> Secret {
    let mut file = Zeroizing::new(Vec::new());
    write_der(&mut file, SEQUENCE, fields);
    file
}

/// Base64 in lines of 64.
fn in_lines(data: &[u8]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(BASE64.encode(data));
    let mut lines = Zeroizing::new(String::with_capacity(encoded.len() + encoded.len() / 64 + 1));
    for (index, digit) in encoded.chars().enumerate() {
        if index > 0 && index.is_multiple_of(64) {
            lines.push('\n');
        }
        lines.push(digit);
    }
    lines.push('\n');
    lines
}

fn to_pem(label: &str, headers: &str, data: &[u8]) -> Zeroizing<String> {
    let body = in_lines(data);
    Zeroizing::new(format!(
        "-----BEGIN {label}-----\n{headers}{}-----END {label}-----\n",
        body.as_str()
    ))
}

fn encode_hex(data: &[u8], uppercase: bool) -> String {
    data.iter()
        .map(|byte| {
            if uppercase {
                format!("{byte:02X}")
            } else {
                format!("{byte:02x}")
            }
        })
        .collect()
}

fn pad(mut data: Secret) -> Secret {
    let len = AES_BLOCK - data.len() % AES_BLOCK;
    data.extend(core::iter::repeat_n(len.to_le_bytes()[0], len));
    data
}

fn encrypt_aes256_cbc(key: &[u8], iv: [u8; AES_BLOCK], mut data: Secret) -> CryptoResult<Secret> {
    let cipher = <aes::Aes256 as KeyInit>::new_from_slice(key).map_err(|_| damaged())?;
    let mut previous = iv;
    for block in data.as_chunks_mut::<AES_BLOCK>().0 {
        block.iter_mut().zip(previous).for_each(|(byte, mask)| *byte ^= mask);
        cipher.encrypt_block(block.into());
        previous = *block;
    }
    Ok(data)
}

fn encrypt_pkcs8(key: &Secret, passphrase: &str, rounds: u32) -> CryptoResult<Secret> {
    if !(1..=MAX_ITERATIONS).contains(&rounds) {
        return Err(CryptoError::unsupported(format!("{rounds} rounds of PBKDF2")));
    }
    let (salt, iv) = (random::<16>()?, random::<AES_BLOCK>()?);
    let mut derived = Zeroizing::new([0; 32]);
    pbkdf2::<Hmac<sha2::Sha256>>(passphrase.as_bytes(), &salt, rounds, derived.as_mut_slice())?;
    let data = encrypt_aes256_cbc(derived.as_slice(), iv, pad(key.clone()))?;

    let new = || Zeroizing::new(Vec::new());
    let (mut hash, mut derivation, mut kdf, mut cipher, mut parameters, mut scheme, mut info) =
        (new(), new(), new(), new(), new(), new(), new());
    write_der(&mut hash, OBJECT_IDENTIFIER, HMAC_SHA256);
    write_der(&mut hash, NULL, &[]);
    write_der(&mut derivation, OCTET_STRING, &salt);
    // One more digit in front, so that it is positive.
    let rounds = [&[0][..], &rounds.to_be_bytes()].concat();
    let zeros = rounds
        .windows(2)
        .take_while(|pair| pair[0] == 0 && pair[1] < 0x80)
        .count();
    write_der(&mut derivation, INTEGER, &rounds[zeros..]);
    write_der(&mut derivation, SEQUENCE, &hash);
    write_der(&mut kdf, OBJECT_IDENTIFIER, PBKDF2);
    write_der(&mut kdf, SEQUENCE, &derivation);
    write_der(&mut cipher, OBJECT_IDENTIFIER, &[AES, &[42]].concat());
    write_der(&mut cipher, OCTET_STRING, &iv);
    write_der(&mut parameters, SEQUENCE, &kdf);
    write_der(&mut parameters, SEQUENCE, &cipher);
    write_der(&mut scheme, OBJECT_IDENTIFIER, PBES2);
    write_der(&mut scheme, SEQUENCE, &parameters);
    write_der(&mut info, SEQUENCE, &scheme);
    write_der(&mut info, OCTET_STRING, &data);
    Ok(sequence(&info))
}

/// SHA-1 of the prefix and the passphrase.
fn putty_hash(prefix: &[u8], passphrase: &str) -> Secret {
    let mut data = Zeroizing::new(prefix.to_vec());
    data.extend_from_slice(passphrase.as_bytes());
    Zeroizing::new(HashAlgorithm::SHA1.digest(&data))
}

/// The key of AES in version 2.
fn putty_key(passphrase: &str) -> Secret {
    let mut key = putty_hash(&[0, 0, 0, 0], passphrase);
    key.extend_from_slice(&putty_hash(&[0, 0, 0, 1], passphrase));
    key.truncate(32);
    key
}

fn putty_mac_data(
    key_type: &str,
    encryption: &str,
    comment: &str,
    public_key: &[u8],
    private_key: &[u8],
) -> CryptoResult<Secret> {
    let mut covered = WriteBuf::new();
    covered.write_utf8(key_type)?;
    covered.write_utf8(encryption)?;
    covered.write_utf8(comment)?;
    covered.write_string(public_key)?;
    covered.write_string(private_key)?;
    Ok(Zeroizing::new(covered.into_inner()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made by PuTTYgen, with the passphrase `test`.
    const PUTTYGEN_FILE: &str = "\
PuTTY-User-Key-File-3: ssh-ed25519
Encryption: aes256-cbc
Comment: eddsa-key-20240414
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAILd1uFfzk6dLkf9HbdczyiLRnIz5d0fq0mRS5Nvp
e9w7
Key-Derivation: Argon2id
Argon2-Memory: 8192
Argon2-Passes: 34
Argon2-Parallelism: 1
Argon2-Salt: 1bd64491165a5ffff844c1e73b9b736c
Private-Lines: 1
2p+AZMIN7Zne1yD4FBB1dRDEiZq2Vz9Yys2AN2Fr3qo00SGWecBuUfHKugg7fL8e
Private-MAC: e0afdd77086fee3d602fbae6f9dd7d2dbfb2f4c3f93d110341e30e8d352e15ef
";

    /// Made by the C# port, with the passphrase `pass phrase é`.
    const CSHARP_FILE: &str = "\
PuTTY-User-Key-File-3: ssh-ed25519
Encryption: aes256-cbc
Comment: from C#
Public-Lines: 2
AAAAC3NzaC1lZDI1NTE5AAAAIHkeTzsqxRMLMTllXssjmW43rbkj9gaAJuYIEqlN
P5Jc
Key-Derivation: Argon2id
Argon2-Memory: 8192
Argon2-Passes: 34
Argon2-Parallelism: 1
Argon2-Salt: dd9de0f3f352a3db08ca66947cc70077
Private-Lines: 1
o/M9BP6EtU9IYFoZ7pRJYRs0BkKIY5Jip33IV/8Hwd5wOrSWVVhTfgam9YlbmumW
Private-MAC: f06a192dc1590e2a6c5b8f71ffe2698555f767ab16b08b819204de744c38dd96
";

    fn pem(label: &str, data: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            BASE64.encode(data)
        )
    }

    /// The keys of each type, in each form of file that picky writes.
    fn files() -> Vec<(UserKey, &'static str, Vec<u8>)> {
        use picky::key::EdAlgorithm;

        let mut files = Vec::new();
        for key in [
            PrivateKey::generate_rsa(1024).unwrap(),
            PrivateKey::generate_ec(EcCurve::NistP256).unwrap(),
            PrivateKey::generate_ec(EcCurve::NistP384).unwrap(),
            PrivateKey::generate_ec(EcCurve::NistP521).unwrap(),
            PrivateKey::generate_ed(EdAlgorithm::Ed25519, false).unwrap(),
        ] {
            let pkcs8 = key.to_pkcs8().unwrap();
            let expected = from_picky(key.clone()).unwrap();
            if expected.key_type() == SSH_RSA {
                files.push((expected.clone(), "RSA PRIVATE KEY", key.to_pkcs1().unwrap()));
            }
            files.push((expected, "PRIVATE KEY", pkcs8));
        }
        files
    }

    #[test]
    fn plain_files_and_damaged_ones() {
        for (expected, label, mut data) in files() {
            let key = UserKey::parse(&pem(label, &data), Some("not needed")).unwrap();
            assert_eq!(key.public_key_blob(), expected.public_key_blob());
            let algorithm = key.signature_algorithm(None);
            let signature = key.sign(algorithm, b"data").unwrap();
            crate::HostKey::parse(expected.public_key_blob())
                .unwrap()
                .verify(algorithm, b"data", &signature)
                .unwrap();

            // No panic, whatever comes out.
            for len in 0..data.len() {
                assert!(UserKey::parse(&pem(label, &data[..len]), None).is_err());
            }
            // An RSA key takes long to check: some of its numbers are enough.
            let step = if expected.key_type() == SSH_RSA { 7 } else { 1 };
            for at in (0..data.len()).step_by(step) {
                for flip in [0x01, 0x80, 0xff] {
                    data[at] ^= flip;
                    if let Ok(key) = UserKey::parse(&pem(label, &data), None) {
                        let _ = key.sign(key.signature_algorithm(None), b"data");
                    }
                    data[at] ^= flip;
                }
            }
        }
    }

    /// RFC 6070, and RFC 7914 section 11.
    #[test]
    fn pbkdf2_vectors() {
        let mut key = [0; 25];
        pbkdf2::<Hmac<sha1::Sha1>>(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut key,
        )
        .unwrap();
        assert_eq!(
            key.as_slice(),
            crate::test_util::hex("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")
        );
        let mut key = [0; 64];
        pbkdf2::<Hmac<sha2::Sha256>>(b"passwd", b"salt", 1, &mut key).unwrap();
        assert_eq!(
            key.as_slice(),
            crate::test_util::hex(
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc
                 49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
            )
        );
    }

    #[test]
    fn other_files_are_named() {
        for (text, expected) in [
            ("ssh-ed25519 AAAA", "not a private key file"),
            (&pem("DSA PRIVATE KEY", b"x"), "DSA PRIVATE KEY"),
            (&pem("RSA PRIVATE KEY", b"x"), "damaged"),
            (&pem("ENCRYPTED PRIVATE KEY", b"x"), "needs a passphrase"),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,00\n\nAAAA\n-----END",
                "not a private key file",
            ),
            ("PuTTY-User-Key-File-1: ssh-rsa\n", "this version"),
            ("PuTTY-User-Key-File-2: ssh-rsa\nEncryption: x\n", "damaged"),
        ] {
            let error = UserKey::parse(text, None).unwrap_err().to_string();
            assert!(error.contains(expected), "{text}: {error}");
        }
        let old = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let error = UserKey::parse(old, Some("x")).unwrap_err().to_string();
        assert!(error.contains("DES-EDE3-CBC"), "{error}");
    }

    #[test]
    fn putty_version_3_of_others() {
        for (text, passphrase, comment) in [
            (PUTTYGEN_FILE, "test", "eddsa-key-20240414"),
            (CSHARP_FILE, "pass phrase é", "from C#"),
        ] {
            let key = UserKey::parse(text, Some(passphrase)).unwrap();
            assert_eq!(key.comment(), comment);
            assert_eq!(key.key_type(), SSH_ED25519);
            UserKey::parse(&text.replace('\n', "\r\n"), Some(passphrase)).unwrap();
        }
    }

    #[test]
    fn putty_version_3_kinds_and_changes() {
        let secret = Some("a secret");
        let key = UserKey::generate_ed25519().unwrap().with_comment("a comment");
        for (name, algorithm) in Argon2::KINDS {
            let argon2 = Argon2 {
                algorithm,
                memory: 64,
                passes: 3,
                lanes: 2,
                salt: random::<16>().unwrap().to_vec(),
            };
            let text = key.to_putty(secret, Some(argon2)).unwrap();
            assert!(text.contains(&format!("Key-Derivation: {name}\n")));
            let read = UserKey::parse(&text, secret).unwrap();
            assert_eq!(read.public_key_blob(), key.public_key_blob());
            for wrong in [None, Some("wrong")] {
                let error = UserKey::parse(&text, wrong).unwrap_err().to_string();
                assert!(error.contains("passphrase"), "{error}");
            }

            // The last digit of the MAC, a comment, and the numbers of Argon2, which the MAC covers through its key.
            let mut changed_mac = text.trim_end().to_owned();
            let digit = if changed_mac.pop() == Some('0') { '1' } else { '0' };
            changed_mac.push(digit);
            for changed in [
                changed_mac,
                text.replace("a comment", "another"),
                text.replace("Memory: 64", "Memory: 65"),
                text.replace("Passes: 3", "Passes: 4"),
                text.replace("Parallelism: 2", "Parallelism: 1"),
            ] {
                assert_ne!(changed, *text);
                let error = UserKey::parse(&changed, secret).unwrap_err().to_string();
                assert!(error.contains("passphrase is wrong"), "{error}");
            }
            for (from, to) in [
                ("Memory: 64", "Memory: 262145"),
                ("Memory: 64", "Memory: 4294967295"),
                ("Memory: 64", "Memory: 15"),
                ("Passes: 3", "Passes: 131073"),
                ("Passes: 3", "Passes: 4294967295"),
                ("Passes: 3", "Passes: 0"),
                ("Parallelism: 2", "Parallelism: 65"),
                ("Parallelism: 2", "Parallelism: 0"),
            ] {
                let error = UserKey::parse(&text.replace(from, to), secret).unwrap_err().to_string();
                assert!(error.contains("KiB"), "{to}: {error}");
            }
            for (from, to) in [
                ("Memory: 64", "Memory: 4294967296"),
                ("Memory: 64", "Memory: -1"),
                ("Argon2-Salt: ", "Argon2-Salt: x"),
                ("Argon2-Passes", "Argon2-Other"),
            ] {
                assert!(UserKey::parse(&text.replace(from, to), secret).is_err(), "{to}");
            }
            let other = text.replace(&format!("Derivation: {name}\n"), "Derivation: scrypt\n");
            assert!(UserKey::parse(&other, secret).is_err());
        }
    }

    #[test]
    fn written_files_are_read_back() {
        for kind in [
            UserKeyKind::Ed25519,
            UserKeyKind::EcdsaNistP256,
            UserKeyKind::EcdsaNistP384,
            UserKeyKind::EcdsaNistP521,
            UserKeyKind::Rsa { bits: 2048 },
        ] {
            let key = UserKey::generate(kind).unwrap().with_comment("a comment: with a colon");
            for (format, rounds) in [
                (KeyFileFormat::OpenSsh, Some(1)),
                (KeyFileFormat::Pkcs8, Some(130)),
                (KeyFileFormat::Pem, None),
                (KeyFileFormat::Putty, None),
                (KeyFileFormat::Putty3, None),
            ] {
                if (kind, format) == (UserKeyKind::Ed25519, KeyFileFormat::Pem) {
                    assert!(key.to_file(format, None, None).is_err());
                    continue;
                }
                for passphrase in [None, Some("a secret")] {
                    let text = key.to_file(format, passphrase, rounds).unwrap();
                    let read = UserKey::parse(&text, passphrase).unwrap_or_else(|e| panic!("{kind:?} {format:?}: {e}"));
                    assert_eq!(read.public_key_blob(), key.public_key_blob());
                    if matches!(
                        format,
                        KeyFileFormat::OpenSsh | KeyFileFormat::Putty | KeyFileFormat::Putty3
                    ) {
                        assert_eq!(read.comment(), key.comment());
                    }
                    if passphrase.is_some() {
                        for wrong in [None, Some("wrong")] {
                            let error = UserKey::parse(&text, wrong).unwrap_err().to_string();
                            assert!(error.contains("passphrase"), "{error}");
                        }
                    }
                }
            }
        }
        assert!(UserKey::generate(UserKeyKind::Rsa { bits: 1024 }).is_err());
    }
}
