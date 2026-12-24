//! The forms of private key files besides OpenSSH's own: PKCS#8 and its encrypted form (PBES2), PKCS#1 and SEC1 with the old
//! encryption of PEM, and PuTTY's PPK. picky reads the keys inside. What comes from the file is checked first.

use aes::cipher::consts::U16;
use aes::cipher::{BlockCipherDecrypt, BlockSizeUser};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use ironssh_core::{Mpint, ReadCursor, WriteBuf};
use picky::hash::HashAlgorithm;
use picky::key::PrivateKey;
use picky::ssh::SshPrivateKey;
use zeroize::Zeroizing;

use crate::host_key::{MIN_RSA_BITS, SSH_ED25519, SSH_RSA};
use crate::user_key::{ECDSA_SHA2_NISTP256, ECDSA_SHA2_NISTP384, ECDSA_SHA2_NISTP521, UserKey};
use crate::{CryptoError, CryptoResult};

type Secret = Zeroizing<Vec<u8>>;

const AES_BLOCK: usize = 16;
/// What a damaged file may cost: a few seconds.
const MAX_ITERATIONS: u32 = 10_000_000;
const MAX_RSA_BITS: usize = 16384;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;

const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
/// `hmacWithSHA1`; the others differ in the last byte.
const HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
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
    /// Not read: files encrypted with 3DES, and those of PuTTY's version 3 (since 0.75) with a passphrase, which take Argon2:
    /// PuTTYgen saves version 2 as well.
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
    let mut key = Zeroizing::new(Vec::new());
    let mut digest = Zeroizing::new(Vec::new());
    while key.len() < key_len {
        digest.extend_from_slice(passphrase.as_bytes());
        digest.extend_from_slice(salt);
        digest = Zeroizing::new(HashAlgorithm::MD5.digest(&digest));
        key.extend_from_slice(&digest);
    }
    unpad(decrypt_aes_cbc(&key[..key_len], &iv, data)?)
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
        ("aes256-cbc", 2) => true,
        ("aes256-cbc", _) => {
            return Err(CryptoError::unsupported(
                "a PuTTY private key of version 3 with a passphrase, which takes Argon2",
            ));
        }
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
    let private_lines = count(field("Private-Lines")?)?;
    let mut private_key = decode_base64(lines.by_ref().take(private_lines))?;
    let mac = lines
        .next()
        .and_then(|line| line.strip_prefix("Private-MAC: "))
        .ok_or_else(damaged)?;
    let mac = decode_hex(mac.trim())?;

    let passphrase = if is_encrypted { needed(passphrase)? } else { "" };
    let sha1 = |prefix: &[u8]| {
        let mut data = Zeroizing::new(prefix.to_vec());
        data.extend_from_slice(passphrase.as_bytes());
        Zeroizing::new(HashAlgorithm::SHA1.digest(&data))
    };
    if is_encrypted {
        let mut key = sha1(&[0, 0, 0, 0]);
        key.extend_from_slice(&sha1(&[0, 0, 0, 1]));
        private_key = decrypt_aes_cbc(&key[..32], &[0; AES_BLOCK], &private_key)?;
    }

    // It covers everything, so a wrong passphrase ends here.
    let mut covered = WriteBuf::new();
    covered.write_utf8(key_type)?;
    covered.write_utf8(encryption)?;
    covered.write_utf8(comment)?;
    covered.write_string(&public_key)?;
    covered.write_string(&private_key)?;
    let covered = Zeroizing::new(covered.into_inner());
    let is_genuine = if version == 2 {
        verify_mac::<Hmac<sha1::Sha1>>(&sha1(b"putty-private-key-file-mac-key"), &covered, &mac)
    } else {
        verify_mac::<Hmac<sha2::Sha256>>(&[], &covered, &mac)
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

fn verify_mac<M: Mac + KeyInit>(key: &[u8], data: &[u8], mac: &[u8]) -> bool {
    <M as KeyInit>::new_from_slice(key).is_ok_and(|keyed| keyed.chain_update(data).verify_slice(mac).is_ok())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn pem(label: &str, data: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            BASE64.encode(data)
        )
    }

    /// The keys of each type, in each form of file that picky writes.
    fn files() -> Vec<(UserKey, &'static str, Vec<u8>)> {
        use picky::key::{EcCurve, EdAlgorithm};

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
}
