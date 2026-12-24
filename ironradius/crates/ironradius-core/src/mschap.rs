//! MS-CHAPv2 ([RFC 2759]) in the attributes of Microsoft's ([RFC 2548]).
//!
//! It proves the password both ways without sending it, but its DES can be broken: who records an exchange outside of TLS can
//! find the NT hash of the password.
//!
//! [RFC 2759]: https://www.rfc-editor.org/rfc/rfc2759
//! [RFC 2548]: https://www.rfc-editor.org/rfc/rfc2548

use core::fmt::Write as _;

use des::Des;
use des::cipher::{BlockCipherEncrypt as _, KeyInit as _};
use md4::Md4;
use sha1::{Digest as _, Sha1};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::attribute::find_microsoft;
use crate::{Attribute, Error, Result, Secret, VENDOR_MICROSOFT};

/// `MS-CHAP-Error`.
pub const ERROR: u8 = 2;
/// `MS-CHAP-Challenge`.
pub const CHALLENGE: u8 = 11;
/// `MS-MPPE-Send-Key`.
pub const MPPE_SEND_KEY: u8 = 16;
/// `MS-MPPE-Recv-Key`.
pub const MPPE_RECV_KEY: u8 = 17;
/// `MS-CHAP2-Response`.
pub const RESPONSE: u8 = 25;
/// `MS-CHAP2-Success`.
pub const SUCCESS: u8 = 26;

type Hash = Zeroizing<[u8; 16]>;

/// `MS-CHAP-Challenge` and `MS-CHAP2-Response`, and what the server must answer in `MS-CHAP2-Success`.
pub fn respond(
    user: &str,
    password: &Secret,
    identifier: u8,
    challenge: [u8; 16],
    peer_challenge: [u8; 16],
) -> Result<([Attribute; 2], String)> {
    let hash = nt_hash(password)?;
    let challenge_hash = challenge_hash(peer_challenge, challenge, user);
    let response = nt_response(&hash, challenge_hash);
    let mut value = vec![identifier, 0];
    value.extend(peer_challenge);
    value.extend([0; 8]);
    value.extend(response);
    Ok((
        [
            Attribute::vendor(VENDOR_MICROSOFT, CHALLENGE, &challenge)?,
            Attribute::vendor(VENDOR_MICROSOFT, RESPONSE, &value)?,
        ],
        authenticator_response(&hash, response, challenge_hash),
    ))
}

/// The server's side: `None` when the request has no MS-CHAPv2, `Some(None)` when the password is another, and else the
/// `MS-CHAP2-Success` of the answer.
pub fn verify(attributes: &[Attribute], user: &str, password: &Secret) -> Result<Option<Option<Attribute>>> {
    let (Some(challenge), Some(value)) = (
        find_microsoft(attributes, CHALLENGE),
        find_microsoft(attributes, RESPONSE),
    ) else {
        return Ok(None);
    };
    let malformed = || Error::malformed("MS-CHAPv2", "a challenge or a response of another length");
    let challenge = <[u8; 16]>::try_from(challenge).map_err(|_| malformed())?;
    let value = <[u8; 50]>::try_from(value).map_err(|_| malformed())?;
    let mut peer_challenge = [0; 16];
    peer_challenge.copy_from_slice(&value[2..18]);
    let hash = nt_hash(password)?;
    let challenge_hash = challenge_hash(peer_challenge, challenge, user);
    let response = nt_response(&hash, challenge_hash);
    if !bool::from(response.ct_eq(&value[26..])) {
        return Ok(Some(None));
    }
    let mut success = vec![value[0]];
    success.extend(authenticator_response(&hash, response, challenge_hash).bytes());
    Attribute::vendor(VENDOR_MICROSOFT, SUCCESS, &success).map(|success| Some(Some(success)))
}

/// Whether `MS-CHAP2-Success` is `expected`, from [`respond`]; `None` when there is none.
pub(crate) fn check_success(attributes: &[Attribute], expected: &str) -> Option<bool> {
    let value = find_microsoft(attributes, SUCCESS)?;
    // An identifier, `S=` with 40 digits, and a message.
    let found = value.get(1..=expected.len()).unwrap_or_default();
    Some(found.ct_eq(expected.as_bytes()).into())
}

/// `MS-CHAP-Error` of a refusal, such as `E=691 R=0 ...` for a wrong password and `E=648` for one that has expired.
pub fn error(attributes: &[Attribute]) -> Option<String> {
    let value = find_microsoft(attributes, ERROR)?;
    // Some servers leave the identifier out.
    let start = usize::from(!value.starts_with(b"E="));
    Some(String::from_utf8_lossy(value.get(start..)?).into_owned())
}

/// The number after `E=` in an [`error`].
pub fn error_code(error: &str) -> Option<u32> {
    error
        .split_whitespace()
        .find_map(|word| word.strip_prefix("E="))?
        .parse()
        .ok()
}

fn nt_hash(password: &Secret) -> Result<Hash> {
    let text = core::str::from_utf8(password.as_bytes())
        .map_err(|_| Error::malformed("password", "it is not UTF-8, which MS-CHAPv2 needs"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() * 2));
    text.encode_utf16().for_each(|unit| bytes.extend(unit.to_le_bytes()));
    Ok(Zeroizing::new(Md4::digest(bytes.as_slice()).into()))
}

/// The name counts without its domain ([RFC 2759] section 4).
///
/// [RFC 2759]: https://www.rfc-editor.org/rfc/rfc2759
fn challenge_hash(peer_challenge: [u8; 16], challenge: [u8; 16], user: &str) -> [u8; 8] {
    let user = user.rsplit_once('\\').map_or(user, |(_, user)| user);
    let hash = Sha1::new()
        .chain_update(peer_challenge)
        .chain_update(challenge)
        .chain_update(user)
        .finalize();
    let mut result = [0; 8];
    result.copy_from_slice(&hash[..8]);
    result
}

fn nt_response(hash: &Hash, challenge: [u8; 8]) -> [u8; 24] {
    let mut padded = Zeroizing::new([0; 21]);
    padded[..16].copy_from_slice(hash.as_slice());
    let mut response = [0; 24];
    for (key, block) in padded.chunks(7).zip(response.chunks_mut(8)) {
        block.copy_from_slice(&des(key, challenge));
    }
    response
}

/// DES with a key of 56 bits, which are spread to the first seven of each byte.
fn des(key: &[u8], block: [u8; 8]) -> [u8; 8] {
    let bits = key.iter().fold(0, |bits, byte| bits << 8 | u64::from(*byte));
    let mut spread = Zeroizing::new([0; 8]);
    for (shift, byte) in (0..8).rev().zip(spread.iter_mut()) {
        *byte = ((bits >> (shift * 7)) << 1).to_le_bytes()[0];
    }
    let mut block = block.into();
    Des::new((&*spread).into()).encrypt_block(&mut block);
    block.into()
}

fn authenticator_response(hash: &Hash, response: [u8; 24], challenge: [u8; 8]) -> String {
    let hash_of_hash = Zeroizing::new(<[u8; 16]>::from(Md4::digest(hash.as_slice())));
    let digest = Sha1::new()
        .chain_update(hash_of_hash.as_slice())
        .chain_update(response)
        .chain_update(b"Magic server to client signing constant")
        .finalize();
    let digest = Sha1::new()
        .chain_update(digest)
        .chain_update(challenge)
        .chain_update(b"Pad to make it do more than one iteration")
        .finalize();
    digest.iter().fold(String::from("S="), |mut text, byte| {
        let _ = write!(text, "{byte:02X}");
        text
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of RFC 2759, section 9.2.
    #[test]
    fn example() {
        let challenge = *b"[]|}{?/><,`!2&&(";
        let peer_challenge = *b"!@#$%^&*()_+:3|~";
        let password = Secret::from("clientPass");
        assert_eq!(
            challenge_hash(peer_challenge, challenge, "DOMAIN\\User"),
            [0xD0, 0x2E, 0x43, 0x86, 0xBC, 0xE9, 0x12, 0x26]
        );
        let (attributes, expected) = respond("User", &password, 7, challenge, peer_challenge).unwrap();
        assert_eq!(expected, "S=407A5589115FD0D6209F510FE9C04566932CDA56");
        assert_eq!(
            find_microsoft(&attributes, RESPONSE).unwrap()[26..],
            [
                0x82, 0x30, 0x9E, 0xCD, 0x8D, 0x70, 0x8B, 0x5E, 0xA0, 0x8F, 0xAA, 0x39, 0x81, 0xCD, 0x83, 0x54, 0x42,
                0x33, 0x11, 0x4A, 0x3D, 0x85, 0xD6, 0xDF
            ]
        );
        let success = verify(&attributes, "User", &password).unwrap().unwrap().unwrap();
        assert_eq!(check_success(&[success], &expected), Some(true));
        assert_eq!(check_success(&attributes, &expected), None);
        assert_eq!(verify(&attributes, "User", &"other".into()).unwrap(), Some(None));
        assert_eq!(verify(&attributes, "Other", &password).unwrap(), Some(None));
        assert_eq!(verify(&attributes[..1], "User", &password).unwrap(), None);
        let short = Attribute::vendor(VENDOR_MICROSOFT, RESPONSE, &[0; 49]).unwrap();
        assert!(verify(&[attributes[0].clone(), short], "User", &password).is_err());
        let short = Attribute::vendor(VENDOR_MICROSOFT, SUCCESS, b"\x07S=40").unwrap();
        assert_eq!(check_success(&[short], &expected), Some(false));
    }

    #[test]
    fn errors() {
        for text in ["\x07E=648 R=0 C=00 V=3 M=expired", "E=648 R=0"] {
            let attribute = Attribute::vendor(VENDOR_MICROSOFT, ERROR, text.as_bytes()).unwrap();
            assert_eq!(error_code(&error(&[attribute]).unwrap()), Some(648));
        }
        assert_eq!(error_code("R=1"), None);
    }
}
