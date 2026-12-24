//! The values that the shared secret hides: `User-Password` ([RFC 2865] section 5.2), and `Tunnel-Password`
//! ([RFC 2868] section 3.5) and Microsoft's MPPE keys ([RFC 2548] section 2.4), which have a salt.
//!
//! [RFC 2865]: https://www.rfc-editor.org/rfc/rfc2865
//! [RFC 2868]: https://www.rfc-editor.org/rfc/rfc2868
//! [RFC 2548]: https://www.rfc-editor.org/rfc/rfc2548

use md5::{Digest as _, Md5};
use zeroize::Zeroizing;

use crate::{Attribute, AttributeKind, Error, Result, Secret, VENDOR_MICROSOFT, mschap};

/// The longest password of `User-Password`.
const MAX_PASSWORD_LEN: usize = 128;

/// A value of an answer that the shared secret hides on the wire, and that is readable here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protected {
    /// `Tunnel-Password`, for the tunnel that the tag names.
    TunnelPassword { tag: u8, value: Secret },
    /// `MS-MPPE-Send-Key`.
    MppeSendKey(Secret),
    /// `MS-MPPE-Recv-Key`.
    MppeRecvKey(Secret),
}

pub(crate) fn hide_password(password: &Secret, secret: &Secret, authenticator: [u8; 16]) -> Result<Attribute> {
    let password = password.as_bytes();
    if password.len() > MAX_PASSWORD_LEN {
        return Err(Error::TooLong {
            what: "password",
            len: password.len(),
            max: MAX_PASSWORD_LEN,
        });
    }
    // Zeros fill it up, so they cannot be told from zeros at its end.
    if password.ends_with(&[0]) {
        return Err(Error::malformed("password", "it ends with a zero byte"));
    }
    let mut padded = Zeroizing::new(password.to_vec());
    padded.resize(password.len().next_multiple_of(16).max(16), 0);
    Attribute::new(
        AttributeKind::USER_PASSWORD,
        apply(&padded, secret, &authenticator, true).to_vec(),
    )
}

pub(crate) fn show_password(value: &[u8], secret: &Secret, authenticator: [u8; 16]) -> Result<Secret> {
    if value.is_empty() || value.len() > MAX_PASSWORD_LEN || !value.len().is_multiple_of(16) {
        return Err(Error::malformed(
            "User-Password",
            format!("a length of {}", value.len()),
        ));
    }
    let plain = apply(value, secret, &authenticator, false);
    let len = plain.iter().rposition(|byte| *byte != 0).map_or(0, |last| last + 1);
    Ok(Secret::new(&plain[..len]))
}

/// Each block is mixed with a hash of the secret and the hidden block before it, or `start` for the first.
fn apply(data: &[u8], secret: &Secret, start: &[u8], hides: bool) -> Zeroizing<Vec<u8>> {
    let mut result = Zeroizing::new(data.to_vec());
    let mut previous = start.to_vec();
    for (block, original) in result.chunks_mut(16).zip(data.chunks(16)) {
        let hash = Md5::new()
            .chain_update(secret.as_bytes())
            .chain_update(&previous)
            .finalize();
        block.iter_mut().zip(hash).for_each(|(byte, mask)| *byte ^= mask);
        previous = if hides { block.to_vec() } else { original.to_vec() };
    }
    result
}

/// With a salt: the length, the value, and zeros up to a whole block.
fn hide_salted(value: &Secret, salt: [u8; 2], secret: &Secret, authenticator: [u8; 16]) -> Result<Vec<u8>> {
    // What is left for whole blocks in a vendor attribute.
    const MAX: usize = 239;
    let value = value.as_bytes();
    let too_long = || Error::TooLong {
        what: "protected value",
        len: value.len(),
        max: MAX,
    };
    if value.len() > MAX {
        return Err(too_long());
    }
    let mut plain = Zeroizing::new(vec![u8::try_from(value.len()).map_err(|_| too_long())?]);
    plain.extend(value);
    let padded = plain.len().next_multiple_of(16);
    plain.resize(padded, 0);
    let mut result = salt.to_vec();
    result.extend(apply(&plain, secret, &[authenticator.as_slice(), &salt].concat(), true).iter());
    Ok(result)
}

fn show_salted(value: &[u8], secret: &Secret, authenticator: [u8; 16]) -> Result<Secret> {
    let malformed = || Error::malformed("protected value", format!("{} bytes that do not fit", value.len()));
    let (salt, hidden) = value.split_first_chunk::<2>().ok_or_else(malformed)?;
    if hidden.is_empty() || !hidden.len().is_multiple_of(16) {
        return Err(malformed());
    }
    let plain = apply(hidden, secret, &[authenticator.as_slice(), salt].concat(), false);
    let value = plain.get(1..=usize::from(plain[0])).ok_or_else(malformed)?;
    Ok(Secret::new(value))
}

/// Moves the hidden values out of the attributes of an answer.
pub(crate) fn show_all(
    attributes: Vec<Attribute>,
    secret: &Secret,
    authenticator: [u8; 16],
) -> Result<(Vec<Attribute>, Vec<Protected>)> {
    let mut plain = Vec::new();
    let mut protected = Vec::new();
    for attribute in attributes {
        if attribute.kind() == AttributeKind::TUNNEL_PASSWORD {
            let Some((&tag, value)) = attribute.value().split_first() else {
                return Err(Error::malformed("Tunnel-Password", "it is empty"));
            };
            protected.push(Protected::TunnelPassword {
                tag,
                value: show_salted(value, secret, authenticator)?,
            });
            continue;
        }
        let keys = |kind| [mschap::MPPE_SEND_KEY, mschap::MPPE_RECV_KEY].contains(&kind);
        match attribute.vendor_attributes() {
            Some(inner) if inner.iter().any(|a| a.vendor == VENDOR_MICROSOFT && keys(a.kind)) => {
                for one in inner {
                    match one.kind {
                        mschap::MPPE_SEND_KEY => {
                            protected.push(Protected::MppeSendKey(show_salted(one.value, secret, authenticator)?))
                        }
                        mschap::MPPE_RECV_KEY => {
                            protected.push(Protected::MppeRecvKey(show_salted(one.value, secret, authenticator)?))
                        }
                        kind => plain.push(Attribute::vendor(one.vendor, kind, one.value)?),
                    }
                }
            }
            _ => plain.push(attribute),
        }
    }
    Ok((plain, protected))
}

pub(crate) fn hide_all(protected: &[Protected], secret: &Secret, authenticator: [u8; 16]) -> Result<Vec<Attribute>> {
    let start = u16::from_be_bytes(crate::random()?);
    (0u16..)
        .zip(protected)
        .map(|(index, protected)| {
            // The first bit is set, and no two in a packet are the same.
            let salt = (start.wrapping_add(index) | 0x8000).to_be_bytes();
            let hide = |value| hide_salted(value, salt, secret, authenticator);
            match protected {
                Protected::TunnelPassword { tag, value } => {
                    let mut bytes = vec![*tag];
                    bytes.extend(hide(value)?);
                    Attribute::new(AttributeKind::TUNNEL_PASSWORD, bytes)
                }
                Protected::MppeSendKey(key) => Attribute::vendor(VENDOR_MICROSOFT, mschap::MPPE_SEND_KEY, &hide(key)?),
                Protected::MppeRecvKey(key) => Attribute::vendor(VENDOR_MICROSOFT, mschap::MPPE_RECV_KEY, &hide(key)?),
            }
        })
        .collect()
}
