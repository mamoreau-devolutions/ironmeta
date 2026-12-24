use md5::{Digest as _, Md5};
use subtle::ConstantTimeEq as _;

use crate::attribute::find;
use crate::{Attribute, AttributeKind, Result, Secret};

/// `CHAP-Password` and `CHAP-Challenge` ([RFC 2865] sections 2.2, 5.3 and 5.40).
///
/// [RFC 2865]: https://www.rfc-editor.org/rfc/rfc2865
pub fn chap_password(password: &Secret, identifier: u8, challenge: &[u8]) -> Result<[Attribute; 2]> {
    let mut value = vec![identifier];
    value.extend(hash(password, identifier, challenge));
    Ok([
        Attribute::new(AttributeKind::CHAP_PASSWORD, value)?,
        Attribute::new(AttributeKind::CHAP_CHALLENGE, challenge)?,
    ])
}

/// Whether the attributes of a [`Received`](crate::Received) request prove that the user knows `password`; `None` when they
/// have no CHAP.
pub fn verify_chap(attributes: &[Attribute], password: &Secret) -> Option<bool> {
    let value = find(attributes, AttributeKind::CHAP_PASSWORD)?;
    let challenge = find(attributes, AttributeKind::CHAP_CHALLENGE)?;
    let Some((&identifier, found)) = value.split_first() else {
        return Some(false);
    };
    Some(hash(password, identifier, challenge).ct_eq(found).into())
}

fn hash(password: &Secret, identifier: u8, challenge: &[u8]) -> [u8; 16] {
    Md5::new()
        .chain_update([identifier])
        .chain_update(password.as_bytes())
        .chain_update(challenge)
        .finalize()
        .into()
}
