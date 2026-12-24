//! The two checksums of a packet: the authenticator of the header, and `Message-Authenticator`.

use hmac::{Hmac, KeyInit as _, Mac as _};
use md5::{Digest as _, Md5};
use subtle::ConstantTimeEq as _;

use crate::{Attribute, AttributeKind, Error, Packet, Result, Secret};

/// MD5 over the packet with `authenticator` in its header, and the secret.
pub(crate) fn header(packet: &Packet, authenticator: [u8; 16], secret: &Secret) -> Result<[u8; 16]> {
    let mut packet = packet.clone();
    packet.authenticator = authenticator;
    Ok(Md5::new()
        .chain_update(packet.encode()?)
        .chain_update(secret.as_bytes())
        .finalize()
        .into())
}

/// Puts a `Message-Authenticator` first, where it also protects against a collision of MD5 (CVE-2024-3596).
pub(crate) fn add_message_authenticator(packet: &mut Packet, authenticator: [u8; 16], secret: &Secret) -> Result<()> {
    let kind = AttributeKind::MESSAGE_AUTHENTICATOR;
    packet.attributes.insert(0, Attribute::new(kind, [0; 16])?);
    let value = message_authenticator(packet, authenticator, secret)?;
    packet.attributes[0] = Attribute::new(kind, value)?;
    Ok(())
}

/// Whether the packet has one, which must be right with one of these authenticators in the header.
pub(crate) fn check_message_authenticator(
    packet: &Packet,
    authenticators: &[[u8; 16]],
    secret: &Secret,
) -> Result<bool> {
    let mut found = packet
        .attributes
        .iter()
        .filter(|a| a.kind() == AttributeKind::MESSAGE_AUTHENTICATOR);
    let Some(attribute) = found.next() else {
        return Ok(false);
    };
    if found.next().is_some() || attribute.value().len() != 16 {
        return Err(Error::malformed(
            "Message-Authenticator",
            "there are two, or it is not 16 bytes long",
        ));
    }
    for authenticator in authenticators {
        let expected = message_authenticator(packet, *authenticator, secret)?;
        if bool::from(expected.ct_eq(attribute.value())) {
            return Ok(true);
        }
    }
    Err(Error::WrongMessageAuthenticator)
}

/// HMAC-MD5 over the packet with `authenticator` in its header, and zeros for the value itself.
fn message_authenticator(packet: &Packet, authenticator: [u8; 16], secret: &Secret) -> Result<[u8; 16]> {
    let mut packet = packet.clone();
    packet.authenticator = authenticator;
    for attribute in &mut packet.attributes {
        if attribute.kind() == AttributeKind::MESSAGE_AUTHENTICATOR {
            *attribute = Attribute::new(AttributeKind::MESSAGE_AUTHENTICATOR, [0; 16])?;
        }
    }
    let mac = Hmac::<Md5>::new_from_slice(secret.as_bytes()).map_err(|_| Error::EmptySecret)?;
    Ok(mac.chain_update(packet.encode()?).finalize().into_bytes().into())
}
