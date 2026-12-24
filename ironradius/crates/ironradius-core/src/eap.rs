use crate::attribute::MAX_VALUE_LEN;
use crate::{Attribute, AttributeKind, Result};

/// An EAP message in as many `EAP-Message` attributes as it takes ([RFC 3579] section 3.1). This library passes EAP through
/// and implements none of its methods.
///
/// [RFC 3579]: https://www.rfc-editor.org/rfc/rfc3579
pub fn split_eap(message: &[u8]) -> Result<Vec<Attribute>> {
    message
        .chunks(MAX_VALUE_LEN)
        .map(|part| Attribute::new(AttributeKind::EAP_MESSAGE, part))
        .collect()
}

/// The EAP message in the attributes.
pub fn eap_message(attributes: &[Attribute]) -> Option<Vec<u8>> {
    let mut parts = attributes
        .iter()
        .filter(|a| a.kind() == AttributeKind::EAP_MESSAGE)
        .peekable();
    parts.peek()?;
    Some(parts.flat_map(|a| a.value().iter().copied()).collect())
}
