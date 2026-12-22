//! The anonymous login: the NTLM exchange of a client without a name or a password ([MS-NLMP] 3.2.5.1.2), inside
//! SPNEGO. Its messages say nothing and depend on nothing the server sends, so it needs no security library and
//! works alike on every platform.

/// `NTLMSSP_NEGOTIATE_UNICODE`, `REQUEST_TARGET`, `NTLM`, `ALWAYS_SIGN`, `EXTENDED_SESSIONSECURITY` and `128`: a
/// server's policy may refuse less, even from a client that will use none of it.
const NEGOTIATE_FLAGS: u32 = 0x2008_8205;
/// `NTLMSSP_NEGOTIATE_ANONYMOUS`.
const ANONYMOUS_FLAG: u32 = 0x0800;

/// 1.3.6.1.5.5.2, encoded.
const SPNEGO: [u8; 8] = [0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
/// 1.3.6.1.4.1.311.2.2.10, encoded.
const NTLM: [u8; 12] = [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];

/// A `NegTokenInit` (RFC 4178 4.2.1) that offers NTLM only, with its first message.
pub(crate) fn first_token() -> Vec<u8> {
    let mechanisms = tlv(0xA0, &tlv(0x30, &NTLM));
    let token = tlv(0xA2, &tlv(0x04, &negotiate_message()));
    let init = tlv(0xA0, &tlv(0x30, &[mechanisms, token].concat()));
    tlv(0x60, &[SPNEGO.as_slice(), &init].concat())
}

/// A `NegTokenResp` (RFC 4178 4.2.2) with the last message.
pub(crate) fn last_token() -> Vec<u8> {
    tlv(0xA1, &tlv(0x30, &tlv(0xA2, &tlv(0x04, &authenticate_message()))))
}

/// A DER value. These are all short: their length takes one byte.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    debug_assert!(content.len() < 0x80);
    [&[tag, content.len() as u8], content].concat()
}

/// A NEGOTIATE_MESSAGE ([MS-NLMP] 2.2.1.1), without a domain or a workstation.
fn negotiate_message() -> Vec<u8> {
    let mut message = start_message(1);
    message.extend(NEGOTIATE_FLAGS.to_le_bytes());
    message.extend([0; 16]);
    message
}

/// The AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3) of a null session: no user, no NT response, and an LM response of
/// one zero byte.
fn authenticate_message() -> Vec<u8> {
    // The signature and the type, six fields, the flags, and the version: Windows refuses a message without room for
    // that one, even though the flags say that there is none.
    const VERSION_SIZE: usize = 8;
    const PAYLOAD_OFFSET: u32 = 12 + 6 * 8 + 4 + VERSION_SIZE as u32;
    let mut message = start_message(3);
    for (length, offset) in [(1u16, PAYLOAD_OFFSET)].into_iter().chain([(0, PAYLOAD_OFFSET + 1); 5]) {
        message.extend(length.to_le_bytes());
        message.extend(length.to_le_bytes());
        message.extend(offset.to_le_bytes());
    }
    message.extend((NEGOTIATE_FLAGS | ANONYMOUS_FLAG).to_le_bytes());
    message.extend([0; VERSION_SIZE]);
    message.push(0);
    message
}

fn start_message(kind: u32) -> Vec<u8> {
    let mut message = b"NTLMSSP\0".to_vec();
    message.extend(kind.to_le_bytes());
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        for (token, tag, message) in [
            (first_token(), 0x60, negotiate_message()),
            (last_token(), 0xA1, authenticate_message()),
        ] {
            assert_eq!(token[0], tag);
            assert_eq!(usize::from(token[1]), token.len() - 2);
            assert!(token.ends_with(&message));
        }
        assert_eq!(negotiate_message().len(), 32);
        // The LM response is the last byte.
        assert_eq!(authenticate_message().len(), 73);
        assert_eq!(authenticate_message()[12..20], [1, 0, 1, 0, 72, 0, 0, 0]);
    }
}
