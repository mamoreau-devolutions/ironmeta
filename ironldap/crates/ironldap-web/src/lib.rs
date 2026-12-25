#![doc = include_str!("../README.md")]

mod adws;
mod key_exchange;
mod network;
mod search;
mod session;
mod transport;

pub use adws::AdwsSession;
pub use key_exchange::provider as tls_provider;
pub use network::FetchNetworkClient;
pub use search::SearchOptions;
pub use session::{LdapOptions, LdapSession, LdapWatch};

/// Parses a `tls-server-end-point` hash given in hexadecimal (such as a token's `cert_thumb256`; colons, spaces and
/// dashes are ignored): 32, 48 or 64 bytes, for SHA-256, SHA-384 or SHA-512.
fn end_point_hash(hex: &str) -> Result<Vec<u8>, String> {
    let digits = hex
        .bytes()
        .filter(|b| !matches!(b, b':' | b' ' | b'-'))
        .map(|b| match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("not a hexadecimal hash: {hex}")),
        })
        .collect::<Result<Vec<u8>, _>>()?;
    if !digits.len().is_multiple_of(2) || ![64, 96, 128].contains(&digits.len()) {
        return Err(format!("a tls-server-end-point hash has 32, 48 or 64 bytes: {hex}"));
    }
    Ok(digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn end_point_hash() {
        assert_eq!(super::end_point_hash(&"0A".repeat(32)).unwrap(), vec![0x0A; 32]);
        assert_eq!(super::end_point_hash(&"ab:".repeat(48)).unwrap(), vec![0xAB; 48]);
        assert!(super::end_point_hash("abcd").is_err());
        assert!(super::end_point_hash(&"zz".repeat(32)).is_err());
        assert!(super::end_point_hash(&"a".repeat(63)).is_err());
    }
}
