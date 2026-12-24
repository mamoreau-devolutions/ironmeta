#![doc = include_str!("../README.md")]

mod attribute;
mod authenticator;
mod chap;
mod credential;
mod eap;
mod error;
mod hidden;
mod kind;
pub mod mschap;
mod packet;
mod request;
mod response;
mod retry;
mod secret;

pub use attribute::{Attribute, VENDOR_MICROSOFT, VendorAttribute, ip_address, text, u32_value};
pub use chap::{chap_password, verify_chap};
pub use credential::{Credential, Method, MsChap2Check, Prepared, method};
pub use eap::{eap_message, split_eap};
pub use error::{Error, Result};
pub use hidden::Protected;
pub use kind::{AccountingStatus, AttributeKind, ServiceType};
pub use packet::{Code, HEADER_LEN, MAX_PACKET_LEN, Packet, packet_len};
pub use request::{MessageAuthenticator, Received, Request, Sealed};
pub use response::Response;
pub use retry::{Retransmitter, RetryPolicy};
pub use secret::Secret;

/// The secret of RADIUS over TLS, where the certificates protect and not the secret ([RFC 6614] section 2.3).
///
/// [RFC 6614]: https://www.rfc-editor.org/rfc/rfc6614
pub const RADSEC_SECRET: &str = "radsec";

/// Random bytes from the system.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| Error::Random { reason: e.to_string() })?;
    Ok(bytes)
}
