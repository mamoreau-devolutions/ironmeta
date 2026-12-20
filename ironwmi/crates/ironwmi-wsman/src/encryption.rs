//! WinRM message encryption over HTTP ([MS-WSMV] 2.2.9.1): the SOAP envelope sealed with the security
//! context (SPNEGO/NTLM or Kerberos) in a `multipart/encrypted` body. Sealing itself belongs to the
//! authentication package; this module frames and unframes the sealed bytes.

use crate::error::{Error, Result};

const BOUNDARY: &str = "Encrypted Boundary";

/// The security protocol of the encrypted body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// `application/HTTP-SPNEGO-session-encrypted` (Negotiate, NTLM).
    Spnego,
    /// `application/HTTP-Kerberos-session-encrypted`.
    Kerberos,
    /// `application/HTTP-CredSSP-session-encrypted`.
    CredSsp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Spnego => "application/HTTP-SPNEGO-session-encrypted",
            Self::Kerberos => "application/HTTP-Kerberos-session-encrypted",
            Self::CredSsp => "application/HTTP-CredSSP-session-encrypted",
        }
    }

    /// The `Content-Type` header of an encrypted request.
    pub fn content_type(self) -> String {
        format!(
            r#"multipart/encrypted;protocol="{}";boundary="{BOUNDARY}""#,
            self.name()
        )
    }
}

/// The body of an encrypted message: `signature` is the security trailer (the token header produced by
/// sealing) and `sealed` the encrypted envelope of `plain_length` octets.
pub fn encode(protocol: Protocol, plain_length: usize, signature: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut body = format!(
        "--{BOUNDARY}\r\n\tContent-Type: {}\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length={plain_length}\r\n--{BOUNDARY}\r\n\tContent-Type: application/octet-stream\r\n",
        protocol.name()
    )
    .into_bytes();
    let signature_len = u32::try_from(signature.len()).unwrap_or(u32::MAX);
    body.extend_from_slice(&signature_len.to_le_bytes());
    body.extend_from_slice(signature);
    body.extend_from_slice(sealed);
    body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    body
}

/// An encrypted message received: the security trailer, the sealed envelope and its original length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encrypted<'a> {
    pub signature: &'a [u8],
    pub sealed: &'a [u8],
    pub plain_length: usize,
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// Splits the body of an encrypted response.
pub fn decode(body: &[u8]) -> Result<Encrypted<'_>> {
    let bad = |what: &str| Error::Protocol(format!("encrypted body: {what}"));
    let length_tag = b"Length=";
    let at = find(body, length_tag, 0).ok_or_else(|| bad("no OriginalContent length"))? + length_tag.len();
    let end = body[at..]
        .iter()
        .position(|b| !b.is_ascii_digit())
        .map(|i| i + at)
        .ok_or_else(|| bad("truncated"))?;
    let plain_length = core::str::from_utf8(&body[at..end])
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("bad length"))?;
    let octet = b"application/octet-stream\r\n";
    let start = find(body, octet, end).ok_or_else(|| bad("no octet-stream part"))? + octet.len();
    let closing = format!("--{BOUNDARY}");
    let stop = find(body, closing.as_bytes(), start).ok_or_else(|| bad("no closing boundary"))?;
    let part = &body[start..stop];
    let (len, rest) = part.split_first_chunk::<4>().ok_or_else(|| bad("short part"))?;
    let len = usize::try_from(u32::from_le_bytes(*len)).map_err(|_| bad("bad signature length"))?;
    if rest.len() < len {
        return Err(bad("signature longer than the part"));
    }
    let (signature, sealed) = rest.split_at(len);
    Ok(Encrypted {
        signature,
        sealed,
        plain_length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let body = encode(Protocol::Spnego, 5, &[1, 2, 3], b"sealed--x");
        let parsed = decode(&body).unwrap();
        assert_eq!(parsed.signature, &[1, 2, 3]);
        assert_eq!(parsed.sealed, b"sealed--x");
        assert_eq!(parsed.plain_length, 5);
        assert!(
            Protocol::Kerberos
                .content_type()
                .contains("HTTP-Kerberos-session-encrypted")
        );
    }
}
