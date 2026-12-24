//! What became of a request.

use core::fmt;

use crate::constants::{disposition, status};
use crate::der::{CertificateFields, SignedDataFields};
use crate::stubs::RequestAnswer;

/// What a CA did with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Issued(IssuedCertificate),
    /// An administrator of the CA decides. Ask for `request_id` later, with `retrieve`.
    Pending {
        request_id: u32,
        message: String,
    },
    /// No certificate.
    Denied {
        /// 0 when the CA did not even record the request.
        request_id: u32,
        /// The error that the CA gave as the reason, if it gave one. [`status::name`] has the names of some.
        status: Option<u32>,
        /// What the CA says about it, in its own language.
        message: String,
    },
    /// The certificate was issued, and is revoked since.
    Revoked {
        request_id: u32,
        message: String,
    },
}

/// A certificate from a CA.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedCertificate {
    pub request_id: u32,
    /// In DER.
    pub certificate: Vec<u8>,
    /// The CA that issued it, then the one that issued that, and so on, as far as the CA sent them, each in DER. Whether to
    /// trust them is for the caller to decide: this is what the server says, and nothing here checks a signature.
    pub chain: Vec<Vec<u8>>,
    pub message: String,
}

impl fmt::Debug for IssuedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCertificate")
            .field("request_id", &self.request_id)
            .field("certificate_len", &self.certificate.len())
            .field("chain", &self.chain.len())
            .field("message", &self.message)
            .finish()
    }
}

/// An answer that no CA should give, or an error of the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerError {
    /// The error that the CA returned.
    Status(u32),
    Protocol(&'static str),
}

impl fmt::Display for AnswerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "the CA returned {status:#010X}"),
            Self::Protocol(reason) => f.write_str(reason),
        }
    }
}

impl core::error::Error for AnswerError {}

/// Whether an error is one that a CA gives for a request that it does not grant.
const fn is_refusal(status: u32) -> bool {
    matches!(status, 0x8009_4000..=0x8009_4FFF)
}

impl Outcome {
    /// Reads an answer; `asks_again` when the call was about a request made before. The clients do it, and compare the
    /// certificate with the key of the request, for which there is
    /// [`is_answered_by`](crate::CertificateRequest::is_answered_by).
    pub fn read(answer: RequestAnswer, asks_again: bool) -> Result<Self, AnswerError> {
        let RequestAnswer {
            request_id,
            disposition,
            status: returned,
            ..
        } = answer;
        let message = answer.message_text();
        let denied = |status| Self::Denied {
            request_id,
            status,
            message: message.clone(),
        };
        // Windows gives the error for a number that it does not know as the disposition.
        let missing = [returned, disposition]
            .into_iter()
            .find(|error| matches!(*error, status::PROPERTY_EMPTY | status::NO_REQUEST));
        if let Some(missing) = missing.filter(|_| asks_again) {
            return Err(AnswerError::Status(missing));
        }
        if returned == status::ADMIN_DENIED_REQUEST || (!asks_again && is_refusal(returned)) {
            return Ok(denied(Some(returned)));
        }
        if returned >= 0x8000_0000 {
            return Err(AnswerError::Status(returned));
        }
        match disposition {
            disposition::ISSUED => {
                let certificate = answer.certificate.0.unwrap_or_default();
                if CertificateFields::read(&certificate).is_none() {
                    return Err(AnswerError::Protocol(
                        "the CA issued something that is not a certificate",
                    ));
                }
                let chain = chain_of(&certificate, answer.chain.0.as_deref().unwrap_or_default())?;
                Ok(Self::Issued(IssuedCertificate {
                    request_id,
                    certificate,
                    chain,
                    message,
                }))
            }
            disposition::UNDER_SUBMISSION if request_id == 0 => {
                Err(AnswerError::Protocol("the CA gave no number to a pending request"))
            }
            disposition::UNDER_SUBMISSION => Ok(Self::Pending { request_id, message }),
            disposition::REVOKED => Ok(Self::Revoked { request_id, message }),
            0 => Err(AnswerError::Protocol("the CA did not say what became of the request")),
            disposition::DENIED => Ok(denied(None)),
            error => Ok(denied(Some(error))),
        }
    }
}

/// The issuers of `certificate` among the certificates of a CMS, which come in any order.
fn chain_of(certificate: &[u8], cms: &[u8]) -> Result<Vec<Vec<u8>>, AnswerError> {
    if cms.is_empty() {
        return Ok(Vec::new());
    }
    let bad = AnswerError::Protocol("the chain of the certificate is malformed");
    let mut left = SignedDataFields::read(cms).ok_or(bad)?.certificates;
    left.retain(|other| *other != certificate);
    let mut chain = Vec::new();
    let mut last = certificate;
    loop {
        let fields = CertificateFields::read(last).ok_or(bad)?;
        if fields.issuer == fields.subject {
            break;
        }
        let issuer = left
            .iter()
            .position(|other| CertificateFields::read(other).is_some_and(|other| other.subject == fields.issuer));
        let Some(issuer) = issuer else { break };
        last = left.swap_remove(issuer);
        chain.push(last.to_vec());
    }
    Ok(chain)
}
