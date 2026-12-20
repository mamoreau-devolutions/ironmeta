//! `LDAPResult` and result codes ([RFC 4511] section 4.1.9, appendix A).
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511

use core::fmt;

use ironldap_core::{DecodeResult, EncodeResult, ReadCursor, Tag, WriteBuf};

use crate::common::{read_string, read_strings, write_strings};

/// `resultCode` of an `LDAPResult`.
///
/// A newtype rather than an enum: servers return codes from extensions (and Active Directory some of its
/// own), and they must survive a round trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct ResultCode(pub u32);

impl ResultCode {
    pub const SUCCESS: Self = Self(0);
    pub const OPERATIONS_ERROR: Self = Self(1);
    pub const PROTOCOL_ERROR: Self = Self(2);
    pub const TIME_LIMIT_EXCEEDED: Self = Self(3);
    pub const SIZE_LIMIT_EXCEEDED: Self = Self(4);
    pub const COMPARE_FALSE: Self = Self(5);
    pub const COMPARE_TRUE: Self = Self(6);
    pub const AUTH_METHOD_NOT_SUPPORTED: Self = Self(7);
    pub const STRONGER_AUTH_REQUIRED: Self = Self(8);
    pub const REFERRAL: Self = Self(10);
    pub const ADMIN_LIMIT_EXCEEDED: Self = Self(11);
    pub const UNAVAILABLE_CRITICAL_EXTENSION: Self = Self(12);
    pub const CONFIDENTIALITY_REQUIRED: Self = Self(13);
    pub const SASL_BIND_IN_PROGRESS: Self = Self(14);
    pub const NO_SUCH_ATTRIBUTE: Self = Self(16);
    pub const UNDEFINED_ATTRIBUTE_TYPE: Self = Self(17);
    pub const INAPPROPRIATE_MATCHING: Self = Self(18);
    pub const CONSTRAINT_VIOLATION: Self = Self(19);
    pub const ATTRIBUTE_OR_VALUE_EXISTS: Self = Self(20);
    pub const INVALID_ATTRIBUTE_SYNTAX: Self = Self(21);
    pub const NO_SUCH_OBJECT: Self = Self(32);
    pub const ALIAS_PROBLEM: Self = Self(33);
    pub const INVALID_DN_SYNTAX: Self = Self(34);
    pub const ALIAS_DEREFERENCING_PROBLEM: Self = Self(36);
    pub const INAPPROPRIATE_AUTHENTICATION: Self = Self(48);
    pub const INVALID_CREDENTIALS: Self = Self(49);
    pub const INSUFFICIENT_ACCESS_RIGHTS: Self = Self(50);
    pub const BUSY: Self = Self(51);
    pub const UNAVAILABLE: Self = Self(52);
    pub const UNWILLING_TO_PERFORM: Self = Self(53);
    pub const LOOP_DETECT: Self = Self(54);
    /// Server-side sorting ([RFC 2891]) and VLV: a VLV request without a sort control.
    ///
    /// [RFC 2891]: https://www.rfc-editor.org/rfc/rfc2891
    pub const SORT_CONTROL_MISSING: Self = Self(60);
    /// VLV: the requested offset is out of range.
    pub const OFFSET_RANGE_ERROR: Self = Self(61);
    pub const NAMING_VIOLATION: Self = Self(64);
    pub const OBJECT_CLASS_VIOLATION: Self = Self(65);
    pub const NOT_ALLOWED_ON_NON_LEAF: Self = Self(66);
    pub const NOT_ALLOWED_ON_RDN: Self = Self(67);
    pub const ENTRY_ALREADY_EXISTS: Self = Self(68);
    pub const OBJECT_CLASS_MODS_PROHIBITED: Self = Self(69);
    pub const AFFECTS_MULTIPLE_DSAS: Self = Self(71);
    pub const OTHER: Self = Self(80);
    /// Cancel operation ([RFC 3909]).
    ///
    /// [RFC 3909]: https://www.rfc-editor.org/rfc/rfc3909
    pub const CANCELED: Self = Self(118);
    pub const NO_SUCH_OPERATION: Self = Self(119);
    pub const TOO_LATE: Self = Self(120);
    pub const CANNOT_CANCEL: Self = Self(121);
    /// Assertion control ([RFC 4528]).
    ///
    /// [RFC 4528]: https://www.rfc-editor.org/rfc/rfc4528
    pub const ASSERTION_FAILED: Self = Self(122);
    /// Proxied authorization control ([RFC 4370]).
    ///
    /// [RFC 4370]: https://www.rfc-editor.org/rfc/rfc4370
    pub const AUTHORIZATION_DENIED: Self = Self(123);

    /// The name of the code in [RFC 4511] (or the RFC that defines it), when known.
    ///
    /// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
    pub const fn name(self) -> Option<&'static str> {
        Some(match self.0 {
            0 => "success",
            1 => "operationsError",
            2 => "protocolError",
            3 => "timeLimitExceeded",
            4 => "sizeLimitExceeded",
            5 => "compareFalse",
            6 => "compareTrue",
            7 => "authMethodNotSupported",
            8 => "strongerAuthRequired",
            10 => "referral",
            11 => "adminLimitExceeded",
            12 => "unavailableCriticalExtension",
            13 => "confidentialityRequired",
            14 => "saslBindInProgress",
            16 => "noSuchAttribute",
            17 => "undefinedAttributeType",
            18 => "inappropriateMatching",
            19 => "constraintViolation",
            20 => "attributeOrValueExists",
            21 => "invalidAttributeSyntax",
            32 => "noSuchObject",
            33 => "aliasProblem",
            34 => "invalidDNSyntax",
            36 => "aliasDereferencingProblem",
            48 => "inappropriateAuthentication",
            49 => "invalidCredentials",
            50 => "insufficientAccessRights",
            51 => "busy",
            52 => "unavailable",
            53 => "unwillingToPerform",
            54 => "loopDetect",
            60 => "sortControlMissing",
            61 => "offsetRangeError",
            64 => "namingViolation",
            65 => "objectClassViolation",
            66 => "notAllowedOnNonLeaf",
            67 => "notAllowedOnRDN",
            68 => "entryAlreadyExists",
            69 => "objectClassModsProhibited",
            71 => "affectsMultipleDSAs",
            80 => "other",
            118 => "canceled",
            119 => "noSuchOperation",
            120 => "tooLate",
            121 => "cannotCancel",
            122 => "assertionFailed",
            123 => "authorizationDenied",
            _ => return None,
        })
    }

    pub const fn is_success(self) -> bool {
        self.0 == Self::SUCCESS.0
    }

    pub(crate) fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        src.read_integer_as::<u32>(Tag::ENUMERATED).map(Self)
    }

    pub(crate) fn write(self, dst: &mut WriteBuf) {
        dst.write_integer(Tag::ENUMERATED, i64::from(self.0));
    }
}

impl fmt::Display for ResultCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} ({})", self.0),
            None => write!(f, "result code {}", self.0),
        }
    }
}

/// `LDAPResult`: the outcome of an operation, carried by every response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LdapResult {
    pub result_code: ResultCode,
    pub matched_dn: String,
    pub diagnostic_message: String,
    /// `referral [3]`: LDAP URLs to retry the operation at, with the `referral` result code.
    pub referral: Option<Vec<String>>,
}

impl LdapResult {
    const REFERRAL: Tag = Tag::context(3, true);

    pub fn new(result_code: ResultCode, diagnostic_message: impl Into<String>) -> Self {
        Self {
            result_code,
            matched_dn: String::new(),
            diagnostic_message: diagnostic_message.into(),
            referral: None,
        }
    }

    pub fn success() -> Self {
        Self::default()
    }

    pub fn is_success(&self) -> bool {
        self.result_code.is_success()
    }

    /// Writes the components of the `LDAPResult`, without an enclosing identifier (`COMPONENTS OF`).
    pub(crate) fn encode_components(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.result_code.write(dst);
        dst.write_octet_string(Tag::OCTET_STRING, self.matched_dn.as_bytes());
        dst.write_octet_string(Tag::OCTET_STRING, self.diagnostic_message.as_bytes());
        if let Some(referral) = &self.referral {
            dst.write_constructed(Self::REFERRAL, |dst| {
                write_strings(dst, referral);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Reads the components of the `LDAPResult` from the contents of the enclosing element.
    pub(crate) fn decode_components(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Self::decode_components_with(src, |src| Ok((read_string(src, Tag::OCTET_STRING)?, ())))
            .map(|(result, ())| result)
    }

    /// Like [`Self::decode_components`], but `matched_dn` reads the `matchedDN` element: into the result
    /// (first) and anything else (second).
    pub(crate) fn decode_components_with<T>(
        src: &mut ReadCursor<'_>,
        matched_dn: impl FnOnce(&mut ReadCursor<'_>) -> DecodeResult<(String, T)>,
    ) -> DecodeResult<(Self, T)> {
        let result_code = ResultCode::read(src)?;
        let (matched_dn, extra) = matched_dn(src)?;
        let diagnostic_message = read_string(src, Tag::OCTET_STRING)?;
        let referral = match src.read_optional(Self::REFERRAL)? {
            Some(mut uris) => Some(read_strings(&mut uris)?),
            None => None,
        };
        Ok((
            Self {
                result_code,
                matched_dn,
                diagnostic_message,
                referral,
            },
            extra,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(ResultCode::INVALID_CREDENTIALS.to_string(), "invalidCredentials (49)");
        assert_eq!(ResultCode(9999).to_string(), "result code 9999");
        assert!(ResultCode::SUCCESS.is_success());
        assert!(!ResultCode::REFERRAL.is_success());
    }
}
