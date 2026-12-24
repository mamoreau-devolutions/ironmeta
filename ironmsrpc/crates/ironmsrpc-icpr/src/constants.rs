//! The interfaces, their operations, and the values that they use.

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::SyntaxId;

/// `ICertPassage` v0.0 ([MS-ICPR]).
pub const ICERT_PASSAGE: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x91AE_6020,
        0x9E3C,
        0x11CF,
        [0x8D, 0x7C, 0x00, 0xAA, 0x00, 0xC0, 0x91, 0xBE],
    ),
    0,
    0,
);
/// The named pipe of `ICertPassage`. It also has a TCP port, which the endpoint mapper knows.
pub const PIPE: &str = "cert";
/// `CertServerRequest`: the only operation, which asks for a certificate or for the state of a request.
pub const OPNUM_CERT_SERVER_REQUEST: u16 = 0;
/// What acts in [`ICERT_PASSAGE`], for a filter such as the `Policy` of `ironmsrpc-proxy`: everything. A proxy that
/// sees the stubs can tell more from a [`RequestSummary`](crate::RequestSummary).
pub const ICERT_PASSAGE_ACTIONS: &[u16] = &[OPNUM_CERT_SERVER_REQUEST];

/// The class `CCertRequestD` ([MS-WCCE]).
pub const CLSID_CERT_REQUEST: Uuid = Uuid::new(
    0xD99E_6E74,
    0xFC88,
    0x11D0,
    [0xB4, 0x98, 0x00, 0xA0, 0xC9, 0x03, 0x12, 0xF3],
);
/// `ICertRequestD`.
pub const IID_CERT_REQUEST: Uuid = Uuid::new(
    0xD99E_6E70,
    0xFC88,
    0x11D0,
    [0xB4, 0x98, 0x00, 0xA0, 0xC9, 0x03, 0x12, 0xF3],
);
/// `ICertRequestD2`, which has the operations of `ICertRequestD` too.
pub const IID_CERT_REQUEST2: Uuid = Uuid::new(
    0x5422_FD3A,
    0xD4B8,
    0x4CEF,
    [0xA1, 0x2E, 0xE8, 0x7D, 0x4C, 0xA2, 0x2E, 0x90],
);
/// The operations of `ICertRequestD`, 3 to 5, and `ICertRequestD2`.
pub mod opnum {
    pub const REQUEST: u16 = 3;
    pub const GET_CA_CERT: u16 = 4;
    pub const PING: u16 = 5;
    pub const REQUEST2: u16 = 6;
    pub const GET_CA_PROPERTY: u16 = 7;
    pub const GET_CA_PROPERTY_INFO: u16 = 8;
    pub const PING2: u16 = 9;
}
/// What only reads in [`IID_CERT_REQUEST2`]: the properties of the CA.
pub const CERT_REQUEST2_READS: &[u16] = &[
    opnum::GET_CA_CERT,
    opnum::PING,
    opnum::GET_CA_PROPERTY,
    opnum::GET_CA_PROPERTY_INFO,
    opnum::PING2,
];
/// What asks for a certificate, or for the state of a request, in [`IID_CERT_REQUEST2`].
pub const CERT_REQUEST2_ACTIONS: &[u16] = &[opnum::REQUEST, opnum::REQUEST2];

/// The most characters of a name or of the attributes over DCOM, with the terminator.
pub(crate) const MAX_STRING: usize = 1536;

/// `dwFlags` of a request ([MS-WCCE] 3.2.1.4.3.1.1).
pub mod request_flags {
    pub const PKCS10: u32 = 0x0000_0100;
    pub const KEYGEN: u32 = 0x0000_0200;
    /// CMS with a PKCS #10 in it.
    pub const CMS: u32 = 0x0000_0300;
    pub const CMC: u32 = 0x0000_0400;
    /// The bits of the format.
    pub const FORMAT_MASK: u32 = 0x0000_FF00;
    /// A CMC response instead of a plain chain, from `Request2` only.
    pub const FULL_RESPONSE: u32 = 0x0004_0000;
    /// The CRLs with the chain.
    pub const CRLS: u32 = 0x0008_0000;
}

/// `pdwDisposition` of an answer. Any other value but 0 is the error that a request ended with.
pub mod disposition {
    pub const DENIED: u32 = 2;
    pub const ISSUED: u32 = 3;
    pub const UNDER_SUBMISSION: u32 = 5;
    pub const REVOKED: u32 = 6;
}

/// Properties of a CA ([MS-WCCE] 3.2.1.4.3.2).
pub mod property {
    pub const FILE_VERSION: i32 = 0x01;
    pub const PRODUCT_VERSION: i32 = 0x02;
    pub const EXIT_MODULE_COUNT: i32 = 0x03;
    pub const POLICY_DESCRIPTION: i32 = 0x05;
    pub const CA_NAME: i32 = 0x06;
    pub const SANITIZED_CA_NAME: i32 = 0x07;
    pub const PARENT_CA: i32 = 0x09;
    pub const CA_TYPE: i32 = 0x0A;
    pub const SIGNING_CERTIFICATE_COUNT: i32 = 0x0B;
    pub const SIGNING_CERTIFICATE: i32 = 0x0C;
    pub const SIGNING_CERTIFICATE_CHAIN: i32 = 0x0D;
    pub const EXCHANGE_CERTIFICATE_COUNT: i32 = 0x0E;
    pub const EXCHANGE_CERTIFICATE: i32 = 0x0F;
    pub const BASE_CRL: i32 = 0x11;
    pub const DELTA_CRL: i32 = 0x12;
    pub const CERTIFICATE_STATE: i32 = 0x13;
    pub const CRL_STATE: i32 = 0x14;
    pub const MAX_PROPERTY_ID: i32 = 0x15;
    pub const DNS_NAME: i32 = 0x16;
    pub const ROLE_SEPARATION_ENABLED: i32 = 0x17;
    pub const KRA_CERTIFICATE_USED_COUNT: i32 = 0x18;
    pub const KRA_CERTIFICATE_COUNT: i32 = 0x19;
    pub const ADVANCED_SERVER: i32 = 0x1C;
    pub const TEMPLATES: i32 = 0x1D;
    pub const CERTIFICATE_STATUS_CODE: i32 = 0x22;
    pub const SANITIZED_CA_SHORT_NAME: i32 = 0x28;
    pub const CDP_URLS: i32 = 0x29;
    pub const AIA_URLS: i32 = 0x2A;
    pub const OCSP_URLS: i32 = 0x2B;
    pub const LOCALE_NAME: i32 = 0x2C;
    /// The index of the latest certificate or CRL.
    pub const LATEST: i32 = -1;
}

/// `fchain` of `GetCACert`.
pub mod ca_cert {
    pub const SIGNING_CERTIFICATE: u32 = 0;
    pub const CA_NAME: u32 = 0x6E61_6D65;
    pub const SANITIZED_CA_NAME: u32 = 0x7361_6E69;
    pub const CA_INFO: u32 = 0x696E_666F;
    pub const CURRENT_CRL: u32 = 0x6363_726C;
}

/// Statuses that a CA answers with.
pub mod status {
    pub const E_INVALIDARG: u32 = 0x8007_0057;
    pub const E_ACCESSDENIED: u32 = 0x8007_0005;
    pub const NO_REQUEST: u32 = 0x8009_4002;
    pub const PROPERTY_EMPTY: u32 = 0x8009_4004;
    pub const ENROLL_DENIED: u32 = 0x8009_4011;
    pub const TEMPLATE_DENIED: u32 = 0x8009_4012;
    pub const ADMIN_DENIED_REQUEST: u32 = 0x8009_4014;
    pub const UNSUPPORTED_CERT_TYPE: u32 = 0x8009_4800;
    pub const SIGNATURE_REJECTED: u32 = 0x8009_480B;

    /// The name in `winerror.h` of an error of a CA, such as `CERTSRV_E_UNSUPPORTED_CERT_TYPE`.
    pub const fn name(status: u32) -> Option<&'static str> {
        Some(match status {
            E_INVALIDARG => "E_INVALIDARG",
            E_ACCESSDENIED => "E_ACCESSDENIED",
            0x8009_4001 => "CERTSRV_E_BAD_REQUESTSUBJECT",
            NO_REQUEST => "CERTSRV_E_NO_REQUEST",
            0x8009_4003 => "CERTSRV_E_BAD_REQUESTSTATUS",
            PROPERTY_EMPTY => "CERTSRV_E_PROPERTY_EMPTY",
            0x8009_4005 => "CERTSRV_E_INVALID_CA_CERTIFICATE",
            0x8009_4006 => "CERTSRV_E_SERVER_SUSPENDED",
            0x8009_4009 => "CERTSRV_E_RESTRICTEDOFFICER",
            ENROLL_DENIED => "CERTSRV_E_ENROLL_DENIED",
            TEMPLATE_DENIED => "CERTSRV_E_TEMPLATE_DENIED",
            ADMIN_DENIED_REQUEST => "CERTSRV_E_ADMIN_DENIED_REQUEST",
            0x8009_4016 => "CERTSRV_E_WEAK_SIGNATURE_OR_KEY",
            UNSUPPORTED_CERT_TYPE => "CERTSRV_E_UNSUPPORTED_CERT_TYPE",
            0x8009_4801 => "CERTSRV_E_NO_CERT_TYPE",
            0x8009_4802 => "CERTSRV_E_TEMPLATE_CONFLICT",
            0x8009_4803 => "CERTSRV_E_SUBJECT_ALT_NAME_REQUIRED",
            0x8009_4804 => "CERTSRV_E_ARCHIVED_KEY_REQUIRED",
            0x8009_4807 => "CERTSRV_E_BAD_TEMPLATE_VERSION",
            0x8009_4808 => "CERTSRV_E_TEMPLATE_POLICY_REQUIRED",
            0x8009_4809 => "CERTSRV_E_SIGNATURE_POLICY_REQUIRED",
            0x8009_480A => "CERTSRV_E_SIGNATURE_COUNT",
            SIGNATURE_REJECTED => "CERTSRV_E_SIGNATURE_REJECTED",
            0x8009_480C => "CERTSRV_E_ISSUANCE_POLICY_REQUIRED",
            0x8009_480D => "CERTSRV_E_SUBJECT_UPN_REQUIRED",
            0x8009_480E => "CERTSRV_E_SUBJECT_DIRECTORY_GUID_REQUIRED",
            0x8009_480F => "CERTSRV_E_SUBJECT_DNS_REQUIRED",
            0x8009_4811 => "CERTSRV_E_KEY_LENGTH",
            0x8009_4812 => "CERTSRV_E_SUBJECT_EMAIL_REQUIRED",
            _ => return None,
        })
    }
}
