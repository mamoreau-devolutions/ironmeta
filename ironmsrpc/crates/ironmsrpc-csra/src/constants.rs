//! The interfaces, their operations, and the values that they use.

use ironmsrpc_core::Uuid;

/// The class `CCertAdminD`.
pub const CLSID_CERT_ADMIN: Uuid = Uuid::new(
    0xD99E_6E73,
    0xFC88,
    0x11D0,
    [0xB4, 0x98, 0x00, 0xA0, 0xC9, 0x03, 0x12, 0xF3],
);
/// `ICertAdminD`.
pub const IID_CERT_ADMIN: Uuid = Uuid::new(
    0xD99E_6E71,
    0xFC88,
    0x11D0,
    [0xB4, 0x98, 0x00, 0xA0, 0xC9, 0x03, 0x12, 0xF3],
);
/// `ICertAdminD2`, which has the operations of `ICertAdminD` too.
pub const IID_CERT_ADMIN2: Uuid = Uuid::new(
    0x7FE0_D935,
    0xDDA6,
    0x443F,
    [0x85, 0xD0, 0x1C, 0xFB, 0x58, 0xFE, 0x41, 0xDD],
);

/// The operations of `ICertAdminD`, 3 to 30, and `ICertAdminD2`.
pub mod opnum {
    pub const SET_EXTENSION: u16 = 3;
    pub const SET_ATTRIBUTES: u16 = 4;
    pub const RESUBMIT_REQUEST: u16 = 5;
    pub const DENY_REQUEST: u16 = 6;
    pub const IS_VALID_CERTIFICATE: u16 = 7;
    pub const PUBLISH_CRL: u16 = 8;
    pub const GET_CRL: u16 = 9;
    pub const REVOKE_CERTIFICATE: u16 = 10;
    pub const ENUM_VIEW_COLUMN: u16 = 11;
    pub const GET_VIEW_DEFAULT_COLUMN_SET: u16 = 12;
    pub const ENUM_ATTRIBUTES_OR_EXTENSIONS: u16 = 13;
    pub const OPEN_VIEW: u16 = 14;
    pub const ENUM_VIEW: u16 = 15;
    pub const CLOSE_VIEW: u16 = 16;
    pub const SERVER_CONTROL: u16 = 17;
    pub const PING: u16 = 18;
    pub const GET_SERVER_STATE: u16 = 19;
    pub const BACKUP_PREPARE: u16 = 20;
    pub const BACKUP_END: u16 = 21;
    pub const BACKUP_GET_ATTACHMENT_INFORMATION: u16 = 22;
    pub const BACKUP_GET_BACKUP_LOGS: u16 = 23;
    pub const BACKUP_OPEN_FILE: u16 = 24;
    pub const BACKUP_READ_FILE: u16 = 25;
    pub const BACKUP_CLOSE_FILE: u16 = 26;
    pub const BACKUP_TRUNCATE_LOGS: u16 = 27;
    pub const IMPORT_CERTIFICATE: u16 = 28;
    pub const BACKUP_GET_DYNAMIC_FILES: u16 = 29;
    pub const RESTORE_GET_DATABASE_LOCATIONS: u16 = 30;
    pub const PUBLISH_CRLS: u16 = 31;
    pub const GET_CA_PROPERTY: u16 = 32;
    pub const SET_CA_PROPERTY: u16 = 33;
    pub const GET_CA_PROPERTY_INFO: u16 = 34;
    pub const ENUM_VIEW_COLUMN_TABLE: u16 = 35;
    pub const GET_CA_SECURITY: u16 = 36;
    pub const SET_CA_SECURITY: u16 = 37;
    pub const PING2: u16 = 38;
    pub const GET_ARCHIVED_KEY: u16 = 39;
    pub const GET_AUDIT_FILTER: u16 = 40;
    pub const SET_AUDIT_FILTER: u16 = 41;
    pub const GET_OFFICER_RIGHTS: u16 = 42;
    pub const SET_OFFICER_RIGHTS: u16 = 43;
    pub const GET_CONFIG_ENTRY: u16 = 44;
    pub const SET_CONFIG_ENTRY: u16 = 45;
    pub const IMPORT_KEY: u16 = 46;
    pub const GET_MY_ROLES: u16 = 47;
    pub const DELETE_ROW: u16 = 48;
}
/// What only reads in [`IID_CERT_ADMIN2`], for a filter such as the `Policy` of `ironmsrpc-proxy`.
///
/// Archived keys and the backup are not there: they read too, but what they give is secret. Neither is the
/// configuration, which has more than this crate knows.
pub const CERT_ADMIN2_READS: &[u16] = &[
    opnum::IS_VALID_CERTIFICATE,
    opnum::GET_CRL,
    opnum::ENUM_VIEW_COLUMN,
    opnum::GET_VIEW_DEFAULT_COLUMN_SET,
    opnum::ENUM_ATTRIBUTES_OR_EXTENSIONS,
    opnum::OPEN_VIEW,
    opnum::ENUM_VIEW,
    opnum::CLOSE_VIEW,
    opnum::PING,
    opnum::GET_SERVER_STATE,
    opnum::GET_CA_PROPERTY,
    opnum::GET_CA_PROPERTY_INFO,
    opnum::ENUM_VIEW_COLUMN_TABLE,
    opnum::GET_CA_SECURITY,
    opnum::PING2,
    opnum::GET_AUDIT_FILTER,
    opnum::GET_OFFICER_RIGHTS,
    opnum::GET_MY_ROLES,
];
/// What decides about requests and certificates in [`IID_CERT_ADMIN2`]: approve, deny, revoke, and publish CRLs.
pub const CERT_ADMIN2_ACTIONS: &[u16] = &[
    opnum::RESUBMIT_REQUEST,
    opnum::DENY_REQUEST,
    opnum::REVOKE_CERTIFICATE,
    opnum::PUBLISH_CRL,
    opnum::PUBLISH_CRLS,
];

/// A table of the database of a CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Table {
    /// The requests, with their certificates.
    Requests,
    /// The extensions of all certificates. Its columns can be asked for, but not its rows: see
    /// `CaAdminClient::extensions`.
    Extensions,
    /// The attributes of all requests. Its columns can be asked for, but not its rows: see `CaAdminClient::attributes`.
    Attributes,
    /// The CRLs.
    Crls,
}

impl Table {
    pub const fn value(self) -> u32 {
        match self {
            Self::Requests => 0,
            Self::Extensions => 0x3000,
            Self::Attributes => 0x4000,
            Self::Crls => 0x5000,
        }
    }
}

/// A list of columns that a CA proposes for a view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefaultColumns {
    Waiting,
    Issued,
    Failed,
    Extensions,
    Attributes,
    Crls,
    Revoked,
}

impl DefaultColumns {
    pub const fn value(self) -> u32 {
        match self {
            Self::Waiting => 0xFFFF_FFFF,
            Self::Issued => 0xFFFF_FFFE,
            Self::Failed => 0xFFFF_FFFD,
            Self::Extensions => 0xFFFF_FFFC,
            Self::Attributes => 0xFFFF_FFFB,
            Self::Crls => 0xFFFF_FFFA,
            Self::Revoked => 0xFFFF_FFF9,
        }
    }
}

/// Names of columns of [`Table::Requests`] that every Windows CA has. `Schema` has all of them.
pub mod column {
    pub const REQUEST_ID: &str = "Request.RequestID";
    /// The request itself, in DER.
    pub const RAW_REQUEST: &str = "Request.RawRequest";
    /// See [`request_disposition`](crate::request_disposition).
    pub const DISPOSITION: &str = "Request.Disposition";
    pub const DISPOSITION_MESSAGE: &str = "Request.DispositionMessage";
    /// The error that a request ended with, an HRESULT.
    pub const STATUS_CODE: &str = "Request.StatusCode";
    pub const SUBMITTED_WHEN: &str = "Request.SubmittedWhen";
    pub const RESOLVED_WHEN: &str = "Request.ResolvedWhen";
    pub const REVOKED_WHEN: &str = "Request.RevokedWhen";
    pub const REVOKED_EFFECTIVE_WHEN: &str = "Request.RevokedEffectiveWhen";
    pub const REVOKED_REASON: &str = "Request.RevokedReason";
    pub const REQUESTER_NAME: &str = "Request.RequesterName";
    pub const CALLER_NAME: &str = "Request.CallerName";
    /// The certificate, in DER.
    pub const RAW_CERTIFICATE: &str = "RawCertificate";
    /// The `cn` of the template, or its object identifier when it has one.
    pub const CERTIFICATE_TEMPLATE: &str = "CertificateTemplate";
    pub const SERIAL_NUMBER: &str = "SerialNumber";
    pub const NOT_BEFORE: &str = "NotBefore";
    pub const NOT_AFTER: &str = "NotAfter";
    pub const COMMON_NAME: &str = "CommonName";
    pub const DISTINGUISHED_NAME: &str = "DistinguishedName";
}

/// What a CA has in [`column::DISPOSITION`].
pub mod request_disposition {
    /// The CA works on it at this moment.
    pub const ACTIVE: u32 = 8;
    pub const WAITING: u32 = 9;
    /// A certificate that the CA did not issue, but that was imported.
    pub const FOREIGN: u32 = 12;
    /// A certificate of the CA itself.
    pub const CA_CERTIFICATE: u32 = 15;
    pub const ISSUED: u32 = 20;
    pub const REVOKED: u32 = 21;
    pub const FAILED: u32 = 30;
    pub const DENIED: u32 = 31;
}

/// Why a certificate is revoked ([RFC 5280] 5.3.1).
///
/// [RFC 5280]: https://www.rfc-editor.org/rfc/rfc5280
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationReason {
    Unspecified,
    KeyCompromise,
    CaCompromise,
    AffiliationChanged,
    Superseded,
    CessationOfOperation,
    /// The only one that can be taken back.
    CertificateHold,
    RemoveFromCrl,
    /// Only read.
    Other(u32),
}

impl RevocationReason {
    pub const fn value(self) -> u32 {
        match self {
            Self::Unspecified => 0,
            Self::KeyCompromise => 1,
            Self::CaCompromise => 2,
            Self::AffiliationChanged => 3,
            Self::Superseded => 4,
            Self::CessationOfOperation => 5,
            Self::CertificateHold => 6,
            Self::RemoveFromCrl => 8,
            Self::Other(value) => value,
        }
    }

    pub const fn from_value(value: u32) -> Self {
        match value {
            0 => Self::Unspecified,
            1 => Self::KeyCompromise,
            2 => Self::CaCompromise,
            3 => Self::AffiliationChanged,
            4 => Self::Superseded,
            5 => Self::CessationOfOperation,
            6 => Self::CertificateHold,
            8 => Self::RemoveFromCrl,
            other => Self::Other(other),
        }
    }
}

/// The `Reason` that lifts a hold.
pub const RELEASE_FROM_HOLD: u32 = 0xFFFF_FFFF;

/// The flags of `PublishCRLs`.
pub mod crl_flags {
    pub const BASE: u32 = 0x1;
    pub const DELTA: u32 = 0x2;
    /// The CRLs that there are, again to all places, instead of new ones.
    pub const REPUBLISH: u32 = 0x10;
}

/// Statuses that a CA answers with, next to those of `ironmsrpc-icpr`.
pub mod status {
    /// Success, with nothing or less than asked for.
    pub const S_FALSE: u32 = 1;
    /// `ERROR_INVALID_DATA`: for example a hold that is not there, or on a certificate that is revoked for good.
    pub const INVALID_DATA: u32 = 0x8007_000D;
    /// `ERROR_INVALID_HANDLE`: no view is open.
    pub const INVALID_HANDLE: u32 = 0x8007_0006;
    /// `ERROR_ARITHMETIC_OVERFLOW`: a column after the last.
    pub const ARITHMETIC_OVERFLOW: u32 = 0x8007_0216;
    /// `CERTSRV_E_BAD_REQUESTSTATUS`: the request does not wait.
    pub const BAD_REQUEST_STATUS: u32 = 0x8009_4003;
    /// `CERTSRV_E_PROPERTY_EMPTY`: there is no such request, or no such value.
    pub const PROPERTY_EMPTY: u32 = 0x8009_4004;
    /// `CERTSRV_E_NO_DB_SESSIONS`: too many views are open, those of other clients among them.
    pub const NO_DB_SESSIONS: u32 = 0x8009_400F;
}
