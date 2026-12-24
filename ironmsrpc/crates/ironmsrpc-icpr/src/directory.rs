//! The CAs and the templates of a domain, from entries of its directory.
//!
//! Nothing here speaks LDAP: a caller searches with the constants of this module, with whichever client it has, and gives
//! each entry as a function from the name of an attribute to its values.

use core::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::RpcSid;

const NAME: &str = "cn";
const DISPLAY_NAME: &str = "displayName";
const DESCRIPTOR: &str = "nTSecurityDescriptor";

/// Finds the CAs, one level under [`enrollment_services_dn`].
pub const CA_FILTER: &str = "(objectClass=pKIEnrollmentService)";
/// What [`EnterpriseCa::from_entry`] reads.
///
/// `nTSecurityDescriptor` comes only to an administrator, unless the search asks for the DACL alone with the control
/// `LDAP_SERVER_SD_FLAGS_OID` at 4.
pub const CA_ATTRIBUTES: &[&str] = &[
    NAME,
    DISPLAY_NAME,
    "dNSHostName",
    "cACertificate",
    "certificateTemplates",
    DESCRIPTOR,
];
/// Finds the templates, one level under [`templates_dn`].
pub const TEMPLATE_FILTER: &str = "(objectClass=pKICertificateTemplate)";
/// What [`CertificateTemplate::from_entry`] reads. See [`CA_ATTRIBUTES`] about `nTSecurityDescriptor`.
pub const TEMPLATE_ATTRIBUTES: &[&str] = &[
    NAME,
    DISPLAY_NAME,
    "flags",
    "revision",
    "pKIExpirationPeriod",
    "pKIOverlapPeriod",
    "pKIExtendedKeyUsage",
    "msPKI-Cert-Template-OID",
    "msPKI-Template-Schema-Version",
    "msPKI-Template-Minor-Revision",
    "msPKI-RA-Signature",
    "msPKI-Minimal-Key-Size",
    "msPKI-Certificate-Application-Policy",
    "msPKI-Enrollment-Flag",
    "msPKI-Private-Key-Flag",
    "msPKI-Certificate-Name-Flag",
    DESCRIPTOR,
];

/// Where the CAs are, under the `configurationNamingContext` of the root DSE.
pub fn enrollment_services_dn(configuration: &str) -> String {
    format!("CN=Enrollment Services,CN=Public Key Services,CN=Services,{configuration}")
}

/// Where the templates are, under the `configurationNamingContext` of the root DSE.
pub fn templates_dn(configuration: &str) -> String {
    format!("CN=Certificate Templates,CN=Public Key Services,CN=Services,{configuration}")
}

fn text(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes).ok()
}

fn texts(values: Vec<Vec<u8>>) -> Vec<String> {
    values.into_iter().filter_map(text).collect()
}

fn first_text(values: Vec<Vec<u8>>) -> Option<String> {
    values.into_iter().next().and_then(text)
}

/// A CA of the domain (`pKIEnrollmentService`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnterpriseCa {
    /// The name for the calls of a client.
    pub name: String,
    pub display_name: Option<String>,
    /// The server.
    pub dns_host_name: Option<String>,
    /// Its signing certificates, in DER.
    pub certificates: Vec<Vec<u8>>,
    /// The `cn` of each template that it issues.
    pub templates: Vec<String>,
    /// Who may ask this CA at all. The CA has its own copy, which is what counts. `None` when the search did not give it.
    pub permissions: Option<EnrollmentPermissions>,
}

impl EnterpriseCa {
    /// Reads an entry. `None` without a name.
    pub fn from_entry(mut values: impl FnMut(&str) -> Vec<Vec<u8>>) -> Option<Self> {
        Some(Self {
            name: first_text(values(NAME)).filter(|name| !name.is_empty())?,
            display_name: first_text(values(DISPLAY_NAME)),
            dns_host_name: first_text(values("dNSHostName")),
            certificates: values("cACertificate"),
            templates: texts(values("certificateTemplates")),
            permissions: permissions(values(DESCRIPTOR)),
        })
    }
}

fn permissions(values: Vec<Vec<u8>>) -> Option<EnrollmentPermissions> {
    let descriptor = values.into_iter().next()?;
    EnrollmentPermissions::from_security_descriptor(&descriptor)
}

/// A template (`pKICertificateTemplate`, [MS-CRTD]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateTemplate {
    /// The name for a [`RequestBuilder`](crate::RequestBuilder).
    pub name: String,
    pub display_name: Option<String>,
    pub oid: Option<String>,
    pub schema_version: u32,
    pub revision: u32,
    pub minor_revision: u32,
    /// `flags`.
    pub general_flags: u32,
    /// `msPKI-Enrollment-Flag`.
    pub enrollment_flags: u32,
    /// `msPKI-Certificate-Name-Flag`.
    pub name_flags: u32,
    /// `msPKI-Private-Key-Flag`.
    pub private_key_flags: u32,
    /// In bits; 0 when the template sets none.
    pub minimal_key_size: u32,
    /// How many signatures of enrollment agents a request needs.
    pub agent_signatures: u32,
    /// Object identifiers.
    pub extended_key_usages: Vec<String>,
    /// Object identifiers.
    pub application_policies: Vec<String>,
    pub validity: Option<Duration>,
    /// How long before its end a certificate should be renewed.
    pub renewal_period: Option<Duration>,
    /// Who may ask for a certificate. `None` when the search did not give it.
    pub permissions: Option<EnrollmentPermissions>,
}

impl CertificateTemplate {
    /// Reads an entry. `None` without a name.
    pub fn from_entry(mut values: impl FnMut(&str) -> Vec<Vec<u8>>) -> Option<Self> {
        let name = first_text(values(NAME)).filter(|name| !name.is_empty())?;
        let mut number = |attribute: &str| {
            let text = first_text(values(attribute)).unwrap_or_default();
            // The directory has signed numbers, so the highest flag makes one negative.
            let signed = text.trim().parse::<i32>().ok().map(i32::cast_unsigned);
            signed.unwrap_or_default()
        };
        let mut template = Self {
            name,
            display_name: None,
            oid: None,
            schema_version: number("msPKI-Template-Schema-Version").max(1),
            revision: number("revision"),
            minor_revision: number("msPKI-Template-Minor-Revision"),
            general_flags: number("flags"),
            enrollment_flags: number("msPKI-Enrollment-Flag"),
            name_flags: number("msPKI-Certificate-Name-Flag"),
            private_key_flags: number("msPKI-Private-Key-Flag"),
            minimal_key_size: number("msPKI-Minimal-Key-Size"),
            agent_signatures: number("msPKI-RA-Signature"),
            extended_key_usages: Vec::new(),
            application_policies: Vec::new(),
            validity: None,
            renewal_period: None,
            permissions: None,
        };
        template.display_name = first_text(values(DISPLAY_NAME));
        template.oid = first_text(values("msPKI-Cert-Template-OID"));
        template.extended_key_usages = texts(values("pKIExtendedKeyUsage"));
        template.application_policies = texts(values("msPKI-Certificate-Application-Policy"));
        template.validity = period(&values("pKIExpirationPeriod"));
        template.renewal_period = period(&values("pKIOverlapPeriod"));
        template.permissions = permissions(values(DESCRIPTOR));
        Some(template)
    }

    /// Whether the certificates are for computers instead of users.
    pub const fn is_for_computers(&self) -> bool {
        self.general_flags & 0x40 != 0
    }

    /// Whether every request waits for an administrator of the CA.
    pub const fn needs_approval(&self) -> bool {
        self.enrollment_flags & 0x2 != 0
    }

    /// Whether the request chooses the subject or the alternative names, and not the CA from the directory. Whoever may
    /// enrol for such a template gets a certificate for any name.
    pub const fn subject_in_request(&self) -> bool {
        self.name_flags & 0x0001_0001 != 0
    }
}

/// A period of a template: a negative number of 100 ns.
fn period(values: &[Vec<u8>]) -> Option<Duration> {
    let bytes = values.first()?.as_slice().try_into().ok()?;
    let ticks = u64::try_from(i64::from_le_bytes(bytes).checked_neg()?).ok()?;
    Some(Duration::from_secs(ticks / 10_000_000) + Duration::from_nanos(ticks % 10_000_000 * 100))
}

/// Who may enrol, from the DACL of a template or a CA ([MS-CRTD] 2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentPermissions {
    /// The entries about enrolment, in their order: the first that is about a right and an account decides. `None`
    /// without a DACL, which lets everyone do everything.
    pub entries: Option<Vec<EnrollmentAce>>,
}

/// An entry that allows or denies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentAce {
    pub sid: RpcSid,
    pub allowed: bool,
    /// It is about enrolment.
    pub enroll: bool,
    /// It is about enrolment without the user.
    pub auto_enroll: bool,
}

/// `0e10c968-78fb-11d2-90d4-00c04f79dc55`
const ENROLL: Uuid = Uuid::new(
    0x0E10_C968,
    0x78FB,
    0x11D2,
    [0x90, 0xD4, 0x00, 0xC0, 0x4F, 0x79, 0xDC, 0x55],
);
/// `a05b8cc2-17bc-4802-a710-e7c15ab866a2`
const AUTO_ENROLL: Uuid = Uuid::new(
    0xA05B_8CC2,
    0x17BC,
    0x4802,
    [0xA7, 0x10, 0xE7, 0xC1, 0x5A, 0xB8, 0x66, 0xA2],
);

impl EnrollmentPermissions {
    /// Reads a self-relative security descriptor. `None` when it is malformed, or came without its DACL.
    pub fn from_security_descriptor(descriptor: &[u8]) -> Option<Self> {
        const DACL_PRESENT: u16 = 0x4;
        let control = u16::from_le_bytes(*descriptor.get(2..)?.first_chunk()?);
        let offset = u32::from_le_bytes(*descriptor.get(16..)?.first_chunk()?);
        if control & DACL_PRESENT == 0 {
            return None;
        }
        if offset == 0 {
            return Some(Self { entries: None });
        }
        let acl = descriptor.get(usize::try_from(offset).ok()?..)?;
        let [_, _, size0, size1, count0, count1, _, _] = *acl.first_chunk()?;
        let mut left = acl.get(8..usize::from(u16::from_le_bytes([size0, size1])))?;
        let mut entries = Vec::new();
        for _ in 0..u16::from_le_bytes([count0, count1]) {
            let [kind, flags, size0, size1] = *left.first_chunk()?;
            let (ace, rest) = left.split_at_checked(usize::from(u16::from_le_bytes([size0, size1])))?;
            entries.extend(read_ace(kind, flags, ace.get(4..)?)?);
            left = rest;
        }
        Some(Self { entries: Some(entries) })
    }

    /// Whether an account may ask for a certificate: `sids` are its own and those of its groups, `S-1-1-0` and `S-1-5-11`
    /// among them.
    pub fn may_enroll(&self, sids: &[RpcSid]) -> bool {
        self.decide(sids, |entry| entry.enroll)
    }

    /// Whether a computer may do it for an account without asking.
    pub fn may_auto_enroll(&self, sids: &[RpcSid]) -> bool {
        self.decide(sids, |entry| entry.auto_enroll)
    }

    fn decide(&self, sids: &[RpcSid], about: impl Fn(&EnrollmentAce) -> bool) -> bool {
        let Some(entries) = &self.entries else {
            return true;
        };
        let entry = entries.iter().find(|entry| about(entry) && sids.contains(&entry.sid));
        entry.is_some_and(|entry| entry.allowed)
    }
}

/// The entry of an ACE, from after its header. `Some(None)` for one that is not about enrolment.
fn read_ace(kind: u8, flags: u8, body: &[u8]) -> Option<Option<EnrollmentAce>> {
    const INHERIT_ONLY: u8 = 0x08;
    const CONTROL_ACCESS: u32 = 0x100;
    const GENERIC_ALL: u32 = 0x1000_0000;
    let (allowed, has_objects) = match kind {
        0 => (true, false),
        1 => (false, false),
        5 => (true, true),
        6 => (false, true),
        // Conditions and audits.
        _ => return Some(None),
    };
    let (mask, mut rest) = body.split_first_chunk()?;
    let mask = u32::from_le_bytes(*mask);
    let mut object = None;
    if has_objects {
        let (present, after) = rest.split_first_chunk()?;
        let present = u32::from_le_bytes(*present);
        rest = after;
        if present & 1 != 0 {
            let (id, after) = rest.split_first_chunk::<16>()?;
            object = Some(*id);
            rest = after;
        }
        if present & 2 != 0 {
            rest = rest.get(16..)?;
        }
    }
    let sid = RpcSid::from_bytes(rest)?;
    if flags & INHERIT_ONLY != 0 || mask & (CONTROL_ACCESS | GENERIC_ALL) == 0 {
        return Some(None);
    }
    let about = |right: Uuid| object.is_none_or(|object| object == right.to_le_bytes());
    let entry = EnrollmentAce {
        sid,
        allowed,
        enroll: about(ENROLL),
        auto_enroll: about(AUTO_ENROLL),
    };
    Some((entry.enroll || entry.auto_enroll).then_some(entry))
}
