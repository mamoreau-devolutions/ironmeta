//! What a CA says of itself.

use ironmsrpc_core::{DecodeError, DecodeResult};

use crate::constants::property;
use crate::stubs::CertTransBlob;

fn bad(structure: &'static str, reason: &'static str) -> DecodeError {
    DecodeError::invalid_field(structure, "pb", reason)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_le_bytes(*bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaType {
    EnterpriseRoot,
    EnterpriseSubordinate,
    StandaloneRoot,
    StandaloneSubordinate,
    Unknown(u32),
}

impl CaType {
    pub(crate) const fn from_value(value: u32) -> Self {
        match value {
            0 => Self::EnterpriseRoot,
            1 => Self::EnterpriseSubordinate,
            3 => Self::StandaloneRoot,
            4 => Self::StandaloneSubordinate,
            other => Self::Unknown(other),
        }
    }

    /// Whether it issues by templates, and takes what it knows of a user from the directory.
    pub const fn is_enterprise(self) -> bool {
        matches!(self, Self::EnterpriseRoot | Self::EnterpriseSubordinate)
    }
}

/// `CAINFO` ([MS-WCCE] 2.2.2.4), which `GetCACert` gives with [`ca_cert::CA_INFO`](crate::ca_cert::CA_INFO).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaInfo {
    pub ca_type: CaType,
    pub signing_certificates: u32,
    pub exchange_certificates: u32,
    /// The highest property that the CA has.
    pub max_property_id: u32,
    pub role_separation: bool,
}

impl CaInfo {
    pub fn read(blob: &CertTransBlob) -> DecodeResult<Self> {
        let bytes = blob.0.as_deref().unwrap_or_default();
        let field = |index: usize| u32_at(bytes, index * 4).ok_or_else(|| bad("CAINFO", "too short"));
        Ok(Self {
            ca_type: CaType::from_value(field(1)?),
            signing_certificates: field(2)?,
            exchange_certificates: field(3)?,
            max_property_id: field(5)?,
            role_separation: field(6)? != 0,
        })
    }
}

/// The type of a property. [`Other`](Self::Other) can be shown, and not asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PropertyType {
    Long,
    Date,
    Binary,
    String,
    Other(u8),
}

impl PropertyType {
    /// The number for `GetCAProperty`.
    pub fn value(self) -> i32 {
        match self {
            Self::Long => 1,
            Self::Date => 2,
            Self::Binary => 3,
            Self::String => 4,
            Self::Other(value) => i32::from(value),
        }
    }

    const fn from_value(value: u8) -> Self {
        match value {
            1 => Self::Long,
            2 => Self::Date,
            3 => Self::Binary,
            4 => Self::String,
            other => Self::Other(other),
        }
    }
}

/// `CATRANSPROP` ([MS-WCCE] 2.2.2.3): a property that a CA has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyInfo {
    pub id: i32,
    pub property_type: PropertyType,
    /// Whether it has a value for each certificate of the CA, or something else to count.
    pub indexed: bool,
    pub display_name: String,
}

impl PropertyInfo {
    /// Reads the answer of `GetCAPropertyInfo`.
    pub fn read_all(count: u32, blob: &CertTransBlob) -> DecodeResult<Vec<Self>> {
        const SIZE: usize = 12;
        let bytes = blob.0.as_deref().unwrap_or_default();
        let short = || bad("CATRANSPROP", "too short");
        let table = usize::try_from(count).ok().and_then(|count| count.checked_mul(SIZE));
        let table = table.and_then(|length| bytes.get(..length)).ok_or_else(short)?;
        let (entries, _) = table.as_chunks::<SIZE>();
        let read = |entry: &[u8; SIZE]| {
            let [id0, id1, id2, id3, kind, _, flags, _, name @ ..] = *entry;
            let name = usize::try_from(u32::from_le_bytes(name)).ok()?;
            // Two properties can share a name, but no name is long: this keeps a small answer from growing.
            let name = bytes.get(name..)?;
            let name = name.get(..name.len().min(512))?;
            Some(Self {
                id: i32::from_le_bytes([id0, id1, id2, id3]),
                property_type: PropertyType::from_value(kind),
                indexed: flags & 1 != 0,
                display_name: CertTransBlob(Some(name.to_vec())).text(),
            })
        };
        entries.iter().map(|entry| read(entry).ok_or_else(short)).collect()
    }
}

/// Reads a [`property`](crate::property) that is a number.
pub fn read_number(id: i32, blob: &CertTransBlob) -> DecodeResult<i32> {
    let bytes = blob.0.as_deref().unwrap_or_default();
    match *bytes {
        // The states are in one byte.
        [state] => return Ok(i32::from(state)),
        [b0, b1, b2, b3] => return Ok(i32::from_le_bytes([b0, b1, b2, b3])),
        _ => {}
    }
    // For the numbers of `CAINFO`, Windows sends all of it.
    let field = match id {
        property::EXIT_MODULE_COUNT => 4,
        property::CA_TYPE => 1,
        property::SIGNING_CERTIFICATE_COUNT => 2,
        property::EXCHANGE_CERTIFICATE_COUNT => 3,
        property::MAX_PROPERTY_ID => 5,
        property::ROLE_SEPARATION_ENABLED => 6,
        property::KRA_CERTIFICATE_USED_COUNT => 7,
        property::KRA_CERTIFICATE_COUNT => 8,
        property::ADVANCED_SERVER => 9,
        _ => return Err(bad("CERTTRANSBLOB", "not a number")),
    };
    let number = u32_at(bytes, field * 4).map(u32::cast_signed);
    number.ok_or_else(|| bad("CAINFO", "too short"))
}

/// Reads the pairs of names and object identifiers of the property `TEMPLATES`. The identifier is missing for a template of
/// Windows 2000.
pub fn read_templates(text: &str) -> Vec<(String, Option<String>)> {
    let mut lines = text.split('\n');
    let mut templates = Vec::new();
    while let Some(name) = lines.next().filter(|name| !name.is_empty()) {
        let id = lines.next().filter(|id| !id.is_empty());
        templates.push((name.to_owned(), id.map(str::to_owned)));
    }
    templates
}
