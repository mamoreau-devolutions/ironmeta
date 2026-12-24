//! The request and response operations of [RFC 4511] section 4.2 to 4.11.
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511

use core::fmt;

use ironldap_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, ReadCursor, Tag, TagClass, WriteBuf};

use crate::common::{read_bytes, read_enum, read_max_int, read_string, read_strings, write_max_int, write_strings};
use crate::filter::AttributeValueAssertion;
use crate::{Filter, LdapResult};

/// Shows how long a value that may be secret is, and nothing else of it.
pub(crate) struct Hidden<'a>(pub(crate) &'a [u8]);

impl fmt::Debug for Hidden<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// The attributes that hold a password, or what a password is made from.
const SECRET_ATTRIBUTES: [&str; 10] = [
    "unicodePwd",
    "userPassword",
    "dBCSPwd",
    "ms-Mcs-AdmPwd",
    "msLAPS-Password",
    "msDS-ManagedPassword",
    "msFVE-RecoveryPassword",
    "msFVE-KeyPackage",
    "trustAuthOutgoing",
    "trustAuthIncoming",
];

/// `PartialAttribute` (and `Attribute`): an attribute description and its values.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct PartialAttribute {
    /// `type`: an attribute description, such as `cn` or `member;range=0-1499`.
    pub attr_type: String,
    /// `vals`: a `SET OF` values, kept in wire order.
    pub values: Vec<Vec<u8>>,
}

/// `Attribute`: a [`PartialAttribute`] with at least one value.
pub type Attribute = PartialAttribute;

/// Without the values of the attributes that hold a password.
impl fmt::Debug for PartialAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.attr_type.split(';').next().unwrap_or_default();
        let mut shown = f.debug_struct("PartialAttribute");
        shown.field("attr_type", &self.attr_type);
        if SECRET_ATTRIBUTES.iter().any(|secret| secret.eq_ignore_ascii_case(name)) {
            let values: Vec<_> = self.values.iter().map(|value| Hidden(value)).collect();
            shown.field("values", &values).finish()
        } else {
            shown.field("values", &self.values).finish()
        }
    }
}

impl PartialAttribute {
    pub fn new<V: Into<Vec<u8>>>(attr_type: impl Into<String>, values: impl IntoIterator<Item = V>) -> Self {
        Self {
            attr_type: attr_type.into(),
            values: values.into_iter().map(Into::into).collect(),
        }
    }

    /// The values that are UTF-8 text, skipping the others.
    pub fn str_values(&self) -> impl Iterator<Item = &str> {
        self.values.iter().filter_map(|v| core::str::from_utf8(v).ok())
    }

    /// The first value, if any.
    pub fn first_value(&self) -> Option<&[u8]> {
        self.values.first().map(Vec::as_slice)
    }

    pub(crate) fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_constructed(Tag::SEQUENCE, |dst| {
            dst.write_octet_string(Tag::OCTET_STRING, self.attr_type.as_bytes());
            dst.write_constructed(Tag::SET, |dst| {
                for value in &self.values {
                    dst.write_octet_string(Tag::OCTET_STRING, value);
                }
                Ok(())
            })
        })
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let mut c = src.read_element(Tag::SEQUENCE)?;
        let attr_type = read_string(&mut c, Tag::OCTET_STRING)?;
        let mut set = c.read_element(Tag::SET)?;
        let mut values = Vec::new();
        while !set.is_empty() {
            values.push(read_bytes(&mut set, Tag::OCTET_STRING)?);
        }
        Ok(Self { attr_type, values })
    }
}

fn encode_attributes(dst: &mut WriteBuf, attributes: &[PartialAttribute]) -> EncodeResult<()> {
    dst.write_constructed(Tag::SEQUENCE, |dst| attributes.iter().try_for_each(|a| a.encode(dst)))
}

fn decode_attributes(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<PartialAttribute>> {
    let mut c = src.read_element(Tag::SEQUENCE)?;
    let mut attributes = Vec::new();
    while !c.is_empty() {
        attributes.push(PartialAttribute::decode(&mut c)?);
    }
    Ok(attributes)
}

/// `AuthenticationChoice` of a bind request.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Authentication {
    /// `simple [0]`: a password; empty for an anonymous or unauthenticated bind.
    Simple(Vec<u8>),
    /// `sasl [3]`.
    Sasl(SaslCredentials),
    /// `sicilyPackageDiscovery [9]` ([MS-ADTS] 5.1.1.1.3): asks which Sicily packages the DC supports.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    SicilyPackageDiscovery(Vec<u8>),
    /// `sicilyNegotiate [10]`: the NTLM NEGOTIATE message of a Sicily bind.
    SicilyNegotiate(Vec<u8>),
    /// `sicilyResponse [11]`: the NTLM AUTHENTICATE message of a Sicily bind.
    SicilyResponse(Vec<u8>),
}

impl fmt::Debug for Authentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Keep passwords, and what proves that one is known, out of logs.
        match self {
            Self::Simple(password) => f.debug_tuple("Simple").field(&Hidden(password)).finish(),
            Self::Sasl(sasl) => f.debug_tuple("Sasl").field(sasl).finish(),
            Self::SicilyPackageDiscovery(v) => f.debug_tuple("SicilyPackageDiscovery").field(v).finish(),
            Self::SicilyNegotiate(v) => f.debug_tuple("SicilyNegotiate").field(&Hidden(v)).finish(),
            Self::SicilyResponse(v) => f.debug_tuple("SicilyResponse").field(&Hidden(v)).finish(),
        }
    }
}

/// `SaslCredentials`.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct SaslCredentials {
    /// `mechanism`: such as `GSS-SPNEGO`, `GSSAPI` or `EXTERNAL`.
    pub mechanism: String,
    pub credentials: Option<Vec<u8>>,
}

/// Without the credentials: a password, with some mechanisms.
impl fmt::Debug for SaslCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaslCredentials")
            .field("mechanism", &self.mechanism)
            .field("credentials", &self.credentials.as_deref().map(Hidden))
            .finish()
    }
}

/// `BindRequest [APPLICATION 0]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BindRequest {
    /// `version`: 3.
    pub version: u8,
    /// `name`: the DN (or, for Active Directory, UPN or `DOMAIN\user`) to bind as; empty for SASL.
    pub name: String,
    pub authentication: Authentication,
}

impl BindRequest {
    pub(crate) const TAG: Tag = Tag::application(0, true);
    const CTX: &'static str = "BindRequest";

    /// A version 3 simple bind.
    pub fn simple(name: impl Into<String>, password: impl Into<Vec<u8>>) -> Self {
        Self {
            version: 3,
            name: name.into(),
            authentication: Authentication::Simple(password.into()),
        }
    }

    /// A version 3 anonymous bind.
    pub fn anonymous() -> Self {
        Self::simple("", Vec::new())
    }

    /// A version 3 SASL bind.
    pub fn sasl(mechanism: impl Into<String>, credentials: Option<Vec<u8>>) -> Self {
        Self {
            version: 3,
            name: String::new(),
            authentication: Authentication::Sasl(SaslCredentials {
                mechanism: mechanism.into(),
                credentials,
            }),
        }
    }

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        if !(1..=127).contains(&self.version) {
            return Err(EncodeError::invalid_field(Self::CTX, "version", "outside 1..127"));
        }
        dst.write_integer(Tag::INTEGER, i64::from(self.version));
        dst.write_octet_string(Tag::OCTET_STRING, self.name.as_bytes());
        match &self.authentication {
            Authentication::Simple(password) => dst.write_octet_string(Tag::context(0, false), password),
            Authentication::Sasl(sasl) => dst.write_constructed(Tag::context(3, true), |dst| {
                dst.write_octet_string(Tag::OCTET_STRING, sasl.mechanism.as_bytes());
                if let Some(credentials) = &sasl.credentials {
                    dst.write_octet_string(Tag::OCTET_STRING, credentials);
                }
                Ok(())
            })?,
            Authentication::SicilyPackageDiscovery(v) => dst.write_octet_string(Tag::context(9, false), v),
            Authentication::SicilyNegotiate(v) => dst.write_octet_string(Tag::context(10, false), v),
            Authentication::SicilyResponse(v) => dst.write_octet_string(Tag::context(11, false), v),
        }
        Ok(())
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let version = src
            .read_integer_as::<u8>(Tag::INTEGER)
            .ok()
            .filter(|v| (1..=127).contains(v))
            .ok_or_else(|| DecodeError::invalid_field(Self::CTX, "version", "outside 1..127"))?;
        let name = read_string(src, Tag::OCTET_STRING)?;
        let (tag, mut c) = src.read_tlv()?;
        let authentication = match (tag.class, tag.constructed, tag.number) {
            (TagClass::ContextSpecific, false, 0) => Authentication::Simple(c.read_remaining().to_vec()),
            (TagClass::ContextSpecific, true, 3) => {
                let mechanism = read_string(&mut c, Tag::OCTET_STRING)?;
                let credentials = c.read_optional(Tag::OCTET_STRING)?.map(|v| v.remaining().to_vec());
                Authentication::Sasl(SaslCredentials { mechanism, credentials })
            }
            (TagClass::ContextSpecific, false, 9) => {
                Authentication::SicilyPackageDiscovery(c.read_remaining().to_vec())
            }
            (TagClass::ContextSpecific, false, 10) => Authentication::SicilyNegotiate(c.read_remaining().to_vec()),
            (TagClass::ContextSpecific, false, 11) => Authentication::SicilyResponse(c.read_remaining().to_vec()),
            _ => {
                return Err(DecodeError::unsupported(
                    Self::CTX,
                    format!("authentication choice {tag}"),
                ));
            }
        };
        Ok(Self {
            version,
            name,
            authentication,
        })
    }
}

/// `BindResponse [APPLICATION 1]`.
///
/// A Sicily response ([MS-ADTS] 5.1.1.1.3) carries its `serverCreds` (binary, such as the NTLM CHALLENGE) where
/// `matchedDN` is. Decoding keeps a `matchedDN` that is not UTF-8 in `server_sasl_creds`, which Sicily
/// responses do not use; [`BindResponse::sicily_server_creds`] returns them in either case.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BindResponse {
    pub result: LdapResult,
    /// `serverSaslCreds [7]`: the server's SASL token (or the Sicily challenge).
    pub server_sasl_creds: Option<Vec<u8>>,
}

impl BindResponse {
    pub(crate) const TAG: Tag = Tag::application(1, true);
    const SASL_CREDS: Tag = Tag::context(7, false);

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.result.encode_components(dst)?;
        if let Some(creds) = &self.server_sasl_creds {
            dst.write_octet_string(Self::SASL_CREDS, creds);
        }
        Ok(())
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let (result, binary) = LdapResult::decode_components_with(src, |src| {
            let bytes = src.read_octet_string(Tag::OCTET_STRING)?;
            Ok(match core::str::from_utf8(bytes) {
                Ok(dn) => (dn.to_owned(), None),
                Err(_) => (String::new(), Some(bytes.to_vec())),
            })
        })?;
        let server_sasl_creds = src.read_optional(Self::SASL_CREDS)?.map(|v| v.remaining().to_vec());
        Ok(Self {
            result,
            server_sasl_creds: server_sasl_creds.or(binary),
        })
    }

    /// The `serverCreds` of a Sicily response: the `matchedDN` element's bytes.
    pub fn sicily_server_creds(&self) -> &[u8] {
        match &self.server_sasl_creds {
            Some(creds) => creds,
            None => self.result.matched_dn.as_bytes(),
        }
    }
}

/// `scope` of a search request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SearchScope {
    /// `baseObject`: the base entry only.
    BaseObject,
    /// `singleLevel`: the immediate children of the base.
    SingleLevel,
    /// `wholeSubtree`: the base and all its descendants.
    #[default]
    WholeSubtree,
    /// `subordinateSubtree`: the descendants, without the base (draft-sermersheim-ldap-subordinate-scope).
    SubordinateSubtree,
}

impl SearchScope {
    const fn to_i64(self) -> i64 {
        match self {
            Self::BaseObject => 0,
            Self::SingleLevel => 1,
            Self::WholeSubtree => 2,
            Self::SubordinateSubtree => 3,
        }
    }

    const fn from_i64(v: i64) -> Option<Self> {
        Some(match v {
            0 => Self::BaseObject,
            1 => Self::SingleLevel,
            2 => Self::WholeSubtree,
            3 => Self::SubordinateSubtree,
            _ => return None,
        })
    }
}

/// `derefAliases` of a search request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DerefAliases {
    #[default]
    NeverDerefAliases,
    DerefInSearching,
    DerefFindingBaseObj,
    DerefAlways,
}

impl DerefAliases {
    const fn to_i64(self) -> i64 {
        match self {
            Self::NeverDerefAliases => 0,
            Self::DerefInSearching => 1,
            Self::DerefFindingBaseObj => 2,
            Self::DerefAlways => 3,
        }
    }

    const fn from_i64(v: i64) -> Option<Self> {
        Some(match v {
            0 => Self::NeverDerefAliases,
            1 => Self::DerefInSearching,
            2 => Self::DerefFindingBaseObj,
            3 => Self::DerefAlways,
            _ => return None,
        })
    }
}

/// `SearchRequest [APPLICATION 3]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SearchRequest {
    /// `baseObject`: empty for the rootDSE.
    pub base_object: String,
    pub scope: SearchScope,
    pub deref_aliases: DerefAliases,
    /// `sizeLimit`: 0 for no client-requested limit.
    pub size_limit: u32,
    /// `timeLimit` in seconds: 0 for no client-requested limit.
    pub time_limit: u32,
    /// `typesOnly`: return attribute descriptions without values.
    pub types_only: bool,
    pub filter: Filter,
    /// `attributes`: empty (or `*`) for all user attributes, `+` for operational ones, `1.1` for none.
    pub attributes: Vec<String>,
}

impl SearchRequest {
    pub(crate) const TAG: Tag = Tag::application(3, true);
    const CTX: &'static str = "SearchRequest";

    pub fn new(base_object: impl Into<String>, scope: SearchScope, filter: Filter) -> Self {
        Self {
            base_object: base_object.into(),
            scope,
            filter,
            ..Self::default()
        }
    }

    /// A base search of the rootDSE for `attributes`.
    pub fn root_dse<S: Into<String>>(attributes: impl IntoIterator<Item = S>) -> Self {
        Self {
            scope: SearchScope::BaseObject,
            attributes: attributes.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Sets the requested attributes.
    #[must_use]
    pub fn with_attributes<S: Into<String>>(mut self, attributes: impl IntoIterator<Item = S>) -> Self {
        self.attributes = attributes.into_iter().map(Into::into).collect();
        self
    }

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        use ironldap_core::Encode as _;

        dst.write_octet_string(Tag::OCTET_STRING, self.base_object.as_bytes());
        dst.write_integer(Tag::ENUMERATED, self.scope.to_i64());
        dst.write_integer(Tag::ENUMERATED, self.deref_aliases.to_i64());
        write_max_int(dst, Self::CTX, "sizeLimit", self.size_limit)?;
        write_max_int(dst, Self::CTX, "timeLimit", self.time_limit)?;
        dst.write_boolean(Tag::BOOLEAN, self.types_only);
        self.filter.encode(dst)?;
        dst.write_constructed(Tag::SEQUENCE, |dst| {
            write_strings(dst, &self.attributes);
            Ok(())
        })
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        use ironldap_core::Decode as _;

        let base_object = read_string(src, Tag::OCTET_STRING)?;
        let scope = read_enum(src, Self::CTX, "scope", SearchScope::from_i64)?;
        let deref_aliases = read_enum(src, Self::CTX, "derefAliases", DerefAliases::from_i64)?;
        let size_limit = read_max_int(src, Self::CTX, "sizeLimit")?;
        let time_limit = read_max_int(src, Self::CTX, "timeLimit")?;
        let types_only = src.read_boolean(Tag::BOOLEAN)?;
        let filter = Filter::decode(src)?;
        let mut attrs = src.read_element(Tag::SEQUENCE)?;
        let attributes = read_strings(&mut attrs)?;
        Ok(Self {
            base_object,
            scope,
            deref_aliases,
            size_limit,
            time_limit,
            types_only,
            filter,
            attributes,
        })
    }
}

/// `SearchResultEntry [APPLICATION 4]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SearchResultEntry {
    pub object_name: String,
    pub attributes: Vec<PartialAttribute>,
}

impl SearchResultEntry {
    pub(crate) const TAG: Tag = Tag::application(4, true);

    /// The attribute whose description is `name`, compared case-insensitively.
    pub fn attribute(&self, name: &str) -> Option<&PartialAttribute> {
        self.attributes.iter().find(|a| a.attr_type.eq_ignore_ascii_case(name))
    }

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_octet_string(Tag::OCTET_STRING, self.object_name.as_bytes());
        encode_attributes(dst, &self.attributes)
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            object_name: read_string(src, Tag::OCTET_STRING)?,
            attributes: decode_attributes(src)?,
        })
    }
}

/// `SearchResultReference [APPLICATION 19]`: continuation references (LDAP URLs).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SearchResultReference {
    pub uris: Vec<String>,
}

impl SearchResultReference {
    pub(crate) const TAG: Tag = Tag::application(19, true);
}

/// `operation` of a modify change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModifyOperation {
    Add,
    Delete,
    Replace,
    /// `increment` ([RFC 4525]).
    ///
    /// [RFC 4525]: https://www.rfc-editor.org/rfc/rfc4525
    Increment,
}

impl ModifyOperation {
    const fn to_i64(self) -> i64 {
        match self {
            Self::Add => 0,
            Self::Delete => 1,
            Self::Replace => 2,
            Self::Increment => 3,
        }
    }

    const fn from_i64(v: i64) -> Option<Self> {
        Some(match v {
            0 => Self::Add,
            1 => Self::Delete,
            2 => Self::Replace,
            3 => Self::Increment,
            _ => return None,
        })
    }
}

/// One change of a modify request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Change {
    pub operation: ModifyOperation,
    pub modification: PartialAttribute,
}

impl Change {
    pub fn new(operation: ModifyOperation, modification: PartialAttribute) -> Self {
        Self {
            operation,
            modification,
        }
    }
}

/// `ModifyRequest [APPLICATION 6]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ModifyRequest {
    pub object: String,
    pub changes: Vec<Change>,
}

impl ModifyRequest {
    pub(crate) const TAG: Tag = Tag::application(6, true);

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_octet_string(Tag::OCTET_STRING, self.object.as_bytes());
        dst.write_constructed(Tag::SEQUENCE, |dst| {
            for change in &self.changes {
                dst.write_constructed(Tag::SEQUENCE, |dst| {
                    dst.write_integer(Tag::ENUMERATED, change.operation.to_i64());
                    change.modification.encode(dst)
                })?;
            }
            Ok(())
        })
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let object = read_string(src, Tag::OCTET_STRING)?;
        let mut seq = src.read_element(Tag::SEQUENCE)?;
        let mut changes = Vec::new();
        while !seq.is_empty() {
            let mut c = seq.read_element(Tag::SEQUENCE)?;
            changes.push(Change {
                operation: read_enum(&mut c, "ModifyRequest", "operation", ModifyOperation::from_i64)?,
                modification: PartialAttribute::decode(&mut c)?,
            });
        }
        Ok(Self { object, changes })
    }
}

/// `AddRequest [APPLICATION 8]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct AddRequest {
    pub entry: String,
    pub attributes: Vec<Attribute>,
}

impl AddRequest {
    pub(crate) const TAG: Tag = Tag::application(8, true);

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_octet_string(Tag::OCTET_STRING, self.entry.as_bytes());
        encode_attributes(dst, &self.attributes)
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            entry: read_string(src, Tag::OCTET_STRING)?,
            attributes: decode_attributes(src)?,
        })
    }
}

/// `DelRequest [APPLICATION 10]`: the DN of the entry to delete (a primitive element).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct DelRequest {
    pub entry: String,
}

impl DelRequest {
    pub(crate) const TAG: Tag = Tag::application(10, false);
}

/// `ModifyDNRequest [APPLICATION 12]`: rename or move an entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ModifyDnRequest {
    pub entry: String,
    pub new_rdn: String,
    /// `deleteoldrdn`: remove the old RDN values from the entry.
    pub delete_old_rdn: bool,
    /// `newSuperior [0]`: the new parent.
    pub new_superior: Option<String>,
}

impl ModifyDnRequest {
    pub(crate) const TAG: Tag = Tag::application(12, true);
    const NEW_SUPERIOR: Tag = Tag::context(0, false);

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) {
        dst.write_octet_string(Tag::OCTET_STRING, self.entry.as_bytes());
        dst.write_octet_string(Tag::OCTET_STRING, self.new_rdn.as_bytes());
        dst.write_boolean(Tag::BOOLEAN, self.delete_old_rdn);
        if let Some(superior) = &self.new_superior {
            dst.write_octet_string(Self::NEW_SUPERIOR, superior.as_bytes());
        }
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let entry = read_string(src, Tag::OCTET_STRING)?;
        let new_rdn = read_string(src, Tag::OCTET_STRING)?;
        let delete_old_rdn = src.read_boolean(Tag::BOOLEAN)?;
        let new_superior = if src.next_is(Self::NEW_SUPERIOR) {
            Some(read_string(src, Self::NEW_SUPERIOR)?)
        } else {
            None
        };
        Ok(Self {
            entry,
            new_rdn,
            delete_old_rdn,
            new_superior,
        })
    }
}

/// `CompareRequest [APPLICATION 14]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct CompareRequest {
    pub entry: String,
    pub ava: AttributeValueAssertion,
}

impl CompareRequest {
    pub(crate) const TAG: Tag = Tag::application(14, true);

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_octet_string(Tag::OCTET_STRING, self.entry.as_bytes());
        dst.write_constructed(Tag::SEQUENCE, |dst| {
            self.ava.encode_components(dst);
            Ok(())
        })
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let entry = read_string(src, Tag::OCTET_STRING)?;
        let mut ava = src.read_element(Tag::SEQUENCE)?;
        Ok(Self {
            entry,
            ava: AttributeValueAssertion::decode_components(&mut ava)?,
        })
    }
}

/// `AbandonRequest [APPLICATION 16]`: the message ID of the operation to abandon (a primitive element).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AbandonRequest {
    pub message_id: u32,
}

impl AbandonRequest {
    pub(crate) const TAG: Tag = Tag::application(16, false);
}

/// Reads the URIs of a `SearchResultReference`.
pub(crate) fn decode_uris(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<String>> {
    read_strings(src)
}
