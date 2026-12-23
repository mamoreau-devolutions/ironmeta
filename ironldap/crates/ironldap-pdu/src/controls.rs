//! Controls ([RFC 4511] section 4.1.11) and the standard controls of other RFCs.
//!
//! A [`Control`] holds the OID, criticality and raw value as they travel; types implementing
//! [`ControlValue`] encode and decode the value of one control. The Active Directory controls are in
//! [`crate::ad`].
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-4.1.11

use ironldap_core::{Decode, DecodeError, DecodeResult, Encode, EncodeResult, ReadCursor, Tag, WriteBuf};

use crate::common::{complete, read_bytes, read_max_int, read_string, write_max_int};
use crate::{Filter, ResultCode};

/// Paged results ([RFC 2696]): `LDAP_PAGED_RESULT_OID_STRING`.
///
/// [RFC 2696]: https://www.rfc-editor.org/rfc/rfc2696
pub const PAGED_RESULTS_OID: &str = "1.2.840.113556.1.4.319";
/// ManageDsaIT ([RFC 3296]).
///
/// [RFC 3296]: https://www.rfc-editor.org/rfc/rfc3296
pub const MANAGE_DSA_IT_OID: &str = "2.16.840.1.113730.3.4.2";
/// Server-side sorting request ([RFC 2891]): `LDAP_SERVER_SORT_OID`.
///
/// [RFC 2891]: https://www.rfc-editor.org/rfc/rfc2891
pub const SORT_REQUEST_OID: &str = "1.2.840.113556.1.4.473";
/// Server-side sorting response ([RFC 2891]): `LDAP_SERVER_RESP_SORT_OID`.
///
/// [RFC 2891]: https://www.rfc-editor.org/rfc/rfc2891
pub const SORT_RESPONSE_OID: &str = "1.2.840.113556.1.4.474";
/// Virtual list view request: `LDAP_CONTROL_VLVREQUEST`.
pub const VLV_REQUEST_OID: &str = "2.16.840.1.113730.3.4.9";
/// Virtual list view response: `LDAP_CONTROL_VLVRESPONSE`.
pub const VLV_RESPONSE_OID: &str = "2.16.840.1.113730.3.4.10";
/// Proxied authorization v2 ([RFC 4370]).
///
/// [RFC 4370]: https://www.rfc-editor.org/rfc/rfc4370
pub const PROXIED_AUTHORIZATION_OID: &str = "2.16.840.1.113730.3.4.18";
/// Assertion ([RFC 4528]).
///
/// [RFC 4528]: https://www.rfc-editor.org/rfc/rfc4528
pub const ASSERTION_OID: &str = "1.3.6.1.1.12";

/// `Control`: an OID, a criticality and an optional value, attached to a request or response.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Control {
    /// `controlType`: the control's OID.
    pub control_type: String,
    /// `criticality`: when set, a server that does not support the control fails the operation with
    /// `unavailableCriticalExtension` rather than ignoring the control.
    pub criticality: bool,
    /// `controlValue`.
    pub control_value: Option<Vec<u8>>,
}

impl Control {
    pub fn new(control_type: impl Into<String>, criticality: bool, control_value: Option<Vec<u8>>) -> Self {
        Self {
            control_type: control_type.into(),
            criticality,
            control_value,
        }
    }

    /// Builds the control carrying `value`.
    pub fn from_value<T: ControlValue>(value: &T, criticality: bool) -> EncodeResult<Self> {
        Ok(Self::new(T::OID, criticality, value.encode_value()?))
    }

    /// Returns `true` when this control has the OID of `T`.
    pub fn is<T: ControlValue>(&self) -> bool {
        T::matches_oid(&self.control_type)
    }

    /// Decodes the value of this control as `T`, or returns `None` when it is another control.
    pub fn value_as<T: ControlValue>(&self) -> DecodeResult<Option<T>> {
        if self.is::<T>() {
            T::decode_value(self.control_value.as_deref()).map(Some)
        } else {
            Ok(None)
        }
    }
}

const CONTROL_CTX: &str = "Control";

impl Encode for Control {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_constructed(Tag::SEQUENCE, |dst| {
            dst.write_octet_string(Tag::OCTET_STRING, self.control_type.as_bytes());
            // DEFAULT FALSE: omitted when false.
            if self.criticality {
                dst.write_boolean(Tag::BOOLEAN, true);
            }
            if let Some(value) = &self.control_value {
                dst.write_octet_string(Tag::OCTET_STRING, value);
            }
            Ok(())
        })
    }

    fn name(&self) -> &'static str {
        CONTROL_CTX
    }
}

impl Decode<'_> for Control {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let mut c = src.read_element(Tag::SEQUENCE)?;
        let control_type = read_string(&mut c, Tag::OCTET_STRING)?;
        let criticality = if c.next_is(Tag::BOOLEAN) {
            c.read_boolean(Tag::BOOLEAN)?
        } else {
            false
        };
        let control_value = c.read_optional(Tag::OCTET_STRING)?.map(|v| v.remaining().to_vec());
        Ok(Self {
            control_type,
            criticality,
            control_value,
        })
    }
}

/// The value of one kind of control.
pub trait ControlValue: Sized {
    /// The OID the control is sent with.
    const OID: &'static str;

    /// Encodes the `controlValue`, or returns `None` for a control sent without one.
    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>>;

    /// Decodes the `controlValue` (`None` when the control has none).
    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self>;

    /// Returns `true` when a control with OID `oid` carries this value.
    fn matches_oid(oid: &str) -> bool {
        oid == Self::OID
    }
}

/// Finds the control of kind `T` and decodes its value. Two of them are an error: neither says which one counts, and
/// one page of a search can say that there is another while the other says that it is the last.
pub fn find_control<T: ControlValue>(controls: &[Control]) -> DecodeResult<Option<T>> {
    let mut found = controls.iter().filter(|c| c.is::<T>());
    let Some(control) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(DecodeError::invalid_field(
            "Controls",
            "controlType",
            format!("{} is there twice", control.control_type),
        ));
    }
    control.value_as::<T>()
}

/// Encodes a value made of a `SEQUENCE` whose components `f` writes.
pub(crate) fn sequence_value(f: impl FnOnce(&mut WriteBuf) -> EncodeResult<()>) -> EncodeResult<Option<Vec<u8>>> {
    let mut buf = WriteBuf::new();
    buf.write_constructed(Tag::SEQUENCE, f)?;
    Ok(Some(buf.into_inner()))
}

/// Requires a control value.
pub(crate) fn required<'a>(value: Option<&'a [u8]>, context: &'static str) -> DecodeResult<&'a [u8]> {
    value.ok_or_else(|| DecodeError::invalid_field(context, "controlValue", "missing"))
}

/// Decodes a value made of a single element with identifier `tag`, whose contents `f` reads.
///
/// Components after the ones `f` reads are ignored, as [RFC 4511] section 4 asks for extensibility.
///
/// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-4
pub(crate) fn element_value<T>(
    value: Option<&[u8]>,
    context: &'static str,
    tag: Tag,
    f: impl FnOnce(&mut ReadCursor<'_>) -> DecodeResult<T>,
) -> DecodeResult<T> {
    let mut outer = ReadCursor::new(required(value, context)?);
    let contents = outer.read_element(tag).map_err(DecodeError::into_truncated)?;
    complete(contents, f)
}

/// Decodes a value made of a `SEQUENCE` whose components `f` reads.
pub(crate) fn sequence_of_value<T>(
    value: Option<&[u8]>,
    context: &'static str,
    f: impl FnOnce(&mut ReadCursor<'_>) -> DecodeResult<T>,
) -> DecodeResult<T> {
    element_value(value, context, Tag::SEQUENCE, f)
}

/// Declares a control sent without a value; a value received with it is ignored.
macro_rules! marker_control {
    ($(#[$doc:meta])* $name:ident, $oid:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub struct $name;

        impl $crate::controls::ControlValue for $name {
            const OID: &'static str = $oid;

            fn encode_value(&self) -> ::ironldap_core::EncodeResult<Option<Vec<u8>>> {
                Ok(None)
            }

            fn decode_value(_value: Option<&[u8]>) -> ::ironldap_core::DecodeResult<Self> {
                Ok(Self)
            }
        }
    };
}

pub(crate) use marker_control;

/// Paged results ([RFC 2696]), as a request and as a response control.
///
/// In a request, `size` is the page size and `cookie` is empty on the first search, then the cookie of
/// the previous response. In a response, `size` is the server's estimate of the result set size (or 0), and
/// an empty `cookie` means that there are no more pages.
///
/// [RFC 2696]: https://www.rfc-editor.org/rfc/rfc2696
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct PagedResults {
    pub size: u32,
    pub cookie: Vec<u8>,
}

impl PagedResults {
    const CTX: &'static str = "PagedResults";

    /// The control of the first page of a search.
    pub fn first_page(size: u32) -> Self {
        Self {
            size,
            cookie: Vec::new(),
        }
    }

    /// Returns `true` when there are more pages (the cookie of a response is not empty).
    pub fn has_more(&self) -> bool {
        !self.cookie.is_empty()
    }
}

impl ControlValue for PagedResults {
    const OID: &'static str = PAGED_RESULTS_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            write_max_int(dst, Self::CTX, "size", self.size)?;
            dst.write_octet_string(Tag::OCTET_STRING, &self.cookie);
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, Self::CTX, |c| {
            Ok(Self {
                size: read_max_int(c, Self::CTX, "size")?,
                cookie: read_bytes(c, Tag::OCTET_STRING)?,
            })
        })
    }
}

marker_control!(
    /// ManageDsaIT ([RFC 3296]): referral and alias objects are treated as normal entries.
    ///
    /// [RFC 3296]: https://www.rfc-editor.org/rfc/rfc3296
    ManageDsaIt,
    MANAGE_DSA_IT_OID
);

/// One key of a sort request.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SortKey {
    pub attribute_type: String,
    /// `orderingRule [0]`: the OID of a matching rule (a locale for Active Directory).
    pub ordering_rule: Option<String>,
    /// `reverseOrder [1]`.
    pub reverse_order: bool,
}

impl SortKey {
    pub fn new(attribute_type: impl Into<String>) -> Self {
        Self {
            attribute_type: attribute_type.into(),
            ordering_rule: None,
            reverse_order: false,
        }
    }
}

/// Server-side sorting request ([RFC 2891]). Active Directory sorts on one key only.
///
/// [RFC 2891]: https://www.rfc-editor.org/rfc/rfc2891
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SortRequest {
    pub keys: Vec<SortKey>,
}

impl ControlValue for SortRequest {
    const OID: &'static str = SORT_REQUEST_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            for key in &self.keys {
                dst.write_constructed(Tag::SEQUENCE, |dst| {
                    dst.write_octet_string(Tag::OCTET_STRING, key.attribute_type.as_bytes());
                    if let Some(rule) = &key.ordering_rule {
                        dst.write_octet_string(Tag::context(0, false), rule.as_bytes());
                    }
                    if key.reverse_order {
                        dst.write_boolean(Tag::context(1, false), true);
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "SortRequest", |c| {
            let mut keys = Vec::new();
            while !c.is_empty() {
                let mut k = c.read_element(Tag::SEQUENCE)?;
                let attribute_type = read_string(&mut k, Tag::OCTET_STRING)?;
                let ordering_rule = if k.next_is(Tag::context(0, false)) {
                    Some(read_string(&mut k, Tag::context(0, false))?)
                } else {
                    None
                };
                let reverse_order = if k.next_is(Tag::context(1, false)) {
                    k.read_boolean(Tag::context(1, false))?
                } else {
                    false
                };
                keys.push(SortKey {
                    attribute_type,
                    ordering_rule,
                    reverse_order,
                });
            }
            Ok(Self { keys })
        })
    }
}

/// Server-side sorting response ([RFC 2891]).
///
/// [RFC 2891]: https://www.rfc-editor.org/rfc/rfc2891
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SortResponse {
    /// `sortResult`: a result code (`success`, `unwillingToPerform`, …).
    pub sort_result: ResultCode,
    /// `attributeType [0]`: the attribute that caused the failure.
    pub attribute_type: Option<String>,
}

impl ControlValue for SortResponse {
    const OID: &'static str = SORT_RESPONSE_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            self.sort_result.write(dst);
            if let Some(attr) = &self.attribute_type {
                dst.write_octet_string(Tag::context(0, false), attr.as_bytes());
            }
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, "SortResponse", |c| {
            let sort_result = ResultCode::read(c)?;
            let attribute_type = if c.next_is(Tag::context(0, false)) {
                Some(read_string(c, Tag::context(0, false))?)
            } else {
                None
            };
            Ok(Self {
                sort_result,
                attribute_type,
            })
        })
    }
}

/// The target of a virtual list view request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VlvTarget {
    /// `byoffset [0]`: a 1-based position in a list of an estimated `content_count` entries.
    ByOffset { offset: u32, content_count: u32 },
    /// `greaterThanOrEqual [1]`: the first entry whose sort key is at least this value.
    GreaterThanOrEqual(Vec<u8>),
}

impl Default for VlvTarget {
    fn default() -> Self {
        Self::ByOffset {
            offset: 1,
            content_count: 0,
        }
    }
}

/// Virtual list view request (`LDAP_CONTROL_VLVREQUEST`, [MS-ADTS] 3.1.1.3.4.1.17). Needs a sort control.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct VlvRequest {
    pub before_count: u32,
    pub after_count: u32,
    pub target: VlvTarget,
    /// `contextID`: the `contextIDServer` of the previous response over the same list.
    pub context_id: Option<Vec<u8>>,
}

impl VlvRequest {
    const CTX: &'static str = "VlvRequest";
}

impl ControlValue for VlvRequest {
    const OID: &'static str = VLV_REQUEST_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            write_max_int(dst, Self::CTX, "beforeCount", self.before_count)?;
            write_max_int(dst, Self::CTX, "afterCount", self.after_count)?;
            match &self.target {
                VlvTarget::ByOffset { offset, content_count } => {
                    dst.write_constructed(Tag::context(0, true), |dst| {
                        write_max_int(dst, Self::CTX, "offset", *offset)?;
                        write_max_int(dst, Self::CTX, "contentCount", *content_count)
                    })?;
                }
                VlvTarget::GreaterThanOrEqual(value) => dst.write_octet_string(Tag::context(1, false), value),
            }
            if let Some(id) = &self.context_id {
                dst.write_octet_string(Tag::OCTET_STRING, id);
            }
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, Self::CTX, |c| {
            let before_count = read_max_int(c, Self::CTX, "beforeCount")?;
            let after_count = read_max_int(c, Self::CTX, "afterCount")?;
            let target = if let Some(mut o) = c.read_optional(Tag::context(0, true))? {
                VlvTarget::ByOffset {
                    offset: read_max_int(&mut o, Self::CTX, "offset")?,
                    content_count: read_max_int(&mut o, Self::CTX, "contentCount")?,
                }
            } else {
                VlvTarget::GreaterThanOrEqual(read_bytes(c, Tag::context(1, false))?)
            };
            let context_id = c.read_optional(Tag::OCTET_STRING)?.map(|v| v.remaining().to_vec());
            Ok(Self {
                before_count,
                after_count,
                target,
                context_id,
            })
        })
    }
}

/// Virtual list view response (`LDAP_CONTROL_VLVRESPONSE`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct VlvResponse {
    pub target_position: u32,
    pub content_count: u32,
    /// `virtualListViewResult`: a result code (`success`, `sortControlMissing`, `offsetRangeError`, …).
    pub result: ResultCode,
    pub context_id: Option<Vec<u8>>,
}

impl VlvResponse {
    const CTX: &'static str = "VlvResponse";
}

impl ControlValue for VlvResponse {
    const OID: &'static str = VLV_RESPONSE_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        sequence_value(|dst| {
            write_max_int(dst, Self::CTX, "targetPosition", self.target_position)?;
            write_max_int(dst, Self::CTX, "contentCount", self.content_count)?;
            self.result.write(dst);
            if let Some(id) = &self.context_id {
                dst.write_octet_string(Tag::OCTET_STRING, id);
            }
            Ok(())
        })
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        sequence_of_value(value, Self::CTX, |c| {
            Ok(Self {
                target_position: read_max_int(c, Self::CTX, "targetPosition")?,
                content_count: read_max_int(c, Self::CTX, "contentCount")?,
                result: ResultCode::read(c)?,
                context_id: c.read_optional(Tag::OCTET_STRING)?.map(|v| v.remaining().to_vec()),
            })
        })
    }
}

/// Proxied authorization v2 ([RFC 4370]): perform the operation as another identity. Always critical.
///
/// [RFC 4370]: https://www.rfc-editor.org/rfc/rfc4370
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ProxiedAuthorization {
    /// An `authzId` (`dn:<DN>` or `u:<user>`), or empty for the anonymous identity.
    pub authz_id: String,
}

impl ControlValue for ProxiedAuthorization {
    const OID: &'static str = PROXIED_AUTHORIZATION_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        // The value is the authzId itself, not BER-encoded.
        Ok(Some(self.authz_id.as_bytes().to_vec()))
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        let value = required(value, "ProxiedAuthorization")?;
        let authz_id = core::str::from_utf8(value)
            .map_err(|e| DecodeError::invalid_field("ProxiedAuthorization", "authzId", e.to_string()))?;
        Ok(Self {
            authz_id: authz_id.to_owned(),
        })
    }
}

/// Assertion ([RFC 4528]): perform the operation only if the target entry matches the filter.
///
/// [RFC 4528]: https://www.rfc-editor.org/rfc/rfc4528
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Assertion {
    pub filter: Filter,
}

impl ControlValue for Assertion {
    const OID: &'static str = ASSERTION_OID;

    fn encode_value(&self) -> EncodeResult<Option<Vec<u8>>> {
        ironldap_core::encode_vec(&self.filter).map(Some)
    }

    fn decode_value(value: Option<&[u8]>) -> DecodeResult<Self> {
        let value = required(value, "Assertion")?;
        Ok(Self {
            filter: ironldap_core::decode_exact(value).map_err(DecodeError::into_truncated)?,
        })
    }
}

/// Writes `controls [0]` when there are any.
pub(crate) fn encode_controls(dst: &mut WriteBuf, controls: &[Control]) -> EncodeResult<()> {
    if controls.is_empty() {
        return Ok(());
    }
    dst.write_constructed(Tag::context(0, true), |dst| {
        controls.iter().try_for_each(|c| c.encode(dst))
    })
}

/// Reads `controls [0]` when present.
pub(crate) fn decode_controls(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<Control>> {
    let mut controls = Vec::new();
    if let Some(mut c) = src.read_optional(Tag::context(0, true))? {
        while !c.is_empty() {
            controls.push(Control::decode(&mut c)?);
        }
    }
    Ok(controls)
}

#[cfg(test)]
mod tests {
    use ironldap_core::{decode_exact, encode_vec};

    use super::*;

    fn roundtrip<T: ControlValue + PartialEq + core::fmt::Debug>(value: &T, critical: bool) -> Control {
        let control = Control::from_value(value, critical).unwrap();
        let bytes = encode_vec(&control).unwrap();
        let decoded: Control = decode_exact(&bytes).unwrap();
        assert_eq!(decoded, control);
        assert_eq!(&decoded.value_as::<T>().unwrap().unwrap(), value);
        control
    }

    #[test]
    fn control_encoding() {
        // Paged results with a page size of 1000 and an empty cookie, non-critical.
        let control = Control::from_value(&PagedResults::first_page(1000), false).unwrap();
        let expected = [
            0x30, 0x22, // Control
            0x04, 0x16, b'1', b'.', b'2', b'.', b'8', b'4', b'0', b'.', b'1', b'1', b'3', b'5', b'5', b'6', b'.', b'1',
            b'.', b'4', b'.', b'3', b'1', b'9', // controlType
            0x04, 0x08, 0x30, 0x06, 0x02, 0x02, 0x03, 0xE8, 0x04, 0x00, // controlValue
        ];
        assert_eq!(encode_vec(&control).unwrap(), expected);
        assert_eq!(decode_exact::<Control>(&expected).unwrap(), control);

        // Criticality TRUE and no value.
        let control = Control::from_value(&ManageDsaIt, true).unwrap();
        let bytes = encode_vec(&control).unwrap();
        assert_eq!(&bytes[bytes.len() - 3..], &[0x01, 0x01, 0xFF]);
        assert_eq!(decode_exact::<Control>(&bytes).unwrap(), control);
    }

    #[test]
    fn standard_controls() {
        roundtrip(
            &PagedResults {
                size: 500,
                cookie: vec![1, 2, 3],
            },
            false,
        );
        roundtrip(&ManageDsaIt, true);
        roundtrip(
            &SortRequest {
                keys: vec![
                    SortKey::new("cn"),
                    SortKey {
                        attribute_type: "sn".into(),
                        ordering_rule: Some("1.2.840.113556.1.4.1499".into()),
                        reverse_order: true,
                    },
                ],
            },
            true,
        );
        roundtrip(
            &SortResponse {
                sort_result: ResultCode::UNWILLING_TO_PERFORM,
                attribute_type: Some("cn".into()),
            },
            false,
        );
        roundtrip(
            &VlvRequest {
                before_count: 0,
                after_count: 9,
                target: VlvTarget::ByOffset {
                    offset: 1,
                    content_count: 0,
                },
                context_id: None,
            },
            true,
        );
        roundtrip(
            &VlvRequest {
                before_count: 2,
                after_count: 2,
                target: VlvTarget::GreaterThanOrEqual(b"m".to_vec()),
                context_id: Some(vec![9]),
            },
            true,
        );
        roundtrip(
            &VlvResponse {
                target_position: 1,
                content_count: 42,
                result: ResultCode::SUCCESS,
                context_id: Some(vec![1, 2]),
            },
            false,
        );
        roundtrip(
            &ProxiedAuthorization {
                authz_id: "dn:CN=Admin,DC=example,DC=com".into(),
            },
            true,
        );
        roundtrip(
            &Assertion {
                filter: Filter::eq("cn", "x"),
            },
            true,
        );
    }

    #[test]
    fn lookup() {
        let controls = vec![
            Control::from_value(&ManageDsaIt, false).unwrap(),
            Control::from_value(&PagedResults::first_page(10), false).unwrap(),
        ];
        assert_eq!(find_control::<PagedResults>(&controls).unwrap().unwrap().size, 10);
        assert!(find_control::<SortResponse>(&controls).unwrap().is_none());
        let doubled = [controls.clone(), controls.clone()].concat();
        assert!(find_control::<PagedResults>(&doubled).is_err());
        assert!(find_control::<SortResponse>(&doubled).unwrap().is_none());
        assert!(controls[0].value_as::<PagedResults>().unwrap().is_none());
        // A value that does not decode.
        let bad = Control::new(PAGED_RESULTS_OID, false, Some(vec![0x30, 0x05, 0x02]));
        assert!(bad.value_as::<PagedResults>().is_err());
        assert!(!bad.value_as::<PagedResults>().unwrap_err().is_incomplete());
        assert!(
            Control::new(PAGED_RESULTS_OID, false, None)
                .value_as::<PagedResults>()
                .is_err()
        );
        assert!(!PagedResults::first_page(1).has_more());
    }
}
