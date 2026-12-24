//! `LDAPMessage` and the `protocolOp` CHOICE ([RFC 4511] section 4.1.1, 4.2).
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-4.1.1

use ironldap_core::{
    Decode, DecodeError, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, Tag, TagClass, WriteBuf,
};

use crate::LdapResult;
use crate::common::{MAX_INT, complete, read_max_int, write_max_int, write_strings};
use crate::controls::{Control, decode_controls, encode_controls};
use crate::extended::{ExtendedRequest, ExtendedResponse, IntermediateResponse};
use crate::ops::{
    AbandonRequest, AddRequest, BindRequest, BindResponse, CompareRequest, DelRequest, ModifyDnRequest, ModifyRequest,
    SearchRequest, SearchResultEntry, SearchResultReference, decode_uris,
};

/// `protocolOp`: the operation an `LDAPMessage` carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolOp {
    BindRequest(BindRequest),
    BindResponse(BindResponse),
    UnbindRequest,
    SearchRequest(SearchRequest),
    SearchResultEntry(SearchResultEntry),
    SearchResultDone(LdapResult),
    SearchResultReference(SearchResultReference),
    ModifyRequest(ModifyRequest),
    ModifyResponse(LdapResult),
    AddRequest(AddRequest),
    AddResponse(LdapResult),
    DelRequest(DelRequest),
    DelResponse(LdapResult),
    ModifyDnRequest(ModifyDnRequest),
    ModifyDnResponse(LdapResult),
    CompareRequest(CompareRequest),
    CompareResponse(LdapResult),
    AbandonRequest(AbandonRequest),
    ExtendedRequest(ExtendedRequest),
    ExtendedResponse(ExtendedResponse),
    IntermediateResponse(IntermediateResponse),
}

const UNBIND_TAG: Tag = Tag::application(2, false);
const SEARCH_RESULT_DONE_TAG: Tag = Tag::application(5, true);
const MODIFY_RESPONSE_TAG: Tag = Tag::application(7, true);
const ADD_RESPONSE_TAG: Tag = Tag::application(9, true);
const DEL_RESPONSE_TAG: Tag = Tag::application(11, true);
const MODIFY_DN_RESPONSE_TAG: Tag = Tag::application(13, true);
const COMPARE_RESPONSE_TAG: Tag = Tag::application(15, true);

impl ProtocolOp {
    const CTX: &'static str = "ProtocolOp";

    /// The identifier of the operation.
    pub const fn tag(&self) -> Tag {
        match self {
            Self::BindRequest(_) => BindRequest::TAG,
            Self::BindResponse(_) => BindResponse::TAG,
            Self::UnbindRequest => UNBIND_TAG,
            Self::SearchRequest(_) => SearchRequest::TAG,
            Self::SearchResultEntry(_) => SearchResultEntry::TAG,
            Self::SearchResultDone(_) => SEARCH_RESULT_DONE_TAG,
            Self::SearchResultReference(_) => SearchResultReference::TAG,
            Self::ModifyRequest(_) => ModifyRequest::TAG,
            Self::ModifyResponse(_) => MODIFY_RESPONSE_TAG,
            Self::AddRequest(_) => AddRequest::TAG,
            Self::AddResponse(_) => ADD_RESPONSE_TAG,
            Self::DelRequest(_) => DelRequest::TAG,
            Self::DelResponse(_) => DEL_RESPONSE_TAG,
            Self::ModifyDnRequest(_) => ModifyDnRequest::TAG,
            Self::ModifyDnResponse(_) => MODIFY_DN_RESPONSE_TAG,
            Self::CompareRequest(_) => CompareRequest::TAG,
            Self::CompareResponse(_) => COMPARE_RESPONSE_TAG,
            Self::AbandonRequest(_) => AbandonRequest::TAG,
            Self::ExtendedRequest(_) => ExtendedRequest::TAG,
            Self::ExtendedResponse(_) => ExtendedResponse::TAG,
            Self::IntermediateResponse(_) => IntermediateResponse::TAG,
        }
    }

    /// The name of the operation in [RFC 4511], for logs and errors.
    ///
    /// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
    pub const fn name(&self) -> &'static str {
        match self {
            Self::BindRequest(_) => "BindRequest",
            Self::BindResponse(_) => "BindResponse",
            Self::UnbindRequest => "UnbindRequest",
            Self::SearchRequest(_) => "SearchRequest",
            Self::SearchResultEntry(_) => "SearchResultEntry",
            Self::SearchResultDone(_) => "SearchResultDone",
            Self::SearchResultReference(_) => "SearchResultReference",
            Self::ModifyRequest(_) => "ModifyRequest",
            Self::ModifyResponse(_) => "ModifyResponse",
            Self::AddRequest(_) => "AddRequest",
            Self::AddResponse(_) => "AddResponse",
            Self::DelRequest(_) => "DelRequest",
            Self::DelResponse(_) => "DelResponse",
            Self::ModifyDnRequest(_) => "ModifyDNRequest",
            Self::ModifyDnResponse(_) => "ModifyDNResponse",
            Self::CompareRequest(_) => "CompareRequest",
            Self::CompareResponse(_) => "CompareResponse",
            Self::AbandonRequest(_) => "AbandonRequest",
            Self::ExtendedRequest(_) => "ExtendedRequest",
            Self::ExtendedResponse(_) => "ExtendedResponse",
            Self::IntermediateResponse(_) => "IntermediateResponse",
        }
    }

    /// The `LDAPResult` of a response that has one.
    pub fn result(&self) -> Option<&LdapResult> {
        match self {
            Self::BindResponse(r) => Some(&r.result),
            Self::ExtendedResponse(r) => Some(&r.result),
            Self::SearchResultDone(r)
            | Self::ModifyResponse(r)
            | Self::AddResponse(r)
            | Self::DelResponse(r)
            | Self::ModifyDnResponse(r)
            | Self::CompareResponse(r) => Some(r),
            _ => None,
        }
    }

    fn result_contents(dst: &mut WriteBuf, tag: Tag, result: &LdapResult) -> EncodeResult<()> {
        dst.write_constructed(tag, |dst| result.encode_components(dst))
    }
}

impl Encode for ProtocolOp {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let tag = self.tag();
        match self {
            Self::BindRequest(op) => dst.write_constructed(tag, |dst| op.encode_contents(dst)),
            Self::BindResponse(op) => dst.write_constructed(tag, |dst| op.encode_contents(dst)),
            Self::UnbindRequest => {
                dst.write_null(tag);
                Ok(())
            }
            Self::SearchRequest(op) => dst.write_constructed(tag, |dst| op.encode_contents(dst)),
            Self::SearchResultEntry(op) => dst.write_constructed(tag, |dst| op.encode_contents(dst)),
            Self::SearchResultReference(op) => dst.write_constructed(tag, |dst| {
                write_strings(dst, &op.uris);
                Ok(())
            }),
            Self::ModifyRequest(op) => dst.write_constructed(tag, |dst| op.encode_contents(dst)),
            Self::AddRequest(op) => dst.write_constructed(tag, |dst| op.encode_contents(dst)),
            Self::DelRequest(op) => {
                dst.write_octet_string(tag, op.entry.as_bytes());
                Ok(())
            }
            Self::ModifyDnRequest(op) => dst.write_constructed(tag, |dst| {
                op.encode_contents(dst);
                Ok(())
            }),
            Self::CompareRequest(op) => dst.write_constructed(tag, |dst| op.encode_contents(dst)),
            Self::AbandonRequest(op) => {
                if op.message_id > MAX_INT {
                    return Err(EncodeError::invalid_field(
                        Self::CTX,
                        "AbandonRequest",
                        "message ID exceeds maxInt",
                    ));
                }
                dst.write_integer(tag, i64::from(op.message_id));
                Ok(())
            }
            Self::ExtendedRequest(op) => dst.write_constructed(tag, |dst| {
                op.encode_contents(dst);
                Ok(())
            }),
            Self::ExtendedResponse(op) => dst.write_constructed(tag, |dst| op.encode_contents(dst)),
            Self::IntermediateResponse(op) => dst.write_constructed(tag, |dst| {
                op.encode_contents(dst);
                Ok(())
            }),
            Self::SearchResultDone(r)
            | Self::ModifyResponse(r)
            | Self::AddResponse(r)
            | Self::DelResponse(r)
            | Self::ModifyDnResponse(r)
            | Self::CompareResponse(r) => Self::result_contents(dst, tag, r),
        }
    }

    fn name(&self) -> &'static str {
        Self::CTX
    }
}

impl Decode<'_> for ProtocolOp {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let (tag, mut c) = src.read_tlv()?;
        if tag.class != TagClass::Application {
            return Err(DecodeError::invalid_field(
                Self::CTX,
                "tag",
                format!("{tag} is not an operation"),
            ));
        }
        let expect = |expected: Tag| {
            if tag == expected {
                Ok(())
            } else {
                Err(DecodeError::unexpected_tag(Self::CTX, expected, tag))
            }
        };
        let c = &mut c;
        let op = match tag.number {
            0 => {
                expect(BindRequest::TAG)?;
                Self::BindRequest(BindRequest::decode_contents(c)?)
            }
            1 => {
                expect(BindResponse::TAG)?;
                Self::BindResponse(BindResponse::decode_contents(c)?)
            }
            2 => {
                expect(UNBIND_TAG)?;
                // NULL contents; tolerate trailing bytes as other implementations do.
                Self::UnbindRequest
            }
            3 => {
                expect(SearchRequest::TAG)?;
                Self::SearchRequest(SearchRequest::decode_contents(c)?)
            }
            4 => {
                expect(SearchResultEntry::TAG)?;
                Self::SearchResultEntry(SearchResultEntry::decode_contents(c)?)
            }
            5 => {
                expect(SEARCH_RESULT_DONE_TAG)?;
                Self::SearchResultDone(LdapResult::decode_components(c)?)
            }
            6 => {
                expect(ModifyRequest::TAG)?;
                Self::ModifyRequest(ModifyRequest::decode_contents(c)?)
            }
            7 => {
                expect(MODIFY_RESPONSE_TAG)?;
                Self::ModifyResponse(LdapResult::decode_components(c)?)
            }
            8 => {
                expect(AddRequest::TAG)?;
                Self::AddRequest(AddRequest::decode_contents(c)?)
            }
            9 => {
                expect(ADD_RESPONSE_TAG)?;
                Self::AddResponse(LdapResult::decode_components(c)?)
            }
            10 => {
                expect(DelRequest::TAG)?;
                let entry = core::str::from_utf8(c.read_remaining())
                    .map_err(|e| DecodeError::invalid_field(Self::CTX, "DelRequest", e.to_string()))?;
                Self::DelRequest(DelRequest {
                    entry: entry.to_owned(),
                })
            }
            11 => {
                expect(DEL_RESPONSE_TAG)?;
                Self::DelResponse(LdapResult::decode_components(c)?)
            }
            12 => {
                expect(ModifyDnRequest::TAG)?;
                Self::ModifyDnRequest(ModifyDnRequest::decode_contents(c)?)
            }
            13 => {
                expect(MODIFY_DN_RESPONSE_TAG)?;
                Self::ModifyDnResponse(LdapResult::decode_components(c)?)
            }
            14 => {
                expect(CompareRequest::TAG)?;
                Self::CompareRequest(CompareRequest::decode_contents(c)?)
            }
            15 => {
                expect(COMPARE_RESPONSE_TAG)?;
                Self::CompareResponse(LdapResult::decode_components(c)?)
            }
            16 => {
                expect(AbandonRequest::TAG)?;
                let id = ironldap_core::ber::decode_integer(c.read_remaining())?;
                let message_id = u32::try_from(id).ok().filter(|v| *v <= MAX_INT).ok_or_else(|| {
                    DecodeError::invalid_field(Self::CTX, "AbandonRequest", "message ID out of range")
                })?;
                Self::AbandonRequest(AbandonRequest { message_id })
            }
            19 => {
                expect(SearchResultReference::TAG)?;
                Self::SearchResultReference(SearchResultReference { uris: decode_uris(c)? })
            }
            23 => {
                expect(ExtendedRequest::TAG)?;
                Self::ExtendedRequest(ExtendedRequest::decode_contents(c)?)
            }
            24 => {
                expect(ExtendedResponse::TAG)?;
                Self::ExtendedResponse(ExtendedResponse::decode_contents(c)?)
            }
            25 => {
                expect(IntermediateResponse::TAG)?;
                Self::IntermediateResponse(IntermediateResponse::decode_contents(c)?)
            }
            _ => return Err(DecodeError::unsupported(Self::CTX, format!("operation {tag}"))),
        };
        Ok(op)
    }
}

/// `LDAPMessage`: the envelope of every request and response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapMessage {
    /// `messageID`: chosen by the client, echoed by the server; 0 for unsolicited notifications.
    pub message_id: u32,
    pub protocol_op: ProtocolOp,
    /// `controls [0]`.
    pub controls: Vec<Control>,
}

impl LdapMessage {
    const CTX: &'static str = "LDAPMessage";

    pub fn new(message_id: u32, protocol_op: ProtocolOp) -> Self {
        Self {
            message_id,
            protocol_op,
            controls: Vec::new(),
        }
    }

    /// Adds controls to the message.
    #[must_use]
    pub fn with_controls(mut self, controls: impl IntoIterator<Item = Control>) -> Self {
        self.controls.extend(controls);
        self
    }

    /// Returns `true` for an unsolicited notification (message ID 0).
    pub fn is_unsolicited(&self) -> bool {
        self.message_id == 0
    }
}

impl Encode for LdapMessage {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_constructed(Tag::SEQUENCE, |dst| {
            write_max_int(dst, Self::CTX, "messageID", self.message_id)?;
            self.protocol_op.encode(dst)?;
            encode_controls(dst, &self.controls)
        })
    }

    fn name(&self) -> &'static str {
        Self::CTX
    }
}

impl Decode<'_> for LdapMessage {
    /// Decodes one message. A "not enough bytes" error means the outer element is incomplete; once it is
    /// complete, an inner element overrunning it is reported as invalid instead.
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let contents = src.read_element(Tag::SEQUENCE)?;
        complete(contents, |c| {
            let message_id = read_max_int(c, Self::CTX, "messageID")?;
            let protocol_op = ProtocolOp::decode(c)?;
            let controls = decode_controls(c)?;
            Ok(Self {
                message_id,
                protocol_op,
                controls,
            })
        })
    }
}

/// Returns the size of the `LDAPMessage` at the start of `bytes`, from its header alone.
///
/// A stream reader calls it to learn how many bytes to wait for, and can reject an oversized message
/// before buffering it. Returns a "not enough bytes" error while the header is incomplete.
pub fn message_len(bytes: &[u8]) -> DecodeResult<usize> {
    if let Some(&first) = bytes.first()
        && first != 0x30
    {
        return Err(DecodeError::unexpected_tag(
            "LDAPMessage",
            Tag::SEQUENCE,
            ReadCursor::new(bytes).peek_tag()?,
        ));
    }
    ironldap_core::ber::frame_len(bytes)
}

/// Reads the message ID of the complete `LDAPMessage` in `bytes`, whatever its operation is worth: when the message
/// cannot be decoded, it tells which request that concerns.
pub fn message_id(bytes: &[u8]) -> DecodeResult<u32> {
    let mut contents = ReadCursor::new(bytes).read_element(Tag::SEQUENCE)?;
    let id = read_max_int(&mut contents, LdapMessage::CTX, "messageID")?;
    if contents.is_empty() {
        return Err(DecodeError::invalid_field(LdapMessage::CTX, "protocolOp", "missing"));
    }
    Ok(id)
}

/// Encodes the response of a Sicily bind step ([MS-ADTS] 5.1.1.1.3), whose `serverCreds` take the place of
/// the `matchedDN` and may not be UTF-8: `LdapResult` cannot carry them, and [`BindResponse`] decodes them into
/// `server_sasl_creds`.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
pub fn encode_sicily_response(
    message_id: u32,
    result_code: crate::ResultCode,
    diagnostic_message: &str,
    server_creds: &[u8],
) -> EncodeResult<Vec<u8>> {
    let mut dst = WriteBuf::new();
    dst.write_constructed(Tag::SEQUENCE, |dst| {
        write_max_int(dst, LdapMessage::CTX, "messageID", message_id)?;
        dst.write_constructed(BindResponse::TAG, |dst| {
            result_code.write(dst);
            dst.write_octet_string(Tag::OCTET_STRING, server_creds);
            dst.write_octet_string(Tag::OCTET_STRING, diagnostic_message.as_bytes());
            Ok(())
        })
    })?;
    Ok(dst.into_inner())
}

#[cfg(test)]
mod tests {
    use ironldap_core::{decode_exact, encode_vec};

    use super::*;
    use crate::controls::PagedResults;
    use crate::extended::{
        BatchResponse, NOTICE_OF_DISCONNECTION_OID, PasswordModify, PasswordModifyResponse, TtlRefreshResponse,
        decode_batch_request, decode_cancel_request, decode_ttl_refresh_request,
    };
    use crate::filter::AttributeValueAssertion;
    use crate::ops::{
        Authentication, Change, DerefAliases, ModifyOperation, PartialAttribute, SaslCredentials, SearchScope,
    };
    use crate::{Filter, ResultCode, find_control};

    fn check(message: &LdapMessage, expected: &[u8]) {
        assert_eq!(encode_vec(message).unwrap(), expected, "{message:?}");
        assert_eq!(&decode_exact::<LdapMessage>(expected).unwrap(), message);
        assert_eq!(message_len(expected).unwrap(), expected.len());
    }

    fn roundtrip(message: &LdapMessage) {
        let bytes = encode_vec(message).unwrap();
        assert_eq!(&decode_exact::<LdapMessage>(&bytes).unwrap(), message);
    }

    #[test]
    fn sicily_response() {
        let challenge = b"NTLMSSP\0\x02\0\0\0\xff\xfe".to_vec();
        let bytes = encode_sicily_response(3, ResultCode::SUCCESS, "", &challenge).unwrap();
        let message: LdapMessage = decode_exact(&bytes).unwrap();
        let ProtocolOp::BindResponse(response) = message.protocol_op else {
            panic!("not a bind response");
        };
        assert_eq!(message.message_id, 3);
        assert!(response.result.is_success());
        assert_eq!(response.sicily_server_creds(), challenge);
    }

    #[test]
    fn sicily_challenge_in_matched_dn() {
        // SicilyBindResponse: success, serverCreds (a binary NTLM CHALLENGE) where matchedDN is, errorMessage.
        let challenge = b"NTLMSSP\0\x02\0\0\0\xff\xfe";
        let mut contents = vec![0x0a, 0x01, 0x00, 0x04, u8::try_from(challenge.len()).unwrap()];
        contents.extend_from_slice(challenge);
        contents.extend_from_slice(&[0x04, 0x00]);
        let mut op = vec![0x61, u8::try_from(contents.len()).unwrap()];
        op.extend_from_slice(&contents);
        let mut bytes = vec![0x30, u8::try_from(op.len() + 3).unwrap(), 0x02, 0x01, 0x02];
        bytes.extend_from_slice(&op);

        let message: LdapMessage = decode_exact(&bytes).unwrap();
        let ProtocolOp::BindResponse(response) = message.protocol_op else {
            panic!("expected a bind response");
        };
        assert!(response.result.is_success());
        assert_eq!(response.sicily_server_creds(), challenge);

        // A UTF-8 matchedDN stays where it is; the Sicily creds are its bytes.
        let response = BindResponse {
            result: LdapResult {
                matched_dn: String::from("NTLM"),
                ..LdapResult::success()
            },
            server_sasl_creds: None,
        };
        let bytes = encode_vec(&LdapMessage::new(1, ProtocolOp::BindResponse(response.clone()))).unwrap();
        let decoded: LdapMessage = decode_exact(&bytes).unwrap();
        assert_eq!(decoded.protocol_op, ProtocolOp::BindResponse(response));
    }

    #[test]
    fn anonymous_bind() {
        check(
            &LdapMessage::new(1, ProtocolOp::BindRequest(BindRequest::anonymous())),
            &[
                0x30, 0x0C, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
            ],
        );
        check(
            &LdapMessage::new(
                1,
                ProtocolOp::BindResponse(BindResponse {
                    result: LdapResult::success(),
                    server_sasl_creds: None,
                }),
            ),
            &[
                0x30, 0x0C, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ],
        );
    }

    #[test]
    fn unbind() {
        check(
            &LdapMessage::new(3, ProtocolOp::UnbindRequest),
            &[0x30, 0x05, 0x02, 0x01, 0x03, 0x42, 0x00],
        );
    }

    #[test]
    fn root_dse_search() {
        let mut expected = vec![
            0x30, 0x35, 0x02, 0x01, 0x02, // LDAPMessage, messageID 2
            0x63, 0x30, // SearchRequest
            0x04, 0x00, // baseObject ""
            0x0A, 0x01, 0x00, // scope baseObject
            0x0A, 0x01, 0x00, // derefAliases never
            0x02, 0x01, 0x00, // sizeLimit
            0x02, 0x01, 0x00, // timeLimit
            0x01, 0x01, 0x00, // typesOnly FALSE
            0x87, 0x0B, // present
        ];
        expected.extend_from_slice(b"objectClass");
        expected.extend_from_slice(&[0x30, 0x10, 0x04, 0x0E]);
        expected.extend_from_slice(b"namingContexts");
        check(
            &LdapMessage::new(
                2,
                ProtocolOp::SearchRequest(SearchRequest::root_dse(["namingContexts"])),
            ),
            &expected,
        );
    }

    #[test]
    fn active_directory_long_lengths() {
        // Active Directory encodes every length on four bytes.
        let bytes = [
            0x30, 0x84, 0x00, 0x00, 0x00, 0x10, 0x02, 0x01, 0x02, 0x65, 0x84, 0x00, 0x00, 0x00, 0x07, 0x0A, 0x01, 0x00,
            0x04, 0x00, 0x04, 0x00,
        ];
        assert_eq!(message_len(&bytes).unwrap(), bytes.len());
        let message: LdapMessage = decode_exact(&bytes).unwrap();
        assert_eq!(message.message_id, 2);
        assert_eq!(message.protocol_op, ProtocolOp::SearchResultDone(LdapResult::success()));
        assert!(message.protocol_op.result().unwrap().is_success());
        // Re-encoded with minimal lengths.
        assert_eq!(
            encode_vec(&message).unwrap(),
            [
                0x30, 0x0C, 0x02, 0x01, 0x02, 0x65, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
            ]
        );
    }

    #[test]
    fn notice_of_disconnection() {
        let message = LdapMessage::new(
            0,
            ProtocolOp::ExtendedResponse(ExtendedResponse {
                result: LdapResult::new(ResultCode::UNAVAILABLE, "shutting down"),
                response_name: Some(NOTICE_OF_DISCONNECTION_OID.to_owned()),
                response_value: None,
            }),
        );
        roundtrip(&message);
        assert!(message.is_unsolicited());
        let ProtocolOp::ExtendedResponse(response) = &message.protocol_op else {
            unreachable!()
        };
        assert!(response.is_notice_of_disconnection());
        let bytes = encode_vec(&message).unwrap();
        // responseName [10] is a primitive context tag.
        assert!(bytes.windows(2).any(|w| w == [0x8A, 0x16]));
    }

    #[test]
    fn every_operation_roundtrips() {
        let result = LdapResult {
            result_code: ResultCode::REFERRAL,
            matched_dn: "DC=example,DC=com".into(),
            diagnostic_message: "0000202B: RefErr".into(),
            referral: Some(vec!["ldap://other.example.com/DC=other,DC=example,DC=com".into()]),
        };
        let attribute = PartialAttribute::new("member", [&b"CN=a"[..], b"CN=b"]);
        let ops = vec![
            ProtocolOp::BindRequest(BindRequest::simple("CN=admin,DC=example,DC=com", "secret")),
            ProtocolOp::BindRequest(BindRequest::sasl("GSS-SPNEGO", Some(vec![0x60, 0x01, 0x00]))),
            ProtocolOp::BindRequest(BindRequest::sasl("EXTERNAL", None)),
            ProtocolOp::BindRequest(BindRequest {
                version: 3,
                name: String::new(),
                authentication: Authentication::SicilyPackageDiscovery(Vec::new()),
            }),
            ProtocolOp::BindRequest(BindRequest {
                version: 3,
                name: "NTLM".into(),
                authentication: Authentication::SicilyNegotiate(b"NTLMSSP\0\x01".to_vec()),
            }),
            ProtocolOp::BindRequest(BindRequest {
                version: 3,
                name: "NTLM".into(),
                authentication: Authentication::SicilyResponse(b"NTLMSSP\0\x03".to_vec()),
            }),
            ProtocolOp::BindResponse(BindResponse {
                result: LdapResult::new(ResultCode::SASL_BIND_IN_PROGRESS, ""),
                server_sasl_creds: Some(vec![0xA1, 0x00]),
            }),
            ProtocolOp::UnbindRequest,
            ProtocolOp::SearchRequest(SearchRequest {
                base_object: "DC=example,DC=com".into(),
                scope: SearchScope::SubordinateSubtree,
                deref_aliases: DerefAliases::DerefAlways,
                size_limit: 1000,
                time_limit: 30,
                types_only: true,
                filter: Filter::parse("(&(objectCategory=person)(sAMAccountName=adm*))").unwrap(),
                attributes: vec!["cn".into(), "memberOf".into()],
            }),
            ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: "CN=group,DC=example,DC=com".into(),
                attributes: vec![attribute.clone(), PartialAttribute::new("cn", [&b"group"[..]])],
            }),
            ProtocolOp::SearchResultDone(result),
            ProtocolOp::SearchResultReference(SearchResultReference {
                uris: vec!["ldap://a.example.com/".into(), "ldap://b.example.com/".into()],
            }),
            ProtocolOp::ModifyRequest(ModifyRequest {
                object: "CN=group,DC=example,DC=com".into(),
                changes: vec![
                    Change::new(ModifyOperation::Add, attribute),
                    Change::new(
                        ModifyOperation::Delete,
                        PartialAttribute::new("description", Vec::<Vec<u8>>::new()),
                    ),
                    Change::new(ModifyOperation::Replace, PartialAttribute::new("cn", [&b"x"[..]])),
                    Change::new(
                        ModifyOperation::Increment,
                        PartialAttribute::new("uidNumber", [&b"1"[..]]),
                    ),
                ],
            }),
            ProtocolOp::ModifyResponse(LdapResult::success()),
            ProtocolOp::AddRequest(AddRequest {
                entry: "CN=new,DC=example,DC=com".into(),
                attributes: vec![PartialAttribute::new("objectClass", [&b"top"[..], b"group"])],
            }),
            ProtocolOp::AddResponse(LdapResult::new(ResultCode::ENTRY_ALREADY_EXISTS, "exists")),
            ProtocolOp::DelRequest(DelRequest {
                entry: "CN=old,DC=example,DC=com".into(),
            }),
            ProtocolOp::DelResponse(LdapResult::success()),
            ProtocolOp::ModifyDnRequest(ModifyDnRequest {
                entry: "CN=a,DC=example,DC=com".into(),
                new_rdn: "CN=b".into(),
                delete_old_rdn: true,
                new_superior: Some("OU=x,DC=example,DC=com".into()),
            }),
            ProtocolOp::ModifyDnRequest(ModifyDnRequest {
                entry: "CN=a,DC=example,DC=com".into(),
                new_rdn: "CN=b".into(),
                delete_old_rdn: false,
                new_superior: None,
            }),
            ProtocolOp::ModifyDnResponse(LdapResult::success()),
            ProtocolOp::CompareRequest(CompareRequest {
                entry: "CN=a,DC=example,DC=com".into(),
                ava: AttributeValueAssertion::new("cn", "a"),
            }),
            ProtocolOp::CompareResponse(LdapResult::new(ResultCode::COMPARE_TRUE, "")),
            ProtocolOp::AbandonRequest(AbandonRequest { message_id: 7 }),
            ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls()),
            ProtocolOp::ExtendedRequest(ExtendedRequest::password_modify(&PasswordModify {
                user_identity: Some("u:alice".into()),
                old_password: Some(b"old".to_vec()),
                new_password: None,
            })),
            ProtocolOp::ExtendedResponse(ExtendedResponse {
                result: LdapResult::success(),
                response_name: Some(crate::extended::WHO_AM_I_OID.into()),
                response_value: Some(b"u:EXAMPLE\\alice".to_vec()),
            }),
            ProtocolOp::IntermediateResponse(IntermediateResponse {
                response_name: Some("1.3.6.1.4.1.4203.1.9.1.4".into()),
                response_value: Some(vec![0xA0, 0x00]),
            }),
            ProtocolOp::IntermediateResponse(IntermediateResponse::default()),
        ];
        for (i, op) in ops.into_iter().enumerate() {
            let message = LdapMessage::new(u32::try_from(i).unwrap() + 1, op);
            roundtrip(&message);
            assert_eq!(message.protocol_op.tag().class, TagClass::Application);
            assert!(!message.protocol_op.name().is_empty());
        }
    }

    #[test]
    fn controls_on_messages() {
        let message = LdapMessage::new(
            5,
            ProtocolOp::SearchRequest(SearchRequest::new(
                "DC=example,DC=com",
                SearchScope::WholeSubtree,
                Filter::eq("objectClass", "user"),
            )),
        )
        .with_controls([
            Control::from_value(&PagedResults::first_page(500), true).unwrap(),
            Control::from_value(&crate::ad::ShowDeleted, false).unwrap(),
        ]);
        roundtrip(&message);
        let paged: PagedResults = find_control(&message.controls).unwrap().unwrap();
        assert_eq!(paged.size, 500);
        // controls [0] is a constructed context tag after the operation.
        let bytes = encode_vec(&message).unwrap();
        let mut controls = WriteBuf::new();
        encode_controls(&mut controls, &message.controls).unwrap();
        assert_eq!(controls.as_slice()[0], 0xA0);
        assert!(bytes.ends_with(controls.as_slice()));
    }

    #[test]
    fn streaming() {
        let message = LdapMessage::new(9, ProtocolOp::DelRequest(DelRequest { entry: "CN=x".into() }));
        let bytes = encode_vec(&message).unwrap();
        for len in 0..bytes.len() {
            let err = decode_exact::<LdapMessage>(&bytes[..len]).unwrap_err();
            assert!(err.is_incomplete(), "{len}: {err}");
        }
        assert!(message_len(&[]).unwrap_err().is_incomplete());
        assert!(message_len(&[0x30]).unwrap_err().is_incomplete());
        assert_eq!(message_len(&bytes[..2]).unwrap(), bytes.len());
        assert!(!message_len(&[0x04, 0x00]).unwrap_err().is_incomplete());

        // Two messages back to back.
        let mut two = bytes.clone();
        two.extend_from_slice(&bytes);
        let mut cursor = ReadCursor::new(&two);
        assert_eq!(LdapMessage::decode(&mut cursor).unwrap(), message);
        assert_eq!(LdapMessage::decode(&mut cursor).unwrap(), message);
        assert!(cursor.is_empty());

        // An inner length overrunning a complete message is malformed, not incomplete.
        let bad = [0x30, 0x06, 0x02, 0x01, 0x01, 0x4A, 0x05, 0x41];
        let err = decode_exact::<LdapMessage>(&bad).unwrap_err();
        assert!(!err.is_incomplete(), "{err}");
    }

    #[test]
    fn rejects() {
        // Negative message ID.
        assert!(decode_exact::<LdapMessage>(&[0x30, 0x05, 0x02, 0x01, 0xFF, 0x42, 0x00]).is_err());
        // Unknown operation [APPLICATION 30].
        assert!(decode_exact::<LdapMessage>(&[0x30, 0x05, 0x02, 0x01, 0x01, 0x5E, 0x00]).is_err());
        // DelRequest in the constructed form.
        assert!(decode_exact::<LdapMessage>(&[0x30, 0x05, 0x02, 0x01, 0x01, 0x6A, 0x00]).is_err());
        // Bind version 0.
        assert!(
            decode_exact::<LdapMessage>(&[
                0x30, 0x0C, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x00, 0x04, 0x00, 0x80, 0x00
            ])
            .is_err()
        );
        // Message IDs above maxInt cannot be encoded.
        assert!(encode_vec(&LdapMessage::new(u32::MAX, ProtocolOp::UnbindRequest)).is_err());
    }

    #[test]
    fn simple_password_not_in_debug() {
        let request = BindRequest::simple("CN=admin", "hunter2");
        let debug = format!("{request:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(debug.contains("<7 bytes>"));
        let sasl = Authentication::Sasl(SaslCredentials::default());
        assert!(format!("{sasl:?}").starts_with("Sasl"));
    }

    #[test]
    fn extended_values() {
        let cancel = ExtendedRequest::cancel(42);
        assert_eq!(
            cancel.request_value.as_deref(),
            Some(&[0x30, 0x03, 0x02, 0x01, 0x2A][..])
        );
        assert_eq!(decode_cancel_request(&cancel).unwrap(), 42);

        let refresh = ExtendedRequest::ttl_refresh("CN=dyn,DC=example,DC=com", 900);
        assert_eq!(
            &refresh.request_value.as_deref().unwrap()[..4],
            &[0x30, 0x1E, 0x80, 0x18]
        );
        assert_eq!(
            decode_ttl_refresh_request(&refresh).unwrap(),
            (String::from("CN=dyn,DC=example,DC=com"), 900)
        );
        let granted = TtlRefreshResponse { response_ttl: 2000 };
        let response = ExtendedResponse {
            result: LdapResult::success(),
            response_name: None,
            response_value: Some(granted.encode_value()),
        };
        assert_eq!(TtlRefreshResponse::decode(&response).unwrap(), granted);
        let response = ExtendedResponse {
            result: LdapResult::success(),
            response_name: None,
            response_value: Some(vec![0x30, 0x04, 0x81, 0x02, 0x03, 0x84]),
        };
        assert_eq!(TtlRefreshResponse::decode(&response).unwrap().response_ttl, 900);

        let response = ExtendedResponse {
            response_value: Some(vec![0x30, 0x04, 0x80, 0x02, b'p', b'w']),
            ..ExtendedResponse::default()
        };
        assert_eq!(
            PasswordModifyResponse::decode(&response)
                .unwrap()
                .gen_password
                .as_deref(),
            Some(&b"pw"[..])
        );
        assert_eq!(
            PasswordModifyResponse::decode(&ExtendedResponse::default()).unwrap(),
            PasswordModifyResponse::default()
        );
        // Neither shows its passwords.
        let modify = PasswordModify {
            user_identity: Some("u:alice".into()),
            old_password: Some(b"old".to_vec()),
            new_password: Some(b"new".to_vec()),
        };
        assert_eq!(
            format!("{modify:?}"),
            r#"PasswordModify { user_identity: Some("u:alice"), .. }"#
        );
        let modified = PasswordModifyResponse {
            gen_password: Some(b"pw".to_vec()),
        };
        assert_eq!(format!("{modified:?}"), "PasswordModifyResponse { .. }");

        let who = ExtendedResponse {
            response_value: Some(b"u:EXAMPLE\\alice".to_vec()),
            ..ExtendedResponse::default()
        };
        assert_eq!(who.who_am_i().unwrap(), "u:EXAMPLE\\alice");
        assert_eq!(ExtendedResponse::default().who_am_i().unwrap(), "");

        let batched = vec![
            LdapMessage::new(1, ProtocolOp::DelRequest(DelRequest { entry: "CN=a".into() })),
            LdapMessage::new(2, ProtocolOp::DelRequest(DelRequest { entry: "CN=b".into() })),
        ];
        let request = ExtendedRequest::batch(&batched).unwrap();
        assert_eq!(decode_batch_request(&request).unwrap(), batched);
        let responses = BatchResponse {
            messages: vec![
                LdapMessage::new(1, ProtocolOp::DelResponse(LdapResult::success())),
                LdapMessage::new(2, ProtocolOp::DelResponse(LdapResult::success())),
            ],
        };
        let response = ExtendedResponse {
            response_value: Some(responses.encode_value().unwrap()),
            ..ExtendedResponse::default()
        };
        assert_eq!(BatchResponse::decode(&response).unwrap(), responses);
        // The messages unwrapped, as [MS-ADTS] writes the structure, decode too.
        let mut buf = WriteBuf::new();
        buf.write_constructed(Tag::SEQUENCE, |dst| {
            responses.messages.iter().try_for_each(|m| m.encode(dst))
        })
        .unwrap();
        let response = ExtendedResponse {
            response_value: Some(buf.into_inner()),
            ..ExtendedResponse::default()
        };
        assert_eq!(BatchResponse::decode(&response).unwrap(), responses);
    }

    /// What an application logs of a message has no secret in it.
    #[test]
    fn messages_do_not_show_secrets() {
        let change = |name: &str| {
            let attribute = PartialAttribute::new(name, [b"secret".to_vec()]);
            ProtocolOp::ModifyRequest(ModifyRequest {
                object: String::from("CN=a"),
                changes: vec![Change::new(ModifyOperation::Replace, attribute)],
            })
        };
        let modify = PasswordModify {
            new_password: Some(b"secret".to_vec()),
            ..PasswordModify::default()
        };
        let sasl = |authentication| {
            ProtocolOp::BindRequest(BindRequest {
                version: 3,
                name: String::new(),
                authentication,
            })
        };
        let secret = format!("{:?}", b"secret").replace(['[', ']'], "");
        let shown = |op: ProtocolOp| format!("{:?}", LdapMessage::new(1, op)).contains(&secret);
        assert!(shown(change("description")));
        for op in [
            change("unicodePwd"),
            change("userPassword;x-option"),
            change("msLAPS-Password"),
            ProtocolOp::ExtendedRequest(ExtendedRequest::password_modify(&modify)),
            ProtocolOp::ExtendedResponse(ExtendedResponse {
                response_value: Some(b"secret".to_vec()),
                ..ExtendedResponse::default()
            }),
            sasl(Authentication::Sasl(SaslCredentials {
                mechanism: String::from("PLAIN"),
                credentials: Some(b"secret".to_vec()),
            })),
            sasl(Authentication::SicilyResponse(b"secret".to_vec())),
        ] {
            let name = op.name();
            assert!(!shown(op), "{name}");
        }
    }
}
