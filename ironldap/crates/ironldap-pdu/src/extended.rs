//! Extended operations ([RFC 4511] section 4.12, 4.13) and the values of the well-known ones, including those
//! of Active Directory ([MS-ADTS] 3.1.1.3.4.2).
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-4.12
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use ironldap_core::{Decode as _, DecodeError, DecodeResult, EncodeResult, ReadCursor, Tag, WriteBuf};

use crate::common::{complete, read_bytes, read_string};
use crate::ops::Hidden;
use crate::{LdapMessage, LdapResult, ProtocolOp};

/// StartTLS ([RFC 4511] section 4.14): `LDAP_SERVER_START_TLS_OID`.
///
/// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-4.14
pub const START_TLS_OID: &str = "1.3.6.1.4.1.1466.20037";
/// Notice of Disconnection ([RFC 4511] section 4.4.1): the `responseName` of an unsolicited notification.
///
/// [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511#section-4.4.1
pub const NOTICE_OF_DISCONNECTION_OID: &str = "1.3.6.1.4.1.1466.20036";
/// "Who am I?" ([RFC 4532]): `LDAP_SERVER_WHO_AM_I_OID`.
///
/// [RFC 4532]: https://www.rfc-editor.org/rfc/rfc4532
pub const WHO_AM_I_OID: &str = "1.3.6.1.4.1.4203.1.11.3";
/// Password modify ([RFC 3062]).
///
/// [RFC 3062]: https://www.rfc-editor.org/rfc/rfc3062
pub const PASSWORD_MODIFY_OID: &str = "1.3.6.1.4.1.4203.1.11.1";
/// Cancel ([RFC 3909]).
///
/// [RFC 3909]: https://www.rfc-editor.org/rfc/rfc3909
pub const CANCEL_OID: &str = "1.3.6.1.1.8";
/// Refresh of a dynamic object ([RFC 2589]): `LDAP_TTL_REFRESH_OID`.
///
/// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
pub const LDAP_TTL_REFRESH_OID: &str = "1.3.6.1.4.1.1466.101.119.1";
/// Fast concurrent bind mode: `LDAP_SERVER_FAST_BIND_OID`.
pub const LDAP_SERVER_FAST_BIND_OID: &str = "1.2.840.113556.1.4.1781";
/// Batched requests: `LDAP_SERVER_BATCH_REQUEST_OID`.
pub const LDAP_SERVER_BATCH_REQUEST_OID: &str = "1.2.840.113556.1.4.2212";

const REQUEST_NAME: Tag = Tag::context(0, false);
const REQUEST_VALUE: Tag = Tag::context(1, false);

/// `ExtendedRequest [APPLICATION 23]`.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ExtendedRequest {
    /// `requestName [0]`: the OID of the operation.
    pub request_name: String,
    /// `requestValue [1]`.
    pub request_value: Option<Vec<u8>>,
}

/// Without the value: that of a password modify request has the passwords.
impl core::fmt::Debug for ExtendedRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtendedRequest")
            .field("request_name", &self.request_name)
            .field("request_value", &self.request_value.as_deref().map(Hidden))
            .finish()
    }
}

impl ExtendedRequest {
    pub(crate) const TAG: Tag = Tag::application(23, true);

    pub fn new(request_name: impl Into<String>, request_value: Option<Vec<u8>>) -> Self {
        Self {
            request_name: request_name.into(),
            request_value,
        }
    }

    /// StartTLS.
    pub fn start_tls() -> Self {
        Self::new(START_TLS_OID, None)
    }

    /// "Who am I?": the response value is the `authzId` of the connection.
    pub fn who_am_i() -> Self {
        Self::new(WHO_AM_I_OID, None)
    }

    /// Puts the connection in fast concurrent bind mode.
    pub fn fast_bind() -> Self {
        Self::new(LDAP_SERVER_FAST_BIND_OID, None)
    }

    /// Cancels the operation with message ID `message_id`.
    pub fn cancel(message_id: u32) -> Self {
        let mut buf = WriteBuf::new();
        // A closure that cannot fail.
        let _ = buf.write_constructed(Tag::SEQUENCE, |dst| {
            dst.write_integer(Tag::INTEGER, i64::from(message_id));
            Ok(())
        });
        Self::new(CANCEL_OID, Some(buf.into_inner()))
    }

    /// Refreshes the time to live of the dynamic object `entry_name`; the response carries a
    /// [`TtlRefreshResponse`].
    pub fn ttl_refresh(entry_name: &str, request_ttl: u32) -> Self {
        let mut buf = WriteBuf::new();
        // A closure that cannot fail.
        let _ = buf.write_constructed(Tag::SEQUENCE, |dst| {
            dst.write_octet_string(Tag::context(0, false), entry_name.as_bytes());
            dst.write_integer(Tag::context(1, false), i64::from(request_ttl));
            Ok(())
        });
        Self::new(LDAP_TTL_REFRESH_OID, Some(buf.into_inner()))
    }

    /// Changes a password; the response may carry a [`PasswordModifyResponse`].
    pub fn password_modify(request: &PasswordModify) -> Self {
        let mut buf = WriteBuf::new();
        // A closure that cannot fail.
        let _ = buf.write_constructed(Tag::SEQUENCE, |dst| {
            if let Some(user) = &request.user_identity {
                dst.write_octet_string(Tag::context(0, false), user.as_bytes());
            }
            if let Some(old) = &request.old_password {
                dst.write_octet_string(Tag::context(1, false), old);
            }
            if let Some(new) = &request.new_password {
                dst.write_octet_string(Tag::context(2, false), new);
            }
            Ok(())
        });
        Self::new(PASSWORD_MODIFY_OID, Some(buf.into_inner()))
    }

    /// Runs `messages` as one batch ([MS-ADTS] 3.1.1.3.4.2.5); the response carries a [`BatchResponse`]. A domain
    /// controller runs searches, adds, modifies and deletes (any other operation refuses the whole batch with
    /// `unwillingToPerform`), in order, until one fails: then it undoes the changes of the batch, and the batch
    /// itself still succeeds. Each response keeps the message ID of its request.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub fn batch(messages: &[LdapMessage]) -> EncodeResult<Self> {
        let mut buf = WriteBuf::new();
        buf.write_constructed(Tag::SEQUENCE, |dst| {
            for message in messages {
                let encoded = ironldap_core::encode_vec(message)?;
                dst.write_octet_string(Tag::OCTET_STRING, &encoded);
            }
            Ok(())
        })?;
        Ok(Self::new(LDAP_SERVER_BATCH_REQUEST_OID, Some(buf.into_inner())))
    }

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) {
        dst.write_octet_string(REQUEST_NAME, self.request_name.as_bytes());
        if let Some(value) = &self.request_value {
            dst.write_octet_string(REQUEST_VALUE, value);
        }
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            request_name: read_string(src, REQUEST_NAME)?,
            request_value: src.read_optional(REQUEST_VALUE)?.map(|v| v.remaining().to_vec()),
        })
    }
}

/// `ExtendedResponse [APPLICATION 24]`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ExtendedResponse {
    pub result: LdapResult,
    /// `responseName [10]`.
    pub response_name: Option<String>,
    /// `responseValue [11]`.
    pub response_value: Option<Vec<u8>>,
}

/// Without the value: that of a password modify response has the password that the server made.
impl core::fmt::Debug for ExtendedResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtendedResponse")
            .field("result", &self.result)
            .field("response_name", &self.response_name)
            .field("response_value", &self.response_value.as_deref().map(Hidden))
            .finish()
    }
}

impl ExtendedResponse {
    pub(crate) const TAG: Tag = Tag::application(24, true);
    const RESPONSE_NAME: Tag = Tag::context(10, false);
    const RESPONSE_VALUE: Tag = Tag::context(11, false);

    /// Returns `true` for the unsolicited Notice of Disconnection, after which the server closes the
    /// connection.
    pub fn is_notice_of_disconnection(&self) -> bool {
        self.response_name.as_deref() == Some(NOTICE_OF_DISCONNECTION_OID)
    }

    /// The `authzId` of a "Who am I?" response (`u:DOMAIN\user`, `dn:…`, or empty for anonymous).
    pub fn who_am_i(&self) -> DecodeResult<String> {
        let value = self.response_value.as_deref().unwrap_or_default();
        core::str::from_utf8(value)
            .map(str::to_owned)
            .map_err(|e| DecodeError::invalid_field("WhoAmIResponse", "authzId", e.to_string()))
    }

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.result.encode_components(dst)?;
        if let Some(name) = &self.response_name {
            dst.write_octet_string(Self::RESPONSE_NAME, name.as_bytes());
        }
        if let Some(value) = &self.response_value {
            dst.write_octet_string(Self::RESPONSE_VALUE, value);
        }
        Ok(())
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let result = LdapResult::decode_components(src)?;
        let response_name = if src.next_is(Self::RESPONSE_NAME) {
            Some(read_string(src, Self::RESPONSE_NAME)?)
        } else {
            None
        };
        let response_value = src.read_optional(Self::RESPONSE_VALUE)?.map(|v| v.remaining().to_vec());
        Ok(Self {
            result,
            response_name,
            response_value,
        })
    }
}

/// `IntermediateResponse [APPLICATION 25]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct IntermediateResponse {
    /// `responseName [0]`.
    pub response_name: Option<String>,
    /// `responseValue [1]`.
    pub response_value: Option<Vec<u8>>,
}

impl IntermediateResponse {
    pub(crate) const TAG: Tag = Tag::application(25, true);

    pub(crate) fn encode_contents(&self, dst: &mut WriteBuf) {
        if let Some(name) = &self.response_name {
            dst.write_octet_string(REQUEST_NAME, name.as_bytes());
        }
        if let Some(value) = &self.response_value {
            dst.write_octet_string(REQUEST_VALUE, value);
        }
    }

    pub(crate) fn decode_contents(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let response_name = if src.next_is(REQUEST_NAME) {
            Some(read_string(src, REQUEST_NAME)?)
        } else {
            None
        };
        Ok(Self {
            response_name,
            response_value: src.read_optional(REQUEST_VALUE)?.map(|v| v.remaining().to_vec()),
        })
    }
}

/// Decodes the value of an extended response, a `SEQUENCE` whose components `f` reads.
fn sequence_response<T>(
    value: Option<&[u8]>,
    context: &'static str,
    f: impl FnOnce(&mut ReadCursor<'_>) -> DecodeResult<T>,
) -> DecodeResult<T> {
    let value = value.ok_or_else(|| DecodeError::invalid_field(context, "responseValue", "missing"))?;
    let mut outer = ReadCursor::new(value);
    let contents = outer.read_element(Tag::SEQUENCE).map_err(DecodeError::into_truncated)?;
    complete(contents, f)
}

/// The value of a TTL refresh response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TtlRefreshResponse {
    /// `responseTtl [1]`: the time to live the server granted, in seconds.
    pub response_ttl: u32,
}

impl TtlRefreshResponse {
    /// The response value, for a server.
    pub fn encode_value(&self) -> Vec<u8> {
        let mut buf = WriteBuf::new();
        // A closure that cannot fail.
        let _ = buf.write_constructed(Tag::SEQUENCE, |dst| {
            dst.write_integer(Tag::context(1, false), i64::from(self.response_ttl));
            Ok(())
        });
        buf.into_inner()
    }

    pub fn decode(response: &ExtendedResponse) -> DecodeResult<Self> {
        sequence_response(response.response_value.as_deref(), "TtlRefreshResponse", |c| {
            Ok(Self {
                response_ttl: c.read_integer_as::<u32>(Tag::context(1, false))?,
            })
        })
    }
}

/// The value of a password modify request ([RFC 3062]).
///
/// [RFC 3062]: https://www.rfc-editor.org/rfc/rfc3062
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct PasswordModify {
    /// `userIdentity [0]`: the user, or the bound user when absent.
    pub user_identity: Option<String>,
    /// `oldPasswd [1]`.
    pub old_password: Option<Vec<u8>>,
    /// `newPasswd [2]`: the server generates one when absent.
    pub new_password: Option<Vec<u8>>,
}

/// Without the passwords.
impl core::fmt::Debug for PasswordModify {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasswordModify")
            .field("user_identity", &self.user_identity)
            .finish_non_exhaustive()
    }
}

/// The value of a password modify response ([RFC 3062]).
///
/// [RFC 3062]: https://www.rfc-editor.org/rfc/rfc3062
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct PasswordModifyResponse {
    /// `genPasswd [0]`: the password the server generated.
    pub gen_password: Option<Vec<u8>>,
}

/// Without the password.
impl core::fmt::Debug for PasswordModifyResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasswordModifyResponse").finish_non_exhaustive()
    }
}

impl PasswordModifyResponse {
    pub fn decode(response: &ExtendedResponse) -> DecodeResult<Self> {
        if response.response_value.is_none() {
            return Ok(Self::default());
        }
        sequence_response(response.response_value.as_deref(), "PasswordModifyResponse", |c| {
            Ok(Self {
                gen_password: c.read_optional(Tag::context(0, false))?.map(|v| v.remaining().to_vec()),
            })
        })
    }
}

/// The value of a batch response: the responses to the batched requests, in order.
///
/// [MS-ADTS] 3.1.1.3.4.2.5 gives `BatchRequestResponseValue ::= SEQUENCE of LDAPMessage`, but a domain controller
/// wraps each message in an `OCTET STRING`, as in the request: [`encode_value`](Self::encode_value) does the same,
/// and [`decode`](Self::decode) takes both forms.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchResponse {
    pub messages: Vec<LdapMessage>,
}

impl BatchResponse {
    /// The request that failed, which stopped the batch and undid its changes: the message ID of the request,
    /// and its result. `None` when every request succeeded.
    pub fn failure(&self) -> Option<(u32, &LdapResult)> {
        self.messages.iter().find_map(|message| match &message.protocol_op {
            ProtocolOp::SearchResultDone(result)
            | ProtocolOp::AddResponse(result)
            | ProtocolOp::ModifyResponse(result)
            | ProtocolOp::DelResponse(result)
            | ProtocolOp::ModifyDnResponse(result)
            | ProtocolOp::CompareResponse(result)
                if !result.is_success() =>
            {
                Some((message.message_id, result))
            }
            _ => None,
        })
    }

    pub fn decode(response: &ExtendedResponse) -> DecodeResult<Self> {
        sequence_response(response.response_value.as_deref(), "BatchResponse", |c| {
            let mut messages = Vec::new();
            while !c.is_empty() {
                if c.next_is(Tag::OCTET_STRING) {
                    let bytes = read_bytes(c, Tag::OCTET_STRING)?;
                    messages.push(ironldap_core::decode_exact(&bytes).map_err(DecodeError::into_truncated)?);
                } else {
                    messages.push(LdapMessage::decode(c)?);
                }
            }
            Ok(Self { messages })
        })
    }

    /// Encodes the response value, as a domain controller does: each message in an `OCTET STRING`.
    pub fn encode_value(&self) -> EncodeResult<Vec<u8>> {
        let mut buf = WriteBuf::new();
        buf.write_constructed(Tag::SEQUENCE, |dst| {
            for message in &self.messages {
                dst.write_octet_string(Tag::OCTET_STRING, &ironldap_core::encode_vec(message)?);
            }
            Ok(())
        })?;
        Ok(buf.into_inner())
    }
}

/// Decodes the request value of a batch request: the batched messages.
pub fn decode_batch_request(request: &ExtendedRequest) -> DecodeResult<Vec<LdapMessage>> {
    sequence_response(request.request_value.as_deref(), "BatchRequest", |c| {
        let mut messages = Vec::new();
        while !c.is_empty() {
            let bytes = read_bytes(c, Tag::OCTET_STRING)?;
            messages.push(ironldap_core::decode_exact(&bytes).map_err(DecodeError::into_truncated)?);
        }
        Ok(messages)
    })
}

/// Decodes the request value of a TTL refresh ([RFC 2589]): the dynamic object's name and the time to live it
/// asks for, in seconds.
///
/// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
pub fn decode_ttl_refresh_request(request: &ExtendedRequest) -> DecodeResult<(String, u32)> {
    sequence_response(request.request_value.as_deref(), "TtlRefreshRequest", |c| {
        let name = read_string(c, Tag::context(0, false))?;
        let ttl = c.read_integer_as::<u32>(Tag::context(1, false))?;
        Ok((name, ttl))
    })
}

/// Decodes the request value of a cancel request: the message ID to cancel.
pub fn decode_cancel_request(request: &ExtendedRequest) -> DecodeResult<u32> {
    sequence_response(request.request_value.as_deref(), "CancelRequest", |c| {
        crate::common::read_max_int(c, "CancelRequest", "cancelID")
    })
}
