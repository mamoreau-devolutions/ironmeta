#![doc = include_str!("../README.md")]

pub mod ad;
mod common;
pub mod controls;
pub mod dns;
mod domains;
pub mod extended;
mod features;
mod filter;
mod logon;
mod managed_password;
mod message;
mod netlogon;
mod ops;
mod principal;
mod range;
mod result;
pub mod sddl;
mod sites;
mod url;
mod values;

pub use common::MAX_INT;
pub use controls::{Control, ControlValue, find_control};
pub use extended::{ExtendedRequest, ExtendedResponse, IntermediateResponse};
pub use filter::{
    AttributeValueAssertion, Filter, FilterParseError, MAX_FILTER_DEPTH, MatchingRuleAssertion, Substring,
    SubstringFilter,
};
pub use ironldap_core::{
    Decode, DecodeError, DecodeErrorKind, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, WriteBuf,
    decode_exact, encode_vec,
};
pub use message::{LdapMessage, ProtocolOp, encode_sicily_response, message_id, message_len};
pub use ops::{
    AbandonRequest, AddRequest, Attribute, Authentication, BindRequest, BindResponse, Change, CompareRequest,
    DelRequest, DerefAliases, ModifyDnRequest, ModifyOperation, ModifyRequest, PartialAttribute, SaslCredentials,
    SearchRequest, SearchResultEntry, SearchResultReference, SearchScope,
};
pub use range::ValueRange;
pub use result::{LdapResult, ResultCode};
pub use url::{LdapUrl, UrlExtension, UrlParseError};
