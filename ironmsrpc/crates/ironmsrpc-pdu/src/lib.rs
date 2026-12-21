#![doc = include_str!("../README.md")]

mod auth;
mod bind;
mod call;
mod header;
mod pdu;
pub mod rts;
mod syntax;
pub mod verification;

pub use auth::{AuthLevel, AuthType, AuthVerifier};
pub use bind::{
    Bind, BindAck, BindNak, ContextElement, ContextResult, ContextResultCode, DEFAULT_MAX_FRAG,
    EXTENDED_ERROR_SIGNATURE, MIN_MAX_FRAG, ProviderReason, RejectReason, Version,
};
pub use call::{Fault, Request, Response, status};
pub use header::{
    AUTH_LENGTH_OFFSET, AUTH_PAD_ALIGNMENT, DATA_REPRESENTATION, FRAG_LENGTH_OFFSET, HEADER_SIZE, PacketType, PfcFlags,
    REQUEST_HEADER_SIZE, RESPONSE_HEADER_SIZE, RPC_VERSION, RPC_VERSION_MINOR, SEC_TRAILER_SIZE, frame_len,
};
pub use ironmsrpc_core::{Decode, DecodeError, DecodeErrorKind, DecodeResult, Encode, EncodeError, EncodeResult, Uuid};
pub use pdu::{Pdu, PduBody};
pub use syntax::{BindTimeFeatures, NDR20, NDR64, SyntaxId};
pub use verification::VerificationTrailer;

#[cfg(test)]
mod tests;
