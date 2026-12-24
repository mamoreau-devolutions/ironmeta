#![doc = include_str!("../README.md")]

mod wire;

pub mod channel;
pub mod channel_request;
pub mod ext_info;
pub mod global;
pub mod kex;
mod message;
pub mod msg;
pub mod packet;
pub mod transport;
pub mod userauth;
pub mod version;

pub use channel::{
    ChannelClose, ChannelData, ChannelEof, ChannelExtendedData, ChannelFailure, ChannelOpen, ChannelOpenConfirmation,
    ChannelOpenFailure, ChannelOpenFailureReason, ChannelSuccess, ChannelType, ChannelWindowAdjust,
};
pub use channel_request::{ChannelRequest, ChannelRequestKind, PtyRequest, TerminalModes};
pub use ext_info::{ExtInfo, Extension};
pub use global::{GlobalRequest, GlobalRequestKind, RequestSuccess};
pub use ironssh_core::{
    Decode, DecodeError, DecodeErrorKind, DecodeResult, Encode, EncodeError, EncodeResult, Mpint, NameList, ReadCursor,
    Size, WriteBuf, debug_variants, decode_exact, encode_vec,
};
pub use kex::{KexDhInit, KexDhReply, KexEcdhInit, KexEcdhReply, KexInit};
pub use message::{Message, RawMessage};
pub use packet::{Framing, Packet, decode_packet, encode_packet};
pub use transport::{DebugMessage, Disconnect, DisconnectReason, Ignore, ServiceAccept, ServiceRequest, Unimplemented};
pub use userauth::{
    AuthMethod, PasswordAuth, Prompt, UserauthBanner, UserauthFailure, UserauthGssapiError, UserauthGssapiErrtok,
    UserauthGssapiMic, UserauthGssapiResponse, UserauthGssapiToken, UserauthInfoRequest, UserauthInfoResponse,
    UserauthPasswdChangereq, UserauthPkOk, UserauthRequest, gssapi_mic_data,
};
pub use version::{Identification, VersionLine, read_version_line};
