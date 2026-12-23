//! The common header of the connection-oriented PDUs (\[C706\] 12.6.1, [MS-RPCE] 2.2.2).

use bitflags::bitflags;
use ironmsrpc_core::{DecodeError, DecodeResult};

/// `rpc_vers`: connection-oriented DCE/RPC is version 5.
pub const RPC_VERSION: u8 = 5;
/// `rpc_vers_minor` sent by this crate.
pub const RPC_VERSION_MINOR: u8 = 0;
/// Size of the common header.
pub const HEADER_SIZE: usize = 16;
/// Offset of `frag_length` in the header.
pub const FRAG_LENGTH_OFFSET: usize = 8;
/// Offset of `auth_length` in the header.
pub const AUTH_LENGTH_OFFSET: usize = 10;
/// Size of the `sec_trailer` that precedes the authentication token.
pub const SEC_TRAILER_SIZE: usize = 8;
/// Size of the request header (common header, `alloc_hint`, `p_cont_id`, `opnum`), without object UUID.
pub const REQUEST_HEADER_SIZE: usize = 24;
/// Size of the response header (common header, `alloc_hint`, `p_cont_id`, `cancel_count`, reserved).
pub const RESPONSE_HEADER_SIZE: usize = 24;
/// The `sec_trailer` is aligned to this many bytes, counted from the start of the stub data ([MS-RPCE] 2.2.2.11).
pub const AUTH_PAD_ALIGNMENT: usize = 16;
/// `packed_drep` of this crate: little-endian integers, ASCII characters, IEEE floating point.
pub const DATA_REPRESENTATION: [u8; 4] = [0x10, 0, 0, 0];

/// `PTYPE` of the connection-oriented PDUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    Request = 0,
    Response = 2,
    Fault = 3,
    Bind = 11,
    BindAck = 12,
    BindNak = 13,
    AlterContext = 14,
    AlterContextResponse = 15,
    /// `rpc_auth_3` ([MS-RPCE] 2.2.2.10).
    Auth3 = 16,
    Shutdown = 17,
    CoCancel = 18,
    Orphaned = 19,
}

impl PacketType {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Request,
            2 => Self::Response,
            3 => Self::Fault,
            11 => Self::Bind,
            12 => Self::BindAck,
            13 => Self::BindNak,
            14 => Self::AlterContext,
            15 => Self::AlterContextResponse,
            16 => Self::Auth3,
            17 => Self::Shutdown,
            18 => Self::CoCancel,
            19 => Self::Orphaned,
            _ => return None,
        })
    }
}

bitflags! {
    /// `pfc_flags` (\[C706\] 12.6.3.1, [MS-RPCE] 2.2.2.3).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct PfcFlags: u8 {
        /// First fragment of a request or response.
        const FIRST_FRAG = 0x01;
        /// Last fragment of a request or response.
        const LAST_FRAG = 0x02;
        /// A cancel was pending at the call end (request, response and fault PDUs).
        const PENDING_CANCEL = 0x04;
        /// Header signing is supported (bind, bind_ack, alter_context, alter_context_resp and auth3 PDUs: the
        /// same bit as `PENDING_CANCEL`).
        const SUPPORT_HEADER_SIGN = 0x04;
        const RESERVED_1 = 0x08;
        /// Concurrent multiplexing of calls is supported (bind PDUs).
        const CONC_MPX = 0x10;
        /// The call did not execute (fault PDUs).
        const DID_NOT_EXECUTE = 0x20;
        /// `maybe` call semantics.
        const MAYBE = 0x40;
        /// The request carries an object UUID.
        const OBJECT_UUID = 0x80;
    }
}

impl PfcFlags {
    /// Flags of a PDU that is not fragmented.
    pub const SINGLE_FRAG: Self = Self::FIRST_FRAG.union(Self::LAST_FRAG);
}

/// Length of the PDU that starts `bytes` (its `frag_length`), once its header is there.
///
/// A connection-oriented transport delivers a stream: read [`HEADER_SIZE`] bytes, then the rest of the frame. Bytes
/// that start no PDU are an error at the first one, as another protocol has no length there to wait for.
pub fn frame_len(bytes: &[u8]) -> DecodeResult<Option<usize>> {
    const CTX: &str = "PDU header";

    if let Some(&version) = bytes.first().filter(|&&version| version != RPC_VERSION) {
        return Err(DecodeError::unsupported(CTX, format!("RPC version {version}")));
    }
    let Some(len) = bytes.get(FRAG_LENGTH_OFFSET..FRAG_LENGTH_OFFSET + 2) else {
        return Ok(None);
    };
    let len = usize::from(u16::from_le_bytes([len[0], len[1]]));
    if len < HEADER_SIZE {
        return Err(DecodeError::invalid_field(
            CTX,
            "frag_length",
            format!("{len} is too small"),
        ));
    }
    Ok(Some(len))
}
