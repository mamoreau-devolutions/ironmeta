//! request, response and fault (\[C706\] 12.6.4.9 to 12.6.4.11, [MS-RPCE] 2.2.2.6, 2.2.2.8).

use ironmsrpc_core::{DecodeResult, ReadCursor, Uuid, WriteBuf};

/// The body of a request PDU.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// The total stub data of the call from this fragment on, or 0 ([MS-RPCE] 2.2.2.6).
    pub alloc_hint: u32,
    /// The presentation context, which selects the interface and the transfer syntax.
    pub context_id: u16,
    /// The operation number in the interface.
    pub opnum: u16,
    /// The object UUID (DCOM IPID, for example). Encoding sets or clears `PFC_OBJECT_UUID` to match.
    pub object: Option<Uuid>,
    /// The stub data of this fragment, followed by the authentication padding when the PDU is authenticated.
    pub stub_data: Vec<u8>,
}

impl Request {
    pub(crate) fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u32(self.alloc_hint);
        dst.write_u16(self.context_id);
        dst.write_u16(self.opnum);
        if let Some(object) = &self.object {
            object.write(dst);
        }
        dst.write_slice(&self.stub_data);
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>, has_object: bool) -> DecodeResult<Self> {
        Ok(Self {
            alloc_hint: src.read_u32()?,
            context_id: src.read_u16()?,
            opnum: src.read_u16()?,
            object: if has_object { Some(Uuid::read(src)?) } else { None },
            stub_data: read_rest(src)?,
        })
    }
}

/// The body of a response PDU.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Response {
    pub alloc_hint: u32,
    pub context_id: u16,
    /// Number of cancels the server received for the call.
    pub cancel_count: u8,
    /// The stub data of this fragment, followed by the authentication padding when the PDU is authenticated.
    pub stub_data: Vec<u8>,
}

impl Response {
    pub(crate) fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u32(self.alloc_hint);
        dst.write_u16(self.context_id);
        dst.write_u8(self.cancel_count);
        dst.write_u8(0);
        dst.write_slice(&self.stub_data);
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let alloc_hint = src.read_u32()?;
        let context_id = src.read_u16()?;
        let cancel_count = src.read_u8()?;
        src.advance(1)?;
        Ok(Self {
            alloc_hint,
            context_id,
            cancel_count,
            stub_data: read_rest(src)?,
        })
    }
}

/// The body of a fault PDU.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fault {
    pub alloc_hint: u32,
    pub context_id: u16,
    pub cancel_count: u8,
    /// Extended error information ([MS-EERR]) follows in the stub data (bit 0 of the reserved octet,
    /// [MS-RPCE] 2.2.2.8).
    pub extended_error: bool,
    /// The error: an `nca_s_*` code ([`status`](crate::status)) or a Win32 error code.
    pub status: u32,
    /// Extended error information, when `extended_error` is set; ignored otherwise.
    pub stub_data: Vec<u8>,
}

impl Fault {
    pub(crate) fn encode(&self, dst: &mut WriteBuf) {
        dst.write_u32(self.alloc_hint);
        dst.write_u16(self.context_id);
        dst.write_u8(self.cancel_count);
        dst.write_u8(u8::from(self.extended_error));
        dst.write_u32(self.status);
        dst.write_u32(0);
        dst.write_slice(&self.stub_data);
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let alloc_hint = src.read_u32()?;
        let context_id = src.read_u16()?;
        let cancel_count = src.read_u8()?;
        let flags = src.read_u8()?;
        let status = src.read_u32()?;
        // Some implementations omit the reserved field.
        let _reserved = if src.len() >= 4 { src.read_u32()? } else { 0 };
        Ok(Self {
            alloc_hint,
            context_id,
            cancel_count,
            extended_error: flags & 0x01 != 0,
            status,
            stub_data: read_rest(src)?,
        })
    }
}

fn read_rest(src: &mut ReadCursor<'_>) -> DecodeResult<Vec<u8>> {
    Ok(src.read_slice(src.len())?.to_vec())
}

/// Fault status codes (`nca_s_*`, \[C706\] appendix E) and the Win32 errors servers commonly send.
pub mod status {
    /// The server does not implement the operation number.
    pub const NCA_S_OP_RNG_ERROR: u32 = 0x1C01_0002;
    /// The server does not implement the interface.
    pub const NCA_S_UNK_IF: u32 = 0x1C01_0003;
    pub const NCA_S_WRONG_BOOT_TIME: u32 = 0x1C01_0006;
    pub const NCA_S_YOU_CRASHED: u32 = 0x1C01_0009;
    pub const NCA_S_PROTO_ERROR: u32 = 0x1C01_000B;
    pub const NCA_S_OUT_ARGS_TOO_BIG: u32 = 0x1C01_0013;
    pub const NCA_S_SERVER_TOO_BUSY: u32 = 0x1C01_0014;
    pub const NCA_S_UNSUPPORTED_TYPE: u32 = 0x1C01_0017;
    pub const NCA_S_FAULT_INT_DIV_BY_ZERO: u32 = 0x1C00_0001;
    pub const NCA_S_FAULT_ADDR_ERROR: u32 = 0x1C00_0002;
    pub const NCA_S_FAULT_INVALID_TAG: u32 = 0x1C00_0006;
    pub const NCA_S_FAULT_INVALID_BOUND: u32 = 0x1C00_0007;
    pub const NCA_S_FAULT_CANCEL: u32 = 0x1C00_000D;
    pub const NCA_S_FAULT_ILL_INST: u32 = 0x1C00_000E;
    pub const NCA_S_FAULT_UNSPEC: u32 = 0x1C00_0012;
    /// The context handle does not name live server state.
    pub const NCA_S_FAULT_CONTEXT_MISMATCH: u32 = 0x1C00_001A;
    pub const NCA_S_FAULT_REMOTE_NO_MEMORY: u32 = 0x1C00_001B;
    pub const NCA_S_INVALID_PRES_CONTEXT_ID: u32 = 0x1C00_001C;
    pub const NCA_S_UNSUPPORTED_AUTHN_LEVEL: u32 = 0x1C00_001D;
    pub const NCA_S_INVALID_CHECKSUM: u32 = 0x1C00_001F;
    /// `ERROR_ACCESS_DENIED`.
    pub const ERROR_ACCESS_DENIED: u32 = 0x0000_0005;
    /// `RPC_X_BAD_STUB_DATA`: the server could not unmarshal the request.
    pub const RPC_X_BAD_STUB_DATA: u32 = 0x0000_06F7;

    /// The name of a status code, for messages.
    pub fn name(status: u32) -> Option<&'static str> {
        Some(match status {
            NCA_S_OP_RNG_ERROR => "nca_s_op_rng_error",
            NCA_S_UNK_IF => "nca_s_unk_if",
            NCA_S_WRONG_BOOT_TIME => "nca_s_wrong_boot_time",
            NCA_S_YOU_CRASHED => "nca_s_you_crashed",
            NCA_S_PROTO_ERROR => "nca_s_proto_error",
            NCA_S_OUT_ARGS_TOO_BIG => "nca_s_out_args_too_big",
            NCA_S_SERVER_TOO_BUSY => "nca_s_server_too_busy",
            NCA_S_UNSUPPORTED_TYPE => "nca_s_unsupported_type",
            NCA_S_FAULT_INT_DIV_BY_ZERO => "nca_s_fault_int_div_by_zero",
            NCA_S_FAULT_ADDR_ERROR => "nca_s_fault_addr_error",
            NCA_S_FAULT_INVALID_TAG => "nca_s_fault_invalid_tag",
            NCA_S_FAULT_INVALID_BOUND => "nca_s_fault_invalid_bound",
            NCA_S_FAULT_CANCEL => "nca_s_fault_cancel",
            NCA_S_FAULT_ILL_INST => "nca_s_fault_ill_inst",
            NCA_S_FAULT_UNSPEC => "nca_s_fault_unspec",
            NCA_S_FAULT_CONTEXT_MISMATCH => "nca_s_fault_context_mismatch",
            NCA_S_FAULT_REMOTE_NO_MEMORY => "nca_s_fault_remote_no_memory",
            NCA_S_INVALID_PRES_CONTEXT_ID => "nca_s_invalid_pres_context_id",
            NCA_S_UNSUPPORTED_AUTHN_LEVEL => "nca_s_unsupported_authn_level",
            NCA_S_INVALID_CHECKSUM => "nca_s_invalid_checksum",
            ERROR_ACCESS_DENIED => "ERROR_ACCESS_DENIED",
            RPC_X_BAD_STUB_DATA => "RPC_X_BAD_STUB_DATA",
            _ => return None,
        })
    }
}
