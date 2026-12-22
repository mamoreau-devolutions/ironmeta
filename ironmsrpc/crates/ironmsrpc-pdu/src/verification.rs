//! The verification trailer of a request ([MS-RPCE] 2.2.2.13): what the security provider does not protect (the
//! header bit that offered header signing, the presentation context the bind negotiated, the request header),
//! restated inside the stub, where packet integrity or privacy covers it.
//!
//! It follows the stub data, 4-byte aligned, and precedes the authentication padding: a header of eight signature
//! octets, then commands, the last of which carries [`COMMAND_END`].
//!
//! [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/

use ironmsrpc_core::{DecodeError, DecodeResult, ReadCursor, WriteBuf};

use crate::SyntaxId;

/// The signature that starts a verification trailer.
pub const SIGNATURE: [u8; 8] = [0x8a, 0xe3, 0x13, 0x71, 0x02, 0xf4, 0x36, 0x71];

/// `SEC_VT_COMMAND_BITMASK_1`.
pub const COMMAND_BITMASK_1: u16 = 0x0001;
/// `SEC_VT_COMMAND_PCONTEXT`.
pub const COMMAND_PCONTEXT: u16 = 0x0002;
/// `SEC_VT_COMMAND_HEADER2`.
pub const COMMAND_HEADER2: u16 = 0x0003;
/// `SEC_VT_COMMAND_END`: set on the last command.
pub const COMMAND_END: u16 = 0x4000;
/// `SEC_VT_MUST_PROCESS_COMMAND`: a server that does not know the command rejects the request.
pub const COMMAND_MUST_PROCESS: u16 = 0x8000;
/// The command type: the low 14 bits.
const COMMAND_TYPE: u16 = 0x3FFF;
/// How far from the end of the stub a trailer is looked for: its known commands take 80 bytes in all. Without a
/// bound, a stub full of signatures would take a time quadratic in its size.
const MAX_TRAILER: usize = 4096;

/// `CLIENT_SUPPORT_HEADER_SIGNING` of `rpc_sec_vt_bitmask`: the bind carried `PFC_SUPPORT_HEADER_SIGN`.
pub const CLIENT_SUPPORT_HEADER_SIGNING: u32 = 0x0000_0001;

const BITMASK_LENGTH: u16 = 4;
const PCONTEXT_LENGTH: u16 = 2 * SyntaxId::SIZE as u16;
const HEADER2_LENGTH: u16 = 16;

/// `rpc_sec_vt_header2`: the fields of the request header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header2 {
    pub packet_type: u8,
    pub data_representation: [u8; 4],
    pub call_id: u32,
    pub context_id: u16,
    pub opnum: u16,
}

/// A verification trailer: at most one of each command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationTrailer {
    /// `rpc_sec_vt_bitmask`: [`CLIENT_SUPPORT_HEADER_SIGNING`] or 0.
    pub bitmask: Option<u32>,
    /// `rpc_sec_vt_pcontext`: the interface and transfer syntax of the request's presentation context.
    pub pcontext: Option<(SyntaxId, SyntaxId)>,
    /// `rpc_sec_vt_header2`.
    pub header2: Option<Header2>,
    /// The commands this crate does not know, with their flags, in order.
    pub unknown: Vec<u16>,
}

impl VerificationTrailer {
    /// No command.
    pub fn is_empty(&self) -> bool {
        self.bitmask.is_none() && self.pcontext.is_none() && self.header2.is_none() && self.unknown.is_empty()
    }

    /// A command this crate does not know carries [`COMMAND_MUST_PROCESS`]: the request is to be rejected.
    pub fn has_unknown_mandatory_command(&self) -> bool {
        self.unknown.iter().any(|command| command & COMMAND_MUST_PROCESS != 0)
    }

    /// Appends the trailer to `stub`, which starts 4-byte aligned in the PDU: padding to 4 bytes, the signature
    /// and the known commands. Nothing when there is no command.
    pub fn append_to(&self, stub: &mut Vec<u8>) {
        let mut commands: Vec<(u16, Vec<u8>)> = Vec::with_capacity(3);
        if let Some(bits) = self.bitmask {
            commands.push((COMMAND_BITMASK_1, bits.to_le_bytes().to_vec()));
        }
        if let Some((interface, transfer)) = &self.pcontext {
            let mut body = WriteBuf::with_capacity(usize::from(PCONTEXT_LENGTH));
            interface.write(&mut body);
            transfer.write(&mut body);
            commands.push((COMMAND_PCONTEXT, body.into_inner()));
        }
        if let Some(header) = &self.header2 {
            let mut body = WriteBuf::with_capacity(usize::from(HEADER2_LENGTH));
            body.write_u8(header.packet_type);
            body.write_u8(0);
            body.write_u16(0);
            body.write_slice(&header.data_representation);
            body.write_u32(header.call_id);
            body.write_u16(header.context_id);
            body.write_u16(header.opnum);
            commands.push((COMMAND_HEADER2, body.into_inner()));
        }
        if commands.is_empty() {
            return;
        }
        let mut dst = WriteBuf::from_vec(core::mem::take(stub));
        dst.align(4);
        dst.write_slice(&SIGNATURE);
        let last = commands.len() - 1;
        for (index, (command, body)) in commands.iter().enumerate() {
            let flags = if index == last { COMMAND_END } else { 0 };
            dst.write_u16(command | flags);
            dst.write_u16(u16::try_from(body.len()).unwrap_or(u16::MAX));
            dst.write_slice(body);
        }
        *stub = dst.into_inner();
    }

    /// Finds the verification trailer at the end of a request's stub (authentication padding removed): a
    /// signature at a 4-byte aligned offset whose commands end, with [`COMMAND_END`], exactly where the stub ends.
    /// Returns the offset where the stub data ends (where the alignment padding before the signature starts is
    /// unknown, so this is the signature's offset) and the trailer, or `None` without one.
    ///
    /// The server cannot know where the stub data ends before it unmarshals the parameters, so it searches
    /// the last 4 KiB backwards ([MS-RPCE] 2.2.2.13 asks servers to search rather than assume a position).
    ///
    /// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
    pub fn find(stub: &[u8]) -> Option<(usize, Self)> {
        let last = stub.len().checked_sub(SIGNATURE.len())?;
        let mut offset = last - last % 4;
        let first = stub.len().saturating_sub(MAX_TRAILER);
        loop {
            if stub[offset..].starts_with(&SIGNATURE)
                && let Ok(trailer) = Self::decode_commands(&stub[offset + SIGNATURE.len()..])
            {
                return Some((offset, trailer));
            }
            offset = offset.checked_sub(4).filter(|&offset| offset >= first)?;
        }
    }

    /// Decodes the commands after the signature; they must end with [`COMMAND_END`] at the end of `input`.
    pub fn decode_commands(input: &[u8]) -> DecodeResult<Self> {
        const CONTEXT: &str = "rpc_sec_verification_trailer";
        let mut src = ReadCursor::new(input);
        let mut trailer = Self::default();
        loop {
            let command = src.read_u16()?;
            let length = src.read_u16()?;
            let mut body = src.split(usize::from(length))?;
            let duplicate = || DecodeError::invalid_field(CONTEXT, "command", "a command appears twice");
            match command & COMMAND_TYPE {
                COMMAND_BITMASK_1 if length == BITMASK_LENGTH => {
                    if trailer.bitmask.replace(body.read_u32()?).is_some() {
                        return Err(duplicate());
                    }
                }
                COMMAND_PCONTEXT if length == PCONTEXT_LENGTH => {
                    let pcontext = (SyntaxId::read(&mut body)?, SyntaxId::read(&mut body)?);
                    if trailer.pcontext.replace(pcontext).is_some() {
                        return Err(duplicate());
                    }
                }
                COMMAND_HEADER2 if length == HEADER2_LENGTH => {
                    let packet_type = body.read_u8()?;
                    body.advance(3)?;
                    let header = Header2 {
                        packet_type,
                        data_representation: body.read_array()?,
                        call_id: body.read_u32()?,
                        context_id: body.read_u16()?,
                        opnum: body.read_u16()?,
                    };
                    if trailer.header2.replace(header).is_some() {
                        return Err(duplicate());
                    }
                }
                COMMAND_BITMASK_1 | COMMAND_PCONTEXT | COMMAND_HEADER2 => {
                    return Err(DecodeError::invalid_field(CONTEXT, "length", format!("{length}")));
                }
                _ => trailer.unknown.push(command),
            }
            if command & COMMAND_END != 0 {
                break;
            }
        }
        if !src.remaining().is_empty() {
            return Err(DecodeError::invalid_field(
                CONTEXT,
                "command",
                "data after the last command",
            ));
        }
        Ok(trailer)
    }
}
