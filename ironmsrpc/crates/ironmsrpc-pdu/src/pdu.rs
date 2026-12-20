//! A whole connection-oriented PDU: header, body and authentication.

use ironmsrpc_core::{
    Decode, DecodeError, DecodeResult, Encode, EncodeError, EncodeResult, ReadCursor, WriteBuf, ensure_size, len_u16,
};

use crate::auth::{AuthLevel, AuthType, AuthVerifier};
use crate::bind::{Bind, BindAck, BindNak};
use crate::call::{Fault, Request, Response};
use crate::header::{
    AUTH_LENGTH_OFFSET, DATA_REPRESENTATION, FRAG_LENGTH_OFFSET, HEADER_SIZE, PacketType, PfcFlags, RPC_VERSION,
    RPC_VERSION_MINOR, SEC_TRAILER_SIZE,
};

/// The body of a PDU, by packet type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PduBody {
    Request(Request),
    Response(Response),
    Fault(Fault),
    Bind(Bind),
    BindAck(BindAck),
    BindNak(BindNak),
    AlterContext(Bind),
    AlterContextResponse(BindAck),
    /// `rpc_auth_3`: the last leg of a three-leg authentication (NTLM); its token is in the [`AuthVerifier`].
    Auth3,
    /// The server asks the client to close the connection.
    Shutdown,
    /// The client cancels the call in progress.
    CoCancel,
    /// The client abandons the call in progress.
    Orphaned,
}

impl PduBody {
    pub fn packet_type(&self) -> PacketType {
        match self {
            Self::Request(_) => PacketType::Request,
            Self::Response(_) => PacketType::Response,
            Self::Fault(_) => PacketType::Fault,
            Self::Bind(_) => PacketType::Bind,
            Self::BindAck(_) => PacketType::BindAck,
            Self::BindNak(_) => PacketType::BindNak,
            Self::AlterContext(_) => PacketType::AlterContext,
            Self::AlterContextResponse(_) => PacketType::AlterContextResponse,
            Self::Auth3 => PacketType::Auth3,
            Self::Shutdown => PacketType::Shutdown,
            Self::CoCancel => PacketType::CoCancel,
            Self::Orphaned => PacketType::Orphaned,
        }
    }

    /// The stub data of a request, response or fault, authentication padding included.
    fn stub_data(&self) -> Option<&[u8]> {
        match self {
            Self::Request(request) => Some(&request.stub_data),
            Self::Response(response) => Some(&response.stub_data),
            Self::Fault(fault) => Some(&fault.stub_data),
            _ => None,
        }
    }
}

/// A connection-oriented PDU (\[C706\] 12.6), always in the little-endian data representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    pub flags: PfcFlags,
    pub call_id: u32,
    pub body: PduBody,
    /// The `sec_trailer` and token, when `auth_length` is not zero.
    pub auth: Option<AuthVerifier>,
}

impl Pdu {
    const CTX: &'static str = "Pdu";

    /// An unfragmented, unauthenticated PDU.
    pub fn new(call_id: u32, body: PduBody) -> Self {
        Self {
            flags: PfcFlags::SINGLE_FRAG,
            call_id,
            body,
            auth: None,
        }
    }

    #[must_use]
    pub fn with_flags(mut self, flags: PfcFlags) -> Self {
        self.flags = flags;
        self
    }

    #[must_use]
    pub fn with_auth(mut self, auth: AuthVerifier) -> Self {
        self.auth = Some(auth);
        self
    }

    pub fn packet_type(&self) -> PacketType {
        self.body.packet_type()
    }

    pub fn is_first_frag(&self) -> bool {
        self.flags.contains(PfcFlags::FIRST_FRAG)
    }

    pub fn is_last_frag(&self) -> bool {
        self.flags.contains(PfcFlags::LAST_FRAG)
    }

    /// The stub data of a request, response or fault, without the authentication padding.
    pub fn stub_data(&self) -> Option<&[u8]> {
        let stub = self.body.stub_data()?;
        let pad = self.auth.as_ref().map_or(0, |auth| usize::from(auth.pad_length));
        Some(&stub[..stub.len().saturating_sub(pad)])
    }

    /// Offset of the `sec_trailer` in the encoded PDU, from its `frag_length` and `auth_length`.
    pub fn sec_trailer_offset(frag_length: usize, auth_length: usize) -> Option<usize> {
        frag_length
            .checked_sub(auth_length + SEC_TRAILER_SIZE)
            .filter(|&offset| offset >= HEADER_SIZE)
    }

    fn effective_flags(&self) -> PfcFlags {
        let mut flags = self.flags;
        if let PduBody::Request(request) = &self.body {
            flags.set(PfcFlags::OBJECT_UUID, request.object.is_some());
        }
        flags
    }

    fn encode_body(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        match &self.body {
            PduBody::Request(request) => request.encode(dst),
            PduBody::Response(response) => response.encode(dst),
            PduBody::Fault(fault) => fault.encode(dst),
            PduBody::Bind(bind) | PduBody::AlterContext(bind) => bind.encode(dst)?,
            PduBody::BindAck(ack) | PduBody::AlterContextResponse(ack) => ack.encode(dst)?,
            PduBody::BindNak(nak) => nak.encode(dst)?,
            // `pad`: 4 octets ignored on receipt ([MS-RPCE] 2.2.2.10).
            PduBody::Auth3 => dst.write_zeroes(4),
            PduBody::Shutdown | PduBody::CoCancel | PduBody::Orphaned => {}
        }
        Ok(())
    }

    fn decode_body(packet_type: PacketType, flags: PfcFlags, src: &mut ReadCursor<'_>) -> DecodeResult<PduBody> {
        Ok(match packet_type {
            PacketType::Request => PduBody::Request(Request::decode(src, flags.contains(PfcFlags::OBJECT_UUID))?),
            PacketType::Response => PduBody::Response(Response::decode(src)?),
            PacketType::Fault => PduBody::Fault(Fault::decode(src)?),
            PacketType::Bind => PduBody::Bind(Bind::decode(src)?),
            PacketType::BindAck => PduBody::BindAck(BindAck::decode(src)?),
            PacketType::BindNak => PduBody::BindNak(BindNak::decode(src)?),
            PacketType::AlterContext => PduBody::AlterContext(Bind::decode(src)?),
            PacketType::AlterContextResponse => PduBody::AlterContextResponse(BindAck::decode(src)?),
            PacketType::Auth3 => PduBody::Auth3,
            PacketType::Shutdown => PduBody::Shutdown,
            PacketType::CoCancel => PduBody::CoCancel,
            PacketType::Orphaned => PduBody::Orphaned,
        })
    }
}

impl Encode for Pdu {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        // Alignment inside the body is relative to the start of the PDU.
        let mut pdu = WriteBuf::with_capacity(self.size_hint());
        pdu.write_u8(RPC_VERSION);
        pdu.write_u8(RPC_VERSION_MINOR);
        pdu.write_u8(self.packet_type() as u8);
        pdu.write_u8(self.effective_flags().bits());
        pdu.write_slice(&DATA_REPRESENTATION);
        pdu.write_u16(0); // frag_length
        pdu.write_u16(0); // auth_length
        pdu.write_u32(self.call_id);
        self.encode_body(&mut pdu)?;
        if let Some(auth) = &self.auth {
            match self.body.stub_data() {
                Some(stub) if stub.len() < usize::from(auth.pad_length) => {
                    return Err(EncodeError::invalid_field(
                        Self::CTX,
                        "auth_pad_length",
                        "longer than the stub data, which must include the padding",
                    ));
                }
                Some(_) => {}
                None => pdu.write_zeroes(usize::from(auth.pad_length)),
            }
            pdu.write_u8(auth.auth_type.0);
            pdu.write_u8(auth.auth_level.0);
            pdu.write_u8(auth.pad_length);
            pdu.write_u8(0); // auth_reserved
            pdu.write_u32(auth.context_id);
            pdu.write_slice(&auth.token);
            let auth_length = len_u16(Self::CTX, "auth_length", auth.token.len())?;
            pdu.patch_u16(AUTH_LENGTH_OFFSET, auth_length);
        }
        let frag_length = len_u16(Self::CTX, "frag_length", pdu.len())?;
        pdu.patch_u16(FRAG_LENGTH_OFFSET, frag_length);
        dst.write_slice(pdu.as_slice());
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::CTX
    }

    fn size_hint(&self) -> usize {
        let auth = self
            .auth
            .as_ref()
            .map_or(0, |auth| SEC_TRAILER_SIZE + 16 + auth.token.len());
        HEADER_SIZE + 24 + self.body.stub_data().map_or(64, <[u8]>::len) + auth
    }
}

impl<'de> Decode<'de> for Pdu {
    /// Decodes the PDU at the start of `src` (exactly `frag_length` bytes).
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        const CTX: &str = Pdu::CTX;
        ensure_size!(ctx: CTX, in: src, size: HEADER_SIZE);
        let bytes = src.remaining();
        let mut header = ReadCursor::new(bytes);
        let version = header.read_u8()?;
        let minor = header.read_u8()?;
        let ptype = header.read_u8()?;
        let flags = PfcFlags::from_bits_retain(header.read_u8()?);
        let drep = header.read_array::<4>()?;
        let frag_length = usize::from(header.read_u16()?);
        let auth_length = usize::from(header.read_u16()?);
        let call_id = header.read_u32()?;

        if version != RPC_VERSION || minor > 1 {
            return Err(DecodeError::unsupported(CTX, format!("RPC version {version}.{minor}")));
        }
        if drep[0] >> 4 != DATA_REPRESENTATION[0] >> 4 {
            return Err(DecodeError::unsupported(CTX, "big-endian data representation"));
        }
        let packet_type =
            PacketType::from_u8(ptype).ok_or_else(|| DecodeError::unsupported(CTX, format!("packet type {ptype}")))?;
        if frag_length < HEADER_SIZE {
            return Err(DecodeError::invalid_field(
                CTX,
                "frag_length",
                format!("{frag_length} is too small"),
            ));
        }
        ensure_size!(ctx: CTX, in: src, size: frag_length);

        let (body_end, auth) = if auth_length == 0 {
            (frag_length, None)
        } else {
            let offset = Pdu::sec_trailer_offset(frag_length, auth_length).ok_or_else(|| {
                DecodeError::invalid_field(CTX, "auth_length", format!("{auth_length} does not fit the PDU"))
            })?;
            let mut trailer = ReadCursor::new(&bytes[offset..frag_length]);
            let auth_type = AuthType(trailer.read_u8()?);
            let auth_level = AuthLevel(trailer.read_u8()?);
            let pad_length = trailer.read_u8()?;
            let _reserved = trailer.read_u8()?;
            let context_id = trailer.read_u32()?;
            let auth = AuthVerifier {
                auth_type,
                auth_level,
                pad_length,
                context_id,
                token: trailer.remaining().to_vec(),
            };
            (offset, Some(auth))
        };

        let mut body = ReadCursor::new(&bytes[HEADER_SIZE..body_end]);
        let body = Pdu::decode_body(packet_type, flags, &mut body)?;
        src.advance(frag_length)?;
        Ok(Self {
            flags,
            call_id,
            body,
            auth,
        })
    }
}
