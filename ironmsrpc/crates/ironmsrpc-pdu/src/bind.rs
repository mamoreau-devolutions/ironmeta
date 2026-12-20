//! bind, bind_ack, bind_nak, alter_context and alter_context_resp (\[C706\] 12.6.4.3 to 12.6.4.6,
//! [MS-RPCE] 2.2.2.4, 2.2.2.5, 2.2.2.9, 3.3.1.5.3).

use ironmsrpc_core::{DecodeResult, EncodeResult, ReadCursor, Uuid, WriteBuf, align_up, len_u8, len_u16};

use crate::header::HEADER_SIZE;
use crate::syntax::{BindTimeFeatures, SyntaxId};

/// Fragment size the Windows RPC runtime offers, and a good default.
pub const DEFAULT_MAX_FRAG: u16 = 5840;
/// Smallest fragment size a peer must accept (\[C706\] 12.6.3.1 `MustRecvFragSize`).
pub const MIN_MAX_FRAG: u16 = 1432;

/// A presentation context (`p_cont_elem_t`): an interface and the transfer syntaxes the client proposes for it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContextElement {
    /// `p_cont_id`, which requests name to select the context.
    pub context_id: u16,
    pub abstract_syntax: SyntaxId,
    pub transfer_syntaxes: Vec<SyntaxId>,
}

impl ContextElement {
    pub fn new(context_id: u16, abstract_syntax: SyntaxId, transfer_syntaxes: Vec<SyntaxId>) -> Self {
        Self {
            context_id,
            abstract_syntax,
            transfer_syntaxes,
        }
    }

    /// The extra context that offers bind time feature negotiation for `abstract_syntax` ([MS-RPCE] 3.3.1.5.3):
    /// it follows the context of the same interface, with a single transfer syntax that carries the features.
    pub fn bind_time_feature_negotiation(
        context_id: u16,
        abstract_syntax: SyntaxId,
        features: BindTimeFeatures,
    ) -> Self {
        Self::new(
            context_id,
            abstract_syntax,
            vec![SyntaxId::bind_time_feature_negotiation(features)],
        )
    }
}

/// The body of a bind or alter_context PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub max_xmit_frag: u16,
    pub max_recv_frag: u16,
    /// 0 to create a new association group, or the group to join.
    pub assoc_group_id: u32,
    pub contexts: Vec<ContextElement>,
}

impl Default for Bind {
    fn default() -> Self {
        Self {
            max_xmit_frag: DEFAULT_MAX_FRAG,
            max_recv_frag: DEFAULT_MAX_FRAG,
            assoc_group_id: 0,
            contexts: Vec::new(),
        }
    }
}

impl Bind {
    const CTX: &'static str = "Bind";

    pub(crate) fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u16(self.max_xmit_frag);
        dst.write_u16(self.max_recv_frag);
        dst.write_u32(self.assoc_group_id);
        dst.write_u8(len_u8(Self::CTX, "n_context_elem", self.contexts.len())?);
        dst.write_zeroes(3);
        for context in &self.contexts {
            dst.write_u16(context.context_id);
            dst.write_u8(len_u8(Self::CTX, "n_transfer_syn", context.transfer_syntaxes.len())?);
            dst.write_u8(0);
            context.abstract_syntax.write(dst);
            for syntax in &context.transfer_syntaxes {
                syntax.write(dst);
            }
        }
        Ok(())
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let max_xmit_frag = src.read_u16()?;
        let max_recv_frag = src.read_u16()?;
        let assoc_group_id = src.read_u32()?;
        let count = src.read_u8()?;
        src.advance(3)?;
        let mut contexts = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let context_id = src.read_u16()?;
            let transfer_count = src.read_u8()?;
            src.advance(1)?;
            let abstract_syntax = SyntaxId::read(src)?;
            let transfer_syntaxes = (0..transfer_count)
                .map(|_| SyntaxId::read(src))
                .collect::<DecodeResult<_>>()?;
            contexts.push(ContextElement {
                context_id,
                abstract_syntax,
                transfer_syntaxes,
            });
        }
        Ok(Self {
            max_xmit_frag,
            max_recv_frag,
            assoc_group_id,
            contexts,
        })
    }

    /// The bind time features the client offers, if one of its contexts negotiates them.
    pub fn bind_time_features(&self) -> Option<BindTimeFeatures> {
        self.contexts.iter().find_map(|c| match c.transfer_syntaxes.as_slice() {
            [syntax] => syntax.bind_time_features(),
            _ => None,
        })
    }
}

/// `p_cont_def_result_t`: the outcome of a presentation context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ContextResultCode(pub u16);

impl ContextResultCode {
    pub const ACCEPTANCE: Self = Self(0);
    pub const USER_REJECTION: Self = Self(1);
    pub const PROVIDER_REJECTION: Self = Self(2);
    /// The answer to a bind time feature negotiation context ([MS-RPCE] 2.2.2.4).
    pub const NEGOTIATE_ACK: Self = Self(3);
}

/// `p_provider_reason_t`: why a presentation context was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ProviderReason(pub u16);

impl ProviderReason {
    pub const NOT_SPECIFIED: Self = Self(0);
    pub const ABSTRACT_SYNTAX_NOT_SUPPORTED: Self = Self(1);
    pub const PROPOSED_TRANSFER_SYNTAXES_NOT_SUPPORTED: Self = Self(2);
    pub const LOCAL_LIMIT_EXCEEDED: Self = Self(3);
}

/// The server's answer to one presentation context (`p_result_t`), in the order of the bind.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContextResult {
    pub result: ContextResultCode,
    /// A [`ProviderReason`] when the context is rejected, the [`BindTimeFeatures`] the server supports when
    /// `result` is `NEGOTIATE_ACK`, 0 otherwise.
    pub reason: u16,
    /// The accepted transfer syntax (nil for a rejection or a feature negotiation).
    pub transfer_syntax: SyntaxId,
}

impl ContextResult {
    pub fn accepted(transfer_syntax: SyntaxId) -> Self {
        Self {
            result: ContextResultCode::ACCEPTANCE,
            reason: 0,
            transfer_syntax,
        }
    }

    pub fn rejected(reason: ProviderReason) -> Self {
        Self {
            result: ContextResultCode::PROVIDER_REJECTION,
            reason: reason.0,
            transfer_syntax: SyntaxId::default(),
        }
    }

    /// The answer to a bind time feature negotiation context.
    pub fn negotiate_ack(features: BindTimeFeatures) -> Self {
        Self {
            result: ContextResultCode::NEGOTIATE_ACK,
            reason: u16::from(features.bits()),
            transfer_syntax: SyntaxId::default(),
        }
    }

    pub fn is_accepted(&self) -> bool {
        self.result == ContextResultCode::ACCEPTANCE
    }

    /// The bind time features the server supports, when this answers a feature negotiation context.
    pub fn bind_time_features(&self) -> Option<BindTimeFeatures> {
        (self.result == ContextResultCode::NEGOTIATE_ACK)
            .then(|| BindTimeFeatures::from_bits_retain(self.reason.to_le_bytes()[0]))
    }
}

/// The body of a bind_ack or alter_context_resp PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindAck {
    pub max_xmit_frag: u16,
    pub max_recv_frag: u16,
    pub assoc_group_id: u32,
    /// `sec_addr`: the server's port (for example `135` or `\PIPE\lsass`). Empty in an alter_context_resp.
    pub secondary_address: String,
    pub results: Vec<ContextResult>,
}

impl Default for BindAck {
    fn default() -> Self {
        Self {
            max_xmit_frag: DEFAULT_MAX_FRAG,
            max_recv_frag: DEFAULT_MAX_FRAG,
            assoc_group_id: 0,
            secondary_address: String::new(),
            results: Vec::new(),
        }
    }
}

impl BindAck {
    const CTX: &'static str = "BindAck";

    /// Encodes the body, which starts right after the common header.
    pub(crate) fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let start = dst.len();
        dst.write_u16(self.max_xmit_frag);
        dst.write_u16(self.max_recv_frag);
        dst.write_u32(self.assoc_group_id);
        if self.secondary_address.is_empty() {
            dst.write_u16(0);
        } else {
            let address = self.secondary_address.as_bytes();
            dst.write_u16(len_u16(Self::CTX, "sec_addr", address.len() + 1)?);
            dst.write_slice(address);
            dst.write_u8(0);
        }
        // `p_result_list` is aligned to 4 bytes from the start of the PDU.
        let used = HEADER_SIZE + dst.len() - start;
        dst.write_zeroes(align_up(used, 4) - used);
        dst.write_u8(len_u8(Self::CTX, "n_results", self.results.len())?);
        dst.write_zeroes(3);
        for result in &self.results {
            dst.write_u16(result.result.0);
            dst.write_u16(result.reason);
            result.transfer_syntax.write(dst);
        }
        Ok(())
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let max_xmit_frag = src.read_u16()?;
        let max_recv_frag = src.read_u16()?;
        let assoc_group_id = src.read_u32()?;
        let address_len = usize::from(src.read_u16()?);
        let address = src.read_slice(address_len)?;
        let address = address.split(|&b| b == 0).next().unwrap_or_default();
        let secondary_address = String::from_utf8_lossy(address).into_owned();
        let used = HEADER_SIZE + src.pos();
        src.advance(align_up(used, 4) - used)?;
        let count = src.read_u8()?;
        src.advance(3)?;
        let mut results = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            results.push(ContextResult {
                result: ContextResultCode(src.read_u16()?),
                reason: src.read_u16()?,
                transfer_syntax: SyntaxId::read(src)?,
            });
        }
        Ok(Self {
            max_xmit_frag,
            max_recv_frag,
            assoc_group_id,
            secondary_address,
            results,
        })
    }

    /// The bind time features the server supports, if it answered a feature negotiation context.
    pub fn bind_time_features(&self) -> Option<BindTimeFeatures> {
        self.results.iter().find_map(ContextResult::bind_time_features)
    }
}

/// `provider_reject_reason` of a bind_nak (\[C706\] 12.6.3.1, [MS-RPCE] 2.2.2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RejectReason(pub u16);

impl RejectReason {
    pub const NOT_SPECIFIED: Self = Self(0);
    pub const TEMPORARY_CONGESTION: Self = Self(1);
    pub const LOCAL_LIMIT_EXCEEDED: Self = Self(2);
    pub const CALLED_PADDR_UNKNOWN: Self = Self(3);
    pub const PROTOCOL_VERSION_NOT_SUPPORTED: Self = Self(4);
    pub const DEFAULT_CONTEXT_NOT_SUPPORTED: Self = Self(5);
    pub const USER_DATA_NOT_READABLE: Self = Self(6);
    pub const NO_PSAP_AVAILABLE: Self = Self(7);
    pub const AUTHENTICATION_TYPE_NOT_RECOGNIZED: Self = Self(8);
    pub const INVALID_CHECKSUM: Self = Self(9);
}

/// A protocol version (`version_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
}

/// The signature that marks extended error information in a bind_nak, `90740320-fad0-11d3-82d7-009027b130ab`
/// ([MS-RPCE] 2.2.1.1.2).
pub const EXTENDED_ERROR_SIGNATURE: Uuid = Uuid::new(
    0x9074_0320,
    0xFAD0,
    0x11D3,
    [0x82, 0xD7, 0x00, 0x90, 0x27, 0xB1, 0x30, 0xAB],
);

/// The body of a bind_nak PDU ([MS-RPCE] 2.2.2.9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BindNak {
    pub reject_reason: RejectReason,
    /// The protocol versions the server supports (`p_rt_versions_supported_t`).
    pub versions: Vec<Version>,
    /// The extended error information blob ([MS-EERR]) that follows the signature, if any.
    pub extended_error: Option<Vec<u8>>,
}

impl BindNak {
    const CTX: &'static str = "BindNak";

    pub(crate) fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        let start = dst.len();
        dst.write_u16(self.reject_reason.0);
        dst.write_u8(len_u8(Self::CTX, "n_protocols", self.versions.len())?);
        for version in &self.versions {
            dst.write_u8(version.major);
            dst.write_u8(version.minor);
        }
        if let Some(extended_error) = &self.extended_error {
            let used = HEADER_SIZE + dst.len() - start;
            dst.write_zeroes(align_up(used, 4) - used);
            EXTENDED_ERROR_SIGNATURE.write(dst);
            dst.write_slice(extended_error);
        }
        Ok(())
    }

    pub(crate) fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let reject_reason = RejectReason(src.read_u16()?);
        // Some servers end the PDU after the reason.
        let count = if src.is_empty() { 0 } else { src.read_u8()? };
        let mut versions = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            versions.push(Version {
                major: src.read_u8()?,
                minor: src.read_u8()?,
            });
        }
        // The signature follows the versions, aligned to 4 bytes as a UUID is; look for it there and right after
        // the versions. Anything else after the versions is padding.
        let rest = src.remaining();
        let used = HEADER_SIZE + src.pos();
        let signature = EXTENDED_ERROR_SIGNATURE.to_le_bytes();
        let extended_error = [align_up(used, 4) - used, 0].into_iter().find_map(|skip| {
            rest.get(skip..)
                .and_then(|r| r.strip_prefix(signature.as_slice()))
                .map(<[u8]>::to_vec)
        });
        src.advance(rest.len())?;
        Ok(Self {
            reject_reason,
            versions,
            extended_error,
        })
    }
}
