//! Common types of the RPC interfaces.

use core::fmt;

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeResult, Uuid};

use crate::{NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrSyntax, NdrType};

crate::ndr_struct! {
    /// A context handle (`policy_handle`, [MS-RPCE] 2.2.1.1.4 and \[C706\] appendix N): 20 opaque bytes that
    /// name server state across calls.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ContextHandle {
        pub attributes: u32,
        pub uuid: Uuid,
    }
}

impl ContextHandle {
    /// Whether this is the null handle that a closing call returns.
    pub const fn is_null(&self) -> bool {
        self.attributes == 0 && self.uuid.is_nil()
    }
}

/// `RPC_SID` ([MS-DTYP] 2.4.2.3): a security identifier.
///
/// Decoding one refuses a count that is not that of its array, or that is above 15.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct RpcSid {
    pub revision: u8,
    pub sub_authority_count: u8,
    pub identifier_authority: [u8; 6],
    pub sub_authority: Vec<u32>,
}

crate::ndr_struct! {
    /// The layout of [`RpcSid`], whose count is not checked.
    struct SidLayout {
        revision: u8,
        sub_authority_count: u8,
        identifier_authority: [u8; 6],
        sub_authority: Vec<u32>,
    }
}

impl NdrType for RpcSid {
    const CONFORMANT: bool = SidLayout::CONFORMANT;

    fn alignment(syntax: NdrSyntax) -> usize {
        SidLayout::alignment(syntax)
    }
}

impl NdrEncode for RpcSid {
    fn encode_conformance(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        self.sub_authority.encode_conformance(e)
    }

    fn encode_inline(&self, e: &mut NdrEncoder) -> EncodeResult<()> {
        let layout = SidLayout {
            revision: self.revision,
            sub_authority_count: self.sub_authority_count,
            identifier_authority: self.identifier_authority,
            sub_authority: self.sub_authority.clone(),
        };
        layout.encode_inline(e)
    }
}

impl NdrDecode for RpcSid {
    fn decode_conformance(d: &mut NdrDecoder<'_>) -> DecodeResult<()> {
        SidLayout::decode_conformance(d)
    }

    fn decode_inline(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        let sid = SidLayout::decode_inline(d)?;
        let count = sid.sub_authority_count;
        if usize::from(count) != sid.sub_authority.len() || count > MAX_SUB_AUTHORITIES {
            return Err(DecodeError::invalid_field(
                "RPC_SID",
                "SubAuthorityCount",
                format!("{count} for an array of {}", sid.sub_authority.len()),
            ));
        }
        Ok(Self {
            revision: sid.revision,
            sub_authority_count: count,
            identifier_authority: sid.identifier_authority,
            sub_authority: sid.sub_authority,
        })
    }
}

/// [MS-DTYP] 2.4.2.3.
const MAX_SUB_AUTHORITIES: u8 = 15;

impl RpcSid {
    /// A SID of revision 1.
    pub fn new(identifier_authority: u64, sub_authority: Vec<u32>) -> Self {
        let bytes = identifier_authority.to_be_bytes();
        Self {
            revision: 1,
            sub_authority_count: u8::try_from(sub_authority.len()).unwrap_or(u8::MAX),
            identifier_authority: [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]],
            sub_authority,
        }
    }

    /// Reads a SID in its binary form, at the start of `bytes`. `None` if there is none, or it is cut.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (&revision, &sub_authority_count) = (bytes.first()?, bytes.get(1)?);
        let identifier_authority = bytes.get(2..8)?.try_into().ok()?;
        let parts = bytes.get(8..8 + 4 * usize::from(sub_authority_count))?;
        Some(Self {
            revision,
            sub_authority_count,
            identifier_authority,
            sub_authority: parts
                .as_chunks()
                .0
                .iter()
                .map(|part| u32::from_le_bytes(*part))
                .collect(),
        })
    }

    /// This SID with `rid` appended: the SID of an account of a domain.
    #[must_use]
    pub fn with_rid(&self, rid: u32) -> Self {
        let mut sid = self.clone();
        sid.sub_authority.push(rid);
        sid.sub_authority_count = sid.sub_authority_count.saturating_add(1);
        sid
    }
}

impl fmt::Display for RpcSid {
    /// `S-1-5-21-...`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut authority = [0; 8];
        authority[2..].copy_from_slice(&self.identifier_authority);
        write!(f, "S-{}-{}", self.revision, u64::from_be_bytes(authority))?;
        for sub in &self.sub_authority {
            write!(f, "-{sub}")?;
        }
        Ok(())
    }
}
