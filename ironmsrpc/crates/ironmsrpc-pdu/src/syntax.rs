//! Interface and transfer syntax identifiers (\[C706\] 12.6.3.1 `p_syntax_id_t`, [MS-RPCE] 2.2.2.7), and bind time
//! feature negotiation ([MS-RPCE] 2.2.2.14, 3.3.1.5.3).

use bitflags::bitflags;
use ironmsrpc_core::{DecodeResult, ReadCursor, Uuid, WriteBuf};
use ironmsrpc_ndr::NdrSyntax;

/// An interface or transfer syntax: a UUID and a version (`p_syntax_id_t`, `RPC_SYNTAX_IDENTIFIER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SyntaxId {
    pub uuid: Uuid,
    /// The major version in the low 16 bits, the minor version in the high 16 bits.
    pub version: u32,
}

/// The NDR 2.0 transfer syntax.
pub const NDR20: SyntaxId = SyntaxId::new(NdrSyntax::NDR20_UUID, NdrSyntax::NDR20_VERSION as u16, 0);
/// The NDR64 transfer syntax.
pub const NDR64: SyntaxId = SyntaxId::new(NdrSyntax::NDR64_UUID, NdrSyntax::NDR64_VERSION as u16, 0);

/// The first 8 bytes of the UUID of a bind time feature negotiation transfer syntax, `6cb71c2c-9812-4540`.
const BIND_TIME_FEATURE_PREFIX: (u32, u16, u16) = (0x6CB7_1C2C, 0x9812, 0x4540);

impl SyntaxId {
    pub const SIZE: usize = 20;

    pub const fn new(uuid: Uuid, major: u16, minor: u16) -> Self {
        Self {
            uuid,
            version: major as u32 | ((minor as u32) << 16),
        }
    }

    pub const fn major(&self) -> u16 {
        (self.version & 0xFFFF) as u16
    }

    pub const fn minor(&self) -> u16 {
        (self.version >> 16) as u16
    }

    /// The transfer syntax that offers bind time feature negotiation, `6cb71c2c-9812-4540-xxxx-xxxxxxxxxxxx`
    /// version 1.0, where the last 8 bytes are the feature bitmask.
    pub const fn bind_time_feature_negotiation(features: BindTimeFeatures) -> Self {
        let (data1, data2, data3) = BIND_TIME_FEATURE_PREFIX;
        Self::new(
            Uuid::new(data1, data2, data3, [features.bits(), 0, 0, 0, 0, 0, 0, 0]),
            1,
            0,
        )
    }

    /// The features a bind time feature negotiation transfer syntax offers, or `None` for another syntax.
    pub fn bind_time_features(&self) -> Option<BindTimeFeatures> {
        let (data1, data2, data3) = BIND_TIME_FEATURE_PREFIX;
        let uuid = &self.uuid;
        (uuid.data1 == data1 && uuid.data2 == data2 && uuid.data3 == data3 && self.version == 1)
            .then(|| BindTimeFeatures::from_bits_retain(uuid.data4[0]))
    }

    /// The NDR transfer syntax this identifier names, if this crate implements it.
    pub fn ndr_syntax(&self) -> Option<NdrSyntax> {
        NdrSyntax::from_id(self.uuid, self.version)
    }

    pub(crate) fn write(&self, dst: &mut WriteBuf) {
        self.uuid.write(dst);
        dst.write_u32(self.version);
    }

    pub(crate) fn read(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        Ok(Self {
            uuid: Uuid::read(src)?,
            version: src.read_u32()?,
        })
    }
}

impl From<NdrSyntax> for SyntaxId {
    fn from(syntax: NdrSyntax) -> Self {
        match syntax {
            NdrSyntax::Ndr20 => NDR20,
            NdrSyntax::Ndr64 => NDR64,
        }
    }
}

bitflags! {
    /// Bind time features: `BindTimeFeatureNegotiationBitmask` in a bind, `BindTimeFeatureNegotiationResponseBitmask`
    /// in the `reason` of the matching bind_ack result ([MS-RPCE] 2.2.2.14, 2.2.2.15).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct BindTimeFeatures: u8 {
        /// Several security contexts may share the connection ([MS-RPCE] 3.3.1.5.4).
        const SECURITY_CONTEXT_MULTIPLEXING = 0x01;
        /// The connection stays open after an orphaned PDU ([MS-RPCE] 3.3.1.5.10).
        const KEEP_CONNECTION_ON_ORPHAN = 0x02;
    }
}
