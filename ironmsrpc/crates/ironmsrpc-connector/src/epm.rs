//! The endpoint mapper (`ept_map`, \[C706\] appendix O and [MS-RPCE] 2.2.1.2): which port or pipe serves an
//! interface.
//!
//! Towers (\[C706\] appendix L) describe a protocol stack as floors, each a protocol identifier (left-hand
//! side) and its address data (right-hand side).

use std::net::Ipv4Addr;

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, DecodeError, DecodeResult, EncodeResult, Full, NdrDecoder, NdrEncoder,
    NdrSyntax, ndr_struct,
};
use ironmsrpc_pdu::{NDR20, SyntaxId};

/// The endpoint mapper interface, `e1af8308-5d1f-11c9-91a4-08002b14a0fa` v3.0.
pub const EPM: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xE1AF_8308,
        0x5D1F,
        0x11C9,
        [0x91, 0xA4, 0x08, 0x00, 0x2B, 0x14, 0xA0, 0xFA],
    ),
    3,
    0,
);
/// `ept_map`.
pub const OPNUM_EPT_MAP: u16 = 3;
/// The endpoint mapper's well-known TCP port.
pub const EPM_PORT: u16 = 135;
/// `ept_map` found no endpoint for the interface.
pub const EPT_S_NOT_REGISTERED: u32 = 0x16C9_A0D6;

/// Protocol identifiers of the tower floors.
pub mod protocol {
    /// A UUID and major version (interface or transfer syntax).
    pub const UUID: u8 = 0x0D;
    /// Connection-oriented RPC (`ncacn`).
    pub const NCACN: u8 = 0x0B;
    pub const TCP: u8 = 0x07;
    pub const UDP: u8 = 0x08;
    pub const IP: u8 = 0x09;
    /// SMB named pipe.
    pub const NAMED_PIPE: u8 = 0x0F;
    /// NetBIOS host name.
    pub const NETBIOS: u8 = 0x11;
    /// Local RPC (`ncalrpc`).
    pub const NCALRPC: u8 = 0x0C;
    pub const HTTP: u8 = 0x1F;
}

/// One floor of a tower.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Floor {
    /// The protocol identifier, followed by the UUID and major version for [`protocol::UUID`].
    pub lhs: Vec<u8>,
    pub rhs: Vec<u8>,
}

impl Floor {
    fn protocol(&self) -> Option<u8> {
        self.lhs.first().copied()
    }

    /// A floor naming an interface or transfer syntax.
    pub fn syntax(syntax: SyntaxId) -> Self {
        let mut lhs = Vec::with_capacity(19);
        lhs.push(protocol::UUID);
        lhs.extend_from_slice(&syntax.uuid.to_le_bytes());
        lhs.extend_from_slice(&syntax.major().to_le_bytes());
        Self {
            lhs,
            rhs: syntax.minor().to_le_bytes().to_vec(),
        }
    }

    /// The interface or transfer syntax of a [`protocol::UUID`] floor.
    pub fn as_syntax(&self) -> Option<SyntaxId> {
        let lhs: &[u8; 19] = self.lhs.as_slice().try_into().ok()?;
        if lhs[0] != protocol::UUID {
            return None;
        }
        let uuid = Uuid::from_le_bytes(lhs[1..17].try_into().ok()?);
        let major = u16::from_le_bytes([lhs[17], lhs[18]]);
        let minor = match self.rhs.as_slice() {
            [lo, hi] => u16::from_le_bytes([*lo, *hi]),
            _ => 0,
        };
        Some(SyntaxId::new(uuid, major, minor))
    }

    fn simple(protocol: u8, rhs: Vec<u8>) -> Self {
        Self {
            lhs: vec![protocol],
            rhs,
        }
    }
}

/// A protocol tower.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tower {
    pub floors: Vec<Floor>,
}

impl Tower {
    /// The tower `ept_map` takes to look up `interface` over TCP (`ncacn_ip_tcp`), port and address unset.
    pub fn ncacn_ip_tcp(interface: SyntaxId) -> Self {
        Self {
            floors: vec![
                Floor::syntax(interface),
                Floor::syntax(NDR20),
                Floor::simple(protocol::NCACN, vec![0, 0]),
                Floor::simple(protocol::TCP, vec![0, 0]),
                Floor::simple(protocol::IP, vec![0; 4]),
            ],
        }
    }

    /// The tower to look up `interface` over SMB named pipes (`ncacn_np`).
    pub fn ncacn_np(interface: SyntaxId) -> Self {
        Self {
            floors: vec![
                Floor::syntax(interface),
                Floor::syntax(NDR20),
                Floor::simple(protocol::NCACN, vec![0, 0]),
                Floor::simple(protocol::NAMED_PIPE, vec![0]),
                Floor::simple(protocol::NETBIOS, vec![0]),
            ],
        }
    }

    fn floor(&self, protocol: u8) -> Option<&Floor> {
        self.floors.iter().find(|f| f.protocol() == Some(protocol))
    }

    /// The interface of the first floor.
    pub fn interface(&self) -> Option<SyntaxId> {
        self.floors.first()?.as_syntax()
    }

    /// The TCP port, from its big-endian floor.
    pub fn tcp_port(&self) -> Option<u16> {
        match self.floor(protocol::TCP)?.rhs.as_slice() {
            [hi, lo] => Some(u16::from_be_bytes([*hi, *lo])),
            _ => None,
        }
    }

    pub fn ipv4(&self) -> Option<Ipv4Addr> {
        let rhs: [u8; 4] = self.floor(protocol::IP)?.rhs.as_slice().try_into().ok()?;
        Some(Ipv4Addr::from(rhs))
    }

    /// The named pipe, such as `\PIPE\lsass`.
    pub fn pipe_name(&self) -> Option<String> {
        nul_terminated(&self.floor(protocol::NAMED_PIPE)?.rhs)
    }

    /// The NetBIOS name of the host.
    pub fn netbios_name(&self) -> Option<String> {
        nul_terminated(&self.floor(protocol::NETBIOS)?.rhs)
    }

    /// The tower octets: floor count, then each floor (all little-endian lengths).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&len16(self.floors.len()).to_le_bytes());
        for floor in &self.floors {
            out.extend_from_slice(&len16(floor.lhs.len()).to_le_bytes());
            out.extend_from_slice(&floor.lhs);
            out.extend_from_slice(&len16(floor.rhs.len()).to_le_bytes());
            out.extend_from_slice(&floor.rhs);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> DecodeResult<Self> {
        const CTX: &str = "Tower";
        let mut rest = bytes;
        let mut take = |len: usize| -> DecodeResult<&[u8]> {
            if rest.len() < len {
                return Err(DecodeError::invalid_field(CTX, "floor", "tower truncated"));
            }
            let (head, tail) = rest.split_at(len);
            rest = tail;
            Ok(head)
        };
        let read_u16 = |b: &[u8]| usize::from(u16::from_le_bytes([b[0], b[1]]));
        let count = read_u16(take(2)?);
        let mut floors = Vec::with_capacity(count.min(16));
        for _ in 0..count {
            let lhs_len = read_u16(take(2)?);
            let lhs = take(lhs_len)?.to_vec();
            let rhs_len = read_u16(take(2)?);
            let rhs = take(rhs_len)?.to_vec();
            floors.push(Floor { lhs, rhs });
        }
        Ok(Self { floors })
    }
}

fn len16(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

fn nul_terminated(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8(bytes[..end].to_vec()).ok()
}

ndr_struct! {
    /// `twr_t`: a tower as a conformant structure.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct TwrT {
        pub tower_length: u32,
        pub tower_octet_string: Vec<u8>,
    }
}

impl From<&Tower> for TwrT {
    fn from(tower: &Tower) -> Self {
        let bytes = tower.to_bytes();
        Self {
            tower_length: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            tower_octet_string: bytes,
        }
    }
}

/// The `[in]` parameters of `ept_map`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EptMapRequest {
    pub object: Option<Uuid>,
    pub map_tower: Tower,
    /// The null handle for the first call; the returned handle to continue a lookup.
    pub entry_handle: ContextHandle,
    pub max_towers: u32,
}

impl EptMapRequest {
    /// Looks up `interface` over TCP.
    pub fn tcp(interface: SyntaxId) -> Self {
        Self {
            object: None,
            map_tower: Tower::ncacn_ip_tcp(interface),
            entry_handle: ContextHandle::default(),
            max_towers: 4,
        }
    }

    /// The stub data, each parameter marshaled in turn.
    pub fn to_stub(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        // Windows rejects a null object pointer: send the nil UUID instead.
        e.write_value(&Full::new(Some(self.object.unwrap_or(Uuid::NIL))))?;
        e.write_value(&Full::new(Some(TwrT::from(&self.map_tower))))?;
        e.write_value(&self.entry_handle)?;
        e.write_value(&self.max_towers)?;
        Ok(e.into_inner())
    }
}

/// The `[out]` parameters of `ept_map`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EptMapResponse {
    pub entry_handle: ContextHandle,
    pub towers: Vec<Tower>,
    /// 0, or an error such as [`EPT_S_NOT_REGISTERED`].
    pub status: u32,
}

impl EptMapResponse {
    pub fn from_stub(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let entry_handle: ContextHandle = d.read_value()?;
        let num_towers: u32 = d.read_value()?;
        let towers: ConformantVaryingArray<Full<TwrT>> = d.read_value()?;
        let status: u32 = d.read_value()?;
        if usize::try_from(num_towers).ok() != Some(towers.items.len()) {
            return Err(DecodeError::invalid_field(
                "EptMapResponse",
                "num_towers",
                "does not match the tower count",
            ));
        }
        let towers = towers
            .items
            .into_iter()
            .filter_map(Full::into_inner)
            .map(|twr| Tower::from_bytes(&twr.tower_octet_string))
            .collect::<DecodeResult<_>>()?;
        Ok(Self {
            entry_handle,
            towers,
            status,
        })
    }
}
