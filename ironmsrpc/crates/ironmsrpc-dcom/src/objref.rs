//! `OBJREF` ([MS-DCOM] 2.2.18) and `DUALSTRINGARRAY` ([MS-DCOM] 2.2.19) in their packet form: hand-marshaled,
//! little-endian.

use ironmsrpc_core::{DecodeError, DecodeResult, ReadCursor, Uuid, WriteBuf};

use crate::types::StdObjRef;

const SIGNATURE: u32 = 0x574F_454D;
const EXTENDED_SIGNATURE: u32 = 0x4E53_5956;
const OBJREF_STANDARD: u32 = 0x1;
const OBJREF_HANDLER: u32 = 0x2;
const OBJREF_CUSTOM: u32 = 0x4;
const OBJREF_EXTENDED: u32 = 0x8;

/// Protocol sequence identifiers of string bindings (\[C706\] appendix I).
pub mod tower_id {
    pub const NCACN_IP_TCP: u16 = 0x07;
    pub const NCADG_IP_UDP: u16 = 0x08;
    pub const NCACN_NP: u16 = 0x0F;
    pub const NCALRPC: u16 = 0x10;
    pub const NCACN_HTTP: u16 = 0x1F;
}

/// An RPC protocol sequence and a network address, optionally with an endpoint: `host` or `host[port]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StringBinding {
    pub tower_id: u16,
    pub network_address: String,
}

impl StringBinding {
    pub fn new(tower_id: u16, network_address: impl Into<String>) -> Self {
        Self {
            tower_id,
            network_address: network_address.into(),
        }
    }

    /// The host, without the endpoint.
    pub fn host(&self) -> &str {
        self.network_address
            .split_once('[')
            .map_or(self.network_address.as_str(), |(host, _)| host)
    }

    /// The endpoint between brackets: a port for `ncacn_ip_tcp`, a pipe for `ncacn_np`.
    pub fn endpoint(&self) -> Option<&str> {
        let (_, rest) = self.network_address.split_once('[')?;
        rest.strip_suffix(']')
    }

    /// The TCP port of an `ncacn_ip_tcp` binding.
    pub fn tcp_port(&self) -> Option<u16> {
        if self.tower_id != tower_id::NCACN_IP_TCP {
            return None;
        }
        self.endpoint()?.parse().ok()
    }
}

/// A security provider and the server principal name to use with it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecurityBinding {
    /// An `RPC_C_AUTHN_*` value: 0x0A NTLM, 0x09 SPNEGO, 0x10 Kerberos.
    pub authn_svc: u16,
    /// Reserved, 0xFFFF.
    pub authz_svc: u16,
    pub principal_name: String,
}

/// The string and security bindings of an object resolver or an object exporter.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DualStringArray {
    pub string_bindings: Vec<StringBinding>,
    pub security_bindings: Vec<SecurityBinding>,
}

impl DualStringArray {
    /// The bindings as 16-bit units, and the offset of the security bindings in them.
    pub fn to_units(&self) -> (Vec<u16>, u16) {
        let mut units = Vec::new();
        for binding in &self.string_bindings {
            units.push(binding.tower_id);
            units.extend(binding.network_address.encode_utf16());
            units.push(0);
        }
        if self.string_bindings.is_empty() {
            units.push(0);
        }
        units.push(0);
        let security_offset = u16::try_from(units.len()).unwrap_or(u16::MAX);
        for binding in &self.security_bindings {
            units.push(binding.authn_svc);
            units.push(binding.authz_svc);
            units.extend(binding.principal_name.encode_utf16());
            units.push(0);
        }
        if self.security_bindings.is_empty() {
            units.push(0);
        }
        units.push(0);
        (units, security_offset)
    }

    pub fn from_units(units: &[u16], security_offset: u16) -> DecodeResult<Self> {
        const CTX: &str = "DUALSTRINGARRAY";
        let (strings, security) = units
            .split_at_checked(usize::from(security_offset))
            .ok_or_else(|| DecodeError::invalid_field(CTX, "wSecurityOffset", "beyond the array"))?;
        let mut string_bindings = Vec::new();
        let mut rest = strings;
        while let Some((&tower_id, tail)) = rest.split_first() {
            if tower_id == 0 {
                break;
            }
            let (address, tail) = take_string(tail).ok_or_else(|| unterminated(CTX))?;
            string_bindings.push(StringBinding {
                tower_id,
                network_address: address,
            });
            rest = tail;
        }
        let mut security_bindings = Vec::new();
        let mut rest = security;
        while let Some((&authn_svc, tail)) = rest.split_first() {
            if authn_svc == 0 {
                break;
            }
            let (&authz_svc, tail) = tail.split_first().ok_or_else(|| unterminated(CTX))?;
            let (principal_name, tail) = take_string(tail).ok_or_else(|| unterminated(CTX))?;
            security_bindings.push(SecurityBinding {
                authn_svc,
                authz_svc,
                principal_name,
            });
            rest = tail;
        }
        Ok(Self {
            string_bindings,
            security_bindings,
        })
    }

    /// The first `ncacn_ip_tcp` binding with a port.
    pub fn tcp_binding(&self) -> Option<&StringBinding> {
        self.string_bindings.iter().find(|b| b.tcp_port().is_some())
    }

    fn encode(&self, dst: &mut WriteBuf) {
        let (units, security_offset) = self.to_units();
        dst.write_u16(u16::try_from(units.len()).unwrap_or(u16::MAX));
        dst.write_u16(security_offset);
        units.iter().for_each(|&unit| dst.write_u16(unit));
    }

    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        let num_entries = src.read_u16()?;
        let security_offset = src.read_u16()?;
        let units = (0..num_entries)
            .map(|_| src.read_u16())
            .collect::<DecodeResult<Vec<_>>>()?;
        Self::from_units(&units, security_offset)
    }
}

fn take_string(units: &[u16]) -> Option<(String, &[u16])> {
    let end = units.iter().position(|&u| u == 0)?;
    Some((String::from_utf16_lossy(&units[..end]), &units[end + 1..]))
}

fn unterminated(ctx: &'static str) -> DecodeError {
    DecodeError::invalid_field(ctx, "aStringArray", "unterminated binding")
}

/// An envoy context element of an extended object reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataElement {
    pub data_id: Uuid,
    /// The data without its padding to 8 bytes.
    pub data: Vec<u8>,
}

/// The format-specific part of an [`ObjRef`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjRefKind {
    Standard {
        std: StdObjRef,
        /// The object resolver's bindings.
        resolver_address: DualStringArray,
    },
    Handler {
        std: StdObjRef,
        clsid: Uuid,
        resolver_address: DualStringArray,
    },
    /// Data for a custom marshaler, such as activation properties.
    Custom { clsid: Uuid, object_data: Vec<u8> },
    Extended {
        std: StdObjRef,
        resolver_address: DualStringArray,
        elements: Vec<DataElement>,
    },
}

/// `OBJREF`: a marshaled object reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjRef {
    /// The interface the reference was marshaled for.
    pub iid: Uuid,
    pub kind: ObjRefKind,
}

impl ObjRef {
    const CTX: &'static str = "OBJREF";

    /// The standard part, for every format but custom.
    pub fn std(&self) -> Option<&StdObjRef> {
        match &self.kind {
            ObjRefKind::Standard { std, .. } | ObjRefKind::Handler { std, .. } | ObjRefKind::Extended { std, .. } => {
                Some(std)
            }
            ObjRefKind::Custom { .. } => None,
        }
    }

    /// The object resolver's bindings, for every format but custom.
    pub fn resolver_address(&self) -> Option<&DualStringArray> {
        match &self.kind {
            ObjRefKind::Standard { resolver_address, .. }
            | ObjRefKind::Handler { resolver_address, .. }
            | ObjRefKind::Extended { resolver_address, .. } => Some(resolver_address),
            ObjRefKind::Custom { .. } => None,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut dst = WriteBuf::new();
        dst.write_u32(SIGNATURE);
        let flags = match &self.kind {
            ObjRefKind::Standard { .. } => OBJREF_STANDARD,
            ObjRefKind::Handler { .. } => OBJREF_HANDLER,
            ObjRefKind::Custom { .. } => OBJREF_CUSTOM,
            ObjRefKind::Extended { .. } => OBJREF_EXTENDED,
        };
        dst.write_u32(flags);
        self.iid.write(&mut dst);
        match &self.kind {
            ObjRefKind::Standard { std, resolver_address } => {
                write_std(std, &mut dst);
                resolver_address.encode(&mut dst);
            }
            ObjRefKind::Handler {
                std,
                clsid,
                resolver_address,
            } => {
                write_std(std, &mut dst);
                clsid.write(&mut dst);
                resolver_address.encode(&mut dst);
            }
            ObjRefKind::Custom { clsid, object_data } => {
                clsid.write(&mut dst);
                dst.write_u32(0);
                dst.write_u32(u32::try_from(object_data.len()).unwrap_or(u32::MAX));
                dst.write_slice(object_data);
            }
            ObjRefKind::Extended {
                std,
                resolver_address,
                elements,
            } => {
                write_std(std, &mut dst);
                dst.write_u32(EXTENDED_SIGNATURE);
                resolver_address.encode(&mut dst);
                dst.write_u32(u32::try_from(elements.len()).unwrap_or(u32::MAX));
                dst.write_u32(EXTENDED_SIGNATURE);
                for element in elements {
                    element.data_id.write(&mut dst);
                    let size = element.data.len();
                    let rounded = size.next_multiple_of(8);
                    dst.write_u32(u32::try_from(size).unwrap_or(u32::MAX));
                    dst.write_u32(u32::try_from(rounded).unwrap_or(u32::MAX));
                    dst.write_slice(&element.data);
                    dst.write_zeroes(rounded - size);
                }
            }
        }
        dst.into_inner()
    }

    pub fn from_bytes(bytes: &[u8]) -> DecodeResult<Self> {
        let src = &mut ReadCursor::new(bytes);
        if src.read_u32()? != SIGNATURE {
            return Err(DecodeError::invalid_field(Self::CTX, "signature", "not MEOW"));
        }
        let flags = src.read_u32()?;
        let iid = Uuid::read(src)?;
        let kind = match flags {
            OBJREF_STANDARD => ObjRefKind::Standard {
                std: read_std(src)?,
                resolver_address: DualStringArray::decode(src)?,
            },
            OBJREF_HANDLER => ObjRefKind::Handler {
                std: read_std(src)?,
                clsid: Uuid::read(src)?,
                resolver_address: DualStringArray::decode(src)?,
            },
            OBJREF_CUSTOM => {
                let clsid = Uuid::read(src)?;
                let _cb_extension = src.read_u32()?;
                let _reserved = src.read_u32()?;
                ObjRefKind::Custom {
                    clsid,
                    object_data: src.remaining().to_vec(),
                }
            }
            OBJREF_EXTENDED => {
                let std = read_std(src)?;
                if src.read_u32()? != EXTENDED_SIGNATURE {
                    return Err(DecodeError::invalid_field(Self::CTX, "Signature1", "invalid"));
                }
                let resolver_address = DualStringArray::decode(src)?;
                let count = src.read_u32()?;
                if src.read_u32()? != EXTENDED_SIGNATURE {
                    return Err(DecodeError::invalid_field(Self::CTX, "Signature2", "invalid"));
                }
                let mut elements = Vec::new();
                for _ in 0..count.min(16) {
                    let data_id = Uuid::read(src)?;
                    let size = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
                    let rounded = usize::try_from(src.read_u32()?).unwrap_or(usize::MAX);
                    if size > rounded {
                        return Err(DecodeError::invalid_field(Self::CTX, "cbSize", "larger than cbRounded"));
                    }
                    let data = src.read_slice(rounded)?[..size].to_vec();
                    elements.push(DataElement { data_id, data });
                }
                ObjRefKind::Extended {
                    std,
                    resolver_address,
                    elements,
                }
            }
            other => {
                return Err(DecodeError::invalid_field(
                    Self::CTX,
                    "flags",
                    format!("unknown format {other:#x}"),
                ));
            }
        };
        Ok(Self { iid, kind })
    }
}

fn write_std(std: &StdObjRef, dst: &mut WriteBuf) {
    dst.write_u32(std.flags);
    dst.write_u32(std.public_refs);
    dst.write_u64(std.oxid);
    dst.write_u64(std.oid);
    std.ipid.write(dst);
}

fn read_std(src: &mut ReadCursor<'_>) -> DecodeResult<StdObjRef> {
    Ok(StdObjRef {
        flags: src.read_u32()?,
        public_refs: src.read_u32()?,
        oxid: src.read_u64()?,
        oid: src.read_u64()?,
        ipid: Uuid::read(src)?,
    })
}
