//! The endpoint mapper's `ept_map` (\[C706\] appendix O, [MS-RPCE] 2.2.1.2), for the interfaces of a test server.

use std::net::Ipv4Addr;

use ironmsrpc_connector::epm::{EPM, EPT_S_NOT_REGISTERED, Floor, OPNUM_EPT_MAP, Tower, TwrT, protocol};
use ironmsrpc_ndr::{ConformantVaryingArray, ContextHandle, Full, NdrDecoder, NdrEncoder};
use ironmsrpc_pdu::{NDR20, SyntaxId, status};

use crate::service::{CallInfo, Service};

/// An endpoint of an interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// `ncacn_ip_tcp`: an address and a port.
    Tcp(Ipv4Addr, u16),
    /// `ncacn_np`: a pipe (`\PIPE\name`) on a host (`\\HOST`).
    Pipe { pipe: String, host: String },
}

/// The endpoint mapper: answers `ept_map` for the endpoints registered with it.
#[derive(Debug, Clone, Default)]
pub struct EndpointMapper {
    endpoints: Vec<(SyntaxId, Endpoint)>,
}

fn floor(protocol: u8, rhs: Vec<u8>) -> Floor {
    Floor {
        lhs: vec![protocol],
        rhs,
    }
}

fn nul_terminated(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

impl EndpointMapper {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an endpoint of `interface`.
    #[must_use]
    pub fn with_endpoint(mut self, interface: SyntaxId, endpoint: Endpoint) -> Self {
        self.endpoints.push((interface, endpoint));
        self
    }

    fn tower(interface: SyntaxId, endpoint: &Endpoint) -> Tower {
        let mut floors = vec![
            Floor::syntax(interface),
            Floor::syntax(NDR20),
            floor(protocol::NCACN, vec![0, 0]),
        ];
        match endpoint {
            Endpoint::Tcp(address, port) => {
                floors.push(floor(protocol::TCP, port.to_be_bytes().to_vec()));
                floors.push(floor(protocol::IP, address.octets().to_vec()));
            }
            Endpoint::Pipe { pipe, host } => {
                floors.push(floor(protocol::NAMED_PIPE, nul_terminated(pipe)));
                floors.push(floor(protocol::NETBIOS, nul_terminated(host)));
            }
        }
        Tower { floors }
    }

    /// The towers of `interface` over the protocol of `query`.
    fn lookup(&self, query: &Tower) -> Vec<Tower> {
        let Some(interface) = query.interface() else {
            return Vec::new();
        };
        let wants_pipe = query.pipe_name().is_some() || query.floors.iter().any(|f| f.lhs == [protocol::NAMED_PIPE]);
        self.endpoints
            .iter()
            .filter(|(i, _)| i.uuid == interface.uuid && i.major() == interface.major())
            .filter(|(_, e)| matches!(e, Endpoint::Pipe { .. }) == wants_pipe)
            .map(|(i, e)| Self::tower(*i, e))
            .collect()
    }

    fn ept_map(&self, call: &CallInfo<'_>, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let request = (|| {
            let _object: Full<ironmsrpc_core::Uuid> = d.read_value()?;
            let tower: Full<TwrT> = d.read_value()?;
            let handle: ContextHandle = d.read_value()?;
            let max_towers: u32 = d.read_value()?;
            Ok::<_, ironmsrpc_ndr::DecodeError>((tower, handle, max_towers))
        })();
        let (tower, handle, max_towers) = request.map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
        let query = tower
            .into_inner()
            .and_then(|twr| Tower::from_bytes(&twr.tower_octet_string).ok())
            .ok_or(status::RPC_X_BAD_STUB_DATA)?;
        let mut towers = self.lookup(&query);
        towers.truncate(usize::try_from(max_towers).unwrap_or(usize::MAX));
        let found = u32::try_from(towers.len()).unwrap_or(u32::MAX);
        let ept_status = if towers.is_empty() { EPT_S_NOT_REGISTERED } else { 0 };
        let array = ConformantVaryingArray {
            max_count: usize::try_from(max_towers).unwrap_or(0).max(towers.len()),
            offset: 0,
            items: towers.iter().map(|t| Full::new(Some(TwrT::from(t)))).collect(),
        };
        let mut e = NdrEncoder::new(call.syntax);
        let encoded = (|| {
            // The lookup is complete: the entry handle is the null handle.
            let _ = handle;
            e.write_value(&ContextHandle::default())?;
            e.write_value(&found)?;
            e.write_value(&array)?;
            e.write_value(&ept_status)
        })();
        encoded.map_err(|_| status::NCA_S_FAULT_UNSPEC)?;
        Ok(e.into_inner())
    }
}

impl Service for EndpointMapper {
    fn interface(&self) -> SyntaxId {
        EPM
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match opnum {
            OPNUM_EPT_MAP => self.ept_map(call, stub),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}
