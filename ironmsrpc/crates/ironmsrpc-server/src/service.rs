//! Stub dispatch: a [`Service`] per interface.

use std::sync::Arc;

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};

/// What a service knows of the call it serves.
#[derive(Debug, Clone, Copy)]
pub struct CallInfo<'a> {
    pub call_id: u32,
    /// The transfer syntax of the stubs.
    pub syntax: NdrSyntax,
    pub object: Option<Uuid>,
    /// The authenticated client (`DOMAIN\user`), if the association is authenticated.
    pub client: Option<&'a str>,
    pub auth_level: AuthLevel,
    /// The request carried a verification trailer ([MS-RPCE] 2.2.2.13), which matched the bind and the request.
    ///
    /// [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
    pub verified: bool,
}

/// The server side of one interface.
pub trait Service: Send + Sync {
    /// The interface it implements.
    fn interface(&self) -> SyntaxId;

    /// Runs operation `opnum` on the request stub: the response stub, or a fault status (such as
    /// [`status::NCA_S_OP_RNG_ERROR`] for an unknown operation).
    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32>;
}

/// The services of a server, looked up by interface.
#[derive(Clone, Default)]
pub struct Services {
    services: Vec<Arc<dyn Service>>,
}

impl core::fmt::Debug for Services {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list()
            .entries(self.services.iter().map(|s| s.interface()))
            .finish()
    }
}

impl Services {
    pub fn new(services: Vec<Arc<dyn Service>>) -> Self {
        Self { services }
    }

    pub fn push(&mut self, service: Arc<dyn Service>) {
        self.services.push(service);
    }

    /// The interfaces served.
    pub fn interfaces(&self) -> Vec<SyntaxId> {
        self.services.iter().map(|s| s.interface()).collect()
    }

    /// Runs a call on the service of `interface`.
    pub fn dispatch(&self, interface: &SyntaxId, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let service = self
            .services
            .iter()
            .find(|s| {
                let i = s.interface();
                i.uuid == interface.uuid && i.major() == interface.major()
            })
            .ok_or(status::NCA_S_UNK_IF)?;
        service.call(call, opnum, stub)
    }
}
