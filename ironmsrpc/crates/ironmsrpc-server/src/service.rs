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

    /// Whether operation `opnum` streams (it has pipes): it then runs as [`call_streaming`](Self::call_streaming).
    fn streams(&self, opnum: u16) -> bool {
        let _ = opnum;
        false
    }

    #[cfg(feature = "tokio")]
    /// Runs a streaming operation, on a thread of its own: reads the request's stub data from `input` as the
    /// client sends it, and writes the response's to `output` as it is produced (both wait when the other side
    /// does not keep up). An error after part of the response was written ends it with a fault.
    fn call_streaming(
        &self,
        call: &CallInfo<'_>,
        opnum: u16,
        input: &mut StubInput,
        output: &mut StubOutput,
    ) -> Result<(), u32> {
        let _ = (call, input, output);
        let _ = opnum;
        Err(status::NCA_S_OP_RNG_ERROR)
    }
}

#[cfg(feature = "tokio")]
/// The request stub data of a streaming call, part by part (the fragments' stub data, whose lengths are
/// multiples of 8 but for the last, as the client cut them: decode with `ironmsrpc_ndr::StreamDecoder`).
#[derive(Debug)]
pub struct StubInput {
    pub(crate) parts: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

#[cfg(feature = "tokio")]
impl StubInput {
    /// Whether the client sent all of the request (what is left of it may still wait to be read).
    pub fn request_complete(&self) -> bool {
        self.parts.is_closed()
    }
}

#[cfg(feature = "tokio")]
impl Iterator for StubInput {
    type Item = Vec<u8>;

    /// The next part, `None` after the last one (or when the client abandoned the call).
    fn next(&mut self) -> Option<Vec<u8>> {
        self.parts.blocking_recv()
    }
}

#[cfg(feature = "tokio")]
/// The response stub data of a streaming call, sent as it is written.
#[derive(Debug)]
pub struct StubOutput {
    pub(crate) parts: tokio::sync::mpsc::Sender<Vec<u8>>,
}

#[cfg(feature = "tokio")]
impl StubOutput {
    /// Sends more of the response (cut with `NdrEncoder::take_written`, so that it keeps its alignment); `false`
    /// when the call ended (the client abandoned it): stop then.
    pub fn send(&mut self, stub: Vec<u8>) -> bool {
        self.parts.blocking_send(stub).is_ok()
    }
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

    /// The service of `interface`.
    pub fn find(&self, interface: &SyntaxId) -> Option<&Arc<dyn Service>> {
        self.services.iter().find(|s| {
            let i = s.interface();
            i.uuid == interface.uuid && i.major() == interface.major()
        })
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
