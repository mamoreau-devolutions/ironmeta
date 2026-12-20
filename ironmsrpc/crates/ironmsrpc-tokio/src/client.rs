//! A bound association on a transport.

use std::sync::Arc;

use ironmsrpc_connector::{
    Association, BindConfig, BindStep, Binder, Credentials, KdcClient, PresentationContext, Received, SspiProvider,
};
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrDecode, NdrEncode};
use ironmsrpc_pdu::SyntaxId;

use crate::transport::{TcpTransport, Transport};
use crate::{Error, Result};

/// A binder that authenticates with sspi-rs, to `spn` (`host/server.example.com` for most servers).
pub fn sspi_binder(config: BindConfig, credentials: &Credentials, spn: &str) -> Result<Binder> {
    let provider = SspiProvider::new(credentials, spn, Arc::new(KdcClient))?;
    Ok(Binder::with_security(config, Box::new(provider))?)
}

/// An RPC client: an association bound on a transport. Calls are sequential.
#[derive(Debug)]
pub struct RpcClient<T> {
    transport: T,
    association: Association,
}

impl RpcClient<TcpTransport> {
    /// Connects to `host:port` over TCP and binds.
    pub async fn connect_tcp(host: &str, port: u16, binder: Binder) -> Result<Self> {
        Self::bind(TcpTransport::connect(host, port).await?, binder).await
    }
}

#[cfg(feature = "smb")]
impl RpcClient<crate::transport::PipeTransport> {
    /// Opens `pipe` on a tree connected to `IPC$` and binds.
    pub async fn connect_pipe(ipc: &ironsmb_tokio::Tree, pipe: &str, binder: Binder) -> Result<Self> {
        Self::bind(crate::transport::PipeTransport::open(ipc, pipe).await?, binder).await
    }
}

/// Runs a step of the binder, on a blocking thread when it may talk to the KDC.
async fn run_step<R: Send + 'static>(
    mut binder: Binder,
    f: impl FnOnce(&mut Binder) -> ironmsrpc_connector::ConnectorResult<R> + Send + 'static,
) -> Result<(Binder, R)> {
    if binder.is_authenticated() {
        let (binder, result) = tokio::task::spawn_blocking(move || {
            let result = f(&mut binder);
            (binder, result)
        })
        .await
        .map_err(|e| Error::protocol(format!("the authentication task failed: {e}")))?;
        Ok((binder, result?))
    } else {
        let result = f(&mut binder)?;
        Ok((binder, result))
    }
}

impl<T: Transport> RpcClient<T> {
    /// Binds on `transport`, authenticating if the binder has a security provider.
    pub async fn bind(mut transport: T, binder: Binder) -> Result<Self> {
        let (mut binder, bind) = run_step(binder, Binder::start).await?;
        transport.send(&bind).await?;
        loop {
            let reply = transport.receive().await?;
            let (next, step) = run_step(binder, move |b| b.step(&reply)).await?;
            binder = next;
            match step {
                BindStep::Send(pdus) => {
                    for pdu in &pdus {
                        transport.send(pdu).await?;
                    }
                }
                BindStep::Done { auth3, association } => {
                    if let Some(auth3) = auth3 {
                        transport.send(&auth3).await?;
                    }
                    return Ok(Self {
                        transport,
                        association: *association,
                    });
                }
            }
        }
    }

    pub fn association(&self) -> &Association {
        &self.association
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn into_transport(self) -> T {
        self.transport
    }

    /// The presentation context of `interface`.
    pub fn context(&self, interface: &SyntaxId) -> Result<PresentationContext> {
        self.association
            .context(interface)
            .copied()
            .ok_or(Error::InterfaceNotBound)
    }

    /// Adds `interface` to the association; fails with [`Error::InterfaceNotBound`] if the server rejects it.
    pub async fn alter_context(&mut self, interface: SyntaxId, ndr64: bool) -> Result<PresentationContext> {
        let pdu = self.association.alter_context(interface, ndr64)?;
        self.transport.send(&pdu).await?;
        match self.association.receive(&self.transport.receive().await?)? {
            Received::ContextsAltered(added) => added.into_iter().next().ok_or(Error::InterfaceNotBound),
            Received::Shutdown => Err(Error::Closed),
            Received::Fault { status, .. } => Err(Error::Fault { opnum: 0, status }),
            other => Err(Error::protocol(format!("unexpected {other:?} during alter_context"))),
        }
    }

    /// Calls `opnum` of `interface` with a marshaled stub, on `object` (an IPID for DCOM); returns the response
    /// stub.
    pub async fn call(
        &mut self,
        interface: &SyntaxId,
        opnum: u16,
        object: Option<Uuid>,
        stub: &[u8],
    ) -> Result<Vec<u8>> {
        let context = self.context(interface)?;
        let call = self.association.request(context.context_id, opnum, object, stub)?;
        for fragment in &call.fragments {
            self.transport.send(fragment).await?;
        }
        loop {
            match self.association.receive(&self.transport.receive().await?)? {
                Received::Fragment { .. } => {}
                Received::Response { call_id, stub_data, .. } if call_id == call.call_id => return Ok(stub_data),
                Received::Fault { call_id, status } if call_id == call.call_id || call_id == 0 => {
                    return Err(Error::Fault { opnum, status });
                }
                Received::Shutdown => return Err(Error::Closed),
                other => return Err(Error::protocol(format!("unexpected {other:?} in a call"))),
            }
        }
    }

    /// Calls `opnum` with `request` marshaled in the context's transfer syntax, and decodes the response as `R`.
    pub async fn call_ndr<Q: NdrEncode + ?Sized, R: NdrDecode>(
        &mut self,
        interface: &SyntaxId,
        opnum: u16,
        request: &Q,
    ) -> Result<R> {
        let syntax = self.context(interface)?.syntax;
        let stub = ironmsrpc_ndr::encode(syntax, request)?;
        let response = self.call(interface, opnum, None, &stub).await?;
        Ok(ironmsrpc_ndr::decode(syntax, &response)?)
    }
}
