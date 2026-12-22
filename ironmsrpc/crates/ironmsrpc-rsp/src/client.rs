//! The shutdown calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_tokio::connector::Binder;
use ironmsrpc_tokio::{Error, Result, RpcClient, TcpTransport, Transport, epm};

use crate::stubs::{
    INIT_SHUTDOWN, OPNUM_BASE_ABORT_SHUTDOWN, OPNUM_BASE_ABORT_SYSTEM_SHUTDOWN, OPNUM_BASE_INITIATE_SHUTDOWN_EX,
    OPNUM_BASE_INITIATE_SYSTEM_SHUTDOWN_EX, OPNUM_WSDR_ABORT_SHUTDOWN, OPNUM_WSDR_INITIATE_SHUTDOWN, REGISTRY_SHUTDOWN,
    ShutdownOptions, WINDOWS_SHUTDOWN, WINDOWS_SHUTDOWN_OBJECT, base_abort_shutdown_stub,
    base_initiate_shutdown_ex_stub, flags, status_response, wsdr_abort_shutdown_stub, wsdr_initiate_shutdown_stub,
};

/// A client on a connection bound to [`WINDOWS_SHUTDOWN`], [`INIT_SHUTDOWN`] or [`REGISTRY_SHUTDOWN`].
#[derive(Debug)]
pub struct ShutdownClient<T: Transport> {
    rpc: RpcClient<T>,
    client_hint: Option<String>,
}

impl ShutdownClient<TcpTransport> {
    /// Connects to [`WINDOWS_SHUTDOWN`], which the binder is for, on the port that the endpoint mapper gives.
    pub async fn connect_tcp(host: &str, binder: Binder) -> Result<Self> {
        let port = epm::map_tcp_object(host, WINDOWS_SHUTDOWN, Some(WINDOWS_SHUTDOWN_OBJECT)).await?;
        Ok(Self::new(RpcClient::connect_tcp(host, port, binder).await?))
    }
}

impl<T: Transport> ShutdownClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc, client_hint: None }
    }

    /// The program that the computer logs as asking for it, which only [`WINDOWS_SHUTDOWN`] takes.
    #[must_use]
    pub fn with_client_hint(mut self, hint: impl Into<String>) -> Self {
        self.client_hint = Some(hint.into());
        self
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// The interface of the connection.
    fn interface(&self) -> Result<SyntaxId> {
        [WINDOWS_SHUTDOWN, INIT_SHUTDOWN, REGISTRY_SHUTDOWN]
            .into_iter()
            .find(|interface| self.rpc.context(interface).is_ok())
            .ok_or(Error::InterfaceNotBound)
    }

    async fn call(
        &self,
        interface: &SyntaxId,
        opnum: u16,
        operation: &'static str,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<()> {
        let syntax = self.rpc.context(interface)?.syntax;
        let object = (*interface == WINDOWS_SHUTDOWN).then_some(WINDOWS_SHUTDOWN_OBJECT);
        let stub = stub(syntax)?;
        let response = self.rpc.call(interface, opnum, object, &stub).await?;
        match status_response(syntax, &response)? {
            0 => Ok(()),
            status => Err(Error::Status { operation, status }),
        }
    }

    /// Shuts the computer down, or restarts it. The server answers at once, then waits for the delay.
    pub async fn initiate(&self, options: &ShutdownOptions<'_>) -> Result<()> {
        let interface = self.interface()?;
        let (opnum, operation) = if interface == WINDOWS_SHUTDOWN {
            let mut bits = if options.restart {
                flags::RESTART
            } else {
                flags::POWER_OFF
            };
            if options.force_apps_closed {
                bits |= flags::FORCE_OTHERS;
            }
            return self
                .call(&interface, OPNUM_WSDR_INITIATE_SHUTDOWN, "WsdrInitiateShutdown", |s| {
                    wsdr_initiate_shutdown_stub(
                        s,
                        options.message,
                        options.delay,
                        bits,
                        options.reason,
                        self.client_hint.as_deref(),
                    )
                })
                .await;
        } else if interface == INIT_SHUTDOWN {
            (OPNUM_BASE_INITIATE_SHUTDOWN_EX, "BaseInitiateShutdownEx")
        } else {
            (OPNUM_BASE_INITIATE_SYSTEM_SHUTDOWN_EX, "BaseInitiateSystemShutdownEx")
        };
        self.call(&interface, opnum, operation, |s| {
            base_initiate_shutdown_ex_stub(s, options)
        })
        .await
    }

    /// Aborts the shutdown that waits, whoever asked for it. Fails with
    /// [`error::NO_SHUTDOWN_IN_PROGRESS`](crate::error::NO_SHUTDOWN_IN_PROGRESS) if there is none.
    pub async fn abort(&self) -> Result<()> {
        let interface = self.interface()?;
        let (opnum, operation) = if interface == WINDOWS_SHUTDOWN {
            return self
                .call(&interface, OPNUM_WSDR_ABORT_SHUTDOWN, "WsdrAbortShutdown", |s| {
                    wsdr_abort_shutdown_stub(s, self.client_hint.as_deref())
                })
                .await;
        } else if interface == INIT_SHUTDOWN {
            (OPNUM_BASE_ABORT_SHUTDOWN, "BaseAbortShutdown")
        } else {
            (OPNUM_BASE_ABORT_SYSTEM_SHUTDOWN, "BaseAbortSystemShutdown")
        };
        self.call(&interface, opnum, operation, base_abort_shutdown_stub).await
    }
}
