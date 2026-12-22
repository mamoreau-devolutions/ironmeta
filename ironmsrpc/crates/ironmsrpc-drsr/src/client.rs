//! The `drsuapi` calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    CrackedName, DRSUAPI, DomainController, DrsExtensions, NTDSAPI_CLIENT_GUID, OPNUM_BIND, OPNUM_CRACK_NAMES,
    OPNUM_DOMAIN_CONTROLLER_INFO, OPNUM_UNBIND, bind_response, bind_stub, crack_names_response, crack_names_stub,
    domain_controller_info_response, domain_controller_info_stub, ext, unbind_response, unbind_stub,
};

/// The capabilities this client announces.
const CLIENT_FLAGS: u32 = ext::BASE | ext::DCINFO_V1 | ext::DCINFO_V2 | ext::DCINFO_VFFFFFFFF | ext::STRONG_ENCRYPTION;

/// A DRS handle from [`DrsClient::bind`], with the server's capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrsBinding {
    pub handle: ContextHandle,
    pub server_extensions: DrsExtensions,
}

/// A `drsuapi` client on a connection bound to [`DRSUAPI`] (TCP, with an authenticated binding).
#[derive(Debug)]
pub struct DrsClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> DrsClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(
        &self,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&DRSUAPI)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&DRSUAPI, opnum, None, &stub).await?))
    }

    /// `IDL_DRSBind` as a client that is not a DC.
    pub async fn bind(&self) -> Result<DrsBinding> {
        let extensions = DrsExtensions::client(CLIENT_FLAGS);
        let (syntax, stub) = self
            .call(OPNUM_BIND, |s| bind_stub(s, &NTDSAPI_CLIENT_GUID, &extensions))
            .await?;
        let (server_extensions, handle, status) = bind_response(syntax, &stub)?;
        check("IDL_DRSBind", status)?;
        Ok(DrsBinding {
            handle,
            server_extensions: server_extensions.unwrap_or_default(),
        })
    }

    /// `IDL_DRSUnbind`.
    pub async fn unbind(&self, binding: &DrsBinding) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_UNBIND, |s| unbind_stub(s, &binding.handle)).await?;
        let (_, status) = unbind_response(syntax, &stub)?;
        check("IDL_DRSUnbind", status)
    }

    /// `IDL_DRSCrackNames`: translates `names` from the [`name_format`](crate::name_format) `offered` to
    /// `desired`. Each name has its own [`name_error`](crate::name_error) status.
    pub async fn crack_names(
        &self,
        binding: &DrsBinding,
        offered: u32,
        desired: u32,
        names: &[&str],
    ) -> Result<Vec<CrackedName>> {
        if names.is_empty() {
            // The protocol has no request without a name.
            return Ok(Vec::new());
        }
        let (syntax, stub) = self
            .call(OPNUM_CRACK_NAMES, |s| {
                crack_names_stub(s, &binding.handle, 0, offered, desired, names)
            })
            .await?;
        let (found, status) = crack_names_response(syntax, &stub)?;
        check("IDL_DRSCrackNames", status)?;
        if found.len() != names.len() {
            return Err(Error::Protocol(format!(
                "IDL_DRSCrackNames returned {} names for {}",
                found.len(),
                names.len()
            )));
        }
        Ok(found)
    }

    /// `IDL_DRSDomainControllerInfo`: the domain controllers of `domain` (its DNS or NetBIOS name).
    pub async fn domain_controllers(&self, binding: &DrsBinding, domain: &str) -> Result<Vec<DomainController>> {
        let (syntax, stub) = self
            .call(OPNUM_DOMAIN_CONTROLLER_INFO, |s| {
                domain_controller_info_stub(s, &binding.handle, domain)
            })
            .await?;
        let (dcs, status) = domain_controller_info_response(syntax, &stub)?;
        check("IDL_DRSDomainControllerInfo", status)?;
        Ok(dcs)
    }
}
