//! The Netlogon calls that need no secure channel, on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    DomainControllerInfo, DomainTrust, NETLOGON, OPNUM_DSR_ENUMERATE_DOMAIN_TRUSTS, OPNUM_DSR_GET_DC_NAME_EX2,
    OPNUM_DSR_GET_SITE_NAME, dsr_enumerate_domain_trusts_response, dsr_enumerate_domain_trusts_stub,
    dsr_get_dc_name_ex2_response, dsr_get_dc_name_ex2_stub, dsr_get_site_name_response, dsr_get_site_name_stub, error,
};

/// A Netlogon client on a connection bound to [`NETLOGON`].
#[derive(Debug)]
pub struct NetlogonClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == error::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> NetlogonClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    pub(crate) async fn call(
        &self,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&NETLOGON)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&NETLOGON, opnum, None, &stub).await?))
    }

    /// `DsrGetDcNameEx2`: locates a DC of `domain_name` (the server's domain when `None`), in `site_name` if
    /// given, as [`dc_flags`](crate::dc_flags) ask.
    pub async fn get_dc_name(
        &self,
        domain_name: Option<&str>,
        site_name: Option<&str>,
        flags: u32,
    ) -> Result<DomainControllerInfo> {
        let (syntax, stub) = self
            .call(OPNUM_DSR_GET_DC_NAME_EX2, |s| {
                dsr_get_dc_name_ex2_stub(s, domain_name, site_name, flags)
            })
            .await?;
        let (info, status) = dsr_get_dc_name_ex2_response(syntax, &stub)?;
        check("DsrGetDcNameEx2", status)?;
        info.ok_or_else(|| Error::Protocol(String::from("DsrGetDcNameEx2 returned nothing")))
    }

    /// `DsrGetSiteName`: the server's site.
    pub async fn site_name(&self) -> Result<String> {
        let (syntax, stub) = self.call(OPNUM_DSR_GET_SITE_NAME, dsr_get_site_name_stub).await?;
        let (site, status) = dsr_get_site_name_response(syntax, &stub)?;
        check("DsrGetSiteName", status)?;
        site.ok_or_else(|| Error::Protocol(String::from("DsrGetSiteName returned nothing")))
    }

    /// `DsrEnumerateDomainTrusts`: the domains matching [`trust_flags`](crate::trust_flags).
    pub async fn domain_trusts(&self, flags: u32) -> Result<Vec<DomainTrust>> {
        let (syntax, stub) = self
            .call(OPNUM_DSR_ENUMERATE_DOMAIN_TRUSTS, |s| {
                dsr_enumerate_domain_trusts_stub(s, flags)
            })
            .await?;
        let (trusts, status) = dsr_enumerate_domain_trusts_response(syntax, &stub)?;
        check("DsrEnumerateDomainTrusts", status)?;
        Ok(trusts)
    }
}
