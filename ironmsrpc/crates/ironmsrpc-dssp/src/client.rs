//! `DsRolerGetPrimaryDomainInformation` on an `ironmsrpc-tokio` connection.

use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    DSSETUP, DomainRole, OPNUM_GET_PRIMARY_DOMAIN_INFORMATION, PrimaryDomainInformation,
    get_primary_domain_information_response, get_primary_domain_information_stub, info_level,
};

/// A `dssetup` client on a connection bound to [`DSSETUP`].
#[derive(Debug)]
pub struct DsRoleClient<T: Transport> {
    rpc: RpcClient<T>,
}

impl<T: Transport> DsRoleClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// `DsRolerGetPrimaryDomainInformation` at the given [`info_level`].
    pub async fn primary_domain_information(&self, level: u16) -> Result<PrimaryDomainInformation> {
        let syntax = self.rpc.context(&DSSETUP)?.syntax;
        let stub = get_primary_domain_information_stub(syntax, level)?;
        let response = self
            .rpc
            .call(&DSSETUP, OPNUM_GET_PRIMARY_DOMAIN_INFORMATION, None, &stub)
            .await?;
        let (info, status) = get_primary_domain_information_response(syntax, &response)?;
        if status != 0 {
            return Err(Error::Status {
                operation: "DsRolerGetPrimaryDomainInformation",
                status,
            });
        }
        info.ok_or_else(|| Error::Protocol(String::from("DsRolerGetPrimaryDomainInformation returned nothing")))
    }

    /// The machine role and domain of the server.
    pub async fn domain_role(&self) -> Result<DomainRole> {
        match self.primary_domain_information(info_level::BASIC).await? {
            PrimaryDomainInformation::Basic(basic) => Ok(basic.into()),
            other => Err(Error::Protocol(format!("unexpected arm {other:?}"))),
        }
    }
}
