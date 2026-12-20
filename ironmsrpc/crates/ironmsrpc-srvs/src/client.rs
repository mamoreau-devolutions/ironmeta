//! The read-only srvsvc calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    OPNUM_REMOTE_TOD, OPNUM_SERVER_GET_INFO, OPNUM_SHARE_ENUM, OPNUM_SHARE_GET_INFO, SRVSVC, ServerInfo101, Share,
    ShareEnumResponse, TimeOfDay, error, remote_tod_response, remote_tod_stub, server_get_info_response,
    server_get_info_stub, share_enum_stub, share_get_info_response, share_get_info_stub,
};

/// How much a share enumeration asks for at once.
const PREFERRED_LENGTH: u32 = 0x1_0000;

/// A server service client on a connection bound to [`SRVSVC`].
#[derive(Debug)]
pub struct SrvsClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == error::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

fn missing(operation: &str) -> Error {
    Error::Protocol(format!("{operation} returned nothing"))
}

impl<T: Transport> SrvsClient<T> {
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
        let syntax = self.rpc.context(&SRVSVC)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&SRVSVC, opnum, None, &stub).await?))
    }

    /// `NetrShareEnum` at `level` 1 (names, types and remarks) or 2 (also paths and uses; administrators
    /// only), following the resume handle until every share is listed.
    pub async fn enum_shares(&self, level: u32) -> Result<Vec<Share>> {
        let mut shares = Vec::new();
        let mut resume = Some(0);
        loop {
            let (syntax, stub) = self
                .call(OPNUM_SHARE_ENUM, |s| {
                    share_enum_stub(s, level, PREFERRED_LENGTH, resume)
                })
                .await?;
            let response = ShareEnumResponse::from_stub(syntax, &stub)?;
            let progressed = !response.shares.is_empty();
            shares.extend(response.shares);
            match response.error {
                error::SUCCESS => return Ok(shares),
                error::MORE_DATA if progressed => resume = response.resume_handle,
                status => {
                    return Err(Error::Status {
                        operation: "NetrShareEnum",
                        status,
                    });
                }
            }
        }
    }

    /// `NetrShareGetInfo` at `level` 1 or 2.
    pub async fn share_info(&self, name: &str, level: u32) -> Result<Share> {
        let (syntax, stub) = self
            .call(OPNUM_SHARE_GET_INFO, |s| share_get_info_stub(s, name, level))
            .await?;
        let (share, status) = share_get_info_response(syntax, &stub)?;
        check("NetrShareGetInfo", status)?;
        share.ok_or_else(|| missing("NetrShareGetInfo"))
    }

    /// `NetrServerGetInfo` at level 101: name, platform, version, type and comment.
    pub async fn server_info(&self) -> Result<ServerInfo101> {
        let (syntax, stub) = self.call(OPNUM_SERVER_GET_INFO, server_get_info_stub).await?;
        let (info, status) = server_get_info_response(syntax, &stub)?;
        check("NetrServerGetInfo", status)?;
        info.ok_or_else(|| missing("NetrServerGetInfo"))
    }

    /// `NetrRemoteTOD`: the server's clock.
    pub async fn time_of_day(&self) -> Result<TimeOfDay> {
        let (syntax, stub) = self.call(OPNUM_REMOTE_TOD, remote_tod_stub).await?;
        let (tod, status) = remote_tod_response(syntax, &stub)?;
        check("NetrRemoteTOD", status)?;
        tod.ok_or_else(|| missing("NetrRemoteTOD"))
    }
}
