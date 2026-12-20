//! The read-only wkssvc calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    LoggedOnUser, OPNUM_WKSTA_GET_INFO, OPNUM_WKSTA_USER_ENUM, WKSSVC, WkstaInfo100, WkstaUserEnumResponse, error,
    wksta_get_info_response, wksta_get_info_stub, wksta_user_enum_stub,
};

/// How much a user enumeration asks for at once.
const PREFERRED_LENGTH: u32 = 0x1_0000;

/// A workstation service client on a connection bound to [`WKSSVC`].
#[derive(Debug)]
pub struct WkstClient<T: Transport> {
    rpc: RpcClient<T>,
}

impl<T: Transport> WkstClient<T> {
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
        let syntax = self.rpc.context(&WKSSVC)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&WKSSVC, opnum, None, &stub).await?))
    }

    /// `NetrWkstaGetInfo` at level 100: platform, computer name, domain and version.
    pub async fn info(&self) -> Result<WkstaInfo100> {
        let (syntax, stub) = self.call(OPNUM_WKSTA_GET_INFO, wksta_get_info_stub).await?;
        let (info, status) = wksta_get_info_response(syntax, &stub)?;
        if status != error::SUCCESS {
            return Err(Error::Status {
                operation: "NetrWkstaGetInfo",
                status,
            });
        }
        info.ok_or_else(|| Error::Protocol(String::from("NetrWkstaGetInfo returned nothing")))
    }

    /// `NetrWkstaUserEnum` at level 1: the users logged on, which needs administrative rights.
    pub async fn logged_on_users(&self) -> Result<Vec<LoggedOnUser>> {
        let mut users = Vec::new();
        let mut resume = Some(0);
        loop {
            let (syntax, stub) = self
                .call(OPNUM_WKSTA_USER_ENUM, |s| {
                    wksta_user_enum_stub(s, PREFERRED_LENGTH, resume)
                })
                .await?;
            let response = WkstaUserEnumResponse::from_stub(syntax, &stub)?;
            let progressed = !response.users.is_empty();
            users.extend(response.users);
            match response.error {
                error::SUCCESS => return Ok(users),
                error::MORE_DATA if progressed => resume = response.resume_handle,
                status => {
                    return Err(Error::Status {
                        operation: "NetrWkstaUserEnum",
                        status,
                    });
                }
            }
        }
    }
}
