//! The read-only wkssvc calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport, check_entries};

use crate::stubs::{
    LoggedOnUser, OPNUM_ENUMERATE_COMPUTER_NAMES, OPNUM_GET_JOIN_INFORMATION, OPNUM_WKSTA_GET_INFO,
    OPNUM_WKSTA_TRANSPORT_ENUM, OPNUM_WKSTA_USER_ENUM, WKSSVC, WkstaInfo100, WkstaTransportInfo0,
    WkstaUserEnumResponse, enumerate_computer_names_response, enumerate_computer_names_stub, error,
    get_join_information_response, get_join_information_stub, wksta_get_info_response, wksta_get_info_stub,
    wksta_transport_enum_response, wksta_transport_enum_stub, wksta_user_enum_stub,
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
            check_entries("NetrWkstaUserEnum", users.len())?;
            match response.error {
                error::SUCCESS => return Ok(users),
                error::MORE_DATA if progressed && moves_on(resume, response.resume_handle) => {
                    resume = response.resume_handle;
                }
                status => {
                    return Err(Error::Status {
                        operation: "NetrWkstaUserEnum",
                        status,
                    });
                }
            }
        }
    }

    /// `NetrGetJoinInformation`: the name of the domain (NetBIOS) or workgroup the machine is joined to, and
    /// the [`join_status`](crate::join_status).
    pub async fn join_information(&self) -> Result<(Option<String>, u16)> {
        let (syntax, stub) = self.call(OPNUM_GET_JOIN_INFORMATION, get_join_information_stub).await?;
        let (name, status, error) = get_join_information_response(syntax, &stub)?;
        if error != error::SUCCESS {
            return Err(Error::Status {
                operation: "NetrGetJoinInformation",
                status: error,
            });
        }
        Ok((name, status))
    }

    /// `NetrWkstaTransportEnum` at level 0: the transports the SMB client is bound to.
    pub async fn transports(&self) -> Result<Vec<WkstaTransportInfo0>> {
        let mut transports = Vec::new();
        let mut resume = Some(0);
        loop {
            let (syntax, stub) = self
                .call(OPNUM_WKSTA_TRANSPORT_ENUM, |s| {
                    wksta_transport_enum_stub(s, PREFERRED_LENGTH, resume)
                })
                .await?;
            let (page, next, status) = wksta_transport_enum_response(syntax, &stub)?;
            let progressed = !page.is_empty();
            transports.extend(page);
            check_entries("NetrWkstaTransportEnum", transports.len())?;
            match status {
                error::SUCCESS => return Ok(transports),
                error::MORE_DATA if progressed && moves_on(resume, next) => resume = next,
                status => {
                    return Err(Error::Status {
                        operation: "NetrWkstaTransportEnum",
                        status,
                    });
                }
            }
        }
    }

    /// `NetrEnumerateComputerNames` (administrators only): the machine's primary, alternate or all
    /// ([`computer_name_type`](crate::computer_name_type)) DNS names.
    pub async fn computer_names(&self, name_type: u16) -> Result<Vec<String>> {
        let (syntax, stub) = self
            .call(OPNUM_ENUMERATE_COMPUTER_NAMES, |s| {
                enumerate_computer_names_stub(s, name_type)
            })
            .await?;
        let (names, status) = enumerate_computer_names_response(syntax, &stub)?;
        if status != error::SUCCESS {
            return Err(Error::Status {
                operation: "NetrEnumerateComputerNames",
                status,
            });
        }
        Ok(names)
    }
}

/// Whether an enumeration goes on from `next`: without a new resume handle, the server would send the same page for
/// ever.
fn moves_on(resume: Option<u32>, next: Option<u32>) -> bool {
    next.is_some() && next != resume
}
