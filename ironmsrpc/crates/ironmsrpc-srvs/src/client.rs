//! The srvsvc calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    ConnectionInfo1, EnumResponse, FileInfo3, OPNUM_CONNECTION_ENUM, OPNUM_FILE_CLOSE, OPNUM_FILE_ENUM,
    OPNUM_REMOTE_TOD, OPNUM_SERVER_GET_INFO, OPNUM_SESSION_DEL, OPNUM_SESSION_ENUM, OPNUM_SHARE_ADD, OPNUM_SHARE_DEL,
    OPNUM_SHARE_ENUM, OPNUM_SHARE_GET_INFO, OPNUM_SHARE_SET_INFO, SRVSVC, ServerInfo101, Session, Share,
    ShareEnumResponse, TimeOfDay, connection_enum_response, connection_enum_stub, error, error_response,
    file_close_stub, file_enum_response, file_enum_stub, remote_tod_response, remote_tod_stub,
    server_get_info_response, server_get_info_stub, session_del_stub, session_enum_response, session_enum_stub,
    share_add_response, share_add_stub, share_del_stub, share_enum_stub, share_get_info_response, share_get_info_stub,
    share_set_remark_stub,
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
                error::MORE_DATA if progressed && moves_on(resume, response.resume_handle) => {
                    resume = response.resume_handle;
                }
                status => {
                    return Err(Error::Status {
                        operation: "NetrShareEnum",
                        status,
                    });
                }
            }
        }
    }

    /// Runs an enumeration, following its resume handle until every entry is listed.
    async fn enumerate<E>(
        &self,
        operation: &'static str,
        opnum: u16,
        stub: impl Fn(NdrSyntax, Option<u32>) -> EncodeResult<Vec<u8>>,
        response: impl Fn(NdrSyntax, &[u8]) -> ironmsrpc_core::DecodeResult<EnumResponse<E>>,
    ) -> Result<Vec<E>> {
        let mut entries = Vec::new();
        let mut resume = Some(0);
        loop {
            let (syntax, bytes) = self.call(opnum, |s| stub(s, resume)).await?;
            let page = response(syntax, &bytes)?;
            let progressed = !page.entries.is_empty();
            entries.extend(page.entries);
            match page.error {
                error::SUCCESS => return Ok(entries),
                error::MORE_DATA if progressed && moves_on(resume, page.resume_handle) => resume = page.resume_handle,
                status => return Err(Error::Status { operation, status }),
            }
        }
    }

    /// `NetrSessionEnum` at `level` 10 (client, user, times) or 502 (also open files, client type and
    /// transport): every SMB session, or those of the `client` (`\\name`) or `user` given. Windows lets only
    /// administrators enumerate sessions.
    pub async fn enum_sessions(&self, client: Option<&str>, user: Option<&str>, level: u32) -> Result<Vec<Session>> {
        self.enumerate(
            "NetrSessionEnum",
            OPNUM_SESSION_ENUM,
            |s, resume| session_enum_stub(s, client, user, level, PREFERRED_LENGTH, resume),
            session_enum_response,
        )
        .await
    }

    /// `NetrFileEnum` at level 3: the files, devices and pipes open on the server, under `base_path` (a local
    /// path prefix) and of `user` when given. Windows lets only administrators enumerate them.
    pub async fn enum_files(&self, base_path: Option<&str>, user: Option<&str>) -> Result<Vec<FileInfo3>> {
        self.enumerate(
            "NetrFileEnum",
            OPNUM_FILE_ENUM,
            |s, resume| file_enum_stub(s, base_path, user, PREFERRED_LENGTH, resume),
            file_enum_response,
        )
        .await
    }

    /// `NetrFileClose`: closes the file [`FileInfo3::id`]. Its client is not told, and may lose what it has not
    /// written.
    pub async fn close_file(&self, id: u32) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_FILE_CLOSE, |s| file_close_stub(s, id)).await?;
        check("NetrFileClose", error_response(syntax, &stub)?)
    }

    /// `NetrSessionDel`: ends the SMB sessions of a client (its name or address) and of a user, which may include the
    /// session of this connection. At least one is needed: the call fails without sending anything otherwise.
    pub async fn close_sessions(&self, client: Option<&str>, user: Option<&str>) -> Result<()> {
        let client = client.filter(|c| !c.is_empty());
        let user = user.filter(|u| !u.is_empty());
        if client.is_none() && user.is_none() {
            return Err(Error::Protocol("a client or a user is needed to close sessions".into()));
        }
        let client = client.map(|c| format!(r"\\{}", c.trim_start_matches('\\')));
        let (syntax, stub) = self
            .call(OPNUM_SESSION_DEL, |s| session_del_stub(s, client.as_deref(), user))
            .await?;
        check("NetrSessionDel", error_response(syntax, &stub)?)
    }

    /// `NetrConnectionEnum` at level 1: the tree connections to the share `qualifier` (each with its client
    /// in `netname`), or those of the client `\\computer` (each with its share).
    pub async fn enum_connections(&self, qualifier: &str) -> Result<Vec<ConnectionInfo1>> {
        self.enumerate(
            "NetrConnectionEnum",
            OPNUM_CONNECTION_ENUM,
            |s, resume| connection_enum_stub(s, qualifier, PREFERRED_LENGTH, resume),
            connection_enum_response,
        )
        .await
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

    /// `NetrShareAdd` at level 2: shares the local directory `path` (which must exist) as `name`, for
    /// administrators.
    pub async fn add_share(&self, name: &str, path: &str, remark: &str) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_SHARE_ADD, |s| share_add_stub(s, name, path, remark))
            .await?;
        let (_, status) = share_add_response(syntax, &stub)?;
        check("NetrShareAdd", status)
    }

    /// `NetrShareSetInfo` at level 1004: changes a share's remark.
    pub async fn set_share_remark(&self, name: &str, remark: &str) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_SHARE_SET_INFO, |s| share_set_remark_stub(s, name, remark))
            .await?;
        // The response is `ParmErr` then the status, as for `NetrShareAdd`.
        let (_, status) = share_add_response(syntax, &stub)?;
        check("NetrShareSetInfo", status)
    }

    /// `NetrShareDel`: stops sharing `name` (its directory stays).
    pub async fn delete_share(&self, name: &str) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_SHARE_DEL, |s| share_del_stub(s, name)).await?;
        check("NetrShareDel", error_response(syntax, &stub)?)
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

/// Whether an enumeration goes on from `next`: without a new resume handle, the server would send the same page for
/// ever.
fn moves_on(resume: Option<u32>, next: Option<u32>) -> bool {
    next.is_some() && next != resume
}
