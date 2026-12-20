//! The read-only samr calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax, RpcSid};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    Entry, EnumerationResponse, OPNUM_CLOSE_HANDLE, OPNUM_CONNECT, OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER,
    OPNUM_ENUMERATE_USERS_IN_DOMAIN, OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER, OPNUM_OPEN_DOMAIN, SAMR, connect_stub,
    enumerate_domains_stub, enumerate_users_stub, handle_response, handle_stub, lookup_domain_response,
    lookup_domain_stub, open_domain_stub, status,
};

/// How much an enumeration call asks for at once.
const PREFERRED_LENGTH: u32 = 0x1_0000;

/// A SAM client on a connection bound to [`SAMR`].
#[derive(Debug)]
pub struct SamClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == status::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> SamClient<T> {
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
        let syntax = self.rpc.context(&SAMR)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&SAMR, opnum, None, &stub).await?))
    }

    /// `SamrConnect`.
    pub async fn connect(&self, desired_access: u32) -> Result<ContextHandle> {
        let (syntax, stub) = self.call(OPNUM_CONNECT, |s| connect_stub(s, desired_access)).await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("SamrConnect", status)?;
        Ok(handle)
    }

    /// `SamrCloseHandle`.
    pub async fn close(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_CLOSE_HANDLE, |s| handle_stub(s, handle)).await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("SamrCloseHandle", status)
    }

    async fn enumerate(
        &self,
        operation: &'static str,
        opnum: u16,
        stub: impl Fn(NdrSyntax, u32) -> EncodeResult<Vec<u8>>,
    ) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        let mut context = 0;
        loop {
            let (syntax, response) = self.call(opnum, |s| stub(s, context)).await?;
            let response = EnumerationResponse::from_stub(syntax, &response)?;
            let progressed = !response.entries.is_empty();
            entries.extend(response.entries);
            match response.status {
                status::SUCCESS => return Ok(entries),
                status::MORE_ENTRIES if progressed => context = response.context,
                status => return Err(Error::Status { operation, status }),
            }
        }
    }

    /// `SamrEnumerateDomainsInSamServer`: the domain names (the account domain and `Builtin`).
    pub async fn enumerate_domains(&self, server: &ContextHandle) -> Result<Vec<String>> {
        let entries = self
            .enumerate(
                "SamrEnumerateDomainsInSamServer",
                OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER,
                |s, c| enumerate_domains_stub(s, server, c, PREFERRED_LENGTH),
            )
            .await?;
        Ok(entries.into_iter().map(|e| e.name).collect())
    }

    /// `SamrLookupDomainInSamServer`: the SID of a domain.
    pub async fn lookup_domain(&self, server: &ContextHandle, name: &str) -> Result<RpcSid> {
        let (syntax, stub) = self
            .call(OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER, |s| {
                lookup_domain_stub(s, server, name)
            })
            .await?;
        let (sid, status) = lookup_domain_response(syntax, &stub)?;
        check("SamrLookupDomainInSamServer", status)?;
        sid.ok_or_else(|| Error::Protocol(String::from("SamrLookupDomainInSamServer returned no SID")))
    }

    /// `SamrOpenDomain`.
    pub async fn open_domain(
        &self,
        server: &ContextHandle,
        domain: &RpcSid,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_OPEN_DOMAIN, |s| {
                open_domain_stub(s, server, desired_access, domain)
            })
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("SamrOpenDomain", status)?;
        Ok(handle)
    }

    /// `SamrEnumerateUsersInDomain`: RIDs and names of the user accounts matching `user_account_control`.
    pub async fn enumerate_users(&self, domain: &ContextHandle, user_account_control: u32) -> Result<Vec<Entry>> {
        self.enumerate("SamrEnumerateUsersInDomain", OPNUM_ENUMERATE_USERS_IN_DOMAIN, |s, c| {
            enumerate_users_stub(s, domain, c, user_account_control, PREFERRED_LENGTH)
        })
        .await
    }
}
