//! The read-only svcctl calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    EnumServiceStatus, EnumServicesStatusResponse, MAX_CONFIG_BUFFER, MAX_ENUM_BUFFER, OPNUM_CLOSE_SERVICE_HANDLE,
    OPNUM_ENUM_SERVICES_STATUS_W, OPNUM_OPEN_SC_MANAGER_W, OPNUM_OPEN_SERVICE_W, OPNUM_QUERY_SERVICE_CONFIG_W,
    OPNUM_QUERY_SERVICE_STATUS, SVCCTL, ServiceConfig, ServiceStatus, enum_services_status_stub, error,
    handle_response, handle_stub, open_sc_manager_stub, open_service_stub, query_service_config_response,
    query_service_config_stub, query_service_status_response,
};

/// A service control manager client on a connection bound to [`SVCCTL`].
#[derive(Debug)]
pub struct ScmClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == error::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> ScmClient<T> {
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
        stub: impl FnOnce(ironmsrpc_ndr::NdrSyntax) -> ironmsrpc_core::EncodeResult<Vec<u8>>,
    ) -> Result<(ironmsrpc_ndr::NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&SVCCTL)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&SVCCTL, opnum, None, &stub).await?))
    }

    /// `ROpenSCManagerW` on the active database.
    pub async fn open_sc_manager(&self, desired_access: u32) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_OPEN_SC_MANAGER_W, |s| {
                open_sc_manager_stub(s, None, desired_access)
            })
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("ROpenSCManagerW", status)?;
        Ok(handle)
    }

    /// `ROpenServiceW`.
    pub async fn open_service(
        &self,
        sc_manager: &ContextHandle,
        name: &str,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_OPEN_SERVICE_W, |s| {
                open_service_stub(s, sc_manager, name, desired_access)
            })
            .await?;
        let (handle, status) = handle_response(syntax, &stub)?;
        check("ROpenServiceW", status)?;
        Ok(handle)
    }

    /// `RCloseServiceHandle`.
    pub async fn close(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_CLOSE_SERVICE_HANDLE, |s| handle_stub(s, handle))
            .await?;
        let (_, status) = handle_response(syntax, &stub)?;
        check("RCloseServiceHandle", status)
    }

    /// `RQueryServiceStatus`.
    pub async fn query_status(&self, service: &ContextHandle) -> Result<ServiceStatus> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_SERVICE_STATUS, |s| handle_stub(s, service))
            .await?;
        let (status, error) = query_service_status_response(syntax, &stub)?;
        check("RQueryServiceStatus", error)?;
        Ok(status)
    }

    /// `RQueryServiceConfigW`.
    pub async fn query_config(&self, service: &ContextHandle) -> Result<ServiceConfig> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_SERVICE_CONFIG_W, |s| {
                query_service_config_stub(s, service, MAX_CONFIG_BUFFER)
            })
            .await?;
        let (config, _, status) = query_service_config_response(syntax, &stub)?;
        check("RQueryServiceConfigW", status)?;
        Ok(config)
    }

    /// `REnumServicesStatusW`, following the resume index until every service is listed.
    pub async fn enum_services(
        &self,
        sc_manager: &ContextHandle,
        service_type: u32,
        service_state: u32,
    ) -> Result<Vec<EnumServiceStatus>> {
        let mut services = Vec::new();
        let mut resume = Some(0);
        loop {
            let (syntax, stub) = self
                .call(OPNUM_ENUM_SERVICES_STATUS_W, |s| {
                    enum_services_status_stub(s, sc_manager, service_type, service_state, MAX_ENUM_BUFFER, resume)
                })
                .await?;
            let response = EnumServicesStatusResponse::from_stub(syntax, &stub)?;
            let progressed = !response.services.is_empty();
            services.extend(response.services);
            match response.error {
                error::SUCCESS => return Ok(services),
                error::MORE_DATA if progressed => resume = response.resume_index,
                status => {
                    return Err(Error::Status {
                        operation: "REnumServicesStatusW",
                        status,
                    });
                }
            }
        }
    }
}
