//! The svcctl calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_tokio::{Error, Result, RpcClient, SessionKey, Transport, check_entries};

use crate::password::ServicePassword;
use crate::stubs::{
    ConfigInfo, EnumServiceStatus, EnumServicesStatusResponse, MAX_CONFIG_BUFFER, MAX_CONFIG2_BUFFER, MAX_ENUM_BUFFER,
    MAX_SECURITY_BUFFER, NewService, OPNUM_CHANGE_SERVICE_CONFIG_W, OPNUM_CHANGE_SERVICE_CONFIG2_W,
    OPNUM_CLOSE_SERVICE_HANDLE, OPNUM_CONTROL_SERVICE, OPNUM_CREATE_SERVICE_W, OPNUM_DELETE_SERVICE,
    OPNUM_ENUM_DEPENDENT_SERVICES_W, OPNUM_ENUM_SERVICES_STATUS_W, OPNUM_GET_SERVICE_DISPLAY_NAME_W,
    OPNUM_GET_SERVICE_KEY_NAME_W, OPNUM_OPEN_SC_MANAGER_W, OPNUM_OPEN_SERVICE_W, OPNUM_QUERY_SERVICE_CONFIG_W,
    OPNUM_QUERY_SERVICE_CONFIG2_W, OPNUM_QUERY_SERVICE_OBJECT_SECURITY, OPNUM_QUERY_SERVICE_STATUS,
    OPNUM_QUERY_SERVICE_STATUS_EX, OPNUM_SET_SERVICE_OBJECT_SECURITY, OPNUM_START_SERVICE_W, SVCCTL, ServiceConfig,
    ServiceConfigChange, ServiceStatus, ServiceStatusProcess, change_service_config_response,
    change_service_config_stub, change_service_config2_stub, config2_level, control_service_stub,
    create_service_response, create_service_stub, enum_dependent_services_response, enum_dependent_services_stub,
    enum_services_status_stub, error, error_response, get_service_name_response, get_service_name_stub,
    handle_response, handle_stub, open_sc_manager_stub, open_service_stub, parse_delayed_auto_start, parse_description,
    query_service_config_response, query_service_config_stub, query_service_config2_response,
    query_service_config2_stub, query_service_object_security_stub, query_service_status_ex_response,
    query_service_status_ex_stub, query_service_status_response, set_service_object_security_stub, start_service_stub,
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

    /// The password of a service for this connection. It is only sent sealed, also over a named pipe: the encryption
    /// that the protocol adds there is DES.
    fn encode_password(&self, password: Option<ServicePassword<'_>>) -> Result<Option<Vec<u8>>> {
        let Some(password) = password else {
            return Ok(None);
        };
        let (level, is_pipe) = {
            let association = self.rpc.association();
            let address = association.secondary_address();
            let is_pipe = address.get(..6).is_some_and(|a| a.eq_ignore_ascii_case(r"\PIPE\"));
            (association.auth_level(), is_pipe)
        };
        if level != AuthLevel::PKT_PRIVACY && !self.rpc.is_transport_encrypted() {
            return Err(Error::Protocol(
                "the password of a service is only sent with packet privacy or in an encrypted SMB session".into(),
            ));
        }
        let key = self.rpc.session_key().map(SessionKey::as_bytes);
        if is_pipe && key.is_none() {
            return Err(Error::Protocol(
                "the password of a service needs the session key of SMB over a named pipe".into(),
            ));
        }
        Ok(Some(password.encode(key)?))
    }

    /// `RCreateServiceW` (with `SC_MANAGER_CREATE_SERVICE` on the manager): the new service's handle. A password is
    /// only sent encrypted, as in [`change_config`](Self::change_config).
    pub async fn create_service(
        &self,
        sc_manager: &ContextHandle,
        service: &NewService<'_>,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        let password = self.encode_password(service.password)?;
        let (syntax, stub) = self
            .call(OPNUM_CREATE_SERVICE_W, |s| {
                create_service_stub(s, sc_manager, service, password.as_deref(), desired_access)
            })
            .await?;
        let (_, handle, status) = create_service_response(syntax, &stub)?;
        check("RCreateServiceW", status)?;
        Ok(handle)
    }

    /// `RChangeServiceConfigW` (with `SERVICE_CHANGE_CONFIG` access). A service that runs keeps its old configuration
    /// until it restarts, but for its display name. Windows does not check the password: a wrong one fails the start.
    ///
    /// A password is only sent with packet privacy, or over a named pipe that SMB encrypts; the call fails without sending
    /// anything otherwise. Windows refuses the authentication of RPC over the pipe, so the client has to ask for the
    /// encryption of SMB there (`EncryptionMode::Required`).
    pub async fn change_config(&self, service: &ContextHandle, change: &ServiceConfigChange<'_>) -> Result<()> {
        let password = self.encode_password(change.password)?;
        let (syntax, stub) = self
            .call(OPNUM_CHANGE_SERVICE_CONFIG_W, |s| {
                change_service_config_stub(s, service, change, password.as_deref())
            })
            .await?;
        let (_, status) = change_service_config_response(syntax, &stub)?;
        check("RChangeServiceConfigW", status)
    }

    /// `RChangeServiceConfig2W` (with `SERVICE_CHANGE_CONFIG` access), such as
    /// [`ConfigInfo::description`].
    pub async fn change_config2(&self, service: &ContextHandle, info: &ConfigInfo) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_CHANGE_SERVICE_CONFIG2_W, |s| {
                change_service_config2_stub(s, service, info)
            })
            .await?;
        check("RChangeServiceConfig2W", error_response(syntax, &stub)?)
    }

    /// `RDeleteService` (with `DELETE` access): the service goes once every handle to it is closed.
    pub async fn delete_service(&self, service: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_DELETE_SERVICE, |s| handle_stub(s, service)).await?;
        check("RDeleteService", error_response(syntax, &stub)?)
    }

    /// `RStartServiceW` (with `SERVICE_START` access).
    pub async fn start_service(&self, service: &ContextHandle, args: &[&str]) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_START_SERVICE_W, |s| start_service_stub(s, service, args))
            .await?;
        check("RStartServiceW", error_response(syntax, &stub)?)
    }

    /// `RControlService`: sends a [`control`](crate::control) (with the access it needs) and returns the
    /// service's status.
    pub async fn control_service(&self, service: &ContextHandle, control: u32) -> Result<ServiceStatus> {
        let (syntax, stub) = self
            .call(OPNUM_CONTROL_SERVICE, |s| control_service_stub(s, service, control))
            .await?;
        let (status, error) = query_service_status_response(syntax, &stub)?;
        check("RControlService", error)?;
        Ok(status)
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
            // A server that repeats a page would be asked for ever.
            let progressed =
                !response.services.is_empty() && response.resume_index.is_some() && response.resume_index != resume;
            services.extend(response.services);
            check_entries("REnumServicesStatusW", services.len())?;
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

    /// `RQueryServiceStatusEx`: the status and the service's process.
    pub async fn query_status_process(&self, service: &ContextHandle) -> Result<ServiceStatusProcess> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_SERVICE_STATUS_EX, |s| {
                query_service_status_ex_stub(s, service)
            })
            .await?;
        let (status, error) = query_service_status_ex_response(syntax, &stub)?;
        check("RQueryServiceStatusEx", error)?;
        status.ok_or_else(|| Error::Protocol(String::from("RQueryServiceStatusEx returned nothing")))
    }

    /// `RQueryServiceConfig2W`: the raw buffer of a [`config2_level`], grown to the size the server asks for.
    pub async fn query_config2(&self, service: &ContextHandle, level: u32) -> Result<Vec<u8>> {
        let mut size = 512;
        loop {
            let (syntax, stub) = self
                .call(OPNUM_QUERY_SERVICE_CONFIG2_W, |s| {
                    query_service_config2_stub(s, service, level, size)
                })
                .await?;
            let (buffer, needed, status) = query_service_config2_response(syntax, &stub)?;
            match status {
                error::INSUFFICIENT_BUFFER if needed > size && needed <= MAX_CONFIG2_BUFFER => size = needed,
                status => {
                    check("RQueryServiceConfig2W", status)?;
                    return Ok(buffer);
                }
            }
        }
    }

    /// The description of `service` (opened with `SERVICE_QUERY_CONFIG`), if it has one.
    pub async fn description(&self, service: &ContextHandle) -> Result<Option<String>> {
        let buffer = self.query_config2(service, config2_level::DESCRIPTION).await?;
        Ok(parse_description(&buffer)?)
    }

    /// Whether `service`, when automatic, starts delayed.
    pub async fn delayed_auto_start(&self, service: &ContextHandle) -> Result<bool> {
        let buffer = self
            .query_config2(service, config2_level::DELAYED_AUTO_START_INFO)
            .await?;
        Ok(parse_delayed_auto_start(&buffer)?)
    }

    /// `REnumDependentServicesW`: the services that depend on `service` (opened with
    /// `SERVICE_ENUMERATE_DEPENDENTS`), in a [`service_state`](crate::service_state).
    pub async fn dependent_services(
        &self,
        service: &ContextHandle,
        service_state: u32,
    ) -> Result<Vec<EnumServiceStatus>> {
        let mut buf_size = 4096;
        loop {
            let (syntax, stub) = self
                .call(OPNUM_ENUM_DEPENDENT_SERVICES_W, |s| {
                    enum_dependent_services_stub(s, service, service_state, buf_size)
                })
                .await?;
            let (services, needed, error) = enum_dependent_services_response(syntax, &stub)?;
            match error {
                error::MORE_DATA if needed > buf_size && needed <= MAX_ENUM_BUFFER => buf_size = needed,
                _ => {
                    check("REnumDependentServicesW", error)?;
                    return Ok(services);
                }
            }
        }
    }

    async fn translate(
        &self,
        operation: &'static str,
        opnum: u16,
        sc_manager: &ContextHandle,
        name: &str,
    ) -> Result<String> {
        let (syntax, stub) = self.call(opnum, |s| get_service_name_stub(s, sc_manager, name)).await?;
        let (name, error) = get_service_name_response(syntax, &stub)?;
        check(operation, error)?;
        Ok(name)
    }

    /// `RGetServiceDisplayNameW`: the display name of the service named `service_name`.
    pub async fn display_name(&self, sc_manager: &ContextHandle, service_name: &str) -> Result<String> {
        self.translate(
            "RGetServiceDisplayNameW",
            OPNUM_GET_SERVICE_DISPLAY_NAME_W,
            sc_manager,
            service_name,
        )
        .await
    }

    /// `RGetServiceKeyNameW`: the service name of the service displayed as `display_name`.
    pub async fn key_name(&self, sc_manager: &ContextHandle, display_name: &str) -> Result<String> {
        self.translate(
            "RGetServiceKeyNameW",
            OPNUM_GET_SERVICE_KEY_NAME_W,
            sc_manager,
            display_name,
        )
        .await
    }

    /// `RQueryServiceObjectSecurity` (with [`READ_CONTROL`](crate::access::READ_CONTROL)): the self-relative
    /// security descriptor of a service or of the service control manager, with the parts
    /// [`security_information`](crate::security_information) asks for.
    pub async fn object_security(&self, handle: &ContextHandle, security_information: u32) -> Result<Vec<u8>> {
        let mut size = 512;
        loop {
            let (syntax, stub) = self
                .call(OPNUM_QUERY_SERVICE_OBJECT_SECURITY, |s| {
                    query_service_object_security_stub(s, handle, security_information, size)
                })
                .await?;
            // The same shape as RQueryServiceConfig2W: the buffer, the size needed, the error.
            let (buffer, needed, status) = query_service_config2_response(syntax, &stub)?;
            match status {
                error::INSUFFICIENT_BUFFER if needed > size && needed <= MAX_SECURITY_BUFFER => size = needed,
                status => {
                    check("RQueryServiceObjectSecurity", status)?;
                    return Ok(buffer);
                }
            }
        }
    }

    /// `RSetServiceObjectSecurity` (with [`WRITE_DAC`](crate::access::WRITE_DAC) for the DACL,
    /// [`WRITE_OWNER`](crate::access::WRITE_OWNER) for the owner and group): replaces those parts of the
    /// service's security descriptor.
    pub async fn set_object_security(
        &self,
        service: &ContextHandle,
        security_information: u32,
        descriptor: &[u8],
    ) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_SET_SERVICE_OBJECT_SECURITY, |s| {
                set_service_object_security_stub(s, service, security_information, descriptor)
            })
            .await?;
        check("RSetServiceObjectSecurity", error_response(syntax, &stub)?)
    }
}
