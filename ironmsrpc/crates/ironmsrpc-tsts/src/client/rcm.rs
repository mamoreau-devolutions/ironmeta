//! The remote connection manager: the clients of the sessions, and the listeners.

use std::net::SocketAddr;

use ironmsrpc_ndr::{ContextHandle, NdrEnum, WideString};
use ironmsrpc_tokio::{Result, RpcClient, Transport};

use super::call;
use crate::cstruct::CStruct as _;
use crate::information::{ClientInformation, ProtocolStatus, ProtocolStatusEx, WdConfig, WinStationConfig};
use crate::listener::{
    CloseListenerRequest, IsListeningRequest, OpenListenerRequest, StartListenerRequest, StopListenerRequest,
};
use crate::rcm::{
    GetAllListenersRequest, GetClientDataRequest, GetConfigDataRequest, GetLastInputTimeRequest,
    GetProtocolStatusRequest, GetRemoteAddressRequest, GetSessionProtocolLastInputTimeRequest,
    GetUserCertificatesRequest, Listener, MAX_SESSION_DATA, QuerySessionDataRequest, SessionClient,
    protocol_status_type, session_data,
};
use crate::text::FileTime;

/// The certificates that the client of a session used, from `RpcGetUserCertificates`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserCertificates {
    pub count: u32,
    /// The certificates, in a form that the specification leaves open.
    pub data: Vec<u8>,
}

/// The clients of the sessions of a server, on a connection bound to [`RCM_PUBLIC`](crate::RCM_PUBLIC), and its
/// listeners, for which it is bound to [`RCM_LISTENER`](crate::RCM_LISTENER).
#[derive(Debug)]
pub struct RemoteConnectionClient<T: Transport> {
    rpc: RpcClient<T>,
}

impl<T: Transport> RemoteConnectionClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn client_data(&self, session_id: i32) -> Result<Vec<u8>> {
        let session_id = session_id.cast_unsigned();
        let response = call(&self.rpc, &GetClientDataRequest { session_id }).await?;
        Ok(response.buffer.unwrap_or_default())
    }

    /// `RpcGetClientData`: the client connected to a session, with the name of its computer. A disconnected
    /// session keeps those of its last client.
    pub async fn session_client(&self, session_id: i32) -> Result<SessionClient> {
        Ok(SessionClient::from_bytes(&self.client_data(session_id).await?)?)
    }

    /// `RpcGetClientData` too, with all that the server knows of the client. It may hold a password.
    pub async fn client_information(&self, session_id: i32) -> Result<ClientInformation> {
        Ok(ClientInformation::from_bytes(&self.client_data(session_id).await?)?)
    }

    /// `RpcGetConfigData`: the settings of the user and the listener of a session.
    pub async fn config_data(&self, session_id: i32) -> Result<WinStationConfig> {
        let session_id = session_id.cast_unsigned();
        let response = call(&self.rpc, &GetConfigDataRequest { session_id }).await?;
        Ok(WinStationConfig::from_config_data(
            &response.buffer.unwrap_or_default(),
        )?)
    }

    async fn status_data(&self, session_id: i32, info_type: u16) -> Result<Vec<u8>> {
        let request = GetProtocolStatusRequest {
            session_id: session_id.cast_unsigned(),
            info_type: NdrEnum(info_type),
        };
        Ok(call(&self.rpc, &request).await?.buffer.unwrap_or_default())
    }

    /// `RpcGetProtocolStatus`: the traffic of a session.
    pub async fn protocol_status(&self, session_id: i32) -> Result<ProtocolStatus> {
        let data = self.status_data(session_id, protocol_status_type::BASIC).await?;
        Ok(ProtocolStatus::from_bytes(&data)?)
    }

    /// `RpcGetProtocolStatus` with its two more counters.
    pub async fn protocol_status_ex(&self, session_id: i32) -> Result<ProtocolStatusEx> {
        let data = self.status_data(session_id, protocol_status_type::EXTENDED).await?;
        Ok(ProtocolStatusEx::from_bytes(&data)?)
    }

    /// `RpcGetLastInputTime`: when the user of a session last typed or moved the mouse, as a FILETIME.
    pub async fn last_input_time(&self, session_id: i32) -> Result<i64> {
        let session_id = session_id.cast_unsigned();
        let response = call(&self.rpc, &GetLastInputTimeRequest { session_id }).await?;
        Ok(response.last_input_time.0)
    }

    /// `RpcGetSessionProtocolLastInputTime`: the traffic of a session and its last input, in one call.
    pub async fn session_protocol_last_input_time(&self, session_id: i32) -> Result<(ProtocolStatus, FileTime)> {
        let request = GetSessionProtocolLastInputTimeRequest {
            session_id: session_id.cast_unsigned(),
            info_type: NdrEnum(protocol_status_type::BASIC),
        };
        let response = call(&self.rpc, &request).await?;
        let status = ProtocolStatus::from_bytes(&response.protocol_status.unwrap_or_default())?;
        Ok((status, response.last_input_time))
    }

    /// `RpcGetRemoteAddress`: the address from which the client of a session is connected, as the server sees it.
    ///
    /// For a session without a remote client, Windows fails to marshal an address of no family: that is
    /// [`Error::Fault`](ironmsrpc_tokio::Error::Fault) with `nca_s_fault_invalid_tag` (0x1C000006).
    pub async fn remote_address(&self, session_id: i32) -> Result<SocketAddr> {
        let session_id = session_id.cast_unsigned();
        let response = call(&self.rpc, &GetRemoteAddressRequest { session_id }).await?;
        Ok(response.address.0)
    }

    /// `RpcGetAllListeners`: the listeners that the caller may query.
    pub async fn listeners(&self) -> Result<Vec<Listener>> {
        let response = call(&self.rpc, &GetAllListenersRequest { level: 1 }).await?;
        let listeners = response.listeners.unwrap_or_default();
        Ok(listeners.into_iter().filter_map(|listener| listener.listener).collect())
    }

    /// `RpcGetUserCertificates`: the certificates with which the client of a session connected. Without any, Windows
    /// fails with 0x80090302.
    pub async fn user_certificates(&self, session_id: i32) -> Result<UserCertificates> {
        let session_id = session_id.cast_unsigned();
        let response = call(&self.rpc, &GetUserCertificatesRequest { session_id }).await?;
        Ok(UserCertificates {
            count: response.certificate_count,
            data: response.certificates.unwrap_or_default(),
        })
    }

    /// `RpcQuerySessionData`: one of the [`session_data`](crate::session_data) types, 8192 bytes at most. The input is
    /// the name of the channel for `VIRTUALDATA`. Windows Server 2025 answers for `WDCONFIG` and `DEVICEID` only: the
    /// others are 0x80004001 (not implemented).
    pub async fn query_session_data(&self, session_id: i32, data_type: u16, input: Option<&[u8]>) -> Result<Vec<u8>> {
        let request = QuerySessionDataRequest {
            session_id: session_id.cast_unsigned(),
            data_type: NdrEnum(data_type),
            input: input.map(<[u8]>::to_vec),
            data_size: MAX_SESSION_DATA,
        };
        Ok(call(&self.rpc, &request).await?.data.items)
    }

    /// `RpcQuerySessionData` for the protocol driver of a session.
    pub async fn wd_config(&self, session_id: i32) -> Result<WdConfig> {
        let data = self
            .query_session_data(session_id, session_data::WDCONFIG, None)
            .await?;
        Ok(WdConfig::from_bytes(&data)?)
    }

    /// `RpcOpenListener`: a handle to a listener, by its name; close it with
    /// [`close_listener`](Self::close_listener). An unknown name is the failure 0x80070490.
    pub async fn open_listener(&self, name: &str) -> Result<ContextHandle> {
        let name = WideString::from(name);
        Ok(call(&self.rpc, &OpenListenerRequest { name }).await?.handle)
    }

    /// `RpcCloseListener`.
    pub async fn close_listener(&self, listener: &ContextHandle) -> Result<()> {
        call(&self.rpc, &CloseListenerRequest { listener: *listener }).await?;
        Ok(())
    }

    /// `RpcStopListener`: takes no more connections.
    pub async fn stop_listener(&self, listener: &ContextHandle) -> Result<()> {
        call(&self.rpc, &StopListenerRequest { listener: *listener }).await?;
        Ok(())
    }

    /// `RpcStartListener`.
    pub async fn start_listener(&self, listener: &ContextHandle) -> Result<()> {
        call(&self.rpc, &StartListenerRequest { listener: *listener }).await?;
        Ok(())
    }

    /// `RpcIsListening`.
    pub async fn is_listening(&self, listener: &ContextHandle) -> Result<bool> {
        let response = call(&self.rpc, &IsListeningRequest { listener: *listener }).await?;
        Ok(response.value != 0)
    }
}
