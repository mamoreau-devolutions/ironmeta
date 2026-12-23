//! The IP addresses of the sessions.

use ironmsrpc_tokio::{Result, RpcClient, Transport};

use super::call;
use crate::vip::{ADDRESS_FAMILY_INET, GetSessionIpRequest, SessionIp};

/// The IP addresses that the sessions have of their own, on a connection bound to
/// [`TSVIP_PUBLIC`](crate::TSVIP_PUBLIC).
#[derive(Debug)]
pub struct VirtualIpClient<T: Transport> {
    rpc: RpcClient<T>,
}

impl<T: Transport> VirtualIpClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// `RpcGetSessionIP`: the IPv4 address of a session, on a server with IP virtualization. Without it,
    /// the server has no such pipe.
    pub async fn session_ip(&self, session_id: i32) -> Result<SessionIp> {
        let request = GetSessionIpRequest {
            family: ADDRESS_FAMILY_INET,
            session_id: session_id.cast_unsigned(),
        };
        Ok(call(&self.rpc, &request).await?.session)
    }
}
