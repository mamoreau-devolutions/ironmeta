//! Endpoint resolution through the endpoint mapper (TCP port 135).

pub use ironmsrpc_connector::epm::{EPM, EPM_PORT};
use ironmsrpc_connector::epm::{EPT_S_NOT_REGISTERED, EptMapRequest, EptMapResponse, OPNUM_EPT_MAP};
use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_pdu::SyntaxId;

use crate::client::RpcClient;
use crate::transport::TcpTransport;
use crate::{Error, Result};

/// The TCP port of `interface` on `host`, from an unauthenticated `ept_map`.
pub async fn map_tcp(host: &str, interface: SyntaxId) -> Result<u16> {
    let binder = Binder::new(BindConfig::new(vec![EPM]))?;
    let mut client = RpcClient::connect_tcp(host, EPM_PORT, binder).await?;
    map_tcp_with(&mut client, interface).await
}

/// The TCP port of `interface`, through an endpoint mapper association.
pub async fn map_tcp_with<T: crate::Transport>(client: &mut RpcClient<T>, interface: SyntaxId) -> Result<u16> {
    let syntax = client.context(&EPM)?.syntax;
    let stub = EptMapRequest::tcp(interface).to_stub(syntax)?;
    let response = client.call(&EPM, OPNUM_EPT_MAP, None, &stub).await?;
    let response = EptMapResponse::from_stub(syntax, &response)?;
    match response.status {
        0 => {}
        EPT_S_NOT_REGISTERED => return Err(Error::EndpointNotFound),
        status => {
            return Err(Error::Status {
                operation: "ept_map",
                status,
            });
        }
    }
    response
        .towers
        .iter()
        .filter(|tower| tower.interface().is_none_or(|i| i.uuid == interface.uuid))
        .find_map(|tower| tower.tcp_port().filter(|&port| port != 0))
        .ok_or(Error::EndpointNotFound)
}

/// Resolves the port of the binder's interface, then connects and binds.
pub async fn connect_tcp_mapped(host: &str, interface: SyntaxId, binder: Binder) -> Result<RpcClient<TcpTransport>> {
    let port = map_tcp(host, interface).await?;
    RpcClient::connect_tcp(host, port, binder).await
}
