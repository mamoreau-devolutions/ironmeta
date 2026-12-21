//! Endpoint resolution through the endpoint mapper.

use futures_util::io::{AsyncRead, AsyncWrite};
pub use ironmsrpc_connector::epm::{EPM, EPM_PORT};
use ironmsrpc_connector::epm::{EPT_S_NOT_REGISTERED, EptMapRequest, EptMapResponse, OPNUM_EPT_MAP};
use ironmsrpc_pdu::SyntaxId;

use crate::{AsyncRpcClient, Error, Result};

/// The TCP port of `interface`, through an endpoint mapper association.
///
/// Through Devolutions Gateway's `/jet/fwd/tcp`, the endpoint mapper (135) and the port it names each take a
/// connection, so an association token each.
pub async fn map_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut AsyncRpcClient<S>,
    interface: SyntaxId,
) -> Result<u16> {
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
