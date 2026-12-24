//! The calls on an `ironmsrpc-tokio` connection.

mod lsm;
mod rcm;
mod server_sessions;
mod sessenv;
mod vip;
mod winstation;

use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

pub use self::lsm::{LoggedOnCount, SessionDetails, SessionFilter, SessionUser, TerminalServicesClient};
pub use self::rcm::{RemoteConnectionClient, UserCertificates};
pub use self::server_sessions::{
    Processes, ServerSession, ServerSessions, SessionFailure, SessionProcess, server_sessions,
};
pub use self::sessenv::{SessionEnvironmentClient, ShadowError, ShadowRefusal};
pub use self::vip::VirtualIpClient;
pub use self::winstation::WinStationClient;
use crate::message::{Message as _, Request, Response as _};

/// Calls a method. The response may be that of a failure.
async fn exchange<T: Transport, Q: Request>(rpc: &RpcClient<T>, request: &Q) -> Result<Q::Response> {
    let syntax = rpc.context(&Q::INTERFACE)?.syntax;
    let stub = request.encode(syntax)?;
    let stub = rpc.call(&Q::INTERFACE, Q::OPNUM, None, &stub).await?;
    Ok(Q::Response::decode(syntax, &stub)?)
}

/// The error of a response that is a failure.
fn check<Q: Request>(response: Q::Response) -> Result<Q::Response> {
    match response.failure() {
        None => Ok(response),
        // `Error::Status` would tell of a failure with the status of a success.
        Some(0) => Err(Error::Protocol(format!("{} is not supported by the server", Q::NAME))),
        Some(status) => Err(Error::Status {
            operation: Q::NAME,
            status,
        }),
    }
}

async fn call<T: Transport, Q: Request>(rpc: &RpcClient<T>, request: &Q) -> Result<Q::Response> {
    check::<Q>(exchange(rpc, request).await?)
}
