//! Named pipes (`ncacn_np`, [MS-RPCE] 2.1.1.2): RPC over a pipe of the SMB share `IPC$`, through ironsmb-async
//! (feature `smb`). The SMB connection runs over any stream, such as a gateway's WebSocket to port 445.
//!
//! ```text
//! let (smb, driver) = Client::connect_local(stream, "server", ClientConfig::default()).await?; // spawn `driver`
//! let ipc = np::connect_ipc(&smb, &credentials, None).await?;
//! let rpc = np::bind_pipe(&ipc, "lsarpc", binder, None).await?;
//! ```
//!
//! The SMB session authenticates the client, so an RPC association over a pipe may bind without its own
//! security; Windows then sees the SMB session's user.
//!
//! [MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/

use ironmsrpc_connector::sspi::{self, NetworkRequest};
use ironmsrpc_connector::{AsyncNetworkClient, AuthPackage, Binder, Credentials, LocalBoxFuture, SspiBackend};
pub use ironsmb_async as smb;
use ironsmb_async::{Client, Pipe, Tree};

use crate::{AsyncRpcClient, Result};

/// The share of the named pipes.
pub const IPC_SHARE: &str = "IPC$";

/// An [`AsyncNetworkClient`] of this crate as ironsmb's, for Kerberos on the SMB session (through a KDC proxy in a
/// browser).
pub struct SmbNetwork<'a>(pub &'a dyn AsyncNetworkClient);

impl ironsmb_async::AsyncNetworkClient for SmbNetwork<'_> {
    fn send<'a>(&'a self, request: &'a NetworkRequest) -> LocalBoxFuture<'a, sspi::Result<Vec<u8>>> {
        self.0.send(request)
    }
}

/// The SMB credentials of the same user, with the same security package and library.
///
/// The SMB session has its own login: this gives it the choice of [`Credentials::backend`], and fails when the library cannot
/// do what the credentials ask for.
pub fn smb_credentials(credentials: &Credentials) -> Result<ironsmb_async::Credentials> {
    let mut smb = ironsmb_async::Credentials::new(credentials.username.clone(), credentials.password.clone());
    smb.backend = match credentials.checked_backend()? {
        SspiBackend::System => ironsmb_async::connector::SspiBackend::System,
        _ => ironsmb_async::connector::SspiBackend::Portable,
    };
    smb.domain.clone_from(&credentials.domain);
    smb.kdc_url.clone_from(&credentials.kdc_url);
    smb.package = match credentials.package {
        AuthPackage::Ntlm => ironsmb_async::connector::SspiPackage::Ntlm,
        AuthPackage::Kerberos => ironsmb_async::connector::SspiPackage::Kerberos,
        AuthPackage::Negotiate => ironsmb_async::connector::SspiPackage::Negotiate,
    };
    Ok(match &credentials.logon {
        Some(logon) if credentials.is_current_user() => logon
            .run(|| smb.with_current_logon())?
            .map_err(ironsmb_async::Error::from)?,
        _ => smb,
    })
}

/// Authenticates an SMB session on `client` and connects to `IPC$`.
pub async fn connect_ipc(
    client: &Client,
    credentials: &Credentials,
    network: Option<&dyn AsyncNetworkClient>,
) -> Result<Tree> {
    let credentials = smb_credentials(credentials)?;
    let session = match network {
        Some(network) => client.authenticate(&credentials, &SmbNetwork(network)).await?,
        None => client.authenticate(&credentials, &ironsmb_async::NoNetwork).await?,
    };
    Ok(session.tree_connect(IPC_SHARE).await?)
}

/// Opens the pipe `name` (such as `lsarpc` or `srvsvc`) on `ipc` and binds an association over it.
pub async fn bind_pipe(
    ipc: &Tree,
    name: &str,
    binder: Binder,
    network: Option<&dyn AsyncNetworkClient>,
) -> Result<AsyncRpcClient<Pipe>> {
    let pipe = ipc.open_pipe(name).await?;
    AsyncRpcClient::bind(pipe, binder, network).await
}
