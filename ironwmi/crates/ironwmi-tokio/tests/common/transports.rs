//! A test server of either transport, and a client of it.

use std::sync::{Arc, Mutex};

use ironwmi_server::{Repository, ServerConfig, WinRmServer, WmiDcomServer};
use ironwmi_tokio::{AuthPackage, Credentials, DcomClient, WinRmConnector, WmiQueryClient, WmiTransport};

pub(crate) const TRANSPORTS: [WmiTransport; 2] = [WmiTransport::WinRm, WmiTransport::Dcom];

/// A server of one transport.
pub(crate) struct Server {
    _dcom: Option<WmiDcomServer>,
    _winrm: Option<WinRmServer>,
    pub(crate) repository: Arc<Mutex<Repository>>,
}

impl Server {
    /// With a client on another namespace than those that the tests use.
    pub(crate) async fn start(transport: WmiTransport, repository: Repository) -> (Self, WmiQueryClient) {
        let config = ServerConfig::with_user("alice", "s3cret!");
        let credentials = || Credentials::new("alice", "s3cret!").with_package(AuthPackage::Ntlm);
        let dcom_client = DcomClient::new("127.0.0.1", credentials());
        let connect = async |port, dcom| {
            let winrm = WinRmConnector::http(&format!("127.0.0.1:{port}"), credentials());
            let client = WmiQueryClient::connect(winrm, dcom, "root\\cimv2").await;
            client.expect("connect")
        };
        let (server, client) = match transport {
            WmiTransport::Dcom => {
                let server = WmiDcomServer::start(config, repository).await.expect("server");
                // Nothing listens there.
                let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                let port = listener.local_addr().expect("address").port();
                drop(listener);
                let client = connect(port, dcom_client.with_connector(server.connector())).await;
                let server = Self {
                    repository: server.repository(),
                    _dcom: Some(server),
                    _winrm: None,
                };
                (server, client)
            }
            WmiTransport::WinRm => {
                let server = WinRmServer::start(config, repository).await.expect("server");
                let client = connect(server.address().port(), dcom_client).await;
                let server = Self {
                    repository: server.repository(),
                    _dcom: None,
                    _winrm: Some(server),
                };
                (server, client)
            }
        };
        assert_eq!(client.transport(), transport);
        (server, client)
    }
}
