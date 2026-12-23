//! Queries over WinRM, or over DCOM when the server does not have it.

use std::collections::HashMap;

use ironmsrpc_tokio::dcom::DcomClient;
use ironwmi_connector::Login;
use ironwmi_pdu::hresult;

use crate::client::WmiClient;
use crate::error::{Error, Result};
use crate::object::Timeouts;
use crate::row::Row;
use crate::winrm::{WinRmClient, WinRmConnector};

/// What a [`WmiQueryClient`] goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmiTransport {
    WinRm,
    Dcom,
}

/// Runs queries over WinRM or, when the server does not have it, over DCOM. The rows are the same by both.
///
/// The transport is chosen once, by [`WmiQueryClient::connect`]. Each namespace has its connection over WinRM, and its login
/// over DCOM.
#[derive(Debug)]
pub struct WmiQueryClient {
    namespace: String,
    clients: Clients,
}

#[derive(Debug)]
enum Clients {
    WinRm {
        connector: Box<WinRmConnector>,
        clients: HashMap<String, WinRmClient>,
    },
    Dcom {
        dcom: DcomClient,
        timeouts: Timeouts,
        clients: HashMap<String, WmiClient>,
    },
}

impl WmiQueryClient {
    /// Connects over WinRM, then over DCOM if [`WmiQueryClient::is_unavailable`] says so. `namespace` is that of the queries
    /// that name none, such as `root\\cimv2`.
    pub async fn connect(winrm: WinRmConnector, dcom: DcomClient, namespace: &str) -> Result<Self> {
        Self::connect_if(winrm, dcom, namespace, Timeouts::default(), Self::is_unavailable).await
    }

    /// [`WmiQueryClient::connect`] with the time limits of DCOM, and with `is_unavailable` to say whether a failure over WinRM
    /// means to try DCOM. When DCOM fails too, only its error is returned: `is_unavailable` is where to see that of WinRM.
    pub async fn connect_if(
        winrm: WinRmConnector,
        dcom: DcomClient,
        namespace: &str,
        timeouts: Timeouts,
        is_unavailable: impl FnOnce(&Error) -> bool,
    ) -> Result<Self> {
        let namespace = namespace.replace('/', "\\");
        let clients = match Box::pin(winrm.clone().connect(&namespace)).await {
            Ok(client) => Clients::WinRm {
                connector: Box::new(winrm),
                clients: HashMap::from([(key(&namespace), client)]),
            },
            Err(error) if is_unavailable(&error) => {
                tracing::debug!(%error, "no WinRM, using DCOM");
                let login = Login::new(&namespace);
                let client = WmiClient::connect_with_timeouts(dcom.clone(), login, timeouts).await?;
                Clients::Dcom {
                    dcom,
                    timeouts,
                    clients: HashMap::from([(key(&namespace), client)]),
                }
            }
            Err(error) => return Err(error),
        };
        Ok(Self { namespace, clients })
    }

    /// Whether the server has no WinRM: it cannot be reached there, drops the connection, does not offer the authentication,
    /// or something else answers. A refused password or certificate is not: another try could lock the account, or hide an
    /// attack.
    pub fn is_unavailable(error: &Error) -> bool {
        const UNSUPPORTED_FUNCTION: u32 = 0x8009_0302;
        const HTTP_UNAUTHORIZED: u32 = 0x8019_0191;
        const HTTP_FORBIDDEN: u32 = 0x8019_0193;

        matches!(error, Error::Io(_) | Error::Timeout(_) | Error::Http(_))
            && match error.hresult() {
                HTTP_UNAUTHORIZED | HTTP_FORBIDDEN => false,
                hresult::SERVER_UNAVAILABLE
                | hresult::CALL_FAILED
                | hresult::TIMEOUT
                | hresult::INVALID_DATA
                | UNSUPPORTED_FUNCTION => true,
                code => code >> 16 == 0x8019,
            }
    }

    /// The transport that the server has: the same for all queries.
    pub fn transport(&self) -> WmiTransport {
        match self.clients {
            Clients::WinRm { .. } => WmiTransport::WinRm,
            Clients::Dcom { .. } => WmiTransport::Dcom,
        }
    }

    /// The objects that a WQL query gives.
    pub async fn query(&mut self, wql: &str) -> Result<Vec<Row>> {
        let namespace = self.namespace.clone();
        self.query_in(&namespace, wql).await
    }

    /// The objects that a WQL query gives in another namespace, such as `root\\microsoftdns`.
    pub async fn query_in(&mut self, namespace: &str, wql: &str) -> Result<Vec<Row>> {
        let namespace = namespace.replace('/', "\\");
        let key = key(&namespace);
        match &mut self.clients {
            Clients::WinRm { connector, clients } => {
                if !clients.contains_key(&key) {
                    let client = Box::pin(connector.as_ref().clone().connect(&namespace)).await?;
                    clients.insert(key.clone(), client);
                }
                match clients.get_mut(&key) {
                    Some(client) => client.query_rows(wql).await,
                    None => unreachable!("connected above"),
                }
            }
            Clients::Dcom {
                dcom,
                timeouts,
                clients,
            } => {
                if !clients.contains_key(&key) {
                    let login = Login::new(&namespace);
                    let client = WmiClient::connect_with_timeouts(dcom.clone(), login, *timeouts).await?;
                    clients.insert(key.clone(), client);
                }
                match clients.get(&key) {
                    Some(client) => client.query_rows(wql).await,
                    None => unreachable!("connected above"),
                }
            }
        }
    }

    /// Ends the connections.
    pub async fn close(self) -> Result<()> {
        match self.clients {
            Clients::WinRm { clients, .. } => {
                for client in clients.into_values() {
                    client.close().await?;
                }
            }
            Clients::Dcom { clients, .. } => {
                for client in clients.into_values() {
                    client.close().await?;
                }
            }
        }
        Ok(())
    }
}

fn key(namespace: &str) -> String {
    namespace.to_ascii_lowercase()
}
