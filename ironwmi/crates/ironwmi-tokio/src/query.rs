//! Queries over WinRM, or over DCOM when the server does not have it.

use std::collections::HashMap;

use ironmsrpc_tokio::dcom::DcomClient;
use ironwmi_connector::Login;
use ironwmi_pdu::{WbemContext, hresult};
use ironwmi_wmio::{AssociationQuery, CimValue, PathParts};

use crate::access::InNamespace;
use crate::client::WmiClient;
use crate::error::{Error, Result};
use crate::object::Timeouts;
use crate::row::Row;
use crate::scope::{Contextual, WithContext};
use crate::winrm::{WinRmClient, WinRmConnector};

/// What a [`WmiQueryClient`] goes through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmiTransport {
    WinRm,
    Dcom,
}

/// Queries, method calls and changes over WinRM or, when the server does not have it, over DCOM. The rows are the same by both.
///
/// The transport is chosen once, by [`WmiQueryClient::connect`]. Each namespace has its connection over WinRM, and its login
/// over DCOM.
#[derive(Debug)]
pub struct WmiQueryClient {
    namespace: String,
    context: Option<WbemContext>,
    clients: Clients,
}

/// The client of a call, with its context.
pub(crate) enum Client<'a> {
    WinRm(WithContext<'a, WinRmClient>),
    Dcom(WithContext<'a, WmiClient>),
}

#[derive(Debug)]
enum Clients {
    WinRm {
        connector: Box<WinRmConnector>,
        clients: HashMap<String, WinRmClient>,
    },
    Dcom {
        dcom: DcomClient,
        /// That of each namespace, but for its name.
        login: Login,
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
        Self::connect_with(winrm, dcom, Login::new(namespace), timeouts, is_unavailable).await
    }

    /// [`WmiQueryClient::connect_if`] with the login over DCOM: its namespace is that of the queries that name none, over WinRM
    /// too. The language over WinRM is that of [`WinRmConnector::with_locale`].
    pub async fn connect_with(
        winrm: WinRmConnector,
        dcom: DcomClient,
        mut login: Login,
        timeouts: Timeouts,
        is_unavailable: impl FnOnce(&Error) -> bool,
    ) -> Result<Self> {
        let namespace = login.namespace.replace('/', "\\");
        login.namespace.clone_from(&namespace);
        let clients = match Box::pin(winrm.clone().connect(&namespace)).await {
            Ok(client) => Clients::WinRm {
                connector: Box::new(winrm),
                clients: HashMap::from([(key(&namespace), client)]),
            },
            Err(error) if is_unavailable(&error) => {
                tracing::debug!(%error, "no WinRM, using DCOM");
                let client = WmiClient::connect_with_timeouts(dcom.clone(), login.clone(), timeouts).await?;
                Clients::Dcom {
                    dcom,
                    login,
                    timeouts,
                    clients: HashMap::from([(key(&namespace), client)]),
                }
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            namespace,
            context: None,
            clients,
        })
    }

    /// Whether the server has no WinRM: it cannot be reached there, drops the connection, does not offer the authentication,
    /// or something else answers. A refused password or certificate is not: another try could lock the account, or hide an
    /// attack.
    pub fn is_unavailable(error: &Error) -> bool {
        const UNSUPPORTED_FUNCTION: u32 = 0x8009_0302;
        const HTTP_UNAUTHORIZED: u32 = 0x8019_0191;
        const HTTP_FORBIDDEN: u32 = 0x8019_0193;
        const PROXY_AUTHENTICATION_REQUIRED: u32 = 0x8019_0197;

        matches!(error, Error::Io(_) | Error::Timeout(_) | Error::Http(_))
            && match error.hresult() {
                HTTP_UNAUTHORIZED | HTTP_FORBIDDEN | PROXY_AUTHENTICATION_REQUIRED => false,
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
        match self.client(Some(namespace)).await? {
            Client::WinRm(mut client) => client.query_rows(wql).await,
            Client::Dcom(client) => client.query_rows(wql).await,
        }
    }

    /// The object at `path`: `Win32_Service.Name="W32Time"`, or `root\\other:Class.Key="value"` for one of another namespace,
    /// here and in all the other calls. A server in the path is left out. [`Row::path`] and [`Row::reference`] give paths to use
    /// here.
    pub async fn get(&mut self, path: &str) -> Result<Row> {
        match self.client_of(path).await? {
            Client::WinRm(mut client) => client.get_row(path).await,
            Client::Dcom(client) => client.get_row(path).await,
        }
    }

    /// Calls `method` on the object, or for a static method the class, at `path`. The row returned has its output parameters,
    /// `ReturnValue` included.
    ///
    /// The arguments get the types that the method declares: any integer does for an integer that holds it, and a string for a
    /// date-time (in the DMTF form) or a reference. [`CimValue::Null`] is an argument without value.
    pub async fn invoke(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        match self.client_of(path).await? {
            Client::WinRm(mut client) => client.invoke_row(path, method, arguments).await,
            Client::Dcom(client) => client.invoke_row(path, method, arguments).await,
        }
    }

    /// The text of a new instance of `class`, an `INSTANCE` element of the DMTF's CIM DTD 2.0, which some methods take: the
    /// settings of a virtual machine, for instance. The `properties` are typed as the arguments of
    /// [`WmiQueryClient::invoke`]; WMI gives the others the values that the class has for them.
    pub async fn cim_xml(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        match self.client_of(class).await? {
            Client::WinRm(mut client) => client.cim_xml(class, properties).await,
            Client::Dcom(client) => client.cim_xml(class, properties).await,
        }
    }

    /// The text of an object, as [`WmiQueryClient::cim_xml`], with `changes` to its properties. The object itself does not
    /// change.
    pub async fn row_cim_xml(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        match self.client(Some(row.namespace())).await? {
            Client::WinRm(mut client) => client.row_cim_xml(row, changes).await,
            Client::Dcom(client) => client.row_cim_xml(row, changes).await,
        }
    }

    /// The objects associated with another, or the associations that refer to it.
    pub async fn query_associations(&mut self, query: &AssociationQuery) -> Result<Vec<Row>> {
        let relative = query.clone().with_path(PathParts::relative(query.path()));
        let wql = relative.to_wql().ok_or_else(|| {
            let reason = "a condition of the association query is not a name";
            Error::Wmi(ironwmi_connector::Error::Protocol(reason.to_owned()))
        })?;
        match self.client_of(query.path()).await? {
            Client::WinRm(mut client) => client.query_rows(&wql).await,
            Client::Dcom(client) => client.query_rows(&wql).await,
        }
    }

    /// Creates an instance of `class` with `properties`, typed as the arguments of [`WmiQueryClient::invoke`], and returns its
    /// path, in the form of [`Row::path`].
    pub async fn create(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        match self.client_of(class).await? {
            Client::WinRm(mut client) => client.create_row(class, properties).await,
            Client::Dcom(client) => client.create_row(class, properties).await,
        }
    }

    /// Gives `properties` new values in the object at `path`, typed as the arguments of [`WmiQueryClient::invoke`].
    pub async fn update(&mut self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
        match self.client_of(path).await? {
            Client::WinRm(mut client) => client.update_row(path, properties).await,
            Client::Dcom(client) => client.update_row(path, properties).await,
        }
    }

    /// Deletes the object at `path`.
    pub async fn delete(&mut self, path: &str) -> Result<()> {
        match self.client_of(path).await? {
            Client::WinRm(mut client) => client.delete_row(path).await,
            Client::Dcom(client) => client.delete_row(path).await,
        }
    }

    /// This client with a WMI context, for the calls made through what it returns:
    /// `client.with_context(Some(context)).invoke(...)`. It has its own again once that is dropped.
    pub fn with_context(&mut self, context: Option<WbemContext>) -> WithContext<'_, Self> {
        WithContext::new(self, context)
    }

    async fn client_of(&mut self, path: &str) -> Result<Client<'_>> {
        let namespace = PathParts::parse(path).and_then(|parts| parts.namespace);
        self.client(namespace.as_deref()).await
    }

    /// The client of a namespace, connected by the first call that needs it; that of the queries that name none by default.
    pub(crate) async fn client(&mut self, namespace: Option<&str>) -> Result<Client<'_>> {
        let namespace = namespace.unwrap_or(&self.namespace).replace('/', "\\");
        let key = key(&namespace);
        match &mut self.clients {
            Clients::WinRm { connector, clients } => {
                if !clients.contains_key(&key) {
                    let client = Box::pin(connector.as_ref().clone().connect(&namespace)).await?;
                    clients.insert(key.clone(), client);
                }
                match clients.get_mut(&key) {
                    Some(client) => Ok(Client::WinRm(client.with_context(self.context.as_ref()))),
                    None => unreachable!("connected above"),
                }
            }
            Clients::Dcom {
                dcom,
                login,
                timeouts,
                clients,
            } => {
                if !clients.contains_key(&key) {
                    let login = Login {
                        namespace,
                        ..login.clone()
                    };
                    let client = WmiClient::connect_with_timeouts(dcom.clone(), login, *timeouts).await?;
                    clients.insert(key.clone(), client);
                }
                match clients.get_mut(&key) {
                    Some(client) => Ok(Client::Dcom(client.with_context(self.context.clone()))),
                    None => unreachable!("connected above"),
                }
            }
        }
    }

    pub(crate) fn in_own_namespace(&mut self) -> InNamespace<'_> {
        let namespace = self.namespace.clone();
        InNamespace {
            client: self,
            namespace,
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

impl Contextual for WmiQueryClient {
    type Context = Option<WbemContext>;

    fn swap_context(&mut self, context: Self::Context) -> Self::Context {
        std::mem::replace(&mut self.context, context)
    }
}

fn key(namespace: &str) -> String {
    namespace.to_ascii_lowercase()
}
