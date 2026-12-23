//! The objects of SQL Server's WMI classes.

use ironwmi_tokio::Row;
use ironwmi_tokio::wmio::CimValue;

use crate::error::{Error, Result};

macro_rules! numbered {
    ($(#[$doc:meta])* $name:ident { $($(#[$variant_doc:meta])* $variant:ident = $number:literal,)* }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$variant_doc])* $variant,)*
            /// Another number.
            Other(u32),
        }

        impl From<u32> for $name {
            fn from(number: u32) -> Self {
                match number {
                    $($number => Self::$variant,)*
                    number => Self::Other(number),
                }
            }
        }

        impl From<$name> for u32 {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $number,)*
                    $name::Other(number) => number,
                }
            }
        }
    };
}

numbered! {
    /// What a service of SQL Server is.
    ServiceType {
        SqlServer = 1,
        SqlAgent = 2,
        /// Full-text search of SQL Server 2005.
        Search = 3,
        IntegrationServices = 4,
        AnalysisServices = 5,
        ReportingServices = 6,
        SqlBrowser = 7,
        NotificationServices = 8,
        FullTextFilterDaemon = 9,
        PolyBaseEngine = 10,
        PolyBaseDataMovement = 11,
        Launchpad = 12,
        AzureArcExtension = 13,
    }
}

numbered! {
    ServiceState {
        Stopped = 1,
        StartPending = 2,
        StopPending = 3,
        Running = 4,
        ContinuePending = 5,
        PausePending = 6,
        Paused = 7,
    }
}

numbered! {
    /// When a service starts.
    StartMode {
        Boot = 0,
        System = 1,
        Automatic = 2,
        Manual = 3,
        Disabled = 4,
    }
}

numbered! {
    /// Who may use FILESTREAM.
    FilestreamLevel {
        Disabled = 0,
        TransactSql = 1,
        /// Also as files, from the server itself.
        LocalFiles = 2,
        /// Also as files, from other computers.
        RemoteFiles = 3,
    }
}

/// A service of SQL Server (`SqlService`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Service {
    /// Such as `MSSQLSERVER` or `MSSQL$SQLEXPRESS`.
    pub name: String,
    pub kind: ServiceType,
    pub display_name: String,
    pub description: String,
    /// The command line of the service.
    pub binary_path: String,
    /// The account that it runs as, such as `NT Service\MSSQLSERVER`.
    pub account: String,
    pub start_mode: StartMode,
    pub state: ServiceState,
    /// 0 when it does not run.
    pub process_id: u32,
    pub exit_code: u32,
    pub accepts_pause: bool,
    pub accepts_stop: bool,
    /// The services that depend on it.
    pub dependencies: Vec<String>,
    /// The computer, without its domain.
    pub host_name: String,
}

impl Service {
    pub(crate) fn from_row(row: &Row) -> Result<Self> {
        Ok(Self {
            name: key(row, "ServiceName")?,
            kind: number(row, "SQLServiceType").unwrap_or_default().into(),
            display_name: text(row, "DisplayName"),
            description: text(row, "Description"),
            binary_path: text(row, "BinaryPath"),
            account: text(row, "StartName"),
            start_mode: number(row, "StartMode").unwrap_or(u32::MAX).into(),
            state: number(row, "State").unwrap_or_default().into(),
            process_id: number(row, "ProcessId").unwrap_or_default(),
            exit_code: number(row, "ExitCode").unwrap_or_default(),
            accepts_pause: flag(row, "AcceptPause").unwrap_or_default(),
            accepts_stop: flag(row, "AcceptStop").unwrap_or_default(),
            dependencies: texts(row, "Dependencies"),
            host_name: text(row, "HostName"),
        })
    }

    /// The instance that the service is of: `MSSQLSERVER` for the default one, `None` for a service that all share.
    pub fn instance_name(&self) -> Option<&str> {
        match self.kind {
            ServiceType::IntegrationServices
            | ServiceType::SqlBrowser
            | ServiceType::AzureArcExtension
            | ServiceType::Other(_) => None,
            _ => Some(
                self.name
                    .split_once('$')
                    .map_or("MSSQLSERVER", |(_, instance)| instance),
            ),
        }
    }
}

/// The type of a property, which says what it can be set to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropertyKind {
    Text,
    Flag,
    Number,
}

/// The value of a property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyValue {
    Text(String),
    Flag(bool),
    Number(u32),
}

impl PropertyValue {
    pub fn kind(&self) -> PropertyKind {
        match self {
            Self::Text(_) => PropertyKind::Text,
            Self::Flag(_) => PropertyKind::Flag,
            Self::Number(_) => PropertyKind::Number,
        }
    }

    fn read(kind: PropertyKind, row: &Row, text: &str, num: &str) -> Option<Self> {
        match kind {
            PropertyKind::Text => row
                .get(text)
                .and_then(CimValue::as_str)
                .map(|s| Self::Text(s.to_owned())),
            PropertyKind::Flag => number(row, num).map(|n| Self::Flag(n != 0)),
            PropertyKind::Number => number(row, num).map(Self::Number),
        }
    }
}

impl From<&str> for PropertyValue {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<bool> for PropertyValue {
    fn from(value: bool) -> Self {
        Self::Flag(value)
    }
}

impl From<u32> for PropertyValue {
    fn from(value: u32) -> Self {
        Self::Number(value)
    }
}

/// A property of a service (`SqlServiceAdvancedProperty`), such as `STARTUPPARAMETERS`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdvancedProperty {
    pub name: String,
    pub kind: PropertyKind,
    /// `None` when the server gives none, as for `VSNAME` outside a cluster.
    pub value: Option<PropertyValue>,
    pub is_read_only: bool,
    /// Its place among those of the service.
    pub index: u32,
    pub service_name: String,
    pub service_type: ServiceType,
}

impl AdvancedProperty {
    fn from_row(row: &Row) -> Result<Self> {
        let kind = match number(row, "PropertyValueType") {
            Some(1) => PropertyKind::Flag,
            Some(2 | 3) => PropertyKind::Number,
            _ => PropertyKind::Text,
        };
        Ok(Self {
            name: key(row, "PropertyName")?,
            kind,
            value: PropertyValue::read(kind, row, "PropertyStrValue", "PropertyNumValue"),
            is_read_only: flag(row, "IsReadOnly").unwrap_or_default(),
            index: key_number(row, "PropertyIndex")?,
            service_name: key(row, "ServiceName")?,
            service_type: key_number(row, "SqlServiceType")?.into(),
        })
    }
}

/// The advanced properties of a service. Their names are compared without case.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdvancedProperties(Vec<AdvancedProperty>);

impl AdvancedProperties {
    pub(crate) fn from_rows(rows: &[Row]) -> Result<Self> {
        rows.iter()
            .map(AdvancedProperty::from_row)
            .collect::<Result<_>>()
            .map(Self)
    }

    pub fn get(&self, name: &str) -> Option<&AdvancedProperty> {
        self.0.iter().find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// The text of a property, such as `REGROOT`, `VERSION` or `SKUNAME`.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name)?.value.as_ref()? {
            PropertyValue::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The value of a flag, such as `CLUSTERED`.
    pub fn flag(&self, name: &str) -> Option<bool> {
        match self.get(name)?.value.as_ref()? {
            PropertyValue::Flag(value) => Some(*value),
            _ => None,
        }
    }

    pub fn iter(&self) -> core::slice::Iter<'_, AdvancedProperty> {
        self.0.iter()
    }
}

impl<'a> IntoIterator for &'a AdvancedProperties {
    type Item = &'a AdvancedProperty;
    type IntoIter = core::slice::Iter<'a, AdvancedProperty>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// An instance of the database engine, with its network protocols.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerInstance {
    /// `MSSQLSERVER` for the default instance.
    pub name: String,
    pub protocols: Vec<ServerProtocol>,
}

impl ServerInstance {
    /// The protocol of this name: `Tcp`, `Np` (named pipes) or `Sm` (shared memory).
    pub fn protocol(&self, name: &str) -> Option<&ServerProtocol> {
        self.protocols.iter().find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// The instances with their protocols, from the rows of the four classes.
    pub(crate) fn from_rows(
        settings: &[Row],
        protocols: &[Row],
        addresses: &[Row],
        properties: &[Row],
    ) -> Result<Vec<Self>> {
        let properties = properties
            .iter()
            .map(ProtocolProperty::from_server_row)
            .collect::<Result<Vec<_>>>()?;
        let of = |instance: &str, protocol: &str, address: &str| -> Vec<ProtocolProperty> {
            properties
                .iter()
                .filter(|p| match &p.owner {
                    PropertyOwner::Server {
                        instance: i,
                        protocol: p,
                        ip_address: a,
                    } => {
                        i.eq_ignore_ascii_case(instance)
                            && p.eq_ignore_ascii_case(protocol)
                            && a.eq_ignore_ascii_case(address)
                    }
                    PropertyOwner::Client { .. } => false,
                })
                .cloned()
                .collect()
        };
        let same = |row: &Row, name: &str, value: &str| text(row, name).eq_ignore_ascii_case(value);
        settings
            .iter()
            .map(|settings| {
                let instance = key(settings, "InstanceName")?;
                let protocols = protocols
                    .iter()
                    .filter(|row| same(row, "InstanceName", &instance))
                    .map(|row| {
                        let name = key(row, "ProtocolName")?;
                        let ip_addresses = addresses
                            .iter()
                            .filter(|a| same(a, "InstanceName", &instance) && same(a, "ProtocolName", &name))
                            .map(|a| {
                                let address = key(a, "IpAddressName")?;
                                Ok(IpAddress {
                                    is_enabled: flag(a, "Enabled"),
                                    properties: of(&instance, &name, &address),
                                    name: address,
                                })
                            })
                            .collect::<Result<_>>()?;
                        Ok(ServerProtocol {
                            display_name: text(row, "ProtocolDisplayName"),
                            is_enabled: flag(row, "Enabled").unwrap_or_default(),
                            properties: of(&instance, &name, ""),
                            ip_addresses,
                            name,
                        })
                    })
                    .collect::<Result<_>>()?;
                Ok(Self {
                    name: instance,
                    protocols,
                })
            })
            .collect()
    }
}

/// A network protocol of an instance (`ServerNetworkProtocol`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerProtocol {
    /// `Tcp`, `Np` or `Sm`.
    pub name: String,
    pub display_name: String,
    pub is_enabled: bool,
    /// Without those of the IP addresses.
    pub properties: Vec<ProtocolProperty>,
    /// Those of TCP: `IP1` and so on, then `IPAll`.
    pub ip_addresses: Vec<IpAddress>,
}

impl ServerProtocol {
    /// The property of this name, such as `ListenOnAllIPs`, `KeepAlive` or `PipeName`.
    pub fn property(&self, name: &str) -> Option<&ProtocolProperty> {
        find(&self.properties, name)
    }

    /// The IP address of this name, such as `IPAll`.
    pub fn ip_address(&self, name: &str) -> Option<&IpAddress> {
        self.ip_addresses.iter().find(|a| a.name.eq_ignore_ascii_case(name))
    }
}

/// An IP address of an instance (`ServerNetworkProtocolIPAddress`). `IPAll` stands for all of them, and counts when
/// `ListenOnAllIPs` is set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IpAddress {
    pub name: String,
    /// `None` for `IPAll`.
    pub is_enabled: Option<bool>,
    pub properties: Vec<ProtocolProperty>,
}

impl IpAddress {
    pub fn property(&self, name: &str) -> Option<&ProtocolProperty> {
        find(&self.properties, name)
    }

    /// The address itself; `None` for `IPAll`.
    pub fn address(&self) -> Option<&str> {
        self.text("IpAddress")
    }

    /// The ports, separated by commas; `None` without one.
    pub fn tcp_port(&self) -> Option<&str> {
        self.text("TcpPort")
    }

    /// The ports that Windows chose, separated by commas; `0` when it chooses at the next start, `None` when it does not choose.
    pub fn tcp_dynamic_ports(&self) -> Option<&str> {
        self.text("TcpDynamicPorts")
    }

    fn text(&self, name: &str) -> Option<&str> {
        match self.property(name)?.value.as_ref()? {
            PropertyValue::Text(text) if !text.is_empty() => Some(text),
            _ => None,
        }
    }
}

/// A property of a protocol of an instance, of one of its IP addresses, or of a client protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtocolProperty {
    pub name: String,
    pub kind: PropertyKind,
    pub value: Option<PropertyValue>,
    /// `PropertyType` of the class: 0 for a flag.
    pub property_type: u32,
    pub owner: PropertyOwner,
}

/// What a [`ProtocolProperty`] is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyOwner {
    Server {
        instance: String,
        protocol: String,
        /// Empty for a property of the protocol itself.
        ip_address: String,
    },
    Client {
        protocol: String,
        index: u32,
    },
}

impl ProtocolProperty {
    fn from_server_row(row: &Row) -> Result<Self> {
        let owner = PropertyOwner::Server {
            instance: key(row, "InstanceName")?,
            protocol: key(row, "ProtocolName")?,
            ip_address: text(row, "IPAddressName"),
        };
        Self::from_row(row, owner)
    }

    fn from_client_row(row: &Row) -> Result<Self> {
        let owner = PropertyOwner::Client {
            protocol: key(row, "ProtocolName")?,
            index: key_number(row, "PropertyIdx")?,
        };
        Self::from_row(row, owner)
    }

    fn from_row(row: &Row, owner: PropertyOwner) -> Result<Self> {
        let property_type = key_number(row, "PropertyType")?;
        // The types of the registry: DWORD in either order, and QWORD.
        let kind = match (property_type, number(row, "PropertyValType")) {
            (0, _) => PropertyKind::Flag,
            (_, Some(4 | 5 | 11)) => PropertyKind::Number,
            _ => PropertyKind::Text,
        };
        Ok(Self {
            name: key(row, "PropertyName")?,
            kind,
            value: PropertyValue::read(kind, row, "PropertyStrVal", "PropertyNumVal"),
            property_type,
            owner,
        })
    }
}

/// A network protocol of the clients on the server (`ClientNetworkProtocol`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientProtocol {
    pub name: String,
    pub display_name: String,
    /// The library that has the protocol.
    pub library: String,
    /// The place in which clients try it, from 1; 0 when it is disabled.
    pub order: u32,
    pub properties: Vec<ProtocolProperty>,
}

impl ClientProtocol {
    pub fn is_enabled(&self) -> bool {
        self.order > 0
    }

    pub fn property(&self, name: &str) -> Option<&ProtocolProperty> {
        find(&self.properties, name)
    }

    /// In the order in which clients try them, the disabled ones last.
    pub(crate) fn from_rows(protocols: &[Row], properties: &[Row]) -> Result<Vec<Self>> {
        let properties = properties
            .iter()
            .map(ProtocolProperty::from_client_row)
            .collect::<Result<Vec<_>>>()?;
        let mut protocols = protocols
            .iter()
            .map(|row| {
                let name = key(row, "ProtocolName")?;
                Ok(Self {
                    display_name: text(row, "ProtocolDisplayName"),
                    library: text(row, "ProtocolDLL"),
                    order: number(row, "ProtocolOrder").unwrap_or_default(),
                    properties: properties
                        .iter()
                        .filter(|p| match &p.owner {
                            PropertyOwner::Client { protocol, .. } => protocol.eq_ignore_ascii_case(&name),
                            PropertyOwner::Server { .. } => false,
                        })
                        .cloned()
                        .collect(),
                    name,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        protocols.sort_by_key(|p| (!p.is_enabled(), p.order));
        Ok(protocols)
    }
}

/// Another name for a server, for the clients on this computer (`SqlServerAlias`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    pub name: String,
    /// The server that the name stands for.
    pub server: String,
    /// Such as `tcp` or `np`.
    pub protocol: String,
    /// The port, or the pipe.
    pub connection_string: String,
}

impl Alias {
    pub(crate) fn from_row(row: &Row) -> Result<Self> {
        Ok(Self {
            name: key(row, "AliasName")?,
            server: text(row, "ServerName"),
            protocol: text(row, "ProtocolName"),
            connection_string: text(row, "ConnectionString"),
        })
    }
}

/// Whether an instance can have Always On availability groups (`HADRServiceSettings`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HadrSettings {
    pub instance_name: String,
    pub is_enabled: bool,
    /// Whether the server lets it be changed.
    pub can_change: bool,
    pub is_cluster_required: bool,
    pub cluster_name: Option<String>,
}

impl HadrSettings {
    pub(crate) fn from_row(row: &Row) -> Result<Self> {
        Ok(Self {
            instance_name: key(row, "InstanceName")?,
            is_enabled: flag(row, "HADRServiceEnabled").unwrap_or_default(),
            can_change: flag(row, "CanSetHADRService").unwrap_or_default(),
            is_cluster_required: flag(row, "IsClusterRequired").unwrap_or_default(),
            cluster_name: Some(text(row, "WindowsFailoverClusterName")).filter(|name| !name.is_empty()),
        })
    }
}

/// FILESTREAM of an instance (`FilestreamSettings`), as Windows has it: `sp_configure` has its own level.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FilestreamSettings {
    pub instance_name: String,
    pub level: FilestreamLevel,
    pub share_name: String,
    pub is_clustered: bool,
    /// Whether a change before did not complete.
    pub is_incomplete: bool,
}

impl FilestreamSettings {
    pub(crate) fn from_row(row: &Row) -> Result<Self> {
        Ok(Self {
            instance_name: key(row, "InstanceName")?,
            level: number(row, "AccessLevel").unwrap_or_default().into(),
            share_name: text(row, "ShareName"),
            is_clustered: flag(row, "IsClustered").unwrap_or_default(),
            is_incomplete: flag(row, "IncompleteOperation").unwrap_or_default(),
        })
    }
}

fn find<'a>(properties: &'a [ProtocolProperty], name: &str) -> Option<&'a ProtocolProperty> {
    properties.iter().find(|p| p.name.eq_ignore_ascii_case(name))
}

fn key(row: &Row, name: &str) -> Result<String> {
    row.get(name)
        .and_then(CimValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| missing(row, name))
}

fn key_number(row: &Row, name: &str) -> Result<u32> {
    number(row, name).ok_or_else(|| missing(row, name))
}

fn missing(row: &Row, name: &str) -> Error {
    Error::Protocol(format!("a {} without {name}", row.class_name()))
}

pub(crate) fn text(row: &Row, name: &str) -> String {
    row.get(name).and_then(CimValue::as_str).unwrap_or_default().to_owned()
}

fn texts(row: &Row, name: &str) -> Vec<String> {
    match row.get(name) {
        Some(CimValue::Array(items)) => items.iter().filter_map(CimValue::as_str).map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

fn number(row: &Row, name: &str) -> Option<u32> {
    row.get(name)
        .and_then(CimValue::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

fn flag(row: &Row, name: &str) -> Option<bool> {
    match row.get(name) {
        Some(CimValue::Boolean(value)) => Some(*value),
        _ => None,
    }
}
