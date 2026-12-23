use core::time::Duration;

use ironwmi_tokio::connector::{Login, PutInstance};
use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::wsman::Value;
use ironwmi_tokio::{DcomClient, Row, WinRmClient, WinRmConnector, WmiClient, WmiQueryClient, WmiTransport};

use crate::error::{Error, Result};
use crate::model::{
    AdvancedProperties, AdvancedProperty, Alias, ClientProtocol, FilestreamLevel, FilestreamSettings, HadrSettings,
    PropertyOwner, PropertyValue, ProtocolProperty, ServerInstance, Service, ServiceState, StartMode, text as text_of,
};
use crate::request::{Call, select, text, versions};

const NAMESPACE: &str = "root\\Microsoft\\SQLServer";
const NAMESPACES: &str = "SELECT Name FROM __NAMESPACE";
/// Gives nothing, but only once the provider of the namespace has loaded.
const PROBE: &str = "SELECT SQLServiceType FROM SqlService WHERE SQLServiceType = 0";

/// The configuration of SQL Server on a computer. See the documentation of the crate.
#[derive(Debug)]
pub struct ManagedComputer {
    wmi: Wmi,
    version: u32,
}

#[derive(Debug)]
enum Wmi {
    WinRm(Box<WinRmClient>),
    Dcom(Box<WmiClient>),
}

impl ManagedComputer {
    /// Connects over WinRM, then over DCOM if [`WmiQueryClient::is_unavailable`] says that the server has no WinRM.
    pub async fn connect(winrm: WinRmConnector, dcom: DcomClient) -> Result<Self> {
        match Self::connect_winrm(winrm).await {
            Err(Error::Wmi(error)) if WmiQueryClient::is_unavailable(&error) => {
                tracing::debug!(%error, "no WinRM, using DCOM");
                Self::connect_dcom(dcom).await
            }
            result => result,
        }
    }

    pub async fn connect_winrm(connector: WinRmConnector) -> Result<Self> {
        let mut root = Box::pin(connector.clone().connect(NAMESPACE)).await?;
        let names = found(root.query_rows(NAMESPACES).await)?.ok_or(Error::NotInstalled)?;
        root.close().await?;
        let names: Vec<_> = names.iter().map(|row| text_of(row, "Name")).collect();
        for (version, name) in versions(names.iter().map(String::as_str)) {
            let namespace = format!("{NAMESPACE}\\{name}");
            let mut client = Box::pin(connector.clone().connect(&namespace)).await?;
            if found(client.class_schema("SqlService").await)?.is_some()
                && found(client.query_rows(PROBE).await)?.is_some()
            {
                let wmi = Wmi::WinRm(Box::new(client));
                return Ok(Self { wmi, version });
            }
            tracing::debug!(namespace, "no provider");
            client.close().await?;
        }
        Err(Error::NotInstalled)
    }

    pub async fn connect_dcom(dcom: DcomClient) -> Result<Self> {
        let root = found(Box::pin(WmiClient::connect_with(dcom, Login::new(NAMESPACE))).await)?;
        let root = root.ok_or(Error::NotInstalled)?;
        let names: Vec<_> = root
            .query_rows(NAMESPACES)
            .await?
            .iter()
            .map(|row| text_of(row, "Name"))
            .collect();
        for (version, name) in versions(names.iter().map(String::as_str)) {
            if let Some(client) = found(root.open_namespace(&name).await)? {
                if found(client.get_class("SqlService").await)?.is_some()
                    && found(client.query_rows(PROBE).await)?.is_some()
                {
                    root.close().await?;
                    let wmi = Wmi::Dcom(Box::new(client));
                    return Ok(Self { wmi, version });
                }
                client.close().await?;
            }
            tracing::debug!(name, "no provider");
        }
        root.close().await?;
        Err(Error::NotInstalled)
    }

    pub fn transport(&self) -> WmiTransport {
        match self.wmi {
            Wmi::WinRm(_) => WmiTransport::WinRm,
            Wmi::Dcom(_) => WmiTransport::Dcom,
        }
    }

    /// The version of SQL Server whose namespace is used, such as 16 for SQL Server 2022. It has the older instances too.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The services of all the instances.
    pub async fn services(&mut self) -> Result<Vec<Service>> {
        let rows = self.query("SqlService", &[]).await?;
        rows.iter().map(Service::from_row).collect()
    }

    /// The service of this name, such as `MSSQL$SQLEXPRESS`.
    pub async fn service(&mut self, name: &str) -> Result<Service> {
        let row = self.first("SqlService", &[("ServiceName", name)]).await?;
        Service::from_row(&row.ok_or_else(|| Error::NotFound(format!("service {name}")))?)
    }

    /// Starts a service. It returns once the server has taken the request: see [`ManagedComputer::wait_for_state`].
    pub async fn start_service(&mut self, service: &Service) -> Result<()> {
        self.run(service_call(service, "StartService")).await
    }

    /// Stops a service, as [`ManagedComputer::start_service`] starts it.
    pub async fn stop_service(&mut self, service: &Service) -> Result<()> {
        self.run(service_call(service, "StopService")).await
    }

    pub async fn pause_service(&mut self, service: &Service) -> Result<()> {
        self.run(service_call(service, "PauseService")).await
    }

    pub async fn resume_service(&mut self, service: &Service) -> Result<()> {
        self.run(service_call(service, "ResumeService")).await
    }

    /// Waits until the service of this name is in `state`, asking twice a second; [`Error::Timeout`] after `limit`.
    pub async fn wait_for_state(&mut self, name: &str, state: ServiceState, limit: Duration) -> Result<Service> {
        let start = tokio::time::Instant::now();
        loop {
            let service = self.service(name).await?;
            if service.state == state {
                return Ok(service);
            }
            if start.elapsed() >= limit {
                return Err(Error::Timeout(format!(
                    "service {name} is {:?}, not {state:?}",
                    service.state
                )));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    pub async fn set_start_mode(&mut self, service: &Service, mode: StartMode) -> Result<()> {
        let call = service_call(service, "SetStartMode").with("StartMode", CimValue::Uint32(mode.into()));
        self.run(call).await
    }

    /// Sets the account that a service runs as. SQL Server also gives the account its rights on the files and the registry of
    /// the service, and restarts the service if it runs. The password of a virtual or managed account is empty.
    pub async fn set_service_account(&mut self, service: &Service, account: &str, password: &str) -> Result<()> {
        if account.is_empty() {
            return Err(Error::Invalid("a service needs an account".to_owned()));
        }
        let call = service_call(service, "SetServiceAccount")
            .with("ServiceStartName", text(account))
            .with("ServiceStartPassword", text(password));
        self.run(call).await
    }

    /// Tells the service the new password of its account, without a restart. It does not change that of the account.
    pub async fn set_service_password(&mut self, service: &Service, old: &str, new: &str) -> Result<()> {
        let call = service_call(service, "SetServiceAccountPassword")
            .with("AccountOldPassword", text(old))
            .with("AccountNewPassword", text(new));
        self.run(call).await
    }

    /// The advanced properties of a service, such as `REGROOT`, `VSNAME`, `CLUSTERED`, `VERSION` and `SKUNAME`.
    pub async fn advanced_properties(&mut self, service: &Service) -> Result<AdvancedProperties> {
        let rows = self
            .query("SqlServiceAdvancedProperty", &[("ServiceName", &service.name)])
            .await?;
        AdvancedProperties::from_rows(&rows)
    }

    /// Sets an advanced property to a value of its kind.
    pub async fn set_advanced_property(
        &mut self,
        property: &AdvancedProperty,
        value: impl Into<PropertyValue>,
    ) -> Result<()> {
        let value = value.into();
        if property.is_read_only {
            return Err(Error::Invalid(format!("{} is read-only", property.name)));
        }
        check_kind(&property.name, property.kind == value.kind())?;
        let (method, name, value) = match value {
            PropertyValue::Text(value) => ("SetStringValue", "StrValue", CimValue::String(value)),
            PropertyValue::Flag(value) => ("SetNumericalValue", "NumValue", CimValue::Uint32(value.into())),
            PropertyValue::Number(value) => ("SetNumericalValue", "NumValue", CimValue::Uint32(value)),
        };
        let keys = [
            ("PropertyIndex", CimValue::Uint32(property.index)),
            ("PropertyName", text(&property.name)),
            ("ServiceName", text(&property.service_name)),
            ("SqlServiceType", CimValue::Uint32(property.service_type.into())),
        ];
        self.run(Call::new("SqlServiceAdvancedProperty", keys, method).with(name, value))
            .await
    }

    /// Sets the startup parameters of an instance of the database engine, separated by semicolons: those of the paths of
    /// `master` (`-d`, `-l`) and of the log (`-e`) must stay.
    pub async fn set_startup_parameters(&mut self, service: &Service, parameters: &str) -> Result<()> {
        const NAME: &str = "STARTUPPARAMETERS";

        let properties = self.advanced_properties(service).await?;
        let property = properties
            .get(NAME)
            .ok_or_else(|| Error::NotFound(format!("{NAME} of service {}", service.name)))?;
        self.set_advanced_property(property, parameters).await
    }

    /// The instances of the database engine, with their protocols.
    pub async fn instances(&mut self) -> Result<Vec<ServerInstance>> {
        self.instances_where(&[]).await
    }

    /// The instance of this name: `MSSQLSERVER` is the default one.
    pub async fn instance(&mut self, name: &str) -> Result<ServerInstance> {
        self.instances_where(&[("InstanceName", name)])
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| no_instance(name))
    }

    async fn instances_where(&mut self, conditions: &[(&str, &str)]) -> Result<Vec<ServerInstance>> {
        let settings = self.query("ServerSettings", conditions).await?;
        let protocols = self.query("ServerNetworkProtocol", conditions).await?;
        let addresses = self.query("ServerNetworkProtocolIPAddress", conditions).await?;
        let properties = self.query("ServerNetworkProtocolProperty", conditions).await?;
        ServerInstance::from_rows(&settings, &protocols, &addresses, &properties)
    }

    /// Enables or disables a protocol (`Tcp`, `Np`, `Sm`) of an instance, from its next start.
    pub async fn set_protocol_enabled(&mut self, instance: &str, protocol: &str, is_enabled: bool) -> Result<()> {
        let keys = [("InstanceName", text(instance)), ("ProtocolName", text(protocol))];
        self.run(Call::new("ServerNetworkProtocol", keys, enabling(is_enabled)))
            .await
    }

    /// Enables or disables an IP address of an instance, such as `IP1`. It counts when `ListenOnAllIPs` is not set.
    pub async fn set_ip_address_enabled(&mut self, instance: &str, ip_address: &str, is_enabled: bool) -> Result<()> {
        let keys = [
            ("InstanceName", text(instance)),
            ("IpAddressName", text(ip_address)),
            ("ProtocolName", text("Tcp")),
        ];
        self.run(Call::new("ServerNetworkProtocolIPAddress", keys, enabling(is_enabled)))
            .await
    }

    /// Sets a property of a protocol, of an IP address or of a client protocol to a value of its kind.
    pub async fn set_protocol_property(
        &mut self,
        property: &ProtocolProperty,
        value: impl Into<PropertyValue>,
    ) -> Result<()> {
        let value = value.into();
        check_kind(&property.name, property.kind == value.kind())?;
        let (method, name, value) = match value {
            PropertyValue::Text(value) => ("SetStringValue", "StrValue", CimValue::String(value)),
            PropertyValue::Flag(value) => ("SetFlag", "BoolValue", CimValue::Boolean(value)),
            PropertyValue::Number(value) => ("SetNumericalValue", "NumValue", CimValue::Uint32(value)),
        };
        let property_type = ("PropertyType", CimValue::Uint32(property.property_type));
        let call = match &property.owner {
            PropertyOwner::Server {
                instance,
                protocol,
                ip_address,
            } => {
                let keys = [
                    ("InstanceName", text(instance)),
                    ("IPAddressName", text(ip_address)),
                    ("PropertyName", text(&property.name)),
                    property_type,
                    ("ProtocolName", text(protocol)),
                ];
                Call::new("ServerNetworkProtocolProperty", keys, method)
            }
            PropertyOwner::Client { protocol, index } => {
                let keys = [
                    ("PropertyIdx", CimValue::Uint32(*index)),
                    property_type,
                    ("ProtocolName", text(protocol)),
                ];
                Call::new("ClientNetworkProtocolProperty", keys, method)
            }
        };
        self.run(call.with(name, value)).await
    }

    /// The SHA-1 thumbprint of the certificate that an instance has for TLS; `None` when it makes its own.
    pub async fn certificate(&mut self, instance: &str) -> Result<Option<String>> {
        let (_, output) = self.invoke(settings_call(instance, "GetCurrentCertificate")).await?;
        let thumbprint = output.into_iter().find(|(name, _)| name.eq_ignore_ascii_case("SHA"));
        Ok(match thumbprint {
            Some((_, Some(CimValue::String(value)))) if !value.is_empty() => Some(value),
            _ => None,
        })
    }

    /// Sets the certificate of an instance, one of the computer's own store, by its SHA-1 thumbprint of 40 digits.
    pub async fn set_certificate(&mut self, instance: &str, thumbprint: &str) -> Result<()> {
        if thumbprint.len() != 40 || !thumbprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid("a thumbprint has 40 hexadecimal digits".to_owned()));
        }
        let call = settings_call(instance, "SetCurrentCertificate").with("SHA", text(thumbprint));
        self.run(call).await
    }

    pub async fn remove_certificate(&mut self, instance: &str) -> Result<()> {
        self.run(settings_call(instance, "RemoveCertificate")).await
    }

    /// The protocols of the clients on the computer, in the order in which they try them; none without a client that has them.
    pub async fn client_protocols(&mut self) -> Result<Vec<ClientProtocol>> {
        let protocols = self.query("ClientNetworkProtocol", &[]).await?;
        let properties = self.query("ClientNetworkProtocolProperty", &[]).await?;
        ClientProtocol::from_rows(&protocols, &properties)
    }

    pub async fn set_client_protocol_enabled(&mut self, protocol: &str, is_enabled: bool) -> Result<()> {
        self.run(client_call(protocol, enabling(is_enabled))).await
    }

    /// Sets the place in which clients try a protocol that is enabled, from 1.
    pub async fn set_client_protocol_order(&mut self, protocol: &str, order: u32) -> Result<()> {
        let call = client_call(protocol, "SetOrderValue").with("OrderValue", CimValue::Uint32(order));
        self.run(call).await
    }

    /// The aliases of the clients on the computer.
    pub async fn aliases(&mut self) -> Result<Vec<Alias>> {
        let rows = self.query("SqlServerAlias", &[]).await?;
        rows.iter().map(Alias::from_row).collect()
    }

    /// Creates an alias. To change one, delete it first.
    pub async fn create_alias(&mut self, alias: &Alias) -> Result<()> {
        const CLASS: &str = "SqlServerAlias";

        if alias.name.is_empty() || alias.server.is_empty() || alias.protocol.is_empty() {
            return Err(Error::Invalid(
                "an alias needs a name, a server and a protocol".to_owned(),
            ));
        }
        if self.first(CLASS, &[("AliasName", &alias.name)]).await?.is_some() {
            return Err(Error::AlreadyExists(format!("alias {}", alias.name)));
        }
        let properties = [
            ("AliasName", &alias.name),
            ("ServerName", &alias.server),
            ("ProtocolName", &alias.protocol),
            ("ConnectionString", &alias.connection_string),
        ];
        match &mut self.wmi {
            Wmi::WinRm(client) => {
                let properties = properties.map(|(name, value)| (name, Value::Text(value.clone())));
                client.create(CLASS, &properties).await?;
            }
            Wmi::Dcom(client) => {
                let mut instance = client.get_class(CLASS).await?.spawn_instance();
                for (name, value) in properties {
                    instance
                        .set(name, text(value))
                        .map_err(ironwmi_tokio::Error::Property)?;
                }
                client.put_instance(&PutInstance::new(instance)).await?;
            }
        }
        Ok(())
    }

    pub async fn delete_alias(&mut self, name: &str) -> Result<()> {
        const CLASS: &str = "SqlServerAlias";

        if self.first(CLASS, &[("AliasName", name)]).await?.is_none() {
            return Err(Error::NotFound(format!("alias {name}")));
        }
        let alias = Call::new(CLASS, [("AliasName", text(name))], "");
        match &mut self.wmi {
            Wmi::WinRm(client) => client.delete(CLASS, &[("AliasName", name)]).await?,
            Wmi::Dcom(client) => client.delete_instance(&path_of(&alias)?).await?,
        }
        Ok(())
    }

    /// Always On availability groups of an instance; `None` when it cannot have them, as with the Express edition.
    pub async fn hadr(&mut self, instance: &str) -> Result<Option<HadrSettings>> {
        let row = self.first("HADRServiceSettings", &[("InstanceName", instance)]).await?;
        row.as_ref().map(HadrSettings::from_row).transpose()
    }

    /// Lets an instance have Always On availability groups or not, from its next start.
    pub async fn set_hadr(&mut self, instance: &str, is_enabled: bool) -> Result<()> {
        let settings = self.hadr(instance).await?;
        let settings =
            settings.ok_or_else(|| Error::NotFound(format!("Always On availability groups of instance {instance}")))?;
        let keys = [
            ("CanSetHADRService", CimValue::Boolean(settings.can_change)),
            ("InstanceName", text(&settings.instance_name)),
        ];
        let call = Call::new("HADRServiceSettings", keys, "ChangeHADRService")
            .with("HADRServiceEnabled", CimValue::Uint32(is_enabled.into()));
        self.run(call).await
    }

    pub async fn filestream(&mut self, instance: &str) -> Result<FilestreamSettings> {
        let row = self.first("FilestreamSettings", &[("InstanceName", instance)]).await?;
        FilestreamSettings::from_row(&row.ok_or_else(|| no_instance(instance))?)
    }

    /// Sets the level of FILESTREAM and the share of its files; `true` when it applies only once the service, or the
    /// computer, has started again. The instance also needs `sp_configure 'filestream access level'`.
    pub async fn set_filestream(&mut self, instance: &str, level: FilestreamLevel, share_name: &str) -> Result<bool> {
        // ERROR_SUCCESS_REBOOT_REQUIRED and ERROR_SUCCESS_RESTART_REQUIRED, which are no failures.
        const RESTART: [u32; 2] = [0x8007_0BC2, 0x8007_0BC3];

        let call = Call::new(
            "FilestreamSettings",
            [("InstanceName", text(instance))],
            "EnableFilestream",
        )
        .with("AccessLevel", CimValue::Uint32(level.into()))
        .with("ShareName", text(share_name));
        let method = call.name();
        match self.call(call).await?.0 {
            0 => Ok(false),
            code if RESTART.contains(&code) => Ok(true),
            code => Err(Error::Method { method, code }),
        }
    }

    /// Ends the connection.
    pub async fn close(self) -> Result<()> {
        match self.wmi {
            Wmi::WinRm(client) => client.close().await?,
            Wmi::Dcom(client) => client.close().await?,
        }
        Ok(())
    }

    async fn query(&mut self, class: &str, conditions: &[(&str, &str)]) -> Result<Vec<Row>> {
        let wql = select(class, conditions);
        Ok(match &mut self.wmi {
            Wmi::WinRm(client) => client.query_rows(&wql).await?,
            Wmi::Dcom(client) => client.query_rows(&wql).await?,
        })
    }

    async fn first(&mut self, class: &str, conditions: &[(&str, &str)]) -> Result<Option<Row>> {
        Ok(self.query(class, conditions).await?.into_iter().next())
    }

    async fn run(&mut self, call: Call) -> Result<()> {
        self.invoke(call).await.map(drop)
    }

    /// Calls a method that returns 0.
    async fn invoke(&mut self, call: Call) -> Result<Output> {
        let method = call.name();
        match self.call(call).await? {
            output @ (0, _) => Ok(output),
            (code, _) => Err(Error::Method { method, code }),
        }
    }

    async fn call(&mut self, call: Call) -> Result<Output> {
        tracing::debug!(?call, "calling");
        let output = match &mut self.wmi {
            Wmi::WinRm(client) => {
                let selectors = call.selectors();
                let selectors: Vec<_> = selectors.iter().map(|(name, value)| (*name, value.as_str())).collect();
                client
                    .invoke_typed(call.class, &selectors, call.method, &call.arguments)
                    .await?
            }
            Wmi::Dcom(client) => {
                let output = client
                    .call_method(&path_of(&call)?, call.method, call.arguments.iter().cloned())
                    .await?;
                output.map_or_else(Vec::new, |output| {
                    output
                        .properties()
                        .map(|(name, value)| (name.to_owned(), value.cloned()))
                        .collect()
                })
            }
        };
        let code = output
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("ReturnValue"))
            .and_then(|(_, value)| value.as_ref()?.as_u64())
            .and_then(|code| u32::try_from(code).ok())
            .ok_or_else(|| Error::Protocol(format!("{} returned no value", call.name())))?;
        Ok((code, output))
    }
}

/// The value that a method returned, and its output parameters.
type Output = (u32, Vec<(String, Option<CimValue>)>);

fn service_call(service: &Service, method: &'static str) -> Call {
    let keys = [
        ("ServiceName", text(&service.name)),
        ("SQLServiceType", CimValue::Uint32(service.kind.into())),
    ];
    Call::new("SqlService", keys, method)
}

fn settings_call(instance: &str, method: &'static str) -> Call {
    Call::new("ServerSettings", [("InstanceName", text(instance))], method)
}

fn client_call(protocol: &str, method: &'static str) -> Call {
    Call::new("ClientNetworkProtocol", [("ProtocolName", text(protocol))], method)
}

fn enabling(is_enabled: bool) -> &'static str {
    if is_enabled { "SetEnable" } else { "SetDisable" }
}

fn check_kind(name: &str, is_same: bool) -> Result<()> {
    if is_same {
        Ok(())
    } else {
        Err(Error::Invalid(format!("{name} takes a value of another kind")))
    }
}

fn path_of(call: &Call) -> Result<String> {
    call.path()
        .ok_or_else(|| Error::Invalid(format!("a key of {} has no path", call.class)))
}

fn no_instance(name: &str) -> Error {
    Error::NotFound(format!("instance {name}"))
}

/// `None` when the namespace, its classes or their provider do not exist: a version of SQL Server that is not, or no
/// longer, installed. Other failures, such as a refused access, are the caller's.
fn found<T>(result: ironwmi_tokio::Result<T>) -> Result<Option<T>> {
    use ironwmi_tokio::wsman;

    // WBEM_E_NOT_FOUND, INVALID_NAMESPACE, INVALID_CLASS, PROVIDER_NOT_FOUND, INVALID_PROVIDER_REGISTRATION and
    // PROVIDER_LOAD_FAILURE.
    const MISSING: [u32; 6] = [
        0x8004_1002,
        0x8004_100E,
        0x8004_1010,
        0x8004_1011,
        0x8004_1012,
        0x8004_1013,
    ];

    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if MISSING.contains(&error.hresult()) => Ok(None),
        // WinRM says so for a namespace or a class that does not exist, without the code of WMI.
        Err(ironwmi_tokio::Error::WsMan(wsman::Error::Fault(fault)))
            if fault.subcode.as_deref().and_then(|s| s.rsplit(':').next()) == Some("DestinationUnreachable") =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}
