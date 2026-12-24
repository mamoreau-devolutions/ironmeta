//! Connection configuration, including an ADO.NET-style connection string parser.

use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use ironsql_pdu::login7::AdalWorkflow;

use crate::entra::{EntraCredentials, EntraMethod};
use ironsql_pdu::token::RoutingInfo;

use crate::certificate::CertificateValidation;
use crate::column_encryption::ColumnEncryption;
use crate::{ConnectorError, ConnectorResult, WindowsUser};

/// Default TCP port of the default SQL Server instance.
pub const DEFAULT_PORT: u16 = 1433;

/// How the TDS stream is protected with TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncryptionMode {
    /// TDS 8.0: TLS is negotiated first, before any TDS message (`Encrypt=Strict`).
    Strict,
    /// TLS for the whole connection; fail when the server cannot encrypt (`Encrypt=True`, `Mandatory`).
    #[default]
    On,
    /// Only the login packet is encrypted, unless the server requires more (`Encrypt=False`, `Optional`). A login with
    /// a Microsoft Entra ID token encrypts the whole connection anyway (as `On`), as SqlClient does: the token does not
    /// fit in that packet, or follows it.
    Off,
    /// No encryption at all, not even for the login packet. The password travels in clear text; a login with a Microsoft
    /// Entra ID token is refused.
    NotSupported,
}

impl FromStr for EncryptionMode {
    type Err = ConnectorError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "true" | "yes" | "mandatory" | "on" | "required" => Ok(Self::On),
            "false" | "no" | "optional" | "off" => Ok(Self::Off),
            "none" | "notsupported" | "disabled" => Ok(Self::NotSupported),
            _ => Err(ConnectorError::config("unknown Encrypt value")),
        }
    }
}

/// How the server is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SqlTransport {
    /// TCP. For an instance of this computer given without a port, its named pipe first: SQL Server Express has
    /// nothing else when it is installed.
    #[default]
    Auto,
    Tcp,
    /// The named pipe of [`Config::effective_pipe_name`]. A driver connects to it on Windows only.
    NamedPipe,
}

/// Whether the application only reads (`ApplicationIntent=ReadOnly`), used for Always On read-only routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApplicationIntent {
    #[default]
    ReadWrite,
    ReadOnly,
}

/// SSPI security package used for integrated authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiPackage {
    /// SPNEGO: Kerberos, falling back to NTLM.
    #[default]
    Negotiate,
    Kerberos,
    Ntlm,
}

/// Security library that runs the SSPI exchange, chosen for each connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiBackend {
    /// The system library when no user name is given (to log in as the current user) and the platform has one,
    /// `sspi-rs` otherwise.
    #[default]
    Auto,
    /// `sspi-rs`: portable, needs a user name and password.
    Portable,
    /// The operating system's security library: SSPI on Windows, an error elsewhere (no GSSAPI yet). It uses the Kerberos
    /// tickets, the KDC discovery and the policies of the machine, so a [`SspiCredentials::kdc_url`] is an error.
    System,
}

impl SspiBackend {
    /// `true` when this platform has a system security library.
    pub const fn system_available() -> bool {
        cfg!(windows)
    }

    /// The backend `Auto` stands for with these credentials.
    pub fn resolve(self, credentials: &SspiCredentials) -> Self {
        match self {
            Self::Auto if credentials.username.is_empty() && Self::system_available() => Self::System,
            Self::Auto => Self::Portable,
            other => other,
        }
    }
}

impl FromStr for SspiBackend {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "sspi-rs" | "sspirs" | "portable" | "rust" => Ok(Self::Portable),
            "system" | "native" | "windows" | "sspi" | "gssapi" => Ok(Self::System),
            _ => Err(ConnectorError::config("unknown SSPI Library (auto, sspi-rs or system)")),
        }
    }
}

/// Credentials used to authenticate through SSPI.
#[derive(Clone, Default)]
pub struct SspiCredentials {
    pub package: SspiPackage,
    /// Security library: `sspi-rs` or the system's.
    pub backend: SspiBackend,
    /// User name, as `user`, `DOMAIN\user` or `user@REALM`. With the system library, leave it empty to log in as
    /// the current user.
    pub username: String,
    pub password: String,
    /// NetBIOS domain name, when not part of `username`.
    pub domain: Option<String>,
    /// KDC address, such as `tcp://dc.example.com:88`, or a KDC proxy (MS-KKDCP) such as
    /// `https://gateway.example.com/KdcProxy`. When missing, the KDC is discovered. sspi-rs only: an error
    /// with the system library, which uses the machine's Kerberos configuration.
    pub kdc_url: Option<String>,
    /// Extra trusted certificate (path to a PEM or DER file) for an `https://` KDC proxy, such as a private CA.
    /// The system's trusted roots are used too, unless `kdc_proxy_exclude_system_roots` is set.
    pub kdc_proxy_certificate: Option<String>,
    /// Trust only `kdc_proxy_certificate` for an `https://` KDC proxy, not the system's root certificates
    /// (`KDC Proxy Exclude System Roots=true`).
    pub kdc_proxy_exclude_system_roots: bool,
    /// Service principal name. Defaults to `MSSQLSvc/<host>:<port>`, with the canonical (fully qualified) host
    /// name when the driver resolved it (see [`crate::ClientConnector::with_canonical_host`]). For a named
    /// instance, `MSSQLSvc/<host>:<instance>` is tried next when the KDC does not know the first (Kerberos only:
    /// Negotiate falls back to NTLM instead).
    pub spn: Option<String>,
    /// Feed the TLS `tls-server-end-point` channel binding into SSPI (Extended Protection). From a connection
    /// string, `Channel Binding` defaults to on with `Encrypt=Strict` (TDS 8.0) and off otherwise.
    pub channel_binding: bool,
}

/// A URL for logs and errors: the path may hold a token, as that of Devolutions Gateway's KDC proxy does.
pub fn without_path(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            // Not what comes before a host either: `user:password@`.
            let host = authority.rsplit('@').next().unwrap_or_default();
            format!("{scheme}://{host}/...")
        }
        None => String::from("***"),
    }
}

impl fmt::Debug for SspiCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SspiCredentials")
            .field("package", &self.package)
            .field("backend", &self.backend)
            .field("username", &self.username)
            .field("password", &"***")
            .field("domain", &self.domain)
            .field("kdc_url", &self.kdc_url.as_deref().map(without_path))
            .field("kdc_proxy_certificate", &self.kdc_proxy_certificate)
            .field("kdc_proxy_exclude_system_roots", &self.kdc_proxy_exclude_system_roots)
            .field("spn", &self.spn)
            .field("channel_binding", &self.channel_binding)
            .finish()
    }
}

/// How the client authenticates.
#[derive(Clone)]
#[non_exhaustive]
pub enum Credentials {
    /// SQL Server authentication (login and password stored by SQL Server).
    SqlServer { username: String, password: String },
    /// Windows authentication through SSPI (NTLM, Kerberos or Negotiate), with `sspi-rs` or the system library.
    Sspi(SspiCredentials),
    /// A Microsoft Entra ID (Azure AD) access token acquired beforehand.
    AccessToken(String),
    /// Microsoft Entra ID authentication where the token is acquired by the application once the server sent
    /// the STS URL and SPN (FEDAUTHINFO).
    FederatedAuthentication { workflow: AdalWorkflow },
    /// `Authentication=ActiveDirectory...`, as Microsoft.Data.SqlClient: the FEDAUTH workflow byte of the method,
    /// then a token acquired for the server's FEDAUTHINFO (see [`crate::entra`]).
    Entra(EntraCredentials),
}

impl Default for Credentials {
    fn default() -> Self {
        Self::SqlServer {
            username: String::new(),
            password: String::new(),
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SqlServer { username, .. } => f
                .debug_struct("SqlServer")
                .field("username", username)
                .field("password", &"***")
                .finish(),
            Self::Sspi(sspi) => f.debug_tuple("Sspi").field(sspi).finish(),
            Self::AccessToken(_) => f.write_str("AccessToken(***)"),
            Self::FederatedAuthentication { workflow } => f
                .debug_struct("FederatedAuthentication")
                .field("workflow", workflow)
                .finish(),
            Self::Entra(entra) => f.debug_tuple("Entra").field(entra).finish(),
        }
    }
}

impl Credentials {
    /// `true` when the login uses the federated authentication feature extension.
    pub fn is_federated(&self) -> bool {
        matches!(
            self,
            Self::AccessToken(_) | Self::FederatedAuthentication { .. } | Self::Entra(_)
        )
    }

    /// The FEDAUTH workflow byte for credentials whose token is acquired once the server sent FEDAUTHINFO.
    pub fn fed_auth_workflow(&self) -> Option<AdalWorkflow> {
        match self {
            Self::FederatedAuthentication { workflow } => Some(*workflow),
            Self::Entra(entra) => Some(entra.method.workflow()),
            _ => None,
        }
    }
}

/// Optional TDS features requested at login (TDS 7.4 feature extensions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Features {
    /// Ask for UTF-8 collation support.
    pub utf8: bool,
    /// Ask for the native `json` data type (SQL Server 2025, Azure SQL).
    pub json: bool,
    /// Ask for the native `vector` data type (SQL Server 2025, Azure SQL).
    pub vector: bool,
    /// Ask for data classification (sensitivity labels) metadata.
    pub data_classification: bool,
    /// Ask for session recovery data even without reconnection attempts ([`Config::connect_retry_count`] 0).
    /// It is always requested when reconnection is on.
    pub session_recovery: bool,
    /// Accept Enhanced Routing: a redirection to another server that also names the database (Azure SQL).
    pub enhanced_routing: bool,
    /// Describe the client to the server (`USERAGENT`): `ironsql|<version>|<os>|<architecture>`.
    pub user_agent: bool,
}

impl Default for Features {
    fn default() -> Self {
        Self {
            utf8: true,
            json: true,
            vector: true,
            data_classification: false,
            session_recovery: false,
            enhanced_routing: true,
            user_agent: true,
        }
    }
}

/// Configuration of a connection to SQL Server.
#[derive(Debug, Clone)]
pub struct Config {
    /// Host name or address of the server.
    pub host: String,
    /// TCP port. When `None`, the port is [`DEFAULT_PORT`], or resolved through SQL Server Browser for a named instance.
    pub port: Option<u16>,
    /// Named instance (`host\instance`).
    pub instance: Option<String>,
    pub transport: SqlTransport,
    /// The named pipe, without `\\host\pipe\`. When `None`, that of the instance.
    pub pipe_name: Option<String>,
    /// Initial database.
    pub database: Option<String>,
    pub credentials: Credentials,
    pub encryption: EncryptionMode,
    /// Accept any server certificate. Insecure: use for development only. [`EncryptionMode::Strict`] ignores it, as
    /// SqlClient does: give it a [`Self::server_certificate`] or a [`Self::server_certificate_sha256`] instead.
    pub trust_server_certificate: bool,
    /// Host name expected in the server certificate, when different from `host`.
    pub host_name_in_certificate: Option<String>,
    /// Path to a PEM or DER file with the CA (or self-signed server) certificate to trust.
    pub server_certificate: Option<String>,
    /// SHA-256 thumbprint of the one server certificate to accept (`Server Certificate SHA256`). It replaces chain
    /// and host name validation (and `TrustServerCertificate`): the server must present exactly this certificate
    /// and prove it holds its key, as a gateway logging in for a client checks the target it was given.
    pub server_certificate_sha256: Option<[u8; 32]>,
    /// Asked about a server certificate that does not pass validation, instead of failing at once. It is not asked about
    /// certificates that need no decision: valid, pinned, or trusted by these settings. It may take its time: the connect
    /// timeout stops meanwhile. Only `ironsql-tokio` asks, with its rustls backend; elsewhere the connection fails, as
    /// without this.
    pub certificate_validation: Option<CertificateValidation>,
    pub application_name: String,
    /// Client computer name sent at login (`Workstation ID`).
    pub workstation_id: String,
    /// Initial language.
    pub language: Option<String>,
    /// Requested TDS packet size, in bytes. An encrypted connection asks for 16,383 at most (16,368 with MARS), so
    /// that each packet fits in a TLS record ([`ironsql_pdu::packet::max_packet_size`]).
    pub packet_size: u32,
    pub application_intent: ApplicationIntent,
    /// Maximum time to establish the connection; zero for no limit, as in SqlClient (`Connect Timeout=0`).
    pub connect_timeout: Duration,
    /// Maximum number of routing redirections followed (Azure SQL gateway, Always On read-only routing).
    pub max_redirections: u8,
    /// Requests Multiple Active Result Sets: several requests in flight on one connection, each in its own
    /// [MC-SMP] session.
    pub mars: bool,
    /// Reconnections attempted when a connection is found dead before a request, restoring its session
    /// (connection resiliency, through the SESSIONRECOVERY feature). 0 turns reconnection off.
    pub connect_retry_count: u8,
    /// Delay between reconnection attempts, after the first one, which is immediate.
    pub connect_retry_interval: Duration,
    /// Tries every address of the host at once and keeps the first connection established, as for availability
    /// group listeners spanning several subnets. Otherwise the addresses are tried one after another.
    pub multi_subnet_failover: bool,
    /// The database mirroring partner, written as in `Server`, to try when the server cannot be reached or says that it
    /// is the mirror (`Failover Partner`). The server has half of the connect timeout then. Not over a stream of the
    /// caller.
    pub failover_partner: Option<String>,
    pub features: Features,
    /// Always Encrypted (`Column Encryption Setting=Enabled`): asks for column encryption at login, then decrypts
    /// encrypted columns and encrypts the parameters of encrypted columns with the column encryption keys its key
    /// store providers decrypt.
    pub column_encryption: Option<ColumnEncryption>,
    /// Whom [`SspiCredentials`] without a user name stand for. `None` is the user of the thread that starts the
    /// connection: the clients ask once ([`Config::keep_current_user`]), and log in as that user again when they
    /// reconnect.
    pub current_user: Option<WindowsUser>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: String::from("localhost"),
            port: None,
            instance: None,
            transport: SqlTransport::default(),
            pipe_name: None,
            database: None,
            credentials: Credentials::default(),
            encryption: EncryptionMode::default(),
            trust_server_certificate: false,
            host_name_in_certificate: None,
            server_certificate: None,
            server_certificate_sha256: None,
            certificate_validation: None,
            application_name: String::from("ironsql"),
            workstation_id: default_workstation_id(),
            language: None,
            packet_size: 4096,
            application_intent: ApplicationIntent::default(),
            connect_timeout: Duration::from_secs(15),
            max_redirections: 5,
            mars: false,
            connect_retry_count: 1,
            connect_retry_interval: Duration::from_secs(10),
            multi_subnet_failover: false,
            failover_partner: None,
            features: Features::default(),
            column_encryption: None,
            current_user: None,
        }
    }
}

fn default_workstation_id() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("localhost"))
}

impl Config {
    /// When the login is for the current Windows user, notes who that is now ([`Config::current_user`]), unless it was
    /// done: later, another thread may go on with the connection, or this one may run as another user.
    pub fn keep_current_user(&mut self) -> ConnectorResult<()> {
        if let Credentials::Sspi(credentials) = &self.credentials
            && credentials.username.is_empty()
            && self.current_user.is_none()
        {
            self.current_user = WindowsUser::current()?;
        }
        Ok(())
    }

    /// The Windows user to log in as, once [`Config::keep_current_user`] noted them.
    pub fn windows_user(&self) -> Option<&WindowsUser> {
        match &self.credentials {
            Credentials::Sspi(credentials) if credentials.username.is_empty() => self.current_user.as_ref(),
            _ => None,
        }
    }

    /// Points the configuration at the server a routing ENVCHANGE names: its host and port, and its database with
    /// Enhanced Routing. The TLS server name and SPN follow the new host.
    pub fn follow_routing(&mut self, routing: &RoutingInfo) {
        self.host.clone_from(&routing.host);
        self.port = Some(routing.port);
        self.instance = None;
        self.transport = SqlTransport::Tcp;
        self.pipe_name = None;
        if let Some(database) = routing.database.as_ref().filter(|d| !d.is_empty()) {
            self.database = Some(database.clone());
        }
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Parses an ADO.NET-style connection string, such as
    /// `Server=tcp:db.example.com,1433;Database=app;User Id=sa;Password=...;Encrypt=Strict`.
    ///
    /// Recognized keys (case-insensitive): `Server`/`Data Source`/`Address`/`Addr`/`Network Address`,
    /// `Database`/`Initial Catalog`, `User Id`/`UID`/`User`, `Password`/`PWD`,
    /// `Integrated Security`/`Trusted_Connection`, `Authentication`, `Domain`, `KDC`/`KDC URL`/`KDC Proxy`
    /// (`tcp://`, `udp://`, or a KDC proxy at `https://`), `KDC Proxy Certificate`, `Server SPN`,
    /// `Channel Binding`, `SSPI Library` (`auto`, `sspi-rs`, `system`), `Encrypt`, `TrustServerCertificate`, `HostNameInCertificate`, `ServerCertificate`,
    /// `Application Name`/`App`, `Workstation ID`/`WSID`, `Current Language`/`Language`, `Packet Size`,
    /// `ApplicationIntent`, `Connect Timeout`/`Connection Timeout`/`Timeout`, `Access Token`,
    /// `Network Library`/`Network`/`Net` (`dbmssocn` for TCP, `dbnmpntw` for named pipes, unless the server says
    /// which), `MultipleActiveResultSets`/`MARS Connection`, `ConnectRetryCount` (0 to 255), `ConnectRetryInterval`
    /// (seconds, 1 to 60), `MultiSubnetFailover`, `Failover Partner`.
    /// Unknown keys are ignored. The last value of a key wins, whichever of its names is used, and an empty one
    /// (`Encrypt=;`) stands for the default, except for `Server Certificate SHA256`, where it is an error.
    ///
    /// Errors name a key, and never repeat its value: when a semicolon is missing, a password may be part of it.
    pub fn from_connection_string(s: &str) -> ConnectorResult<Self> {
        let mut config = Self::default();
        let mut username = None;
        let mut password = None;
        let mut integrated = false;
        let mut authentication = None;
        let mut domain = None;
        let mut kdc_url = None;
        let mut kdc_proxy_certificate = None;
        let mut kdc_proxy_exclude_system_roots = false;
        let mut spn = None;
        let mut channel_binding = None;
        let mut backend = SspiBackend::default();
        let mut access_token = None;
        let mut network_library = SqlTransport::Auto;

        for (key, value) in parse_pairs(s)? {
            match canonical_key(&key).as_str() {
                "server" | "datasource" | "address" | "addr" | "networkaddress" => config.set_server(&value)?,
                "database" | "initialcatalog" => config.database = Some(value),
                "userid" | "uid" | "user" | "username" => username = Some(value),
                "password" | "pwd" => password = Some(value),
                "integratedsecurity" | "trusted_connection" => integrated = parse_bool(&key, &value, true)?,
                "authentication" => authentication = Some(value),
                "domain" => domain = Some(value),
                "kdc" | "kdcurl" | "kdcproxy" | "kdcproxyurl" => kdc_url = Some(value),
                "kdcproxycertificate" => kdc_proxy_certificate = Some(value),
                "kdcproxyexcludesystemroots" => kdc_proxy_exclude_system_roots = parse_bool(&key, &value, false)?,
                "serverspn" | "spn" => spn = Some(value),
                "channelbinding" => channel_binding = Some(parse_bool(&key, &value, false)?),
                "sspilibrary" | "sspibackend" | "sspiprovider" => backend = value.parse()?,
                "encrypt" => config.encryption = value.parse()?,
                "trustservercertificate" => config.trust_server_certificate = parse_bool(&key, &value, false)?,
                "columnencryptionsetting" => {
                    config.column_encryption = match value.to_ascii_lowercase().as_str() {
                        "enabled" => Some(config.column_encryption.take().unwrap_or_default()),
                        "disabled" => None,
                        _ => {
                            return Err(ConnectorError::config(
                                "invalid Column Encryption Setting (Enabled or Disabled)",
                            ));
                        }
                    }
                }
                "multipleactiveresultsets" | "marsconnection" | "mars" => {
                    config.mars = parse_bool(&key, &value, false)?
                }
                "hostnameincertificate" => config.host_name_in_certificate = Some(value),
                "servercertificate" => config.server_certificate = Some(value),
                "servercertificatesha256" | "servercertificatethumbprint" => {
                    config.server_certificate_sha256 =
                        Some(crate::certificate::parse_sha256(&value).ok_or_else(|| {
                            ConnectorError::config(format!(
                                "{key} must be a SHA-256 thumbprint (64 hexadecimal digits)"
                            ))
                        })?);
                }
                "applicationname" | "app" => config.application_name = value,
                "workstationid" | "wsid" => config.workstation_id = value,
                "currentlanguage" | "language" => config.language = Some(value),
                "packetsize" => {
                    config.packet_size = value
                        .parse()
                        .map_err(|_| ConnectorError::config(format!("invalid number for `{key}`")))?;
                }
                "networklibrary" | "network" | "net" => {
                    network_library = match value.to_ascii_lowercase().as_str() {
                        "dbmssocn" => SqlTransport::Tcp,
                        "dbnmpntw" | "dbmslpcn" => SqlTransport::NamedPipe,
                        _ => return Err(ConnectorError::config("unknown Network Library (dbmssocn or dbnmpntw)")),
                    };
                }
                "applicationintent" => {
                    config.application_intent = match value.to_ascii_lowercase().as_str() {
                        "readonly" => ApplicationIntent::ReadOnly,
                        "readwrite" => ApplicationIntent::ReadWrite,
                        _ => {
                            return Err(ConnectorError::config(
                                "unknown ApplicationIntent (ReadOnly or ReadWrite)",
                            ));
                        }
                    };
                }
                "connecttimeout" | "connectiontimeout" | "timeout" => {
                    let secs: u64 = value
                        .parse()
                        .map_err(|_| ConnectorError::config(format!("invalid number of seconds for `{key}`")))?;
                    config.connect_timeout = Duration::from_secs(secs);
                }
                "accesstoken" => access_token = Some(value),
                "connectretrycount" => {
                    config.connect_retry_count = value
                        .parse()
                        .map_err(|_| ConnectorError::config("invalid ConnectRetryCount (0 to 255)"))?;
                }
                "connectretryinterval" => {
                    let secs = value
                        .parse::<u64>()
                        .ok()
                        .filter(|secs| (1..=60).contains(secs))
                        .ok_or_else(|| ConnectorError::config("invalid ConnectRetryInterval (1 to 60 seconds)"))?;
                    config.connect_retry_interval = Duration::from_secs(secs);
                }
                "multisubnetfailover" => config.multi_subnet_failover = parse_bool(&key, &value, false)?,
                "failoverpartner" => {
                    Self::default()
                        .set_server(&value)
                        .map_err(|_| ConnectorError::config("invalid Failover Partner"))?;
                    config.failover_partner = Some(value);
                }
                // Not its name: it may be the end of a password with a semicolon.
                _ => tracing::debug!("ignoring an unknown connection string key"),
            }
        }

        if config.transport == SqlTransport::Auto {
            config.transport = network_library;
        }

        let entra = authentication.as_deref().and_then(EntraMethod::from_keyword);
        let package = match authentication.as_deref().map(str::to_ascii_lowercase).as_deref() {
            _ if entra.is_some() => None,
            None | Some("sqlpassword" | "sql password") => None,
            Some("ntlm") => Some(SspiPackage::Ntlm),
            Some("kerberos") => Some(SspiPackage::Kerberos),
            Some("negotiate" | "windows") => Some(SspiPackage::Negotiate),
            Some(_) => return Err(ConnectorError::config("unsupported Authentication")),
        };

        config.credentials = if let Some(token) = access_token {
            if entra.is_some() {
                return Err(ConnectorError::config(
                    "`Access Token` cannot be combined with an ActiveDirectory Authentication method",
                ));
            }
            Credentials::AccessToken(token)
        } else if let Some(method) = entra {
            Credentials::Entra(EntraCredentials {
                method,
                user_id: username,
                password,
            })
        } else if integrated || package.is_some() {
            Credentials::Sspi(SspiCredentials {
                package: package.unwrap_or_default(),
                backend,
                username: username.unwrap_or_default(),
                password: password.unwrap_or_default(),
                domain,
                kdc_url,
                kdc_proxy_certificate,
                kdc_proxy_exclude_system_roots,
                spn,
                // On by default over TDS 8.0, where SQL Server 2022 with Extended Protection accepts the
                // `tls-server-end-point` binding; off over TDS 7.x, where it expects `tls-unique` instead.
                channel_binding: channel_binding.unwrap_or(config.encryption == EncryptionMode::Strict),
            })
        } else {
            Credentials::SqlServer {
                username: username.unwrap_or_default(),
                password: password.unwrap_or_default(),
            }
        };

        Ok(config)
    }

    /// Sets host, instance, port and transport from a `Server` value: `[tcp:]host[\instance][,port]`, or a named
    /// pipe, `np:\\host\pipe\name`, `np:host\instance` or `lpc:host\instance`.
    pub fn set_server(&mut self, value: &str) -> ConnectorResult<()> {
        let mut value = value.trim();
        let mut transport = SqlTransport::Auto;
        if let Some(rest) = strip_prefix_ignore_case(value, "tcp:") {
            value = rest.trim();
            transport = SqlTransport::Tcp;
        } else if let Some(rest) =
            strip_prefix_ignore_case(value, "np:").or_else(|| strip_prefix_ignore_case(value, "lpc:"))
        {
            // `lpc` is shared memory, whose protocol is not public. The instance's pipe is as local.
            value = rest.trim();
            transport = SqlTransport::NamedPipe;
        } else if value.contains(':') && !value.starts_with('[') && value.matches(':').count() == 1 {
            return Err(ConnectorError::config(
                "unsupported protocol in the server (tcp, np or lpc)",
            ));
        }

        if let Some(path) = value.strip_prefix(r"\\") {
            let mut parts = path.splitn(3, '\\');
            let (Some(host), Some(pipe), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
                return Err(invalid_pipe());
            };
            if !pipe.eq_ignore_ascii_case("pipe") || name.is_empty() {
                return Err(invalid_pipe());
            }
            self.host = local_host(host);
            self.port = None;
            self.instance = None;
            self.transport = SqlTransport::NamedPipe;
            self.pipe_name = Some(name.to_owned());
            return Ok(());
        }

        let (rest, port) = match value.rsplit_once(',') {
            Some((rest, port)) => {
                let port = port
                    .trim()
                    .parse()
                    .map_err(|_| ConnectorError::config("invalid port in the server"))?;
                (rest, Some(port))
            }
            None => (value, None),
        };

        let (host, instance) = match rest.split_once('\\') {
            Some((host, instance)) => (host, Some(instance.trim().to_owned())),
            None => (rest, None),
        };

        let host = host.trim().trim_start_matches('[').trim_end_matches(']');
        self.host = local_host(host);
        self.instance = instance.filter(|i| !i.is_empty() && !i.eq_ignore_ascii_case("MSSQLSERVER"));
        self.port = port;
        self.transport = transport;
        self.pipe_name = None;
        Ok(())
    }

    /// The named pipe to connect to, without `\\host\pipe\`: the given one, or that of the instance.
    pub fn effective_pipe_name(&self) -> String {
        match (&self.pipe_name, &self.instance) {
            (Some(name), _) => name.clone(),
            (None, Some(instance)) => format!(r"MSSQL${}\sql\query", instance.to_ascii_uppercase()),
            (None, None) => String::from(r"sql\query"),
        }
    }

    /// Whether the server certificate is not validated: [`Self::trust_server_certificate`], except with
    /// [`EncryptionMode::Strict`], which always validates it.
    pub fn accepts_any_certificate(&self) -> bool {
        self.trust_server_certificate && self.encryption != EncryptionMode::Strict
    }

    /// Host name to validate the server certificate against.
    pub fn tls_server_name(&self) -> &str {
        self.host_name_in_certificate.as_deref().unwrap_or(&self.host)
    }
}

/// The host of a `Server` value, whose names for this computer are all `localhost`.
fn local_host(host: &str) -> String {
    match host {
        "." | "(local)" | "" => String::from("localhost"),
        other => other.to_owned(),
    }
}

fn invalid_pipe() -> ConnectorError {
    ConnectorError::config(r"a named pipe is given as \\host\pipe\name")
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| value.get(prefix.len()..))
        .flatten()
}

fn parse_bool(key: &str, value: &str, sspi_allowed: bool) -> ConnectorResult<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" => Ok(true),
        "sspi" if sspi_allowed => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(ConnectorError::config(format!("invalid boolean for `{key}`"))),
    }
}

/// A key without its spaces and case, and the same for all its names.
fn canonical_key(key: &str) -> String {
    let normalized = key
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let canonical = match normalized.as_str() {
        "datasource" | "address" | "addr" | "networkaddress" => "server",
        "initialcatalog" => "database",
        "uid" | "user" | "username" => "userid",
        "pwd" => "password",
        "trusted_connection" => "integratedsecurity",
        "kdcurl" | "kdcproxy" | "kdcproxyurl" => "kdc",
        "spn" => "serverspn",
        "sspibackend" | "sspiprovider" => "sspilibrary",
        "marsconnection" | "mars" => "multipleactiveresultsets",
        "servercertificatethumbprint" => "servercertificatesha256",
        "app" => "applicationname",
        "wsid" => "workstationid",
        "language" => "currentlanguage",
        "connectiontimeout" | "timeout" => "connecttimeout",
        "loadbalancetimeout" => "connectionlifetime",
        _ => return normalized,
    };
    canonical.to_owned()
}

/// Splits a connection string into its key/value pairs (`key=value;...`, values optionally quoted), for keys that
/// other layers handle, such as pooling options.
///
/// A key whose last value is empty is left out, as if it was not given: it has its default, as in SqlClient.
pub fn connection_string_pairs(s: &str) -> ConnectorResult<Vec<(String, String)>> {
    parse_pairs(s)
}

fn parse_pairs(s: &str) -> ConnectorResult<Vec<(String, String)>> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    // Errors do not quote the string: what they would show may be a piece of a password.
    let no_value = || ConnectorError::config("malformed connection string: a key without `=` and a value");
    let mut chars = s.chars().peekable();

    loop {
        // Key: up to '=' ("==" escapes an equal sign).
        let mut key = String::new();
        loop {
            match chars.next() {
                Some('=') if chars.peek() == Some(&'=') => {
                    chars.next();
                    key.push('=');
                }
                Some('=') => break,
                Some(';') if key.trim().is_empty() => key.clear(),
                Some(';') => return Err(no_value()),
                Some(c) => key.push(c),
                None => {
                    if key.trim().is_empty() {
                        return Ok(pairs);
                    }
                    return Err(no_value());
                }
            }
        }

        // Value: quoted or up to ';'.
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let mut value = String::new();
        match chars.peek().copied() {
            Some(quote @ ('"' | '\'')) => {
                chars.next();
                loop {
                    match chars.next() {
                        Some(c) if c == quote && chars.peek() == Some(&quote) => {
                            chars.next();
                            value.push(quote);
                        }
                        Some(c) if c == quote => break,
                        Some(c) => value.push(c),
                        None => return Err(ConnectorError::config("unterminated quoted value")),
                    }
                }
                match chars.by_ref().find(|c| !c.is_whitespace()) {
                    None | Some(';') => {}
                    Some(_) => {
                        return Err(ConnectorError::config(
                            "malformed connection string: text after a closing quote (double the quotes inside a value)",
                        ));
                    }
                }
            }
            _ => {
                for c in chars.by_ref() {
                    if c == ';' {
                        break;
                    }
                    value.push(c);
                }
                value = value.trim().to_owned();
            }
        }

        let key = key.trim().to_owned();
        let canonical = canonical_key(&key);
        if value.is_empty() {
            if canonical == "servercertificatesha256" {
                // Without the pin asked for, the connection would be less protected than its author thinks.
                return Err(ConnectorError::config(format!("{key} is empty")));
            }
            pairs.retain(|(given, _)| canonical_key(given) != canonical);
        } else {
            pairs.push((key, value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sql_auth() {
        let config = Config::from_connection_string(
            "Server=tcp:db.example.com,1500;Initial Catalog=app;User ID=sa;Password=\"p;w=d\";Encrypt=Strict;\
             TrustServerCertificate=yes;Application Name=test",
        )
        .expect("valid connection string");

        assert_eq!(config.host, "db.example.com");
        assert_eq!(config.port, Some(1500));
        assert_eq!(config.database.as_deref(), Some("app"));
        assert_eq!(config.encryption, EncryptionMode::Strict);
        assert!(config.trust_server_certificate);
        assert_eq!(config.application_name, "test");
        match config.credentials {
            Credentials::SqlServer { username, password } => {
                assert_eq!(username, "sa");
                assert_eq!(password, "p;w=d");
            }
            other => panic!("unexpected credentials {other:?}"),
        }
    }

    /// The path of a KDC proxy may hold a token: logs only get its host.
    #[test]
    fn debug_hides_the_path_of_the_kdc_proxy() {
        let config = Config::from_connection_string(
            "Server=db;Integrated Security=true;User Id=alice;Password=x;KDC Proxy=https://gw:7171/jet/KdcProxy/secret",
        )
        .expect("valid connection string");
        let text = format!("{config:?}");
        assert!(text.contains("https://gw:7171/..."), "{text}");
        assert!(!text.contains("secret"), "{text}");
        assert_eq!(without_path("https://user:secret@gw?secret"), "https://gw/...");
        assert_eq!(without_path("secret"), "***");
    }

    #[test]
    fn parse_named_instance_and_sspi() {
        let config = Config::from_connection_string(
            "Data Source=.\\SQLEXPRESS;Integrated Security=SSPI;User Id=CONTOSO\\alice;Password=x;Authentication=Ntlm",
        )
        .expect("valid connection string");

        assert_eq!(config.host, "localhost");
        assert_eq!(config.instance.as_deref(), Some("SQLEXPRESS"));
        assert_eq!(config.port, None);
        match config.credentials {
            Credentials::Sspi(sspi) => {
                assert_eq!(sspi.package, SspiPackage::Ntlm);
                assert_eq!(sspi.username, "CONTOSO\\alice");
            }
            other => panic!("unexpected credentials {other:?}"),
        }
    }

    #[test]
    fn parse_kdc_proxy() {
        let config = Config::from_connection_string(
            "Server=db;Authentication=Kerberos;User Id=alice@CONTOSO.COM;Password=x;\
             KDC Proxy=https://gw.contoso.com/KdcProxy;KDC Proxy Certificate=C:\\ca.pem;\
             KDC Proxy Exclude System Roots=true",
        )
        .expect("valid connection string");
        match config.credentials {
            Credentials::Sspi(sspi) => {
                assert_eq!(sspi.kdc_url.as_deref(), Some("https://gw.contoso.com/KdcProxy"));
                assert_eq!(sspi.kdc_proxy_certificate.as_deref(), Some("C:\\ca.pem"));
                assert!(sspi.kdc_proxy_exclude_system_roots);
            }
            other => panic!("unexpected credentials {other:?}"),
        }
    }

    #[test]
    fn empty_values_are_defaults() {
        let config = Config::from_connection_string(
            "Server=db;User Id=sa;Password=x;HostNameInCertificate=;ServerCertificate= ;Encrypt=;Packet Size=;\
             Connect Timeout=\"\";Authentication=;TrustServerCertificate=;Application Name=;MultipleActiveResultSets=",
        )
        .unwrap();
        let default = Config::default();
        assert_eq!(config.tls_server_name(), "db");
        assert_eq!(config.server_certificate, None);
        assert_eq!(config.encryption, EncryptionMode::On);
        assert_eq!(config.packet_size, default.packet_size);
        assert_eq!(config.connect_timeout, default.connect_timeout);
        assert_eq!(config.application_name, default.application_name);
        assert!(matches!(config.credentials, Credentials::SqlServer { .. }));

        // The last value wins, whichever name it is given under.
        let config = Config::from_connection_string(
            "Database=a;Initial Catalog=;TrustServerCertificate=true;TrustServerCertificate=",
        )
        .unwrap();
        assert_eq!(config.database, None);
        assert!(!config.trust_server_certificate);
        let config = Config::from_connection_string("Database=a;Initial Catalog=b").unwrap();
        assert_eq!(config.database.as_deref(), Some("b"));

        // Not a pin that is silently not checked.
        assert!(Config::from_connection_string("Server=db;Server Certificate SHA256=").is_err());
    }

    #[test]
    fn malformed_strings_are_refused_without_quoting_them() {
        for s in [
            // The password would have been cut at the second quote.
            "Server=db;Password=\"hunter\"2;Encrypt=Strict",
            "Server=db;Password='hunter'2",
            // A password with a semicolon, not quoted: what follows it was taken for a key, `Server=` with it.
            "Password=a;hunter2;Server=db",
            "Server=db;Password=a;hunter2",
            "Server=db;Password=\"hunter2",
        ] {
            let error = Config::from_connection_string(s).unwrap_err().to_string();
            assert!(!error.contains("hunter"), "{error}");
        }
        let config = Config::from_connection_string("Password=\"a\"\"b\" ; Server=db;;").unwrap();
        assert_eq!(config.host, "db");
        let Credentials::SqlServer { password, .. } = config.credentials else {
            panic!("expected a SQL Server login");
        };
        assert_eq!(password, "a\"b");
    }

    #[test]
    fn reject_bad_encrypt() {
        assert!(Config::from_connection_string("Server=x;Encrypt=maybe").is_err());
    }

    #[test]
    fn channel_binding_defaults_to_strict() {
        let binding = |extra: &str| {
            let config = Config::from_connection_string(&format!(
                "Server=db;User Id=EXAMPLE\\bob;Password=x;Authentication=Ntlm;{extra}"
            ))
            .unwrap();
            match config.credentials {
                Credentials::Sspi(sspi) => sspi.channel_binding,
                other => panic!("{other:?}"),
            }
        };
        assert!(binding("Encrypt=Strict"));
        assert!(!binding("Encrypt=Strict;Channel Binding=false"));
        assert!(!binding("Encrypt=true"));
        assert!(binding("Encrypt=true;ChannelBinding=true"));
        assert!(!binding(""));
    }

    #[test]
    fn sspi_library_selection() {
        let config = Config::from_connection_string(
            "Server=db;User Id=EXAMPLE\\bob;Password=x;Authentication=Ntlm;SSPI Library=system",
        )
        .unwrap();
        let Credentials::Sspi(sspi) = &config.credentials else {
            panic!("expected SSPI credentials");
        };
        assert_eq!(sspi.backend, SspiBackend::System);
        assert_eq!(sspi.backend.resolve(sspi), SspiBackend::System);

        let config = Config::from_connection_string("Server=db;Integrated Security=SSPI").unwrap();
        let Credentials::Sspi(sspi) = &config.credentials else {
            panic!("expected SSPI credentials");
        };
        assert_eq!(sspi.backend, SspiBackend::Auto);
        let expected = if SspiBackend::system_available() {
            SspiBackend::System
        } else {
            SspiBackend::Portable
        };
        assert_eq!(sspi.backend.resolve(sspi), expected);

        let with_user = SspiCredentials {
            username: String::from("bob@EXAMPLE.COM"),
            ..SspiCredentials::default()
        };
        assert_eq!(SspiBackend::Auto.resolve(&with_user), SspiBackend::Portable);
        assert_eq!("sspi-rs".parse::<SspiBackend>().unwrap(), SspiBackend::Portable);
        assert!("openssl".parse::<SspiBackend>().is_err());
    }

    #[test]
    fn servers_by_named_pipe() {
        for (server, host, instance, transport, pipe) in [
            (
                r"np:\\.\pipe\MSSQL$SALES\sql\query",
                "localhost",
                None,
                SqlTransport::NamedPipe,
                r"MSSQL$SALES\sql\query",
            ),
            (
                r"\\db\pipe\sql\query",
                "db",
                None,
                SqlTransport::NamedPipe,
                r"sql\query",
            ),
            (
                r"lpc:.\sqlexpress",
                "localhost",
                Some("sqlexpress"),
                SqlTransport::NamedPipe,
                r"MSSQL$SQLEXPRESS\sql\query",
            ),
            ("np:db", "db", None, SqlTransport::NamedPipe, r"sql\query"),
            (
                r"db\SALES",
                "db",
                Some("SALES"),
                SqlTransport::Auto,
                r"MSSQL$SALES\sql\query",
            ),
            ("tcp:db", "db", None, SqlTransport::Tcp, r"sql\query"),
        ] {
            let config = Config::from_connection_string(&format!("Server={server}")).unwrap();
            assert_eq!(
                (
                    config.host.as_str(),
                    config.instance.as_deref(),
                    config.port,
                    config.transport
                ),
                (host, instance, None, transport),
                "{server}"
            );
            assert_eq!(config.effective_pipe_name(), pipe, "{server}");
        }
        for server in [r"\\db", r"\\db\share\x", r"np:\\db\pipe\", "http:db"] {
            assert!(
                Config::from_connection_string(&format!("Server={server}")).is_err(),
                "{server}"
            );
        }

        let transport = |s: &str| Config::from_connection_string(s).unwrap().transport;
        assert_eq!(transport("Network Library=dbnmpntw;Server=db"), SqlTransport::NamedPipe);
        assert_eq!(transport("Server=tcp:db;Network Library=dbnmpntw"), SqlTransport::Tcp);
        assert!(Config::from_connection_string("Network Library=dbmsrpcn").is_err());
    }

    /// Without the semicolon before it, the password is part of a value: errors name the key only.
    #[test]
    fn errors_do_not_repeat_values() {
        for (key, value) in [
            ("Server", "db,1433"),
            ("Server", "db:1433"),
            ("Encrypt", "true"),
            ("TrustServerCertificate", "true"),
            ("Integrated Security", "SSPI"),
            ("SSPI Library", "auto"),
            ("Authentication", "Ntlm"),
            ("Column Encryption Setting", "Enabled"),
            ("Packet Size", "4096"),
            ("Network Library", "dbmssocn"),
            ("ApplicationIntent", "ReadOnly"),
            ("Connect Timeout", "15"),
            ("ConnectRetryCount", "1"),
            ("ConnectRetryInterval", "10"),
        ] {
            let error =
                Config::from_connection_string(&format!("{key}={value} Password=secret;Database=app")).unwrap_err();
            let text = format!("{error} {error:?}");
            assert!(!text.contains("secret"), "{text}");
            assert!(text.to_lowercase().contains(&key.to_lowercase()), "{key}: {text}");
        }
    }
}
