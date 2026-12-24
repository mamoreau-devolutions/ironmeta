use crate::RdpFile;

/// What is known of a `.rdp` file. `None` is for what the file does not say: the client has its own default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RdpSettings {
    /// The host to connect to, without its port (`full address`). Behind a connection broker, it is the broker.
    pub host: Option<String>,
    /// From the address or `server port`.
    pub port: Option<u16>,
    /// The host to connect to instead of [`host`](Self::host), which stays the name to show and to check.
    pub alternate_host: Option<String>,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub remote_app: Option<RemoteApp>,
    pub gateway: Gateway,
    pub display: Display,
    pub redirection: Redirection,
    /// What the connection broker finds the collection by (`loadbalanceinfo`).
    pub load_balance_info: Option<String>,
    pub workspace_id: Option<String>,
    /// 0: connect though the server is not who it should be, 1: do not, 2: ask, 3: no check was asked for.
    pub authentication_level: Option<i64>,
    /// CredSSP, which is Network Level Authentication.
    pub credssp: Option<bool>,
    /// Microsoft Entra ID instead of a Windows login.
    pub entra_id: Option<bool>,
    pub kdc_proxy: Option<String>,
    pub prompt_for_credentials: Option<bool>,
}

/// The program that a RemoteApp starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteApp {
    /// Its alias, as in `||wordpad`, or its path.
    pub program: String,
    /// For the user.
    pub name: Option<String>,
    pub command_line: Option<String>,
    /// A file that the program opens.
    pub file: Option<String>,
}

/// The RD gateway. [`GatewayUsage`](crate::GatewayUsage) has the numbers of `usage`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gateway {
    pub host: Option<String>,
    pub usage: Option<i64>,
    pub credentials_source: Option<i64>,
    /// The same credentials for the gateway and the server.
    pub shares_credentials: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Display {
    pub is_full_screen: Option<bool>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    /// Bits of a pixel.
    pub color_depth: Option<i64>,
    /// All monitors.
    pub multi_monitor: Option<bool>,
    /// The size follows that of the window.
    pub dynamic_resolution: Option<bool>,
}

/// What of the client's computer the server gets to use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Redirection {
    pub clipboard: Option<bool>,
    pub printers: Option<bool>,
    pub smart_cards: Option<bool>,
    pub com_ports: Option<bool>,
    pub webauthn: Option<bool>,
    /// `*` for all, or `C:\;D:\;DynamicDrives`.
    pub drives: Option<String>,
    pub cameras: Option<String>,
    pub usb_devices: Option<String>,
    /// The sound is played here (0), there (1), or not at all (2).
    pub audio_mode: Option<i64>,
    pub audio_capture: Option<bool>,
}

/// `host`, `host:3389`, `[::1]:3389` or `::1`.
fn split_address(address: &str) -> (Option<String>, Option<u16>) {
    let address = address.trim();
    let (host, port) = match address.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((host, rest)) => (host, rest.strip_prefix(':')),
        None => match address.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            _ => (address, None),
        },
    };
    let port = port.and_then(|port| port.trim().parse().ok());
    (Some(host.to_owned()).filter(|host| !host.is_empty()), port)
}

impl RdpSettings {
    pub(crate) fn read(file: &RdpFile) -> Self {
        let text = |name: &str| file.text(name).map(str::to_owned);
        let flag = |name: &str| file.flag(name);
        let integer = |name: &str| file.integer(name);
        let (host, port) = file.text("full address").map(split_address).unwrap_or_default();
        Self {
            host,
            port: port.or_else(|| integer("server port").and_then(|port| port.try_into().ok())),
            alternate_host: file.text("alternate full address").and_then(|a| split_address(a).0),
            username: text("username"),
            domain: text("domain"),
            remote_app: flag("remoteapplicationmode").unwrap_or(false).then(|| RemoteApp {
                program: text("remoteapplicationprogram").unwrap_or_default(),
                name: text("remoteapplicationname"),
                command_line: text("remoteapplicationcmdline"),
                file: text("remoteapplicationfile"),
            }),
            gateway: Gateway {
                host: text("gatewayhostname"),
                usage: integer("gatewayusagemethod"),
                credentials_source: integer("gatewaycredentialssource"),
                shares_credentials: flag("promptcredentialonce"),
            },
            display: Display {
                is_full_screen: integer("screen mode id").map(|mode| mode == 2),
                width: integer("desktopwidth"),
                height: integer("desktopheight"),
                color_depth: integer("session bpp"),
                multi_monitor: flag("use multimon"),
                dynamic_resolution: flag("dynamic resolution"),
            },
            redirection: Redirection {
                clipboard: flag("redirectclipboard"),
                printers: flag("redirectprinters"),
                smart_cards: flag("redirectsmartcards"),
                com_ports: flag("redirectcomports"),
                webauthn: flag("redirectwebauthn"),
                drives: text("drivestoredirect"),
                cameras: text("camerastoredirect"),
                usb_devices: text("usbdevicestoredirect"),
                audio_mode: integer("audiomode"),
                audio_capture: flag("audiocapturemode"),
            },
            load_balance_info: text("loadbalanceinfo"),
            workspace_id: text("workspace id"),
            authentication_level: integer("authentication level"),
            credssp: flag("enablecredsspsupport"),
            entra_id: flag("enablerdsaadauth"),
            kdc_proxy: text("kdcproxyname"),
            prompt_for_credentials: flag("prompt for credentials"),
        }
    }
}
