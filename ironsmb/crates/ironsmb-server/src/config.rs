//! Server configuration.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use ironsmb_crypto::{Cipher, SigningAlgorithm};
use ironsmb_pdu::Dialect;

use crate::kerberos::KerberosService;
use crate::pipe::PipeFactory;

/// A user the server accepts.
#[derive(Clone)]
pub struct User {
    /// User name, matched case-insensitively against that of the client.
    pub username: String,
    /// Domain of the account: the user logs in as `user`, and also as `DOMAIN\user` when set. Windows' own client always
    /// sends one, so it needs it.
    pub domain: Option<String>,
    pub password: String,
}

impl User {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            domain: None,
            password: password.into(),
        }
    }

    #[must_use]
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A disk share backed by a local directory.
#[derive(Debug, Clone)]
pub struct Share {
    /// Share name, matched case-insensitively.
    pub name: String,
    /// Directory the share exposes.
    pub path: PathBuf,
    /// Requires encryption for this share (`SMB2_SHAREFLAG_ENCRYPT_DATA`, 3.x only).
    pub encrypt: bool,
    /// Rejects writes with `STATUS_ACCESS_DENIED`.
    pub read_only: bool,
    /// Description returned by share enumeration.
    pub remark: String,
    /// Makes the share a DFS root ([MS-DFSC]), even without links.
    pub dfs_root: bool,
    /// DFS links of a DFS root share.
    pub dfs_links: Vec<DfsLink>,
    /// A continuously available share (`SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY`): its opens can be persistent,
    /// when the server grants persistent handles.
    pub continuously_available: bool,
    /// Asks clients to compress reads and writes (`SMB2_SHAREFLAG_COMPRESS_DATA`), when the connection
    /// negotiated compression.
    pub compress_data: bool,
}

/// A domain whose DFS referrals the server answers as one of its domain controllers.
#[derive(Debug, Clone, Default)]
pub struct DfsDomain {
    /// Fully qualified name (`corp.example`); the NetBIOS name is the first label, upper case.
    pub name: String,
    /// Domain controllers listed in DC referrals (host names).
    pub controllers: Vec<String>,
    /// Domain-based namespaces: name and root targets (`\\server\share`).
    pub namespaces: Vec<(String, Vec<String>)>,
}

impl DfsDomain {
    pub fn new(name: &str, controllers: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            name: name.to_owned(),
            controllers: controllers.into_iter().map(Into::into).collect(),
            namespaces: Vec::new(),
        }
    }

    /// Adds a domain-based namespace `\\<domain>\<name>` whose root is on `targets` (`\\server\share`).
    #[must_use]
    pub fn with_namespace(mut self, name: &str, targets: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.namespaces
            .push((name.to_owned(), targets.into_iter().map(Into::into).collect()));
        self
    }

    /// The NetBIOS name of the domain.
    pub fn netbios_name(&self) -> String {
        self.name.split('.').next().unwrap_or_default().to_uppercase()
    }

    /// `true` when `name` is the domain, by either name.
    pub fn is(&self, name: &str) -> bool {
        name.eq_ignore_ascii_case(&self.name) || name.eq_ignore_ascii_case(&self.netbios_name())
    }
}

/// A DFS link: a path of a DFS root share whose content lives elsewhere.
#[derive(Debug, Clone)]
pub struct DfsLink {
    /// Path inside the share, `\`-separated.
    pub path: String,
    /// Targets, such as `\\server\share\dir`, in order of preference.
    pub targets: Vec<String>,
    /// The target set of each target, 0 for the first ([MS-DFSC] 2.2.5.4 `TargetSetBoundary`).
    pub target_sets: Vec<usize>,
    /// Seconds clients keep the referral.
    pub time_to_live: u32,
    /// `TargetFailback` ([MS-DFSC] 2.2.4): clients go back to the first target set when they refresh it.
    pub target_failback: bool,
}

impl Share {
    pub fn new(name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            path: path.into(),
            encrypt: false,
            read_only: false,
            remark: String::new(),
            dfs_root: false,
            dfs_links: Vec::new(),
            compress_data: false,
            continuously_available: false,
        }
    }

    /// Makes the share continuously available, for persistent handles.
    #[must_use]
    pub fn continuously_available(mut self) -> Self {
        self.continuously_available = true;
        self
    }

    /// Asks clients to compress reads and writes (`SMB2_SHAREFLAG_COMPRESS_DATA`).
    #[must_use]
    pub fn compressed(mut self) -> Self {
        self.compress_data = true;
        self
    }

    #[must_use]
    pub fn with_remark(mut self, remark: impl Into<String>) -> Self {
        self.remark = remark.into();
        self
    }

    /// Makes the share a DFS root.
    #[must_use]
    pub fn dfs_root(mut self) -> Self {
        self.dfs_root = true;
        self
    }

    /// Adds a DFS link (and makes the share a DFS root): requests for `path` and below get
    /// `STATUS_PATH_NOT_COVERED`, and referrals send the client to `targets` (`\\server\share[\path]`).
    #[must_use]
    pub fn with_dfs_link<T: Into<String>>(self, path: &str, targets: impl IntoIterator<Item = T>) -> Self {
        self.with_dfs_target_sets(path, [targets], 300, false)
    }

    /// Adds a DFS link whose targets come in target sets, in order of preference ([MS-DFSC] 3.2.1.1), kept by
    /// clients for `time_to_live` seconds, with `TargetFailback` when `target_failback`.
    #[must_use]
    pub fn with_dfs_target_sets<T: Into<String>, S: IntoIterator<Item = T>>(
        mut self,
        path: &str,
        sets: impl IntoIterator<Item = S>,
        time_to_live: u32,
        target_failback: bool,
    ) -> Self {
        let path = path
            .split(['\\', '/'])
            .filter(|c| !c.is_empty())
            .collect::<Vec<_>>()
            .join("\\");
        let mut targets = Vec::new();
        let mut target_sets = Vec::new();
        for (set, members) in sets.into_iter().enumerate() {
            for target in members {
                targets.push(format!(
                    "\\{}",
                    target.into().trim_start_matches(['\\', '/']).replace('/', "\\")
                ));
                target_sets.push(set);
            }
        }
        self.dfs_links.push(DfsLink {
            path,
            targets,
            target_sets,
            time_to_live,
            target_failback,
        });
        self.dfs_root = true;
        self
    }

    /// `true` for a DFS root share.
    pub fn is_dfs(&self) -> bool {
        self.dfs_root
    }

    /// The link that covers the path made of `components`, with the number of components it spans.
    pub(crate) fn find_link(&self, components: &[&str]) -> Option<(&DfsLink, usize)> {
        self.dfs_links.iter().find_map(|link| {
            let parts: Vec<&str> = link.path.split('\\').collect();
            let covered =
                parts.len() <= components.len() && parts.iter().zip(components).all(|(a, b)| a.eq_ignore_ascii_case(b));
            covered.then_some((link, parts.len()))
        })
    }

    #[must_use]
    pub fn encrypted(mut self) -> Self {
        self.encrypt = true;
        self
    }

    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }
}

/// Server configuration.
#[derive(Clone)]
pub struct ServerConfig {
    /// Dialects the server accepts; it selects the highest one the client also offers.
    pub dialects: Vec<Dialect>,
    pub server_guid: [u8; 16],
    /// NetBIOS/DNS name of the server, used as the NTLM target name.
    pub computer_name: String,
    /// Requires every session to sign (`SMB2_NEGOTIATE_SIGNING_REQUIRED`).
    pub require_signing: bool,
    /// Encrypts every session (`SMB2_SESSION_FLAG_ENCRYPT_DATA`), for 3.x dialects.
    pub encrypt_sessions: bool,
    /// Ciphers in order of preference; empty disables encryption.
    pub ciphers: Vec<Cipher>,
    /// Signing algorithms in order of preference (3.1.1 negotiation).
    pub signing_algorithms: Vec<SigningAlgorithm>,
    /// Grants large MTU (multi-credit requests) for 2.1 and later.
    pub large_mtu: bool,
    /// The most credits a client may hold (512 by default, one at least): with large MTU, each is worth 64 KiB of a
    /// read or a write.
    pub max_credits: u32,
    /// Largest read, write and transaction, when large MTU is granted.
    pub max_io_size: u32,
    /// How long a session stays valid after it authenticates. Requests on an expired session fail with
    /// `STATUS_NETWORK_SESSION_EXPIRED` until the client reauthenticates ([MS-SMB2] 3.3.5.2.9). `None` (the
    /// default) never expires sessions.
    pub session_lifetime: Option<Duration>,
    /// How long a client may take to log in, 45 seconds by default as on Windows: a connection on which nobody has
    /// by then is closed ([MS-SMB2] 3.3.6.3).
    pub login_timeout: Duration,
    /// Grants leases (`SMB2_GLOBAL_CAP_LEASING`) for 2.1 and later.
    pub leasing: bool,
    /// Grants leases on directories (`SMB2_GLOBAL_CAP_DIRECTORY_LEASING`) for 3.x, when `leasing` is set: read or
    /// read and handle caching, whose read caching breaks when an entry of the directory changes.
    pub directory_leasing: bool,
    /// How long an open waits for the holders of an oplock or a lease to acknowledge its break, before they
    /// lose it ([MS-SMB2] 3.3.2.1: 35 seconds by default).
    pub oplock_break_timeout: Duration,
    /// Grants durable handles: opens holding a batch oplock or a lease with handle caching that survive the loss
    /// of their connection ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.10).
    pub durable_handles: bool,
    /// Grants persistent handles (`SMB2_GLOBAL_CAP_PERSISTENT_HANDLES`, 3.x) on continuously available shares:
    /// durable handles that need no oplock or lease ([MS-SMB2] 3.3.5.9.10).
    pub persistent_handles: bool,
    /// How long a durable open waits for its client after the connection broke, unless a version 2 request
    /// asks for less (up to 300 seconds).
    pub durable_handle_timeout: Duration,
    /// The most the server copies for one `FSCTL_SRV_COPYCHUNK`; `None` for a server that copies nothing.
    pub copy_limits: Option<ironsmb_pdu::copychunk::CopyLimits>,
    /// Lets clients bind more connections to their SMB 3.x sessions (`SMB2_GLOBAL_CAP_MULTI_CHANNEL`).
    pub multichannel: bool,
    /// Answers domain, DC and domain root referrals as a domain controller of this domain ([MS-DFSC] 3.2.5.5).
    pub dfs_domain: Option<DfsDomain>,
    /// Interfaces `FSCTL_QUERY_NETWORK_INTERFACE_INFO` reports; empty (the default) reports the address the client
    /// reached, RSS-capable at 10 Gbit/s. A port of 0 means the port of the connection.
    pub network_interfaces: Vec<ironsmb_pdu::network::NetworkInterfaceInfo>,
    /// Over QUIC, accepts a client's offer to rely on QUIC's TLS instead of SMB encryption
    /// (`DisableEncryptionOverSecureTransport`, [MS-SMB2] 3.3.5.4): its sessions and shares are not encrypted.
    pub disable_encryption_over_secure_transport: bool,
    /// Compression algorithms (3.1.1) and chaining the server supports; `None` disables compression. The server
    /// decompresses requests and compresses the READ responses that ask for it
    /// (`SMB2_READFLAG_REQUEST_COMPRESSED`).
    pub compression: Option<ironsmb_pdu::compression::CompressionContext>,
    pub users: Vec<User>,
    /// Accepts Kerberos clients that are one of `users`, realm included; NTLM only when `None`.
    pub kerberos: Option<KerberosService>,
    /// Accepts anonymous logins ([MS-SMB2] 3.3.5.5.3), with the access of any user. Nothing protects their sessions:
    /// they are refused where the server or the share encrypts.
    pub allow_anonymous: bool,
    /// Makes a guest of a user who is none of `users`, whatever the password, as anonymous logins are treated. A wrong
    /// password for one of `users` is still refused. The client must use NTLM.
    pub unknown_users_are_guests: bool,
    pub shares: Vec<Share>,
    /// Named pipes of `IPC$` served besides `srvsvc` ([`ServerConfig::with_pipe`]).
    pub pipes: Vec<(String, PipeFactory)>,
}

impl core::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("dialects", &self.dialects)
            .field("computer_name", &self.computer_name)
            .field("require_signing", &self.require_signing)
            .field("encrypt_sessions", &self.encrypt_sessions)
            .field("ciphers", &self.ciphers)
            .field("users", &self.users)
            .field("kerberos", &self.kerberos)
            .field("allow_anonymous", &self.allow_anonymous)
            .field("unknown_users_are_guests", &self.unknown_users_are_guests)
            .field("shares", &self.shares)
            .field("pipes", &self.pipes.iter().map(|(name, _)| name).collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        let mut server_guid = [0u8; 16];
        // A random GUID; a fixed one is good enough when no randomness is available.
        let _ = getrandom::fill(&mut server_guid);
        Self {
            dialects: Dialect::ALL.to_vec(),
            server_guid,
            computer_name: "IRONSMB-SERVER".to_owned(),
            require_signing: false,
            encrypt_sessions: false,
            ciphers: Cipher::PREFERENCE.to_vec(),
            signing_algorithms: vec![
                SigningAlgorithm::AesGmac,
                SigningAlgorithm::AesCmac,
                SigningAlgorithm::HmacSha256,
            ],
            large_mtu: true,
            max_credits: 512,
            max_io_size: 8 * 1024 * 1024,
            session_lifetime: None,
            login_timeout: Duration::from_secs(45),
            leasing: true,
            directory_leasing: true,
            oplock_break_timeout: Duration::from_secs(35),
            durable_handles: true,
            durable_handle_timeout: Duration::from_secs(60),
            persistent_handles: true,
            copy_limits: Some(ironsmb_pdu::copychunk::CopyLimits::default()),
            multichannel: true,
            dfs_domain: None,
            network_interfaces: Vec::new(),
            disable_encryption_over_secure_transport: false,
            compression: Some(ironsmb_pdu::compression::CompressionContext::supported()),
            users: Vec::new(),
            kerberos: None,
            allow_anonymous: false,
            unknown_users_are_guests: false,
            shares: Vec::new(),
            pipes: Vec::new(),
        }
    }
}

impl ServerConfig {
    #[must_use]
    pub fn with_user(mut self, user: User) -> Self {
        self.users.push(user);
        self
    }

    /// Accepts the tickets of Kerberos clients for `service` too.
    #[must_use]
    pub fn with_kerberos(mut self, service: KerberosService) -> Self {
        self.kerberos = Some(service);
        self
    }

    /// Makes the server a domain controller of `domain` for DFS referrals (see [`DfsDomain`]).
    #[must_use]
    pub fn with_dfs_domain(mut self, domain: DfsDomain) -> Self {
        self.dfs_domain = Some(domain);
        self
    }

    #[must_use]
    pub fn with_share(mut self, share: Share) -> Self {
        self.shares.push(share);
        self
    }

    /// Accepts only dialects between `min` and `max` (inclusive).
    #[must_use]
    pub fn with_dialect_range(mut self, min: Dialect, max: Dialect) -> Self {
        self.dialects = Dialect::ALL.into_iter().filter(|d| *d >= min && *d <= max).collect();
        self
    }

    /// Serves the named pipe `name` (without `\PIPE\`) on `IPC$`: each open gets a handler from `factory`.
    #[must_use]
    pub fn with_pipe(mut self, name: impl Into<String>, factory: PipeFactory) -> Self {
        self.pipes.push((name.into(), factory));
        self
    }

    pub(crate) fn find_pipe(&self, name: &str) -> Option<PipeFactory> {
        self.pipes
            .iter()
            .find(|(pipe, _)| pipe.eq_ignore_ascii_case(name))
            .map(|(_, factory)| PipeFactory::clone(factory))
    }

    pub(crate) fn find_share(&self, name: &str) -> Option<&Share> {
        self.shares.iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub(crate) fn find_user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.username.eq_ignore_ascii_case(name))
    }
}
