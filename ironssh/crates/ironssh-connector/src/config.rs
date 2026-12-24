//! Client configuration.

use core::fmt;

use ironssh_crypto::UserKey;
use zeroize::Zeroizing;

use crate::{KerberosSettings, KnownHosts};
use ironssh_crypto::cipher::{CIPHERS, MACS};
use ironssh_crypto::host_key::HOST_KEY_ALGORITHMS;
use ironssh_crypto::kex::KexMethod;
use ironssh_pdu::NameList;
use ironssh_pdu::kex::{EXT_INFO_C, KEX_STRICT_C};

/// How the server's host key is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Accept any key. Vulnerable to man-in-the-middle attacks: for tests and first contact only.
    AcceptAny,
    /// Accept only keys whose blob has one of these SHA-256 fingerprints.
    Sha256Fingerprints(Vec<Vec<u8>>),
    /// Accept the keys a `known_hosts` file lists for `host` on `port` (see [`host_name`]). The key types
    /// listed for the host are preferred during negotiation, as OpenSSH does.
    ///
    /// [`host_name`]: crate::host_name
    KnownHosts {
        known_hosts: KnownHosts,
        host: String,
        port: u16,
    },
    /// Ask the application with [`Event::HostKeyReceived`](crate::Event::HostKeyReceived), whatever `known_hosts` says, before
    /// any credential is sent. `known_hosts`, possibly empty, gives the status to show, and the preferred key types.
    Ask {
        known_hosts: KnownHosts,
        host: String,
        port: u16,
    },
}

impl HostKeyPolicy {
    /// The known hosts, and the name that the server has there.
    pub(crate) fn lookup(&self) -> Option<(&KnownHosts, String)> {
        match self {
            Self::KnownHosts {
                known_hosts,
                host,
                port,
            }
            | Self::Ask {
                known_hosts,
                host,
                port,
            } => Some((known_hosts, crate::host_name(host, *port))),
            Self::AcceptAny | Self::Sha256Fingerprints(_) => None,
        }
    }
}

/// What the client authenticates with. `Debug` does not print the password or the keys.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    /// Used for the `password` method and for the hidden prompts of `keyboard-interactive`. Wiped when
    /// dropped.
    pub password: Option<Zeroizing<String>>,
    /// Keys for the `publickey` method, tried in order.
    pub private_keys: Vec<UserKey>,
    /// Public key (or OpenSSH certificate) blobs of keys whose private half is elsewhere, such as in an SSH
    /// agent: tried after `private_keys`, each signature asked for with
    /// [`Event::SignRequest`](crate::Event::SignRequest).
    pub external_keys: Vec<Vec<u8>>,
}

impl Credentials {
    /// A user name and password.
    pub fn password(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: Some(Zeroizing::new(password.into())),
            private_keys: Vec::new(),
            external_keys: Vec::new(),
        }
    }

    /// A user name and one private key.
    pub fn private_key(username: impl Into<String>, key: UserKey) -> Self {
        Self {
            username: username.into(),
            password: None,
            private_keys: vec![key],
            external_keys: Vec::new(),
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("private_keys", &self.private_keys)
            .field("external_keys", &self.external_keys.len())
            .finish()
    }
}

/// The algorithms offered in `KEXINIT`, in order of preference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Algorithms {
    /// Key exchange methods; `ext-info-c` and the strict key exchange marker are added automatically.
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    /// Compression methods, both directions: `none` first by default (see [`Self::prefer_compression`]).
    pub compression: Vec<String>,
}

impl Default for Algorithms {
    fn default() -> Self {
        let owned = |names: &[&str]| names.iter().map(|&n| n.to_owned()).collect();
        Self {
            kex: owned(KexMethod::NAMES),
            host_key: owned(HOST_KEY_ALGORITHMS),
            ciphers: owned(CIPHERS),
            macs: owned(MACS),
            compression: owned(crate::compression::COMPRESSION),
        }
    }
}

/// What an algorithm is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgorithmKind {
    Kex,
    HostKey,
    Cipher,
    Mac,
    Compression,
}

/// An algorithm that this library has, for a list to choose from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KnownAlgorithm {
    pub kind: AlgorithmKind,
    pub name: &'static str,
    /// Whether [`Algorithms::default`] offers it.
    pub is_default: bool,
}

impl Algorithms {
    /// Every algorithm of this library, by kind and then in order of preference. All are secure: there is no SHA-1 and no CBC.
    /// The host key algorithms with certificates are not listed: they are offered by themselves, when an authority is trusted
    /// for the host.
    pub fn known() -> Vec<KnownAlgorithm> {
        let defaults = Self::default();
        [
            (AlgorithmKind::Kex, KexMethod::NAMES, &defaults.kex),
            (AlgorithmKind::HostKey, HOST_KEY_ALGORITHMS, &defaults.host_key),
            (AlgorithmKind::Cipher, CIPHERS, &defaults.ciphers),
            (AlgorithmKind::Mac, MACS, &defaults.macs),
            (
                AlgorithmKind::Compression,
                crate::compression::ALL_COMPRESSION,
                &defaults.compression,
            ),
        ]
        .into_iter()
        .flat_map(|(kind, names, defaults)| {
            names.iter().map(move |&name| KnownAlgorithm {
                kind,
                name,
                is_default: defaults.iter().any(|default| default == name),
            })
        })
        .collect()
    }

    /// Puts `zlib@openssh.com` first, as OpenSSH's `Compression yes`, keeping `none` as a fallback: the
    /// traffic after the login is compressed when the peer supports it.
    pub fn prefer_compression(&mut self) {
        self.compression = [crate::compression::ZLIB_OPENSSH, crate::compression::NONE]
            .iter()
            .map(|&name| name.to_owned())
            .collect();
    }

    pub(crate) fn compression_list(&self) -> NameList {
        self.compression.iter().map(String::as_str).collect()
    }

    pub(crate) fn kex_list(&self) -> NameList {
        self.kex
            .iter()
            .map(String::as_str)
            .chain([EXT_INFO_C, KEX_STRICT_C])
            .collect()
    }
}

/// A user authentication method the client can try.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMethodKind {
    /// `publickey` ([RFC 4252] section 7), with each of [`Credentials::private_keys`] in turn.
    ///
    /// [RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252#section-7
    PublicKey,
    /// `password` ([RFC 4252] section 8).
    ///
    /// [RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252#section-8
    Password,
    /// `keyboard-interactive` ([RFC 4256]), answering hidden prompts with the password.
    ///
    /// [RFC 4256]: https://www.rfc-editor.org/rfc/rfc4256
    KeyboardInteractive,
    /// `gssapi-with-mic` ([RFC 4462]) with Kerberos: the application (such as ironssh-tokio, with
    /// [`KerberosContext`](crate::KerberosContext)) runs the GSS-API context on [`Event::GssapiStep`]. Not in
    /// the default list.
    ///
    /// [RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462
    /// [`Event::GssapiStep`]: crate::Event::GssapiStep
    GssapiWithMic,
}

impl AuthMethodKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::PublicKey => ironssh_pdu::userauth::METHOD_PUBLICKEY,
            Self::Password => ironssh_pdu::userauth::METHOD_PASSWORD,
            Self::KeyboardInteractive => ironssh_pdu::userauth::METHOD_KEYBOARD_INTERACTIVE,
            Self::GssapiWithMic => ironssh_pdu::userauth::METHOD_GSSAPI_WITH_MIC,
        }
    }
}

/// Client configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Software version of the identification line (`SSH-2.0-<software_version>`).
    pub software_version: String,
    pub credentials: Credentials,
    pub host_key_policy: HostKeyPolicy,
    pub algorithms: Algorithms,
    /// The methods to try, in order, among those the server accepts.
    pub auth_methods: Vec<AuthMethodKind>,
    /// Ask the application, with [`Event::PasswordRequest`](crate::Event::PasswordRequest), when the password is missing or
    /// was refused. Default: off.
    pub ask_password: bool,
    /// Ask the application, with [`Event::PromptRequest`](crate::Event::PromptRequest), for the answers of
    /// `keyboard-interactive`. When off, the default, the hidden prompts get the password and the others the user name.
    pub ask_prompts: bool,
    /// How often a method that asks the application is tried, as OpenSSH's `NumberOfPasswordPrompts`. Default: 3.
    pub max_password_attempts: usize,
    /// Whether the server is granted channel window again as soon as data arrives. When off, the application
    /// reports what it consumed with [`ClientConnector::consume`], and the server stops sending once the 2 MiB
    /// window is used: received data stays bounded by what the application keeps up with.
    ///
    /// [`ClientConnector::consume`]: crate::ClientConnector::consume
    pub auto_window_adjust: bool,
    /// Starts a rekey once this many payload bytes have gone either way since the last key exchange
    /// ([RFC 4253] section 9 recommends about 1 GB); `None` leaves rekeying to the server and
    /// [`ClientConnector::rekey`]. Default: 1 GiB.
    ///
    /// [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-9
    /// [`ClientConnector::rekey`]: crate::ClientConnector::rekey
    pub rekey_after_bytes: Option<u64>,
    /// The Kerberos context settings for `gssapi-with-mic`. The connector does not use them itself: the I/O
    /// layer (ironssh-tokio) builds a [`KerberosContext`](crate::KerberosContext) from them.
    pub kerberos: Option<KerberosSettings>,
    /// When nothing arrives from the server for this long, the I/O layer sends a `keepalive@openssh.com`
    /// global request (like OpenSSH's `ServerAliveInterval`); `None` (the default) and zero send none. The
    /// connector does not keep time itself.
    pub keepalive_interval: Option<core::time::Duration>,
    /// The connection is closed when this many keepalives in a row get no answer (OpenSSH's
    /// `ServerAliveCountMax`). Default: 3.
    pub keepalive_count_max: u32,
    /// The most channels open at once; past it, a channel the server opens (forwarded connections, X11,
    /// agent) is refused with `SSH_OPEN_RESOURCE_SHORTAGE`. Default: 256.
    pub max_channels: usize,
    /// Host key rotation (OpenSSH's `UpdateHostKeys`): when the server lists its host keys after
    /// authentication, have it prove the ones besides the key exchange's, and report them all as
    /// [`Event::HostKeys`](crate::Event::HostKeys) for the application to record. Default: off (the list is
    /// ignored).
    pub update_host_keys: bool,
}

impl Config {
    pub fn new(credentials: Credentials, host_key_policy: HostKeyPolicy) -> Self {
        Self {
            software_version: concat!("IronSSH_", env!("CARGO_PKG_VERSION")).to_owned(),
            credentials,
            host_key_policy,
            algorithms: Algorithms::default(),
            auth_methods: vec![
                AuthMethodKind::PublicKey,
                AuthMethodKind::Password,
                AuthMethodKind::KeyboardInteractive,
            ],
            ask_password: false,
            ask_prompts: false,
            max_password_attempts: 3,
            auto_window_adjust: true,
            rekey_after_bytes: Some(1 << 30),
            kerberos: None,
            keepalive_interval: None,
            keepalive_count_max: 3,
            max_channels: 256,
            update_host_keys: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use ironssh_pdu::{Decode as _, KexInit, ReadCursor};

    use super::*;
    use crate::ClientConnector;

    #[test]
    fn known_algorithms() {
        let known = Algorithms::known();
        let config = Config::new(Credentials::password("user", ""), HostKeyPolicy::AcceptAny);
        let mut client = ClientConnector::new(config).unwrap();
        // The identification line, then the packet in the clear: its length, that of the padding, and the message.
        let output = client.take_output();
        let packet = &output[output.iter().position(|&byte| byte == b'\n').unwrap() + 1..];
        let end = packet.len() - usize::from(packet[4]);
        let offer = KexInit::decode(&mut ReadCursor::new(&packet[5..end])).unwrap();
        for (kind, offered) in [
            (AlgorithmKind::Kex, &offer.kex_algorithms),
            (AlgorithmKind::HostKey, &offer.server_host_key_algorithms),
            (AlgorithmKind::Cipher, &offer.encryption_algorithms_client_to_server),
            (AlgorithmKind::Mac, &offer.mac_algorithms_client_to_server),
            (
                AlgorithmKind::Compression,
                &offer.compression_algorithms_client_to_server,
            ),
        ] {
            let offered: Vec<&str> = offered
                .iter()
                .filter(|&name| ![EXT_INFO_C, KEX_STRICT_C].contains(&name))
                .collect();
            let defaults = known
                .iter()
                .filter(|algorithm| algorithm.kind == kind && algorithm.is_default);
            assert_eq!(defaults.map(|algorithm| algorithm.name).collect::<Vec<_>>(), offered);
        }
        let others = known.iter().filter(|algorithm| !algorithm.is_default);
        assert_eq!(others.map(|algorithm| algorithm.name).collect::<Vec<_>>(), ["zlib"]);
    }
}
