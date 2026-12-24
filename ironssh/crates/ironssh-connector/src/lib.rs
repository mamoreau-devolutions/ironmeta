#![doc = include_str!("../README.md")]

mod client;
pub mod compression;
mod config;
mod error;
mod forwards;
mod hostkeys;
mod kerberos;
mod known_hosts;
mod login_slots;
mod negotiate;
mod packet;
mod server;
mod ssh_config;
mod user_cert;
mod x11;

pub use client::{AUTH_AGENT_CHANNEL, AUTH_AGENT_REQUEST, ChannelId, ClientConnector, Event, bound_port};
pub use config::{AlgorithmKind, Algorithms, AuthMethodKind, Config, Credentials, HostKeyPolicy, KnownAlgorithm};
pub use error::{ConnectorError, ConnectorResult};
pub use forwards::RemoteForwards;
pub use hostkeys::{HOSTKEYS, HOSTKEYS_PROVE};
pub use ironssh_crypto::{
    HostKey, KexMethod, KeyFileFormat, PublicKeyFormat, UserCertificateOptions, UserKey, UserKeyKind,
};
pub use ironssh_pdu::userauth::Prompt;
pub use kerberos::{
    AsyncNetworkClient, CurrentUser, KdcClient, KerberosAcceptor, KerberosAcceptorSettings, KerberosContext,
    KerberosSettings, LocalBoxFuture, SspiBackend, kerberos_key_from_password, url_origin,
};
pub use known_hosts::{KnownHostStatus, KnownHosts, host_name};
pub use login_slots::LoginSlots;
pub use negotiate::NegotiatedAlgorithms;
pub use server::{AuthAttempt, ServerConfig, ServerConnector, ServerEvent};
pub use ssh_config::{HostConfig, MatchContext, SshConfig, SshConfigWarning};
/// sspi-rs, whose network client types ([`KerberosContext::step_with`]) are part of this API.
pub use sspi;
pub use user_cert::{UserCertificateError, check_user_certificate};
pub use x11::{MIT_MAGIC_COOKIE, X11Cookie, rewrite_x11_setup, x11_setup_with};
pub use zeroize::Zeroizing;
