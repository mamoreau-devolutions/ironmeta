#![doc = include_str!("../README.md")]

mod client;
mod discovery;
mod error;
mod feed;
mod rdp;
mod rewrite;
mod secret;
mod session;
mod settings;
mod text;
mod time;
mod xml;

pub use client::{Client, ClientError, Http, Workspace};
pub use discovery::{FEED_PATH, email_domain, feed_url, txt_name, url_from_txt};
pub use error::{Error, Result};
pub use feed::{
    Feed, FileExtension, Host, Icon, IconSize, MAX_FEED_LEN, NAMESPACE, Publisher, REFRESH_INTERVAL, Resource,
    ResourceFile, ResourceKind, SchemaVersion, TerminalServer,
};
pub use rdp::{Encoding, Line, MAX_RDP_LEN, RdpFile, RdpValue, Signature};
pub use rewrite::{
    Destination, FeedRewriter, GatewayCredentials, GatewayRewrite, GatewayUsage, LinkKind, Links, RemovedLink,
};
pub use secret::Secret;
pub use session::{
    COOKIE_TYPE, Exchange, FEED_TYPE, File, MAX_ICON_LEN, Options, OtherHosts, Request, Response, Session,
};
pub use settings::{Display, Gateway, RdpSettings, Redirection, RemoteApp};
pub use url::Url;
