#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod driver;
#[cfg(feature = "tokio")]
mod ending;
mod filter;
#[cfg(feature = "tokio")]
mod ntlm;
#[cfg(feature = "tokio")]
mod pipe;
mod policy;
mod relay;
#[cfg(feature = "tokio")]
mod reoriginate;
mod terminate;

#[cfg(feature = "tokio")]
pub use driver::{ProxyError, relay_streams};
pub use filter::{AllowAll, Filter, OpaqueFrame, RequestInfo, Verdict, Visibility, share_name};
#[cfg(feature = "tokio")]
pub use ntlm::{kerberos_users, ntlm_users};
#[cfg(feature = "tokio")]
pub use pipe::{ClientPipe, PipeInterceptor, PipeOpen, PipeReader, PipeService, PipeWriter};
pub use policy::{BASELINE_FSCTLS, Policy};
pub use relay::{FrameReader, Output, Relay, RelayError, RelayResult};
#[cfg(feature = "tokio")]
pub use reoriginate::{reoriginate, reoriginate_with_pipes};
pub use terminate::{AuthStep, Authenticator, AuthenticatorFactory, Call, Event, InboundConfig, Terminator};
