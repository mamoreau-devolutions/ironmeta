#![doc = include_str!("../README.md")]

mod network;
mod session;
mod socket;
mod timer;

pub use network::FetchNetworkClient;
pub use session::{ExecResult, RemoteListener, SftpSession, Shell, SshOptions, SshSession};

// getrandom's WebAssembly backends are enabled through these dependencies; nothing here calls them.
use getrandom as _;
use getrandom4 as _;
