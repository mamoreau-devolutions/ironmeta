//! What the server's integration tests share.

use ironldap_tokio::{Client, ClientConfig};

/// Connects, trying again when the TCP connection itself fails (a loaded machine times out or resets loopback
/// connections); LDAP and TLS errors are returned at once.
pub(crate) async fn connect(config: &ClientConfig) -> ironldap_tokio::Result<Client> {
    let mut attempts = 0;
    loop {
        match Client::connect(config).await {
            Err(ironldap_tokio::Error::Io(error))
                if attempts < 3
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionRefused
                    ) =>
            {
                attempts += 1;
            }
            result => return result,
        }
    }
}
