//! Inbound NTLM and Kerberos with the proxy's own users, through ironsmb-server's acceptor.

use std::sync::Arc;

use ironsmb_server::{Acceptor, KerberosService, ServerConfig, User};

use crate::terminate::{AuthStep, Authenticator, AuthenticatorFactory};

struct Users(Acceptor);

impl Authenticator for Users {
    fn step(&mut self, token: &[u8]) -> Result<AuthStep, String> {
        match self.0.step(token).map_err(|e| e.to_string())? {
            ironsmb_server::AuthStep::Continue(token) => Ok(AuthStep::Continue(token)),
            ironsmb_server::AuthStep::Done {
                token,
                user,
                session_key,
                ..
            } => Ok(AuthStep::Done {
                token,
                user,
                session_key,
            }),
        }
    }
}

/// Clients authenticate to the proxy with NTLM (in SPNEGO) as one of `users`: the proxy's own accounts, not those
/// of the server.
pub fn ntlm_users(users: Vec<User>, computer_name: &str) -> AuthenticatorFactory {
    users_of(ServerConfig {
        users,
        computer_name: computer_name.to_owned(),
        ..ServerConfig::default()
    })
}

/// As [`ntlm_users`], and with Kerberos too: `service` is the one that clients ask for to reach the proxy. A client with a
/// ticket must be one of `users`, realm included ([`KerberosService`]).
pub fn kerberos_users(users: Vec<User>, service: KerberosService, computer_name: &str) -> AuthenticatorFactory {
    users_of(ServerConfig {
        users,
        kerberos: Some(service),
        computer_name: computer_name.to_owned(),
        ..ServerConfig::default()
    })
}

fn users_of(config: ServerConfig) -> AuthenticatorFactory {
    let config = Arc::new(config);
    Arc::new(move || {
        let acceptor = Acceptor::new(&config).map_err(|e| e.to_string())?;
        Ok(Box::new(Users(acceptor)) as Box<dyn Authenticator>)
    })
}
